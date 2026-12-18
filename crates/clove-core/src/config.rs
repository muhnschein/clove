use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

pub const DEFAULT_SAM_ADDRESS: &str = "127.0.0.1:7656";

#[derive(Clone, Debug)]
pub struct Defaults {
    pub data_home: PathBuf,
    pub runtime_dir: Option<PathBuf>,
    pub config_home: PathBuf,
}

impl Defaults {
    pub fn from_env() -> Result<Self, Error> {
        Self::from_vars(|key| std::env::var(key).ok())
    }

    fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Self, Error> {
        let nonempty = |key: &str| get(key).filter(|v| !v.is_empty());
        let xdg = |key: &str| nonempty(key).filter(|v| v.starts_with('/'));
        let data_home = match xdg("XDG_DATA_HOME") {
            Some(dir) => PathBuf::from(dir),
            None => match nonempty("HOME") {
                Some(home) => PathBuf::from(home).join(".local/share"),
                None => return Err(Error::NoHome),
            },
        };
        let runtime_dir = xdg("XDG_RUNTIME_DIR").map(PathBuf::from);
        let config_home = match xdg("XDG_CONFIG_HOME") {
            Some(dir) => PathBuf::from(dir),
            None => match nonempty("HOME") {
                Some(home) => PathBuf::from(home).join(".config"),
                None => return Err(Error::NoHome),
            },
        };
        Ok(Defaults {
            data_home,
            runtime_dir,
            config_home,
        })
    }

    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.config_home.join("clove/clove.conf")
    }
}

pub fn read_config_file(path: &Path, must_exist: bool) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound && !must_exist => Ok(None),
        Err(e) => Err(format!("reading {}: {e}", path.display())),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub sam_address: String,
    pub data_dir: PathBuf,
    pub api_socket: PathBuf,
    pub ephemeral: bool,
    pub preallocate: bool,
    pub peer_limit: usize,
    pub torrent_peer_limit: usize,
    pub seed_ratio_milli: u64,
    pub seed_idle_minutes: u64,
    pub sandbox: SandboxPolicy,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SandboxPolicy {
    #[default]
    BestEffort,
    Require,
}

pub const DEFAULT_PEER_LIMIT: usize = 200;

pub const DEFAULT_TORRENT_PEER_LIMIT: usize = 50;

pub const MAX_SEED_RATIO_MILLI: u64 = 1_000_000;

pub const MAX_SEED_IDLE_MINUTES: u64 = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    NoHome,
    Line { line: usize, problem: Problem },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    UnknownKey(String),
    MissingValue,
    DuplicateKey,
    BadBool,
    BadSandboxPolicy,
    BadCount,
    BadRatio,
    BadSamAddress,
    RelativePath,
    UnsupportedSamTransport(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoHome => {
                write!(
                    f,
                    "config: neither XDG_DATA_HOME nor HOME is set; set one or use data_dir"
                )
            }
            Error::Line { line, problem } => write!(f, "config: line {line}: {problem}"),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::UnknownKey(key) => write!(f, "unknown key \"{key}\""),
            Problem::MissingValue => write!(f, "key has no value"),
            Problem::DuplicateKey => write!(f, "key already set earlier in the file"),
            Problem::BadBool => write!(f, "expected \"yes\" or \"no\""),
            Problem::BadSandboxPolicy => {
                write!(f, "expected \"best-effort\" or \"require\"")
            }
            Problem::BadCount => write!(f, "expected a number from 1 to {MAX_PEER_LIMIT}"),
            Problem::BadRatio => write!(
                f,
                "expected a ratio like 2 or 1.75, from 0 (unlimited) to {}",
                MAX_SEED_RATIO_MILLI / 1000
            ),
            Problem::BadSamAddress => {
                write!(
                    f,
                    "sam_address must be host:port or an absolute socket path"
                )
            }
            Problem::UnsupportedSamTransport(what) => write!(
                f,
                "sam_address: {what} (this build dials 127.0.0.1 only; see clove.conf(5))"
            ),
            Problem::RelativePath => write!(f, "path must be absolute"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Default)]
struct Draft {
    sam_address: Option<(usize, String)>,
    data_dir: Option<(usize, PathBuf)>,
    api_socket: Option<(usize, PathBuf)>,
    ephemeral: Option<(usize, bool)>,
    preallocate: Option<(usize, bool)>,
    peer_limit: Option<(usize, usize)>,
    torrent_peer_limit: Option<(usize, usize)>,
    seed_ratio_milli: Option<(usize, u64)>,
    seed_idle_minutes: Option<(usize, u64)>,
    sandbox: Option<(usize, SandboxPolicy)>,
}

impl Draft {
    fn accept(&mut self, line: usize, key: &str, value: &str) -> Result<(), Error> {
        let at = |problem| Error::Line { line, problem };
        match key {
            "sam_address" => {
                if !looks_like_sam_address(value) {
                    return Err(at(Problem::BadSamAddress));
                }
                set(&mut self.sam_address, line, value.to_owned())?;
            }
            "data_dir" => set(&mut self.data_dir, line, absolute(value, line)?)?,
            "api_socket" => set(&mut self.api_socket, line, absolute(value, line)?)?,
            "ephemeral" => {
                let flag = parse_bool(value).ok_or_else(|| at(Problem::BadBool))?;
                set(&mut self.ephemeral, line, flag)?;
            }
            "preallocate" => {
                let flag = parse_bool(value).ok_or_else(|| at(Problem::BadBool))?;
                set(&mut self.preallocate, line, flag)?;
            }
            "peer_limit" => {
                let count = parse_count(value).ok_or_else(|| at(Problem::BadCount))?;
                set(&mut self.peer_limit, line, count)?;
            }
            "torrent_peer_limit" => {
                let count = parse_count(value).ok_or_else(|| at(Problem::BadCount))?;
                set(&mut self.torrent_peer_limit, line, count)?;
            }
            "seed_ratio" => {
                let milli = parse_seed_ratio(value).ok_or_else(|| at(Problem::BadRatio))?;
                set(&mut self.seed_ratio_milli, line, milli)?;
            }
            "sandbox" => {
                let policy = match value {
                    "best-effort" => SandboxPolicy::BestEffort,
                    "require" => SandboxPolicy::Require,
                    _ => return Err(at(Problem::BadSandboxPolicy)),
                };
                set(&mut self.sandbox, line, policy)?;
            }
            "seed_idle_minutes" => {
                let minutes = value
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n <= MAX_SEED_IDLE_MINUTES)
                    .ok_or_else(|| at(Problem::BadCount))?;
                set(&mut self.seed_idle_minutes, line, minutes)?;
            }
            other => return Err(at(Problem::UnknownKey(other.to_owned()))),
        }
        Ok(())
    }
}

impl Config {
    pub fn parse(text: &str, defaults: &Defaults) -> Result<Self, Error> {
        let mut draft = Draft::default();

        for (index, raw) in text.lines().enumerate() {
            let line = index + 1;
            let trimmed = without_comment(raw).trim();
            if trimmed.is_empty() {
                continue;
            }
            let (key, value) = match trimmed.split_once(char::is_whitespace) {
                Some((k, v)) if !v.trim().is_empty() => (k, v.trim()),
                _ => {
                    return Err(Error::Line {
                        line,
                        problem: Problem::MissingValue,
                    });
                }
            };
            draft.accept(line, key, value)?;
        }

        let Draft {
            sam_address,
            data_dir,
            api_socket,
            ephemeral,
            preallocate,
            peer_limit,
            torrent_peer_limit,
            seed_ratio_milli,
            seed_idle_minutes,
            sandbox,
        } = draft;

        let (sam_line, sam_address) = sam_address.unwrap_or((0, DEFAULT_SAM_ADDRESS.to_owned()));
        if let Some(what) = unsupported_sam_transport(&sam_address) {
            return Err(Error::Line {
                line: sam_line,
                problem: Problem::UnsupportedSamTransport(what),
            });
        }

        let data_dir = data_dir.map_or_else(|| defaults.data_home.join("clove"), |(_, v)| v);
        let api_socket = api_socket.map_or_else(
            || {
                defaults
                    .runtime_dir
                    .as_ref()
                    .map_or_else(|| data_dir.join("clove.sock"), |dir| dir.join("clove.sock"))
            },
            |(_, v)| v,
        );

        Ok(Config {
            sam_address,
            data_dir,
            api_socket,
            ephemeral: ephemeral.is_some_and(|(_, v)| v),
            preallocate: preallocate.is_some_and(|(_, v)| v),
            peer_limit: peer_limit.map_or(DEFAULT_PEER_LIMIT, |(_, v)| v),
            torrent_peer_limit: torrent_peer_limit.map_or(DEFAULT_TORRENT_PEER_LIMIT, |(_, v)| v),
            seed_ratio_milli: seed_ratio_milli.map_or(0, |(_, v)| v),
            seed_idle_minutes: seed_idle_minutes.map_or(0, |(_, v)| v),
            sandbox: sandbox.map_or(SandboxPolicy::BestEffort, |(_, v)| v),
        })
    }
}

pub const MAX_PEER_LIMIT: usize = 10_000;

#[must_use]
pub fn parse_seed_ratio(value: &str) -> Option<u64> {
    let (whole, frac) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty() && frac.is_empty() {
        return None;
    }
    if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if frac.len() > 3 {
        return None;
    }
    let whole: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let mut milli = 0u64;
    let mut digits = frac.bytes();
    for _ in 0..3 {
        let d = digits.next().map_or(0, |b| u64::from(b - b'0'));
        milli = milli * 10 + d;
    }
    let total = whole.checked_mul(1000)?.checked_add(milli)?;
    (total <= MAX_SEED_RATIO_MILLI).then_some(total)
}

fn without_comment(line: &str) -> &str {
    let mut after_blank = true;
    for (at, c) in line.char_indices() {
        if c == '#' && after_blank {
            return &line[..at];
        }
        after_blank = c.is_whitespace();
    }
    line
}

fn parse_count(value: &str) -> Option<usize> {
    value
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=MAX_PEER_LIMIT).contains(n))
}

fn set<T>(slot: &mut Option<(usize, T)>, line: usize, value: T) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::Line {
            line,
            problem: Problem::DuplicateKey,
        });
    }
    *slot = Some((line, value));
    Ok(())
}

fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

fn absolute(value: &str, line: usize) -> Result<PathBuf, Error> {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(Error::Line {
            line,
            problem: Problem::RelativePath,
        })
    }
}

fn looks_like_sam_address(value: &str) -> bool {
    if value.starts_with('/') {
        return true;
    }
    match value.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => port
            .parse::<u16>()
            .is_ok_and(|p| p != 0 && !port.starts_with('+')),
        _ => false,
    }
}

fn unsupported_sam_transport(value: &str) -> Option<&'static str> {
    if value.starts_with('/') {
        return Some("a unix-socket SAM address is not supported; use host:port");
    }
    if value.starts_with('[') {
        return Some("an IPv6 SAM address is not supported");
    }
    if !is_loopback_sam(value) {
        return Some("a remote SAM bridge is not supported");
    }
    None
}

fn is_loopback_sam(value: &str) -> bool {
    if value.starts_with('/') {
        return true;
    }
    match value.rsplit_once(':') {
        Some((host, _)) => matches!(host, "127.0.0.1" | "localhost"),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> Defaults {
        Defaults {
            data_home: PathBuf::from("/home/u/.local/share"),
            runtime_dir: Some(PathBuf::from("/run/user/1000")),
            config_home: PathBuf::from("/home/u/.config"),
        }
    }

    #[test]
    fn empty_config_is_the_working_default() {
        let c = Config::parse("", &defaults()).unwrap();
        assert_eq!(c.sam_address, DEFAULT_SAM_ADDRESS);
        assert!(!c.ephemeral);
        assert!(!c.preallocate);
        assert_eq!(c.peer_limit, DEFAULT_PEER_LIMIT);
        assert_eq!(c.torrent_peer_limit, DEFAULT_TORRENT_PEER_LIMIT);
        assert_eq!(c.seed_ratio_milli, 0);
        assert_eq!(c.seed_idle_minutes, 0);
        assert_eq!(c.data_dir, PathBuf::from("/home/u/.local/share/clove"));
        assert_eq!(c.api_socket, PathBuf::from("/run/user/1000/clove.sock"));
    }

    #[test]
    fn relative_xdg_values_are_ignored() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            Defaults::from_vars(move |key| {
                vars.iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            })
        };
        let d = env(&[
            ("HOME", "/home/u"),
            ("XDG_DATA_HOME", "foo"),
            ("XDG_CONFIG_HOME", "./cfg"),
            ("XDG_RUNTIME_DIR", "run"),
        ])
        .unwrap();
        assert_eq!(d.data_home, PathBuf::from("/home/u/.local/share"));
        assert_eq!(d.config_home, PathBuf::from("/home/u/.config"));
        assert_eq!(d.runtime_dir, None);

        let d = env(&[
            ("HOME", "/home/u"),
            ("XDG_DATA_HOME", "/data"),
            ("XDG_CONFIG_HOME", "/cfg"),
            ("XDG_RUNTIME_DIR", "/run/user/1"),
        ])
        .unwrap();
        assert_eq!(d.data_home, PathBuf::from("/data"));
        assert_eq!(d.config_home, PathBuf::from("/cfg"));
        assert_eq!(d.runtime_dir, Some(PathBuf::from("/run/user/1")));

        assert_eq!(env(&[("XDG_DATA_HOME", "foo")]).err(), Some(Error::NoHome));
    }

    #[test]
    fn default_config_path_is_xdg() {
        assert_eq!(
            defaults().config_path(),
            PathBuf::from("/home/u/.config/clove/clove.conf")
        );
    }

    #[test]
    fn api_socket_falls_back_to_data_dir() {
        let d = Defaults {
            runtime_dir: None,
            ..defaults()
        };
        let c = Config::parse("", &d).unwrap();
        assert_eq!(
            c.api_socket,
            PathBuf::from("/home/u/.local/share/clove/clove.sock")
        );
    }

    #[test]
    fn parses_a_full_config() {
        let text = "\
# clove.conf
sam_address\t127.0.0.1:7657

data_dir /srv/clove
api_socket /run/clove.sock
ephemeral yes
preallocate yes
";
        let c = Config::parse(text, &defaults()).unwrap();
        assert_eq!(c.sam_address, "127.0.0.1:7657");
        assert_eq!(c.data_dir, PathBuf::from("/srv/clove"));
        assert_eq!(c.api_socket, PathBuf::from("/run/clove.sock"));
        assert!(c.ephemeral);
        assert!(c.preallocate);
    }

    #[test]
    fn the_sandbox_policy_defaults_to_best_effort() {
        let d = defaults();
        assert_eq!(
            Config::parse("", &d).unwrap().sandbox,
            SandboxPolicy::BestEffort,
            "an empty config must not refuse to start on a kernel without Landlock"
        );
        assert_eq!(
            Config::parse("sandbox best-effort\n", &d).unwrap().sandbox,
            SandboxPolicy::BestEffort
        );
        assert_eq!(
            Config::parse("sandbox require\n", &d).unwrap().sandbox,
            SandboxPolicy::Require
        );
    }

    #[test]
    fn peer_ceilings_are_counts_with_a_refused_zero() {
        let d = defaults();
        let c = Config::parse("peer_limit 120\ntorrent_peer_limit 30\n", &d).unwrap();
        assert_eq!(c.peer_limit, 120);
        assert_eq!(c.torrent_peer_limit, 30);
        assert_eq!(Config::parse("peer_limit 1\n", &d).unwrap().peer_limit, 1);
        assert_eq!(
            Config::parse(&format!("peer_limit {MAX_PEER_LIMIT}\n"), &d)
                .unwrap()
                .peer_limit,
            MAX_PEER_LIMIT
        );

        for bad in [
            "peer_limit 0",
            "peer_limit -1",
            "peer_limit 1.5",
            "peer_limit lots",
            "peer_limit 10001",
            "torrent_peer_limit 0",
            "torrent_peer_limit 99999999999999999999",
        ] {
            match Config::parse(bad, &d) {
                Err(Error::Line { problem, .. }) => {
                    assert_eq!(problem, Problem::BadCount, "{bad}");
                }
                other => panic!("{bad}: expected BadCount, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_ratio_is_read_exactly_as_written() {
        let d = defaults();
        let ratio = |text: &str| Config::parse(text, &d).map(|c| c.seed_ratio_milli);
        assert_eq!(ratio("seed_ratio 2\n").unwrap(), 2000);
        assert_eq!(ratio("seed_ratio 1.5\n").unwrap(), 1500);
        assert_eq!(ratio("seed_ratio 0.25\n").unwrap(), 250);
        assert_eq!(ratio("seed_ratio 0.001\n").unwrap(), 1);
        assert_eq!(ratio("seed_ratio .5\n").unwrap(), 500);
        assert_eq!(ratio("seed_ratio 3.\n").unwrap(), 3000);
        assert_eq!(ratio("seed_ratio 0\n").unwrap(), 0);
        assert_ne!(ratio("seed_ratio 1.5\n").unwrap(), 1005);

        for bad in [
            "seed_ratio -1",
            "seed_ratio 1.2345",
            "seed_ratio two",
            "seed_ratio 1.5.2",
            "seed_ratio .",
            "seed_ratio 1e3",
            "seed_ratio 1000001",
        ] {
            match Config::parse(bad, &d) {
                Err(Error::Line { problem, .. }) => {
                    assert_eq!(problem, Problem::BadRatio, "{bad}");
                }
                other => panic!("{bad}: expected BadRatio, got {other:?}"),
            }
        }

        let idle = |text: &str| Config::parse(text, &d).map(|c| c.seed_idle_minutes);
        assert_eq!(idle("seed_idle_minutes 30\n").unwrap(), 30);
        assert_eq!(idle("seed_idle_minutes 0\n").unwrap(), 0);
        assert!(idle("seed_idle_minutes -5\n").is_err());
        assert!(idle("seed_idle_minutes soon\n").is_err());
    }

    #[test]
    fn preallocate_is_a_bool_like_every_other_flag() {
        let d = defaults();
        assert!(Config::parse("preallocate yes\n", &d).unwrap().preallocate);
        assert!(!Config::parse("preallocate no\n", &d).unwrap().preallocate);
    }

    #[test]
    fn a_trailing_comment_is_not_part_of_the_value() {
        let d = defaults();
        let text = "\
sam_address 127.0.0.1:7657 # router
data_dir /srv/clove # state lives here
api_socket /run/clove.sock\t# socket
ephemeral yes #throwaway
preallocate no # sparse
peer_limit 120 # global
torrent_peer_limit 30\t#per torrent
seed_ratio 1.5 # then stop
seed_idle_minutes 30 # idle
sandbox require # strict
";
        let c = Config::parse(text, &d).unwrap();
        assert_eq!(c.sam_address, "127.0.0.1:7657");
        assert_eq!(c.data_dir, PathBuf::from("/srv/clove"));
        assert_eq!(c.api_socket, PathBuf::from("/run/clove.sock"));
        assert!(c.ephemeral);
        assert!(!c.preallocate);
        assert_eq!(c.peer_limit, 120);
        assert_eq!(c.torrent_peer_limit, 30);
        assert_eq!(c.seed_ratio_milli, 1500);
        assert_eq!(c.seed_idle_minutes, 30);
        assert_eq!(c.sandbox, SandboxPolicy::Require);
    }

    #[test]
    fn a_hash_inside_a_word_stays_part_of_the_value() {
        let d = defaults();
        let c = Config::parse("data_dir /srv/clove#2 # second\n", &d).unwrap();
        assert_eq!(c.data_dir, PathBuf::from("/srv/clove#2"));
        let c = Config::parse("  # indented comment\ndata_dir /srv/c#\n", &d).unwrap();
        assert_eq!(c.data_dir, PathBuf::from("/srv/c#"));
    }

    #[test]
    fn a_key_whose_value_is_only_a_comment_has_no_value() {
        for text in [
            "ephemeral # yes",
            "data_dir\t#/srv/clove",
            "sandbox #require",
        ] {
            match Config::parse(text, &defaults()) {
                Err(Error::Line { line: 1, problem }) => {
                    assert_eq!(problem, Problem::MissingValue, "{text:?}");
                }
                other => panic!("{text:?}: expected MissingValue, got {other:?}"),
            }
        }
    }

    #[test]
    fn unknown_key_is_fatal_with_line_number() {
        let err = Config::parse("\n\nsam_adress 127.0.0.1:7656\n", &defaults()).unwrap_err();
        assert_eq!(
            err,
            Error::Line {
                line: 3,
                problem: Problem::UnknownKey("sam_adress".into())
            }
        );
    }

    #[test]
    fn rejects_line_problems() {
        let d = defaults();
        let cases: Vec<(&str, Problem)> = vec![
            ("ephemeral", Problem::MissingValue),
            ("ephemeral \t", Problem::MissingValue),
            ("ephemeral maybe", Problem::BadBool),
            ("sandbox", Problem::MissingValue),
            ("sandbox maybe", Problem::BadSandboxPolicy),
            ("sandbox yes", Problem::BadSandboxPolicy),
            ("sandbox required", Problem::BadSandboxPolicy),
            ("sandbox best_effort", Problem::BadSandboxPolicy),
            ("sandbox require\nsandbox require", Problem::DuplicateKey),
            ("data_dir relative/path", Problem::RelativePath),
            ("sam_address 127.0.0.1", Problem::BadSamAddress),
            ("sam_address 127.0.0.1:0", Problem::BadSamAddress),
            ("sam_address 127.0.0.1:99999", Problem::BadSamAddress),
            ("sam_address :7656", Problem::BadSamAddress),
            ("ephemeral yes\nephemeral yes", Problem::DuplicateKey),
            ("preallocate", Problem::MissingValue),
            ("preallocate sometimes", Problem::BadBool),
            ("preallocate yes\npreallocate no", Problem::DuplicateKey),
        ];
        for (text, problem) in cases {
            match Config::parse(text, &d) {
                Err(Error::Line { problem: p, .. }) => assert_eq!(p, problem, "text {text:?}"),
                other => panic!("text {text:?}: expected {problem:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_sam_address_this_build_cannot_dial_is_refused() {
        let d = defaults();
        assert_eq!(
            Config::parse("sam_address 10.0.0.2:7656\n", &d).unwrap_err(),
            Error::Line {
                line: 1,
                problem: Problem::UnsupportedSamTransport("a remote SAM bridge is not supported")
            }
        );

        assert_eq!(
            Config::parse("sam_address /run/sam.sock\n", &d).unwrap_err(),
            Error::Line {
                line: 1,
                problem: Problem::UnsupportedSamTransport(
                    "a unix-socket SAM address is not supported; use host:port"
                )
            }
        );

        for addr in ["[::1]:7656", "[::ffff:127.0.0.1]:7656", "[::]:7656"] {
            let text = format!("sam_address {addr}\n");
            assert_eq!(
                Config::parse(&text, &d).unwrap_err(),
                Error::Line {
                    line: 1,
                    problem: Problem::UnsupportedSamTransport(
                        "an IPv6 SAM address is not supported"
                    )
                },
                "{addr}"
            );
        }

        for addr in ["127.0.0.1:7656", "localhost:7656"] {
            let text = format!("sam_address {addr}\n");
            assert!(Config::parse(&text, &d).is_ok(), "rejected {addr}");
        }
        assert!(Config::parse("sam_address 127.0.0.2:7656\n", &d).is_err());
    }

    #[test]
    fn only_an_absent_default_config_file_reads_as_none() {
        let root = std::env::temp_dir().join(format!("clove-config-read-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let absent = root.join("absent.conf");
        assert_eq!(read_config_file(&absent, false), Ok(None));
        let err = read_config_file(&absent, true).unwrap_err();
        assert!(
            err.starts_with(&format!("reading {}: ", absent.display())),
            "{err}"
        );

        let empty = root.join("empty.conf");
        std::fs::write(&empty, "").unwrap();
        assert_eq!(read_config_file(&empty, false), Ok(Some(String::new())));

        let text = root.join("text.conf");
        std::fs::write(&text, "ephemeral yes\n").unwrap();
        assert_eq!(
            read_config_file(&text, false),
            Ok(Some("ephemeral yes\n".to_owned()))
        );

        let directory = root.join("dir.conf");
        std::fs::create_dir(&directory).unwrap();
        let not_utf8 = root.join("latin1.conf");
        std::fs::write(&not_utf8, b"data_dir /srv/caf\xe9\n").unwrap();
        let under_file = text.join("clove.conf");
        for path in [&directory, &not_utf8, &under_file] {
            for must_exist in [false, true] {
                let err = read_config_file(path, must_exist).unwrap_err();
                assert!(
                    err.starts_with(&format!("reading {}: ", path.display())),
                    "{err}"
                );
            }
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}
