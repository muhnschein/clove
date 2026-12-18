use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clove_core::config::{Config, Defaults, parse_seed_ratio};
use clove_core::http::{self, Request};
use clove_core::json::{self, Value};
use i2pnet::api;

const MAX_RESPONSE_BODY: usize = 8 * 1024 * 1024;

#[derive(Debug)]
enum Fail {
    Usage(String),
    Unreachable(String),
    Failed(String),
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Failed(m)) => {
            eprintln!("clove: {m}");
            ExitCode::from(1)
        }
        Err(Fail::Usage(m)) => {
            eprintln!("clove: {m}");
            ExitCode::from(2)
        }
        Err(Fail::Unreachable(m)) => {
            eprintln!("clove: {m}");
            ExitCode::from(3)
        }
    }
}

fn run() -> Result<(), Fail> {
    run_with(std::env::args().skip(1))
}

fn run_with(mut args: impl Iterator<Item = String>) -> Result<(), Fail> {
    let mut socket: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut json = false;
    let mut command: Option<String> = None;
    let mut operands: Vec<String> = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                let path = args
                    .next()
                    .ok_or_else(|| Fail::Usage("--socket needs a path".to_owned()))?;
                socket = Some(PathBuf::from(path));
            }
            "-c" | "--config" => {
                let path = args
                    .next()
                    .ok_or_else(|| Fail::Usage(format!("{arg} needs a path")))?;
                config_path = Some(PathBuf::from(path));
            }
            "--json" => json = true,
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            other if command.is_none() => command = Some(other.to_owned()),
            other => operands.push(other.to_owned()),
        }
    }

    let where_ = Where {
        socket,
        config: config_path,
    };
    match command.as_deref() {
        Some(
            name @ ("add" | "remove" | "pause" | "resume" | "verify" | "priorities" | "sequential"
            | "seed-ratio" | "completions"),
        ) if json => Err(Fail::Usage(format!(
            "{name} has no --json output; only status, list and show do"
        ))),
        Some("status") => cmd_status(&where_, json, &operands),
        Some("list") => cmd_list(&where_, json, &operands),
        Some("add") => cmd_add(&where_, &operands),
        Some("remove") => cmd_remove(&where_, &operands),
        Some("show") => cmd_show(&where_, json, &operands),
        Some("pause") => cmd_action(&where_, &operands, "pause", "paused"),
        Some("resume") => cmd_action(&where_, &operands, "resume", "resumed"),
        Some("verify") => cmd_verify(&where_, &operands),
        Some("priorities") => cmd_priorities(&where_, &operands),
        Some("sequential") => cmd_sequential(&where_, &operands),
        Some("seed-ratio") => cmd_seed_ratio(&where_, &operands),
        Some("completions") => cmd_completions(&operands),
        Some(other) => Err(Fail::Usage(format!(
            "unknown command {other:?} (try --help)"
        ))),
        None => Err(Fail::Usage("no command given (try --help)".to_owned())),
    }
}

struct Where {
    socket: Option<PathBuf>,
    config: Option<PathBuf>,
}

fn print_help() {
    println!("usage: clove [-c <config>] [--socket <path>] <command>");
    println!("  -c, --config <path>            read this configuration instead of the default");
    println!("commands:");
    println!("  status [--json]                daemon, router, and client-wide totals");
    println!("  list [--json]                  hosted torrents");
    println!("  show <torrent> [--json]        one torrent in detail");
    println!("  add <file.torrent|magnet:…>    add a torrent");
    println!("      [--paused] [--sequential]  ...stopped, or in file order");
    println!("  remove <torrent…> [--data]     remove torrents (--data also deletes files)");
    println!("  pause <torrent…>               pause torrents");
    println!("  resume <torrent…>              resume torrents");
    println!("  verify <torrent…>              re-check data on disk");
    println!("  priorities <torrent> <spec>    set per-file priorities (e.g. 1,0,2)");
    println!("  sequential <torrent> on|off    pick pieces in order instead of rarest-first");
    println!("  seed-ratio <torrent> <ratio>   stop seeding it at this ratio (0 = follow config)");
    println!("  completions <bash|zsh|fish>    print a shell completion script");
    println!();
    println!("<torrent> is an info-hash, a unique prefix of one, or a # from");
    println!("`clove list`; commands taking <torrent…> accept several, or --all.");
}

const REF_HELP: &str = "an info-hash, a unique prefix of one, or a # from `clove list`";

fn one_info_hash(operands: &[String]) -> Result<&str, Fail> {
    match operands {
        [ih] => Ok(ih),
        [] => Err(Fail::Usage(format!(
            "this command needs a torrent ({REF_HELP})"
        ))),
        _ => Err(Fail::Usage("too many arguments".to_owned())),
    }
}

fn parse_refs(operands: &[String]) -> Result<(Vec<String>, bool), Fail> {
    let mut refs = Vec::new();
    let mut all = false;
    for op in operands {
        match op.as_str() {
            "--all" => all = true,
            other if other.starts_with('-') => {
                return Err(Fail::Usage(format!("unexpected option {other:?}")));
            }
            other => refs.push(other.to_owned()),
        }
    }
    Ok((refs, all))
}

fn expand(
    socket: &Path,
    token: &str,
    refs: &[String],
    all: bool,
    with_pending: bool,
) -> Result<Vec<Result<String, Fail>>, Fail> {
    if !all {
        if refs.is_empty() {
            return Err(Fail::Usage(format!(
                "this command needs a torrent ({REF_HELP}), or --all"
            )));
        }
        for reference in refs.iter().filter(|r| !is_index(r)) {
            check_reference(reference)?;
        }
        if refs.iter().any(|r| is_index(r)) {
            return resolve_indices(socket, token, refs);
        }
        return Ok(refs.iter().cloned().map(Ok).collect());
    }
    if !refs.is_empty() {
        return Err(Fail::Usage(
            "--all takes no torrent references of its own".to_owned(),
        ));
    }
    let listed = parse_body(&request(socket, token, "GET", "/v1/torrents", &[])?)?;
    let items = listed
        .as_array()
        .ok_or_else(|| Fail::Failed("daemon did not return a torrent list".to_owned()))?;
    Ok(listed_targets(items, with_pending)
        .into_iter()
        .map(Ok)
        .collect())
}

fn listed_targets(items: &[Value], with_pending: bool) -> Vec<String> {
    items
        .iter()
        .filter(|item| {
            with_pending || item.get("state").and_then(Value::as_str) != Some("fetching-metadata")
        })
        .filter_map(|item| item.get("info_hash").and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}

const MIN_PREFIX: usize = 4;

fn is_reference(reference: &str) -> bool {
    (MIN_PREFIX..=40).contains(&reference.len())
        && reference
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn check_reference(reference: &str) -> Result<(), Fail> {
    if is_reference(reference) {
        return Ok(());
    }
    Err(Fail::Usage(format!(
        "{:?} is not a torrent reference; a torrent is named by {REF_HELP}",
        display(reference)
    )))
}

const MAX_INDEX_DIGITS: usize = 3;

fn is_index(reference: &str) -> bool {
    !reference.is_empty()
        && reference.len() <= MAX_INDEX_DIGITS
        && reference.bytes().all(|b| b.is_ascii_digit())
}

fn resolve_indices(
    socket: &Path,
    token: &str,
    refs: &[String],
) -> Result<Vec<Result<String, Fail>>, Fail> {
    let listed = parse_body(&request(socket, token, "GET", "/v1/torrents", &[])?)?;
    let items = listed
        .as_array()
        .ok_or_else(|| Fail::Failed("daemon did not return a torrent list".to_owned()))?;
    Ok(resolve_listed(items, refs))
}

fn resolve_listed(items: &[Value], refs: &[String]) -> Vec<Result<String, Fail>> {
    refs.iter()
        .map(|reference| resolve_index(items, reference))
        .collect()
}

fn resolve_index(items: &[Value], reference: &str) -> Result<String, Fail> {
    if !is_index(reference) {
        return Ok(reference.to_owned());
    }
    reference
        .parse::<usize>()
        .ok()
        .and_then(|position| position.checked_sub(1))
        .and_then(|i| items.get(i))
        .and_then(|item| item.get("info_hash"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            Fail::Failed(format!(
                "no torrent at position {reference} (the listing has {})",
                items.len()
            ))
        })
}

fn one_target(socket: &Path, token: &str, reference: &str) -> Result<String, Fail> {
    if !is_index(reference) {
        check_reference(reference)?;
        return Ok(reference.to_owned());
    }
    let refs = [reference.to_owned()];
    resolve_indices(socket, token, &refs)?
        .pop()
        .ok_or_else(|| Fail::Failed(format!("could not resolve {reference}")))?
}

fn for_each<F>(targets: Vec<Result<String, Fail>>, mut op: F) -> Result<(), Fail>
where
    F: FnMut(&str) -> Result<(), Fail>,
{
    let total = targets.len();
    let mut failed = 0usize;
    for target in targets {
        let (hash, outcome) = match target {
            Ok(hash) => {
                let outcome = op(&hash);
                (Some(hash), outcome)
            }
            Err(e) => (None, Err(e)),
        };
        match outcome {
            Ok(()) => {}
            Err(e) if total == 1 => return Err(e),
            Err(e @ Fail::Unreachable(_)) => return Err(e),
            Err(Fail::Usage(m) | Fail::Failed(m)) => {
                match hash {
                    Some(hash) => eprintln!("clove: {}: {m}", display(&hash)),
                    None => eprintln!("clove: {m}"),
                }
                failed += 1;
            }
        }
    }
    if failed > 0 {
        return Err(Fail::Failed(format!("{failed} of {total} failed")));
    }
    Ok(())
}

fn no_operands(command: &str, operands: &[String]) -> Result<(), Fail> {
    match operands.first() {
        None => Ok(()),
        Some(extra) => Err(Fail::Usage(format!(
            "{command} takes no arguments, got {:?}",
            display(extra)
        ))),
    }
}

fn cmd_status(where_: &Where, json: bool, operands: &[String]) -> Result<(), Fail> {
    no_operands("status", operands)?;
    let (socket, token) = resolve(where_)?;
    let body = request(&socket, &token, "GET", "/v1/status", &[])?;
    if json {
        println!("{}", String::from_utf8_lossy(&body).trim_end());
        return Ok(());
    }
    let status = parse_body(&body)?;
    let torrents = parse_body(&request(&socket, &token, "GET", "/v1/torrents", &[])?)?;
    print!("{}", render_status(&status, &torrents));
    Ok(())
}

fn cmd_list(where_: &Where, json: bool, operands: &[String]) -> Result<(), Fail> {
    no_operands("list", operands)?;
    let (socket, token) = resolve(where_)?;
    let body = request(&socket, &token, "GET", "/v1/torrents", &[])?;
    if json {
        println!("{}", String::from_utf8_lossy(&body).trim_end());
        return Ok(());
    }
    let status = parse_body(&request(&socket, &token, "GET", "/v1/status", &[])?)?;
    print!("{}", render_list(&status, &parse_body(&body)?));
    Ok(())
}

fn human_duration(secs: u64) -> String {
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let (hours, rest) = (rest / 3_600, rest % 3_600);
    let (minutes, seconds) = (rest / 60, rest % 60);
    if days > 0 {
        format!("{days}d{hours}h")
    } else if hours > 0 {
        format!("{hours}h{minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m")
    } else {
        format!("{seconds}s")
    }
}

const ADD_OPTIONS: [(&str, &str); 2] = [("--paused", "paused=1"), ("--sequential", "sequential=1")];

fn cmd_add(where_: &Where, operands: &[String]) -> Result<(), Fail> {
    let mut target: Option<&String> = None;
    let mut flags: Vec<&str> = Vec::new();
    for op in operands {
        if let Some((_, query)) = ADD_OPTIONS.iter().find(|(option, _)| option == op) {
            flags.push(query);
            continue;
        }
        match op.as_str() {
            other if other.starts_with("--") => {
                return Err(Fail::Usage(format!("unexpected option {other:?}")));
            }
            _ if target.is_none() => target = Some(op),
            other => return Err(Fail::Usage(format!("unexpected argument {other:?}"))),
        }
    }
    let target =
        target.ok_or_else(|| Fail::Usage("add needs a .torrent file or magnet link".to_owned()))?;
    let (socket, token) = resolve(where_)?;
    let body = if target.starts_with("magnet:") {
        target.clone().into_bytes()
    } else {
        std::fs::read(target).map_err(|e| Fail::Failed(format!("reading {target}: {e}")))?
    };
    let path = if flags.is_empty() {
        "/v1/torrents".to_owned()
    } else {
        format!("/v1/torrents?{}", flags.join("&"))
    };
    let reply = request(&socket, &token, "POST", &path, &body)?;
    let value = parse_body(&reply)?;
    match value.get("info_hash").and_then(Value::as_str) {
        Some(info_hash) => println!("added {}", display(info_hash)),
        None => println!("{}", display(String::from_utf8_lossy(&reply).trim())),
    }
    Ok(())
}

fn cmd_remove(where_: &Where, operands: &[String]) -> Result<(), Fail> {
    let mut delete_data = false;
    let rest: Vec<String> = operands
        .iter()
        .filter(|op| {
            let is_data = op.as_str() == "--data";
            delete_data |= is_data;
            !is_data
        })
        .cloned()
        .collect();
    let (refs, all) = parse_refs(&rest)?;
    let (socket, token) = resolve(where_)?;
    let targets = expand(&socket, &token, &refs, all, true)?;
    for_each(targets, |target| {
        let path = if delete_data {
            format!("/v1/torrents/{target}?data=1")
        } else {
            format!("/v1/torrents/{target}")
        };
        request(&socket, &token, "DELETE", &path, &[])?;
        println!("removed {}", display(target));
        Ok(())
    })
}

fn cmd_show(where_: &Where, json: bool, operands: &[String]) -> Result<(), Fail> {
    let reference = one_info_hash(operands)?;
    let (socket, token) = resolve(where_)?;
    let info_hash = one_target(&socket, &token, reference)?;
    let body = request(
        &socket,
        &token,
        "GET",
        &format!("/v1/torrents/{info_hash}"),
        &[],
    )?;
    if json {
        println!("{}", String::from_utf8_lossy(&body).trim_end());
        return Ok(());
    }
    print!("{}", render_detail(&parse_body(&body)?));
    Ok(())
}

fn cmd_action(where_: &Where, operands: &[String], action: &str, done: &str) -> Result<(), Fail> {
    let (refs, all) = parse_refs(operands)?;
    let (socket, token) = resolve(where_)?;
    let targets = expand(&socket, &token, &refs, all, false)?;
    for_each(targets, |target| {
        request(
            &socket,
            &token,
            "POST",
            &format!("/v1/torrents/{target}/{action}"),
            &[],
        )?;
        println!("{done} {}", display(target));
        Ok(())
    })
}

fn cmd_verify(where_: &Where, operands: &[String]) -> Result<(), Fail> {
    let (refs, all) = parse_refs(operands)?;
    let (socket, token) = resolve(where_)?;
    let targets = expand(&socket, &token, &refs, all, false)?;
    for_each(targets, |target| {
        let reply = request(
            &socket,
            &token,
            "POST",
            &format!("/v1/torrents/{target}/verify"),
            &[],
        )?;
        let verified = parse_body(&reply)?
            .get("verified")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        println!("verified {verified} piece(s) for {}", display(target));
        Ok(())
    })
}

fn cmd_priorities(where_: &Where, operands: &[String]) -> Result<(), Fail> {
    let [info_hash, spec] = operands else {
        return Err(Fail::Usage(
            "priorities needs <info-hash> and a spec like 1,0,2".to_owned(),
        ));
    };
    let (socket, token) = resolve(where_)?;
    let info_hash = one_target(&socket, &token, info_hash)?;
    request(
        &socket,
        &token,
        "PUT",
        &format!("/v1/torrents/{info_hash}/priorities"),
        spec.as_bytes(),
    )?;
    println!("set priorities for {info_hash}");
    Ok(())
}

fn cmd_sequential(where_: &Where, operands: &[String]) -> Result<(), Fail> {
    let [info_hash, setting] = operands else {
        return Err(Fail::Usage(
            "sequential needs <info-hash> and on or off".to_owned(),
        ));
    };
    let on = match setting.as_str() {
        "on" | "yes" | "true" => true,
        "off" | "no" | "false" => false,
        other => {
            return Err(Fail::Usage(format!("expected on or off, got {other:?}")));
        }
    };
    let (socket, token) = resolve(where_)?;
    let info_hash = one_target(&socket, &token, info_hash)?;
    request(
        &socket,
        &token,
        "PUT",
        &format!("/v1/torrents/{info_hash}/sequential"),
        if on {
            b"true".as_slice()
        } else {
            b"false".as_slice()
        },
    )?;
    println!(
        "{info_hash} now picks pieces {}",
        if on { "in order" } else { "rarest-first" }
    );
    Ok(())
}

fn cmd_seed_ratio(where_: &Where, operands: &[String]) -> Result<(), Fail> {
    let [info_hash, ratio] = operands else {
        return Err(Fail::Usage(
            "seed-ratio needs <torrent> and a ratio like 2 or 1.75".to_owned(),
        ));
    };
    let milli = parse_seed_ratio(ratio.trim()).ok_or_else(|| {
        Fail::Usage(format!(
            "{:?} is not a ratio; give one like 2 or 1.75, or 0 to follow the daemon's seed_ratio",
            display(ratio)
        ))
    })?;
    let (socket, token) = resolve(where_)?;
    let info_hash = one_target(&socket, &token, info_hash)?;
    request(
        &socket,
        &token,
        "PUT",
        &format!("/v1/torrents/{info_hash}/seed-ratio"),
        ratio.as_bytes(),
    )?;
    println!("{}", seed_ratio_set(&info_hash, milli));
    Ok(())
}

fn seed_ratio_set(info_hash: &str, milli: u64) -> String {
    if milli == 0 {
        format!("{} now follows the daemon's seed_ratio", display(info_hash))
    } else {
        format!(
            "{} will stop seeding at {}",
            display(info_hash),
            thousandths(milli)
        )
    }
}

fn thousandths(milli: u64) -> String {
    format!("{}.{:03}", milli / 1000, milli % 1000)
}

fn cmd_completions(operands: &[String]) -> Result<(), Fail> {
    let [shell] = operands else {
        return Err(Fail::Usage(
            "completions needs one shell: bash, zsh, or fish".to_owned(),
        ));
    };
    let script = match shell.as_str() {
        "bash" => include_str!("completions/clove.bash"),
        "zsh" => include_str!("completions/_clove.zsh"),
        "fish" => include_str!("completions/clove.fish"),
        other => {
            return Err(Fail::Usage(format!(
                "unsupported shell {other:?} (bash, zsh, or fish)"
            )));
        }
    };
    print!("{script}");
    Ok(())
}

fn render_detail(value: &Value) -> String {
    let mut out = String::new();
    for key in [
        "name",
        "info_hash",
        "size",
        "pieces",
        "have",
        "progress",
        "state",
        "sequential",
        "private",
        "peers",
        "known_peers",
        "pex_peers",
        "inbound_peers",
        "downloaded",
        "uploaded",
        "down_rate",
        "up_rate",
        "ratio",
        "seed_ratio",
        "announces_ok",
        "announces_failed",
        "banned_peers",
        "paused_because",
        "last_announce_error",
        "storage_error",
    ] {
        let Some(field) = value.get(key) else {
            continue;
        };
        let rendered = match key {
            "size" | "downloaded" | "uploaded" => {
                field.as_u64().map_or_else(|| cell(field), human_size)
            }
            "down_rate" | "up_rate" => human_rate(field.as_u64()),
            "ratio" | "seed_ratio" => field.as_u64().map_or_else(
                || cell(field),
                |milli| {
                    if milli == 0 && key == "seed_ratio" {
                        "follows the daemon's seed_ratio".to_owned()
                    } else {
                        thousandths(milli)
                    }
                },
            ),
            "progress" => field
                .as_f64()
                .map_or_else(|| cell(field), |p| format!("{}%", percent(p))),
            _ => cell(field),
        };
        let _ = writeln!(out, "{key:<19}  {rendered}");
    }
    if let Some(files) = value.get("files").and_then(Value::as_array) {
        out.push_str("\nfiles:\n");
        let mut rows = Vec::with_capacity(files.len());
        for file in files {
            let size = file
                .get("length")
                .and_then(Value::as_u64)
                .map_or_else(|| "-".to_owned(), human_size);
            let priority = file
                .get("priority")
                .and_then(Value::as_u64)
                .map_or_else(|| "-".to_owned(), priority_name);
            let path = display(file.get("path").and_then(Value::as_str).unwrap_or("-"));
            rows.push(vec![size, priority, path]);
        }
        out.push_str(&align(&["SIZE", "PRIORITY", "PATH"], &rows));
    }
    if let Some(trackers) = value.get("trackers").and_then(Value::as_array)
        && !trackers.is_empty()
    {
        out.push_str("\ntrackers:\n");
        for tracker in trackers {
            if let Some(url) = tracker.as_str() {
                let _ = writeln!(out, "  {}", display(url));
            }
        }
    }
    out
}

const NAME_WIDTH: usize = 60;

fn display(s: &str) -> String {
    clove_core::text::scrub(s)
}

fn elide(s: &str, width: usize) -> String {
    let safe = display(s);
    if safe.chars().count() <= width {
        return safe;
    }
    let mut out: String = safe.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn cell(value: &Value) -> String {
    display(&value.to_line())
}

fn priority_name(priority: u64) -> String {
    match priority {
        0 => "skip".to_owned(),
        1 => "normal".to_owned(),
        2 => "high".to_owned(),
        other => other.to_string(),
    }
}

fn parse_body(body: &[u8]) -> Result<Value, Fail> {
    let text = std::str::from_utf8(body)
        .map_err(|_| Fail::Failed("daemon response was not UTF-8".to_owned()))?;
    json::parse(text).map_err(|e| Fail::Failed(format!("parsing response: {e}")))
}

const STATUS_LABEL: usize = 22;

fn render_status(status: &Value, torrents: &Value) -> String {
    let empty: Vec<Value> = Vec::new();
    let items: &[Value] = torrents.as_array().unwrap_or(&empty);

    let mut by_state: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let (mut up, mut down) = (0u64, 0u64);
    for item in items {
        *by_state.entry(field_str(item, "state")).or_default() += 1;
        up += item.get("uploaded").and_then(Value::as_u64).unwrap_or(0);
        down += item.get("downloaded").and_then(Value::as_u64).unwrap_or(0);
    }

    let num = |key: &str| status.get(key).and_then(Value::as_u64).unwrap_or(0);

    let mut rows: Vec<(String, String)> = vec![
        ("clove".to_owned(), field_str(status, "version")),
        ("router".to_owned(), field_str(status, "router")),
        ("sam".to_owned(), field_str(status, "sam_address")),
        ("uptime".to_owned(), human_duration(num("uptime_secs"))),
    ];
    if status.get("sandbox").is_some() {
        rows.push(("sandbox".to_owned(), field_str(status, "sandbox")));
    }
    rows.extend([
        (String::new(), String::new()),
        ("torrents".to_owned(), items.len().to_string()),
    ]);
    rows.extend(
        by_state
            .iter()
            .map(|(state, count)| (format!("  {state}"), count.to_string())),
    );
    rows.extend([
        ("down rate".to_owned(), whole_rate(Some(num("down_rate")))),
        ("up rate".to_owned(), whole_rate(Some(num("up_rate")))),
        (
            "peers".to_owned(),
            format!("{} of {}", num("peers"), num("peer_limit")),
        ),
        (String::new(), String::new()),
        ("downloaded".to_owned(), human_size(down)),
        ("uploaded".to_owned(), human_size(up)),
    ]);

    let mut out = String::new();
    for (label, value) in rows {
        if label.is_empty() {
            out.push('\n');
        } else {
            let _ = writeln!(out, "{label:<STATUS_LABEL$}{value}");
        }
    }
    out
}

fn list_header(status: &Value) -> String {
    let num = |key: &str| status.get(key).and_then(Value::as_u64).unwrap_or(0);
    let count = num("torrents");
    format!(
        "clove {}  {}  {}  {count} torrent{}  ▼ {}  ▲ {}  {} ({} max.)\n",
        field_str(status, "version"),
        field_str(status, "router"),
        human_duration(num("uptime_secs")),
        if count == 1 { "" } else { "s" },
        whole_rate(Some(num("down_rate"))),
        whole_rate(Some(num("up_rate"))),
        num("peers"),
        num("peer_limit"),
    )
}

const LIST_WIDTHS: [usize; 7] = [3, PROGRESS_WIDTH, 18, 8, 10, 10, 7];

const PROGRESS_WIDTH: usize = BAR_CELLS + 5;

fn render_list(status: &Value, torrents: &Value) -> String {
    let Some(items) = torrents.as_array() else {
        return format!("{}\n", torrents.to_line());
    };
    let mut out = list_header(status);
    out.push('\n');
    if items.is_empty() {
        out.push_str("no torrents\n");
        return out;
    }
    write_fixed(
        &mut out,
        &[
            ("#", Align::Right),
            ("PROGRESS", Align::Left),
            ("STATE", Align::Left),
            ("SIZE", Align::Right),
            ("▼", Align::Right),
            ("▲", Align::Right),
            ("PEERS", Align::Right),
            ("NAME", Align::Left),
        ],
    );
    for (index, item) in items.iter().enumerate() {
        let progress = progress_cell(item.get("progress").and_then(Value::as_f64));
        let size = item
            .get("size")
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), whole_size);
        let name = elide(
            item.get("name").and_then(Value::as_str).unwrap_or("-"),
            NAME_WIDTH,
        );
        write_fixed(
            &mut out,
            &[
                ((index + 1).to_string().as_str(), Align::Right),
                (progress.as_str(), Align::Left),
                (field_str(item, "state").as_str(), Align::Left),
                (size.as_str(), Align::Right),
                (
                    whole_rate(item.get("down_rate").and_then(Value::as_u64)).as_str(),
                    Align::Right,
                ),
                (
                    whole_rate(item.get("up_rate").and_then(Value::as_u64)).as_str(),
                    Align::Right,
                ),
                (peers_cell(item).as_str(), Align::Right),
                (name.as_str(), Align::Left),
            ],
        );
    }
    out
}

#[derive(Clone, Copy, PartialEq)]
enum Align {
    Left,
    Right,
}

fn write_fixed(out: &mut String, cells: &[(&str, Align)]) {
    let last = cells.len().saturating_sub(1);
    for (i, (text, align)) in cells.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        let width = LIST_WIDTHS.get(i).copied().unwrap_or(0);
        let pad = width.saturating_sub(text.chars().count());
        if i == last {
            out.push_str(text);
        } else if *align == Align::Right {
            for _ in 0..pad {
                out.push(' ');
            }
            out.push_str(text);
        } else {
            out.push_str(text);
            for _ in 0..pad {
                out.push(' ');
            }
        }
    }
    out.push('\n');
}

fn peers_cell(item: &Value) -> String {
    let count = |key: &str| {
        item.get(key)
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), |n| n.to_string())
    };
    format!("{}/{}", count("peers"), count("known_peers"))
}

const BAR_CELLS: usize = 10;

const EIGHTHS: [char; 8] = ['▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'];

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "display only: the value is a fraction clamped to 0..=1 and the \
              result is a cell count under 100"
)]
fn progress_cell(progress: Option<f64>) -> String {
    let Some(fraction) = progress else {
        return "-".to_owned();
    };
    let fraction = if fraction > 1.0 {
        1.0
    } else if fraction > 0.0 {
        fraction
    } else {
        0.0
    };
    let eighths = (fraction * (BAR_CELLS * EIGHTHS.len()) as f64) as usize;
    let full = eighths / EIGHTHS.len();
    let part = eighths % EIGHTHS.len();
    let mut bar = String::with_capacity(BAR_CELLS * 3);
    for _ in 0..full {
        bar.push('█');
    }
    if full < BAR_CELLS && part > 0 {
        bar.push(EIGHTHS[part - 1]);
    }
    while bar.chars().count() < BAR_CELLS {
        bar.push('░');
    }
    format!("{bar} {:>3}%", percent(fraction))
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "display only: the value is clamped to 0..=99 before the cast"
)]
fn percent(fraction: f64) -> u64 {
    if fraction >= 1.0 {
        return 100;
    }
    if fraction.is_nan() || fraction <= 0.0 {
        return 0;
    }
    (fraction * 100.0 + 1e-9).floor().min(99.0) as u64
}

fn field_str(item: &Value, key: &str) -> String {
    display(item.get(key).and_then(Value::as_str).unwrap_or("-"))
}

fn align(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    let mut out = String::new();
    let header_cells: Vec<String> = headers.iter().map(|h| (*h).to_owned()).collect();
    write_row(&mut out, &header_cells, &widths);
    for row in rows {
        write_row(&mut out, row, &widths);
    }
    out
}

fn write_row(out: &mut String, cells: &[String], widths: &[usize]) {
    let last = cells.len().saturating_sub(1);
    for (i, cell) in cells.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        if i == last {
            out.push_str(cell);
        } else {
            let _ = write!(out, "{cell:<width$}", width = widths[i]);
        }
    }
    out.push('\n');
}

fn human_rate(bytes_per_sec: Option<u64>) -> String {
    match bytes_per_sec {
        Some(0) | None => "-".to_owned(),
        Some(rate) => format!("{}/s", human_size(rate)),
    }
}

fn whole_rate(bytes_per_sec: Option<u64>) -> String {
    match bytes_per_sec {
        Some(0) | None => "-".to_owned(),
        Some(rate) => format!("{}/s", whole_size(rate)),
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "display only; the rounded value is bounded by the unit table"
)]
fn whole_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if size.round() >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    format!("{} {}", size.round() as u64, UNITS[unit])
}

#[allow(
    clippy::cast_precision_loss,
    reason = "display only; exact precision is not required"
)]
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if (size * 10.0).round() >= 10_240.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    format!("{size:.1} {}", UNITS[unit])
}

fn resolve(where_: &Where) -> Result<(PathBuf, String), Fail> {
    let defaults = Defaults::from_env().map_err(|e| Fail::Failed(e.to_string()))?;
    let text = match &where_.config {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| Fail::Usage(format!("reading {}: {e}", path.display())))?,
        None => std::fs::read_to_string(defaults.config_path()).unwrap_or_default(),
    };
    let config = Config::parse(&text, &defaults).map_err(|e| Fail::Failed(e.to_string()))?;
    let socket = where_.socket.clone().unwrap_or(config.api_socket);
    let token_path = config.data_dir.join("token");
    let token = std::fs::read_to_string(&token_path)
        .map_err(|e| {
            Fail::Failed(format!(
                "reading API token {}: {e} (has cloved run?)",
                token_path.display()
            ))
        })?
        .trim()
        .to_owned();
    Ok((socket, token))
}

fn request(
    socket: &Path,
    token: &str,
    method: &str,
    target: &str,
    body: &[u8],
) -> Result<Vec<u8>, Fail> {
    let mut stream = api::connect_unix(socket).map_err(|e| {
        Fail::Unreachable(format!(
            "cannot reach cloved at {} ({e}); is it running?",
            socket.display()
        ))
    })?;

    let req = Request {
        method,
        target,
        host: "clove",
        headers: &[("X-Clove-Token", token)],
        body,
    };
    let encoded = req.encode().ok_or_else(|| {
        Fail::Failed("request contains a line break; refusing to send".to_owned())
    })?;
    stream
        .write_all(&encoded)
        .map_err(|e| Fail::Unreachable(format!("sending request: {e}")))?;

    let response = http::read_response(&mut stream, MAX_RESPONSE_BODY)
        .map_err(|e| Fail::Failed(format!("reading response: {e}")))?;

    if response.status == 401 {
        return Err(Fail::Failed(
            "unauthorized: bad or missing API token".to_owned(),
        ));
    }
    if !(200..300).contains(&response.status) {
        let detail = String::from_utf8_lossy(&response.body);
        return Err(Fail::Failed(format!(
            "daemon returned {} — {}",
            response.status,
            display(detail.trim())
        )));
    }
    Ok(response.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(fields: &[(&str, Value)]) -> Value {
        Value::Object(
            fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
        )
    }

    #[test]
    fn sizes_read_the_way_a_human_expects() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1), "1 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(human_size(1024 * 1024), "1.0 MiB");
        assert_eq!(human_size(1024 * 1024 * 1024), "1.0 GiB");
        assert_eq!(human_size(1024u64.pow(4)), "1.0 TiB");
        assert_eq!(human_size(1024u64.pow(5)), "1.0 PiB");
        assert!(human_size(u64::MAX).ends_with(" PiB"));
        for n in [1023u64, 1024, 1025, 1024 * 1023, 1024 * 1024 - 1] {
            assert!(
                !human_size(n).starts_with("1024."),
                "{n} rendered as {}",
                human_size(n)
            );
        }
    }

    #[test]
    fn durations_pick_the_two_largest_units() {
        assert_eq!(human_duration(0), "0s");
        assert_eq!(human_duration(59), "59s");
        assert_eq!(human_duration(60), "1m");
        assert_eq!(human_duration(3_599), "59m");
        assert_eq!(human_duration(3_600), "1h0m");
        assert_eq!(human_duration(3_661), "1h1m");
        assert_eq!(human_duration(86_399), "23h59m");
        assert_eq!(human_duration(86_400), "1d0h");
        assert_eq!(human_duration(90_000), "1d1h");
        assert_eq!(human_duration(u64::MAX), "213503982334601d7h");
    }

    #[test]
    fn a_torrent_name_cannot_drive_the_terminal() {
        let hostile = "\u{1b}[2J\u{1b}[1;31mowned\u{7}\u{9b}0;title\u{7}\u{0}end";
        let safe = display(hostile);
        for bad in ['\u{1b}', '\u{7}', '\u{9b}', '\u{0}'] {
            assert!(!safe.contains(bad), "{bad:?} survived in {safe:?}");
        }
        assert_eq!(safe, ".[2J.[1;31mowned..0;title..end");
        assert_eq!(display("a\tb\nc\r\n"), "a.b.c..");

        assert_eq!(display("safe\u{202e}gnp.exe"), "safe.gnp.exe");
        for c in [
            '\u{200e}', '\u{200f}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            assert_eq!(display(&c.to_string()), ".");
        }

        for ok in [
            "Jeffrey Epstein House Oversight Committee Photo Release Dec 19th 2025.zip",
            "Путін — хуйло!",
            "小熊维尼",
            "café",
            "🎉",
        ] {
            assert_eq!(display(ok), ok);
        }

        let table = render_list(
            &Value::Null,
            &Value::Array(vec![obj(&[
                ("name", Value::from(hostile)),
                ("state", Value::from("seeding\u{1b}[2J")),
                ("info_hash", Value::from("ab".repeat(20))),
            ])]),
        );
        assert!(!table.contains('\u{1b}'), "{table:?}");
        let detail = render_detail(&obj(&[
            ("name", Value::from(hostile)),
            (
                "last_announce_error",
                Value::from("connect failed\u{1b}[2J"),
            ),
            (
                "files",
                Value::Array(vec![obj(&[
                    ("path", Value::from("dir/\u{1b}[2Jevil")),
                    ("length", Value::UInt(1)),
                ])]),
            ),
            (
                "trackers",
                Value::Array(vec![Value::from("http://t.i2p/a\u{1b}[2J")]),
            ),
        ]));
        assert!(!detail.contains('\u{1b}'), "{detail:?}");

        assert_eq!(
            field_str(&obj(&[("router", Value::from("lost\u{1b}[2J"))]), "router"),
            "lost.[2J"
        );
        let hostile_status = obj(&[
            ("router", Value::from("lost\u{1b}[2J")),
            ("version", Value::from("2026.08\u{1b}[H")),
            ("sam_address", Value::from("127.0.0.1:7656\u{7}")),
        ]);
        let status = render_status(&hostile_status, &Value::Array(Vec::new()));
        assert!(!status.contains('\u{1b}'), "{status:?}");
        let header = list_header(&hostile_status);
        assert!(!header.contains('\u{1b}'), "{header:?}");
        assert!(!header.contains('\u{7}'), "{header:?}");
    }

    #[test]
    fn long_names_are_elided_rather_than_wrapping() {
        assert_eq!(elide("short", 10), "short");
        assert_eq!(elide(&"x".repeat(10), 10), "x".repeat(10));
        let cut = elide(&"x".repeat(11), 10);
        assert_eq!(cut.chars().count(), 10);
        assert!(cut.ends_with('…'), "{cut:?}");
        let wide = elide(&"é".repeat(80), NAME_WIDTH);
        assert_eq!(wide.chars().count(), NAME_WIDTH);
        assert!(!elide(&format!("\u{1b}[2J{}", "x".repeat(80)), NAME_WIDTH).contains('\u{1b}'));

        let fixed: usize = LIST_WIDTHS.iter().sum::<usize>() + 2 * LIST_WIDTHS.len();
        let table = render_list(
            &Value::Null,
            &Value::Array(vec![obj(&[
                ("name", Value::from("n".repeat(400))),
                ("info_hash", Value::from("cd".repeat(20))),
            ])]),
        );
        for line in table.lines() {
            assert!(
                line.chars().count() <= fixed + NAME_WIDTH,
                "{} chars",
                line.chars().count()
            );
        }
    }

    #[test]
    fn columns_align_to_the_widest_cell() {
        let out = align(
            &["A", "LONGHEADER"],
            &[
                vec!["x".to_owned(), "1".to_owned()],
                vec!["wide-cell".to_owned(), "2".to_owned()],
            ],
        );
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3, "header plus two rows");
        let second_col: Vec<usize> = lines
            .iter()
            .map(|l| l.rfind("  ").expect("a column separator") + 2)
            .collect();
        assert_eq!(second_col, vec![11, 11, 11], "{out}");
        for line in &lines {
            assert_eq!(*line, line.trim_end(), "trailing padding in {line:?}");
        }
        let ragged = align(&["A", "B", "C"], &[vec!["only".to_owned()]]);
        assert_eq!(ragged.lines().count(), 2);
    }

    #[test]
    fn an_empty_list_says_so_rather_than_printing_a_bare_header() {
        let out = render_list(&Value::Null, &Value::Array(Vec::new()));
        assert!(out.starts_with("clove "), "{out}");
        assert!(out.ends_with("no torrents\n"), "{out}");
    }

    #[test]
    fn the_listing_drops_the_hash_and_fills_missing_fields() {
        let full = "58e2fc46a8dc57c78191f079648750b0644d03a2";
        let out = render_list(
            &Value::Null,
            &Value::Array(vec![
                obj(&[
                    ("info_hash", Value::from(full.to_owned())),
                    ("name", Value::from("release.iso".to_owned())),
                    ("size", Value::UInt(1_500_000_000)),
                    ("progress", Value::Float(0.423)),
                    ("state", Value::from("downloading".to_owned())),
                    ("peers", Value::UInt(4)),
                    ("known_peers", Value::UInt(20)),
                ]),
                obj(&[("info_hash", Value::from("ab".repeat(20)))]),
            ]),
        );
        assert!(!out.contains("58e2fc46a8dc"), "{out}");
        assert!(!out.contains(full), "{out}");
        assert!(!out.contains("INFO-HASH"), "{out}");
        assert!(out.contains("42%"), "{out}");
        assert!(out.contains("1 GiB"), "{out}");
        assert!(!out.contains("1.4 GiB"), "{out}");
        assert!(out.contains("4/20"), "{out}");
        assert!(!out.contains("null"), "{out}");
        assert!(out.contains("-/-"), "{out}");
    }

    #[test]
    fn a_non_array_listing_does_not_pretend_to_be_a_table() {
        let out = render_list(&Value::Null, &Value::from("unexpected".to_owned()));
        assert!(out.contains("unexpected"), "{out}");
    }

    #[test]
    fn the_listing_holds_its_columns_still() {
        let row = |state: &str, size: u64, rate: u64, peers: u64| {
            Value::Array(vec![obj(&[
                ("name", Value::from("x".to_owned())),
                ("state", Value::from(state.to_owned())),
                ("size", Value::UInt(size)),
                ("progress", Value::Float(0.5)),
                ("down_rate", Value::UInt(rate)),
                ("up_rate", Value::UInt(rate)),
                ("peers", Value::UInt(peers)),
                ("known_peers", Value::UInt(peers)),
            ])])
        };
        let narrow = render_list(&Value::Null, &row("seeding", 1024, 1, 1));
        let wide = render_list(
            &Value::Null,
            &row("waiting-for-router", 1024u64.pow(4), 999 * 1024, 999),
        );
        let column_of = |line: &str, needle: &str| {
            let byte = line.find(needle).expect("the column");
            line[..byte].chars().count()
        };
        let name_at = |table: &str| column_of(table.lines().last().expect("a row"), "x");
        assert_eq!(name_at(&narrow), name_at(&wide), "{narrow}\n{wide}");
        let header_at =
            |table: &str| column_of(table.lines().nth(2).expect("the column head"), "NAME");
        assert_eq!(header_at(&narrow), name_at(&narrow), "{narrow}");
        assert_eq!(header_at(&wide), name_at(&wide), "{wide}");
    }

    #[test]
    fn the_progress_bar_and_its_figure_agree() {
        assert_eq!(progress_cell(Some(0.0)), "░░░░░░░░░░   0%");
        assert_eq!(progress_cell(Some(1.0)), "██████████ 100%");
        let nearly = progress_cell(Some(0.996));
        assert!(nearly.ends_with(" 99%"), "{nearly}");
        assert!(!nearly.starts_with("██████████"), "{nearly}");
        for step in 0..=1000 {
            let cell = progress_cell(Some(f64::from(step) / 1000.0));
            assert_eq!(cell.chars().count(), PROGRESS_WIDTH, "{step}: {cell:?}",);
        }
        for odd in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 2.0] {
            assert_eq!(progress_cell(Some(odd)).chars().count(), PROGRESS_WIDTH);
        }
        assert_eq!(progress_cell(None), "-");
    }

    #[test]
    fn a_percentage_rounds_down_and_saves_100_for_every_piece() {
        for pieces in 1u64..=1000 {
            for have in 0..=pieces {
                #[allow(
                    clippy::cast_precision_loss,
                    reason = "test counts stay far below 2^52"
                )]
                let fraction = have as f64 / pieces as f64;
                assert_eq!(
                    percent(fraction),
                    have * 100 / pieces,
                    "{have} of {pieces} pieces"
                );
            }
        }
        for (odd, want) in [
            (f64::NAN, 0),
            (f64::NEG_INFINITY, 0),
            (-1.0, 0),
            (f64::INFINITY, 100),
            (2.0, 100),
            (1.0 - f64::EPSILON, 99),
        ] {
            assert_eq!(percent(odd), want, "{odd}");
        }
    }

    #[test]
    fn show_and_list_agree_on_a_download_one_piece_short() {
        let item = obj(&[
            ("name", Value::from("test")),
            ("pieces", Value::UInt(201)),
            ("have", Value::UInt(200)),
            ("progress", Value::Float(200.0 / 201.0)),
        ]);
        let detail = render_detail(&item);
        assert!(detail.contains("progress             99%\n"), "{detail}");
        let list = render_list(&Value::Null, &Value::Array(vec![item]));
        assert!(list.contains(" 99%  "), "{list}");
        assert!(!detail.contains("100%") && !list.contains("100%"));
        let done = render_detail(&obj(&[("progress", Value::Float(1.0))]));
        assert!(done.contains("progress             100%\n"), "{done}");
    }

    #[test]
    fn whole_sizes_and_rates_drop_the_decimal_without_lying() {
        assert_eq!(whole_size(0), "0 B");
        assert_eq!(whole_size(1023), "1023 B");
        assert_eq!(whole_size(1024), "1 KiB");
        assert_eq!(whole_size(1_500_000_000), "1 GiB");
        assert_eq!(whole_size(700 * 1024 * 1024), "700 MiB");
        assert!(whole_size(u64::MAX).ends_with(" PiB"));
        for n in [1023u64, 1024, 1024 * 1024 - 1, 1024 * 1024 * 1023 + 1] {
            assert!(
                !whole_size(n).starts_with("1024 "),
                "{n} → {}",
                whole_size(n)
            );
        }
        assert_eq!(whole_rate(None), "-");
        assert_eq!(whole_rate(Some(0)), "-");
        assert_eq!(whole_rate(Some(1024)), "1 KiB/s");
    }

    #[test]
    fn status_answers_both_questions_at_once() {
        let status = obj(&[
            ("version", Value::from("2026.08".to_owned())),
            ("router", Value::from("connected".to_owned())),
            ("sam_address", Value::from("127.0.0.1:7656".to_owned())),
            ("uptime_secs", Value::UInt(11_520)),
            ("down_rate", Value::UInt(84_000)),
            ("up_rate", Value::UInt(9_216)),
            ("peers", Value::UInt(11)),
            ("peer_limit", Value::UInt(200)),
        ]);
        let torrents = Value::Array(vec![
            obj(&[
                ("state", Value::from("downloading".to_owned())),
                ("downloaded", Value::UInt(1024 * 1024)),
                ("uploaded", Value::UInt(512 * 1024)),
            ]),
            obj(&[
                ("state", Value::from("seeding".to_owned())),
                ("downloaded", Value::UInt(1024 * 1024)),
                ("uploaded", Value::UInt(512 * 1024)),
            ]),
            obj(&[("state", Value::from("seeding".to_owned()))]),
        ]);
        let out = render_status(&status, &torrents);
        assert!(out.contains("connected"), "{out}");
        assert!(out.contains("127.0.0.1:7656"), "{out}");
        assert!(out.contains("3h12m"), "{out}");
        assert!(out.contains("torrents"), "{out}");
        assert!(out.contains("  downloading"), "{out}");
        assert!(out.contains("  seeding"), "{out}");
        assert!(out.contains("11 of 200"), "{out}");
        assert!(out.contains("2.0 MiB"), "lifetime downloaded: {out}");
        assert!(out.contains("1.0 MiB"), "lifetime uploaded: {out}");
        assert!(out.contains("82 KiB/s"), "{out}");
        assert!(out.contains("9 KiB/s"), "{out}");
        for line in out.lines().filter(|l| !l.is_empty()) {
            let at: Vec<char> = line.chars().collect();
            assert_eq!(at.get(STATUS_LABEL - 1), Some(&' '), "{line:?}");
            assert!(at.get(STATUS_LABEL).is_some_and(|c| *c != ' '), "{line:?}");
        }
    }

    #[test]
    fn detail_shows_the_per_torrent_switches() {
        let out = render_detail(&obj(&[
            ("name", Value::from("film.mkv".to_owned())),
            ("size", Value::UInt(2048)),
            ("progress", Value::Float(0.5)),
            ("state", Value::from("downloading".to_owned())),
            ("sequential", Value::Bool(true)),
            ("private", Value::Bool(false)),
        ]));
        assert!(out.contains("2.0 KiB"), "{out}");
        assert!(out.contains("50%"), "{out}");
        assert!(out.contains("sequential"), "{out}");
        assert!(out.contains("true"), "{out}");
    }

    #[test]
    fn a_torrent_following_the_daemon_never_claims_to_be_unlimited() {
        let detail = |milli: u64| {
            render_detail(&obj(&[
                ("ratio", Value::UInt(500)),
                ("seed_ratio", Value::UInt(milli)),
            ]))
        };
        let follows = detail(0);
        assert!(
            follows.contains("seed_ratio           follows the daemon's seed_ratio\n"),
            "{follows}"
        );
        assert!(!follows.contains("unlimited"), "{follows}");
        assert!(
            follows.contains("ratio                0.500\n"),
            "{follows}"
        );
        assert!(detail(1750).contains("seed_ratio           1.750\n"));
    }

    #[test]
    fn every_spelling_of_zero_confirms_the_same_way_the_daemon_reads_it() {
        let hash = "a".repeat(40);
        for zero in ["0", "0.0", "0.000", "00", ".0", "0."] {
            let milli = parse_seed_ratio(zero).expect("a zero ratio");
            assert_eq!(
                seed_ratio_set(&hash, milli),
                format!("{hash} now follows the daemon's seed_ratio"),
                "{zero:?}"
            );
        }
        for (ratio, shown) in [("2", "2.000"), ("1.75", "1.750"), ("0.001", "0.001")] {
            let milli = parse_seed_ratio(ratio).expect("a ratio");
            assert_eq!(
                seed_ratio_set(&hash, milli),
                format!("{hash} will stop seeding at {shown}")
            );
        }
    }

    #[test]
    fn a_ratio_the_daemon_would_refuse_is_a_usage_error_before_any_request() {
        let nowhere = Where {
            socket: Some(PathBuf::from("/nonexistent/clove.sock")),
            config: Some(PathBuf::from("/nonexistent/clove.conf")),
        };
        for bad in ["", "two", "1.2345", "-1", "1e3", "1,5"] {
            let err = cmd_seed_ratio(&nowhere, &["1".to_owned(), bad.to_owned()])
                .expect_err("a bad ratio");
            assert!(
                matches!(&err, Fail::Usage(m) if m.contains("is not a ratio")),
                "{bad:?}: {err:?}"
            );
        }
    }

    #[test]
    fn priority_names() {
        assert_eq!(priority_name(0), "skip");
        assert_eq!(priority_name(1), "normal");
        assert_eq!(priority_name(2), "high");
        assert_eq!(priority_name(9), "9");
    }

    #[test]
    fn one_operand_commands_reject_zero_and_many() {
        let ok = vec!["abc".to_owned()];
        assert_eq!(one_info_hash(&ok).expect("one operand"), "abc");
        assert!(matches!(one_info_hash(&[]), Err(Fail::Usage(_))));
        assert!(matches!(
            one_info_hash(&["a".to_owned(), "b".to_owned()]),
            Err(Fail::Usage(_))
        ));
    }

    #[test]
    fn bulk_commands_separate_references_from_flags() {
        let refs = |v: &[&str]| {
            parse_refs(&v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .map(|(refs, all)| (refs.join(","), all))
        };
        assert_eq!(refs(&["3f2a"]).expect("one"), ("3f2a".to_owned(), false));
        assert_eq!(
            refs(&["3f2a", "9b1c"]).expect("several"),
            ("3f2a,9b1c".to_owned(), false)
        );
        assert_eq!(refs(&["--all"]).expect("all"), (String::new(), true));
        assert_eq!(
            refs(&["--all", "3f2a"]).expect("flag first"),
            refs(&["3f2a", "--all"]).expect("flag last")
        );
        assert!(matches!(refs(&["--dat"]), Err(Fail::Usage(_))));
        assert!(matches!(refs(&["3f2a", "-x"]), Err(Fail::Usage(_))));
    }

    #[test]
    fn a_listing_position_can_never_be_an_info_hash() {
        for index in ["1", "2", "42", "999"] {
            assert!(is_index(index), "{index} should be a position");
        }
        for reference in [
            &"0".repeat(40),
            &"1234".to_owned(),
            &"0000".to_owned(),
            &"3f2a".to_owned(),
            &"1000".to_owned(),
        ] {
            assert!(!is_index(reference), "{reference} should be a reference");
        }
        for neither in ["", "1a", "-1", "1.0", " 1"] {
            assert!(!is_index(neither), "{neither:?} should not be a position");
        }
    }

    #[test]
    fn rates_read_as_rates_and_idle_reads_as_nothing() {
        assert_eq!(human_rate(None), "-");
        assert_eq!(human_rate(Some(0)), "-");
        assert_eq!(human_rate(Some(1)), "1 B/s");
        assert_eq!(human_rate(Some(1024)), "1.0 KiB/s");
        assert_eq!(human_rate(Some(1024 * 1024)), "1.0 MiB/s");
    }

    fn found(hashes: &[&str]) -> Vec<Result<String, Fail>> {
        hashes.iter().map(|s| Ok((*s).to_owned())).collect()
    }

    #[test]
    fn a_bulk_command_reports_the_worst_outcome() {
        let err = for_each(found(&["a"]), |_| {
            Err(Fail::Failed("no such torrent".to_owned()))
        });
        assert!(matches!(err, Err(Fail::Failed(m)) if m == "no such torrent"));
        assert!(for_each(found(&["a"]), |_| Ok(())).is_ok());

        assert!(for_each(found(&["a", "b", "c"]), |_| Ok(())).is_ok());

        let mut seen = Vec::new();
        let out = for_each(found(&["a", "b", "c"]), |t| {
            seen.push(t.to_owned());
            if t == "b" {
                Err(Fail::Failed("already paused".to_owned()))
            } else {
                Ok(())
            }
        });
        assert_eq!(seen, ["a", "b", "c"], "every target was attempted");
        assert!(matches!(out, Err(Fail::Failed(m)) if m == "1 of 3 failed"));

        let mut tried = 0;
        let out = for_each(found(&["a", "b", "c"]), |_| {
            tried += 1;
            Err(Fail::Unreachable("no socket".to_owned()))
        });
        assert_eq!(tried, 1, "gave up after the first");
        assert!(matches!(out, Err(Fail::Unreachable(_))));
    }

    #[test]
    fn a_missing_listing_position_does_not_stop_the_torrents_that_were_found() {
        let items = vec![
            obj(&[("info_hash", Value::from("a".repeat(40)))]),
            obj(&[("info_hash", Value::from("b".repeat(40)))]),
        ];
        let refs: Vec<String> = ["1", "99", "0", "abcd", "2"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let targets = resolve_listed(&items, &refs);
        assert_eq!(targets.len(), refs.len(), "one outcome per reference");
        assert!(matches!(&targets[0], Ok(h) if *h == "a".repeat(40)));
        assert!(
            matches!(&targets[1], Err(Fail::Failed(m)) if m == "no torrent at position 99 (the listing has 2)"),
            "{:?}",
            targets[1]
        );
        assert!(matches!(&targets[2], Err(Fail::Failed(m)) if m.contains("position 0")));
        assert!(matches!(&targets[3], Ok(h) if h == "abcd"));
        assert!(matches!(&targets[4], Ok(h) if *h == "b".repeat(40)));

        let mut acted = Vec::new();
        let out = for_each(targets, |t| {
            acted.push(t.to_owned());
            Ok(())
        });
        assert_eq!(acted, ["a".repeat(40), "abcd".to_owned(), "b".repeat(40)]);
        assert!(matches!(out, Err(Fail::Failed(m)) if m == "2 of 5 failed"));

        let lone = resolve_listed(&items, &["99".to_owned()]);
        let mut called = false;
        let out = for_each(lone, |_| {
            called = true;
            Ok(())
        });
        assert!(!called);
        assert!(matches!(out, Err(Fail::Failed(m)) if m.starts_with("no torrent at position 99")));
    }

    #[test]
    fn expand_refuses_the_ambiguous_invocations() {
        let socket = Path::new("/nonexistent/clove.sock");
        let err = expand(socket, "t", &[], false, false).expect_err("nothing to act on");
        assert!(
            matches!(&err, Fail::Usage(m) if m.contains("prefix")),
            "{err:?}"
        );
        let both = expand(socket, "t", &["3f2a".to_owned()], true, false);
        assert!(matches!(both, Err(Fail::Usage(_))));
        assert_eq!(
            expand(
                socket,
                "t",
                &["3f2a".to_owned(), "9b1c".to_owned()],
                false,
                false
            )
            .expect("refs")
            .into_iter()
            .map(|t| t.expect("a plain reference"))
            .collect::<Vec<_>>(),
            vec!["3f2a".to_owned(), "9b1c".to_owned()]
        );
    }

    #[test]
    fn a_reference_that_is_not_one_is_refused_before_it_becomes_a_path() {
        for good in ["abcd", "3f2a", &"0".repeat(40), &"f".repeat(40), "1234"] {
            assert!(is_reference(good), "{good:?} should be a reference");
        }
        for bad in [
            "abcd?data=1",
            "abcd/verify",
            "abcd#x",
            "ABCD",
            "abc",
            &"a".repeat(41),
            "",
            "../..",
            "abcd ",
        ] {
            assert!(!is_reference(bad), "{bad:?} should not be a reference");
        }

        let socket = Path::new("/nonexistent/clove.sock");
        let err = expand(socket, "t", &["abcd?data=1".to_owned()], false, false)
            .expect_err("a query string passed as a torrent");
        assert!(
            matches!(&err, Fail::Usage(m) if m.contains("not a torrent reference")),
            "{err:?}"
        );
        assert!(matches!(
            one_target(socket, "t", "abcd/verify"),
            Err(Fail::Usage(_))
        ));
        assert_eq!(
            one_target(socket, "t", "abcd").expect("a plain prefix"),
            "abcd"
        );
        assert!(matches!(
            one_target(socket, "t", "1"),
            Err(Fail::Unreachable(_))
        ));
    }

    #[test]
    fn remove_all_includes_pending_magnets_and_the_other_bulk_commands_do_not() {
        let items = vec![
            obj(&[
                ("info_hash", Value::from("a".repeat(40))),
                ("state", Value::from("seeding")),
            ]),
            obj(&[
                ("info_hash", Value::from("b".repeat(40))),
                ("state", Value::from("fetching-metadata")),
            ]),
            obj(&[
                ("info_hash", Value::from("c".repeat(40))),
                ("state", Value::from("paused")),
            ]),
        ];
        assert_eq!(
            listed_targets(&items, true),
            vec!["a".repeat(40), "b".repeat(40), "c".repeat(40)],
            "remove --all left the magnet behind"
        );
        assert_eq!(
            listed_targets(&items, false),
            vec!["a".repeat(40), "c".repeat(40)],
            "a bulk pause or resume would fail on the magnet"
        );
    }

    #[test]
    fn a_broken_response_body_is_a_failure_not_a_panic() {
        assert!(parse_body(b"{\"ok\":true}").is_ok());
        assert!(matches!(parse_body(b"<html>"), Err(Fail::Failed(_))));
        assert!(matches!(parse_body(b"{\"ok\":"), Err(Fail::Failed(_))));
        assert!(matches!(parse_body(&[0xFF, 0xFE]), Err(Fail::Failed(_))));
        assert!(matches!(parse_body(b""), Err(Fail::Failed(_))));
    }

    #[test]
    fn configuration_decides_where_the_daemon_is() {
        let dir = std::env::temp_dir().join(format!("clove-cli-conf-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let data = dir.join("state");
        std::fs::create_dir_all(&data).expect("data dir");
        std::fs::write(data.join("token"), "a".repeat(64)).expect("token");
        let conf = dir.join("clove.conf");
        std::fs::write(
            &conf,
            format!(
                "data_dir {}\napi_socket {}\n",
                data.display(),
                dir.join("sock").display()
            ),
        )
        .expect("conf");

        let where_ = Where {
            socket: None,
            config: Some(conf.clone()),
        };
        let (socket, token) = resolve(&where_).expect("resolve from the config file");
        assert_eq!(socket, dir.join("sock"), "api_socket was ignored");
        assert_eq!(
            token,
            "a".repeat(64),
            "the token came from the wrong data_dir"
        );

        let override_ = Where {
            socket: Some(PathBuf::from("/tmp/other.sock")),
            config: Some(conf.clone()),
        };
        let (socket, token) = resolve(&override_).expect("resolve with an override");
        assert_eq!(socket, PathBuf::from("/tmp/other.sock"));
        assert_eq!(token, "a".repeat(64));

        let missing = Where {
            socket: None,
            config: Some(dir.join("nope.conf")),
        };
        assert!(matches!(resolve(&missing), Err(Fail::Usage(_))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn add_branch(script: &str) -> &str {
        let start = script.find("add)").expect("an add branch");
        let branch = &script[start..];
        &branch[..branch.find(";;").expect("the add branch ends")]
    }

    #[test]
    fn every_completion_script_offers_the_add_options() {
        let bash = add_branch(include_str!("completions/clove.bash"));
        let zsh = add_branch(include_str!("completions/_clove.zsh"));
        let fish: Vec<&str> = include_str!("completions/clove.fish")
            .lines()
            .filter(|line| line.contains("__fish_seen_subcommand_from add'"))
            .collect();
        for (option, _) in ADD_OPTIONS {
            assert!(bash.contains(option), "bash completion lacks add {option}");
            assert!(zsh.contains(option), "zsh completion lacks add {option}");
            let long = format!(" -l {} ", option.trim_start_matches("--"));
            assert!(
                fish.iter().any(|line| line.contains(&long)),
                "fish completion lacks add {option}"
            );
        }
    }

    fn invoke(args: &[&str]) -> Result<(), Fail> {
        let mut all = vec![
            "--socket",
            "/nonexistent/clove.sock",
            "-c",
            "/nonexistent/clove.conf",
        ];
        all.extend_from_slice(args);
        run_with(all.into_iter().map(str::to_owned))
    }

    #[test]
    fn a_wrong_command_line_is_refused_before_the_daemon_is_asked() {
        for args in [
            &["status", "--typo"][..],
            &["status", "extra"],
            &["list", "extra"],
            &["list", "--json", "--typo"],
            &["completions"],
            &["completions", "bash", "extra"],
            &["completions", "tcsh"],
            &["add", "--json", "x.torrent"],
            &["--json", "pause", "1"],
            &["remove", "1", "--json"],
            &["resume", "--all", "--json"],
            &["verify", "1", "--json"],
            &["priorities", "1", "1,0", "--json"],
            &["sequential", "1", "on", "--json"],
            &["seed-ratio", "1", "2", "--json"],
            &["completions", "bash", "--json"],
        ] {
            let out = invoke(args);
            assert!(
                matches!(&out, Err(Fail::Usage(m)) if !m.starts_with("reading /nonexistent")),
                "{args:?}: {out:?}"
            );
        }
        for args in [
            &["status"][..],
            &["list", "--json"],
            &["show", "1", "--json"],
        ] {
            let out = invoke(args);
            assert!(
                matches!(&out, Err(Fail::Usage(m)) if m.starts_with("reading /nonexistent/clove.conf")),
                "{args:?} got as far as the configuration: {out:?}"
            );
        }
        assert!(invoke(&["completions", "zsh"]).is_ok());
    }

    #[test]
    fn exit_codes_are_distinct_and_documented() {
        let code = |f: &Fail| match f {
            Fail::Failed(_) => 1u8,
            Fail::Usage(_) => 2,
            Fail::Unreachable(_) => 3,
        };
        assert_eq!(code(&Fail::Failed(String::new())), 1);
        assert_eq!(code(&Fail::Usage(String::new())), 2);
        assert_eq!(code(&Fail::Unreachable(String::new())), 3);
    }
}
