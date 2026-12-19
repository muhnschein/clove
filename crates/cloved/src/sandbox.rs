use std::path::Path;

pub(crate) struct Limits<'a> {
    pub(crate) paths: &'a [(&'a Path, Role)],
    pub(crate) connect_tcp: Option<u16>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Role {
    State,
}

pub(crate) struct Verdict {
    pub(crate) line: String,
    pub(crate) landlock: bool,
    pub(crate) seccomp: bool,
}

impl Verdict {
    pub(crate) fn is_complete(&self) -> bool {
        self.landlock && self.seccomp
    }
}

pub(crate) fn enter_post_init(limits: &Limits) -> Verdict {
    let (landlock, fs) = landlock_restrict(limits);
    let (seccomp, syscalls) = seccomp_restrict();
    Verdict {
        line: format!("{fs}; {syscalls}"),
        landlock,
        seccomp,
    }
}

#[cfg(not(target_os = "linux"))]
fn landlock_restrict(_limits: &Limits) -> (bool, String) {
    (false, "landlock unavailable (not Linux)".to_owned())
}

#[cfg(target_os = "linux")]
#[allow(clippy::needless_pass_by_value)]
fn landlock_restrict(limits: &Limits) -> (bool, String) {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus, Scope, path_beneath_rules,
    };

    const REQUIRED: ABI = ABI::V6;

    let restrict = || -> Result<RulesetStatus, landlock::RulesetError> {
        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(REQUIRED))?;
        if limits.connect_tcp.is_some() {
            ruleset = ruleset.handle_access(AccessNet::ConnectTcp)?;
        }
        ruleset = ruleset.scope(Scope::AbstractUnixSocket | Scope::Signal)?;
        ruleset = ruleset
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::ResolveUnix)?;

        let mut created = ruleset.create()?;
        for (path, role) in limits.paths {
            created = created.add_rules(path_beneath_rules([*path], role.rights()))?;
        }
        if let Some(port) = limits.connect_tcp {
            created = created.add_rule(NetPort::new(port, AccessNet::ConnectTcp))?;
        }
        Ok(created.restrict_self()?.ruleset)
    };

    match restrict() {
        Ok(RulesetStatus::FullyEnforced) => (
            true,
            "landlock enforced (unix-socket connects denied too)".to_owned(),
        ),
        Ok(RulesetStatus::PartiallyEnforced) => (
            true,
            "landlock enforced; unix-socket connects unrestricted (kernel below ABI 9)".to_owned(),
        ),
        Ok(RulesetStatus::NotEnforced) => (
            false,
            "landlock not applied (the kernel accepted the ruleset and enforced nothing)"
                .to_owned(),
        ),
        Err(e) => (false, why_landlock_is_unavailable(&e)),
    }
}

#[cfg(target_os = "linux")]
fn why_landlock_is_unavailable(e: &landlock::RulesetError) -> String {
    use landlock::{ABI, LandlockStatus, RestrictSelf};

    match RestrictSelf::default().no_new_privs(false).apply() {
        Ok(status) => match status.landlock {
            LandlockStatus::NotImplemented => "landlock unavailable: this kernel has no Landlock \
                 at all (CONFIG_SECURITY_LANDLOCK is off, or the kernel predates it) — clove \
                 expects it, see docs/SCOPE.md §0"
                .to_owned(),
            LandlockStatus::NotEnabled => "landlock unavailable: built into this kernel but not \
                 enabled — add it to the lsm= boot parameter or CONFIG_LSM"
                .to_owned(),
            LandlockStatus::Available { effective_abi, .. } => format!(
                "landlock unavailable: this kernel offers ABI {}, below the {} clove requires \
                 (Linux 6.12; see docs/SCOPE.md §0)",
                effective_abi as u32,
                ABI::V6 as u32
            ),
        },
        Err(probe) => format!("landlock unavailable: {e} (probing why also failed: {probe})"),
    }
}

impl Role {
    #[cfg(target_os = "linux")]
    fn rights(self) -> landlock::BitFlags<landlock::AccessFs> {
        use landlock::{AccessFs, make_bitflags};
        match self {
            Role::State => make_bitflags!(AccessFs::{
                ReadFile | WriteFile | ReadDir | MakeReg | MakeDir
                    | RemoveFile | RemoveDir | Truncate
            }),
        }
    }
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
use seccomp::restrict as seccomp_restrict;

#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
)))]
fn seccomp_restrict() -> (bool, String) {
    (
        false,
        "seccomp unavailable (unsupported platform)".to_owned(),
    )
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
mod seccomp {
    use std::collections::BTreeMap;

    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };

    const ALLOWED: &[libc::c_long] = &[
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_set_robust_list,
        libc::SYS_rseq,
        libc::SYS_gettid,
        libc::SYS_sched_getaffinity,
        libc::SYS_sched_yield,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_futex,
        libc::SYS_futex_waitv,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_mremap,
        libc::SYS_brk,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_tgkill,
        libc::SYS_restart_syscall,
        libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_openat,
        libc::SYS_close,
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_lseek,
        libc::SYS_fstat,
        libc::SYS_statx,
        libc::SYS_newfstatat,
        libc::SYS_fallocate,
        libc::SYS_ftruncate,
        libc::SYS_fsync,
        libc::SYS_getdents64,
        libc::SYS_fcntl,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept4,
        libc::SYS_getsockname,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_shutdown,
        libc::SYS_ppoll,
        libc::SYS_getpid,
        libc::SYS_geteuid,
        libc::SYS_getrandom,
    ];

    #[cfg(target_arch = "x86_64")]
    const ALLOWED_LEGACY: &[libc::c_long] = &[
        libc::SYS_open,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_poll,
        libc::SYS_mkdir,
        libc::SYS_rmdir,
        libc::SYS_unlink,
        libc::SYS_rename,
    ];

    #[cfg(not(target_arch = "x86_64"))]
    const ALLOWED_LEGACY: &[libc::c_long] = &[];

    const SOCK_TYPE_MASK: u64 = 0xf;

    fn masked(
        arg: u8,
        len: SeccompCmpArgLen,
        mask: u64,
        value: libc::c_int,
    ) -> Result<SeccompCondition, seccompiler::Error> {
        Ok(SeccompCondition::new(
            arg,
            len,
            SeccompCmpOp::MaskedEq(mask),
            value.try_into().unwrap_or(u64::MAX),
        )?)
    }

    #[allow(
        clippy::useless_conversion,
        reason = "a no-op where the request is already a c_ulong, a real \
                  conversion where it is a c_int; this is the spelling both \
                  libcs accept"
    )]
    fn fionbio() -> u64 {
        u64::try_from(libc::FIONBIO).unwrap_or(u64::MAX)
    }

    fn argument_restricted() -> Result<Vec<(libc::c_long, Vec<SeccompRule>)>, seccompiler::Error> {
        use SeccompCmpArgLen::{Dword, Qword};

        Ok(vec![
            (
                libc::SYS_socket,
                vec![SeccompRule::new(vec![
                    SeccompCondition::new(
                        0,
                        Dword,
                        SeccompCmpOp::Eq,
                        libc::AF_INET.try_into().unwrap_or(u64::MAX),
                    )?,
                    masked(1, Dword, SOCK_TYPE_MASK, libc::SOCK_STREAM)?,
                ])?],
            ),
            (
                libc::SYS_ioctl,
                vec![SeccompRule::new(vec![SeccompCondition::new(
                    1,
                    Qword,
                    SeccompCmpOp::Eq,
                    fionbio(),
                )?])?],
            ),
            (
                libc::SYS_mmap,
                vec![
                    SeccompRule::new(vec![masked(2, Dword, exec_mask(), 0)?])?,
                    SeccompRule::new(vec![masked(2, Dword, write_mask(), 0)?])?,
                ],
            ),
            (
                libc::SYS_mprotect,
                vec![SeccompRule::new(vec![masked(2, Dword, exec_mask(), 0)?])?],
            ),
            (
                libc::SYS_prctl,
                vec![SeccompRule::new(vec![SeccompCondition::new(
                    0,
                    Dword,
                    SeccompCmpOp::Eq,
                    libc::PR_SET_NAME.try_into().unwrap_or(u64::MAX),
                )?])?],
            ),
        ])
    }

    fn exec_mask() -> u64 {
        libc::PROT_EXEC.try_into().unwrap_or(u64::MAX)
    }

    fn write_mask() -> u64 {
        libc::PROT_WRITE.try_into().unwrap_or(u64::MAX)
    }

    fn build() -> Result<Vec<seccompiler::sock_filter>, seccompiler::Error> {
        let arch = TargetArch::try_from(std::env::consts::ARCH)?;
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        for &nr in ALLOWED.iter().chain(ALLOWED_LEGACY) {
            rules.insert(nr, Vec::new());
        }
        for (nr, conditional) in argument_restricted()? {
            debug_assert!(
                !rules.contains_key(&nr),
                "{nr} is in both ALLOWED and argument_restricted"
            );
            rules.insert(nr, conditional);
        }
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Errno(u32::try_from(libc::ENOSYS).unwrap_or(1)),
            SeccompAction::Allow,
            arch,
        )?;
        Ok(filter.try_into()?)
    }

    pub(super) fn restrict() -> (bool, String) {
        match build() {
            Ok(program) => match seccompiler::apply_filter_all_threads(&program) {
                Ok(()) => (true, "seccomp filter installed".to_owned()),
                Err(e) => (false, format!("seccomp filter not installed ({e})")),
            },
            Err(e) => (false, format!("seccomp filter not built ({e})")),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn the_narrowed_state_role_withholds_what_it_should() {
        use landlock::AccessFs;

        {
            let name = "state";
            let rights = Role::State.rights();
            assert!(
                !rights.contains(AccessFs::Execute),
                "{name} may execute files"
            );
            assert!(
                !rights.contains(AccessFs::MakeSym),
                "{name} may create symlinks"
            );
            assert!(!rights.contains(AccessFs::Refer), "{name} may refer out");
            for forbidden in [
                AccessFs::MakeChar,
                AccessFs::MakeBlock,
                AccessFs::MakeFifo,
                AccessFs::MakeSock,
                AccessFs::IoctlDev,
            ] {
                assert!(
                    !rights.contains(forbidden),
                    "{name} may {forbidden:?}, which no torrent needs"
                );
            }
            assert!(
                !rights.contains(AccessFs::ResolveUnix),
                "{name} may connect to unix sockets"
            );
        }

        let state = Role::State.rights();
        for needed in [
            AccessFs::ReadFile,
            AccessFs::WriteFile,
            AccessFs::ReadDir,
            AccessFs::MakeReg,
            AccessFs::MakeDir,
            AccessFs::RemoveFile,
            AccessFs::RemoveDir,
            AccessFs::Truncate,
        ] {
            assert!(state.contains(needed), "state cannot {needed:?}");
        }
    }

    #[test]
    fn restricts_the_filesystem_in_a_child() {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let out = std::process::Command::new(exe)
            .arg("--exact")
            .arg("sandbox::tests::child_under_landlock")
            .arg("--ignored")
            .arg("--nocapture")
            .env("CLOVE_SANDBOX_CHILD", "1")
            .output();
        let Ok(out) = out else { return };
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "child failed: {text}");
        if text.contains("SKIP") {
            eprintln!("neither landlock nor seccomp applied here; confinement not exercised");
            return;
        }
        assert!(text.contains("CONFINED"), "child did not confine: {text}");
    }

    #[test]
    #[ignore = "spawned by restricts_the_filesystem_in_a_child; confines this process"]
    fn child_under_landlock() {
        assert!(
            std::env::var_os("CLOVE_SANDBOX_CHILD").is_some(),
            "run via its parent test"
        );
        let dir = std::env::temp_dir().join(format!("clove-sandbox-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let outside = std::env::temp_dir().join(format!("clove-outside-{}", std::process::id()));
        std::fs::create_dir_all(&outside).expect("outside dir");

        let control = std::os::unix::net::UnixListener::bind(dir.join("api.sock"))
            .expect("bind the control socket during initialisation");
        control
            .set_nonblocking(true)
            .expect("a listener that can be polled without a client");

        let paths: &[(&Path, Role)] = &[(dir.as_path(), Role::State)];
        let verdict = enter_post_init(&Limits {
            paths,
            connect_tcp: None,
        });

        let (landlocked, seccomped) = (verdict.landlock, verdict.seccomp);
        if !landlocked && !seccomped {
            println!("SKIP {}", verdict.line);
            return;
        }
        if landlocked {
            std::fs::write(dir.join("inside"), b"ok")
                .expect("write inside the permitted directory");
            assert!(
                std::fs::write(outside.join("nope"), b"no").is_err(),
                "write outside the permitted directory succeeded"
            );
        }
        if seccomped {
            assert!(
                std::process::Command::new("/bin/true").status().is_err(),
                "exec succeeded under the filter"
            );
            let target = dir.join("blocks.bin");
            std::fs::write(&target, b"x").expect("a file to link to");
            assert!(
                std::fs::hard_link(&target, dir.join("hard")).is_err(),
                "linkat succeeded under the filter; the allowlist is not closed"
            );
            assert!(
                std::os::unix::fs::symlink(&target, dir.join("soft")).is_err(),
                "symlinkat succeeded under the filter"
            );
            assert!(
                std::os::unix::net::UnixDatagram::unbound().is_err(),
                "socket(AF_UNIX, SOCK_DGRAM) succeeded under the filter"
            );
            exercise_the_daemons_syscalls(&dir, &control);
        }
        println!("CONFINED {}", verdict.line);
    }

    #[allow(
        clippy::expect_used,
        reason = "a helper outside #[test], where the lint's test exemption does not reach; \
                  every expect here names the syscall group it is asserting, which is the \
                  whole content of the test"
    )]
    fn exercise_the_daemons_syscalls(dir: &Path, control: &std::os::unix::net::UnixListener) {
        use std::io::{Read as _, Write as _};
        use std::os::unix::fs::FileExt as _;

        let path = dir.join("blocks.bin");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("open a data file");
        rustix::fs::fallocate(&file, rustix::fs::FallocateFlags::empty(), 0, 4096)
            .expect("fallocate a data file");
        file.set_len(4096).expect("ftruncate a data file");
        file.write_all_at(b"block", 1024).expect("pwrite a block");
        let mut buf = [0u8; 5];
        file.read_exact_at(&mut buf, 1024).expect("pread a block");
        assert_eq!(&buf, b"block");
        file.sync_all().expect("fsync");
        drop(file);

        let nested = dir.join("a").join("b");
        std::fs::create_dir_all(&nested).expect("create nested directories");
        let tmp = nested.join("state.tmp");
        std::fs::write(&tmp, b"state").expect("write a temp file");
        std::fs::rename(&tmp, nested.join("state")).expect("rename over the target");
        let entries = std::fs::read_dir(&nested).expect("read_dir").count();
        assert!(entries > 0, "the directory listing came back empty");
        std::fs::remove_file(nested.join("state")).expect("unlink");

        let key = dir.join("destination.key");
        crate::write_private_file(&key, b"saved identity").expect("save a private file");
        assert_eq!(
            crate::read_private_file(&key)
                .expect("read back a private file this process owns")
                .as_deref(),
            Some("saved identity")
        );

        let (tx, rx) = std::sync::mpsc::sync_channel::<Option<String>>(1);
        let worker = std::thread::Builder::new()
            .name("clove-sandbox-test".to_owned())
            .spawn(move || {
                let comm = std::fs::read_to_string("/proc/thread-self/comm").ok();
                let _ = tx.send(comm);
            })
            .expect("spawn a named worker thread");
        let comm = rx.recv().expect("a worker thread could not report back");
        worker.join().expect("join a worker thread");
        if let Some(comm) = comm {
            assert!(
                comm.trim_end().starts_with("clove-sandbox-t"),
                "the thread name was not applied under the filter: {comm:?}"
            );
        }

        match control.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("accept4 on the control socket was refused: {e}"),
            Ok(_) => panic!("a connection arrived on a socket nothing dialled"),
        }
        control
            .set_nonblocking(true)
            .expect("ioctl(FIONBIO) on the control socket");

        let (mut client, mut server) = i2pnet::sam::loopback_pair().expect("a loopback TCP pair");
        client.write_all(b"sam").expect("write over loopback");
        let mut three = [0u8; 3];
        server.read_exact(&mut three).expect("read over loopback");
        assert_eq!(&three, b"sam");
        drop((client, server));

        let mut seed = [0u8; 16];
        rustix::rand::getrandom(&mut seed[..], rustix::rand::GetRandomFlags::empty())
            .expect("getrandom");
        assert!(seed.iter().any(|&b| b != 0), "getrandom returned nothing");
        let _ = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("read the wall clock");

        let mut blocks: Vec<Vec<u8>> = Vec::new();
        for i in 0..64 {
            blocks.push(vec![u8::try_from(i % 256).unwrap_or(0); 256 * 1024]);
        }
        assert_eq!(blocks.len(), 64);
        drop(blocks);

        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}
