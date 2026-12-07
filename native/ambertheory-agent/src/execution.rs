//! Inputs inherited from the service are authority too; only the step's declared inputs survive.

use anyhow::{bail, Result};
use serde_json::Value;
use std::collections::BTreeMap;

pub fn environment(request: &Value) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::from([
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("LANG".into(), "C.UTF-8".into()),
        ("HOME".into(), "/tmp".into()),
        ("TMPDIR".into(), "/tmp".into()),
    ]);
    if let Some(value) = request.get("environment") {
        let fields = value.as_object().ok_or_else(|| anyhow::anyhow!("environment must be an object"))?;
        if fields.len() > 16 { bail!("environment exceeds 16 entries"); }
        for (name, value) in fields {
            // Loader, interpreter and proxy variables can redirect execution before the intended
            // tool starts. Business inputs get a separate namespace, never an inherited PATH.
            let allowed = matches!(name.as_str(), "LANG" | "LC_ALL" | "TZ" | "TERM")
                || name.starts_with("AMBERTHEORY_PARAM_");
            if !allowed || name.len() > 64
                || !name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
                bail!("environment contains a variable outside the step-input allow-list");
            }
            let text = value.as_str().ok_or_else(|| anyhow::anyhow!("environment values must be strings"))?;
            if text.len() > 1024 || text.contains('\0') { bail!("environment value exceeds its limit or contains NUL"); }
            result.insert(name.clone(), text.into());
        }
    }
    Ok(result)
}

/// Called only in the fork child; a setuid image must not undo the workload identity decision.
pub fn no_new_privileges() -> std::io::Result<()> {
    let core_limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core_limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// What a spawn fails with when the kernel cannot refuse a workload writable-executable memory:
/// PR_SET_MDWE arrived in Linux 6.3 and is EINVAL before it. An errno nothing else on the way to
/// exec returns, so the refusal can say what happened.
pub const NO_WRITE_XOR_EXECUTE: i32 = libc::ENOPROTOOPT;

/// Called only in the fork child, after the privilege drop, which resets what the first call
/// sets, and before any seccomp policy, which need not admit prctl.
///
/// Not dumpable, first. The child is still a copy of the daemon's memory, and from the drop to
/// the exec it runs as the workload's UID, where a process outside every lease that shares that
/// UID could attach to it. The drop leaves it as dumpable as fs.suid_dumpable says; this does not
/// depend on that. It holds until the exec and no longer: the kernel marks a new image dumpable
/// again whenever its real and effective ids agree, so this says nothing about the workload once
/// it runs, and the workload can still open its own /proc/self/mem.
///
/// Then memory-deny-write-execute, which does cross the exec, is inherited by everything the
/// workload forks or execs, and cannot be cleared. The kernel refuses with EACCES a mapping that
/// is writable and executable at once, and any mprotect() that makes a mapping executable. The two
/// code-mapping hooks judge a file mapped as code and pass memory no file backs; this is that
/// memory. Every JIT works exactly this way, so a lease that runs one says `allowJit` and keeps it.
///
/// The refusal is the kernel's own and reaches no receipt. In mprotect() the kernel tests it
/// before it asks file_mprotect, so under it that hook's refusals should arrive as EACCES with no
/// record, while mmap_file is still asked first: probe section 41 measures both, and has not run.
pub fn harden_memory(allow_jit: bool) -> std::io::Result<()> {
    // prctl is variadic and the kernel reads each argument as an unsigned long: PR_SET_MDWE is
    // EINVAL unless the unused ones are zero in all 64 bits, which an int literal does not promise.
    let unused: libc::c_ulong = 0;
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, unused, unused, unused, unused) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if allow_jit {
        return Ok(());
    }
    let refuse = libc::c_ulong::from(libc::PR_MDWE_REFUSE_EXEC_GAIN);
    if unsafe { libc::prctl(libc::PR_SET_MDWE, refuse, unused, unused, unused) } != 0 {
        let error = std::io::Error::last_os_error();
        return Err(if error.raw_os_error() == Some(libc::EINVAL) {
            std::io::Error::from_raw_os_error(NO_WRITE_XOR_EXECUTE)
        } else {
            error
        });
    }
    Ok(())
}

/// Called only in the fork child: the workload inherits stdin, stdout and stderr and nothing else.
/// A descriptor it inherits was opened before any hook could judge it, so file_open and connect
/// never see what it reaches. Every fd above 2 is marked close-on-exec rather than closed, because
/// std's own pipe that reports a failed exec back to the daemon must live until the exec itself.
pub fn stdio_only_across_exec() -> std::io::Result<()> {
    let rc = unsafe {
        libc::syscall(libc::SYS_close_range, 3 as libc::c_long, libc::c_uint::MAX as libc::c_long,
            libc::CLOSE_RANGE_CLOEXEC as libc::c_long)
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Every leased workload gets its own IPC namespace. SysV shared memory, semaphores and message
/// queues, and POSIX message queues, are then objects no other lease can list, open or attach to,
/// and a lease's own leave nothing for the next holder of its UID. mq_notify() matters here too:
/// it signals the registered process from the SENDER's context with no kill-permission check, so
/// a queue shared across leases was a signal path the task_kill hook never sees.
pub fn isolate_ipc() -> std::io::Result<()> {
    if unsafe { libc::unshare(libc::CLONE_NEWIPC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Prepared on the child stack using only raw syscalls. Separate SysV IPC state plus a socket
/// filter prevents a secret descriptor from escaping the lease through SCM_RIGHTS or shared IPC.
pub fn isolate_secret_ipc() -> std::io::Result<()> {
    isolate_ipc()?;
    no_new_privileges()?;
    restrict_secret_sockets()
}

fn restrict_secret_sockets() -> std::io::Result<()> {
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("secret socket filter needs an audited syscall ABI for this architecture");
    let load = |offset| libc::sock_filter { code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16, jt: 0, jf: 0, k: offset };
    let equal = |value, yes, no| libc::sock_filter { code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16, jt: yes, jf: no, k: value };
    let ret = |value| libc::sock_filter { code: (libc::BPF_RET | libc::BPF_K) as u16, jt: 0, jf: 0, k: value };
    let denied = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let filter = [
        load(4), equal(ARCH, 1, 0), ret(libc::SECCOMP_RET_KILL_PROCESS), load(0),
        // x32 uses the same audit architecture and different syscall numbers; reject that ABI.
        libc::sock_filter { code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16, jt: 0, jf: 1, k: 0x40000000 },
        ret(denied), equal(libc::SYS_socket as u32, 0, 4), load(16),
        equal(libc::AF_INET as u32, 1, 0), ret(denied), ret(libc::SECCOMP_RET_ALLOW),
        equal(libc::SYS_socketpair as u32, 0, 1), ret(denied),
        // io_uring can create sockets without passing through the socket syscall filter.
        equal(libc::SYS_io_uring_setup as u32, 0, 1), ret(denied), ret(libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr() as *mut _ };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A descriptor the daemon holds open without close-on-exec, as the control shows a child
    /// inheriting it, is not there once the spawn passes through stdio_only_across_exec.
    #[test]
    fn a_workload_inherits_stdio_and_nothing_else() {
        use std::os::unix::process::CommandExt;
        let leaked = unsafe { libc::dup(2) }; // dup clears close-on-exec, like a careless open
        assert!(leaked > 2);
        let probe = format!("test -e /proc/self/fd/{leaked} && echo inherited || echo clean");
        let run = |guarded: bool| {
            let mut child = std::process::Command::new("/bin/sh");
            child.arg("-c").arg(&probe);
            if guarded {
                unsafe { child.pre_exec(stdio_only_across_exec); }
            }
            String::from_utf8(child.output().unwrap().stdout).unwrap()
        };
        assert_eq!(run(false).trim(), "inherited", "the control must show the leak");
        assert_eq!(run(true).trim(), "clean");
        unsafe { libc::close(leaked) };
    }

    #[test]
    fn service_environment_does_not_reach_the_child() {
        let mut child = std::process::Command::new("/usr/bin/env");
        child.env("AMBERTHEORY_TEST_SERVICE_CREDENTIAL", "must-not-survive");
        let result = child.env_clear().envs(environment(&json!({})).unwrap()).output().unwrap();
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(result.status.success());
        assert!(!text.contains("must-not-survive"));
        assert_eq!(text.lines().count(), 4);
        assert!(text.contains("PATH=/usr/bin:/bin"));
    }

    #[test]
    fn only_bounded_step_variables_can_be_added() {
        let env = environment(&json!({"environment":{"AMBERTHEORY_PARAM_REGION":"us-east", "TZ":"UTC"}})).unwrap();
        assert_eq!(env["AMBERTHEORY_PARAM_REGION"], "us-east");
        for name in ["LD_PRELOAD", "PYTHONPATH", "BASH_ENV", "HTTP_PROXY", "PATH", "HOME", "AMBERTHEORY_PARAM_BAD="] {
            let mut input = json!({"environment":{}});
            input["environment"][name] = json!("untrusted");
            assert!(environment(&input).is_err(), "{name}");
        }
        for value in [json!(null), json!(1), json!("x\0y"), json!("x".repeat(1025))] {
            assert!(environment(&json!({"environment":{"AMBERTHEORY_PARAM_X":value}})).is_err());
        }
    }

    #[test]
    fn privilege_escalation_and_file_core_dumps_are_disabled_before_exec() {
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("/bin/sh");
        child.args(["-c", "grep '^NoNewPrivs:' /proc/self/status; ulimit -c"]);
        unsafe { child.pre_exec(no_new_privileges); }
        let output = child.output().unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("NoNewPrivs:\t1"), "{text}");
        assert!(text.ends_with("\n0\n"), "{text}");
    }

    /// Asked of the workload itself, after the exec, which is where the claim is made: memory no
    /// file backs, mapped writable and executable at once, and mapped writable and then made
    /// executable. Each attempt is one system call through libc and its errno. The last line is
    /// PR_GET_DUMPABLE.
    const MEMORY_PROBE: &str = r#"
import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
READ, WRITE, EXEC, PRIVATE_ANONYMOUS, FAILED = 1, 2, 4, 0x22, ctypes.c_void_p(-1).value
def said(ok):
    return 'ok' if ok else errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
print('rwx', said(libc.mmap(None, 4096, READ | WRITE | EXEC, PRIVATE_ANONYMOUS, -1, 0) != FAILED))
page = libc.mmap(None, 4096, READ | WRITE, PRIVATE_ANONYMOUS, -1, 0)
print('rw-then-rx', said(page != FAILED and libc.mprotect(page, 4096, READ | EXEC) == 0))
print('dumpable', libc.prctl(3, 0, 0, 0, 0))
"#;

    fn memory_probe(allow_jit: bool) -> String {
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("/usr/bin/python3");
        child.args(["-I", "-c", MEMORY_PROBE]);
        unsafe { child.pre_exec(move || harden_memory(allow_jit)); }
        let output = child.output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    }

    /// The lease that names a JIT is the control: the same lines succeed there, so each EACCES
    /// under the default is the prctl's, carried across the exec, and not this host's.
    #[test]
    fn memory_cannot_become_code_unless_the_lease_allows_a_jit() {
        let (jit, default) = (memory_probe(true), memory_probe(false));
        assert!(jit.starts_with("rwx ok\nrw-then-rx ok\n"), "{jit}");
        assert!(default.starts_with("rwx EACCES\nrw-then-rx EACCES\n"), "{default}");
    }

    /// The limit of PR_SET_DUMPABLE, kept where a document that claimed more would fail: the child
    /// is not dumpable from the call to the exec, and the workload is dumpable again after it.
    #[test]
    fn the_child_is_not_dumpable_before_the_exec_and_the_workload_is_after_it() {
        use std::os::unix::process::CommandExt;
        // Refuses the spawn unless the child, asked before it execs, says it is not dumpable.
        fn not_dumpable() -> std::io::Result<()> {
            match unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } {
                0 => Ok(()),
                _ => Err(std::io::Error::from_raw_os_error(libc::ENOTRECOVERABLE)),
            }
        }
        // The control: left alone the child is dumpable, so the question can be answered no.
        let mut plain = std::process::Command::new("/bin/true");
        unsafe { plain.pre_exec(not_dumpable); }
        assert_eq!(plain.status().unwrap_err().raw_os_error(), Some(libc::ENOTRECOVERABLE));

        let mut hardened = std::process::Command::new("/bin/true");
        unsafe { hardened.pre_exec(|| { harden_memory(true)?; not_dumpable() }); }
        assert!(hardened.status().unwrap().success());

        for allow_jit in [false, true] {
            let said = memory_probe(allow_jit);
            assert!(said.ends_with("dumpable 1\n"), "{said}");
        }
    }

    #[test]
    fn secret_socket_filter_blocks_local_transfer_and_retains_ipv4() {
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("/usr/bin/python3");
        child.args(["-I", "-c", r#"
import errno, socket
for operation in [lambda: socket.socket(socket.AF_UNIX), lambda: socket.socket(socket.AF_NETLINK), socket.socketpair]:
    try: operation()
    except OSError as error: assert error.errno == errno.EPERM
    else: raise AssertionError('local socket allowed')
socket.socket(socket.AF_INET).close()
"#]);
        unsafe { child.pre_exec(|| { no_new_privileges()?; restrict_secret_sockets() }); }
        let output = child.output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }

    #[test]
    #[ignore = "root component proof; spawns only a synthetic child, without BPF or service changes"]
    fn root_secret_stdin_privilege_drop_and_private_ipc_work_together() {
        use std::os::unix::process::CommandExt;
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let pool = crate::identities::IdentityPool::reserved(200000, 1, 65534, 65534).unwrap();
        let identity = pool.acquire().unwrap();
        let uid = identity.id();
        let mut bytes = crate::secret_memory::SecretBytes::new(16).unwrap();
        bytes.as_mut_slice().copy_from_slice(b"synthetic-secret");
        let (file, _resident) = bytes.stdin_file().unwrap();
        drop(bytes);
        let ipc = std::fs::read_link("/proc/self/ns/ipc").unwrap();
        let mut child = std::process::Command::new("/usr/bin/python3");
        child.env_clear().envs(environment(&json!({})).unwrap()).stdin(file);
        child.args(["-I", "-c", &format!(r#"
import errno, os, socket
assert os.getuid() == {uid}
assert os.read(0, 100) == b'synthetic-secret'
assert os.read(0, 1) == b''
assert os.readlink('/proc/self/ns/ipc') != {ipc:?}
for operation in [lambda: open('/proc/self/fd/0','rb'), lambda: socket.socket(socket.AF_UNIX)]:
    try: operation()
    except OSError as error: assert error.errno in (errno.EACCES, errno.EPERM)
    else: raise AssertionError('secret channel escaped')
"#, ipc = ipc.to_string_lossy())]);
        unsafe { child.pre_exec(move || { isolate_secret_ipc()?; crate::drop_privileges(uid, uid) }); }
        let output = child.output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(output.stdout.is_empty());
    }
}
