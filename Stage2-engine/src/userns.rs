
use std::io;
use std::process::{Command, Stdio};

const WRAPPED_MARKER_ENV: &str = "FIRMFUZZ_USERNS_WRAPPED";

fn needs_root_userns(target_id: &str) -> bool {
    matches!(target_id, "vsftpd" | "smbd")
}

fn probe() -> bool {
    Command::new("unshare")
        .args(["--user", "--map-root-user", "--", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn wrap_if_needed(target_id: &str) {
    if !needs_root_userns(target_id) {
        return;
    }
    if std::env::var_os(WRAPPED_MARKER_ENV).is_some() {
        return;
    }
    if !probe() {
        eprintln!(
            "[firmfuzz-engine] note: unprivileged user namespaces are not available \
             in this environment (checked via `unshare --user --map-root-user -- true`); \
             target '{target_id}' needs getuid() and on-disk file ownership to agree \
             and will most likely fail its own startup check as a result -- continuing \
             without the wrap rather than aborting the run."
        );
        return;
    }
    match reexec_wrapped() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!(
                "[firmfuzz-engine] note: user-namespace wrap probe succeeded but the \
                 real re-exec failed ({err}); continuing without the wrap."
            );
        }
    }
}

fn reexec_wrapped() -> io::Result<i32> {
    let exe = std::env::current_exe()?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();

    let status = Command::new("unshare")
        .args(["--user", "--map-root-user", "--"])
        .arg(&exe)
        .args(&args)
        .env(WRAPPED_MARKER_ENV, "1")
        .status()?;

    Ok(match status.code() {
        Some(code) => code,
        None => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                match status.signal() {
                    Some(sig) => {
                        unsafe { libc::raise(sig) };
                        128 + sig
                    }
                    None => 1,
                }
            }
            #[cfg(not(unix))]
            {
                1
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_userns_targets_are_listed() {
        assert!(!needs_root_userns("httpd"));
        assert!(!needs_root_userns("dnsmasq"));
        assert!(!needs_root_userns("miniupnpd"));
        assert!(!needs_root_userns("minidlna"));
        assert!(!needs_root_userns("app_data_center"));
        assert!(needs_root_userns("vsftpd"));
        assert!(needs_root_userns("smbd"));
    }

    #[test]
    fn non_listed_target_is_a_total_no_op() {
        wrap_if_needed("httpd");
        assert!(std::env::var_os(WRAPPED_MARKER_ENV).is_none());
    }
}
