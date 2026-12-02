//! Dynamic shell completion (clap_complete's `CompleteEnv`).
//!
//! The shell re-invokes `soda` with `COMPLETE=<shell>` on every Tab, so these
//! completers run on each keypress: they only read directories, never sync
//! vendor profiles or print, and treat any error as "no candidates". The one
//! exception to "only read directories" is [`cp_operand`], which lists a guest
//! directory over ssh when the VM is running.

use std::ffi::OsStr;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use clap_complete::engine::{CompletionCandidate, PathCompleter, ValueCompleter};
use sodabox_common::ssh::{hardened_ssh_opts, ssh_bin, tool_key_path, SshEndpoint};
use sodabox_common::{paths, profile, vm::VmMeta};

mod shells;
pub use shells::{Bash, Zsh};

/// Existing VMs, with their persistence mode as the description.
pub fn vms() -> Vec<CompletionCandidate> {
    VmMeta::list()
        .unwrap_or_default()
        .into_iter()
        .map(|m| CompletionCandidate::new(&m.name).help(Some(m.persist.as_str().into())))
        .collect()
}

/// Profiles in the profiles dir plus the vendor ones, which may not have been
/// written there yet (that happens on the first `create`/`profile` command).
pub fn profiles() -> Vec<CompletionCandidate> {
    let mut names = profile::list().unwrap_or_default();
    names.extend(crate::profile::vendor_names().map(str::to_string));
    names.sort();
    names.dedup();
    names.into_iter().map(CompletionCandidate::new).collect()
}

/// Dotfile collections: the folders in the dotfiles dir with a valid name.
pub fn dotfiles() -> Vec<CompletionCandidate> {
    let Ok(entries) = std::fs::read_dir(paths::dotfiles_dir()) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| sodabox_common::dotfiles::validate_name(n).is_ok())
        .collect();
    names.sort();
    names.into_iter().map(CompletionCandidate::new).collect()
}

/// Services a `service` rule can grant (ADR-0020).
pub fn services() -> Vec<CompletionCandidate> {
    sodabox_common::policy::SERVICES
        .iter()
        .map(|s| CompletionCandidate::new(*s))
        .collect()
}

/// Inference providers in the providers dir (ADR-0020).
pub fn providers() -> Vec<CompletionCandidate> {
    sodabox_common::provider::list()
        .unwrap_or_default()
        .into_iter()
        .map(CompletionCandidate::new)
        .collect()
}

/// `soda cp` operands: host paths plus `<vm>:` for matching VMs, or, once the
/// operand is `<vm>:<path>`, that guest directory listed over ssh.
pub fn cp_operand(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cur) = current.to_str() else {
        return PathCompleter::any().complete(current);
    };
    if let Some((vm, path)) = crate::cp::split_remote(cur, |n| VmMeta::path(n).is_file()) {
        let (dir, fragment) = path.split_at(path.rfind('/').map_or(0, |i| i + 1));
        return list_remote(vm, dir)
            .map(|listing| remote_candidates(vm, dir, fragment, &listing))
            .unwrap_or_default();
    }
    let mut out = Vec::new();
    if !cur.contains('/') {
        out.extend(
            VmMeta::list()
                .unwrap_or_default()
                .into_iter()
                .filter(|m| m.name.starts_with(cur))
                .map(|m| {
                    CompletionCandidate::new(format!("{}:", m.name))
                        .help(Some(m.persist.as_str().into()))
                }),
        );
    }
    out.extend(PathCompleter::any().complete(current));
    out
}

/// Give up on a guest listing after this long; the shell is waiting on Tab.
const REMOTE_DEADLINE: Duration = Duration::from_secs(3);
/// Read at most this much of a guest listing (the guest is untrusted).
const REMOTE_LISTING_CAP: u64 = 1 << 20;

/// The raw `find -printf '%Y%f\0'` listing of `dir` (as typed, resolved like
/// `soda cp` does) in the running VM `vm`, or `None` if the VM isn't reachable
/// in time. Always logs in as root: the completer can't see `--user`.
fn list_remote(vm: &str, dir: &str) -> Option<Vec<u8>> {
    if !tool_key_path().exists() {
        return None;
    }
    let ep = SshEndpoint::load(vm).ok()?;
    let dir = crate::cp::resolve_remote(dir);
    let mut child = Command::new(ssh_bin())
        .args(hardened_ssh_opts(vm))
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=2", "-T", "-p"])
        .arg(ep.port.to_string())
        .arg(format!("root@{}", ep.host))
        .arg(format!(
            "find {} -mindepth 1 -maxdepth 1 -printf '%Y%f\\0'",
            sh_quote(&dir)
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(REMOTE_LISTING_CAP).read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + REMOTE_DEADLINE;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    reader.join().ok()
}

/// Candidates from a guest listing (pure). Each NUL-terminated entry is the
/// `find` type letter followed by the name. Names that aren't UTF-8 or hold
/// control characters are dropped: they come from the guest and end up in the
/// user's terminal.
fn remote_candidates(
    vm: &str,
    dir: &str,
    fragment: &str,
    listing: &[u8],
) -> Vec<CompletionCandidate> {
    let mut out: Vec<CompletionCandidate> = listing
        .split(|b| *b == 0)
        .filter_map(|entry| {
            let (&kind, name) = entry.split_first()?;
            let name = std::str::from_utf8(name).ok()?;
            if name.is_empty() || name.chars().any(char::is_control) || !name.starts_with(fragment)
            {
                return None;
            }
            let slash = if kind == b'd' { "/" } else { "" };
            Some(
                CompletionCandidate::new(format!("{vm}:{dir}{name}{slash}"))
                    .hide(name.starts_with('.')),
            )
        })
        .collect();
    out.sort();
    out
}

/// Single-quote `s` for a POSIX shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Model aliases of every VM, with the VM as the description. The completer
/// can't see `--vm`, so it offers all of them.
pub fn models() -> Vec<CompletionCandidate> {
    let mut out = Vec::new();
    for m in VmMeta::list().unwrap_or_default() {
        if let Ok(p) = sodabox_common::policy::VmPolicy::load(&m.name) {
            for a in p.models {
                out.push(CompletionCandidate::new(a.alias).help(Some(m.name.clone().into())));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(c: &[CompletionCandidate]) -> Vec<String> {
        c.iter()
            .map(|c| c.get_value().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn remote_candidates_keep_the_typed_prefix_and_mark_dirs() {
        let listing = b"fhosts\0dhost.d\0fpasswd\0";
        let got = remote_candidates("web", "/etc/", "ho", listing);
        assert_eq!(values(&got), ["web:/etc/host.d/", "web:/etc/hosts"]);
    }

    #[test]
    fn remote_candidates_drop_unsafe_names() {
        let listing = b"fok\0fbad\x1b]0;x\x07\0fnl\nname\0f\xff\0f\0";
        let got = remote_candidates("web", "", "", listing);
        assert_eq!(values(&got), ["web:ok"]);
    }

    #[test]
    fn remote_dotfiles_are_hidden() {
        let got = remote_candidates("web", "", "", b"f.env\0fa\0");
        assert!(got.iter().any(|c| c.is_hide_set()));
        assert!(got.iter().any(|c| !c.is_hide_set()));
    }

    #[test]
    fn sh_quote_escapes_single_quotes() {
        assert_eq!(sh_quote("/a b"), "'/a b'");
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
    }
}
