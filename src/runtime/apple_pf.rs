//! Private PF filter anchor for a privileged host with an existing utun route.
use std::io;

fn rules(interface: &str, users: &[u32], owner: u32) -> io::Result<String> {
    let unit = interface
        .strip_prefix("utun")
        .and_then(|s| s.parse::<u32>().ok());
    if !unit.is_some_and(|n| n < u32::MAX && interface == format!("utun{n}"))
        || !(1..=256).contains(&users.len())
        || users.contains(&owner)
        || users.contains(&u32::MAX)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a concrete utun and 1..=256 client UIDs distinct from the engine",
        ));
    }
    let users = users
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(|uid| uid.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        "table <local_proxy> const {{ 127.0.0.0/8, ::1/128 }}\n\
        block drop out quick on ! {interface} proto {{ tcp, udp }} from any to ! <local_proxy> user {{ {users} }}\n"
    ))
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(super) use native::Anchor;

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod native {
    use super::{io, rules};
    use std::io::Write;
    use std::process::{Command, Stdio};

    pub(in super::super) struct Anchor(Option<String>);

    fn pf(args: &[&str], input: Option<&str>) -> io::Result<String> {
        let mut child = Command::new("/sbin/pfctl")
            .env_clear()
            .env("LC_ALL", "C")
            .args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let sent = if let Some(text) = input {
            child
                .stdin
                .take()
                .expect("piped pfctl input")
                .write_all(text.as_bytes())
        } else {
            Ok(())
        };
        let result = child.wait_with_output()?;
        if !result.status.success() {
            return Err(io::Error::other(format!(
                "pfctl {}: {}",
                result.status,
                String::from_utf8_lossy(&result.stderr).trim()
            )));
        }
        sent?;
        Ok(String::from_utf8_lossy(&result.stdout).into_owned())
    }

    impl Anchor {
        pub(in super::super) fn install(interface: &str, users: &[u32]) -> io::Result<Self> {
            let policy = rules(interface, users, unsafe { libc::getuid() })?;
            if !pf(&["-s", "info"], None)?.contains("Status: Enabled")
                || !pf(&["-s", "rules"], None)?.lines().any(|line| {
                    line.split_whitespace()
                        .take(2)
                        .eq(["anchor", "\"org.corduit/*\""])
                })
            {
                return Err(io::Error::other(
                    "PF must be enabled with an org.corduit/* anchor",
                ));
            }
            let name = format!("org.corduit/utun-{}-{}", std::process::id(), interface);
            if !pf(&["-a", &name, "-s", "rules"], None)?.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "PF anchor already has rules",
                ));
            }
            pf(&["-a", &name, "-n", "-f", "-"], Some(&policy))?;
            pf(&["-a", &name, "-f", "-"], Some(&policy))?;
            Ok(Self(Some(name)))
        }

        pub(in super::super) fn remove(&mut self) -> io::Result<()> {
            if let Some(name) = &self.0 {
                pf(&["-a", name, "-F", "rules"], None)?;
                self.0 = None;
            }
            Ok(())
        }
    }

    impl Drop for Anchor {
        fn drop(&mut self) {
            if let Err(error) = self.remove() {
                tracing::warn!(%error, "Cannot remove Corduit PF anchor");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_is_scoped_to_selected_users_and_the_kernel_assigned_utun() {
        let text = rules("utun13", &[502, 501, 502], 0).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("on ! utun13 proto { tcp, udp }"));
        assert!(text.ends_with("user { 501, 502 }\n"));
        for name in ["utun", "utun03", "en0", "utun1\npass all", "utun-1"] {
            assert!(rules(name, &[501], 0).is_err());
        }
        for users in [vec![], vec![501, 0], vec![u32::MAX], vec![501; 257]] {
            assert!(rules("utun1", &users, 0).is_err());
        }
    }
}
