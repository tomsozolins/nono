//! Write protection for the kubeconfigs that `tls_ca = "kubeconfig:<path>"` reads.
//!
//! Whoever can write such a file decides which server gets the credential of
//! the route. So no sandbox of the session may write, replace, or redirect it,
//! whatever the profile grants.

use crate::command_policy::CommandPoliciesConfig;
use crate::profile::CustomCredentialDef;
use nono::{CapabilitySet, Result};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

/// The kubeconfigs of all configured routes, used or not.
pub(crate) fn configured_kubeconfigs(
    custom_credentials: Option<&HashMap<String, CustomCredentialDef>>,
    command_policies: Option<&CommandPoliciesConfig>,
) -> Vec<PathBuf> {
    let custom = custom_credentials
        .into_iter()
        .flat_map(HashMap::values)
        .filter_map(|credential| credential.tls_ca.as_deref());
    let command = command_policies
        .into_iter()
        .flat_map(|config| config.credentials.values())
        .filter_map(|credential| credential.tls_ca.as_deref());
    custom
        .chain(command)
        .filter_map(nono_proxy::kubeconfig_path)
        .map(Path::to_path_buf)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Make `kubeconfigs` read-only for the sandbox of `caps`. Call it after every
/// other rule is in `caps`: in Seatbelt the last matching rule wins.
#[cfg(target_os = "macos")]
pub(crate) fn protect(caps: &mut CapabilitySet, kubeconfigs: &[PathBuf]) -> Result<()> {
    for kubeconfig in kubeconfigs {
        let (files, directories) = path_forms(kubeconfig)?;
        for file in &files {
            let path = crate::policy::escape_seatbelt_path(crate::policy::path_to_utf8(file)?)?;
            caps.add_platform_rule(format!("(deny file-write* (literal \"{path}\"))"))?;
            // A second name for the file would not match the rule above.
            caps.add_platform_rule(format!("(deny file-link (literal \"{path}\"))"))?;
        }
        for directory in &directories {
            let path =
                crate::policy::escape_seatbelt_path(crate::policy::path_to_utf8(directory)?)?;
            caps.add_platform_rule(format!("(deny file-write-unlink (literal \"{path}\"))"))?;
        }
    }
    Ok(())
}

/// Refuse a sandbox that could write one of `kubeconfigs`: Landlock cannot deny
/// a path below a granted one.
#[cfg(not(target_os = "macos"))]
pub(crate) fn protect(caps: &mut CapabilitySet, kubeconfigs: &[PathBuf]) -> Result<()> {
    for kubeconfig in kubeconfigs {
        if nono::path_writable_by(kubeconfig, caps) {
            return Err(nono::NonoError::ConfigParse(format!(
                "tls_ca reads the kubeconfig '{}' but the sandbox could write or replace it; \
                 remove the write grant that covers it",
                kubeconfig.display()
            )));
        }
    }
    Ok(())
}

/// Every name that leads to `path`, through all symlinks: the names of the file
/// itself, and the directories and directory symlinks above them.
#[cfg(target_os = "macos")]
fn path_forms(path: &Path) -> Result<(BTreeSet<PathBuf>, BTreeSet<PathBuf>)> {
    const MAX_FORMS: usize = 64;

    let mut files = BTreeSet::new();
    let mut directories = BTreeSet::new();
    let mut pending = vec![path.to_path_buf(), nono::try_canonicalize(path)];
    while let Some(file) = pending.pop() {
        if !files.insert(file.clone()) {
            continue;
        }
        if files.len() > MAX_FORMS {
            return Err(nono::NonoError::ConfigParse(format!(
                "tls_ca kubeconfig '{}' has too many symlinks",
                path.display()
            )));
        }
        for ancestor in file.ancestors().filter(|a| a.parent().is_some()) {
            if ancestor != file {
                directories.insert(ancestor.to_path_buf());
            }
            let (Ok(target), Some(parent)) = (std::fs::read_link(ancestor), ancestor.parent())
            else {
                continue;
            };
            let resolved = parent.join(target);
            pending.push(match file.strip_prefix(ancestor) {
                Ok(rest) if !rest.as_os_str().is_empty() => {
                    crate::tool_sandbox::lexically_normalize(&resolved.join(rest))
                }
                _ => crate::tool_sandbox::lexically_normalize(&resolved),
            });
        }
    }
    Ok((files, directories))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_kubeconfigs_of_both_credential_kinds() {
        let custom: HashMap<String, CustomCredentialDef> =
            serde_json::from_value(serde_json::json!({
                "a": {"upstream": "https://a.k8s.example.com", "credential_key": "a",
                      "tls_ca": "kubeconfig:/home/user/.kube/config"},
                "b": {"upstream": "https://b.k8s.example.com", "credential_key": "b",
                      "tls_ca": "/home/user/ca.pem"}
            }))
            .expect("custom credentials");
        let policies: CommandPoliciesConfig = serde_json::from_value(serde_json::json!({
            "credentials": {
                "c": {"type": "proxy", "upstream": "https://c.k8s.example.com",
                      "tls_ca": "kubeconfig:/home/user/.kube/other"},
                "d": {"type": "proxy", "upstream": "https://d.k8s.example.com",
                      "tls_ca": "kubeconfig:/home/user/.kube/config"}
            }
        }))
        .expect("command policies");
        assert_eq!(
            configured_kubeconfigs(Some(&custom), Some(&policies)),
            [
                PathBuf::from("/home/user/.kube/config"),
                PathBuf::from("/home/user/.kube/other")
            ]
        );
        assert!(configured_kubeconfigs(None, None).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn protects_every_name_of_the_file_and_its_directories() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical tempdir");
        std::fs::create_dir(root.join("real")).expect("mkdir");
        std::fs::write(root.join("real/config"), "").expect("write");
        std::os::unix::fs::symlink("real", root.join("hop")).expect("symlink hop");
        std::os::unix::fs::symlink("hop/config", root.join("config")).expect("symlink file");

        let mut caps = CapabilitySet::new();
        protect(&mut caps, &[root.join("config")]).expect("protect");
        let rules = caps.platform_rules();
        for file in ["config", "hop/config", "real/config"] {
            let path = root.join(file).display().to_string();
            for operation in ["file-write*", "file-link"] {
                let rule = format!("(deny {operation} (literal \"{path}\"))");
                assert!(rules.contains(&rule), "{rule}");
            }
        }
        for directory in ["hop", "real", ""] {
            let path = root.join(directory);
            let path = path.display().to_string();
            let rule = format!(
                "(deny file-write-unlink (literal \"{}\"))",
                path.trim_end_matches('/')
            );
            assert!(rules.contains(&rule), "{rule}");
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn refuses_a_sandbox_that_could_write_the_kubeconfig() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kubeconfig = dir.path().join("config");
        std::fs::write(&kubeconfig, "").expect("write");
        for (access, accepted) in [
            (nono::AccessMode::Read, true),
            (nono::AccessMode::Write, false),
            (nono::AccessMode::ReadWrite, false),
        ] {
            let mut caps = CapabilitySet::new();
            caps.add_fs(nono::FsCapability::new_dir(dir.path(), access).expect("cap"));
            assert_eq!(
                protect(&mut caps, std::slice::from_ref(&kubeconfig)).is_ok(),
                accepted
            );
        }
    }
}
