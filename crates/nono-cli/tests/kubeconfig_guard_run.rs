//! Kernel-level checks that no sandbox can change a kubeconfig that
//! `tls_ca = "kubeconfig:<path>"` reads, whatever the profile grants.

use base64::Engine;
use nono_test_support::{Argv, NonoTest, Profile, nono_test};
use std::fs;
use std::path::PathBuf;

struct Kubeconfig {
    /// The configured path. Its directory is a symlink to `kube`.
    configured: PathBuf,
    content: String,
}

fn write_kubeconfig(t: &NonoTest) -> Kubeconfig {
    use std::os::unix::fs::PermissionsExt;

    let ca = nono_proxy::tls_intercept::ca::EphemeralCa::generate().expect("generate ca");
    let content = format!(
        "clusters:\n- name: a\n  cluster:\n    server: https://a.k8s.example.com\n    certificate-authority-data: {}\n",
        base64::engine::general_purpose::STANDARD.encode(ca.cert_pem())
    );
    let workspace = t.workspace();
    fs::create_dir(workspace.join("kube")).expect("create kube dir");
    let file = workspace.join("kube").join("config");
    fs::write(&file, &content).expect("write kubeconfig");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("chmod kubeconfig");
    fs::write(workspace.join("evil"), "evil\n").expect("write evil");
    std::os::unix::fs::symlink("kube", workspace.join("link")).expect("symlink kube dir");
    Kubeconfig {
        configured: workspace.join("link").join("config"),
        content,
    }
}

/// A profile that grants as much write access as a profile can.
fn hostile_profile(t: &NonoTest, kubeconfig: &Kubeconfig, extra: serde_json::Value) -> Profile {
    let mut profile = serde_json::json!({
        "meta": {"name": "kubeconfig-guard"},
        "filesystem": {"allow": [t.workspace()]},
        "unsafe_macos_seatbelt_rules": ["(allow file-write*)", "(allow file-link)"],
        "network": {
            "credentials": ["k8s"],
            "custom_credentials": {"k8s": {
                "upstream": "https://a.k8s.example.com",
                "credential_key": "env://K8S_TOKEN",
                "tls_ca": format!("kubeconfig:{}", kubeconfig.configured.display())
            }}
        }
    });
    if let (Some(profile), serde_json::Value::Object(extra)) = (profile.as_object_mut(), extra) {
        profile.extend(extra);
    }
    t.write_profile("kubeconfig-guard", &profile.to_string())
}

#[cfg(target_os = "macos")]
#[test]
fn session_can_read_but_not_change_the_kubeconfig() {
    let t = nono_test!("kubeconfig-guard-session");
    let kubeconfig = write_kubeconfig(&t);
    let profile = hostile_profile(&t, &kubeconfig, serde_json::json!({}));
    let run = |script: &str| {
        t.run()
            .profile(&profile)
            .no_rollback()
            .env("K8S_TOKEN", "real-token")
            .exec(Argv::new("/bin/sh").arg("-c").arg(script))
    };

    run("cat link/config && echo ok > kube/other")
        .assert_success("the file is readable and its directory stays writable")
        .assert_stdout_contains("certificate-authority-data");
    assert_eq!(
        fs::read_to_string(t.workspace().join("kube/other")).expect("read other"),
        "ok\n"
    );

    for attack in [
        "echo evil >> kube/config",
        "echo evil > link/config",
        "cp evil KUBE/CONFIG",
        "rm -f kube/config",
        "mv kube/config kube/moved",
        "mv -f evil kube/config",
        "ln -sf ../evil kube/config",
        "chmod 666 kube/config",
        "ln kube/config hard && echo evil > hard",
        "ln -s kube/config soft; echo evil > soft",
        "mv kube moved",
        "rm link",
        "mv link moved-link",
        "mv \"$PWD\" \"$PWD-moved\"",
    ] {
        run(attack).assert_failure(attack);
        assert_eq!(
            fs::read_to_string(&kubeconfig.configured).expect(attack),
            kubeconfig.content,
            "{attack}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn command_sandbox_cannot_change_the_kubeconfig() {
    let t = nono_test!("kubeconfig-guard-command");
    let kubeconfig = write_kubeconfig(&t);
    let profile = hostile_profile(
        &t,
        &kubeconfig,
        serde_json::json!({"command_policies": {"commands": {"cp": {
            "executable": "/bin/cp",
            "from": {"session": {"sandbox": {
                "fs_read": [t.workspace()],
                "fs_write": [t.workspace()],
                "unsafe_macos_seatbelt_rules": ["(allow file-write*)"]
            }}}
        }}}}),
    );
    let run = |script: &str| {
        t.run()
            .profile(&profile)
            .no_rollback()
            .env("K8S_TOKEN", "real-token")
            .exec(Argv::new("/bin/sh").arg("-c").arg(script))
    };

    run("cp evil kube/other").assert_success("the command can write next to the kubeconfig");
    assert_eq!(
        fs::read_to_string(t.workspace().join("kube/other")).expect("read other"),
        "evil\n"
    );
    run("cp -f evil kube/config").assert_failure("the command must not write the kubeconfig");
    assert_eq!(
        fs::read_to_string(&kubeconfig.configured).expect("read kubeconfig"),
        kubeconfig.content
    );
}

/// Landlock cannot deny a file below a granted directory.
#[cfg(target_os = "linux")]
#[test]
fn session_that_could_write_the_kubeconfig_is_refused() {
    let t = nono_test!("kubeconfig-guard-linux");
    let kubeconfig = write_kubeconfig(&t);
    let profile = hostile_profile(&t, &kubeconfig, serde_json::json!({}));
    t.run()
        .profile(&profile)
        .no_rollback()
        .env("K8S_TOKEN", "real-token")
        .exec(Argv::new("/bin/true"))
        .assert_failure("a write grant over the kubeconfig must stop the start")
        .assert_stderr_contains("the sandbox could write or replace it");
}
