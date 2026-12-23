//! Mediated tools run in their own session, so nono must stop them itself.
#![cfg(target_os = "macos")]
#![allow(clippy::unwrap_used)]

use nono_test_support::{Argv, NonoTest, nono_test};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const PROFILE: &str = r#"{
    "extends": "default",
    "meta": {"name": "leftover"},
    "workdir": {"access": "readwrite"},
    "command_policies": {
        "commands": {
            "tool": {
                "executable": "/bin/dash",
                "sandbox": {"fs_read": [".", "/bin"], "fs_write": ["."]}
            }
        }
    }
}"#;

/// Runs `script` in a session and returns the pid it wrote to `pid`.
fn run_session(t: &NonoTest, script: &str) -> i32 {
    let profile = t.write_profile("leftover", PROFILE);
    t.run()
        .profile(&profile)
        .allow_cwd()
        .no_rollback()
        .exec(Argv::new("/bin/sh").arg("-c").arg(script))
        .assert_success("the session ends normally");
    let pid_file: PathBuf = t.workspace().join("pid");
    fs::read_to_string(pid_file)
        .expect("pid file")
        .trim()
        .parse()
        .expect("pid")
}

fn is_running(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { nix::libc::kill(pid, 0) == 0 }
}

fn stops_within(pid: i32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while is_running(pid) {
        if Instant::now() >= deadline {
            // SAFETY: the pid is the tool that this test started.
            unsafe { nix::libc::kill(pid, nix::libc::SIGKILL) };
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

// The tools close their output, or a leftover one would keep the test waiting.

#[test]
fn a_running_tool_stops_when_the_session_ends() {
    let t = nono_test!("leftover-end");
    let pid = run_session(
        &t,
        r#"
        tool -c 'echo $$ > pid; exec /bin/sleep 20' >/dev/null 2>&1 &
        while [ ! -s pid ]; do /bin/sleep 0.05; done
        "#,
    );
    assert!(stops_within(pid, Duration::from_secs(1)));
}

#[test]
fn a_tool_stops_when_its_command_is_killed() {
    let t = nono_test!("leftover-kill");
    run_session(
        &t,
        r#"
        tool -c 'trap "echo stopped > stopped; exit 0" TERM
            echo $$ > pid
            i=0; while [ "$i" -lt 200 ]; do /bin/sleep 0.1; i=$((i+1)); done' >/dev/null 2>&1 &
        shim=$!
        while [ ! -s pid ]; do /bin/sleep 0.05; done
        kill -9 "$shim"
        i=0
        while [ ! -s stopped ] && [ "$i" -lt 60 ]; do /bin/sleep 0.1; i=$((i+1)); done
        test -s stopped
        "#,
    );
}

#[test]
fn a_daemon_outlives_the_session() {
    let t = nono_test!("leftover-daemon");
    let pid = run_session(
        &t,
        r#"tool -c '/bin/sleep 20 >/dev/null 2>&1 & echo $! > pid'"#,
    );
    std::thread::sleep(Duration::from_secs(2));
    assert!(is_running(pid), "nono must not stop a daemon");
    assert!(!stops_within(pid, Duration::ZERO));
}
