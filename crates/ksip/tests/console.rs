#![cfg(target_os = "linux")]

use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

struct ProcessGuard(Child);
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn check_case(color: Option<&str>, no_color: Option<&str>, expect_ansi: bool) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ksip"));
    command
        .args(["--listen", "127.0.0.1:0"])
        .env_remove("KSIP_LOG_COLOR")
        .env_remove("NO_COLOR")
        .env_remove("CONSOLE_LOG_SHOW_EXTRA_FIELDS")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(value) = color {
        command.env("KSIP_LOG_COLOR", value);
    }
    if let Some(value) = no_color {
        command.env("NO_COLOR", value);
    }
    let mut child = ProcessGuard(command.spawn().expect("spawn ksip"));
    let stderr = child.0.stderr.take().expect("piped stderr");
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            if tx.send(line.expect("read stderr")).is_err() {
                break;
            }
        }
    });
    let expect_logo_ansi = no_color.is_none_or(str::is_empty) && color == Some("always");
    let mut logo = Vec::new();
    for _ in 0..25 {
        logo.push(
            rx.recv_timeout(Duration::from_secs(10))
                .expect("startup logo"),
        );
    }
    assert_eq!(logo.last().map(String::as_str), Some("    KSIP"));
    assert_eq!(
        logo.iter().any(|line| line.contains('\x1b')),
        expect_logo_ansi
    );
    assert!(logo.iter().any(|line| strip_ansi(line).contains('@')));
    let started = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("listener startup");
    assert!(started.contains("UDP listener started"), "{started:?}");
    assert_eq!(started.contains('\x1b'), expect_ansi, "{started:?}");
    let plain = strip_ansi(&started);
    let timestamp = plain.split(" | ").next().expect("timestamp");
    assert!(
        is_utc_micros(timestamp),
        "invalid UTC timestamp: {timestamp:?}"
    );
    assert!(
        plain.contains(" | INFO  | [SIP]        | UDP listener started | port="),
        "{plain:?}"
    );

    let sent = Command::new("kill")
        .args(["-TERM", &child.0.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(sent.success(), "kill exited {sent}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("wait for ksip") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "ksip failed to stop within five seconds"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "ksip exited {status}");
    let admission = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("admission counters");
    assert_eq!(admission.contains('\x1b'), expect_ansi, "{admission:?}");
    let counters = strip_ansi(&admission);
    assert!(counters.contains("UDP admission counters"), "{counters:?}");
    for key in ["admitted", "correlated", "source_limited", "table_full"] {
        assert!(counters.contains(&format!("{key}=0")), "{counters:?}");
    }
    let stopped = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("final counters");
    assert!(stopped.contains("UDP listener stopped"), "{stopped:?}");
    assert_eq!(stopped.contains('\x1b'), expect_ansi, "{stopped:?}");
    assert!(stopped.contains("received="), "{stopped:?}");
    assert!(!stopped.contains("UDP receive failed"));
    reader.join().expect("stderr reader");
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::new();
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.next() == Some('[') {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_utc_micros(timestamp: &str) -> bool {
    let bytes = timestamp.as_bytes();
    bytes.len() == 27
        && bytes.iter().enumerate().all(|(index, c)| match index {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'.',
            26 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

#[test]
fn real_console_color_modes_and_clean_sigterm() {
    check_case(None, None, true);
    check_case(Some("always"), None, true);
    check_case(Some("auto"), None, false);
    check_case(Some("never"), None, false);
    check_case(Some("always"), Some("1"), false);
}
