//! Minimal console formatter for bounded, redacted operational events.
use std::{collections::BTreeMap, io::IsTerminal};
use time::OffsetDateTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Color {
    Always,
    Auto,
    Never,
}
#[derive(Clone, Copy, Debug)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}
impl Level {
    fn name(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
            Self::Trace => "TRACE",
        }
    }
    fn muted(self) -> bool {
        matches!(self, Self::Debug | Self::Trace)
    }
    fn color(self) -> &'static str {
        match self {
            Self::Error => "38;2;255;91;109",
            Self::Warn => "38;2;255;202;88",
            Self::Info => "38;2;85;221;161",
            _ => "38;2;132;145;160",
        }
    }
}
#[derive(Clone, Debug)]
pub enum Value {
    Text(String),
    Number(u64),
}
impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Self::Text(s.into())
    }
}
impl From<u64> for Value {
    fn from(n: u64) -> Self {
        Self::Number(n)
    }
}

pub struct Logger {
    ansi: bool,
    extras: bool,
}
impl Logger {
    pub fn from_env() -> Result<Self, &'static str> {
        let color = match std::env::var("KSIP_LOG_COLOR").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("always") => Color::Always,
            Ok("auto") => Color::Auto,
            Ok("never") => Color::Never,
            _ => return Err("KSIP_LOG_COLOR must be always, auto, or never"),
        };
        let extras = match std::env::var("CONSOLE_LOG_SHOW_EXTRA_FIELDS").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("false") => false,
            Ok("true") => true,
            _ => return Err("CONSOLE_LOG_SHOW_EXTRA_FIELDS must be true or false"),
        };
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        Ok(Self {
            ansi: !no_color
                && match color {
                    Color::Always => true,
                    Color::Auto => std::io::stderr().is_terminal(),
                    Color::Never => false,
                },
            extras,
        })
    }
    pub fn emit(
        &self,
        level: Level,
        service: &str,
        operation: Option<&str>,
        message: &str,
        fields: &[(&str, Value)],
    ) {
        let timestamp = utc_timestamp(OffsetDateTime::now_utc());
        eprintln!(
            "{}",
            self.format(&timestamp, level, service, operation, message, fields)
        );
    }
    fn format(
        &self,
        timestamp: &str,
        level: Level,
        service: &str,
        operation: Option<&str>,
        message: &str,
        fields: &[(&str, Value)],
    ) -> String {
        let muted = level.muted();
        let value_color = if muted { "38;2;132;145;160" } else { "0" };
        let mut result = format!(
            "{} | {} | {} | ",
            paint(timestamp, "38;2;52;188;235", self.ansi),
            paint(&format!("{:<5}", level.name()), level.color(), self.ansi),
            paint(
                &format!("{:<12}", format!("[{}]", clean(service))),
                if muted {
                    "38;2;132;145;160"
                } else if service == "SIP" {
                    "38;2;3;251;252"
                } else {
                    "38;2;171;214;246"
                },
                self.ansi
            )
        );
        if let Some(operation) = operation {
            let op = clean(operation);
            result.push_str(&paint(
                &op,
                if muted {
                    "38;2;132;145;160"
                } else {
                    operation_color(&op)
                },
                self.ansi,
            ));
            result.push(' ');
        }
        result.push_str(&paint(&clean(message), value_color, self.ansi));
        let sorted: BTreeMap<_, _> = fields
            .iter()
            .filter(|(key, _)| self.extras || !matches!(*key, "request_id" | "outcome"))
            .filter(|(key, value)| {
                *key != "error_code"
                    || !matches!(value, Value::Text(s) if s.trim().is_empty())
                        && !matches!(value, Value::Number(0))
            })
            .map(|(k, v)| (*k, v))
            .collect();
        if !sorted.is_empty() {
            result.push_str(" | ");
        }
        for (i, (key, value)) in sorted.iter().enumerate() {
            if i != 0 {
                result.push(' ');
            }
            let key_clean = clean(key);
            result.push_str(&paint(
                &format!(
                    "{}=",
                    if *key == "duration_us" {
                        "duration"
                    } else {
                        &key_clean
                    }
                ),
                "38;2;90;99;112",
                self.ansi,
            ));
            let normalized: String = key
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .flat_map(char::to_lowercase)
                .collect();
            let sensitive = [
                "password",
                "token",
                "secret",
                "auth",
                "cookie",
                "credential",
                "callid",
                "contact",
                "uri",
                "body",
                "sdp",
            ]
            .iter()
            .any(|x| normalized.contains(x));
            if sensitive {
                result.push_str(&paint("[redacted]", value_color, self.ansi));
                continue;
            }
            let rendered = match value {
                Value::Number(n) if *key == "duration_us" => {
                    if *n >= 1000 {
                        format!(
                            "{}{}",
                            grouped(&format!("{:.2}", *n as f64 / 1000.0)),
                            paint("ms", "38;2;255;166;77", self.ansi)
                        )
                    } else {
                        format!(
                            "{}{}",
                            grouped(&n.to_string()),
                            paint("µs", "38;2;255;166;77", self.ansi)
                        )
                    }
                }
                Value::Number(n)
                    if *key == "bytes"
                        || key.ends_with("_bytes")
                        || *key == "byte_count"
                        || *key == "bytes_per_second"
                        || key.ends_with("_bytes_per_second") =>
                {
                    let rate = *key == "bytes_per_second" || key.ends_with("_bytes_per_second");
                    let unit = byte_size(*n);
                    paint(
                        &format!("{unit}{}", if rate { "/s" } else { "" }),
                        value_color,
                        self.ansi,
                    )
                }
                Value::Number(n) if *key == "status" => paint(
                    &n.to_string(),
                    if *n >= 500 {
                        "38;2;255;91;109"
                    } else if *n >= 400 {
                        "38;2;255;202;88"
                    } else if *n >= 300 {
                        "38;2;79;185;255"
                    } else {
                        "38;2;85;221;161"
                    },
                    self.ansi,
                ),
                Value::Number(n) => paint(
                    &if key.ends_with("port") || key.ends_with("_id") || *key == "line" {
                        n.to_string()
                    } else {
                        grouped(&n.to_string())
                    },
                    value_color,
                    self.ansi,
                ),
                Value::Text(s) if *key == "method" || *key == "operation" => paint(
                    &clean(s),
                    if muted {
                        value_color
                    } else {
                        operation_color(s)
                    },
                    self.ansi,
                ),
                Value::Text(s) if *key == "time.busy" || *key == "time.idle" => {
                    let value = clean(s);
                    let mut formatted = value.clone();
                    for unit in ["ms", "µs", "μs", "us", "ns", "s"] {
                        if let Some(number) = value.strip_suffix(unit)
                            && number.parse::<f64>().is_ok()
                        {
                            formatted =
                                format!("{number}{}", paint(unit, "38;2;255;166;77", self.ansi));
                            break;
                        }
                    }
                    formatted
                }
                Value::Text(s) => paint(&clean(s), value_color, self.ansi),
            };
            result.push_str(&rendered);
        }
        result
    }
}
fn utc_timestamp(timestamp: OffsetDateTime) -> String {
    let timestamp = timestamp.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        timestamp.year(),
        u8::from(timestamp.month()),
        timestamp.day(),
        timestamp.hour(),
        timestamp.minute(),
        timestamp.second(),
        timestamp.microsecond()
    )
}
fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(2048)
        .collect()
}
fn paint(s: &str, color: &str, ansi: bool) -> String {
    if ansi {
        format!("\x1b[{color}m{s}\x1b[0m")
    } else {
        s.to_owned()
    }
}
fn operation_color(op: &str) -> &'static str {
    match op {
        "OPTIONS" => "38;2;85;221;161",
        "INVITE" => "38;2;79;185;255",
        "REGISTER" => "38;2;190;148;255",
        "CANCEL" => "38;2;255;202;88",
        "ACK" => "38;2;3;251;252",
        "BYE" => "38;2;244;140;205",
        _ => "38;2;3;251;252",
    }
}
fn grouped(s: &str) -> String {
    let (whole, fraction) = s.split_once('.').map_or((s, None), |(a, b)| (a, Some(b)));
    let mut out = String::new();
    for (i, c) in whole.chars().enumerate() {
        if i > 0 && (whole.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if let Some(f) = fraction {
        out.push('.');
        out.push_str(f);
    }
    out
}
fn byte_size(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    let mut size = n as f64;
    let mut unit = 0;
    while size >= 1000.0 && unit + 1 < units.len() {
        size /= 1000.0;
        unit += 1;
    }
    if unit > 0 && unit + 1 < units.len() && (size * 100.0).round() >= 100000.0 {
        size /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{}B", grouped(&n.to_string()))
    } else {
        format!("{}{}", grouped(&format!("{size:.2}")), units[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plain_snapshot_redaction_and_fields() {
        let logger = Logger {
            ansi: false,
            extras: false,
        };
        let line = logger.format(
            "2026-01-02T03:04:05.123456Z",
            Level::Info,
            "SIP",
            Some("OPTIONS"),
            "Finished\nforged",
            &[
                ("bytes", 1234567.into()),
                ("duration_us", 1245.into()),
                ("status", 200.into()),
                ("token", "bad".into()),
                ("outcome", "ok".into()),
            ],
        );
        assert_eq!(
            line,
            "2026-01-02T03:04:05.123456Z | INFO  | [SIP]        | OPTIONS Finishedforged | bytes=1.23MB duration=1.25ms status=200 token=[redacted]"
        );
        assert_eq!(byte_size(999999), "1.00MB");
    }
    #[test]
    fn colored_snapshot_and_extra_fields() {
        let logger = Logger {
            ansi: true,
            extras: true,
        };
        let line = logger.format(
            "T",
            Level::Warn,
            "SIP",
            Some("INVITE"),
            "Rejected",
            &[("duration_us", 42.into()), ("outcome", "denied".into())],
        );
        assert_eq!(
            line,
            "\x1b[38;2;52;188;235mT\x1b[0m | \x1b[38;2;255;202;88mWARN \x1b[0m | \x1b[38;2;3;251;252m[SIP]       \x1b[0m | \x1b[38;2;79;185;255mINVITE\x1b[0m \x1b[0mRejected\x1b[0m | \x1b[38;2;90;99;112mduration=\x1b[0m42\x1b[38;2;255;166;77mµs\x1b[0m \x1b[38;2;90;99;112moutcome=\x1b[0m\x1b[0mdenied\x1b[0m"
        );
    }
    #[test]
    fn redacts_sip_identifiers_and_formats_rate() {
        let logger = Logger {
            ansi: false,
            extras: true,
        };
        let line = logger.format(
            "T",
            Level::Info,
            "SIP",
            None,
            "Event",
            &[
                ("Call-ID", "private".into()),
                ("call_id", "private".into()),
                ("Proxy-Authorization", "private".into()),
                ("cookie", "private".into()),
                ("bytes_per_second", 1000.into()),
                ("time.busy", "2.5ms".into()),
            ],
        );
        assert!(!line.contains("private"));
        assert!(line.contains("bytes_per_second=1.00KB/s"));
        assert!(line.contains("time.busy=2.5ms"));
        assert_eq!(line.matches("[redacted]").count(), 4);
    }
    #[test]
    fn timestamp_is_utc_with_exact_microseconds() {
        let timestamp =
            OffsetDateTime::from_unix_timestamp_nanos(1_767_323_045_123_456_789).unwrap();
        assert_eq!(utc_timestamp(timestamp), "2026-01-02T03:04:05.123456Z");
        assert_eq!(
            utc_timestamp(timestamp.to_offset(time::UtcOffset::from_hms(1, 0, 0).unwrap())),
            "2026-01-02T03:04:05.123456Z"
        );
    }
}
