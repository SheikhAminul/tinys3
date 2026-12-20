//! Log lines on stderr: plain text by default, or one JSON object per line for log collectors
//! (`log_format = "json"`). Request lines never include query strings, so presigned signatures stay out of logs.

use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

static JSON: AtomicBool = AtomicBool::new(false);

pub fn use_json(on: bool) {
    JSON.store(on, Ordering::Relaxed);
}

macro_rules! info {
    ($($t:tt)*) => { $crate::log::line("info", &format!($($t)*)) };
}
macro_rules! warn {
    ($($t:tt)*) => { $crate::log::line("warning", &format!($($t)*)) };
}
macro_rules! error {
    ($($t:tt)*) => { $crate::log::line("error", &format!($($t)*)) };
}

/// Writes one line to stderr. A failed write is ignored: `eprintln!` would panic, and a full disk or a closed
/// pipe under the log must not stop the server.
fn emit(line: std::fmt::Arguments) {
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

pub fn line(level: &str, msg: &str) {
    if JSON.load(Ordering::Relaxed) {
        emit(format_args!("{{\"time\":\"{}\",\"level\":\"{level}\",\"msg\":{}}}", crate::util::iso8601(crate::util::now_ms()), json_str(msg)));
    } else {
        emit(format_args!("{level}: {msg}"));
    }
}

/// One finished request.
pub struct Access<'a> {
    pub rid: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub status: u16,
    pub micros: u128,
    /// The response's Content-Length, when it has one.
    pub bytes: Option<u64>,
    pub remote: Option<IpAddr>,
}

pub fn access(a: &Access) {
    let remote = a.remote.map(|r| r.to_string());
    if JSON.load(Ordering::Relaxed) {
        let bytes = a.bytes.map_or("null".to_string(), |b| b.to_string());
        let remote = remote.map_or("null".to_string(), |r| json_str(&r));
        emit(format_args!(
            "{{\"time\":\"{}\",\"level\":\"info\",\"msg\":\"request\",\"rid\":\"{}\",\"method\":{},\"path\":{},\"status\":{},\"ms\":{}.{:03},\"bytes\":{bytes},\"remote\":{remote}}}",
            crate::util::iso8601(crate::util::now_ms()),
            a.rid,
            json_str(a.method),
            json_str(a.path),
            a.status,
            a.micros / 1000,
            a.micros % 1000,
        ));
    } else {
        emit(format_args!("{} {} {} {} {}ms {}", a.rid, a.method, a.path, a.status, a.micros / 1000, remote.as_deref().unwrap_or("-")));
    }
}

/// A JSON string literal. Control characters are escaped, so a key with a newline can't forge a log line.
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' || c == '\u{2028}' || c == '\u{2029}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::json_str;

    #[test]
    fn json_strings_escape_what_could_break_a_line() {
        assert_eq!(json_str("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(json_str("x\ny\u{1}z"), r#""x\ny\u0001z""#);
        assert_eq!(json_str("ключ/ü"), "\"ключ/ü\"");
    }
}
