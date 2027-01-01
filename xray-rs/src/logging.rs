use regex::Regex;
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warning = 2,
    Error = 3,
    None = 4,
}

struct FileSink {
    inner: std::sync::Mutex<FileSinkInner>,
}

struct FileSinkInner {
    file: Option<std::fs::File>,
    last_used: Option<std::time::Instant>,
}

impl FileSink {
    fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(FileSinkInner {
                file: None,
                last_used: None,
            }),
        }
    }

    fn write(&self, path: &str, data: &[u8]) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let stale = guard
            .last_used
            .map(|t| t.elapsed() >= std::time::Duration::from_secs(60))
            .unwrap_or(true);
        if guard.file.is_none() || stale {
            guard.file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok();
        }
        if let Some(file) = guard.file.as_mut() {
            if file.write_all(data).is_err() {
                guard.file = None;
            } else {
                guard.last_used = Some(std::time::Instant::now());
            }
        }
    }
}

struct Logger {
    level: Level,
    access_path: Option<String>,
    error_path: Option<String>,
    error_none: bool,
    dns_log: bool,
    masking: bool,
    mask4: u8,
    mask6: u8,
    access_sink: FileSink,
    error_sink: FileSink,
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

pub fn parse_mask_address(c: &str) -> Result<(bool, u8, u8), String> {
    match c {
        "" => Ok((false, 32, 128)),
        "half" => Ok((true, 16, 32)),
        "quarter" => Ok((true, 8, 16)),
        "full" => Ok((true, 0, 0)),
        other => {
            let mut m4: u8 = 0;
            let mut m6: u8 = 0;
            let parts: Vec<&str> = other.split('+').collect();
            if let Some(first) = parts.first() {
                if !first.is_empty() {
                    m4 = first
                        .trim_start_matches('/')
                        .parse::<u8>()
                        .map_err(|e| format!("Log Mask: {e}"))?;
                }
            }
            if let Some(second) = parts.get(1) {
                if !second.is_empty() {
                    m6 = second
                        .trim_start_matches('/')
                        .parse::<u8>()
                        .map_err(|e| format!("Log Mask: {e}"))?;
                }
            }
            if m4 % 8 != 0 || m4 > 32 {
                return Err("Log Mask: ipv4 mask must be divisible by 8 and between 0-32".to_string());
            }
            if m6 > 128 {
                return Err("Log Mask: ipv6 mask must be between 0-128".to_string());
            }
            Ok((true, m4, m6))
        }
    }
}

pub fn init(
    level: Level,
    access_path: Option<String>,
    error_path: Option<String>,
    dns_log: bool,
    mask_address: Option<String>,
) {
    let mask_str = mask_address.unwrap_or_default();
    let (masking, mask4, mask6) = match parse_mask_address(&mask_str) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Failed to initialize logger: {e}");
            (false, 32, 128)
        }
    };
    let error_none = matches!(error_path.as_deref(), Some("none")) || level == Level::None;
    let access_path = if level == Level::None {
        None
    } else {
        access_path.filter(|p| p != "none")
    };
    let error_path = match error_path {
        Some(p) if p.is_empty() || p == "none" => None,
        other => other,
    };
    let _ = LOGGER.set(Logger {
        level,
        access_path,
        error_path,
        error_none,
        dns_log,
        masking,
        mask4,
        mask6,
        access_sink: FileSink::new(),
        error_sink: FileSink::new(),
    });
}

pub fn level_from_str(s: &str) -> Level {
    match s.to_ascii_lowercase().as_str() {
        "debug" => Level::Debug,
        "info" => Level::Info,
        "warning" | "warn" => Level::Warning,
        "error" => Level::Error,
        "none" | "silent" => Level::None,
        _ => Level::Warning,
    }
}

fn configured_level() -> Level {
    LOGGER.get().map(|l| l.level).unwrap_or(Level::Warning)
}

fn mask_string(mut s: String, mask4: u8, mask6: u8) -> String {
    static V4: OnceLock<Regex> = OnceLock::new();
    static V6: OnceLock<Regex> = OnceLock::new();
    let v4 = V4.get_or_init(|| Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}").unwrap());
    let v6 = V6.get_or_init(|| Regex::new(r"(?:[\da-fA-F]{0,4}:[\da-fA-F]{0,4}){2,7}").unwrap());
    s = v4
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let m = &caps[0];
            if mask4 == 32 {
                return m.to_string();
            }
            if mask4 == 0 {
                return "[Masked IPv4]".to_string();
            }
            let mut parts: Vec<String> = m.split('.').map(|p| p.to_string()).collect();
            if parts.len() != 4 {
                return m.to_string();
            }
            for p in parts.iter_mut().skip((mask4 / 8) as usize) {
                *p = "*".to_string();
            }
            parts.join(".")
        })
        .into_owned();
    s = v6
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let m = &caps[0];
            if mask6 == 128 {
                return m.to_string();
            }
            if mask6 == 0 {
                return "Masked IPv6".to_string();
            }
            let Ok(ip) = m.parse::<Ipv6Addr>() else {
                return m.to_string();
            };
            let bits = u128::from(ip);
            let prefix = if mask6 == 0 {
                0
            } else {
                !0u128 << (128 - mask6)
            };
            let masked = Ipv6Addr::from(bits & prefix);
            format!("{}/{}", masked, mask6)
        })
        .into_owned();
    s
}

fn apply_mask(s: String) -> String {
    match LOGGER.get() {
        Some(l) if l.masking => mask_string(s, l.mask4, l.mask6),
        _ => s,
    }
}

pub fn log(level: Level, args: std::fmt::Arguments<'_>) {
    if level == Level::None || level < configured_level() {
        return;
    }
    let Some(l) = LOGGER.get() else {
        let name = match level {
            Level::Debug => "Debug",
            Level::Info => "Info",
            Level::Warning => "Warning",
            Level::Error => "Error",
            Level::None => return,
        };
        let ts = chrono::Local::now().format("%Y/%m/%d %H:%M:%S%.6f");
        let line = format!("{} [{}] {}\n", ts, name, args);
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(line.as_bytes());
        let _ = out.flush();
        return;
    };
    if l.error_none || level < l.level {
        return;
    }
    let name = match level {
        Level::Debug => "Debug",
        Level::Info => "Info",
        Level::Warning => "Warning",
        Level::Error => "Error",
        Level::None => return,
    };
    let msg = apply_mask(format!("{}", args));
    let ts = chrono::Local::now().format("%Y/%m/%d %H:%M:%S%.6f");
    let line = format!("{} [{}] {}\n", ts, name, msg);
    if let Some(path) = &l.error_path {
        l.error_sink.write(path, line.as_bytes());
    } else {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(line.as_bytes());
        let _ = out.flush();
    }
}

fn write_access_line(line: &str) {
    let Some(l) = LOGGER.get() else {
        return;
    };
    if l.level == Level::None {
        return;
    }
    let masked = apply_mask(line.to_string());
    let Some(path) = &l.access_path else {
        return;
    };
    let ts = chrono::Local::now().format("%Y/%m/%d %H:%M:%S%.6f");
    if path.is_empty() {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{} {}", ts, masked);
        let _ = out.flush();
    } else {
        let line = format!("{} {}\n", ts, masked);
        l.access_sink.write(path, line.as_bytes());
    }
}

pub fn access_log(line: &str) {
    write_access_line(line);
}

fn format_go_duration(d: std::time::Duration) -> String {
    let ns = d.as_nanos();
    if ns >= 1_000_000_000 {
        let secs = ns / 1_000_000_000;
        let frac = ns % 1_000_000_000;
        if frac == 0 {
            format!("{}s", secs)
        } else {
            let frac_str = format!("{:09}", frac);
            format!("{}.{}s", secs, frac_str.trim_end_matches('0'))
        }
    } else if ns >= 1_000_000 {
        let ms = ns / 1_000_000;
        let frac = ns % 1_000_000;
        if frac == 0 {
            format!("{}ms", ms)
        } else {
            let frac_str = format!("{:06}", frac);
            format!("{}.{}ms", ms, frac_str.trim_end_matches('0'))
        }
    } else if ns >= 1_000 {
        let us = ns / 1_000;
        let frac = ns % 1_000;
        if frac == 0 {
            format!("{}{}s", us, '\u{b5}')
        } else {
            let frac_str = format!("{:03}", frac);
            format!("{}.{}{}s", us, frac_str.trim_end_matches('0'), '\u{b5}')
        }
    } else {
        format!("{}ns", ns)
    }
}

pub fn dns_log_record(
    server: &str,
    status: &str,
    domain: &str,
    ips: &[IpAddr],
    elapsed: Option<std::time::Duration>,
    error: Option<&str>,
) {
    let Some(l) = LOGGER.get() else {
        return;
    };
    if !l.dns_log || l.level == Level::None {
        return;
    }
    let joined = ips
        .iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let mut line = format!("{} {} {} -> [{}]", server, status, domain, joined);
    if let Some(e) = elapsed {
        if !e.is_zero() {
            line.push(' ');
            line.push_str(&format_go_duration(e));
        }
    }
    if let Some(err) = error {
        line.push_str(&format!(" <{}>", err));
    }
    write_access_line(&line);
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => { $crate::logging::log($crate::logging::Level::Error, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! log_warning {
    ($($arg:tt)*) => { $crate::logging::log($crate::logging::Level::Warning, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => { $crate::logging::log($crate::logging::Level::Info, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => { $crate::logging::log($crate::logging::Level::Debug, format_args!($($arg)*)) };
}
