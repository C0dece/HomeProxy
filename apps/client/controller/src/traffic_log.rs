use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::Serialize;
use serde_json::{json, Value};

const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINE_BUFFER: usize = 400;
const MAX_CONN_BUFFER: usize = 200;
const MAX_PENDING_CONNS: usize = 512;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionEvent {
    pub time: String,
    pub route: String,
    pub outbound: String,
    pub target: String,
    pub inbound: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

#[derive(Default)]
struct PendingConn {
    seq: u64,
    inbound: String,
    target: String,
    domain: String,
    rule: String,
    is_probe: bool,
}

struct Inner {
    log_path: PathBuf,
    prev_path: PathBuf,
    file: Option<File>,
    file_bytes: u64,
    lines: VecDeque<String>,
    connections: VecDeque<ConnectionEvent>,
    pending: HashMap<String, PendingConn>,
    next_seq: u64,
}

pub struct TrafficLog {
    inner: Mutex<Inner>,
}

pub fn classify_outbound(tag: &str) -> &'static str {
    let lower = tag.trim().to_ascii_lowercase();
    if lower == "local-direct" || lower == "direct" {
        "DIRECT"
    } else if lower == "server-direct" {
        "SERVER_DIRECT"
    } else if lower == "unavailable" || lower == "block" || lower == "reject" {
        "BLOCK"
    } else {
        "PROXY"
    }
}

fn open_log_file(path: &Path) -> Option<(File, u64)> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        opts.share_mode(0x01 | 0x02 | 0x04);
    }
    let file = opts.open(path).ok()?;
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    Some((file, size))
}

fn load_tail_lines(path: &Path, limit: usize) -> VecDeque<String> {
    let mut ring = VecDeque::with_capacity(limit.min(MAX_LINE_BUFFER));
    let Ok(file) = File::open(path) else {
        return ring;
    };
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        if ring.len() >= limit {
            ring.pop_front();
        }
        ring.push_back(trimmed.to_string());
    }
    ring
}

fn now_timestamp() -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::SYSTEMTIME;
        use windows_sys::Win32::System::SystemInformation::GetLocalTime;
        let mut st = SYSTEMTIME::default();
        unsafe { GetLocalTime(&mut st) };
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }
    #[cfg(not(windows))]
    {
        use std::time::{SystemTime, UNIX_EPOCH};
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let days = (secs / 86_400) as i64;
        let rem = (secs % 86_400) as u32;
        let (y, m, d) = civil_from_days(days);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            y,
            m,
            d,
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        )
    }
}

#[cfg(not(windows))]
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn sanitize_single_line(text: &str) -> String {
    text.replace(['\r', '\n', '\0'], " ").trim().to_string()
}

fn strip_leading_timestamp(line: &str) -> &str {
    let bytes = line.as_bytes();
    // "+0900 2026-12-02 13:35:10 " or "2026-12-02 13:35:10 "
    let mut rest = line.trim_start();
    if rest.starts_with(['+', '-']) && rest.len() > 6 && rest.as_bytes()[5] == b' ' {
        rest = rest[6..].trim_start();
    }
    let rb = rest.as_bytes();
    if rb.len() >= 20
        && rb[0..4].iter().all(u8::is_ascii_digit)
        && rb[4] == b'-'
        && rb[7] == b'-'
        && (rb[10] == b' ' || rb[10] == b'T')
        && rb[13] == b':'
        && rb[16] == b':'
    {
        if let Some(idx) = rest.find(' ') {
            let after_date = rest[idx + 1..].trim_start();
            if after_date.len() >= 9 && after_date.as_bytes()[2] == b':' {
                if let Some(idx2) = after_date.find(' ') {
                    return after_date[idx2 + 1..].trim_start();
                }
            }
        }
        if bytes.len() >= 20 {
            if let Some(after) = rest.get(19..) {
                return after.trim_start();
            }
        }
    }
    rest
}

fn split_level(line: &str) -> (&str, &str) {
    for lvl in ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL", "PANIC"] {
        if let Some(mut rest) = line.strip_prefix(lvl) {
            if let Some(after_open) = rest.strip_prefix('[') {
                if let Some(close_idx) = after_open.find(']') {
                    if after_open[..close_idx].bytes().all(|b| b.is_ascii_digit()) {
                        rest = &after_open[close_idx + 1..];
                    }
                }
            }
            if rest.is_empty() || rest.starts_with(' ') || rest.starts_with(':') {
                return (lvl, rest.trim_start_matches([' ', ':']));
            }
        }
    }
    ("INFO", line)
}

fn split_conn_id(body: &str) -> (Option<&str>, &str) {
    let trimmed = body.trim_start();
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some(close_idx) = after_open.find(']') {
            let inside = &after_open[..close_idx];
            if let Some(conn_id) = inside.split_whitespace().next() {
                if !conn_id.is_empty() && conn_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    let rest = after_open[close_idx + 1..].trim_start();
                    return (Some(conn_id), rest);
                }
            }
        }
    }
    (None, trimmed)
}

fn extract_bracket_tag(prefix_part: &str) -> Option<&str> {
    let start = prefix_part.rfind('[')?;
    let end = prefix_part.rfind(']')?;
    if end > start + 1 {
        Some(&prefix_part[start + 1..end])
    } else {
        None
    }
}

fn is_fake_ip_target(target: &str) -> bool {
    let host = target
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(target)
        .trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                let [a, b, _, _] = v4.octets();
                return a == 198 && (b == 18 || b == 19);
            }
            std::net::IpAddr::V6(v6) => {
                return (v6.segments()[0] & 0xffc0) == 0xfc00;
            }
        }
    }
    false
}

fn apply_domain_to_target(target: &str, domain: &str) -> String {
    if domain.is_empty() {
        return target.to_string();
    }
    if target.is_empty() {
        return domain.to_string();
    }
    if let Some((_, port)) = target.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return format!("{domain}:{port}");
        }
    }
    domain.to_string()
}

fn parse_conn_line(raw: &str) -> Option<ConnectionEvent> {
    // Expected: "YYYY-MM-DD HH:MM:SS [CONN] ROUTE (outbound) | target | inbound=... | rule=..."
    let (time, rest) = raw.split_once(" [CONN] ")?;
    let mut parts = rest.split(" | ");
    let route_part = parts.next()?.trim();
    let target = parts.next()?.trim().to_string();
    let inbound_part = parts.next().unwrap_or("").trim();
    let rule_part = parts.next().unwrap_or("").trim();

    let (route, outbound) = if let Some((r, o)) = route_part.split_once(" (") {
        (
            r.trim().to_string(),
            o.trim_end_matches(')').trim().to_string(),
        )
    } else {
        (route_part.to_string(), String::new())
    };
    let inbound = inbound_part
        .strip_prefix("inbound=")
        .unwrap_or(inbound_part)
        .to_string();
    let rule = rule_part
        .strip_prefix("rule=")
        .map(str::trim)
        .filter(|r| !r.is_empty() && *r != "default")
        .map(str::to_string);

    Some(ConnectionEvent {
        time: time.to_string(),
        route,
        outbound,
        target,
        inbound,
        rule,
    })
}

impl Inner {
    fn append_line(&mut self, line: String) {
        if self.lines.len() >= MAX_LINE_BUFFER {
            self.lines.pop_front();
        }
        self.lines.push_back(line.clone());

        if self.file_bytes >= MAX_LOG_FILE_BYTES {
            self.file.take();
            let _ = fs::remove_file(&self.prev_path);
            let _ = fs::rename(&self.log_path, &self.prev_path);
            if let Some((file, size)) = open_log_file(&self.log_path) {
                self.file = Some(file);
                self.file_bytes = size;
            } else {
                self.file_bytes = 0;
            }
        }
        if self.file.is_none() {
            if let Some((file, size)) = open_log_file(&self.log_path) {
                self.file = Some(file);
                self.file_bytes = size;
            }
        }
        if let Some(file) = self.file.as_mut() {
            let line_bytes = line.as_bytes();
            if file.write_all(line_bytes).is_ok() && file.write_all(b"\n").is_ok() {
                let _ = file.flush();
                self.file_bytes = self.file_bytes.saturating_add(line_bytes.len() as u64 + 1);
            }
        }
    }

    fn push_connection(&mut self, event: ConnectionEvent, formatted_line: String) {
        if self.connections.len() >= MAX_CONN_BUFFER {
            self.connections.pop_front();
        }
        self.connections.push_back(event);
        self.append_line(formatted_line);
    }

    fn prune_pending_if_needed(&mut self) {
        if self.pending.len() < MAX_PENDING_CONNS {
            return;
        }
        let cutoff = self.next_seq.saturating_sub(MAX_PENDING_CONNS as u64 / 2);
        self.pending.retain(|_, v| v.seq >= cutoff);
    }
}

impl TrafficLog {
    pub fn new(data_dir: &Path) -> Self {
        let logs_dir = data_dir.join("logs");
        let log_path = logs_dir.join("agent.log");
        let prev_path = logs_dir.join("agent.prev.log");
        let lines = load_tail_lines(&log_path, 200);
        let mut connections = VecDeque::with_capacity(MAX_CONN_BUFFER);
        for line in &lines {
            if let Some(ev) = parse_conn_line(line) {
                if connections.len() >= MAX_CONN_BUFFER {
                    connections.pop_front();
                }
                connections.push_back(ev);
            }
        }
        let (file, file_bytes) = match open_log_file(&log_path) {
            Some((f, sz)) => (Some(f), sz),
            None => (None, 0),
        };
        Self {
            inner: Mutex::new(Inner {
                log_path,
                prev_path,
                file,
                file_bytes,
                lines,
                connections,
                pending: HashMap::new(),
                next_seq: 1,
            }),
        }
    }

    pub fn path(&self) -> PathBuf {
        self.inner
            .lock()
            .map(|g| g.log_path.clone())
            .unwrap_or_default()
    }

    pub fn record_agent(&self, category: &str, message: &str) {
        let clean = sanitize_single_line(message);
        if clean.is_empty() {
            return;
        }
        let line = format!("{} [{}] {}", now_timestamp(), category, clean);
        if let Ok(mut guard) = self.inner.lock() {
            guard.append_line(line);
        }
    }

    pub fn ingest_core_line(&self, raw_line: &str) {
        let clean = sanitize_single_line(raw_line);
        if clean.is_empty() {
            return;
        }
        let stripped = strip_leading_timestamp(&clean);
        let (level, rest) = split_level(stripped);
        if std::env::var_os("HOMEPROXY_DIAGNOSTIC_CORE_STDERR").is_some()
            && !matches!(level, "TRACE" | "DEBUG")
        {
            eprintln!("{raw_line}");
        }
        let (conn_id_opt, body) = split_conn_id(rest);

        let Ok(mut guard) = self.inner.lock() else {
            return;
        };

        if let Some(conn_id) = conn_id_opt {
            if body.starts_with("inbound/") {
                if let Some((prefix, msg)) = body.split_once(": ") {
                    let tag = extract_bracket_tag(prefix).unwrap_or("inbound");
                    let is_probe = tag == "probe";
                    let target = msg
                        .strip_prefix("inbound connection to ")
                        .or_else(|| msg.strip_prefix("inbound packet connection to "))
                        .unwrap_or("")
                        .trim();
                    if !target.is_empty() || is_probe {
                        guard.prune_pending_if_needed();
                        let seq = guard.next_seq;
                        guard.next_seq += 1;
                        let entry = guard.pending.entry(conn_id.to_string()).or_default();
                        entry.seq = seq;
                        entry.inbound = tag.to_string();
                        if !target.is_empty() {
                            entry.target = target.to_string();
                        }
                        if is_probe {
                            entry.is_probe = true;
                        }
                        return;
                    }
                }
            }

            if let Some(router_msg) = body.strip_prefix("router: ") {
                if let Some(domain_idx) = router_msg.find("domain: ") {
                    let domain = router_msg[domain_idx + 8..].trim();
                    if !domain.is_empty() {
                        if let Some(entry) = guard.pending.get_mut(conn_id) {
                            entry.domain = domain.to_string();
                        }
                    }
                    return;
                }
                if let Some(after_match) = router_msg.strip_prefix("match[") {
                    if let Some((_, rule_expr_and_out)) = after_match.split_once("] ") {
                        if let Some((rule_part, out_part)) = rule_expr_and_out.split_once(" => ") {
                            if rule_part.contains("inbound=probe") {
                                let entry = guard.pending.entry(conn_id.to_string()).or_default();
                                entry.is_probe = true;
                                return;
                            }
                            if !out_part.trim_start().starts_with("sniff") {
                                let rule_expr = rule_part.trim();
                                if !rule_expr.is_empty() {
                                    if let Some(entry) = guard.pending.get_mut(conn_id) {
                                        entry.rule = rule_expr.to_string();
                                    }
                                }
                            }
                        }
                    }
                    return;
                }
                if router_msg.starts_with("rejected")
                    || router_msg.starts_with("connection closed: rejected")
                {
                    let pending = guard.pending.remove(conn_id).unwrap_or_default();
                    if pending.is_probe {
                        return;
                    }
                    let ts = now_timestamp();
                    let target = if !pending.domain.is_empty() && is_fake_ip_target(&pending.target)
                    {
                        apply_domain_to_target(&pending.target, &pending.domain)
                    } else if !pending.target.is_empty() {
                        pending.target.clone()
                    } else if !pending.domain.is_empty() {
                        pending.domain.clone()
                    } else {
                        "-".to_string()
                    };
                    let inbound = if pending.inbound.is_empty() {
                        "unknown".to_string()
                    } else {
                        pending.inbound
                    };
                    let rule_str = if pending.rule.is_empty() {
                        "default".to_string()
                    } else {
                        pending.rule.clone()
                    };
                    let line = format!(
                        "{ts} [CONN] BLOCK (reject) | {target} | inbound={inbound} | rule={rule_str}"
                    );
                    guard.push_connection(
                        ConnectionEvent {
                            time: ts,
                            route: "BLOCK".into(),
                            outbound: "reject".into(),
                            target,
                            inbound,
                            rule: (!pending.rule.is_empty()).then_some(pending.rule),
                        },
                        line,
                    );
                    return;
                }
            }

            if body.starts_with("outbound/") {
                if let Some((prefix, msg)) = body.split_once(": ") {
                    if let Some(dest) = msg
                        .strip_prefix("outbound connection to ")
                        .or_else(|| msg.strip_prefix("outbound packet connection to "))
                    {
                        let tag = extract_bracket_tag(prefix).unwrap_or("unknown");
                        let pending = guard.pending.remove(conn_id).unwrap_or_default();
                        if pending.is_probe || pending.inbound == "probe" {
                            return;
                        }
                        let route = classify_outbound(tag);
                        let raw_target = dest.trim();
                        let resolved_target = if !pending.domain.is_empty()
                            && (raw_target.is_empty()
                                || is_fake_ip_target(raw_target)
                                || !raw_target.contains(&pending.domain))
                        {
                            let base = if !pending.target.is_empty() {
                                pending.target.as_str()
                            } else {
                                raw_target
                            };
                            if base.parse::<std::net::IpAddr>().is_ok()
                                || is_fake_ip_target(base)
                                || base.rsplit_once(':').is_some_and(|(h, _)| {
                                    h.trim_matches(['[', ']'])
                                        .parse::<std::net::IpAddr>()
                                        .is_ok()
                                })
                            {
                                apply_domain_to_target(base, &pending.domain)
                            } else {
                                base.to_string()
                            }
                        } else if !raw_target.is_empty() {
                            raw_target.to_string()
                        } else {
                            pending.target
                        };
                        let inbound = if pending.inbound.is_empty() {
                            "unknown".to_string()
                        } else {
                            pending.inbound
                        };
                        let rule_str = if pending.rule.is_empty() {
                            "default".to_string()
                        } else {
                            pending.rule.clone()
                        };
                        let ts = now_timestamp();
                        let line = format!(
                            "{ts} [CONN] {route} ({tag}) | {resolved_target} | inbound={inbound} | rule={rule_str}"
                        );
                        guard.push_connection(
                            ConnectionEvent {
                                time: ts,
                                route: route.into(),
                                outbound: tag.into(),
                                target: resolved_target,
                                inbound,
                                rule: (!pending.rule.is_empty()).then_some(pending.rule),
                            },
                            line,
                        );
                        return;
                    }
                }
            }

            if matches!(level, "WARN" | "ERROR" | "FATAL" | "PANIC") {
                let is_probe = guard
                    .pending
                    .get(conn_id)
                    .is_some_and(|p| p.is_probe || p.inbound == "probe");
                if is_probe {
                    return;
                }
                if body.contains("process connection") && body.contains("closed") {
                    guard.pending.remove(conn_id);
                }
                let ts = now_timestamp();
                guard.append_line(format!("{ts} [CORE] {level} [{conn_id}] {body}"));
            }
            return;
        }

        if matches!(level, "WARN" | "ERROR" | "FATAL" | "PANIC") {
            let ts = now_timestamp();
            guard.append_line(format!("{ts} [CORE] {level} {body}"));
        }
    }

    pub fn snapshot(&self, limit: usize) -> Value {
        let clamped = limit.clamp(1, MAX_LINE_BUFFER);
        let Ok(guard) = self.inner.lock() else {
            return json!({"path": "", "lines": [], "connections": []});
        };
        let line_skip = guard.lines.len().saturating_sub(clamped);
        let lines: Vec<String> = guard.lines.iter().skip(line_skip).cloned().collect();
        let conn_limit = clamped.min(MAX_CONN_BUFFER);
        let conn_skip = guard.connections.len().saturating_sub(conn_limit);
        let connections: Vec<ConnectionEvent> = guard
            .connections
            .iter()
            .skip(conn_skip)
            .rev()
            .cloned()
            .collect();
        json!({
            "path": guard.log_path.to_string_lossy(),
            "lines": lines,
            "connections": connections,
        })
    }

    pub fn clear(&self) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "Журнал временно заблокирован".to_string())?;
        guard.file.take();
        guard.lines.clear();
        guard.connections.clear();
        guard.pending.clear();
        guard.file_bytes = 0;
        let _ = fs::remove_file(&guard.prev_path);
        if let Some(parent) = guard.log_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&guard.log_path, b"")
            .map_err(|_| "Не удалось очистить файл журнала".to_string())?;
        if let Some((file, size)) = open_log_file(&guard.log_path) {
            guard.file = Some(file);
            guard.file_bytes = size;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_direct_server_direct_block_and_skips_probe() {
        let dir = tempfile::tempdir().unwrap();
        let log = TrafficLog::new(dir.path());

        // 1. Proxy connection with FakeIP sniffed to chatgpt.com:443
        log.ingest_core_line(
            "INFO [a1b2c3d4 0ms] inbound/tun[windows-tun]: inbound connection to 198.18.0.5:443",
        );
        log.ingest_core_line(
            "INFO [a1b2c3d4 1ms] router: sniffed protocol: tls, domain: chatgpt.com",
        );
        log.ingest_core_line(
            "INFO [a1b2c3d4 1ms] router: match[4] domain_suffix=chatgpt.com => selected-proxy",
        );
        log.ingest_core_line(
            "INFO [a1b2c3d4 2ms] outbound/http[direct-0]: outbound connection to 198.18.0.5:443",
        );

        // 2. Local direct connection
        log.ingest_core_line(
            "INFO [b2c3d4e5 0ms] inbound/mixed[apps]: inbound connection to ya.ru:443",
        );
        log.ingest_core_line("INFO [b2c3d4e5 1ms] router: match[9] => local-direct");
        log.ingest_core_line(
            "INFO [b2c3d4e5 1ms] outbound/direct[local-direct]: outbound connection to ya.ru:443",
        );

        // 3. Server direct connection
        log.ingest_core_line(
            "INFO [c3d4e5f6 0ms] inbound/mixed[apps]: inbound connection to 2ip.ru:443",
        );
        log.ingest_core_line("INFO [c3d4e5f6 1ms] router: match[3] domain=2ip.ru => server-direct");
        log.ingest_core_line(
            "INFO [c3d4e5f6 2ms] outbound/vless[server-direct]: outbound connection to 2ip.ru:443",
        );

        // 4. Probe connection must be ignored even if matched only by inbound=probe rule
        log.ingest_core_line(
            "INFO[0000] [p0000001 0ms] inbound/mixed[probe]: inbound connection from 127.0.0.1:50000",
        );
        log.ingest_core_line("INFO[0000] [p0000001 1ms] outbound/http[direct-0]: outbound connection to cp.cloudflare.com:443");
        log.ingest_core_line(
            "DEBUG[0000] [p0000002 0ms] router: match[1] inbound=probe auth_user=[home] => home",
        );
        log.ingest_core_line(
            "INFO[0000] [p0000002 1ms] outbound/vless[home]: outbound connection to github.com:443",
        );

        // 5. Upstream HTTP proxy target keeps original destination port (:443) rather than proxy port (:6760)
        log.ingest_core_line(
            "INFO[0001] [e5f6a7b8 0ms] inbound/tun[windows-tun]: inbound connection to 142.250.196.106:443",
        );
        log.ingest_core_line(
            "DEBUG[0001] [e5f6a7b8 1ms] router: sniffed protocol: tls, domain: daily-cloudcode-pa.googleapis.com",
        );
        log.ingest_core_line(
            "DEBUG[0001] [e5f6a7b8 1ms] router: match[6] domain_suffix=googleapis.com => selected-proxy",
        );
        log.ingest_core_line(
            "INFO[0001] [e5f6a7b8 2ms] outbound/http[direct-0]: outbound connection to 173.211.40.175:6760",
        );

        // 5. Blocked connection (sing-box 1.14 format with elapsed prefix & sniff match)
        log.ingest_core_line(
            "INFO[0001] [d4e5f6a7 0ms] inbound/tun[windows-tun]: inbound connection to 198.18.0.9:443",
        );
        log.ingest_core_line("DEBUG[0001] [d4e5f6a7 0ms] router: match[0] => sniff(300ms)");
        log.ingest_core_line(
            "DEBUG[0001] [d4e5f6a7 1ms] router: sniffed protocol: tls, domain: ads.example",
        );
        log.ingest_core_line(
            "DEBUG[0001] [d4e5f6a7 1ms] router: match[2] domain=ads.example => reject",
        );
        log.ingest_core_line("DEBUG[0001] [d4e5f6a7 1ms] router: connection closed: rejected");

        let snap = log.snapshot(50);
        let conns = snap["connections"].as_array().unwrap();
        assert_eq!(conns.len(), 5);
        assert_eq!(conns[0]["route"], "BLOCK");
        assert_eq!(conns[0]["target"], "ads.example:443");
        assert_eq!(conns[1]["route"], "PROXY");
        assert_eq!(conns[1]["target"], "daily-cloudcode-pa.googleapis.com:443");
        assert_eq!(conns[2]["route"], "SERVER_DIRECT");
        assert_eq!(conns[2]["outbound"], "server-direct");
        assert_eq!(conns[3]["route"], "DIRECT");
        assert_eq!(conns[3]["target"], "ya.ru:443");
        assert_eq!(conns[4]["route"], "PROXY");
        assert_eq!(conns[4]["outbound"], "direct-0");
        assert_eq!(conns[4]["target"], "chatgpt.com:443");
        assert_eq!(conns[4]["rule"], "domain_suffix=chatgpt.com");

        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(!text.contains("cp.cloudflare.com"));
        assert!(!text.contains("github.com:443"));
        assert!(text.contains("[CONN] PROXY (direct-0) | chatgpt.com:443"));

        log.clear().unwrap();
        let after = log.snapshot(50);
        assert!(after["connections"].as_array().unwrap().is_empty());
        assert!(after["lines"].as_array().unwrap().is_empty());
    }
}
