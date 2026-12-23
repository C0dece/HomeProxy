use crate::policy::{process_pattern, tun_dns, Action, CoreSettings, Profile};
use serde_json::{json, Value};
use std::path::Path;
use url::{Host, Url};

pub(crate) const DOH_NAME: &str = "dns.quad9.net";
pub(crate) const DOH_ADDRESSES: [&str; 4] =
    ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"];
pub(crate) const BROWSER_DOH_HOSTS: [&str; 12] = [
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "doh.opendns.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
    "common.dot.dns.yandex.net",
];

fn normalized_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
}

fn build_regular_tun_dns(
    route_rules: &[Value],
    has_server_direct: bool,
    profile: Profile,
    custom: Action,
    origin: &Url,
    core: &CoreSettings,
) -> Value {
    let (proxy_dns_ip, proxy_dns_name) = core.proxy_dns_endpoint();
    let mut servers = vec![
        json!({
            "type": "hosts",
            "tag": "windows-loopback",
            "predefined": {"localhost": ["127.0.0.1", "::1"]}
        }),
        json!({
            "type": "udp",
            "tag": "bootstrap-dns",
            "server": core.bootstrap_dns
        }),
        json!({
            "type": "https",
            "tag": "proxy-dns",
            "server": proxy_dns_ip,
            "path": "/dns-query",
            "tls": {"enabled": true, "server_name": proxy_dns_name},
            "detour": "selected-proxy"
        }),
    ];
    if has_server_direct {
        servers.push(json!({
            "type": "https",
            "tag": "server-dns",
            "server": proxy_dns_ip,
            "path": "/dns-query",
            "tls": {"enabled": true, "server_name": proxy_dns_name},
            "detour": "server-direct"
        }));
    }

    let mut dns_rules = vec![json!({
        "domain": ["localhost"],
        "action": "route",
        "server": "windows-loopback"
    })];
    if let Some(Host::Domain(name)) = origin.host() {
        if !name.eq_ignore_ascii_case("localhost")
            && !name.to_ascii_lowercase().ends_with(".local")
            && name.contains('.')
        {
            dns_rules.push(json!({
                "domain": [name],
                "action": "route",
                "server": "bootstrap-dns"
            }));
        }
    }
    if core.strip_https_dns {
        // Strip HTTPS/SVCB/AAAA records so Chromium does not adopt ECH/h3 or stall on IPv6 over IPv4 proxies.
        dns_rules.push(json!({
            "query_type": ["HTTPS", "SVCB", "AAAA"],
            "action": "predefined",
            "rcode": "NOERROR"
        }));
    }

    for rule in route_rules {
        if rule.get("inbound").is_some()
            || rule.get("process_path_regex").is_some()
            || rule.get("ip_cidr").is_some()
            || rule.get("port").is_some()
        {
            continue;
        }
        if let Some(rule_sets) = rule.get("rule_set") {
            let is_dns_bucket = rule_sets.as_array().is_some_and(|arr| {
                arr.iter().any(|tag| {
                    tag.as_str()
                        .is_some_and(|t| t.contains("-domain-") || t.contains("-suffix-"))
                })
            });
            if !is_dns_bucket {
                continue;
            }
            let mut dns_rule = match rule["action"].as_str() {
                Some("reject") => json!({"action": "reject"}),
                Some("route") => {
                    let server = match rule["outbound"].as_str() {
                        Some("local-direct") => "bootstrap-dns",
                        Some("selected-proxy") => "proxy-dns",
                        Some("server-direct") if has_server_direct => "server-dns",
                        _ => continue,
                    };
                    json!({"action": "route", "server": server})
                }
                _ => continue,
            };
            dns_rule["rule_set"] = rule_sets.clone();
            dns_rules.push(dns_rule);
            continue;
        }
        let has_domain = rule.get("domain").is_some();
        let has_suffix = rule.get("domain_suffix").is_some();
        if !has_domain && !has_suffix {
            continue;
        }
        let mut dns_rule = match rule["action"].as_str() {
            Some("reject") => json!({"action": "reject"}),
            Some("route") => {
                let server = match rule["outbound"].as_str() {
                    Some("local-direct") => "bootstrap-dns",
                    Some("selected-proxy") => "proxy-dns",
                    Some("server-direct") if has_server_direct => "server-dns",
                    _ => continue,
                };
                json!({"action": "route", "server": server})
            }
            _ => continue,
        };
        if let Some(domains) = rule.get("domain") {
            dns_rule["domain"] = domains.clone();
        }
        if let Some(suffixes) = rule.get("domain_suffix") {
            dns_rule["domain_suffix"] = suffixes.clone();
        }
        dns_rules.push(dns_rule);
    }

    let final_server = match (profile, custom) {
        (Profile::DirectInternet, _) | (Profile::Custom, Action::LocalDirect | Action::Block) => {
            "bootstrap-dns"
        }
        (Profile::Custom, Action::ServerDirect) if has_server_direct => "server-dns",
        _ => "proxy-dns",
    };

    let mut dns = json!({
        "servers": servers,
        "rules": dns_rules,
        "final": final_server,
        "cache_capacity": core.dns_cache_capacity,
        "reverse_mapping": true
    });
    if core.dns_strategy != "auto" {
        dns["strategy"] = json!(core.dns_strategy);
    }
    dns
}

pub(crate) fn configure(
    config: &mut Value,
    profile: Profile,
    custom: Action,
    origin: &Url,
    agent_executable: &Path,
    strict: bool,
    core: &CoreSettings,
) -> Result<(), String> {
    let mut tun_inbound = json!({
        "type": "tun", "tag": "windows-tun", "interface_name": "HomeProxy",
        "address": ["172.22.133.1/30", "fdfe:dcba:9877::1/126"],
        "mtu": core.tun_mtu, "auto_route": true, "strict_route": strict,
        "stack": if strict { "gvisor" } else { core.tun_stack.as_str() }
    });
    if !strict {
        let mut excluded: Vec<String> = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/14",
            "172.20.0.0/15",
            "172.23.0.0/16",
            "172.24.0.0/13",
            "192.168.0.0/16",
            "::1/128",
            "fe80::/10",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        match origin.host() {
            Some(Host::Ipv4(ip)) => {
                let [a, b, _, _] = ip.octets();
                let in_tun_subnet =
                    (u32::from(ip) & !3u32) == u32::from(std::net::Ipv4Addr::new(172, 22, 133, 0));
                let in_base = ip.is_loopback()
                    || a == 10
                    || (a == 169 && b == 254)
                    || (a == 172 && (16..=31).contains(&b) && b != 22)
                    || (a == 192 && b == 168);
                if !in_base && !in_tun_subnet {
                    excluded.push(format!("{ip}/32"));
                }
            }
            Some(Host::Ipv6(ip)) => {
                let segs = ip.segments();
                let in_tun_subnet = segs[0] == 0xfdfe
                    && segs[1] == 0xdcba
                    && segs[2] == 0x9877
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0
                    && segs[6] == 0
                    && (segs[7] & !3u16) == 0;
                let in_base = ip.is_loopback() || (segs[0] & 0xffc0) == 0xfe80;
                if !in_base && !in_tun_subnet {
                    excluded.push(format!("{ip}/128"));
                }
            }
            _ => {}
        }
        tun_inbound["route_exclude_address"] = json!(excluded);
    }
    config["inbounds"]
        .as_array_mut()
        .ok_or("Отсутствуют входы ядра")?
        .push(tun_inbound);
    let rules = config["route"]["rules"]
        .as_array_mut()
        .ok_or("Отсутствуют правила маршрутизации")?;
    rules.insert(
        0,
        json!({"inbound":"windows-tun", "port":53, "action":"hijack-dns"}),
    );
    rules.insert(
        1,
        json!({"inbound":"windows-tun", "port":853, "action":"reject"}),
    );
    let port = origin
        .port_or_known_default()
        .ok_or("У сервера нет порта")?;
    let agent_pattern = process_pattern(&normalized_path(agent_executable));
    let mut management = if strict {
        json!({
            "inbound": "windows-tun",
            "process_path_regex": [agent_pattern],
            "port": port, "action": "route", "outbound": "local-direct"
        })
    } else {
        json!({
            "inbound": "windows-tun",
            "port": port, "action": "route", "outbound": "local-direct"
        })
    };
    match origin.host().ok_or("У сервера нет адреса")? {
        Host::Domain(name) => management["domain"] = json!([name]),
        Host::Ipv4(ip) => management["ip_cidr"] = json!([format!("{ip}/32")]),
        Host::Ipv6(ip) => management["ip_cidr"] = json!([format!("{ip}/128")]),
    }
    let sniff = rules
        .iter()
        .position(|rule| rule["action"] == "sniff")
        .ok_or("Отсутствует правило распознавания домена")?;
    rules.insert(sniff + 1, management);
    let mut bypass_index = sniff + 2;
    if strict {
        let addresses =
            DOH_ADDRESSES.map(|ip| format!("{ip}/{}", if ip.contains(':') { 128 } else { 32 }));
        rules.insert(
            sniff + 1,
            json!({
                "inbound": "windows-tun", "process_path_regex": [agent_pattern],
                "ip_cidr": addresses, "port": 443, "network": "tcp",
                "action": "route", "outbound": "local-direct"
            }),
        );
        bypass_index = sniff + 3;
    }
    if let Some(exe_dir) = agent_executable.parent() {
        let server_pattern =
            process_pattern(&normalized_path(&exe_dir.join("homeproxy-server.exe")));
        let core_pattern = process_pattern(&normalized_path(&exe_dir.join("sing-box.exe")));
        let mut bypass_patterns = Vec::with_capacity(3);
        if !strict {
            bypass_patterns.push(agent_pattern.clone());
        }
        bypass_patterns.push(server_pattern);
        bypass_patterns.push(core_pattern);
        rules.insert(
            bypass_index,
            json!({
                "inbound": "windows-tun",
                "process_path_regex": bypass_patterns,
                "action": "route",
                "outbound": "local-direct"
            }),
        );
        bypass_index += 1;
    }
    if core.block_browser_doh {
        // Reject browser DoH endpoints so browsers fall back to system DNS hijacked by TUN.
        rules.insert(
            bypass_index,
            json!({
                "inbound": "windows-tun",
                "domain": BROWSER_DOH_HOSTS,
                "port": 443,
                "action": "reject"
            }),
        );
    }
    config["route"]["auto_detect_interface"] = json!(true);
    config["route"]["default_domain_resolver"] = json!("bootstrap-dns");
    let has_server_direct = config["outbounds"]
        .as_array()
        .is_some_and(|outs| outs.iter().any(|o| o["tag"] == "server-direct"));
    let dns = if strict {
        let mut dns = tun_dns(profile, custom, core);
        dns["servers"]
            .as_array_mut()
            .ok_or("Отсутствуют серверы DNS Windows TUN")?
            .push(json!({
                "type": "hosts", "tag": "windows-loopback",
                "predefined": {"localhost": ["127.0.0.1", "::1"]}
            }));
        dns["servers"]
            .as_array_mut()
            .ok_or("Отсутствуют серверы DNS Windows TUN")?
            .push(
                json!({"type": "https", "tag": "bootstrap-dns", "server": DOH_ADDRESSES[0],
                "path": "/dns-query", "tls": {"enabled": true, "server_name": DOH_NAME}}),
            );
        {
            let dns_rules = dns["rules"]
                .as_array_mut()
                .ok_or("Отсутствуют правила DNS Windows TUN")?;
            dns_rules.insert(
                0,
                json!({"domain": ["localhost"], "action": "route", "server": "windows-loopback"}),
            );
        }
        dns
    } else {
        let route_rules = config["route"]["rules"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        build_regular_tun_dns(
            route_rules,
            has_server_direct,
            profile,
            custom,
            origin,
            core,
        )
    };
    for outbound in config["outbounds"]
        .as_array_mut()
        .ok_or("Отсутствуют выходы ядра")?
    {
        if !matches!(outbound["type"].as_str(), Some("vless" | "http")) {
            continue;
        }
        if let Some(server) = outbound["server"]
            .as_str()
            .filter(|host| host.parse::<std::net::IpAddr>().is_err())
        {
            outbound["domain_resolver"] = json!(if server
                .trim_end_matches('.')
                .eq_ignore_ascii_case("localhost")
            {
                "windows-loopback"
            } else {
                "bootstrap-dns"
            });
        }
    }
    config["dns"] = dns;
    Ok(())
}

pub(crate) fn with_fresh_interface(config: &Value) -> Result<Value, String> {
    let mut runtime = config.clone();
    let inbound = runtime["inbounds"]
        .as_array_mut()
        .and_then(|inbounds| {
            inbounds
                .iter_mut()
                .find(|inbound| inbound["tag"] == "windows-tun")
        })
        .ok_or("Отсутствует вход Windows TUN")?;
    let mut id = [0; 8];
    getrandom::fill(&mut id).map_err(|_| "Не удалось создать имя адаптера Windows TUN")?;
    // Wintun derives the adapter GUID from the name. Windows can still reserve
    // the old GUID after the previous core exits.
    inbound["interface_name"] = json!(format!("HomeProxy-{:016x}", u64::from_be_bytes(id)));
    Ok(runtime)
}

#[cfg(windows)]
pub(crate) fn check_elevation() -> Result<(), String> {
    use std::{mem::size_of, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    let mut token = null_mut();
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut bytes = 0;
    let elevated = unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err("Не удалось проверить права системной маршрутизации".into());
        }
        let result = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut bytes,
        );
        CloseHandle(token);
        result != 0 && elevation.TokenIsElevated != 0
    };
    if elevated {
        Ok(())
    } else {
        Err("Windows TUN требует запуска контроллера с правами администратора".into())
    }
}

#[cfg(not(windows))]
pub(crate) fn check_elevation() -> Result<(), String> {
    Err("Этот режим TUN доступен только на Windows".into())
}

#[cfg(windows)]
pub(crate) fn flush_dns_cache() {
    use std::{
        os::windows::process::CommandExt,
        process::{Command, Stdio},
    };
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new("ipconfig.exe")
        .arg("/flushdns")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[cfg(not(windows))]
pub(crate) fn flush_dns_cache() {}

#[cfg(any(windows, test))]
fn parse_conflicting_tun_dns(output: &str) -> Option<String> {
    let mut current_iface: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            if let (Some(start), Some(end)) = (trimmed.find('"'), trimmed.rfind('"')) {
                if end > start {
                    current_iface = Some(trimmed[start + 1..end].trim().to_string());
                    continue;
                }
            }
            current_iface = None;
            continue;
        }
        let Some(iface) = current_iface.as_deref() else {
            continue;
        };
        for token in trimmed.split_whitespace() {
            if let Ok(ip) = token.parse::<std::net::Ipv4Addr>() {
                let [a, b, _, _] = ip.octets();
                if a == 198
                    && (b == 18 || b == 19)
                    && !iface.to_ascii_lowercase().starts_with("homeproxy")
                {
                    return Some(if iface.is_empty() || iface.contains('\u{FFFD}') {
                        "другой VPN-клиент".to_string()
                    } else {
                        iface.to_string()
                    });
                }
            }
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn detect_conflicting_tun() -> Option<String> {
    use std::{
        os::windows::process::CommandExt,
        process::{Command, Stdio},
    };
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new("netsh.exe")
        .args(["interface", "ipv4", "show", "dnsservers"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_conflicting_tun_dns(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(not(windows))]
pub(crate) fn detect_conflicting_tun() -> Option<String> {
    None
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::{
        io::Write,
        path::PathBuf,
        process::{Command, Stdio},
    };

    #[test]
    fn windows_tun_limits_control_traffic_and_passes_core_validation() {
        let mut config = json!({
            "inbounds": [{"type":"mixed","tag":"apps","listen":"127.0.0.1","listen_port":17770}],
            "outbounds": [
                {"type":"direct","tag":"local-direct"},
                {"type":"block","tag":"unavailable"},
                {"type":"selector","tag":"selected-proxy","outbounds":["unavailable"],"default":"unavailable"},
                {"type":"http","tag":"named-backup","server":"proxy.example.test","server_port":3128}
            ],
            "route": {
                "default_domain_resolver":"system",
                "rules":[{"action":"sniff"},{"action":"route","outbound":"selected-proxy"}]
            }
        });
        configure(
            &mut config,
            Profile::Auto,
            Action::Proxy,
            &Url::parse("https://control.example.test:8443").unwrap(),
            Path::new(r"C:\Program Files\HomeProxy\homeproxy-agent.exe"),
            true,
            &CoreSettings::default(),
        )
        .unwrap();
        assert_eq!(config["inbounds"][1]["strict_route"], true);
        assert_eq!(config["inbounds"][1]["mtu"], 1400);
        assert_eq!(config["inbounds"][1]["stack"], "gvisor");
        assert_eq!(config["route"]["rules"][0]["action"], "hijack-dns");
        assert_eq!(config["route"]["rules"][1]["port"], 853);
        assert_eq!(config["route"]["rules"][1]["action"], "reject");
        assert_eq!(config["dns"]["rules"][0]["server"], "windows-loopback");
        assert_eq!(config["dns"]["rules"][1]["server"], "fake");
        let bootstrap = &config["route"]["rules"][3];
        assert_eq!(bootstrap["ip_cidr"][0], "9.9.9.9/32");
        assert_eq!(bootstrap["port"], 443);
        assert_eq!(config["outbounds"][3]["domain_resolver"], "bootstrap-dns");
        let control = &config["route"]["rules"][4];
        assert_eq!(control["domain"], json!(["control.example.test"]));
        assert_eq!(control["port"], 8443);
        assert!(control["process_path_regex"][0].as_str().is_some());
        let server_bypass = &config["route"]["rules"][5];
        assert_eq!(server_bypass["inbound"], "windows-tun");
        assert_eq!(server_bypass["action"], "route");
        assert_eq!(server_bypass["outbound"], "local-direct");
        let bypass_regexes = server_bypass["process_path_regex"].as_array().unwrap();
        assert_eq!(bypass_regexes.len(), 2);
        assert!(bypass_regexes[0]
            .as_str()
            .unwrap()
            .contains("homeproxy-server\\.exe"));
        assert!(bypass_regexes[1]
            .as_str()
            .unwrap()
            .contains("sing-box\\.exe"));
        let doh_reject = &config["route"]["rules"][6];
        assert_eq!(doh_reject["action"], "reject");
        assert_eq!(doh_reject["port"], 443);
        let first = with_fresh_interface(&config).unwrap();
        let second = with_fresh_interface(&config).unwrap();
        let first_name = first["inbounds"][1]["interface_name"].as_str().unwrap();
        assert!(first_name.starts_with("HomeProxy-"));
        assert_ne!(
            first["inbounds"][1]["interface_name"],
            second["inbounds"][1]["interface_name"]
        );
        assert_eq!(config["inbounds"][1]["interface_name"], "HomeProxy");
        let binary = std::env::var_os("HOMEPROXY_TEST_SINGBOX")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../.tools/sing-box-1.14.11-windows-amd64/sing-box.exe")
            });
        if binary.exists() {
            let mut child = Command::new(binary)
                .args(["check", "-c", "stdin"])
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(first.to_string().as_bytes())
                .unwrap();
            let result = child.wait_with_output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }

    #[test]
    fn windows_tun_regular_mode_excludes_lan_and_passes_core_validation() {
        let mut config = json!({
            "inbounds": [{"type":"mixed","tag":"apps","listen":"127.0.0.1","listen_port":17770}],
            "outbounds": [
                {"type":"direct","tag":"local-direct"},
                {"type":"block","tag":"unavailable"},
                {"type":"selector","tag":"selected-proxy","outbounds":["unavailable"],"default":"unavailable"},
                {"type":"http","tag":"named-backup","server":"proxy.example.test","server_port":3128}
            ],
            "route": {
                "default_domain_resolver":"system",
                "rules":[{"action":"sniff"},{"action":"route","outbound":"selected-proxy"}]
            }
        });
        configure(
            &mut config,
            Profile::DirectInternet,
            Action::LocalDirect,
            &Url::parse("https://192.168.1.50:8443").unwrap(),
            Path::new(r"\\?\C:\Users\codece\AppData\Local\HomeProxy Agent\homeproxy-agent.exe"),
            false,
            &CoreSettings::default(),
        )
        .unwrap();
        assert_eq!(config["inbounds"][1]["strict_route"], false);
        assert_eq!(config["inbounds"][1]["stack"], "mixed");
        assert_eq!(config["route"]["default_domain_resolver"], "bootstrap-dns");
        assert_eq!(config["outbounds"][3]["domain_resolver"], "bootstrap-dns");
        let excluded = config["inbounds"][1]["route_exclude_address"]
            .as_array()
            .unwrap();
        assert!(excluded.iter().any(|v| v == "172.16.0.0/14"));
        assert!(excluded.iter().any(|v| v == "192.168.0.0/16"));
        let management = &config["route"]["rules"][3];
        assert!(management.get("process_path_regex").is_none());
        assert_eq!(management["ip_cidr"], json!(["192.168.1.50/32"]));
        let bypass = &config["route"]["rules"][4];
        assert!(bypass["process_path_regex"][0]
            .as_str()
            .unwrap()
            .contains("C:\\\\Users"));
        assert!(!bypass["process_path_regex"][0]
            .as_str()
            .unwrap()
            .contains("\\\\\\\\\\?\\\\"));
        assert_eq!(bypass["process_path_regex"].as_array().unwrap().len(), 3);
        let doh_reject = &config["route"]["rules"][5];
        assert_eq!(doh_reject["action"], "reject");
        assert_eq!(doh_reject["port"], 443);

        let mut domain_config = json!({
            "inbounds": [{"type":"mixed","tag":"apps","listen":"127.0.0.1","listen_port":17770}],
            "outbounds": [
                {"type":"direct","tag":"local-direct"},
                {"type":"block","tag":"unavailable"},
                {"type":"selector","tag":"selected-proxy","outbounds":["unavailable"],"default":"unavailable"}
            ],
            "route": {
                "default_domain_resolver":"system",
                "rules":[
                    {"action":"sniff"},
                    {"domain_suffix":["ozon.ru","ozone.ru"],"action":"route","outbound":"local-direct"},
                    {"domain_suffix":["chatgpt.com"],"action":"route","outbound":"selected-proxy"},
                    {"action":"route","outbound":"selected-proxy"}
                ]
            }
        });
        configure(
            &mut domain_config,
            Profile::DirectInternet,
            Action::LocalDirect,
            &Url::parse("https://hp.example.test:8443").unwrap(),
            Path::new(r"C:\Apps\HomeProxy\homeproxy-agent.exe"),
            false,
            &CoreSettings::default(),
        )
        .unwrap();
        assert!(!domain_config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["type"] == "fakeip"));
        assert_eq!(domain_config["dns"]["final"], "bootstrap-dns");
        assert_eq!(domain_config["dns"]["cache_capacity"], 4096);
        assert_eq!(domain_config["dns"]["strategy"], "ipv4_only");
        assert_eq!(domain_config["dns"]["reverse_mapping"], true);
        assert_eq!(domain_config["dns"]["servers"][1]["type"], "udp");
        assert_eq!(domain_config["dns"]["servers"][1]["server"], "8.8.8.8");
        assert_eq!(domain_config["dns"]["servers"][2]["server"], "1.1.1.1");
        assert_eq!(
            domain_config["dns"]["servers"][2]["tls"]["server_name"],
            "cloudflare-dns.com"
        );
        assert_eq!(
            domain_config["dns"]["rules"][1]["domain"],
            json!(["hp.example.test"])
        );
        assert_eq!(domain_config["dns"]["rules"][1]["server"], "bootstrap-dns");
        assert_eq!(
            domain_config["dns"]["rules"][2]["query_type"],
            json!(["HTTPS", "SVCB", "AAAA"])
        );
        assert_eq!(domain_config["dns"]["rules"][2]["action"], "predefined");
        assert_eq!(
            domain_config["dns"]["rules"][3]["domain_suffix"],
            json!(["ozon.ru", "ozone.ru"])
        );
        assert_eq!(domain_config["dns"]["rules"][3]["server"], "bootstrap-dns");
        assert_eq!(
            domain_config["dns"]["rules"][4]["domain_suffix"],
            json!(["chatgpt.com"])
        );
        assert_eq!(domain_config["dns"]["rules"][4]["server"], "proxy-dns");

        let binary = std::env::var_os("HOMEPROXY_TEST_SINGBOX")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../.tools/sing-box-1.14.11-windows-amd64/sing-box.exe")
            });
        if binary.exists() {
            for cfg in [config, domain_config] {
                let mut child = Command::new(&binary)
                    .args(["check", "-c", "stdin"])
                    .stdin(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(cfg.to_string().as_bytes())
                    .unwrap();
                let result = child.wait_with_output().unwrap();
                assert!(
                    result.status.success(),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
        }
    }

    #[test]
    fn detects_conflicting_fake_ip_tun_from_netsh_output() {
        let ru_output = concat!(
            "Настройка интерфейса \"Mihomo\"\n",
            "    Статически настроенные DNS-серверы:    198.18.0.2\n",
            "Настройка интерфейса \"Radmin VPN\"\n",
            "    DNS-серверы со статической настройкой:    Нет\n",
            "Настройка интерфейса \"Ethernet\"\n",
            "    DNS-серверы с настройкой через DHCP:  10.48.5.6\n",
            "                                          172.16.0.3\n",
        );
        assert_eq!(
            parse_conflicting_tun_dns(ru_output).as_deref(),
            Some("Mihomo")
        );

        let en_homeproxy_only = concat!(
            "Configuration for interface \"HomeProxy-abcd\"\n",
            "    Statically Configured DNS Servers:    198.18.0.2\n",
            "Configuration for interface \"Ethernet\"\n",
            "    DNS servers configured through DHCP:  1.1.1.1\n",
        );
        assert_eq!(parse_conflicting_tun_dns(en_homeproxy_only), None);
    }

    #[test]
    fn windows_tun_regular_mode_maps_rule_sets_into_dns_and_passes_core_validation() {
        let dir = tempfile::tempdir().unwrap();
        let remote = crate::policy::Configuration {
            client_updates_paused: false,
            can_edit_global: false,
            api: 1,
            device_id: "dev1".into(),
            revision: 1,
            rules: vec![],
            groups: vec![],
            home: crate::policy::ServerEndpoint {
                host: "127.0.0.1".into(),
                port: 8443,
                id: "11111111-1111-1111-1111-111111111111".into(),
                direct_id: "22222222-2222-2222-2222-222222222222".into(),
                server_name: "localhost".into(),
                public_key: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0".into(),
                short_id: "0123456789abcdef".into(),
            },
            proxies: vec![],
            probe_url: "http://127.0.0.1:80/probe".into(),
        };
        let mut generated = crate::policy::generate_with_rule_sets(
            &remote,
            &[],
            &[],
            Profile::Auto,
            Action::Proxy,
            &crate::policy::Ports {
                proxy: 17770,
                probe: 17775,
                control: 17776,
                listen: crate::policy::ProxyListen::default(),
            },
            "secret",
            &CoreSettings::default(),
            Some(dir.path()),
        );
        for (path, doc) in &generated.rule_sets {
            std::fs::write(path, serde_json::to_vec(doc).unwrap()).unwrap();
        }
        let origin = Url::parse("https://vpn.example.com:8443").unwrap();
        configure(
            &mut generated.config,
            Profile::Auto,
            Action::Proxy,
            &origin,
            Path::new(r"C:\Program Files\HomeProxy\homeproxy-agent.exe"),
            false,
            &CoreSettings::default(),
        )
        .unwrap();
        let dns_rules = generated.config["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules
            .iter()
            .any(|r| r["rule_set"] == json!(["hp-rs-local-suffix-proxy"])
                && r["server"] == "proxy-dns"));
        assert!(dns_rules.iter().any(|r| r["rule_set"]
            == json!(["hp-rs-local-suffix-local-direct"])
            && r["server"] == "bootstrap-dns"));
        assert!(!dns_rules.iter().any(|r| {
            r["rule_set"].as_array().is_some_and(|arr| {
                arr.iter().any(|t| {
                    t.as_str()
                        .is_some_and(|s| s.contains("-proc-") || s.contains("-ip-"))
                })
            })
        }));

        let binary = std::env::var_os("HOMEPROXY_TEST_SINGBOX")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../.tools/sing-box-1.14.11-windows-amd64/sing-box.exe")
            });
        if binary.exists() {
            let mut child = Command::new(&binary)
                .args(["check", "-c", "stdin"])
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(generated.config.to_string().as_bytes())
                .unwrap();
            let result = child.wait_with_output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }
}
