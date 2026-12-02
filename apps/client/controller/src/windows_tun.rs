use crate::policy::{process_pattern, tun_dns, Action, Profile};
use serde_json::{json, Value};
use std::path::Path;
use url::{Host, Url};

pub(crate) const DOH_NAME: &str = "dns.quad9.net";
pub(crate) const DOH_ADDRESSES: [&str; 4] =
    ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"];

fn normalized_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
}

pub(crate) fn configure(
    config: &mut Value,
    profile: Profile,
    custom: Action,
    origin: &Url,
    agent_executable: &Path,
    strict: bool,
) -> Result<(), String> {
    let mut tun_inbound = json!({
        "type": "tun", "tag": "windows-tun", "interface_name": "HomeProxy",
        "address": ["172.22.133.1/30", "fdfe:dcba:9877::1/126"],
        "mtu": 1500, "auto_route": true, "strict_route": strict, "stack": "gvisor"
    });
    if !strict {
        let mut excluded: Vec<String> = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "169.254.0.0/16",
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
                let in_base =
                    ip.is_loopback() || a == 10 || (a == 169 && b == 254) || (a == 192 && b == 168);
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
    let port = origin
        .port_or_known_default()
        .ok_or("У сервера нет порта")?;
    let agent_pattern = process_pattern(&normalized_path(agent_executable));
    let mut management = json!({
        "inbound": "windows-tun",
        "process_path_regex": [agent_pattern],
        "port": port, "action": "route", "outbound": "local-direct"
    });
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
    }
    config["route"]["auto_detect_interface"] = json!(true);
    config["route"]["default_domain_resolver"] = json!("bootstrap-dns");
    let mut dns = tun_dns(profile, custom);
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
        if !strict {
            if let Some(Host::Domain(name)) = origin.host() {
                if !name.eq_ignore_ascii_case("localhost")
                    && !name.to_ascii_lowercase().ends_with(".local")
                    && name.contains('.')
                {
                    dns_rules.insert(
                        1,
                        json!({"domain": [name], "action": "route", "server": "bootstrap-dns"}),
                    );
                }
            }
        }
    }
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
        )
        .unwrap();
        assert_eq!(config["inbounds"][1]["strict_route"], true);
        assert_eq!(config["route"]["rules"][0]["action"], "hijack-dns");
        assert_eq!(config["dns"]["rules"][0]["server"], "windows-loopback");
        assert_eq!(config["dns"]["rules"][1]["server"], "fake");
        let bootstrap = &config["route"]["rules"][2];
        assert_eq!(bootstrap["ip_cidr"][0], "9.9.9.9/32");
        assert_eq!(bootstrap["port"], 443);
        assert_eq!(config["outbounds"][3]["domain_resolver"], "bootstrap-dns");
        let control = &config["route"]["rules"][3];
        assert_eq!(control["domain"], json!(["control.example.test"]));
        assert_eq!(control["port"], 8443);
        assert!(control["process_path_regex"][0].as_str().is_some());
        let server_bypass = &config["route"]["rules"][4];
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
                    .join("../../../.tools/sing-box-1.14.4-windows-amd64/sing-box.exe")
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
        )
        .unwrap();
        assert_eq!(config["inbounds"][1]["strict_route"], false);
        assert_eq!(config["route"]["default_domain_resolver"], "bootstrap-dns");
        assert_eq!(config["outbounds"][3]["domain_resolver"], "bootstrap-dns");
        let excluded = config["inbounds"][1]["route_exclude_address"]
            .as_array()
            .unwrap();
        assert!(excluded.iter().any(|v| v == "192.168.0.0/16"));
        let management = &config["route"]["rules"][2];
        assert!(management["process_path_regex"][0]
            .as_str()
            .unwrap()
            .contains("C:\\\\Users"));
        assert!(!management["process_path_regex"][0]
            .as_str()
            .unwrap()
            .contains("\\\\\\\\\\?\\\\"));
        let bypass = &config["route"]["rules"][3];
        assert_eq!(bypass["process_path_regex"].as_array().unwrap().len(), 3);

        let mut domain_config = json!({
            "inbounds": [{"type":"mixed","tag":"apps","listen":"127.0.0.1","listen_port":17770}],
            "outbounds": [
                {"type":"direct","tag":"local-direct"},
                {"type":"block","tag":"unavailable"},
                {"type":"selector","tag":"selected-proxy","outbounds":["unavailable"],"default":"unavailable"}
            ],
            "route": {
                "default_domain_resolver":"system",
                "rules":[{"action":"sniff"},{"action":"route","outbound":"selected-proxy"}]
            }
        });
        configure(
            &mut domain_config,
            Profile::Auto,
            Action::Proxy,
            &Url::parse("https://hp.example.test:8443").unwrap(),
            Path::new(r"C:\Apps\HomeProxy\homeproxy-agent.exe"),
            false,
        )
        .unwrap();
        assert_eq!(
            domain_config["dns"]["rules"][1]["domain"],
            json!(["hp.example.test"])
        );
        assert_eq!(domain_config["dns"]["rules"][1]["server"], "bootstrap-dns");

        let binary = std::env::var_os("HOMEPROXY_TEST_SINGBOX")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../.tools/sing-box-1.14.4-windows-amd64/sing-box.exe")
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
}
