use crate::policy::{
    generate, generate_custom, parse_web, tun_dns, Action, Configuration, CoreSettings,
    CustomProxy, Ports, Profile, ProxyListen, Rule, ServiceGroup,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MobileConfig {
    remote: Option<Configuration>,
    #[serde(default)]
    local: Vec<Rule>,
    #[serde(default)]
    local_groups: Vec<ServiceGroup>,
    #[serde(default)]
    config_mode: String,
    #[serde(default)]
    custom_proxy: Option<CustomProxy>,
    #[serde(default)]
    excluded_apps: Vec<String>,
    #[serde(default)]
    core_settings: Option<CoreSettings>,
    profile: Profile,
    custom: Action,
    probe_port: u16,
    control_port: u16,
    secret: String,
    #[serde(default)]
    debug_loopback: bool,
}

pub fn render(raw: &str) -> Result<Value, String> {
    let mut input: MobileConfig =
        serde_json::from_str(raw).map_err(|_| "Некорректная конфигурация VPN")?;
    let mut core = input
        .core_settings
        .unwrap_or_else(CoreSettings::for_android);
    core.validate()?;
    for rule in &mut input.local {
        rule.normalize()?;
    }
    for group in &mut input.local_groups {
        group.entries.retain(|entry| entry.kind != "process");
        group.validate()?;
    }
    let ports = Ports {
        proxy: 0,
        probe: input.probe_port,
        control: input.control_port,
        listen: ProxyListen::default(),
    };
    let mut has_locked = false;
    let mut local_direct_packages: Vec<String> = Vec::new();
    let generated = if input.config_mode == "custom" {
        let mut cp = input
            .custom_proxy
            .ok_or("Укажите параметры своего прокси")?;
        cp.validate()?;
        let effective =
            crate::policy::effective_rules(&[], &[], &input.local_groups, &input.local);
        let mut seen_pkg = std::collections::HashSet::new();
        for rule in effective {
            if rule.kind == "package"
                && seen_pkg.insert(rule.pattern.clone())
                && rule.action == Action::LocalDirect
            {
                local_direct_packages.push(rule.pattern);
            }
        }
        generate_custom(
            &cp,
            &input.local_groups,
            &input.local,
            input.profile,
            input.custom,
            &ports,
            &input.secret,
            &core,
        )
    } else {
        let mut remote = input.remote.ok_or("Некорректная конфигурация VPN")?;
        parse_web(&remote.probe_url, input.debug_loopback)?;
        if remote.api != 1 || remote.revision == 0 || remote.proxies.len() > 16 {
            return Err("Несовместимая конфигурация VPN".into());
        }
        remote.rules.retain(|rule| rule.kind != "process");
        for rule in &mut remote.rules {
            rule.normalize()?;
        }
        for group in &mut remote.groups {
            group.entries.retain(|entry| entry.kind != "process");
            for entry in &mut group.entries {
                entry.normalize()?;
            }
        }
        has_locked = remote.rules.iter().any(|rule| rule.locked)
            || remote.groups.iter().any(|group| group.locked);
        if !has_locked {
            let effective = crate::policy::effective_rules(
                &remote.rules,
                &remote.groups,
                &input.local_groups,
                &input.local,
            );
            let mut seen_pkg = std::collections::HashSet::new();
            for rule in effective {
                if rule.kind == "package"
                    && seen_pkg.insert(rule.pattern.clone())
                    && rule.action == Action::LocalDirect
                {
                    local_direct_packages.push(rule.pattern);
                }
            }
        }
        generate(
            &remote,
            &input.local_groups,
            &input.local,
            input.profile,
            input.custom,
            &ports,
            &input.secret,
            &core,
        )
    };
    let mut config = generated.config;
    config["log"] = json!({"level": core.log_level, "timestamp": false});
    let mut tun = json!({
        "type": "tun", "tag": "vpn",
        "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "mtu": core.tun_mtu, "auto_route": true, "strict_route": true, "stack": core.tun_stack
    });
    let mut excluded_apps = input.excluded_apps.clone();
    if !has_locked {
        // Любые пакеты с эффективным правилом LOCAL_DIRECT выводим из Android VPN
        // через exclude_package, чтобы приложение (напр. Max) не видело активный VPN/прокси
        // и его трафик (включая UDP/QUIC/WebRTC) шёл напрямую мимо TUN.
        for pkg in local_direct_packages {
            if !excluded_apps.contains(&pkg) {
                excluded_apps.push(pkg);
            }
        }
        if !excluded_apps.is_empty() {
            tun["exclude_package"] = json!(excluded_apps);
        }
    }
    let inbounds = config["inbounds"]
        .as_array_mut()
        .ok_or("Отсутствуют входы")?;
    inbounds.retain(|item| item["tag"] == "probe");
    inbounds.push(tun);

    let default_action = match input.profile {
        Profile::DirectInternet => Action::LocalDirect,
        Profile::Custom => input.custom,
        _ => Action::Proxy,
    };

    let mut direct_hosts: Vec<String> = Vec::new();
    for outbound in config["outbounds"]
        .as_array_mut()
        .ok_or("Отсутствуют выходы ядра")?
    {
        if !matches!(outbound["type"].as_str(), Some("vless" | "http" | "socks")) {
            continue;
        }
        if let Some(server) = outbound["server"]
            .as_str()
            .filter(|host| !host.is_empty() && host.parse::<std::net::IpAddr>().is_err())
        {
            let host = server.to_string();
            outbound["domain_resolver"] = json!("system");
            if !direct_hosts.contains(&host) {
                direct_hosts.push(host);
            }
        }
    }

    let orig_rules = config["route"]["rules"]
        .as_array()
        .ok_or("Отсутствуют правила")?
        .clone();
    let mut rules: Vec<Value> = vec![
        json!({"inbound": "vpn", "action": "sniff", "timeout": format!("{}ms", core.sniff_timeout_ms)}),
        json!({"inbound": "vpn", "protocol": "dns", "action": "hijack-dns"}),
        json!({"inbound": "vpn", "port": 853, "action": "reject"}),
    ];
    if core.block_browser_doh {
        rules.push(json!({
            "inbound": "vpn",
            "domain": crate::windows_tun::BROWSER_DOH_HOSTS,
            "port": 443,
            "action": "reject"
        }));
    }

    for rule in orig_rules {
        if rule["inbound"]
            .as_str()
            .is_some_and(|tag| tag.starts_with("browser-"))
            || rule["action"] == "sniff"
            || (rule["network"] == "udp"
                && rule["action"] == "reject"
                && rule.get("inbound").is_none()
                && rule.get("port").is_none()
                && rule.get("domain").is_none()
                && rule.get("domain_suffix").is_none()
                && rule.get("package_name").is_none()
                && rule.get("ip_cidr").is_none())
        {
            continue;
        }
        let has_selectors = rule.get("domain").is_some()
            || rule.get("domain_suffix").is_some()
            || rule.get("package_name").is_some()
            || rule.get("ip_cidr").is_some();
        let is_fallback = rule.get("inbound").is_none()
            && !has_selectors
            && rule.get("network").is_none()
            && rule.get("protocol").is_none()
            && rule.get("port").is_none();

        if core.block_quic
            && rule["inbound"].is_null()
            && rule["action"] == "route"
            && rule["outbound"] == "selected-proxy"
            && has_selectors
        {
            let mut quic_block = json!({"network": "udp", "port": 443, "action": "reject"});
            for key in ["domain", "domain_suffix", "package_name", "ip_cidr"] {
                if let Some(val) = rule.get(key) {
                    quic_block[key] = val.clone();
                }
            }
            rules.push(quic_block);
        }
        if core.block_quic && is_fallback && default_action != Action::LocalDirect {
            // Keep Android system push (FCM/mtalk), connectivity checks, and NTP direct
            // so notifications arrive immediately and are not buffered until VPN stops.
            rules.push(json!({
                "network": "tcp",
                "port": [5228, 5229, 5230],
                "action": "route",
                "outbound": "local-direct"
            }));
            rules.push(json!({
                "domain_suffix": ["mtalk.google.com"],
                "action": "route",
                "outbound": "local-direct"
            }));
            rules.push(json!({
                "domain": [
                    "connectivitycheck.gstatic.com",
                    "connectivitycheck.android.com",
                    "clients3.google.com"
                ],
                "action": "route",
                "outbound": "local-direct"
            }));
            rules.push(json!({
                "network": "udp",
                "port": 123,
                "action": "route",
                "outbound": "local-direct"
            }));
            // Block QUIC (UDP:443) only instead of killing all UDP traffic on the phone.
            rules.push(json!({"network": "udp", "port": 443, "action": "reject"}));
        }
        rules.push(rule);
    }

    config["dns"] =
        build_android_tun_dns(&rules, &direct_hosts, input.profile, input.custom, &core);
    config["route"]["rules"] = Value::Array(rules);
    Ok(
        json!({"config": config, "candidates": generated.candidates.iter()
        .map(|item| json!({"tag": item.tag, "name": item.name})).collect::<Vec<_>>()}),
    )
}

fn build_android_tun_dns(
    route_rules: &[Value],
    direct_hosts: &[String],
    profile: Profile,
    custom: Action,
    core: &CoreSettings,
) -> Value {
    let mut base_dns = tun_dns(profile, custom, core);
    let mut dns_rules = Vec::new();
    if core.strip_https_dns {
        let query_types = if core.dns_strategy == "ipv4_only" {
            json!(["HTTPS", "SVCB", "AAAA"])
        } else {
            json!(["HTTPS", "SVCB"])
        };
        dns_rules.push(json!({
            "query_type": query_types,
            "action": "predefined",
            "rcode": "NOERROR"
        }));
    }
    if !direct_hosts.is_empty() {
        dns_rules.push(json!({
            "domain": direct_hosts,
            "action": "route",
            "server": "system"
        }));
    }
    for rule in route_rules {
        if rule.get("inbound").is_some()
            || rule.get("ip_cidr").is_some()
            || rule.get("port").is_some()
            || rule.get("network").is_some()
            || rule.get("protocol").is_some()
        {
            continue;
        }
        let has_selectors = rule.get("domain").is_some()
            || rule.get("domain_suffix").is_some()
            || rule.get("package_name").is_some();
        if !has_selectors {
            continue;
        }
        let mut entry = match rule["action"].as_str() {
            Some("reject") => json!({"action": "reject"}),
            Some("route") => match rule["outbound"].as_str() {
                Some("local-direct") => json!({"action": "route", "server": "system"}),
                Some("selected-proxy" | "server-direct") => json!({
                    "query_type": ["A", "AAAA"],
                    "action": "route",
                    "server": "fake",
                    "rewrite_ttl": 60
                }),
                _ => continue,
            },
            _ => continue,
        };
        for key in ["domain", "domain_suffix", "package_name"] {
            if let Some(val) = rule.get(key) {
                entry[key] = val.clone();
            }
        }
        dns_rules.push(entry);
    }

    let direct_default = matches!(
        (profile, custom),
        (Profile::DirectInternet, _) | (Profile::Custom, Action::LocalDirect)
    );
    if !direct_default {
        dns_rules.push(json!({
            "query_type": ["A", "AAAA"],
            "action": "route",
            "server": "fake",
            "rewrite_ttl": 60
        }));
    }

    base_dns["rules"] = Value::Array(dns_rules);
    base_dns["final"] = json!(if direct_default {
        "system"
    } else {
        "routed-dns"
    });
    base_dns["reverse_mapping"] = json!(true);
    base_dns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_uses_the_shared_profile_and_blocks_before_probes() {
        let mut fixture = json!({
            "remote": {
                "api": 1, "deviceId": "emulator", "revision": 1, "rules": [],
                "home": {
                    "host": "127.0.0.1", "port": 5940,
                    "id": "fb95215d-f415-46ca-8989-1c4724c55f26",
                    "directId": "58c5f58f-762f-4487-a009-dab50d15fa70",
                    "serverName": "localhost",
                    "publicKey": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
                    "shortId": "0123456789abcdef"
                },
                "proxies": [{"id": "test", "name": "QA", "host": "127.0.0.1", "port": 5960, "tls": false}],
                "probeUrl": "http://127.0.0.1:5950/probe"
            },
            "profile": "AUTO", "custom": "PROXY", "probePort": 5971, "controlPort": 5972,
            "secret": "fixture", "debugLoopback": true
        });
        let result = render(&fixture.to_string()).unwrap();
        let config = &result["config"];
        assert_eq!(config["inbounds"][1]["type"], "tun");
        assert_eq!(config["route"]["rules"][1]["action"], "hijack-dns");
        let selector = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|out| out["tag"] == "selected-proxy")
            .unwrap();
        assert_eq!(selector["default"], "unavailable");
        assert_eq!(
            selector["outbounds"],
            json!(["direct-0", "home", "unavailable"])
        );
        let binary = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../.tools/sing-box-1.14.11-windows-amd64/sing-box.exe");
        fixture["profile"] = json!("DIRECT_INTERNET");
        let direct = render(&fixture.to_string()).unwrap();
        assert!(direct["config"]["dns"]["servers"][2]
            .get("detour")
            .is_none());
        if cfg!(windows) && binary.exists() {
            use std::{
                io::Write,
                process::{Command, Stdio},
            };
            for config in [config, &direct["config"]] {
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
                    .write_all(config.to_string().as_bytes())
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
    fn custom_mode_and_local_groups_render_valid_tun_config() {
        let fixture = json!({
            "configMode": "custom",
            "customProxy": {
                "protocol": "SOCKS5",
                "host": "127.0.0.1",
                "port": 1080,
                "username": "u",
                "password": "p"
            },
            "localGroups": [{
                "id": "lg1",
                "name": "YouTube",
                "action": "PROXY",
                "enabled": true,
                "entries": [
                    {"kind": "package", "pattern": "com.google.android.youtube", "enabled": true},
                    {"kind": "suffix", "pattern": "youtube.com", "enabled": true}
                ]
            }],
            "profile": "DIRECT_INTERNET",
            "custom": "PROXY",
            "probePort": 5973,
            "controlPort": 5974,
            "secret": "fixture",
            "debugLoopback": true
        });
        let result = render(&fixture.to_string()).unwrap();
        let rules = result["config"]["route"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["package_name"] == json!(["com.google.android.youtube"])));
        assert!(rules
            .iter()
            .any(|r| r["domain_suffix"] == json!(["youtube.com"])));
    }

    #[test]
    fn android_applies_custom_core_settings() {
        let fixture = json!({
            "configMode": "custom",
            "customProxy": {
                "protocol": "HTTP",
                "host": "127.0.0.1",
                "port": 1080
            },
            "coreSettings": {
                "tunStack": "mixed",
                "tunMtu": 1380,
                "dnsStrategy": "prefer_ipv4",
                "proxyDnsPreset": "cloudflare",
                "dnsCacheCapacity": 2048,
                "sniffTimeoutMs": 200,
                "logLevel": "warn"
            },
            "profile": "AUTO",
            "custom": "PROXY",
            "probePort": 5975,
            "controlPort": 5976,
            "secret": "fixture",
            "debugLoopback": true
        });
        let result = render(&fixture.to_string()).unwrap();
        let cfg = &result["config"];
        assert_eq!(cfg["inbounds"][1]["mtu"], 1380);
        assert_eq!(cfg["inbounds"][1]["stack"], "mixed");
        assert_eq!(cfg["dns"]["cache_capacity"], 2048);
        assert_eq!(cfg["dns"]["strategy"], "prefer_ipv4");
        assert_eq!(cfg["log"]["level"], "warn");
    }

    #[test]
    fn local_direct_domains_and_packages_bypass_fakeip_and_udp_block() {
        let fixture = json!({
            "remote": {
                "api": 1, "deviceId": "emulator", "revision": 1,
                "rules": [
                    {"kind": "suffix", "pattern": "ozon.ru", "action": "LOCAL_DIRECT", "enabled": true}
                ],
                "groups": [{
                    "id": "g-ozon",
                    "name": "Ozon",
                    "action": "LOCAL_DIRECT",
                    "enabled": true,
                    "entries": [
                        {"kind": "package", "pattern": "ru.ozon.app.android", "enabled": true},
                        {"kind": "domain", "pattern": "api.ozon.ru", "enabled": true}
                    ]
                }],
                "home": {
                    "host": "vpn.example.com", "port": 8443,
                    "id": "fb95215d-f415-46ca-8989-1c4724c55f26",
                    "directId": "58c5f58f-762f-4487-a009-dab50d15fa70",
                    "serverName": "localhost",
                    "publicKey": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
                    "shortId": "0123456789abcdef"
                },
                "proxies": [{"id": "p1", "name": "Proxy", "host": "proxy.example.com", "port": 8443, "tls": true}],
                "probeUrl": "http://127.0.0.1:5950/probe"
            },
            "localGroups": [{
                "id": "lg-proxy",
                "name": "YouTube",
                "action": "PROXY",
                "enabled": true,
                "entries": [{"kind": "suffix", "pattern": "youtube.com", "enabled": true}]
            }],
            "profile": "AUTO", "custom": "PROXY", "probePort": 5977, "controlPort": 5978,
            "secret": "fixture", "debugLoopback": true
        });
        let result = render(&fixture.to_string()).unwrap();
        let cfg = &result["config"];
        let route_rules = cfg["route"]["rules"].as_array().unwrap();

        let ozon_pkg_idx = route_rules
            .iter()
            .position(|r| {
                r["package_name"] == json!(["ru.ozon.app.android"])
                    && r["outbound"] == "local-direct"
            })
            .expect("missing Ozon package local-direct rule");
        assert_eq!(
            cfg["inbounds"][1]["exclude_package"],
            json!(["ru.ozon.app.android"])
        );
        let global_udp_reject_idx = route_rules
            .iter()
            .position(|r| {
                r["network"] == "udp"
                    && r["port"] == 443
                    && r["action"] == "reject"
                    && r.get("domain").is_none()
                    && r.get("domain_suffix").is_none()
                    && r.get("package_name").is_none()
                    && r.get("ip_cidr").is_none()
            })
            .expect("missing fallback UDP:443 QUIC reject");
        assert!(ozon_pkg_idx < global_udp_reject_idx);
        assert!(route_rules.iter().any(|r| {
            r["domain_suffix"] == json!(["mtalk.google.com"]) && r["outbound"] == "local-direct"
        }));
        assert!(route_rules.iter().any(|r| {
            r["network"] == "tcp"
                && r["port"] == json!([5228, 5229, 5230])
                && r["outbound"] == "local-direct"
        }));
        assert!(route_rules.iter().any(|r| {
            r["network"] == "udp" && r["port"] == 123 && r["outbound"] == "local-direct"
        }));

        assert!(route_rules.iter().any(|r| {
            r["domain_suffix"] == json!(["youtube.com"])
                && r["network"] == "udp"
                && r["port"] == 443
                && r["action"] == "reject"
        }));

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules
            .iter()
            .any(|r| { r["domain_suffix"] == json!(["ozon.ru"]) && r["server"] == "system" }));
        assert!(dns_rules.iter().any(|r| {
            r["package_name"] == json!(["ru.ozon.app.android"]) && r["server"] == "system"
        }));
        assert!(dns_rules.iter().any(|r| {
            r["domain_suffix"] == json!(["mtalk.google.com"]) && r["server"] == "system"
        }));
        assert_eq!(cfg["dns"]["reverse_mapping"], true);

        let binary = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../.tools/sing-box-1.14.11-windows-amd64/sing-box.exe");
        if cfg!(windows) && binary.exists() {
            use std::{
                io::Write,
                process::{Command, Stdio},
            };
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
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
