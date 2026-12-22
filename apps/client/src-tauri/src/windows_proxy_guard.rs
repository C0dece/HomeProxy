use serde::Serialize;
use std::{
    ffi::OsStr,
    fs,
    net::{SocketAddr, TcpStream},
    os::windows::ffi::OsStrExt,
    path::PathBuf,
    ptr::null_mut,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::ERROR_FILE_NOT_FOUND,
    System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
    },
};

const INTERNET_SETTINGS_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const ENV_KEY: &str = "Environment";
const WATCHED_ENV_VARS: [&str; 3] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];
const ALLOWED_CLEAR_VARS: [&str; 4] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];
pub const DEFAULT_LOCAL_PROXY_PORT: u16 = 17770;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEnvWarning {
    pub name: String,
    pub value: String,
    pub scope: String,
    pub port: u16,
    pub reason: String,
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(Some(0)).collect()
}

fn state_marker_path() -> Option<PathBuf> {
    homeproxy_agent::default_dir()
        .ok()
        .map(|dir| dir.join("system-proxy.state"))
}

pub fn clear_state_marker() {
    if let Some(path) = state_marker_path() {
        let _ = fs::remove_file(path);
    }
}

fn reg_read_string(subkey: &str, name: &str) -> Option<String> {
    let key_w = wide(subkey);
    let name_w = wide(name);
    let mut hkey = null_mut();
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut kind = 0u32;
        let mut size = 0u32;
        let first = RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            null_mut(),
            &mut kind,
            null_mut(),
            &mut size,
        );
        if first != 0 || (kind != REG_SZ && kind != 2 /* REG_EXPAND_SZ */) || size < 2 {
            RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let second = RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            null_mut(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut size,
        );
        RegCloseKey(hkey);
        if second != 0 {
            return None;
        }
        while buf.last() == Some(&0) {
            buf.pop();
        }
        Some(String::from_utf16_lossy(&buf))
    }
}

fn reg_read_dword(subkey: &str, name: &str) -> Option<u32> {
    let key_w = wide(subkey);
    let name_w = wide(name);
    let mut hkey = null_mut();
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut kind = 0u32;
        let mut value = 0u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        let status = RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            null_mut(),
            &mut kind,
            (&mut value as *mut u32).cast(),
            &mut size,
        );
        RegCloseKey(hkey);
        if status == 0 && kind == REG_DWORD {
            Some(value)
        } else {
            None
        }
    }
}

fn reg_write_dword(subkey: &str, name: &str, value: u32) -> bool {
    let key_w = wide(subkey);
    let name_w = wide(name);
    let mut hkey = null_mut();
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_WRITE, &mut hkey) != 0 {
            return false;
        }
        let status = RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_DWORD,
            (&value as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        RegCloseKey(hkey);
        status == 0
    }
}

fn reg_delete_value(subkey: &str, name: &str) -> Result<(), String> {
    let key_w = wide(subkey);
    let name_w = wide(name);
    let mut hkey = null_mut();
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_WRITE, &mut hkey) != 0 {
            return Err("Не удалось открыть ветку реестра пользователя".into());
        }
        let status = RegDeleteValueW(hkey, name_w.as_ptr());
        RegCloseKey(hkey);
        if status == 0 || status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("Не удалось удалить переменную {name}"))
        }
    }
}

/// Extracts loopback port from proxy values like:
/// - `127.0.0.1:17770`
/// - `localhost:17770`
/// - `http://127.0.0.1:17770`
/// - `socks5://localhost:1080`
/// - `http=127.0.0.1:17770;https=127.0.0.1:17770`
pub(crate) fn parse_local_proxy_port(raw: &str) -> Option<u16> {
    for part in raw.split(';') {
        let candidate = part.trim();
        let without_label = candidate
            .split_once('=')
            .map(|(_, val)| val.trim())
            .unwrap_or(candidate);
        let without_scheme = without_label
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(without_label);
        let host_port = without_scheme
            .split('/')
            .next()
            .unwrap_or(without_scheme)
            .rsplit('@')
            .next()
            .unwrap_or(without_scheme);
        let Some((host, port_str)) = host_port.rsplit_once(':') else {
            continue;
        };
        let host_clean = host.trim().to_ascii_lowercase();
        if host_clean == "127.0.0.1" || host_clean == "localhost" {
            if let Ok(port) = port_str.trim().parse::<u16>() {
                if port > 0 {
                    return Some(port);
                }
            }
        }
    }
    None
}

pub(crate) fn proxy_server_matches_local_port(raw: &str, our_port: u16) -> bool {
    raw.split(';').any(|part| {
        parse_local_proxy_port(part).is_some_and(|port| port == our_port)
    })
}

/// Clears HKCU Internet Settings `ProxyEnable = 0` ONLY if `ProxyServer` points to our local port.
/// Never modifies third-party proxy settings.
pub fn clear_stale_system_proxy(our_port: u16) -> bool {
    clear_state_marker();
    let enabled = reg_read_dword(INTERNET_SETTINGS_KEY, "ProxyEnable").unwrap_or(0);
    if enabled == 0 {
        return false;
    }
    let Some(server) = reg_read_string(INTERNET_SETTINGS_KEY, "ProxyServer") else {
        return false;
    };
    if !proxy_server_matches_local_port(&server, our_port) {
        return false;
    }
    reg_write_dword(INTERNET_SETTINGS_KEY, "ProxyEnable", 0)
}

fn port_reachable(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

pub fn inspect_proxy_env(our_port: u16) -> Vec<ProxyEnvWarning> {
    let mut warnings = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for var in WATCHED_ENV_VARS {
        let user_val = reg_read_string(ENV_KEY, var)
            .or_else(|| reg_read_string(ENV_KEY, &var.to_ascii_lowercase()));
        let proc_val = std::env::var(var)
            .ok()
            .or_else(|| std::env::var(var.to_ascii_lowercase()).ok());
        for (scope, maybe_val) in [("user", user_val), ("process", proc_val)] {
            let Some(val) = maybe_val.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
            else {
                continue;
            };
            let Some(port) = parse_local_proxy_port(&val) else {
                continue;
            };
            let key = format!("{var}\x00{val}");
            if !seen.insert(key) {
                continue;
            }
            if port == our_port {
                warnings.push(ProxyEnvWarning {
                    name: var.to_string(),
                    value: val,
                    scope: scope.to_string(),
                    port,
                    reason: "conflicts".to_string(),
                });
            } else if !port_reachable(port) {
                warnings.push(ProxyEnvWarning {
                    name: var.to_string(),
                    value: val,
                    scope: scope.to_string(),
                    port,
                    reason: "unreachable".to_string(),
                });
            }
        }
    }
    warnings
}

#[tauri::command]
pub fn check_proxy_env() -> Vec<ProxyEnvWarning> {
    inspect_proxy_env(DEFAULT_LOCAL_PROXY_PORT)
}

#[tauri::command]
pub fn clear_proxy_env(names: Vec<String>) -> Result<Vec<String>, String> {
    let mut cleared = Vec::new();
    for raw in names {
        let upper = raw.trim().to_ascii_uppercase();
        if !ALLOWED_CLEAR_VARS.contains(&upper.as_str()) {
            continue;
        }
        reg_delete_value(ENV_KEY, &upper)?;
        let _ = reg_delete_value(ENV_KEY, &upper.to_ascii_lowercase());
        std::env::remove_var(&upper);
        std::env::remove_var(upper.to_ascii_lowercase());
        cleared.push(upper);
    }
    Ok(cleared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_local_proxy_ports_and_ignores_remote_hosts() {
        assert_eq!(parse_local_proxy_port("127.0.0.1:17770"), Some(17770));
        assert_eq!(parse_local_proxy_port("http://localhost:8080/"), Some(8080));
        assert_eq!(
            parse_local_proxy_port("http://user:pass@127.0.0.1:1080"),
            Some(1080)
        );
        assert_eq!(
            parse_local_proxy_port("http=127.0.0.1:17770;https=127.0.0.1:17770"),
            Some(17770)
        );
        assert_eq!(parse_local_proxy_port("http://proxy.example.com:8080"), None);
        assert!(proxy_server_matches_local_port("127.0.0.1:17770", 17770));
        assert!(proxy_server_matches_local_port(
            "http=127.0.0.1:17770;https=127.0.0.1:17770",
            17770
        ));
        assert!(!proxy_server_matches_local_port("127.0.0.1:8888", 17770));
    }
}
