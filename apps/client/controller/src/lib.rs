pub mod android_policy;
#[cfg(windows)]
mod bootstrap_dns;
pub mod controller;
mod engine;
pub mod policy;
pub mod portable_update;
mod processes;
#[cfg(windows)]
pub mod release_verify;
pub mod secure;
pub mod traffic_log;
#[cfg(windows)]
pub mod windows_firewall;
#[cfg(windows)]
pub mod windows_service;
mod windows_tun;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::path::{Path, PathBuf};

pub const CONTROL_PORT: u16 = 17771;
pub const PROXY_PORT: u16 = 17770;

pub fn default_dir() -> Result<PathBuf, String> {
    let env_dir = std::env::var_os("HOMEPROXY_DATA_DIR")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty());
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf));
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let system_dirs = [
        std::env::var_os("ProgramFiles"),
        std::env::var_os("ProgramFiles(x86)"),
        std::env::var_os("WINDIR"),
    ]
    .into_iter()
    .flatten()
    .map(PathBuf::from)
    .collect::<Vec<_>>();

    let resolved = resolve_data_dir_with(
        env_dir.as_deref(),
        exe_dir.as_deref(),
        local_app_data.as_deref(),
        &system_dirs,
        can_use_portable_dir,
    )?;

    if cfg!(windows) && env_dir.is_none() {
        if let (Some(exe), Some(local)) = (exe_dir.as_deref(), local_app_data.as_deref()) {
            let app_data_target = local.join("HomeProxy");
            if resolved == app_data_target {
                migrate_legacy_data_files(exe, &resolved);
            }
        }
    }

    Ok(resolved)
}

fn migrate_legacy_data_files(exe_dir: &Path, target_dir: &Path) {
    let legacy_data_dir = exe_dir.join("data");
    if !legacy_data_dir.is_dir() {
        return;
    }
    for name in ["state.dpapi", "desktop.json", "control.dpapi"] {
        let src = legacy_data_dir.join(name);
        let dst = target_dir.join(name);
        if src.is_file() && !dst.exists() && std::fs::create_dir_all(target_dir).is_ok() {
            let _ = std::fs::copy(&src, &dst);
        }
    }
}

fn can_use_portable_dir(exe_dir: &Path) -> bool {
    let data_dir = exe_dir.join("data");
    let probe_parent = if data_dir.is_dir() {
        &data_dir
    } else {
        exe_dir
    };
    tempfile::NamedTempFile::new_in(probe_parent).is_ok()
}

fn is_path_equal_or_child(dir: &Path, base: &Path) -> bool {
    let dir_norm = dir
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    let base_norm = base
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    if base_norm.is_empty() {
        return false;
    }
    dir_norm == base_norm
        || dir_norm.starts_with(&(base_norm.clone() + "\\"))
        || dir_norm.starts_with(&(base_norm + "/"))
}

fn is_system_install_dir(dir: &Path, system_dirs: &[PathBuf]) -> bool {
    system_dirs
        .iter()
        .filter(|sys| !sys.as_os_str().is_empty())
        .any(|sys| is_path_equal_or_child(dir, sys))
}

fn is_installed_app_dir(
    dir: &Path,
    local_app_data: Option<&Path>,
    system_dirs: &[PathBuf],
) -> bool {
    if is_system_install_dir(dir, system_dirs) {
        return true;
    }
    if dir.join("uninstall.exe").is_file() {
        return true;
    }
    local_app_data.is_some_and(|local| is_path_equal_or_child(dir, &local.join("HomeProxy Agent")))
}

fn resolve_data_dir_with<F>(
    env_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    local_app_data: Option<&Path>,
    system_dirs: &[PathBuf],
    is_writable: F,
) -> Result<PathBuf, String>
where
    F: FnOnce(&Path) -> bool,
{
    if let Some(dir) = env_dir.filter(|path| !path.as_os_str().is_empty()) {
        return Ok(dir.to_path_buf());
    }
    if cfg!(windows) {
        if let Some(dir) = exe_dir {
            if !is_installed_app_dir(dir, local_app_data, system_dirs) && is_writable(dir) {
                return Ok(dir.join("data"));
            }
        }
    }
    local_app_data
        .map(|value| value.join("HomeProxy"))
        .ok_or_else(|| "Windows LocalAppData is unavailable".into())
}

pub fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| "system random generator unavailable")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn control(
    dir: &std::path::Path,
    port: u16,
    command: &str,
    data: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let token =
        secure::load(&dir.join("control.dpapi")).map_err(|_| "Запустите HomeProxy Agent")?;
    let token = String::from_utf8(token).map_err(|_| "Ключ управления повреждён")?;
    let response = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(45))
        .build()
        .map_err(|_| "Не удалось создать локальное подключение")?
        .post(format!("http://127.0.0.1:{port}/command"))
        .bearer_auth(token)
        .json(&serde_json::json!({"command": command, "data": data}))
        .send()
        .map_err(|_| "HomeProxy Agent недоступен")?;
    let status = response.status();
    let result: serde_json::Value = response.json().map_err(|_| "Неверный ответ агента")?;
    if status.is_success() {
        Ok(result)
    } else {
        Err(result["error"]
            .as_str()
            .unwrap_or("Ошибка агента")
            .to_string())
    }
}

#[cfg(test)]
mod dir_tests {
    use super::resolve_data_dir_with;
    use std::path::{Path, PathBuf};

    #[test]
    fn resolves_env_portable_and_fallback_dirs() {
        let sys = vec![
            PathBuf::from(r"C:\Program Files"),
            PathBuf::from(r"C:\Program Files (x86)"),
            PathBuf::from(r"C:\Windows"),
        ];
        let local = Path::new(r"C:\Users\Test\AppData\Local");
        let portable_exe = Path::new(r"D:\Portable\HomeProxy");

        let from_env = resolve_data_dir_with(
            Some(Path::new(r"E:\CustomData")),
            Some(portable_exe),
            Some(local),
            &sys,
            |_| true,
        )
        .unwrap();
        assert_eq!(from_env, PathBuf::from(r"E:\CustomData"));

        let portable =
            resolve_data_dir_with(None, Some(portable_exe), Some(local), &sys, |_| true).unwrap();
        if cfg!(windows) {
            assert_eq!(portable, PathBuf::from(r"D:\Portable\HomeProxy\data"));
        } else {
            assert_eq!(portable, local.join("HomeProxy"));
        }

        let program_files = resolve_data_dir_with(
            None,
            Some(Path::new(r"C:\Program Files\HomeProxy")),
            Some(local),
            &sys,
            |_| true,
        )
        .unwrap();
        assert_eq!(program_files, local.join("HomeProxy"));

        let nsis_local_install = resolve_data_dir_with(
            None,
            Some(&local.join("HomeProxy Agent")),
            Some(local),
            &sys,
            |_| true,
        )
        .unwrap();
        assert_eq!(nsis_local_install, local.join("HomeProxy"));

        let read_only =
            resolve_data_dir_with(None, Some(portable_exe), Some(local), &sys, |_| false).unwrap();
        assert_eq!(read_only, local.join("HomeProxy"));
    }
}
