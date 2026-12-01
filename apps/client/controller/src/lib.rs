pub mod android_policy;
#[cfg(windows)]
mod bootstrap_dns;
pub mod controller;
mod engine;
pub mod policy;
pub mod portable_update;
mod processes;
pub mod secure;
#[cfg(windows)]
pub mod windows_firewall;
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

    resolve_data_dir_with(
        env_dir.as_deref(),
        exe_dir.as_deref(),
        local_app_data.as_deref(),
        &system_dirs,
        can_use_portable_dir,
    )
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

fn is_system_install_dir(dir: &Path, system_dirs: &[PathBuf]) -> bool {
    let dir_norm = dir.to_string_lossy().to_ascii_lowercase();
    system_dirs.iter().any(|sys| {
        if sys.as_os_str().is_empty() {
            return false;
        }
        let sys_norm = sys
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        dir_norm == sys_norm
            || dir_norm.starts_with(&(sys_norm.clone() + "\\"))
            || dir_norm.starts_with(&(sys_norm + "/"))
    })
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
            if !is_system_install_dir(dir, system_dirs) && is_writable(dir) {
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

        let read_only =
            resolve_data_dir_with(None, Some(portable_exe), Some(local), &sys, |_| false).unwrap();
        assert_eq!(read_only, local.join("HomeProxy"));
    }
}
