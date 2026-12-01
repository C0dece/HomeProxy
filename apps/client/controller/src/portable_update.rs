use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

pub const PORTABLE_UPDATE_FILES: &[&str] = &[
    "homeproxy-desktop.exe",
    "homeproxy-agent.exe",
    "homeproxy-server.exe",
    "homeproxy-verify-release.exe",
    "sing-box.exe",
    "sing-box-license.txt",
    "Update-ServerFromGitHub.ps1",
    "server.example.json",
];

#[cfg(windows)]
fn wait_for_process_exit(pid: u32, timeout: Duration) -> Result<(), String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
    };
    if pid == 0 {
        return Ok(());
    }
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return Ok(());
    }
    let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
    let status = unsafe { WaitForSingleObject(handle, ms) };
    unsafe { CloseHandle(handle) };
    if status == WAIT_OBJECT_0 {
        Ok(())
    } else {
        Err("Основное приложение не завершилось вовремя".into())
    }
}

#[cfg(not(windows))]
fn wait_for_process_exit(_pid: u32, _timeout: Duration) -> Result<(), String> {
    Ok(())
}

fn retry_fs<F>(mut op: F) -> std::io::Result<()>
where
    F: FnMut() -> std::io::Result<()>,
{
    for attempt in 0..20 {
        match op() {
            Ok(()) => return Ok(()),
            Err(err) if attempt < 19 => {
                let _ = err;
                std::thread::sleep(Duration::from_millis(150));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!()
}

fn rollback_files(replaced: &[(PathBuf, PathBuf, bool)]) {
    for (dest, bak, had_original) in replaced.iter().rev() {
        let _ = fs::remove_file(dest);
        if *had_original && bak.exists() {
            let _ = retry_fs(|| fs::rename(bak, dest));
        }
    }
}

#[cfg(windows)]
fn spawn_relaunch(target_dir: &Path, relaunch: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let exe = target_dir.join(relaunch);
    Command::new(exe)
        .current_dir(target_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)
        .spawn()
        .map_err(|_| "Не удалось перезапустить обновлённый HomeProxy Agent".to_string())?;
    Ok(())
}

#[cfg(not(windows))]
fn spawn_relaunch(_target_dir: &Path, _relaunch: &str) -> Result<(), String> {
    Ok(())
}

pub fn apply_portable_update(
    target_dir: &Path,
    stage_dir: &Path,
    wait_pid: u32,
    relaunch: Option<&str>,
) -> Result<(), String> {
    if let Some(name) = relaunch {
        let single_name = Path::new(name).file_name() == Some(OsStr::new(name)) && !name.is_empty();
        if !single_name {
            return Err("Некорректное имя исполняемого файла для перезапуска".into());
        }
    }
    if !target_dir.is_dir() || !stage_dir.is_dir() {
        return Err("Каталог обновления недоступен".into());
    }

    let mut staged_names = Vec::new();
    for &name in PORTABLE_UPDATE_FILES {
        let src = stage_dir.join(name);
        if src.is_file() {
            staged_names.push(name);
        }
    }
    if !staged_names.contains(&"homeproxy-desktop.exe")
        || !staged_names.contains(&"homeproxy-agent.exe")
    {
        return Err("В пакете обновления отсутствуют обязательные файлы агента".into());
    }

    wait_for_process_exit(wait_pid, Duration::from_secs(20))?;

    let mut replaced: Vec<(PathBuf, PathBuf, bool)> = Vec::with_capacity(staged_names.len());
    for name in &staged_names {
        let src = stage_dir.join(name);
        let dest = target_dir.join(name);
        let bak = target_dir.join(format!("{name}.bak"));

        if bak.exists() {
            if let Err(err) = retry_fs(|| fs::remove_file(&bak)) {
                rollback_files(&replaced);
                if let Some(exe_name) = relaunch {
                    let _ = spawn_relaunch(target_dir, exe_name);
                }
                return Err(format!("Не удалось очистить резервную копию {name}: {err}"));
            }
        }

        let had_original = dest.exists();
        if had_original {
            if let Err(err) = retry_fs(|| fs::rename(&dest, &bak)) {
                rollback_files(&replaced);
                if let Some(exe_name) = relaunch {
                    let _ = spawn_relaunch(target_dir, exe_name);
                }
                return Err(format!("Не удалось подготовить замену {name}: {err}"));
            }
        }
        replaced.push((dest.clone(), bak.clone(), had_original));

        if let Err(err) = retry_fs(|| fs::copy(&src, &dest).map(|_| ())) {
            rollback_files(&replaced);
            if let Some(exe_name) = relaunch {
                let _ = spawn_relaunch(target_dir, exe_name);
            }
            return Err(format!(
                "Не удалось записать обновлённый файл {name}: {err}"
            ));
        }
    }

    for (_, bak, _) in &replaced {
        let _ = fs::remove_file(bak);
    }
    let _ = fs::remove_dir_all(stage_dir);

    if let Some(exe_name) = relaunch {
        spawn_relaunch(target_dir, exe_name)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::apply_portable_update;
    use std::fs;

    #[test]
    fn replaces_portable_binaries_and_preserves_data_dir() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("agent");
        let stage = target.join(".update-stage");
        let data = target.join("data");
        fs::create_dir_all(&stage).unwrap();
        fs::create_dir_all(&data).unwrap();

        fs::write(target.join("homeproxy-desktop.exe"), b"old-desktop").unwrap();
        fs::write(target.join("homeproxy-agent.exe"), b"old-agent").unwrap();
        fs::write(target.join("sing-box.exe"), b"old-core").unwrap();
        fs::write(data.join("state.dpapi"), b"user-state").unwrap();

        fs::write(stage.join("homeproxy-desktop.exe"), b"new-desktop").unwrap();
        fs::write(stage.join("homeproxy-agent.exe"), b"new-agent").unwrap();
        fs::write(stage.join("sing-box.exe"), b"new-core").unwrap();
        fs::write(stage.join("sing-box-license.txt"), b"new-license").unwrap();

        apply_portable_update(&target, &stage, 0, None).unwrap();

        assert_eq!(
            fs::read(target.join("homeproxy-desktop.exe")).unwrap(),
            b"new-desktop"
        );
        assert_eq!(
            fs::read(target.join("homeproxy-agent.exe")).unwrap(),
            b"new-agent"
        );
        assert_eq!(fs::read(target.join("sing-box.exe")).unwrap(), b"new-core");
        assert_eq!(
            fs::read(target.join("sing-box-license.txt")).unwrap(),
            b"new-license"
        );
        assert_eq!(fs::read(data.join("state.dpapi")).unwrap(), b"user-state");
        assert!(!stage.exists());
    }

    #[test]
    fn rejects_incomplete_stage_without_touching_target() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("agent");
        let stage = target.join(".update-stage");
        fs::create_dir_all(&stage).unwrap();

        fs::write(target.join("homeproxy-desktop.exe"), b"old-desktop").unwrap();
        fs::write(stage.join("homeproxy-desktop.exe"), b"new-desktop").unwrap();

        assert!(apply_portable_update(&target, &stage, 0, None).is_err());
        assert_eq!(
            fs::read(target.join("homeproxy-desktop.exe")).unwrap(),
            b"old-desktop"
        );
    }

    #[test]
    fn replaces_unified_server_and_agent_bundle_preserving_data_and_config() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("homeproxy");
        let stage = target.join(".update-stage");
        let data = target.join("data");
        fs::create_dir_all(&stage).unwrap();
        fs::create_dir_all(&data).unwrap();

        fs::write(target.join("homeproxy-desktop.exe"), b"old-desktop").unwrap();
        fs::write(target.join("homeproxy-agent.exe"), b"old-agent").unwrap();
        fs::write(target.join("homeproxy-server.exe"), b"old-server").unwrap();
        fs::write(target.join("homeproxy-verify-release.exe"), b"old-verify").unwrap();
        fs::write(target.join("sing-box.exe"), b"old-core").unwrap();
        fs::write(target.join("server.json"), b"{\"listen\":\"0.0.0.0:8443\"}").unwrap();
        fs::write(data.join("homeproxy.sqlite"), b"sqlite-db").unwrap();

        fs::write(stage.join("homeproxy-desktop.exe"), b"new-desktop").unwrap();
        fs::write(stage.join("homeproxy-agent.exe"), b"new-agent").unwrap();
        fs::write(stage.join("homeproxy-server.exe"), b"new-server").unwrap();
        fs::write(stage.join("homeproxy-verify-release.exe"), b"new-verify").unwrap();
        fs::write(stage.join("sing-box.exe"), b"new-core").unwrap();
        fs::write(stage.join("sing-box-license.txt"), b"new-lic").unwrap();

        apply_portable_update(&target, &stage, 0, None).unwrap();

        assert_eq!(
            fs::read(target.join("homeproxy-server.exe")).unwrap(),
            b"new-server"
        );
        assert_eq!(
            fs::read(target.join("homeproxy-verify-release.exe")).unwrap(),
            b"new-verify"
        );
        assert_eq!(
            fs::read(target.join("server.json")).unwrap(),
            b"{\"listen\":\"0.0.0.0:8443\"}"
        );
        assert_eq!(
            fs::read(data.join("homeproxy.sqlite")).unwrap(),
            b"sqlite-db"
        );
        assert!(!stage.exists());
    }
}
