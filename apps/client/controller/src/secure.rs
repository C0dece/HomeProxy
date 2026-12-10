use std::{
    io::{self, Write},
    path::Path,
};

const SERVICE_MARKER: &str = "service.enabled";

pub fn set_service_dpapi_marker(dir: &Path, enabled: bool) -> io::Result<()> {
    let marker = dir.join(SERVICE_MARKER);
    if enabled {
        std::fs::create_dir_all(dir)?;
        std::fs::write(marker, b"1")?;
    } else if marker.exists() {
        std::fs::remove_file(marker)?;
    }
    Ok(())
}

pub fn migrate_dir_for_service(dir: &Path) -> io::Result<()> {
    set_service_dpapi_marker(dir, true)?;
    for name in ["state.dpapi", "control.dpapi"] {
        let path = dir.join(name);
        if path.is_file() {
            let plain = load(&path)?;
            save_with_scope(&path, &plain, true)?;
        }
    }
    Ok(())
}

fn should_use_machine_scope(path: &Path) -> bool {
    path.parent()
        .is_some_and(|dir| dir.join(SERVICE_MARKER).is_file())
        || running_as_system()
}

#[cfg(windows)]
fn running_as_system() -> bool {
    std::env::var_os("USERNAME")
        .and_then(|u| u.into_string().ok())
        .is_some_and(|u| u.eq_ignore_ascii_case("SYSTEM") || u.ends_with('$'))
}

#[cfg(not(windows))]
fn running_as_system() -> bool {
    false
}

pub fn load(path: &Path) -> io::Result<Vec<u8>> {
    transform(&std::fs::read(path)?, false, false)
}

pub fn save(path: &Path, data: &[u8]) -> io::Result<()> {
    save_with_scope(path, data, should_use_machine_scope(path))
}

fn save_with_scope(path: &Path, data: &[u8], machine_scope: bool) -> io::Result<()> {
    let protected = transform(data, true, machine_scope)?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("state directory unavailable"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(&protected)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    Ok(())
}

#[cfg(windows)]
fn transform(data: &[u8], protect: bool, machine_scope: bool) -> io::Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE,
            CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: data
            .len()
            .try_into()
            .map_err(|_| io::Error::other("state too large"))?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let flags = if machine_scope {
        CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE
    } else {
        CRYPTPROTECT_UI_FORBIDDEN
    };
    // DPAPI binds to the account unless CRYPTPROTECT_LOCAL_MACHINE is set for shared service access.
    unsafe {
        let status = if protect {
            CryptProtectData(&input, null(), null(), null(), null(), flags, &mut output)
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if status == 0 {
            return Err(io::Error::last_os_error());
        }
        let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        Ok(bytes)
    }
}

#[cfg(not(windows))]
fn transform(_: &[u8], _: bool, _: bool) -> io::Result<Vec<u8>> {
    Err(io::Error::other(
        "protected client storage is implemented for Windows",
    ))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn migrates_user_dpapi_to_shared_machine_scope() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("state.dpapi");
        let secret = br#"{"key":"abc123"}"#;
        save(&file, secret).unwrap();
        assert_eq!(load(&file).unwrap(), secret);

        migrate_dir_for_service(dir.path()).unwrap();
        assert!(dir.path().join(SERVICE_MARKER).is_file());
        assert_eq!(load(&file).unwrap(), secret);

        let updated = br#"{"key":"xyz789"}"#;
        save(&file, updated).unwrap();
        assert_eq!(load(&file).unwrap(), updated);
    }
}
