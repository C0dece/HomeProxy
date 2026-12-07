use std::{
    fs,
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;
use zip::ZipArchive;

pub const MAX_MANIFEST_BYTES: usize = 1 << 20;
pub const MAX_SIGNATURE_BYTES: usize = 4096;
pub const MAX_BROWSER_PACKAGE_BYTES: u64 = 64 << 20;
pub const MAX_AGENT_PACKAGE_BYTES: u64 = 256 << 20;

#[derive(Clone, Deserialize)]
pub struct ReleaseManifest {
    pub format: u64,
    pub artifacts: Vec<ReleaseArtifact>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseArtifact {
    pub component: String,
    pub channel: String,
    pub version: String,
    pub platform: String,
    pub arch: String,
    pub url: String,
    pub size: u64,
    pub sha256: String,
    pub api_min: u64,
    pub api_max: u64,
    #[serde(default)]
    pub notes: String,
}

pub fn parse_semver3(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn decode_ed25519_pem(pem_text: &str) -> Result<[u8; 32], String> {
    let begin = "-----BEGIN PUBLIC KEY-----";
    let end = "-----END PUBLIC KEY-----";
    let start = pem_text
        .find(begin)
        .ok_or("Ключ обновления должен быть в формате PEM")?
        + begin.len();
    let stop = pem_text[start..]
        .find(end)
        .ok_or("Ключ обновления повреждён")?;
    let body: String = pem_text[start..start + stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let spki = STANDARD
        .decode(body)
        .map_err(|_| "Не удалось декодировать ключ обновления")?;
    let prefix = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let key = spki
        .strip_prefix(&prefix)
        .filter(|slice| slice.len() == 32)
        .ok_or("Неподдерживаемый формат ключа Ed25519")?;
    let mut out = [0u8; 32];
    out.copy_from_slice(key);
    Ok(out)
}

pub struct ArtifactQuery<'a> {
    pub installed_version: &'a str,
    pub component: &'a str,
    pub channel: &'a str,
    pub platform: &'a str,
    pub arch: &'a str,
    pub max_package_bytes: u64,
}

pub fn verify_and_select_artifact(
    manifest_bytes: &[u8],
    sig_text: &str,
    pub_key_pem: &str,
    query: &ArtifactQuery<'_>,
) -> Result<Option<ReleaseArtifact>, String> {
    let pub_key = decode_ed25519_pem(pub_key_pem)?;
    let sig_clean: String = sig_text.chars().filter(|c| !c.is_whitespace()).collect();
    let sig_bytes = STANDARD
        .decode(sig_clean)
        .map_err(|_| "Подпись манифеста обновлений повреждена")?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pub_key)
        .verify(manifest_bytes, &sig_bytes)
        .map_err(|_| "Подпись манифеста обновлений недействительна")?;

    let manifest: ReleaseManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|_| "Некорректный формат манифеста обновлений")?;
    if manifest.format != 1 {
        return Err("Неподдерживаемая версия манифеста обновлений".into());
    }
    let current = parse_semver3(query.installed_version).ok_or("Некорректная текущая версия")?;

    let mut best: Option<(ReleaseArtifact, (u64, u64, u64))> = None;
    for entry in manifest.artifacts {
        if entry.component != query.component
            || entry.channel != query.channel
            || entry.platform != query.platform
            || entry.arch != query.arch
        {
            continue;
        }
        let Some(candidate_ver) = parse_semver3(&entry.version) else {
            continue;
        };
        if candidate_ver <= current {
            continue;
        }
        if entry.api_min == 0 || entry.api_min > 1 || entry.api_max < 1 {
            continue;
        }
        if entry.size == 0 || entry.size > query.max_package_bytes {
            continue;
        }
        let Ok(url) = Url::parse(&entry.url) else {
            continue;
        };
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(_, best_ver)| candidate_ver > *best_ver)
        {
            best = Some((entry, candidate_ver));
        }
    }

    Ok(best.map(|(entry, _)| entry))
}

fn build_blocking_https_client(timeout: Duration) -> Result<Client, String> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        let url = attempt.url();
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return attempt.error("untrusted redirect");
        }
        attempt.follow()
    });
    Client::builder()
        .redirect(policy)
        .connect_timeout(Duration::from_secs(15))
        .timeout(timeout)
        .tcp_keepalive(Duration::from_secs(20))
        .user_agent("HomeProxy-Agent")
        .build()
        .map_err(|_| "Не удалось создать HTTP-клиент обновлений".into())
}

fn fetch_limited_blocking(client: &Client, url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let parsed = Url::parse(url).map_err(|_| "Некорректный URL обновления")?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Загрузка обновлений требует HTTPS".into());
    }
    let response = client
        .get(parsed)
        .send()
        .map_err(|err| format!("Ошибка сети: {err}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "Сервер обновлений вернул HTTP {}",
            response.status().as_u16()
        ));
    }
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err("Превышен допустимый размер пакета обновления".into());
        }
    }
    let mut limited = response.take((max_bytes as u64) + 1);
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|_| "Не удалось загрузить файл обновления".to_string())?;
    if bytes.len() > max_bytes {
        return Err("Превышен допустимый размер пакета обновления".into());
    }
    Ok(bytes)
}

pub fn extract_zip_safely(bytes: &[u8], dest: &Path) -> Result<(), String> {
    let parent = dest
        .parent()
        .ok_or("Недопустимый путь назначения для распаковки")?;
    fs::create_dir_all(parent).map_err(|_| "Не удалось подготовить родительский каталог")?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or("Недопустимое имя целевого каталога")?;
    let stage = parent.join(format!(".{name}-stage-{}", std::process::id()));
    let backup = parent.join(format!(".{name}-bak-{}", std::process::id()));
    if stage.exists() {
        let _ = fs::remove_dir_all(&stage);
    }
    if backup.exists() {
        let _ = fs::remove_dir_all(&backup);
    }
    fs::create_dir_all(&stage).map_err(|_| "Не удалось создать временный каталог распаковки")?;

    let unpack = (|| -> Result<(), String> {
        let mut archive =
            ZipArchive::new(Cursor::new(bytes)).map_err(|_| "Повреждённый архив расширения")?;
        for idx in 0..archive.len() {
            let mut file = archive
                .by_index(idx)
                .map_err(|_| "Не удалось прочитать файл архива расширения")?;
            let Some(rel_path) = file.enclosed_name() else {
                return Err("Архив содержит небезопасный путь".into());
            };
            let target = stage.join(rel_path);
            if file.is_dir() {
                fs::create_dir_all(&target).map_err(|_| "Не удалось создать каталог из архива")?;
                continue;
            }
            if let Some(target_parent) = target.parent() {
                fs::create_dir_all(target_parent)
                    .map_err(|_| "Не удалось создать подкаталог из архива")?;
            }
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)
                .map_err(|_| "Не удалось распаковать файл из архива")?;
            let mut out =
                fs::File::create(&target).map_err(|_| "Не удалось записать распакованный файл")?;
            out.write_all(&buf)
                .map_err(|_| "Не удалось сохранить распакованный файл")?;
        }
        Ok(())
    })();

    if let Err(err) = unpack {
        let _ = fs::remove_dir_all(&stage);
        return Err(err);
    }

    let had_dest = dest.exists();
    if had_dest {
        if let Err(err) = fs::rename(dest, &backup) {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!(
                "Не удалось заменить старую версию расширения: {err}"
            ));
        }
    }
    if let Err(err) = fs::rename(&stage, dest) {
        if had_dest && backup.exists() {
            let _ = fs::rename(&backup, dest);
        }
        let _ = fs::remove_dir_all(&stage);
        return Err(format!(
            "Не удалось сохранить обновлённое расширение: {err}"
        ));
    }
    if backup.exists() {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(())
}

fn read_manifest_version(dir: &Path) -> Option<String> {
    let raw = fs::read(dir.join("manifest.json")).ok()?;
    let val: Value = serde_json::from_slice(&raw).ok()?;
    val["version"].as_str().map(str::to_string)
}

fn strip_manifest_update_url(dir: &Path) {
    let path = dir.join("manifest.json");
    let Ok(raw) = fs::read(&path) else {
        return;
    };
    let Ok(mut val) = serde_json::from_slice::<Value>(&raw) else {
        return;
    };
    if val
        .as_object_mut()
        .is_some_and(|obj| obj.remove("update_url").is_some())
    {
        if let Ok(pretty) = serde_json::to_vec_pretty(&val) {
            let _ = fs::write(&path, pretty);
        }
    }
}

pub fn managed_browser_extension_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("browser-extension")
}

pub fn install_browser_extension_update(
    data_dir: &Path,
    endpoint: &str,
    pub_key_pem: &str,
    current_version: Option<&str>,
) -> Result<Value, String> {
    let feed_base = endpoint
        .replace("{channel}", "stable")
        .trim_end_matches('/')
        .to_string();
    let client = build_blocking_https_client(Duration::from_secs(30))?;
    let manifest_bytes = fetch_limited_blocking(
        &client,
        &format!("{feed_base}/release.json"),
        MAX_MANIFEST_BYTES,
    )?;
    let sig_bytes = fetch_limited_blocking(
        &client,
        &format!("{feed_base}/release.sig"),
        MAX_SIGNATURE_BYTES,
    )?;
    let sig_text =
        String::from_utf8(sig_bytes).map_err(|_| "Подпись обновлений повреждена".to_string())?;

    let latest = verify_and_select_artifact(
        &manifest_bytes,
        &sig_text,
        pub_key_pem,
        &ArtifactQuery {
            installed_version: "0.0.0",
            component: "browser",
            channel: "stable",
            platform: "chromium",
            arch: "any",
            max_package_bytes: MAX_BROWSER_PACKAGE_BYTES,
        },
    )?
    .ok_or_else(|| "В релизе отсутствует пакет браузерного расширения".to_string())?;

    let latest_crx = verify_and_select_artifact(
        &manifest_bytes,
        &sig_text,
        pub_key_pem,
        &ArtifactQuery {
            installed_version: "0.0.0",
            component: "browser-crx",
            channel: "stable",
            platform: "chromium",
            arch: "any",
            max_package_bytes: MAX_BROWSER_PACKAGE_BYTES,
        },
    )
    .ok()
    .flatten();

    let dest = managed_browser_extension_dir(data_dir);
    let dest_crx = dest.join("homeproxy-browser.crx");
    let dest_ver = read_manifest_version(&dest);
    let current_ver = current_version.and_then(|v| parse_semver3(v).map(|t| (v, t)));
    let latest_ver = parse_semver3(&latest.version).ok_or("Некорректная версия расширения")?;

    let dest_up_to_date = dest_ver
        .as_deref()
        .and_then(parse_semver3)
        .is_some_and(|v| v >= latest_ver);
    let current_up_to_date = current_ver.is_some_and(|(_, v)| v >= latest_ver);
    let crx_missing = latest_crx.is_some() && !dest_crx.is_file();

    if dest_up_to_date && current_up_to_date && !crx_missing {
        return Ok(json!({
            "updated": false,
            "alreadyLatest": true,
            "version": latest.version,
            "path": dest.to_string_lossy(),
            "crxPath": dest_crx.is_file().then(|| dest_crx.to_string_lossy().into_owned()),
        }));
    }

    let mut did_update_zip = false;
    if !dest_up_to_date || !current_up_to_date {
        let dl_client = build_blocking_https_client(Duration::from_secs(90))?;
        let zip_bytes = fetch_limited_blocking(&dl_client, &latest.url, latest.size as usize)?;
        if zip_bytes.len() as u64 != latest.size {
            return Err("Размер пакета расширения не совпадает с манифестом".into());
        }
        let digest = format!("{:x}", Sha256::digest(&zip_bytes));
        if !digest.eq_ignore_ascii_case(latest.sha256.trim()) {
            return Err("Контрольная сумма пакета расширения не совпадает".into());
        }

        extract_zip_safely(&zip_bytes, &dest)?;
        if !dest.join("manifest.json").is_file() {
            return Err("Распакованный архив не содержит manifest.json".into());
        }
        strip_manifest_update_url(&dest);
        did_update_zip = true;

        // If a sibling browser-extension directory exists next to the executable (e.g. portable layout), keep it synced too.
        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                let sibling = exe_dir.join("browser-extension");
                if sibling != dest && sibling.is_dir() {
                    if extract_zip_safely(&zip_bytes, &sibling).is_ok() {
                        strip_manifest_update_url(&sibling);
                    }
                }
            }
        }
    }

    if let Some(crx) = latest_crx {
        if let Ok(dl_client) = build_blocking_https_client(Duration::from_secs(90)) {
            if let Ok(crx_bytes) = fetch_limited_blocking(&dl_client, &crx.url, crx.size as usize) {
                if crx_bytes.len() as u64 == crx.size
                    && format!("{:x}", Sha256::digest(&crx_bytes))
                        .eq_ignore_ascii_case(crx.sha256.trim())
                {
                    let _ = fs::create_dir_all(&dest);
                    let _ = fs::write(&dest_crx, &crx_bytes);
                }
            }
        }
    }

    Ok(json!({
        "updated": did_update_zip,
        "alreadyLatest": !did_update_zip,
        "version": latest.version,
        "path": dest.to_string_lossy(),
        "crxPath": dest_crx.is_file().then(|| dest_crx.to_string_lossy().into_owned()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn signed_fixture() -> (Vec<u8>, String, String) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(pair.public_key().as_ref());
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(spki)
        );
        let manifest = json!({
            "format": 1,
            "artifacts": [
                {
                    "component": "agent",
                    "channel": "stable",
                    "version": "0.3.12",
                    "platform": "windows",
                    "arch": "amd64",
                    "url": "https://example.com/agent-0.3.12.zip",
                    "size": 2048,
                    "sha256": "ab",
                    "apiMin": 1,
                    "apiMax": 1
                },
                {
                    "component": "browser",
                    "channel": "stable",
                    "version": "0.3.12",
                    "platform": "chromium",
                    "arch": "any",
                    "url": "https://example.com/homeproxy-browser.zip",
                    "size": 1024,
                    "sha256": "cd",
                    "apiMin": 1,
                    "apiMax": 1
                }
            ]
        });
        let raw = serde_json::to_vec(&manifest).unwrap();
        let sig = STANDARD.encode(pair.sign(&raw).as_ref());
        (raw, sig, pem)
    }

    #[test]
    fn verifies_signed_manifest_and_selects_agent_or_browser() {
        let (raw, sig, pem) = signed_fixture();
        let agent = verify_and_select_artifact(
            &raw,
            &sig,
            &pem,
            &ArtifactQuery {
                installed_version: "0.3.11",
                component: "agent",
                channel: "stable",
                platform: "windows",
                arch: "amd64",
                max_package_bytes: MAX_AGENT_PACKAGE_BYTES,
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(agent.version, "0.3.12");

        let browser = verify_and_select_artifact(
            &raw,
            &sig,
            &pem,
            &ArtifactQuery {
                installed_version: "0.3.11",
                component: "browser",
                channel: "stable",
                platform: "chromium",
                arch: "any",
                max_package_bytes: MAX_BROWSER_PACKAGE_BYTES,
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(browser.url, "https://example.com/homeproxy-browser.zip");

        assert!(verify_and_select_artifact(
            &raw,
            &sig,
            &pem,
            &ArtifactQuery {
                installed_version: "0.3.12",
                component: "browser",
                channel: "stable",
                platform: "chromium",
                arch: "any",
                max_package_bytes: MAX_BROWSER_PACKAGE_BYTES,
            },
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn extracts_zip_safely_and_rejects_zip_slip() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("manifest.json", options).unwrap();
            writer.write_all(br#"{"version":"0.3.12"}"#).unwrap();
            writer.start_file("sub/popup.html", options).unwrap();
            writer.write_all(b"<html></html>").unwrap();
            writer.finish().unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("browser-extension");
        extract_zip_safely(cursor.get_ref(), &dest).unwrap();
        assert!(dest.join("manifest.json").is_file());
        assert!(dest.join("sub").join("popup.html").is_file());

        let mut evil = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut evil);
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("../escape.txt", options).unwrap();
            writer.write_all(b"bad").unwrap();
            writer.finish().unwrap();
        }
        assert!(extract_zip_safely(evil.get_ref(), &dest).is_err());
        assert!(!dir.path().join("escape.txt").exists());
    }

    #[test]
    fn strips_update_url_while_preserving_key() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("manifest.json");
        fs::write(
            &manifest_path,
            br#"{"manifest_version":3,"version":"0.3.14","key":"PUBKEY","update_url":"https://example.com/update.xml"}"#,
        )
        .unwrap();

        strip_manifest_update_url(dir.path());

        let parsed: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        assert!(parsed.get("update_url").is_none());
        assert_eq!(parsed["key"].as_str(), Some("PUBKEY"));
        assert_eq!(parsed["version"].as_str(), Some("0.3.14"));
    }
}
