use homeproxy_agent::{
    control, default_dir,
    portable_update::PORTABLE_UPDATE_FILES,
    release_verify::{
        verify_and_select_artifact, ArtifactQuery, ReleaseArtifact, MAX_AGENT_PACKAGE_BYTES,
        MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES,
    },
    CONTROL_PORT,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Cursor, Read},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use tauri::{async_runtime::Mutex, AppHandle, Emitter, Manager};
use url::Url;
use zip::ZipArchive;

const ENDPOINT: Option<&str> = option_env!("HOMEPROXY_WINDOWS_UPDATE_ENDPOINT");
const PUBLIC_KEY: Option<&str> = option_env!("HOMEPROXY_RELEASE_PUBLIC_KEY");
const PAUSED: &str = "Администратор приостановил обновления";
const MAX_PACKAGE_BYTES: u64 = MAX_AGENT_PACKAGE_BYTES;
const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct Offer {
    channel: String,
    artifact: ReleaseArtifact,
    staged: Option<Vec<u8>>,
}

#[derive(Default)]
pub(crate) struct WindowsUpdates {
    offer: Mutex<Option<Offer>>,
    progress: std::sync::Mutex<Option<Value>>,
}

fn current_progress<R: tauri::Runtime>(app: &AppHandle<R>) -> Option<Value> {
    app.try_state::<WindowsUpdates>()
        .and_then(|state| state.progress.lock().ok().and_then(|guard| guard.clone()))
}

pub(crate) fn on_startup(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let _ = tauri::async_runtime::spawn_blocking(cleanup_portable_update_artifacts).await;
        let _ = resume_controller().await;
        if ENDPOINT.is_none() || PUBLIC_KEY.is_none() {
            return;
        }
        let mut first = true;
        loop {
            let delay = if first {
                first = false;
                Duration::from_secs(4)
            } else {
                Duration::from_secs(4 * 3600)
            };
            let _ = tauri::async_runtime::spawn_blocking(move || std::thread::sleep(delay)).await;
            let already_staged = app
                .state::<WindowsUpdates>()
                .offer
                .lock()
                .await
                .as_ref()
                .is_some_and(|entry| entry.staged.is_some());
            if already_staged {
                continue;
            }
            if let Ok(result) = command(&app, "update-check", &json!({"channel":"stable"})).await {
                if result["offer"].is_object() {
                    let _ = app.emit("update-status-changed", &result);
                }
            }
        }
    });
}

fn cleanup_portable_update_artifacts() {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let stage_dir = exe_dir.join(".update-stage");
            if stage_dir.exists() {
                let _ = fs::remove_dir_all(stage_dir);
            }
            for name in PORTABLE_UPDATE_FILES {
                let bak = exe_dir.join(format!("{name}.bak"));
                if bak.exists() {
                    let _ = fs::remove_file(bak);
                }
            }
        }
    }
    if let Ok(entries) = fs::read_dir(std::env::temp_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let text = name.to_string_lossy();
            if text.starts_with("homeproxy-portable-updater-") && text.ends_with(".exe") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

fn classify_check_error(err: &str) -> Option<&'static str> {
    let msg = err.to_lowercase();
    if msg.contains("429") || msg.contains("403") || msg.contains("rate limit") {
        Some("Превышен лимит запросов GitHub API. Попробуйте позже.")
    } else if msg.contains("timed out") || msg.contains("timeout") {
        Some("Превышено время ожидания ответа от сервера обновлений.")
    } else if msg.contains("dns")
        || msg.contains("connect")
        || msg.contains("network")
        || msg.contains("offline")
        || msg.contains("hyper")
        || msg.contains("error sending request")
    {
        Some("Нет подключения к сети или сервер обновлений недоступен.")
    } else {
        None
    }
}

fn classify_download_error(err: &str) -> String {
    let msg = err.to_lowercase();
    if msg.contains("превышен допустимый размер") || msg.contains("размер")
    {
        "Размер пакета превышает допустимый лимит или не совпадает с манифестом".into()
    } else if msg.contains("429") || msg.contains("403") || msg.contains("rate limit") {
        "GitHub временно ограничил скачивание (HTTP 403/429). Повторите чуть позже.".into()
    } else if msg.contains("timed out") || msg.contains("timeout") {
        "Истекло время ожидания при загрузке пакета обновления. Проверьте соединение или включите прокси.".into()
    } else {
        format!("Не удалось загрузить пакет обновления: {err}")
    }
}

fn build_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("too many redirects");
        }
        let url = attempt.url();
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return attempt.error("untrusted redirect");
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .redirect(policy)
        .http1_only()
        .connect_timeout(Duration::from_secs(15))
        .timeout(timeout)
        .tcp_keepalive(Duration::from_secs(20))
        .user_agent("HomeProxy-Agent")
        .build()
        .map_err(|_| "Не удалось создать HTTP-клиент обновлений".into())
}

fn build_download_client(proxy_url: Option<&str>) -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("too many redirects");
        }
        let url = attempt.url();
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return attempt.error("untrusted redirect");
        }
        attempt.follow()
    });
    let mut builder = reqwest::Client::builder()
        .redirect(policy)
        .http1_only()
        .connect_timeout(Duration::from_secs(20))
        .read_timeout(Duration::from_secs(30))
        .tcp_keepalive(Duration::from_secs(20))
        .user_agent("HomeProxy-Agent");
    if let Some(proxy_addr) = proxy_url {
        let proxy = reqwest::Proxy::all(proxy_addr)
            .map_err(|_| "Некорректный адрес локального прокси для загрузки".to_string())?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|_| "Не удалось создать клиент загрузки обновлений".into())
}

fn local_agent_proxy_url() -> Option<String> {
    let dir = default_dir().ok()?;
    let status = control(&dir, CONTROL_PORT, "status", &Value::Null).ok()?;
    if status["enabled"] != true || status["routingActive"] != true || status["tun"] == true {
        return None;
    }
    if status["proxyListen"]["hasPassword"] == true {
        return None;
    }
    let port = status["proxyPort"].as_u64()?;
    (1024..=65531)
        .contains(&port)
        .then(|| format!("http://127.0.0.1:{port}"))
}

async fn fetch_metadata_with_fallback(
    direct_client: &reqwest::Client,
    proxy_client: Option<&reqwest::Client>,
    url: &str,
    max: usize,
) -> Result<Vec<u8>, String> {
    let mut last_err = String::new();
    for attempt in 0..3 {
        let use_proxy = attempt == 1 && proxy_client.is_some();
        let active_client = if use_proxy {
            proxy_client.unwrap()
        } else {
            direct_client
        };
        match fetch_limited(active_client, url, max).await {
            Ok(bytes) => return Ok(bytes),
            Err(err) => {
                eprintln!(
                    "[UPDATE] metadata fetch failed attempt={} proxy={} url={} err={}",
                    attempt + 1,
                    use_proxy,
                    url,
                    err
                );
                last_err = err;
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(450));
                }
            }
        }
    }
    Err(last_err)
}

fn emit_progress<R: tauri::Runtime>(
    app: &AppHandle<R>,
    stage: &str,
    percent: Option<u8>,
    downloaded: Option<u64>,
    total: Option<u64>,
    message: &str,
) {
    let payload = json!({
        "stage": stage,
        "percent": percent,
        "downloaded": downloaded,
        "total": total,
        "message": message,
    });
    if let Some(state) = app.try_state::<WindowsUpdates>() {
        if let Ok(mut guard) = state.progress.lock() {
            *guard = (stage != "idle").then(|| payload.clone());
        }
    }
    let _ = app.emit("update-progress", payload);
}

struct ProgressResetGuard<'a, R: tauri::Runtime> {
    app: &'a AppHandle<R>,
    active: bool,
}

impl<'a, R: tauri::Runtime> ProgressResetGuard<'a, R> {
    fn new(app: &'a AppHandle<R>) -> Self {
        Self { app, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl<R: tauri::Runtime> Drop for ProgressResetGuard<'_, R> {
    fn drop(&mut self) {
        if self.active {
            emit_progress(self.app, "idle", None, None, None, "");
        }
    }
}

async fn fetch_limited_stream<F>(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
    expected_total: Option<u64>,
    mut on_progress: F,
) -> Result<Vec<u8>, String>
where
    F: FnMut(u64, Option<u64>),
{
    let parsed = Url::parse(url).map_err(|_| "Некорректный URL обновления")?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Загрузка обновлений требует HTTPS".into());
    }
    let mut response = client
        .get(parsed)
        .send()
        .await
        .map_err(|err| format!("Ошибка сети: {err}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("Сервер обновлений вернул HTTP {}", status.as_u16()));
    }
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err("Превышен допустимый размер пакета обновления".into());
        }
    }
    let total = response.content_length().or(expected_total);
    let mut bytes =
        Vec::with_capacity(total.map(|t| t.min(max_bytes as u64) as usize).unwrap_or(0));
    let mut last_emit = Instant::now();
    let mut last_percent: Option<u8> = Some(0);
    on_progress(0, total);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| format!("Ошибка чтения ответа: {err}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err("Превышен допустимый размер пакета обновления".into());
        }
        bytes.extend_from_slice(&chunk);
        let downloaded = bytes.len() as u64;
        let percent = total
            .filter(|&t| t > 0)
            .map(|t| ((downloaded.saturating_mul(100)) / t).min(100) as u8);
        if percent != last_percent || last_emit.elapsed() >= Duration::from_millis(100) {
            last_percent = percent;
            last_emit = Instant::now();
            on_progress(downloaded, total);
        }
    }
    on_progress(bytes.len() as u64, total);
    Ok(bytes)
}

async fn fetch_limited(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    fetch_limited_stream(client, url, max_bytes, None, |_, _| {}).await
}

const MAX_DOWNLOAD_ATTEMPTS: usize = 5;

async fn fetch_resumable_package_with<F, S>(
    direct_client: &reqwest::Client,
    proxy_client: Option<&reqwest::Client>,
    url: &str,
    expected_size: u64,
    allow_loopback_http: bool,
    mut on_progress: F,
    mut on_retry: S,
) -> Result<Vec<u8>, String>
where
    F: FnMut(u64, u64),
    S: FnMut(usize, usize, u64),
{
    let parsed = Url::parse(url).map_err(|_| "Некорректный URL обновления")?;
    let loopback_http = allow_loopback_http
        && parsed.scheme() == "http"
        && matches!(parsed.host_str(), Some("127.0.0.1" | "::1" | "localhost"));
    if (!loopback_http && parsed.scheme() != "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("Загрузка обновлений требует HTTPS".into());
    }
    if expected_size == 0 || expected_size > MAX_PACKAGE_BYTES {
        return Err("Превышен допустимый размер пакета обновления".into());
    }
    let max_bytes = usize::try_from(expected_size)
        .map_err(|_| "Превышен допустимый размер пакета обновления")?;
    let mut bytes = Vec::with_capacity(max_bytes);
    let mut last_err = String::new();
    let backoff_secs = [1u64, 2, 4, 6];

    for attempt in 0..MAX_DOWNLOAD_ATTEMPTS {
        let client = match (attempt, proxy_client) {
            (1 | 2 | 4, Some(proxy)) => proxy,
            _ => direct_client,
        };
        if attempt > 0 {
            on_retry(attempt + 1, MAX_DOWNLOAD_ATTEMPTS, bytes.len() as u64);
            let delay =
                Duration::from_secs(backoff_secs[(attempt - 1).min(backoff_secs.len() - 1)]);
            let _ = tauri::async_runtime::spawn_blocking(move || std::thread::sleep(delay)).await;
        }
        let offset = bytes.len() as u64;
        let mut req = client.get(parsed.clone());
        if offset > 0 {
            req = req.header(reqwest::header::RANGE, format!("bytes={offset}-"));
        }
        let mut response = match req.send().await {
            Ok(resp) => resp,
            Err(err) => {
                last_err = format!("Ошибка сети: {err}");
                continue;
            }
        };
        let status = response.status();
        if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            bytes.clear();
            last_err = "Сервер сбросил диапазон докачки (HTTP 416)".into();
            continue;
        }
        if !status.is_success() {
            let code = status.as_u16();
            last_err = format!("Сервер обновлений вернул HTTP {code}");
            if matches!(code, 408 | 429 | 500 | 502 | 503 | 504) {
                continue;
            }
            return Err(last_err);
        }
        if offset > 0 {
            if status == reqwest::StatusCode::PARTIAL_CONTENT {
                let valid_range = response
                    .headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|text| {
                        text.trim()
                            .to_ascii_lowercase()
                            .starts_with(&format!("bytes {offset}-"))
                    });
                if !valid_range {
                    bytes.clear();
                    last_err = "Сервер вернул некорректный Content-Range".into();
                    continue;
                }
            } else {
                // Server ignored Range and sent full body from byte 0.
                bytes.clear();
            }
        }
        if bytes.is_empty() {
            if let Some(len) = response.content_length() {
                if len > expected_size {
                    return Err("Превышен допустимый размер пакета обновления".into());
                }
            }
        }

        let mut last_emit = Instant::now();
        let mut last_percent: Option<u8> = None;
        let mut stream_err = None;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > max_bytes {
                        return Err("Превышен допустимый размер пакета обновления".into());
                    }
                    bytes.extend_from_slice(&chunk);
                    let downloaded = bytes.len() as u64;
                    let percent =
                        Some(((downloaded.saturating_mul(100)) / expected_size).min(100) as u8);
                    if percent != last_percent || last_emit.elapsed() >= Duration::from_millis(120)
                    {
                        last_percent = percent;
                        last_emit = Instant::now();
                        on_progress(downloaded, expected_size);
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    stream_err = Some(format!("Обрыв потока: {err}"));
                    break;
                }
            }
        }
        if let Some(err) = stream_err {
            last_err = err;
            continue;
        }
        if bytes.len() as u64 == expected_size {
            on_progress(expected_size, expected_size);
            return Ok(bytes);
        }
        last_err = format!(
            "Загрузка оборвалась досрочно ({} из {} байт)",
            bytes.len(),
            expected_size
        );
    }

    Err(if last_err.is_empty() {
        "Не удалось завершить загрузку пакета обновления".into()
    } else {
        last_err
    })
}

fn extract_portable_zip(zip_bytes: &[u8], stage_dir: &Path) -> Result<(), String> {
    if stage_dir.exists() {
        fs::remove_dir_all(stage_dir)
            .map_err(|_| "Не удалось очистить каталог подготовки обновления")?;
    }
    fs::create_dir_all(stage_dir)
        .map_err(|_| "Не удалось создать каталог подготовки обновления")?;

    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|_| "Повреждённый архив обновления Windows")?;
    for idx in 0..archive.len() {
        let mut file = archive
            .by_index(idx)
            .map_err(|_| "Не удалось прочитать файл из архива обновления")?;
        if file.is_dir() {
            continue;
        }
        let Some(rel_path) = file.enclosed_name() else {
            return Err("Архив обновления содержит недопустимый путь".into());
        };
        let Some(file_name) = rel_path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if rel_path.components().count() != 1 || !PORTABLE_UPDATE_FILES.contains(&file_name) {
            continue;
        }
        let dest = stage_dir.join(file_name);
        let mut out = fs::File::create(&dest)
            .map_err(|_| "Не удалось записать файл обновления во временный каталог")?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)
            .map_err(|_| "Не удалось распаковать файл обновления")?;
        std::io::Write::write_all(&mut out, &buf)
            .map_err(|_| "Не удалось сохранить распакованный файл обновления")?;
    }

    if !stage_dir.join("homeproxy-desktop.exe").is_file()
        || !stage_dir.join("homeproxy-agent.exe").is_file()
        || !stage_dir.join("sing-box.exe").is_file()
    {
        return Err("Архив обновления не содержит обязательных исполняемых файлов".into());
    }
    Ok(())
}

pub(crate) async fn command<R: tauri::Runtime>(
    app: &AppHandle<R>,
    command: &str,
    data: &Value,
) -> Result<Value, String> {
    let state = app.state::<WindowsUpdates>();
    let mut notice = None;
    let directory = default_dir()?;
    let paused = homeproxy_agent::controller::updates_paused(&directory)?;
    if paused {
        *state.offer.lock().await = None;
        if !matches!(command, "update-status" | "update-cancel") {
            return Err(PAUSED.into());
        }
    }
    let installed_version = app.package_info().version.to_string();
    match command {
        "update-status" => {}
        "update-check" => {
            let progress_guard = ProgressResetGuard::new(app);
            emit_progress(app, "checking", None, None, None, "Проверка обновлений…");
            let channel = data["channel"].as_str().ok_or("Укажите канал")?;
            if !matches!(channel, "dev" | "beta" | "stable") {
                return Err("Неизвестный канал обновлений".into());
            }
            let (Some(endpoint), Some(key)) = (ENDPOINT, PUBLIC_KEY) else {
                return Err("Источник обновлений не задан в сборке".into());
            };
            {
                let mut offer = state.offer.lock().await;
                if offer
                    .as_ref()
                    .is_some_and(|current| current.staged.is_some())
                {
                    return Err("Сначала отмените подготовленное обновление".into());
                }
                *offer = None;
            }
            let feed_base = endpoint
                .replace("{channel}", channel)
                .trim_end_matches('/')
                .to_string();
            let client = build_http_client(Duration::from_secs(25))?;
            let proxy_addr = tauri::async_runtime::spawn_blocking(local_agent_proxy_url)
                .await
                .ok()
                .flatten();
            let proxy_client = proxy_addr
                .as_deref()
                .and_then(|addr| build_download_client(Some(addr)).ok());
            let manifest_url = format!("{feed_base}/release.json");
            let sig_url = format!("{feed_base}/release.sig");
            let manifest_bytes = match fetch_metadata_with_fallback(
                &client,
                proxy_client.as_ref(),
                &manifest_url,
                MAX_MANIFEST_BYTES,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(err) => {
                    if let Some(soft) = classify_check_error(&err) {
                        drop(progress_guard);
                        notice = Some(soft);
                        let offer = state.offer.lock().await;
                        return Ok(build_status_json(
                            &installed_version,
                            paused,
                            &offer,
                            notice,
                            current_progress(app),
                        ));
                    }
                    return Err("Не удалось получить манифест обновлений Windows".into());
                }
            };
            let sig_bytes = match fetch_metadata_with_fallback(
                &client,
                proxy_client.as_ref(),
                &sig_url,
                MAX_SIGNATURE_BYTES,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(err) => {
                    if let Some(soft) = classify_check_error(&err) {
                        drop(progress_guard);
                        notice = Some(soft);
                        let offer = state.offer.lock().await;
                        return Ok(build_status_json(
                            &installed_version,
                            paused,
                            &offer,
                            notice,
                            current_progress(app),
                        ));
                    }
                    return Err("Не удалось получить подпись обновлений Windows".into());
                }
            };
            let sig_text = String::from_utf8(sig_bytes)
                .map_err(|_| "Подпись обновлений повреждена".to_string())?;
            if let Some(artifact) = verify_and_select_artifact(
                &manifest_bytes,
                &sig_text,
                key,
                &ArtifactQuery {
                    installed_version: &installed_version,
                    component: "agent",
                    channel,
                    platform: "windows",
                    arch: "amd64",
                    max_package_bytes: MAX_PACKAGE_BYTES,
                },
            )? {
                let mut offer = state.offer.lock().await;
                *offer = Some(Offer {
                    channel: channel.to_owned(),
                    artifact,
                    staged: None,
                });
            } else {
                notice = Some("Совместимых обновлений нет");
            }
            drop(progress_guard);
        }
        "update-install" => {
            let progress_guard = ProgressResetGuard::new(app);
            let channel = data["channel"]
                .as_str()
                .ok_or("Сначала проверьте выбранный канал")?
                .to_owned();
            let req_version = data["version"]
                .as_str()
                .ok_or("Сначала проверьте выбранный канал")?
                .to_owned();
            let (download_url, expected_size, expected_sha, version) = {
                let offer = state.offer.lock().await;
                let selected = offer
                    .as_ref()
                    .filter(|entry| {
                        channel == entry.channel && req_version == entry.artifact.version
                    })
                    .ok_or("Сначала проверьте выбранный канал")?;
                (
                    selected.artifact.url.clone(),
                    selected.artifact.size,
                    selected.artifact.sha256.clone(),
                    selected.artifact.version.clone(),
                )
            };
            emit_progress(
                app,
                "downloading",
                Some(0),
                Some(0),
                Some(expected_size),
                &format!("Загрузка v{version}…"),
            );
            let direct_client = build_download_client(None)?;
            let proxy_addr = tauri::async_runtime::spawn_blocking(local_agent_proxy_url)
                .await
                .ok()
                .flatten();
            let proxy_client = proxy_addr
                .as_deref()
                .and_then(|addr| build_download_client(Some(addr)).ok());
            let bytes = fetch_resumable_package_with(
                &direct_client,
                proxy_client.as_ref(),
                &download_url,
                expected_size,
                false,
                |downloaded, total| {
                    let pct = downloaded
                        .saturating_mul(100)
                        .checked_div(total)
                        .map(|v| v.min(100) as u8);
                    emit_progress(
                        app,
                        "downloading",
                        pct,
                        Some(downloaded),
                        Some(total),
                        &format!("Загрузка v{version}…"),
                    );
                },
                |attempt, max_attempts, downloaded| {
                    let pct = downloaded
                        .saturating_mul(100)
                        .checked_div(expected_size)
                        .map(|v| v.min(100) as u8);
                    emit_progress(
                        app,
                        "downloading",
                        pct,
                        Some(downloaded),
                        Some(expected_size),
                        &format!("Докачка v{version} (попытка {attempt}/{max_attempts})…"),
                    );
                },
            )
            .await
            .map_err(|err| classify_download_error(&err))?;
            if bytes.len() as u64 != expected_size {
                return Err("Размер загруженного пакета не совпадает с манифестом".into());
            }
            emit_progress(
                app,
                "verifying",
                Some(100),
                Some(expected_size),
                Some(expected_size),
                "Проверка целостности (SHA-256)…",
            );
            let digest = format!("{:x}", Sha256::digest(&bytes));
            if !digest.eq_ignore_ascii_case(expected_sha.trim()) {
                return Err("Контрольная сумма пакета обновления не совпадает".into());
            }
            {
                let mut offer = state.offer.lock().await;
                if let Some(selected) = offer
                    .as_mut()
                    .filter(|entry| entry.channel == channel && entry.artifact.version == version)
                {
                    selected.staged = Some(bytes);
                }
            }
            drop(progress_guard);
        }
        "update-confirm" => {
            let mut progress_guard = ProgressResetGuard::new(app);
            let bytes = {
                let offer = state.offer.lock().await;
                let selected = offer.as_ref().ok_or("Подготовьте обновление")?;
                selected.staged.clone().ok_or("Подготовьте обновление")?
            };
            let current_exe =
                std::env::current_exe().map_err(|_| "Не удалось определить папку приложения")?;
            let exe_dir = current_exe
                .parent()
                .ok_or("Не удалось определить папку приложения")?
                .to_path_buf();
            let exe_name = current_exe
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or("Не удалось определить имя исполняемого файла")?
                .to_string();
            let stage_dir = exe_dir.join(".update-stage");
            let stage_clone = stage_dir.clone();
            emit_progress(
                app,
                "extracting",
                None,
                None,
                None,
                "Распаковка обновления…",
            );
            tauri::async_runtime::spawn_blocking(move || {
                extract_portable_zip(&bytes, &stage_clone)
            })
            .await
            .map_err(|_| "Распаковка обновления прервана")??;

            emit_progress(app, "applying", None, None, None, "Перезапуск и установка…");
            let stopped = tauri::async_runtime::spawn_blocking(stop_controller)
                .await
                .map_err(|_| "Не удалось остановить контроллер")??;
            crate::windows_server::mark_shutting_down(true);
            crate::windows_server::shutdown_running_server(&exe_dir).await;
            let restore_services = || async {
                crate::windows_server::mark_shutting_down(false);
                if crate::windows_autostart::effective_app_mode().as_deref() == Some("server")
                    && crate::windows_autostart::server_binary_available()
                {
                    let _ = crate::windows_server::start_and_wait_server(&exe_dir).await;
                }
                if stopped {
                    let _ = resume_controller().await;
                }
            };
            let policy = homeproxy_agent::controller::updates_paused(&directory);
            if !matches!(policy, Ok(false)) {
                let _ = fs::remove_dir_all(&stage_dir);
                restore_services().await;
                return Err(policy.err().unwrap_or_else(|| PAUSED.into()));
            }

            let temp_updater = std::env::temp_dir().join(format!(
                "homeproxy-portable-updater-{}.exe",
                std::process::id()
            ));
            if let Err(err) = fs::copy(stage_dir.join("homeproxy-agent.exe"), &temp_updater) {
                let _ = fs::remove_dir_all(&stage_dir);
                restore_services().await;
                return Err(format!(
                    "Не удалось подготовить установщик обновления: {err}"
                ));
            }

            let launch = Command::new(&temp_updater)
                .arg("apply-portable-update")
                .arg("--target-dir")
                .arg(&exe_dir)
                .arg("--stage-dir")
                .arg(&stage_dir)
                .arg("--wait-pid")
                .arg(std::process::id().to_string())
                .arg("--relaunch")
                .arg(&exe_name)
                .current_dir(std::env::temp_dir())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)
                .spawn();

            if launch.is_err() {
                let _ = fs::remove_file(&temp_updater);
                let _ = fs::remove_dir_all(&stage_dir);
                restore_services().await;
                return Err("Не удалось запустить установщик portable-обновления".into());
            }

            progress_guard.disarm();
            app.exit(0);
            let offer = state.offer.lock().await;
            return Ok(build_status_json(
                &installed_version,
                paused,
                &offer,
                Some("Обновление запускается..."),
                current_progress(app),
            ));
        }
        "update-cancel" => {
            if let Some(entry) = state.offer.lock().await.as_mut() {
                entry.staged = None;
            }
            emit_progress(app, "idle", None, None, None, "");
            notice = Some("Подготовка обновления отменена");
        }
        _ => return Err("Неизвестное действие обновления".into()),
    }
    let offer = state.offer.lock().await;
    let status = build_status_json(
        &installed_version,
        paused,
        &offer,
        notice,
        current_progress(app),
    );
    if matches!(command, "update-check" | "update-install" | "update-cancel") {
        let _ = app.emit("update-status-changed", &status);
    }
    Ok(status)
}

fn build_status_json(
    installed_version: &str,
    paused: bool,
    offer: &Option<Offer>,
    notice: Option<&str>,
    progress: Option<Value>,
) -> Value {
    let active = offer.as_ref().is_some_and(|entry| entry.staged.is_some());
    json!({
        "configured": ENDPOINT.is_some() && PUBLIC_KEY.is_some(),
        "installed": installed_version,
        "allowed": true,
        "paused": paused,
        "active": active,
        "confirm": active,
        "notice": notice.or(active.then_some("Пакет проверен и готов к установке")),
        "progress": progress,
        "offer": offer.as_ref().map(|entry| json!({
            "channel": entry.channel,
            "version": entry.artifact.version,
            "size": entry.artifact.size,
            "notes": entry.artifact.notes,
        }))
    })
}

fn resume_marker(directory: &Path) -> PathBuf {
    directory.join("resume-after-windows-update")
}

async fn resume_controller() -> Result<(), String> {
    let marker = resume_marker(&default_dir()?);
    if !marker
        .try_exists()
        .map_err(|_| "Не удалось проверить состояние обновления")?
    {
        return Ok(());
    }
    let mode = fs::read_to_string(&marker).unwrap_or_default();
    let mode = mode.trim();
    let want_service = mode == "service" || super::windows_mode::agent_service_installed();
    let want_tun = mode == "tun" || crate::windows_autostart::load_settings().tun_enabled;
    if want_service && want_tun {
        if !tauri::async_runtime::spawn_blocking(super::windows_mode::start_agent_service)
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(false)
        {
            super::start_agent().await?;
        }
    } else {
        super::start_agent().await?;
        if want_tun && super::windows_mode::tun_task_installed() {
            let _ =
                tauri::async_runtime::spawn_blocking(|| super::windows_mode::switch(true)).await;
        }
    }
    match fs::remove_file(marker) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("Не удалось очистить состояние обновления".into()),
    }
}

fn stop_controller() -> Result<bool, String> {
    crate::windows_proxy_guard::clear_stale_system_proxy(
        crate::windows_proxy_guard::DEFAULT_LOCAL_PROXY_PORT,
    );
    let directory = default_dir()?;
    if super::windows_mode::agent_service_running() {
        fs::write(resume_marker(&directory), "service")
            .map_err(|_| "Не удалось сохранить запуск службы после обновления")?;
        super::windows_mode::stop_agent_service()?;
        return Ok(true);
    }
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, CONTROL_PORT));
    if TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err() {
        return Ok(false);
    }
    let status = control(&directory, CONTROL_PORT, "status", &Value::Null)?;
    if status["strict"] == true {
        return Err("Отключите строгий режим перед обновлением Windows".into());
    }
    let mode_tag = if status["tun"] == true {
        "tun"
    } else {
        "local"
    };
    fs::write(resume_marker(&directory), mode_tag)
        .map_err(|_| "Не удалось сохранить запуск контроллера после обновления")?;
    control(&directory, CONTROL_PORT, "shutdown", &Value::Null)?;
    let wait = Instant::now() + Duration::from_secs(8);
    while Instant::now() < wait {
        if TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err() {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("Контроллер ещё работает. Установка отложена".into())
}

#[cfg(test)]
mod tests {
    use super::{
        extract_portable_zip, verify_and_select_artifact, ArtifactQuery, MAX_PACKAGE_BYTES,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::io::Write;

    #[test]
    fn verifies_signed_manifest_and_picks_newer_windows_portable_agent() {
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

        let manifest = serde_json::json!({
            "format": 1,
            "artifacts": [
                {
                    "component": "server",
                    "channel": "stable",
                    "version": "0.9.0",
                    "platform": "windows",
                    "arch": "amd64",
                    "url": "https://example.com/server.exe",
                    "size": 100,
                    "sha256": "00",
                    "apiMin": 1,
                    "apiMax": 1
                },
                {
                    "component": "agent",
                    "channel": "stable",
                    "version": "0.4.0",
                    "platform": "windows",
                    "arch": "amd64",
                    "url": "https://example.com/agent-0.4.0.zip",
                    "size": 2048,
                    "sha256": "ab",
                    "apiMin": 1,
                    "apiMax": 1,
                    "notes": "Portable update"
                }
            ]
        });
        let raw_manifest = serde_json::to_vec(&manifest).unwrap();
        let sig = STANDARD.encode(pair.sign(&raw_manifest).as_ref());

        let picked = verify_and_select_artifact(
            &raw_manifest,
            &sig,
            &pem,
            &ArtifactQuery {
                installed_version: "0.3.2",
                component: "agent",
                channel: "stable",
                platform: "windows",
                arch: "amd64",
                max_package_bytes: MAX_PACKAGE_BYTES,
            },
        )
        .unwrap();
        assert_eq!(picked.as_ref().unwrap().version, "0.4.0");
        assert_eq!(
            picked.as_ref().unwrap().url,
            "https://example.com/agent-0.4.0.zip"
        );

        let same_ver = verify_and_select_artifact(
            &raw_manifest,
            &sig,
            &pem,
            &ArtifactQuery {
                installed_version: "0.4.0",
                component: "agent",
                channel: "stable",
                platform: "windows",
                arch: "amd64",
                max_package_bytes: MAX_PACKAGE_BYTES,
            },
        )
        .unwrap();
        assert!(same_ver.is_none());

        let mut tampered = raw_manifest.clone();
        tampered.push(b' ');
        assert!(verify_and_select_artifact(
            &tampered,
            &sig,
            &pem,
            &ArtifactQuery {
                installed_version: "0.3.2",
                component: "agent",
                channel: "stable",
                platform: "windows",
                arch: "amd64",
                max_package_bytes: MAX_PACKAGE_BYTES,
            },
        )
        .is_err());
    }

    #[test]
    fn extracts_portable_zip_and_blocks_zip_slip() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("homeproxy-desktop.exe", options).unwrap();
            writer.write_all(b"desktop").unwrap();
            writer.start_file("homeproxy-agent.exe", options).unwrap();
            writer.write_all(b"agent").unwrap();
            writer.start_file("sing-box.exe", options).unwrap();
            writer.write_all(b"core").unwrap();
            writer.start_file("sing-box-license.txt", options).unwrap();
            writer.write_all(b"lic").unwrap();
            writer.finish().unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join(".update-stage");
        extract_portable_zip(cursor.get_ref(), &stage).unwrap();
        assert!(stage.join("homeproxy-desktop.exe").is_file());
        assert!(stage.join("homeproxy-agent.exe").is_file());
        assert!(stage.join("sing-box.exe").is_file());
        assert!(stage.join("sing-box-license.txt").is_file());
    }

    #[test]
    fn resumes_interrupted_download_with_http_range() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        let payload: Vec<u8> = (0..131_072u32).map(|i| (i % 251) as u8).collect();
        let total_len = payload.len();
        let split_at = total_len / 2;
        let payload_clone = payload.clone();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut range_header = None;
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() > 0 {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("range") {
                            range_header = Some(v.trim().to_string());
                        }
                    }
                    line.clear();
                }
                if idx == 0 {
                    assert!(range_header.is_none());
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                    );
                    stream.write_all(header.as_bytes()).unwrap();
                    stream.write_all(&payload_clone[..split_at]).unwrap();
                    // Simulate abrupt connection drop mid-stream.
                    drop(stream);
                } else {
                    assert_eq!(
                        range_header.as_deref(),
                        Some(format!("bytes={split_at}-").as_str())
                    );
                    let rem = &payload_clone[split_at..];
                    let end = total_len - 1;
                    let header = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {split_at}-{end}/{total_len}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        rem.len()
                    );
                    stream.write_all(header.as_bytes()).unwrap();
                    stream.write_all(rem).unwrap();
                }
            }
        });

        let downloaded = tauri::async_runtime::block_on(async {
            let client = super::build_download_client(None).unwrap();
            super::fetch_resumable_package_with(
                &client,
                None,
                &format!("http://127.0.0.1:{port}/agent.zip"),
                total_len as u64,
                true,
                |_, _| {},
                |_, _, _| {},
            )
            .await
            .unwrap()
        });
        server.join().unwrap();
        assert_eq!(downloaded.len(), payload.len());
        assert_eq!(downloaded, payload);
    }
}
