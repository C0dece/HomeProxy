use crate::windows_autostart;
use homeproxy_agent::{control, default_dir, CONTROL_PORT};
use reqwest::{redirect::Policy, Certificate, Client, Method};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    ffi::OsStr,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::{ffi::OsStrExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};
use tauri::async_runtime::Mutex as AsyncMutex;
use url::Url;
use windows_sys::Win32::{
    Foundation::{CloseHandle, WAIT_OBJECT_0},
    System::{
        Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_LOCAL_MACHINE, KEY_READ,
            REG_EXPAND_SZ, REG_SZ,
        },
        Threading::{
            OpenEventW, OpenProcess, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
            PROCESS_SYNCHRONIZE,
        },
    },
};

static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static SERVER_OP_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();

fn server_op_lock() -> &'static AsyncMutex<()> {
    SERVER_OP_LOCK.get_or_init(|| AsyncMutex::new(()))
}

pub fn mark_shutting_down(value: bool) {
    SHUTTING_DOWN.store(value, Ordering::SeqCst);
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerConfig {
    listen: String,
    #[serde(default)]
    tunnel_listen: String,
    #[serde(default)]
    local_admin_listen: String,
    #[serde(default)]
    public_url: String,
    #[serde(default)]
    cert_file: String,
    #[serde(default)]
    admin_token_file: String,
}

struct EndpointInfo {
    base_url: String,
    resolve_host: Option<(String, SocketAddr)>,
    cert_path: Option<PathBuf>,
    token_path: Option<PathBuf>,
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(Some(0)).collect()
}

fn split_windows_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    for ch in input.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    args.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(current);
    }
    args
}

fn parse_service_dir(image_path: &str) -> Option<PathBuf> {
    let args = split_windows_args(image_path.trim());
    if args.is_empty() {
        return None;
    }
    for pair in args.windows(2) {
        let flag = pair[0].to_ascii_lowercase();
        if flag == "-config" || flag == "--config" {
            if let Some(parent) = Path::new(&pair[1]).parent() {
                if !parent.as_os_str().is_empty() {
                    return Some(parent.to_path_buf());
                }
            }
        }
    }
    Path::new(&args[0])
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

pub fn detect_windows_service_dir() -> Option<PathBuf> {
    let key_path = wide("SYSTEM\\CurrentControlSet\\Services\\HomeProxyServer");
    let value_name = wide("ImagePath");
    let mut hkey = std::ptr::null_mut();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key_path.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if opened != 0 {
        return None;
    }
    let mut kind = 0u32;
    let mut size = 0u32;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    let result = if status == 0 && (kind == REG_SZ || kind == REG_EXPAND_SZ) && size >= 2 {
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let status2 = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status2 == 0 {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let raw = String::from_utf16_lossy(&buf[..len]);
            parse_service_dir(&raw).filter(|d| d.join("server.json").is_file())
        } else {
            None
        }
    } else {
        None
    };
    unsafe { RegCloseKey(hkey) };
    result
}

pub fn resolve_server_dir() -> Result<(PathBuf, bool), String> {
    if let Some(svc_dir) = detect_windows_service_dir() {
        return Ok((svc_dir, true));
    }
    Ok((windows_autostart::exe_dir()?, false))
}

fn is_windows_service_dir(dir: &Path) -> bool {
    detect_windows_service_dir().is_some_and(|svc| svc == dir)
}

fn resolve_path(base: &Path, raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

fn parse_listen_socket_addr(listen: &str) -> Result<SocketAddr, String> {
    let mut addr: SocketAddr = listen
        .trim()
        .parse()
        .map_err(|_| format!("Некорректный адрес listen в server.json: {listen}"))?;
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            addr.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            addr.set_ip(IpAddr::V6(Ipv6Addr::LOCALHOST));
        }
        _ => {}
    }
    Ok(addr)
}

fn read_server_config(dir: &Path) -> Result<ServerConfig, String> {
    let cfg_path = dir.join("server.json");
    let raw = fs::read_to_string(&cfg_path)
        .map_err(|_| "Файл server.json не найден рядом с homeproxy-server.exe".to_string())?;
    serde_json::from_str(&raw).map_err(|_| "Не удалось разобрать server.json".to_string())
}

fn build_endpoint_info(dir: &Path) -> Result<EndpointInfo, String> {
    let cfg = read_server_config(dir)?;
    let token_path = (!cfg.admin_token_file.trim().is_empty())
        .then(|| resolve_path(dir, cfg.admin_token_file.trim()));

    if !cfg.local_admin_listen.trim().is_empty() {
        let local_addr = parse_listen_socket_addr(cfg.local_admin_listen.trim())?;
        return Ok(EndpointInfo {
            base_url: format!("http://{local_addr}"),
            resolve_host: None,
            cert_path: None,
            token_path,
        });
    }

    let listen_addr = parse_listen_socket_addr(&cfg.listen)?;
    if !cfg.cert_file.trim().is_empty() {
        let host = Url::parse(cfg.public_url.trim())
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "localhost".to_string());
        let cert_path = resolve_path(dir, cfg.cert_file.trim());
        Ok(EndpointInfo {
            base_url: format!("https://{host}:{}", listen_addr.port()),
            resolve_host: Some((host, listen_addr)),
            cert_path: Some(cert_path),
            token_path,
        })
    } else {
        Ok(EndpointInfo {
            base_url: format!("http://{listen_addr}"),
            resolve_host: None,
            cert_path: None,
            token_path,
        })
    }
}

fn local_client_base_url(dir: &Path) -> Result<(String, u16), String> {
    let cfg = read_server_config(dir)?;
    let listen_addr = parse_listen_socket_addr(&cfg.listen)?;
    let scheme = if cfg.cert_file.trim().is_empty() {
        "http"
    } else {
        "https"
    };
    Ok((format!("{scheme}://{listen_addr}"), listen_addr.port()))
}

fn build_client(info: &EndpointInfo, timeout: Duration) -> Result<Client, String> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(timeout);
    if let Some((host, addr)) = &info.resolve_host {
        builder = builder.resolve(host, *addr);
    }
    if let Some(cert_path) = &info.cert_path {
        let pem = fs::read(cert_path)
            .map_err(|_| "Не удалось прочитать TLS-сертификат сервера".to_string())?;
        let cert = Certificate::from_pem(&pem)
            .map_err(|_| "Некорректный PEM-сертификат сервера".to_string())?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|_| "Не удалось создать локальный HTTP-клиент".to_string())
}

fn read_admin_token(info: &EndpointInfo) -> String {
    let Some(path) = &info.token_path else {
        return String::new();
    };
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub async fn check_health(dir: &Path, timeout: Duration) -> Result<(u16, Value), String> {
    let info = build_endpoint_info(dir)?;
    let client = build_client(&info, timeout)?;
    let url = format!("{}/healthz", info.base_url);
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|err| format!("Сервер недоступен: {err}"))?;
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    Ok((status, body))
}

fn spawn_server_process(dir: &Path) -> Result<Child, String> {
    let server_exe = dir.join("homeproxy-server.exe");
    if !server_exe.is_file() {
        return Err("Поместите homeproxy-server.exe рядом с homeproxy-desktop.exe".into());
    }
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = Command::new(server_exe);
    cmd.current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    cmd.spawn()
        .map_err(|err| format!("Не удалось запустить homeproxy-server.exe: {err}"))
}

pub async fn start_and_wait_server(dir: &Path) -> Result<String, String> {
    let _guard = server_op_lock().lock().await;
    if let Ok((status, _)) = check_health(dir, Duration::from_millis(800)).await {
        if status == 200 {
            let info = build_endpoint_info(dir)?;
            return Ok(read_admin_token(&info));
        }
    }
    if is_windows_service_dir(dir) {
        return Err(
            "Служба Windows HomeProxyServer остановлена. Запустите её в «Службах» или нажмите «Перезапустить»."
                .into(),
        );
    }

    let mut child = spawn_server_process(dir)?;
    let deadline = Instant::now() + Duration::from_secs(18);
    while Instant::now() < deadline {
        if let Ok(Some(code)) = child.try_wait() {
            return Err(format!(
                "homeproxy-server.exe завершился при запуске ({code}). Проверьте server.json и порты"
            ));
        }
        if let Ok((status, _)) = check_health(dir, Duration::from_millis(800)).await {
            if status == 200 {
                let info = build_endpoint_info(dir)?;
                return Ok(read_admin_token(&info));
            }
        }
        tauri::async_runtime::spawn_blocking(|| std::thread::sleep(Duration::from_millis(200)))
            .await
            .map_err(|_| "Ожидание запуска прервано".to_string())?;
    }
    Err("Сервер не успел запуститься. Проверьте порты и sing-box.exe".into())
}

fn signal_server_shutdown(pid: u32) {
    if pid == 0 {
        return;
    }
    let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    let event_name = wide(&format!("Local\\HomeProxyServerShutdown-{pid}"));
    let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, event_name.as_ptr()) };
    if !event.is_null() {
        unsafe {
            SetEvent(event);
            CloseHandle(event);
        }
    }
    if !process.is_null() {
        let _ = unsafe { WaitForSingleObject(process, 5000) } == WAIT_OBJECT_0;
        unsafe { CloseHandle(process) };
    }
}

pub async fn shutdown_running_server(dir: &Path) {
    if is_windows_service_dir(dir) {
        return;
    }
    let _guard = server_op_lock().lock().await;
    if let Ok((_, body)) = check_health(dir, Duration::from_millis(800)).await {
        if let Some(pid) = body["pid"].as_u64().and_then(|v| u32::try_from(v).ok()) {
            tauri::async_runtime::spawn_blocking(move || signal_server_shutdown(pid))
                .await
                .ok();
        }
    }
}

pub fn start_watchdog() {
    tauri::async_runtime::spawn(async move {
        let Ok((dir, is_service)) = resolve_server_dir() else {
            return;
        };
        if !is_service
            && windows_autostart::effective_app_mode().as_deref() == Some("server")
            && windows_autostart::server_binary_available()
        {
            let _ = start_and_wait_server(&dir).await;
        }
        let mut failures: u8 = 0;
        loop {
            tauri::async_runtime::spawn_blocking(|| std::thread::sleep(Duration::from_secs(10)))
                .await
                .ok();
            if SHUTTING_DOWN.load(Ordering::Relaxed) {
                break;
            }
            if is_service
                || windows_autostart::effective_app_mode().as_deref() != Some("server")
                || !windows_autostart::server_binary_available()
            {
                failures = 0;
                continue;
            }
            let settings = windows_autostart::load_settings();
            if !settings.server_auto_restart {
                failures = 0;
                continue;
            }
            if dir.join(".homeproxy-updates").join("pending.json").exists() {
                failures = 0;
                continue;
            }
            match check_health(&dir, Duration::from_secs(2)).await {
                Ok((200, _)) => failures = 0,
                _ => {
                    failures = failures.saturating_add(1);
                    if failures >= 2
                        && !SHUTTING_DOWN.load(Ordering::Relaxed)
                        && windows_autostart::effective_app_mode().as_deref() == Some("server")
                    {
                        let _ = start_and_wait_server(&dir).await;
                        failures = 0;
                    }
                }
            }
        }
    });
}

fn is_loopback_server_url(raw: &str, expected_port: u16) -> bool {
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let clean = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let is_loopback = clean == "127.0.0.1" || clean == "localhost" || clean == "::1";
    is_loopback && parsed.port_or_known_default() == Some(expected_port)
}

pub async fn link_local_agent_inner(force: bool) -> Result<Value, String> {
    let (dir, _) = resolve_server_dir()?;
    let admin_token = start_and_wait_server(&dir).await?;
    let (local_base, local_port) = local_client_base_url(&dir)?;

    let mut status = tauri::async_runtime::spawn_blocking(|| {
        crate::start_local_agent()?;
        let data_dir = default_dir()?;
        control(&data_dir, CONTROL_PORT, "status", &Value::Null)
    })
    .await
    .map_err(|_| "Запуск локального агента прерван".to_string())??;

    let is_linked = status["linked"] == true;
    let is_local_url = status["serverUrl"]
        .as_str()
        .is_some_and(|raw| is_loopback_server_url(raw, local_port));

    if is_linked && is_local_url && !force {
        let synced = tauri::async_runtime::spawn_blocking(|| {
            let data_dir = default_dir()?;
            control(&data_dir, CONTROL_PORT, "sync", &Value::Null)
        })
        .await
        .map_err(|_| "Синхронизация локального агента прервана".to_string())??;
        if synced["linked"] == true {
            return Ok(json!({
                "status": "already_linked_local",
                "agentStatus": synced,
            }));
        }
        status = synced;
    }

    if status["linked"] == true && !is_local_url && !force {
        return Ok(json!({
            "status": "linked_remote",
            "serverUrl": status["serverUrl"],
            "agentStatus": status,
        }));
    }

    if status["linked"] == true && force {
        tauri::async_runtime::spawn_blocking(|| {
            let data_dir = default_dir()?;
            control(&data_dir, CONTROL_PORT, "disconnect", &Value::Null)
        })
        .await
        .map_err(|_| "Отключение текущей подписки прервано".to_string())??;
    }

    let label = std::env::var("COMPUTERNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|name| format!("{name} (Сервер)"))
        .unwrap_or_else(|| "Этот ПК (Сервер)".to_string());

    let info = build_endpoint_info(&dir)?;
    let client = build_client(&info, Duration::from_secs(15))?;
    let invite_url = format!("{}/api/v1/admin/invites", info.base_url);
    let response = client
        .post(invite_url)
        .bearer_auth(&admin_token)
        .json(&json!({
            "userId": "",
            "label": label,
            "transport": "agent",
            "universal": false,
            "linkType": "permanent",
            "canEditGlobal": true,
        }))
        .send()
        .await
        .map_err(|err| format!("Не удалось создать локальное устройство на сервере: {err}"))?;

    let http_status = response.status();
    let invite_body: Value = response.json().await.unwrap_or(Value::Null);
    if !http_status.is_success() {
        return Err(format!(
            "Локальный сервер отклонил создание привязки ({})",
            http_status.as_u16()
        ));
    }
    let raw_link = invite_body["link"]
        .as_str()
        .ok_or("Сервер не вернул ссылку подключения")?;
    let parsed_link =
        Url::parse(raw_link).map_err(|_| "Сервер вернул некорректную ссылку".to_string())?;
    let token = parsed_link
        .fragment()
        .filter(|f| !f.is_empty())
        .ok_or("В ответе сервера отсутствует токен подключения")?;
    let local_connect_link = format!("{local_base}/connect#{token}");
    let device_id = invite_body["id"].clone();

    let agent_status = tauri::async_runtime::spawn_blocking(move || {
        let data_dir = default_dir()?;
        control(
            &data_dir,
            CONTROL_PORT,
            "connect",
            &json!({ "link": local_connect_link }),
        )
    })
    .await
    .map_err(|_| "Подключение локального агента прервано".to_string())??;

    Ok(json!({
        "status": "linked_local",
        "deviceId": device_id,
        "agentStatus": agent_status,
    }))
}

#[tauri::command]
pub async fn ensure_server_started() -> Result<Value, String> {
    let (dir, _) = resolve_server_dir()?;
    let token = start_and_wait_server(&dir).await?;
    Ok(json!({ "started": true, "token": token }))
}

#[tauri::command]
pub async fn server_health() -> Result<Value, String> {
    let (dir, _) = resolve_server_dir()?;
    let (status, body) = check_health(&dir, Duration::from_secs(2)).await?;
    Ok(json!({
        "ok": status == 200,
        "status": status,
        "body": body,
    }))
}

#[tauri::command]
pub async fn server_api(
    token: String,
    path: String,
    method: String,
    body: Option<Value>,
) -> Result<Value, String> {
    let (dir, _) = resolve_server_dir()?;
    let info = build_endpoint_info(&dir)?;
    let client = build_client(&info, Duration::from_secs(25))?;

    let clean_path = path.trim_start_matches('/');
    let url = format!("{}/api/v1/admin/{clean_path}", info.base_url);
    let http_method = Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
        .map_err(|_| "Некорректный HTTP-метод".to_string())?;

    let mut req = client.request(http_method, url).bearer_auth(token);
    if let Some(payload) = body {
        req = req.json(&payload);
    }

    let response = req
        .send()
        .await
        .map_err(|err| format!("Запрос к серверу не выполнен: {err}"))?;
    let status = response.status().as_u16();
    if status == 204 {
        return Ok(json!({ "status": 204, "body": Value::Null }));
    }
    let parsed: Value = response.json().await.unwrap_or(Value::Null);
    Ok(json!({ "status": status, "body": parsed }))
}

#[tauri::command]
pub async fn server_gui_settings_get() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let (dir, _) = resolve_server_dir()?;
        let stored = windows_autostart::load_settings();
        Ok(json!({
            "autostart": windows_autostart::is_autostart_enabled(),
            "startMinimized": stored.start_minimized,
            "autoRestart": stored.server_auto_restart,
            "serverDir": dir.to_string_lossy(),
        }))
    })
    .await
    .map_err(|_| "Не удалось прочитать настройки сервера".to_string())?
}

#[tauri::command]
pub async fn server_gui_settings_set(data: Value) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (dir, _) = resolve_server_dir()?;
        if let Some(autostart) = data["autostart"].as_bool() {
            windows_autostart::set_autostart(autostart)?;
        }
        let mut stored = windows_autostart::load_settings();
        if let Some(start_minimized) = data["startMinimized"].as_bool() {
            stored.start_minimized = start_minimized;
        }
        if let Some(auto_restart) = data["autoRestart"].as_bool() {
            stored.server_auto_restart = auto_restart;
        }
        windows_autostart::save_settings(&stored)?;
        Ok(json!({
            "autostart": windows_autostart::is_autostart_enabled(),
            "startMinimized": stored.start_minimized,
            "autoRestart": stored.server_auto_restart,
            "serverDir": dir.to_string_lossy(),
        }))
    })
    .await
    .map_err(|_| "Не удалось сохранить настройки сервера".to_string())?
}

#[tauri::command]
pub async fn server_restart() -> Result<Value, String> {
    let (dir, is_service) = resolve_server_dir()?;
    if is_service {
        let status = tauri::async_runtime::spawn_blocking(|| {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    "Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-Command','Restart-Service HomeProxyServer -Force') -Verb RunAs -Wait",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|err| format!("Не удалось запросить перезапуск службы: {err}"))
        })
        .await
        .map_err(|_| "Перезапуск службы прерван".to_string())??;
        if !status.success() {
            return Err("Не удалось перезапустить службу HomeProxyServer".into());
        }
        let deadline = Instant::now() + Duration::from_secs(18);
        while Instant::now() < deadline {
            if let Ok((200, _)) = check_health(&dir, Duration::from_millis(800)).await {
                let info = build_endpoint_info(&dir)?;
                return Ok(json!({ "restarted": true, "token": read_admin_token(&info) }));
            }
            tauri::async_runtime::spawn_blocking(|| std::thread::sleep(Duration::from_millis(250)))
                .await
                .ok();
        }
        return Err("Служба HomeProxyServer перезапущена, но API не ответил".into());
    }
    shutdown_running_server(&dir).await;
    let token = start_and_wait_server(&dir).await?;
    Ok(json!({ "restarted": true, "token": token }))
}

#[tauri::command]
pub async fn server_stop() -> Result<(), String> {
    let (dir, is_service) = resolve_server_dir()?;
    if is_service {
        return Err("Системную службу HomeProxyServer можно остановить в оснастке «Службы» Windows".into());
    }
    shutdown_running_server(&dir).await;
    Ok(())
}

#[tauri::command]
pub async fn open_server_folder() -> Result<(), String> {
    let (dir, _) = resolve_server_dir()?;
    Command::new("explorer.exe")
        .arg(&dir)
        .spawn()
        .map_err(|_| "Не удалось открыть папку приложения".to_string())?;
    Ok(())
}

#[tauri::command]
pub async fn link_local_agent(force: bool) -> Result<Value, String> {
    link_local_agent_inner(force).await
}

fn server_ports(dir: &Path) -> Result<(u16, Option<u16>), String> {
    let cfg = read_server_config(dir)?;
    let api_port = parse_listen_socket_addr(&cfg.listen)?.port();
    let tunnel_port = (!cfg.tunnel_listen.trim().is_empty())
        .then(|| parse_listen_socket_addr(cfg.tunnel_listen.trim()).ok())
        .flatten()
        .map(|a| a.port());
    Ok((api_port, tunnel_port))
}

fn build_firewall_script(api_port: u16, tunnel_port: Option<u16>) -> String {
    let mut parts = vec![
        "netsh advfirewall firewall delete rule name=\"HomeProxy Server API\" | Out-Null".to_string(),
        format!(
            "netsh advfirewall firewall add rule name=\"HomeProxy Server API\" dir=in action=allow protocol=TCP localport={api_port}"
        ),
    ];
    if let Some(tp) = tunnel_port {
        parts.push(
            "netsh advfirewall firewall delete rule name=\"HomeProxy Server Tunnel\" | Out-Null"
                .to_string(),
        );
        parts.push(format!(
            "netsh advfirewall firewall add rule name=\"HomeProxy Server Tunnel\" dir=in action=allow protocol=TCP localport={tp}"
        ));
    }
    parts.join("; ")
}

fn run_ps_dialog(script: &str, env_pairs: &[(&str, &str)]) -> Result<Option<String>, String> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let full = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
         Add-Type -AssemblyName System.Windows.Forms; \
         {script}"
    );
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-STA", "-WindowStyle", "Hidden", "-Command", &full])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .map_err(|err| format!("Не удалось открыть системное окно выбора: {err}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !stderr.is_empty() {
            return Err(stderr);
        }
        return Err("Системное окно выбора завершилось с ошибкой".into());
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(text))
    }
}

#[tauri::command]
pub async fn pick_folder() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        run_ps_dialog(
            "$d = New-Object System.Windows.Forms.FolderBrowserDialog; \
             $d.Description = 'Выберите папку для автобэкапов HomeProxy'; \
             $d.ShowNewFolderButton = $true; \
             if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.SelectedPath }",
            &[],
        )
    })
    .await
    .map_err(|_| "Выбор папки прерван".to_string())?
}

#[tauri::command]
pub async fn pick_backup_file() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        run_ps_dialog(
            "$d = New-Object System.Windows.Forms.OpenFileDialog; \
             $d.Title = 'Выберите файл резервной копии HomeProxy'; \
             $d.Filter = 'HomeProxy Backup (*.hpbackup)|*.hpbackup|All files (*.*)|*.*'; \
             $d.CheckFileExists = $true; \
             if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.FileName }",
            &[],
        )
    })
    .await
    .map_err(|_| "Выбор файла прерван".to_string())?
}

#[tauri::command]
pub async fn save_backup_file(default_name: String) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        run_ps_dialog(
            "$d = New-Object System.Windows.Forms.SaveFileDialog; \
             $d.Title = 'Сохранить полный бэкап HomeProxy'; \
             $d.Filter = 'HomeProxy Backup (*.hpbackup)|*.hpbackup'; \
             $d.DefaultExt = 'hpbackup'; \
             $d.AddExtension = $true; \
             $d.FileName = $env:HP_BACKUP_NAME; \
             if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.FileName }",
            &[("HP_BACKUP_NAME", &default_name)],
        )
    })
    .await
    .map_err(|_| "Выбор пути сохранения прерван".to_string())?
}

#[tauri::command]
pub async fn export_server_bundle(dest_path: String) -> Result<Value, String> {
    let (dir, _) = resolve_server_dir()?;
    let info = build_endpoint_info(&dir)?;
    let token = read_admin_token(&info);
    let res = server_api(
        token,
        "backup-bundle".to_string(),
        "POST".to_string(),
        Some(json!({ "targetPath": dest_path })),
    )
    .await?;
    let status = res["status"].as_u64().unwrap_or(500);
    if !(200..300).contains(&status) {
        let code = res["body"]["error"].as_str().unwrap_or("backup_failed");
        return Err(format!("Не удалось создать бэкап ({code})"));
    }
    Ok(res["body"].clone())
}

#[tauri::command]
pub async fn restore_server_bundle(bundle_path: String) -> Result<Value, String> {
    let (dir, is_service) = resolve_server_dir()?;
    let server_exe = dir.join("homeproxy-server.exe");
    if !server_exe.is_file() {
        return Err("homeproxy-server.exe не найден".into());
    }
    let clean_bundle = bundle_path.trim().to_string();
    if clean_bundle.is_empty() || !Path::new(&clean_bundle).is_file() {
        return Err("Указанный файл резервной копии не найден".into());
    }

    if is_service {
        let dir_clone = dir.clone();
        let exe_clone = server_exe.clone();
        let bundle_clone = clean_bundle.clone();
        let status = tauri::async_runtime::spawn_blocking(move || {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let script = "$ErrorActionPreference='Stop'; Stop-Service -Name 'HomeProxyServer' -Force; for($i=0;$i -lt 30;$i++){ if(-not (Get-Process -Name 'homeproxy-server' -EA SilentlyContinue)){break}; Start-Sleep -Milliseconds 300 }; try { & $env:HP_EXE -config 'server.json' --restore-bundle $env:HP_BUNDLE; if($LASTEXITCODE -ne 0){ throw 'restore failed' } } finally { Start-Service -Name 'HomeProxyServer' }";
            Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    "Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-Command',$env:HP_RESTORE_SCRIPT) -Verb RunAs -Wait",
                ])
                .current_dir(&dir_clone)
                .env("HP_RESTORE_SCRIPT", script)
                .env("HP_EXE", &exe_clone)
                .env("HP_BUNDLE", &bundle_clone)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|err| format!("Не удалось запустить восстановление службы: {err}"))
        })
        .await
        .map_err(|_| "Восстановление прервано".to_string())??;
        if !status.success() {
            return Err("Не удалось восстановить бэкап для службы HomeProxyServer".into());
        }
        let deadline = Instant::now() + Duration::from_secs(18);
        while Instant::now() < deadline {
            if let Ok((200, _)) = check_health(&dir, Duration::from_millis(800)).await {
                break;
            }
            tauri::async_runtime::spawn_blocking(|| std::thread::sleep(Duration::from_millis(250)))
                .await
                .ok();
        }
        let info = build_endpoint_info(&dir)?;
        let token = read_admin_token(&info);
        let mut agent_status = Value::Null;
        let mut link_error = Value::Null;
        if windows_autostart::effective_app_mode().as_deref() == Some("server") {
            match link_local_agent_inner(true).await {
                Ok(v) => agent_status = v["agentStatus"].clone(),
                Err(err) => link_error = Value::String(err),
            }
        }
        return Ok(json!({
            "restored": true,
            "token": token,
            "agentStatus": agent_status,
            "linkError": link_error,
        }));
    }

    let _guard = server_op_lock().lock().await;
    if let Ok((_, body)) = check_health(&dir, Duration::from_millis(800)).await {
        if let Some(pid) = body["pid"].as_u64().and_then(|v| u32::try_from(v).ok()) {
            tauri::async_runtime::spawn_blocking(move || signal_server_shutdown(pid))
                .await
                .ok();
        }
    }

    let exe_clone = server_exe.clone();
    let dir_clone = dir.clone();
    let restore_res = tauri::async_runtime::spawn_blocking(move || {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new(exe_clone)
            .current_dir(&dir_clone)
            .args(["-config", "server.json", "--restore-bundle", &clean_bundle])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|err| format!("Не удалось запустить восстановление: {err}"))
    })
    .await
    .map_err(|_| "Восстановление прервано".to_string())??;
    drop(_guard);

    if !restore_res.status.success() {
        let _ = start_and_wait_server(&dir).await;
        let stderr = String::from_utf8_lossy(&restore_res.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "Не удалось восстановить бэкап".into()
        } else {
            stderr
        });
    }

    let token = start_and_wait_server(&dir).await?;
    let mut agent_status = Value::Null;
    let mut link_error = Value::Null;
    if windows_autostart::effective_app_mode().as_deref() == Some("server") {
        match link_local_agent_inner(true).await {
            Ok(v) => agent_status = v["agentStatus"].clone(),
            Err(err) => link_error = Value::String(err),
        }
    }

    Ok(json!({
        "restored": true,
        "token": token,
        "agentStatus": agent_status,
        "linkError": link_error,
    }))
}

#[tauri::command]
pub async fn server_firewall_status() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let (dir, _) = resolve_server_dir()?;
        let (api_port, tunnel_port) = server_ports(&dir)?;
        let api_ok = Command::new("netsh")
            .args(["advfirewall", "firewall", "show", "rule", "name=HomeProxy Server API"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success());
        let tunnel_ok = match tunnel_port {
            Some(_) => Command::new("netsh")
                .args(["advfirewall", "firewall", "show", "rule", "name=HomeProxy Server Tunnel"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .is_ok_and(|s| s.success()),
            None => true,
        };
        Ok(json!({
            "allowed": api_ok && tunnel_ok,
            "apiPort": api_port,
            "tunnelPort": tunnel_port,
        }))
    })
    .await
    .map_err(|_| "Проверка брандмауэра прервана".to_string())?
}

#[tauri::command]
pub async fn server_firewall_allow() -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(|| {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let (dir, _) = resolve_server_dir()?;
        let (api_port, tunnel_port) = server_ports(&dir)?;
        let inner = build_firewall_script(api_port, tunnel_port);
        let status = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                "Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-Command',$env:HP_FW_SCRIPT) -Verb RunAs -Wait",
            ])
            .env("HP_FW_SCRIPT", inner)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|err| format!("Не удалось открыть запрос прав администратора: {err}"))?;
        if !status.success() {
            return Err("Разрешение в брандмауэре не было выдано".into());
        }
        Ok(true)
    })
    .await
    .map_err(|_| "Настройка брандмауэра прервана".to_string())?
}

#[cfg(test)]
mod tests {
    use super::{
        build_endpoint_info, build_firewall_script, local_client_base_url,
        parse_listen_socket_addr, parse_service_dir, server_ports,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;

    #[test]
    fn rewrites_unspecified_listen_to_loopback() {
        assert_eq!(
            parse_listen_socket_addr("0.0.0.0:8443").unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443)
        );
        assert_eq!(
            parse_listen_socket_addr("127.0.0.1:9000").unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000)
        );
    }

    #[test]
    fn builds_endpoint_and_local_client_base_url() {
        let dir = std::env::temp_dir().join(format!("hp-unified-srv-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("server.json"),
            r#"{
                "listen": "0.0.0.0:8443",
                "publicUrl": "https://proxy.example.com:8443",
                "certFile": "tls/cert.pem",
                "adminTokenFile": "keys/admin-token.txt"
            }"#,
        )
        .unwrap();

        let info = build_endpoint_info(&dir).unwrap();
        assert_eq!(info.base_url, "https://proxy.example.com:8443");
        assert_eq!(
            info.resolve_host,
            Some((
                "proxy.example.com".to_string(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443)
            ))
        );
        assert_eq!(info.cert_path, Some(dir.join("tls/cert.pem")));
        assert_eq!(info.token_path, Some(dir.join("keys/admin-token.txt")));

        let (local_url, port) = local_client_base_url(&dir).unwrap();
        assert_eq!(local_url, "https://127.0.0.1:8443");
        assert_eq!(port, 8443);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_ports_and_builds_firewall_script() {
        let dir = std::env::temp_dir().join(format!("hp-fw-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("server.json"),
            r#"{
                "listen": "0.0.0.0:9443",
                "tunnelListen": "0.0.0.0:9444"
            }"#,
        )
        .unwrap();

        let (api_port, tunnel_port) = server_ports(&dir).unwrap();
        assert_eq!(api_port, 9443);
        assert_eq!(tunnel_port, Some(9444));

        let script = build_firewall_script(api_port, tunnel_port);
        assert!(script.contains("localport=9443"));
        assert!(script.contains("localport=9444"));
        assert!(script.contains("HomeProxy Server API"));
        assert!(script.contains("HomeProxy Server Tunnel"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_windows_service_image_path() {
        assert_eq!(
            parse_service_dir(r"C:\HomeProxy\homeproxy-server.exe -config C:\HomeProxy\server.json"),
            Some(PathBuf::from(r"C:\HomeProxy"))
        );
        assert_eq!(
            parse_service_dir(
                r#""C:\Program Files\Home Proxy\homeproxy-server.exe" -config "D:\My Data\HomeProxy\server.json""#
            ),
            Some(PathBuf::from(r"D:\My Data\HomeProxy"))
        );
        assert_eq!(
            parse_service_dir(r#""C:\Program Files\HomeProxy\homeproxy-server.exe""#),
            Some(PathBuf::from(r"C:\Program Files\HomeProxy"))
        );
    }
}
