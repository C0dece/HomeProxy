use reqwest::{redirect::Policy, Certificate, Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};
use tauri::{
    async_runtime::Mutex as AsyncMutex,
    menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager,
};
use url::Url;

static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static SERVER_OP_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();

fn server_op_lock() -> &'static AsyncMutex<()> {
    SERVER_OP_LOCK.get_or_init(|| AsyncMutex::new(()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerConfig {
    listen: String,
    #[serde(default)]
    local_admin_listen: String,
    #[serde(default)]
    public_url: String,
    #[serde(default)]
    cert_file: String,
    #[serde(default)]
    admin_token_file: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ServerGuiSettings {
    start_minimized: bool,
    auto_restart: bool,
}

impl Default for ServerGuiSettings {
    fn default() -> Self {
        Self {
            start_minimized: false,
            auto_restart: true,
        }
    }
}

struct EndpointInfo {
    base_url: String,
    resolve_host: Option<(String, SocketAddr)>,
    cert_path: Option<PathBuf>,
    token_path: Option<PathBuf>,
}

fn exe_dir() -> Result<PathBuf, String> {
    std::env::current_exe()
        .map_err(|_| "Не удалось определить папку HomeProxy Server GUI".to_string())?
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "Не удалось определить каталог приложения".to_string())
}

fn settings_path(dir: &Path) -> PathBuf {
    dir.join("data").join("server-gui.json")
}

fn load_gui_settings(dir: &Path) -> ServerGuiSettings {
    let Ok(raw) = fs::read(settings_path(dir)) else {
        return ServerGuiSettings::default();
    };
    serde_json::from_slice(&raw).unwrap_or_default()
}

fn save_gui_settings(dir: &Path, settings: &ServerGuiSettings) -> Result<(), String> {
    let path = settings_path(dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| "Не удалось создать каталог настроек")?;
    }
    let data =
        serde_json::to_vec_pretty(settings).map_err(|_| "Не удалось сериализовать настройки")?;
    fs::write(path, data).map_err(|_| "Не удалось сохранить настройки HomeProxy Server".into())
}

#[cfg(windows)]
mod win_platform {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, HANDLE, WAIT_OBJECT_0,
        },
        System::{
            Registry::{
                RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
                HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ,
            },
            Threading::{
                CreateEventW, CreateMutexW, OpenEventW, OpenProcess, SetEvent, WaitForSingleObject,
                EVENT_MODIFY_STATE, PROCESS_SYNCHRONIZE,
            },
        },
    };

    const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const VALUE_NAME: &str = "HomeProxyServerGui";

    pub struct SingleInstanceGuard {
        pub mutex: HANDLE,
        pub show_event: HANDLE,
    }

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.show_event);
                CloseHandle(self.mutex);
            }
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        OsStr::new(value).encode_wide().chain(Some(0)).collect()
    }

    pub fn acquire_single_instance(
        mutex_name: &str,
        event_name: &str,
    ) -> Option<SingleInstanceGuard> {
        let mutex_w = wide(mutex_name);
        let event_w = wide(event_name);
        let mutex = unsafe { CreateMutexW(null_mut(), 0, mutex_w.as_ptr()) };
        if mutex.is_null() {
            return None;
        }
        let already_exists =
            std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32);
        if already_exists {
            let ev = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, event_w.as_ptr()) };
            if !ev.is_null() {
                unsafe {
                    SetEvent(ev);
                    CloseHandle(ev);
                }
            }
            unsafe { CloseHandle(mutex) };
            return None;
        }
        let show_event = unsafe { CreateEventW(null_mut(), 0, 0, event_w.as_ptr()) };
        Some(SingleInstanceGuard { mutex, show_event })
    }

    pub fn is_autostart_enabled() -> bool {
        let key_path = wide(RUN_KEY);
        let value_name = wide(VALUE_NAME);
        let mut hkey = null_mut();
        unsafe {
            if RegOpenKeyExW(HKEY_CURRENT_USER, key_path.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                return false;
            }
            let mut kind = 0u32;
            let mut size = 0u32;
            let status = RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                null_mut(),
                &mut kind,
                null_mut(),
                &mut size,
            );
            RegCloseKey(hkey);
            status == 0 && kind == REG_SZ && size > 2
        }
    }

    pub fn set_autostart(enabled: bool) -> Result<(), String> {
        let key_path = wide(RUN_KEY);
        let value_name = wide(VALUE_NAME);
        let mut hkey = null_mut();
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                key_path.as_ptr(),
                0,
                KEY_WRITE,
                &mut hkey,
            )
        };
        if open_status != 0 {
            return Err("Не удалось открыть ветку автозапуска Windows".into());
        }
        let result = if enabled {
            let exe = std::env::current_exe()
                .map_err(|_| "Не удалось определить путь HomeProxy Server GUI")?;
            let command = format!("\"{}\" --minimized", exe.display());
            let encoded = wide(&command);
            let bytes_len = (encoded.len() * std::mem::size_of::<u16>()) as u32;
            let status = unsafe {
                RegSetValueExW(
                    hkey,
                    value_name.as_ptr(),
                    0,
                    REG_SZ,
                    encoded.as_ptr().cast(),
                    bytes_len,
                )
            };
            if status == 0 {
                Ok(())
            } else {
                Err("Не удалось записать автозапуск сервера в реестр Windows".into())
            }
        } else {
            let status = unsafe { RegDeleteValueW(hkey, value_name.as_ptr()) };
            if status == 0 || status == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err("Не удалось удалить автозапуск сервера из реестра Windows".into())
            }
        };
        unsafe { RegCloseKey(hkey) };
        result
    }

    pub fn signal_server_shutdown(pid: u32) {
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
}

#[cfg(not(windows))]
mod win_platform {
    pub fn is_autostart_enabled() -> bool {
        false
    }
    pub fn set_autostart(_enabled: bool) -> Result<(), String> {
        Ok(())
    }
    pub fn signal_server_shutdown(_pid: u32) {}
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

fn build_endpoint_info(dir: &Path) -> Result<EndpointInfo, String> {
    let cfg_path = dir.join("server.json");
    let raw = fs::read_to_string(&cfg_path)
        .map_err(|_| "Файл server.json не найден рядом с homeproxy-server.exe".to_string())?;
    let cfg: ServerConfig =
        serde_json::from_str(&raw).map_err(|_| "Не удалось разобрать server.json".to_string())?;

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

async fn check_health(dir: &Path, timeout: Duration) -> Result<(u16, Value), String> {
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
    let server_exe = dir.join(if cfg!(windows) {
        "homeproxy-server.exe"
    } else {
        "homeproxy-server"
    });
    if !server_exe.is_file() {
        return Err("Поместите homeproxy-server.exe рядом с homeproxy-server-gui.exe".into());
    }
    let mut cmd = Command::new(server_exe);
    cmd.current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
    cmd.spawn()
        .map_err(|err| format!("Не удалось запустить homeproxy-server.exe: {err}"))
}

async fn start_and_wait_server(dir: &Path) -> Result<String, String> {
    let _guard = server_op_lock().lock().await;
    if let Ok((status, _)) = check_health(dir, Duration::from_millis(800)).await {
        if status == 200 {
            let info = build_endpoint_info(dir)?;
            return Ok(read_admin_token(&info));
        }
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

async fn shutdown_running_server(dir: &Path) {
    let _guard = server_op_lock().lock().await;
    if let Ok((_, body)) = check_health(dir, Duration::from_millis(800)).await {
        if let Some(pid) = body["pid"].as_u64().and_then(|v| u32::try_from(v).ok()) {
            tauri::async_runtime::spawn_blocking(move || win_platform::signal_server_shutdown(pid))
                .await
                .ok();
        }
    }
}

#[tauri::command]
async fn ensure_server_started() -> Result<Value, String> {
    let dir = exe_dir()?;
    let token = start_and_wait_server(&dir).await?;
    Ok(json!({ "started": true, "token": token }))
}

#[tauri::command]
async fn server_health() -> Result<Value, String> {
    let dir = exe_dir()?;
    let (status, body) = check_health(&dir, Duration::from_secs(2)).await?;
    Ok(json!({
        "ok": status == 200,
        "status": status,
        "body": body,
    }))
}

#[tauri::command]
async fn server_api(
    token: String,
    path: String,
    method: String,
    body: Option<Value>,
) -> Result<Value, String> {
    let dir = exe_dir()?;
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
async fn server_gui_settings_get() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let dir = exe_dir()?;
        let stored = load_gui_settings(&dir);
        Ok(json!({
            "autostart": win_platform::is_autostart_enabled(),
            "startMinimized": stored.start_minimized,
            "autoRestart": stored.auto_restart,
            "serverDir": dir.to_string_lossy(),
        }))
    })
    .await
    .map_err(|_| "Не удалось прочитать настройки сервера".to_string())?
}

#[tauri::command]
async fn server_gui_settings_set(data: Value) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let dir = exe_dir()?;
        if let Some(autostart) = data["autostart"].as_bool() {
            win_platform::set_autostart(autostart)?;
        }
        let mut stored = load_gui_settings(&dir);
        if let Some(start_minimized) = data["startMinimized"].as_bool() {
            stored.start_minimized = start_minimized;
        }
        if let Some(auto_restart) = data["autoRestart"].as_bool() {
            stored.auto_restart = auto_restart;
        }
        save_gui_settings(&dir, &stored)?;
        Ok(json!({
            "autostart": win_platform::is_autostart_enabled(),
            "startMinimized": stored.start_minimized,
            "autoRestart": stored.auto_restart,
            "serverDir": dir.to_string_lossy(),
        }))
    })
    .await
    .map_err(|_| "Не удалось сохранить настройки сервера".to_string())?
}

#[tauri::command]
async fn server_restart() -> Result<Value, String> {
    let dir = exe_dir()?;
    shutdown_running_server(&dir).await;
    let token = start_and_wait_server(&dir).await?;
    Ok(json!({ "restarted": true, "token": token }))
}

#[tauri::command]
async fn open_server_folder() -> Result<(), String> {
    let dir = exe_dir()?;
    #[cfg(windows)]
    {
        Command::new("explorer.exe")
            .arg(&dir)
            .spawn()
            .map_err(|_| "Не удалось открыть папку сервера".to_string())?;
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
    }
    Ok(())
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn start_watchdog() {
    tauri::async_runtime::spawn(async move {
        let Ok(dir) = exe_dir() else {
            return;
        };
        let _ = start_and_wait_server(&dir).await;
        let mut failures: u8 = 0;
        loop {
            tauri::async_runtime::spawn_blocking(|| std::thread::sleep(Duration::from_secs(10)))
                .await
                .ok();
            if SHUTTING_DOWN.load(Ordering::Relaxed) {
                break;
            }
            let settings = load_gui_settings(&dir);
            if !settings.auto_restart {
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
                    if failures >= 2 && !SHUTTING_DOWN.load(Ordering::Relaxed) {
                        let _ = start_and_wait_server(&dir).await;
                        failures = 0;
                    }
                }
            }
        }
    });
}

fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let open = MenuItemBuilder::with_id("open", "Открыть панель сервера").build(app)?;
    let restart = MenuItemBuilder::with_id("restart", "Перезапустить сервер").build(app)?;
    let quit = MenuItemBuilder::with_id("quit", "Выход (остановить сервер)").build(app)?;
    let menu = MenuBuilder::new(app)
        .items(&[&open, &restart, &PredefinedMenuItem::separator(app)?, &quit])
        .build()?;

    let mut builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("HomeProxy Server")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main_window(app),
            "restart" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Ok(dir) = exe_dir() {
                        shutdown_running_server(&dir).await;
                        let _ = start_and_wait_server(&dir).await;
                        show_main_window(&handle);
                    }
                });
            }
            "quit" => {
                SHUTTING_DOWN.store(true, Ordering::SeqCst);
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Ok(dir) = exe_dir() {
                        shutdown_running_server(&dir).await;
                    }
                    handle.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

pub fn run() {
    #[cfg(windows)]
    let single_instance = match win_platform::acquire_single_instance(
        "Local\\HomeProxyServerGuiSingleInstance",
        "Local\\HomeProxyServerGuiShowWindow",
    ) {
        Some(guard) => guard,
        None => return,
    };
    #[cfg(windows)]
    let show_event_raw = single_instance.show_event as usize;

    #[cfg(windows)]
    if std::env::var_os("WEBVIEW2_USER_DATA_FOLDER").is_none() {
        if let Ok(dir) = exe_dir() {
            let webview_dir = dir.join("data").join("webview2-admin");
            let _ = fs::create_dir_all(&webview_dir);
            std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", webview_dir);
        }
    }

    tauri::Builder::default()
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .setup(move |app| {
            setup_tray(app)?;
            if let Some(icon) = app.default_window_icon() {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.set_icon(icon.clone());
                }
            }
            #[cfg(windows)]
            if show_event_raw != 0 {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    use windows_sys::Win32::{
                        Foundation::{HANDLE, WAIT_OBJECT_0},
                        System::Threading::{WaitForSingleObject, INFINITE},
                    };
                    let ev = show_event_raw as HANDLE;
                    loop {
                        let res = unsafe { WaitForSingleObject(ev, INFINITE) };
                        if res != WAIT_OBJECT_0 {
                            break;
                        }
                        show_main_window(&handle);
                    }
                });
            }
            let minimized_arg = std::env::args().any(|arg| arg == "--minimized");
            let start_minimized = exe_dir()
                .map(|dir| load_gui_settings(&dir).start_minimized)
                .unwrap_or(false);
            if minimized_arg || start_minimized {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }
            start_watchdog();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ensure_server_started,
            server_health,
            server_api,
            server_gui_settings_get,
            server_gui_settings_set,
            server_restart,
            open_server_folder
        ])
        .run(tauri::generate_context!())
        .expect("HomeProxy Server GUI startup failed");
}

#[cfg(test)]
mod tests {
    use super::{build_endpoint_info, parse_listen_socket_addr};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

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
    fn builds_endpoint_with_local_tls_and_token_paths() {
        let dir = std::env::temp_dir().join(format!("hp-srv-gui-test-{}", std::process::id()));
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
