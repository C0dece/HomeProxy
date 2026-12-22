#[cfg(not(target_os = "android"))]
use homeproxy_agent::{control, default_dir, CONTROL_PORT};
#[cfg(not(target_os = "android"))]
use serde_json::{json, Value};
#[cfg(not(target_os = "android"))]
use tauri::{Emitter, Manager};

#[cfg(target_os = "android")]
mod mobile;
#[cfg(windows)]
mod windows_autostart;
#[cfg(windows)]
mod windows_mode;
#[cfg(windows)]
mod windows_proxy_guard;
#[cfg(windows)]
mod windows_server;
#[cfg(windows)]
mod windows_updates;

#[cfg(all(not(target_os = "android"), not(windows)))]
mod server_stubs {
    use serde_json::Value;

    const UNSUPPORTED: &str = "Режим сервера в приложении доступен только на Windows";

    #[tauri::command]
    pub async fn ensure_server_started() -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn server_health() -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn server_api(
        _token: String,
        _path: String,
        _method: String,
        _body: Option<Value>,
    ) -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn server_gui_settings_get() -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn server_gui_settings_set(_data: Value) -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn server_restart() -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn server_stop() -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn open_server_folder() -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn link_local_agent(_force: bool) -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn pick_folder() -> Result<Option<String>, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn pick_backup_file() -> Result<Option<String>, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn save_backup_file(_default_name: String) -> Result<Option<String>, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn export_server_bundle(_dest_path: String) -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn restore_server_bundle(_bundle_path: String) -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn server_firewall_status() -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn server_firewall_allow() -> Result<bool, String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn open_logs_folder() -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }
    #[tauri::command]
    pub async fn open_browser_extension_folder() -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }
}

#[cfg(windows)]
#[tauri::command]
async fn open_logs_folder() -> Result<(), String> {
    let dir = default_dir()?.join("logs");
    std::fs::create_dir_all(&dir).map_err(|_| "Не удалось создать папку логов".to_string())?;
    std::process::Command::new("explorer.exe")
        .arg(&dir)
        .spawn()
        .map_err(|_| "Не удалось открыть папку логов".to_string())?;
    Ok(())
}

#[cfg(windows)]
#[tauri::command]
async fn open_browser_extension_folder() -> Result<(), String> {
    let dir = default_dir()?.join("browser-extension");
    std::fs::create_dir_all(&dir)
        .map_err(|_| "Не удалось создать папку расширения браузера".to_string())?;
    std::process::Command::new("explorer.exe")
        .arg(&dir)
        .spawn()
        .map_err(|_| "Не удалось открыть папку расширения браузера".to_string())?;
    Ok(())
}

#[cfg(windows)]
fn desktop_settings_payload(stored: &windows_autostart::DesktopSettings) -> Value {
    json!({
        "appMode": windows_autostart::effective_app_mode(),
        "autostart": windows_autostart::is_autostart_enabled(),
        "autoConnect": stored.auto_connect,
        "startMinimized": stored.start_minimized,
        "serverAutoRestart": stored.server_auto_restart,
        "tunEnabled": stored.tun_enabled,
        "tunTaskInstalled": windows_mode::tun_task_installed(),
        "agentServiceInstalled": windows_mode::agent_service_installed(),
        "agentServiceRunning": windows_mode::agent_service_running(),
        "serverBinaryAvailable": windows_autostart::server_binary_available(),
        "appDir": windows_autostart::exe_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
    })
}

#[cfg(not(target_os = "android"))]
#[tauri::command]
async fn agent_command(
    app: tauri::AppHandle,
    command: String,
    data: Value,
) -> Result<Value, String> {
    #[cfg(windows)]
    if command.starts_with("update-") {
        return windows_updates::command(&app, &command, &data).await;
    }
    #[cfg(windows)]
    if command == "windows-tun" {
        let tun = data["tun"].as_bool().ok_or("Выберите режим Windows")?;
        return tauri::async_runtime::spawn_blocking(move || {
            let status = windows_mode::switch(tun)?;
            let actual_tun = status["tun"].as_bool().unwrap_or(tun);
            let mut stored = windows_autostart::load_settings();
            if stored.tun_enabled != actual_tun {
                stored.tun_enabled = actual_tun;
                windows_autostart::save_settings(&stored)?;
            }
            Ok(status)
        })
        .await
        .map_err(|_| "Переключение режима прервано")?;
    }
    #[cfg(windows)]
    if command == "install-tun-task" || command == "install-agent-service" {
        return tauri::async_runtime::spawn_blocking(|| {
            windows_mode::install_tun_task()?;
            let mut stored = windows_autostart::load_settings();
            if !stored.tun_enabled {
                stored.tun_enabled = true;
                let _ = windows_autostart::save_settings(&stored);
            }
            Ok(json!({
                "tunTaskInstalled": windows_mode::tun_task_installed(),
                "agentServiceInstalled": windows_mode::agent_service_installed(),
                "agentServiceRunning": windows_mode::agent_service_running(),
            }))
        })
        .await
        .map_err(|_| "Настройка службы TUN прервана")?;
    }
    #[cfg(windows)]
    if command == "uninstall-agent-service" {
        return tauri::async_runtime::spawn_blocking(|| {
            windows_mode::uninstall_agent_service()?;
            Ok(json!({
                "tunTaskInstalled": windows_mode::tun_task_installed(),
                "agentServiceInstalled": windows_mode::agent_service_installed(),
                "agentServiceRunning": windows_mode::agent_service_running(),
            }))
        })
        .await
        .map_err(|_| "Удаление службы TUN прервано")?;
    }
    #[cfg(windows)]
    if command == "desktop-settings-get" {
        return tauri::async_runtime::spawn_blocking(|| {
            let stored = windows_autostart::load_settings();
            Ok(desktop_settings_payload(&stored))
        })
        .await
        .map_err(|_| "Чтение настроек прервано")?;
    }
    #[cfg(windows)]
    if command == "desktop-settings-set" {
        return tauri::async_runtime::spawn_blocking(move || {
            if let Some(autostart) = data["autostart"].as_bool() {
                windows_autostart::set_autostart(autostart)?;
            }
            let mut stored = windows_autostart::load_settings();
            let mut changed = false;
            if let Some(mode) = data["appMode"].as_str() {
                if mode != "agent" && mode != "server" {
                    return Err("Неверный режим приложения".into());
                }
                stored.app_mode = Some(mode.to_string());
                changed = true;
            }
            if let Some(auto_connect) = data["autoConnect"].as_bool() {
                stored.auto_connect = auto_connect;
                changed = true;
            }
            if let Some(start_minimized) = data["startMinimized"].as_bool() {
                stored.start_minimized = start_minimized;
                changed = true;
            }
            if let Some(server_auto_restart) = data["serverAutoRestart"].as_bool() {
                stored.server_auto_restart = server_auto_restart;
                changed = true;
            }
            if changed {
                windows_autostart::save_settings(&stored)?;
                refresh_tray_menu(&app);
            }
            Ok(desktop_settings_payload(&stored))
        })
        .await
        .map_err(|_| "Сохранение настроек прервано")?;
    }
    #[cfg(not(windows))]
    let _ = app;
    tauri::async_runtime::spawn_blocking(move || {
        control(&default_dir()?, CONTROL_PORT, &command, &data)
    })
    .await
    .map_err(|_| "Локальная команда прервана")?
}

#[cfg(not(target_os = "android"))]
#[tauri::command]
async fn start_agent() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(start_local_agent)
        .await
        .map_err(|_| "Запуск прерван")?
}

#[cfg(not(target_os = "android"))]
fn agent_binary() -> Result<std::path::PathBuf, String> {
    let name = if cfg!(windows) {
        "homeproxy-agent.exe"
    } else {
        "homeproxy-agent"
    };
    Ok(std::env::current_exe()
        .map_err(|_| "Не удалось определить папку приложения")?
        .with_file_name(name))
}

#[cfg(not(target_os = "android"))]
pub(crate) fn start_local_agent() -> Result<(), String> {
    start_local_agent_inner(true)
}

#[cfg(windows)]
pub(crate) fn start_local_agent_no_tun() -> Result<(), String> {
    start_local_agent_inner(false)
}

#[cfg(not(target_os = "android"))]
fn start_local_agent_inner(allow_saved_tun: bool) -> Result<(), String> {
    let dir = default_dir()?;
    if control(&dir, CONTROL_PORT, "status", &Value::Null).is_ok() {
        return Ok(());
    }
    let control_addr = std::net::SocketAddr::from(([127, 0, 0, 1], CONTROL_PORT));
    if std::net::TcpStream::connect_timeout(&control_addr, std::time::Duration::from_millis(150))
        .is_ok()
    {
        for _ in 0..2 {
            std::thread::sleep(std::time::Duration::from_millis(250));
            if control(&dir, CONTROL_PORT, "status", &Value::Null).is_ok() {
                return Ok(());
            }
        }
        return Err(format!(
            "Порт {CONTROL_PORT} уже занят другим процессом (возможно, запущен старый homeproxy-agent.exe из другой папки). Завершите его и повторите запуск."
        ));
    }
    #[cfg(windows)]
    if allow_saved_tun {
        let stored = windows_autostart::load_settings();
        if (stored.tun_enabled || windows_mode::agent_service_installed())
            && windows_mode::try_start_saved_tun().unwrap_or(false)
        {
            return Ok(());
        }
    }
    #[cfg(not(windows))]
    let _ = allow_saved_tun;
    let binary = agent_binary()?;
    let mut process = std::process::Command::new(binary);
    process
        .arg("serve")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        process.creation_flags(0x08000000);
    }
    let mut child = process
        .spawn()
        .map_err(|_| "Поместите homeproxy-agent.exe и sing-box.exe рядом с приложением")?;
    for _ in 0..40 {
        if control(&dir, CONTROL_PORT, "status", &Value::Null).is_ok() {
            return Ok(());
        }
        if child.try_wait().ok().flatten().is_some() {
            return Err("Агент завершился. Проверьте файлы и локальные порты".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(125));
    }
    Err("Агент не ответил при запуске".into())
}

#[cfg(not(target_os = "android"))]
fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg(not(target_os = "android"))]
fn tray_quick_mode(app: &tauri::AppHandle, mode: &'static str) {
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _ = start_local_agent();
        if let Ok(dir) = default_dir() {
            if let Ok(status) = control(&dir, CONTROL_PORT, "quick-mode", &json!({"mode": mode})) {
                let _ = handle.emit("agent-updated", status);
            }
        }
    });
}

#[cfg(not(target_os = "android"))]
const MAIN_TRAY_ID: &str = "main-tray";

#[cfg(not(target_os = "android"))]
fn tray_includes_server_restart() -> bool {
    #[cfg(windows)]
    {
        windows_autostart::effective_app_mode().as_deref() == Some("server")
            && windows_autostart::server_binary_available()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(not(target_os = "android"))]
fn build_tray_menu<R: tauri::Runtime, M: tauri::Manager<R>>(
    manager: &M,
    include_server_restart: bool,
) -> tauri::Result<tauri::menu::Menu<R>> {
    use tauri::menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem};

    let open = MenuItemBuilder::with_id("open", "Открыть HomeProxy").build(manager)?;
    let mode_off = MenuItemBuilder::with_id("mode_off", "Выкл").build(manager)?;
    let mode_rules = MenuItemBuilder::with_id("mode_rules", "Авто").build(manager)?;
    let mode_all = MenuItemBuilder::with_id("mode_all", "Весь трафик").build(manager)?;
    let quit = MenuItemBuilder::with_id("quit", "Выход").build(manager)?;
    let mut builder = MenuBuilder::new(manager)
        .item(&open)
        .item(&PredefinedMenuItem::separator(manager)?)
        .item(&mode_off)
        .item(&mode_rules)
        .item(&mode_all)
        .item(&PredefinedMenuItem::separator(manager)?);
    if include_server_restart {
        let restart_server =
            MenuItemBuilder::with_id("restart_server", "Перезапустить сервер").build(manager)?;
        builder = builder.item(&restart_server);
    }
    builder.item(&quit).build()
}

#[cfg(windows)]
fn refresh_tray_menu(app: &tauri::AppHandle) {
    if let Some(tray) = app.tray_by_id(MAIN_TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app, tray_includes_server_restart()) {
            let _ = tray.set_menu(Some(menu));
        }
    }
}

#[cfg(not(target_os = "android"))]
fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let menu = build_tray_menu(app, tray_includes_server_restart())?;

    let mut builder = TrayIconBuilder::with_id(MAIN_TRAY_ID)
        .menu(&menu)
        .tooltip("HomeProxy")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main_window(app),
            "mode_off" => tray_quick_mode(app, "off"),
            "mode_rules" => tray_quick_mode(app, "rules"),
            "mode_all" => tray_quick_mode(app, "all"),
            "restart_server" => {
                #[cfg(windows)]
                {
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move {
                        if windows_autostart::effective_app_mode().as_deref() == Some("server") {
                            let _ = windows_server::server_restart().await;
                        }
                        show_main_window(&handle);
                    });
                }
            }
            "quit" => {
                #[cfg(windows)]
                {
                    windows_server::mark_shutting_down(true);
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = tauri::async_runtime::spawn_blocking(|| {
                            if !windows_mode::agent_service_running() {
                                if let Ok(data_dir) = default_dir() {
                                    let _ =
                                        control(&data_dir, CONTROL_PORT, "shutdown", &Value::Null);
                                }
                            }
                        })
                        .await;
                        if let Ok(dir) = windows_server::resolve_server_dir() {
                            windows_server::shutdown_running_server(&dir).await;
                        }
                        handle.exit(0);
                    });
                }
                #[cfg(not(windows))]
                {
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = tauri::async_runtime::spawn_blocking(|| {
                            if !windows_mode::agent_service_running() {
                                if let Ok(data_dir) = default_dir() {
                                    let _ =
                                        control(&data_dir, CONTROL_PORT, "shutdown", &Value::Null);
                                }
                            }
                        })
                        .await;
                        handle.exit(0);
                    });
                }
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

#[cfg(windows)]
struct SingleInstanceGuard {
    mutex: windows_sys::Win32::Foundation::HANDLE,
    show_event: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.show_event);
            windows_sys::Win32::Foundation::CloseHandle(self.mutex);
        }
    }
}

#[cfg(windows)]
fn acquire_single_instance(mutex_name: &str, event_name: &str) -> Option<SingleInstanceGuard> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_ALREADY_EXISTS},
        System::Threading::{CreateEventW, CreateMutexW, OpenEventW, SetEvent, EVENT_MODIFY_STATE},
    };

    let wide = |s: &str| -> Vec<u16> { OsStr::new(s).encode_wide().chain(Some(0)).collect() };
    let mutex_w = wide(mutex_name);
    let event_w = wide(event_name);

    let mutex = unsafe { CreateMutexW(null(), 0, mutex_w.as_ptr()) };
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
    let show_event = unsafe { CreateEventW(null(), 0, 0, event_w.as_ptr()) };
    Some(SingleInstanceGuard { mutex, show_event })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    let single_instance = match acquire_single_instance(
        "Local\\HomeProxyAgentGuiSingleInstance",
        "Local\\HomeProxyAgentGuiShowWindow",
    ) {
        Some(guard) => guard,
        None => return,
    };
    #[cfg(windows)]
    let show_event_raw = single_instance.show_event as usize;
    #[cfg(windows)]
    if std::env::var_os("WEBVIEW2_USER_DATA_FOLDER").is_none() {
        if let Ok(dir) = default_dir() {
            let webview_dir = dir.join("webview2");
            let _ = std::fs::create_dir_all(&webview_dir);
            std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", webview_dir);
        }
    }
    let builder = tauri::Builder::default();
    #[cfg(not(target_os = "android"))]
    let builder = builder.on_window_event(|window, event| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
            let _ = window.hide();
            api.prevent_close();
        }
    });
    #[cfg(windows)]
    let builder = builder
        .manage(windows_updates::WindowsUpdates::default())
        .setup(move |app| {
            // Crash recovery / self-heal: clear stale Windows system proxy if it still points to our port.
            windows_proxy_guard::clear_stale_system_proxy(
                windows_proxy_guard::DEFAULT_LOCAL_PROXY_PORT,
            );
            setup_tray(app)?;
            if let Some(icon) = app.default_window_icon() {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.set_icon(icon.clone());
                }
            }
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
            let settings = windows_autostart::load_settings();
            if minimized_arg || settings.start_minimized {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }
            windows_server::start_watchdog();
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let current_settings = windows_autostart::load_settings();
                let sync_handle = handle.clone();
                let tun_restore = current_settings.tun_enabled;
                let _ = tauri::async_runtime::spawn_blocking(move || {
                    if start_local_agent().is_ok() {
                        if let Ok(dir) = default_dir() {
                            if let Ok(mut status) =
                                control(&dir, CONTROL_PORT, "status", &Value::Null)
                            {
                                if tun_restore
                                    && status["tun"] != true
                                    && status["strict"] != true
                                    && windows_mode::tun_task_installed()
                                {
                                    if let Ok(switched) = windows_mode::switch(true) {
                                        status = switched;
                                        let _ = sync_handle.emit("agent-updated", &status);
                                    }
                                }
                                if status["linked"] == true {
                                    if let Ok(synced) =
                                        control(&dir, CONTROL_PORT, "sync", &Value::Null)
                                    {
                                        let _ = sync_handle.emit("agent-updated", synced);
                                    }
                                }
                            }
                        }
                    }
                })
                .await;
                if current_settings.auto_connect {
                    let _ = tauri::async_runtime::spawn_blocking(move || {
                        if start_local_agent().is_ok() {
                            if let Ok(dir) = default_dir() {
                                if let Ok(status) =
                                    control(&dir, CONTROL_PORT, "status", &Value::Null)
                                {
                                    if status["linked"] == true && status["enabled"] == false {
                                        if let Ok(updated) = control(
                                            &dir,
                                            CONTROL_PORT,
                                            "enable",
                                            &json!({"enabled": true}),
                                        ) {
                                            let _ = handle.emit("agent-updated", updated);
                                        }
                                    }
                                }
                            }
                        }
                    })
                    .await;
                }
            });
            windows_updates::on_startup(app.handle().clone());
            Ok(())
        });
    #[cfg(target_os = "android")]
    let builder = builder
        .plugin(mobile::plugin())
        .invoke_handler(tauri::generate_handler![
            mobile::agent_command,
            mobile::start_agent
        ]);
    #[cfg(windows)]
    let builder = builder.invoke_handler(tauri::generate_handler![
        agent_command,
        start_agent,
        windows_server::ensure_server_started,
        windows_server::server_health,
        windows_server::server_api,
        windows_server::server_gui_settings_get,
        windows_server::server_gui_settings_set,
        windows_server::server_restart,
        windows_server::server_stop,
        windows_server::open_server_folder,
        windows_server::link_local_agent,
        windows_server::pick_folder,
        windows_server::pick_backup_file,
        windows_server::save_backup_file,
        windows_server::export_server_bundle,
        windows_server::restore_server_bundle,
        windows_server::server_firewall_status,
        windows_server::server_firewall_allow,
        windows_proxy_guard::check_proxy_env,
        windows_proxy_guard::clear_proxy_env,
        open_logs_folder,
        open_browser_extension_folder
    ]);
    #[cfg(all(not(target_os = "android"), not(windows)))]
    let builder = builder.invoke_handler(tauri::generate_handler![
        agent_command,
        start_agent,
        server_stubs::ensure_server_started,
        server_stubs::server_health,
        server_stubs::server_api,
        server_stubs::server_gui_settings_get,
        server_stubs::server_gui_settings_set,
        server_stubs::server_restart,
        server_stubs::server_stop,
        server_stubs::open_server_folder,
        server_stubs::link_local_agent,
        server_stubs::pick_folder,
        server_stubs::pick_backup_file,
        server_stubs::save_backup_file,
        server_stubs::export_server_bundle,
        server_stubs::restore_server_bundle,
        server_stubs::server_firewall_status,
        server_stubs::server_firewall_allow,
        server_stubs::open_logs_folder,
        server_stubs::open_browser_extension_folder
    ]);
    builder
        .build(tauri::generate_context!())
        .expect("HomeProxy startup failed")
        .run(|_app, event| {
            #[cfg(windows)]
            if matches!(event, tauri::RunEvent::Exit) {
                windows_proxy_guard::clear_stale_system_proxy(
                    windows_proxy_guard::DEFAULT_LOCAL_PROXY_PORT,
                );
            }
            let _ = event;
        });
}
