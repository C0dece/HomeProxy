use std::{
    io::{ErrorKind, Read},
    net::{IpAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

use reqwest::{
    blocking::{Client, RequestBuilder, Response},
    header::{ETAG, IF_NONE_MATCH},
    StatusCode, Url,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tiny_http::{Header, Request, Server};

use crate::{
    engine::{execute_probe_requests, Engine},
    policy::{
        effective_rules, generate_custom_with_rule_sets, generate_with_rule_sets, parse_web,
        Action, Configuration, CoreSettings, CustomProxy, Ports, Profile, ProxyListen, Rule,
        ServiceGroup, ServiceGroupEntry,
    },
    random_token, secure,
    traffic_log::TrafficLog,
    windows_tun,
};

const AUTO_PROXY_GROUP_NAME: &str = "Авто-прокси";

pub struct Options {
    pub directory: PathBuf,
    pub binary: PathBuf,
    pub port: u16,
    pub proxy_port: u16,
    pub allow_loopback_http: bool,
    pub probe_seconds: u64,
    pub tun: bool,
    pub strict: bool,
    pub handoff: bool,
    pub service_mode: bool,
    pub stop_signal: Option<Arc<AtomicBool>>,
    pub on_ready: Option<Box<dyn FnOnce() + Send>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Enrollment {
    url: Url,
    key: String,
}

fn default_config_mode() -> String {
    "subscription".into()
}

fn default_base_route() -> String {
    "direct".into()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    enrollment: Option<Enrollment>,
    remote: Option<Configuration>,
    remote_etag: Option<String>,
    previous_ack: u64,
    local: Vec<Rule>,
    local_groups: Vec<ServiceGroup>,
    queue: Vec<Rule>,
    delete_queue: Vec<String>,
    profile: Profile,
    custom: Action,
    enabled: bool,
    proxy_listen: ProxyListen,
    #[serde(default = "default_config_mode")]
    config_mode: String,
    custom_proxy: Option<CustomProxy>,
    routing_mode: String,
    #[serde(default = "default_base_route")]
    auto_base_route: String,
    core_settings: CoreSettings,
}

pub fn updates_paused(directory: &Path) -> Result<bool, String> {
    let data = match secure::load(&directory.join("state.dpapi")) {
        Ok(data) => data,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("Не удалось прочитать политику обновлений".into()),
    };
    let state: Stored =
        serde_json::from_slice(&data).map_err(|_| "Не удалось прочитать политику обновлений")?;
    Ok(state
        .remote
        .is_some_and(|config| config.client_updates_paused))
}

impl Default for Stored {
    fn default() -> Self {
        Self {
            enrollment: None,
            remote: None,
            remote_etag: None,
            previous_ack: 0,
            local: Vec::new(),
            local_groups: Vec::new(),
            queue: Vec::new(),
            delete_queue: Vec::new(),
            profile: Profile::Auto,
            custom: Action::Proxy,
            enabled: true,
            proxy_listen: ProxyListen::default(),
            config_mode: default_config_mode(),
            custom_proxy: None,
            routing_mode: String::new(),
            auto_base_route: default_base_route(),
            core_settings: CoreSettings::default(),
        }
    }
}

struct Controller {
    options: Options,
    ports: Ports,
    state: Stored,
    state_path: PathBuf,
    http: Client,
    http_local_tls: Client,
    engine: Engine,
    engine_token: String,
    log: Arc<TrafficLog>,
    online: bool,
    last_error: Option<String>,
    tun_conflict: Option<String>,
    next_sync: Instant,
    sync_delay: Duration,
    stopping: bool,
}

fn build_http_client(
    accept_invalid_certs: bool,
    tun: bool,
    strict: bool,
) -> Result<Client, String> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8));
    if accept_invalid_certs {
        builder = builder.danger_accept_invalid_certs(true);
    }
    #[cfg(windows)]
    let builder = if strict {
        let resolver = crate::bootstrap_dns::BootstrapDns::new()
            .map_err(|_| "Не удалось подготовить защищённый DNS для STRICT")?;
        builder.dns_resolver(std::sync::Arc::new(resolver))
    } else if tun {
        let resolver = crate::bootstrap_dns::BootstrapDns::new_tun_safe()
            .map_err(|_| "Не удалось подготовить защищённый DNS для TUN")?;
        builder.dns_resolver(std::sync::Arc::new(resolver))
    } else {
        builder
    };
    #[cfg(not(windows))]
    let _ = (tun, strict);
    builder
        .build()
        .map_err(|_| "Не удалось создать защищённое подключение".into())
}

fn is_loopback_host_name(raw: &str) -> bool {
    let host = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host == "localhost" {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn effective_remote_for_local_server(
    remote: &Configuration,
    enrollment: Option<&Enrollment>,
) -> Configuration {
    let Some(enrollment) = enrollment else {
        return remote.clone();
    };
    let Some(enrollment_host) = enrollment.url.host_str() else {
        return remote.clone();
    };
    if is_loopback_host_name(enrollment_host) && !is_loopback_host_name(&remote.home.host) {
        let mut adjusted = remote.clone();
        let normalized = enrollment_host
            .trim_start_matches('[')
            .trim_end_matches(']');
        adjusted.home.host = if normalized == "::1" {
            "::1".to_string()
        } else {
            "127.0.0.1".to_string()
        };
        return adjusted;
    }
    remote.clone()
}

fn is_local_or_private_host(url: &Url) -> bool {
    let Some(raw) = url.host_str() else {
        return false;
    };
    let host = raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => {
                let first = v6.segments()[0];
                v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
            }
        };
    }
    false
}

fn free_port(excluded: &[u16]) -> Result<u16, String> {
    for _ in 0..16 {
        let port = TcpListener::bind(("127.0.0.1", 0))
            .and_then(|listener| listener.local_addr())
            .map_err(|_| "Не удалось выделить локальный порт")?
            .port();
        if !excluded.contains(&port) {
            return Ok(port);
        }
    }
    Err("Не удалось выделить отдельный порт ядра".into())
}

fn exact(value: &str, expected: &str) -> bool {
    if value.len() != expected.len() {
        return false;
    }
    value
        .bytes()
        .zip(expected.bytes())
        .fold(0, |r, (a, b)| r | (a ^ b))
        == 0
}

fn load_stored_or_reset(state_path: &Path) -> Result<Stored, String> {
    match secure::load(state_path) {
        Ok(data) => match serde_json::from_slice(&data) {
            Ok(stored) => Ok(stored),
            Err(_) => {
                let backup = state_path.with_extension("dpapi.foreign.bak");
                let _ = std::fs::rename(state_path, backup);
                Ok(Stored::default())
            }
        },
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Stored::default()),
        Err(_) => {
            let backup = state_path.with_extension("dpapi.foreign.bak");
            let _ = std::fs::rename(state_path, backup);
            Ok(Stored::default())
        }
    }
}

pub fn serve(mut options: Options) -> Result<(), String> {
    if options.tun {
        windows_tun::check_elevation()?;
    }
    if options.proxy_port > 65531
        || options.port == options.proxy_port
        || (2..=4).any(|offset| options.port == options.proxy_port + offset)
    {
        return Err("Порты прокси и управления пересекаются".into());
    }
    if options.handoff {
        prepare_tun_handoff(&options)?;
    }
    let mut access = String::new();
    let server = Server::http(("127.0.0.1", options.port))
        .map_err(|_| "Локальный контроллер уже работает или порт занят")?;
    std::fs::create_dir_all(&options.directory).map_err(|_| "Не удалось создать каталог агента")?;
    let control_path = options.directory.join("control.dpapi");
    let key = match secure::load(&control_path).and_then(|bytes| {
        String::from_utf8(bytes).map_err(|_| std::io::Error::other("invalid utf8"))
    }) {
        Ok(key) => key,
        Err(_) => {
            let key = random_token()?;
            secure::save(&control_path, key.as_bytes())
                .map_err(|_| "Не удалось сохранить ключ управления")?;
            key
        }
    };
    access.push_str("Bearer ");
    access.push_str(&key);
    let state_path = options.directory.join("state.dpapi");
    let mut state: Stored = load_stored_or_reset(&state_path)?;
    if state.proxy_listen.validate().is_err() {
        state.proxy_listen = ProxyListen::default();
    }
    if options.service_mode
        && !state.enabled
        && (state.remote.is_some() || state.custom_proxy.is_some())
    {
        if let Ok(raw_desktop) = std::fs::read(options.directory.join("desktop.json")) {
            if let Ok(desktop_json) = serde_json::from_slice::<Value>(&raw_desktop) {
                if desktop_json["autoConnect"].as_bool() == Some(true) {
                    state.enabled = true;
                    if state.routing_mode == "off" || state.routing_mode.is_empty() {
                        state.routing_mode = "auto".into();
                        state.profile = if state.auto_base_route == "proxy" {
                            Profile::Auto
                        } else {
                            Profile::DirectInternet
                        };
                    }
                }
            }
        }
    }
    let base = if options.proxy_port != crate::PROXY_PORT {
        state.proxy_listen.port = options.proxy_port;
        options.proxy_port
    } else {
        state.proxy_listen.port
    };
    if options.port == base || (2..=4).any(|offset| options.port == base + offset) {
        return Err("Порты прокси и управления пересекаются".into());
    }
    let mut listen = state.proxy_listen.clone();
    listen.port = base;
    let mut reserved = [options.port, base, base + 2, base + 3, base + 4, 0];
    let probe = free_port(&reserved)?;
    reserved[5] = probe;
    let ports = Ports {
        proxy: base,
        probe,
        control: free_port(&reserved)?,
        listen,
    };
    let log = Arc::new(TrafficLog::new(&options.directory));
    log.record_agent(
        "AGENT",
        &format!(
            "started tun={} strict={} proxy_port={} linked={}",
            options.tun,
            options.strict,
            ports.proxy,
            state.enrollment.is_some()
        ),
    );
    let engine_token = random_token()?;
    let mut engine = Engine::new(
        options.binary.clone(),
        ports.clone(),
        engine_token.clone(),
        options.tun,
        options.strict,
        log.clone(),
    )?;
    engine.set_core_settings(state.core_settings.clone());
    let http = build_http_client(false, options.tun, options.strict)?;
    let http_local_tls = build_http_client(true, options.tun, options.strict)?;
    let initial_sync = if options.tun && state.remote.is_some() {
        Instant::now() + Duration::from_secs(3)
    } else {
        Instant::now()
    };
    let on_ready = options.on_ready.take();
    let mut ctl = Controller {
        options,
        ports,
        state,
        state_path,
        http,
        http_local_tls,
        engine,
        engine_token,
        log,
        online: false,
        last_error: None,
        tun_conflict: None,
        next_sync: initial_sync,
        sync_delay: Duration::from_secs(2),
        stopping: false,
    };
    if let Err(err) = ctl.apply(&ctl.state.clone(), false) {
        if ctl.options.handoff {
            return Err(err);
        }
        ctl.last_error = Some(err);
    }
    if let Some(ready) = on_ready {
        ready();
    }
    let (probe_tx, probe_rx) =
        mpsc::channel::<(u64, Vec<(String, bool, Option<u32>, Option<&'static str>)>)>();
    let mut probe_in_flight = false;
    let mut next_probe = if ctl.engine.needs_probe {
        ctl.engine.needs_probe = false;
        Instant::now() + Duration::from_millis(50)
    } else {
        Instant::now() + Duration::from_secs(ctl.options.probe_seconds)
    };
    loop {
        if ctl
            .options
            .stop_signal
            .as_ref()
            .is_some_and(|sig| sig.load(Ordering::Relaxed))
        {
            ctl.stopping = true;
        }
        while let Ok((gen, results)) = probe_rx.try_recv() {
            probe_in_flight = false;
            if let Err(error) = ctl.engine.apply_probe_results(gen, results) {
                ctl.last_error = Some(error);
            }
        }
        if ctl.stopping {
            if ctl.options.tun {
                ctl.engine.clear();
                windows_tun::flush_dns_cache();
            }
            return Ok(());
        }
        if let Some(mut request) = server
            .recv_timeout(Duration::from_millis(120))
            .map_err(|_| "Ошибка локального контроллера")?
        {
            if request.url() == "/browser" {
                let Some(origin) = browser_origin(&request, ctl.options.port) else {
                    reply(request, 403, json!({"error": "Нет доступа"}));
                    continue;
                };
                if request.method().as_str() == "OPTIONS" {
                    reply_browser_preflight(request, &origin);
                    continue;
                }
                if request.method().as_str() != "POST" {
                    reply_cors(
                        request,
                        405,
                        &origin,
                        json!({"error": "Метод не поддерживается"}),
                    );
                    continue;
                }
                let has_browser_header = request.headers().iter().any(|h| {
                    h.field.equiv("X-HomeProxy-Browser") && h.value.as_str().trim() == "1"
                });
                if !has_browser_header {
                    reply_cors(request, 403, &origin, json!({"error": "Нет доступа"}));
                    continue;
                }
                let mut bytes = Vec::new();
                let read = request.as_reader().take(32769).read_to_end(&mut bytes);
                let data = if read.is_ok() && bytes.len() <= 32768 {
                    serde_json::from_slice::<Value>(&bytes).ok()
                } else {
                    None
                };
                let Some(body) = data else {
                    reply_cors(request, 422, &origin, json!({"error": "Неверный запрос"}));
                    continue;
                };
                let cmd = body["command"].as_str().unwrap_or("");
                if !is_allowed_browser_command(cmd) {
                    reply_cors(
                        request,
                        403,
                        &origin,
                        json!({"error": "Команда недоступна для расширения браузера"}),
                    );
                    continue;
                }
                match ctl.command(cmd, &body["data"]) {
                    Ok(resp) => reply_cors(request, 200, &origin, resp),
                    Err(err) => reply_cors(request, 422, &origin, json!({"error": err})),
                }
                if ctl.engine.needs_probe {
                    ctl.engine.needs_probe = false;
                    next_probe = Instant::now() + Duration::from_millis(50);
                }
                continue;
            }
            let allowed = request
                .headers()
                .iter()
                .any(|h| h.field.equiv("Authorization") && exact(h.value.as_str(), &access));
            if !allowed || request.method().as_str() != "POST" || request.url() != "/command" {
                reply(request, 401, json!({"error": "Нет доступа"}));
                continue;
            }
            let mut bytes = Vec::new();
            let read = request.as_reader().take(32769).read_to_end(&mut bytes);
            let data = if read.is_ok() && bytes.len() <= 32768 {
                serde_json::from_slice::<Value>(&bytes).ok()
            } else {
                None
            };
            let result = data
                .as_ref()
                .ok_or_else(|| "Неверный запрос".into())
                .and_then(|body| {
                    ctl.command(body["command"].as_str().unwrap_or(""), &body["data"])
                });
            match result {
                Ok(body) => reply(request, 200, body),
                Err(err) => reply(request, 422, json!({"error": err})),
            }
            if ctl.stopping {
                if ctl.options.tun {
                    ctl.engine.clear();
                    windows_tun::flush_dns_cache();
                }
                return Ok(());
            }
            if ctl.engine.needs_probe {
                ctl.engine.needs_probe = false;
                next_probe = Instant::now() + Duration::from_millis(50);
            }
        }
        if Instant::now() >= next_probe {
            if ctl.state.enabled {
                if !ctl.engine.alive() {
                    if let Err(error) = ctl.apply(&ctl.state.clone(), false) {
                        ctl.last_error = Some(error);
                    }
                } else if !probe_in_flight {
                    if let (Some(probe_url), Some((gen, p_port, tok, tags, timeout_ms))) =
                        (ctl.active_probe_url(), ctl.engine.probe_inputs())
                    {
                        probe_in_flight = true;
                        let tx = probe_tx.clone();
                        let spawned =
                            std::thread::Builder::new()
                                .name("hp-probe".into())
                                .spawn(move || {
                                    let res = execute_probe_requests(
                                        p_port, &tok, &tags, &probe_url, timeout_ms,
                                    );
                                    let _ = tx.send((gen, res));
                                });
                        if spawned.is_err() {
                            probe_in_flight = false;
                        }
                    }
                }
            }
            if ctl.options.tun {
                ctl.tun_conflict = if ctl.engine.alive() {
                    windows_tun::detect_conflicting_tun()
                } else {
                    None
                };
            }
            let base_probe = if ctl.options.probe_seconds != 20 {
                ctl.options.probe_seconds
            } else {
                u64::from(ctl.state.core_settings.probe_interval_sec.max(5))
            };
            let interval = if ctl.engine.has_degraded_selected() || !ctl.engine.has_selected() {
                Duration::from_secs(3)
            } else {
                Duration::from_secs(base_probe)
            };
            next_probe = Instant::now() + interval;
        }
        if ctl.state.enrollment.is_some() && Instant::now() >= ctl.next_sync {
            ctl.sync_now();
        }
    }
}

fn prepare_tun_handoff(options: &Options) -> Result<(), String> {
    if !options.tun || options.strict {
        return Err("Переключение поддерживается только для обычного TUN".into());
    }
    let request = |command| crate::control(&options.directory, options.port, command, &Value::Null);
    let status = request("status")?;
    if status["tun"] != false
        || (status["linked"] != true && status["configMode"] != "custom")
        || (status["linked"] == true && status["revision"].is_null())
    {
        return Err(
            "Для запуска TUN подключите локальный Agent и дождитесь получения настроек".into(),
        );
    }
    request("shutdown")?;
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], options.port));
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("Контроллер не освободил локальный порт".into())
}

fn valid_extension_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    [
        "chrome-extension://",
        "edge-extension://",
        "moz-extension://",
    ]
    .iter()
    .any(|prefix| {
        trimmed
            .strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
    })
}

fn valid_loopback_host(host: &str, expected_port: u16) -> bool {
    let normalized = host.trim().to_ascii_lowercase();
    normalized == format!("127.0.0.1:{expected_port}")
        || normalized == format!("localhost:{expected_port}")
}

fn browser_origin(request: &Request, expected_port: u16) -> Option<String> {
    let host = request
        .headers()
        .iter()
        .find(|h| h.field.equiv("Host"))
        .map(|h| h.value.as_str())?;
    if !valid_loopback_host(host, expected_port) {
        return None;
    }
    let origin = request
        .headers()
        .iter()
        .find(|h| h.field.equiv("Origin"))
        .map(|h| h.value.as_str().trim())?;
    valid_extension_origin(origin).then(|| origin.to_string())
}

fn is_allowed_browser_command(command: &str) -> bool {
    matches!(
        command,
        "status"
            | "quick-mode"
            | "sync"
            | "local-rule"
            | "personal-rule"
            | "delete-personal-rule"
            | "save-local-group"
            | "delete-local-group"
            | "save-shared-group"
            | "delete-shared-group"
            | "install-browser-update"
            | "auto-proxy-domains"
    )
}

#[cfg(windows)]
fn resolve_release_pubkey(directory: &Path) -> Option<String> {
    if let Some(embedded) = option_env!("HOMEPROXY_RELEASE_PUBLIC_KEY") {
        let trimmed = embedded.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let mut candidates = vec![directory.join("release-public.pem")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("release-public.pem"));
        }
    }
    for path in candidates {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if !text.trim().is_empty() {
                return Some(text);
            }
        }
    }
    None
}

#[cfg(windows)]
fn install_browser_update(
    directory: &Path,
    current_version: Option<&str>,
) -> Result<Value, String> {
    let endpoint = option_env!("HOMEPROXY_WINDOWS_UPDATE_ENDPOINT")
        .unwrap_or("https://github.com/C0dece/HomeProxy/releases/latest/download");
    let pub_key = resolve_release_pubkey(directory)
        .ok_or("Публичный ключ проверки обновлений не найден".to_string())?;
    crate::release_verify::install_browser_extension_update(
        directory,
        endpoint,
        &pub_key,
        current_version,
    )
}

#[cfg(not(windows))]
fn install_browser_update(
    _directory: &Path,
    _current_version: Option<&str>,
) -> Result<Value, String> {
    Err("Обновление расширения через агент доступно только на Windows".into())
}

fn reply(request: Request, status: u16, value: Value) {
    let response = tiny_http::Response::from_string(value.to_string())
        .with_status_code(status)
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap())
        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap());
    let _ = request.respond(response);
}

fn reply_cors(request: Request, status: u16, origin: &str, value: Value) {
    let response = tiny_http::Response::from_string(value.to_string())
        .with_status_code(status)
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap())
        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap())
        .with_header(Header::from_bytes("Access-Control-Allow-Origin", origin).unwrap())
        .with_header(Header::from_bytes("Vary", "Origin").unwrap());
    let _ = request.respond(response);
}

fn reply_browser_preflight(request: Request, origin: &str) {
    let response = tiny_http::Response::empty(204)
        .with_header(Header::from_bytes("Access-Control-Allow-Origin", origin).unwrap())
        .with_header(Header::from_bytes("Access-Control-Allow-Methods", "POST, OPTIONS").unwrap())
        .with_header(
            Header::from_bytes(
                "Access-Control-Allow-Headers",
                "Content-Type, X-HomeProxy-Browser",
            )
            .unwrap(),
        )
        .with_header(Header::from_bytes("Access-Control-Max-Age", "600").unwrap())
        .with_header(Header::from_bytes("Vary", "Origin").unwrap());
    let _ = request.respond(response);
}

fn response_json<T: serde::de::DeserializeOwned>(response: Response) -> Result<T, String> {
    let mut bytes = Vec::new();
    response
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Не удалось получить ответ сервера")?;
    if bytes.len() > 1024 * 1024 {
        return Err("Ответ сервера превышает допустимый размер".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "Несовместимый ответ сервера".into())
}

impl Controller {
    fn save(&self, state: &Stored) -> Result<(), String> {
        let data = serde_json::to_vec(state).map_err(|_| "Невозможно сохранить конфигурацию")?;
        secure::save(&self.state_path, &data)
            .map_err(|_| "Не удалось записать защищённую конфигурацию".into())
    }

    fn active_probe_url_for(state: &Stored) -> Option<String> {
        let override_url = state.core_settings.probe_url.trim();
        if !override_url.is_empty() {
            return Some(override_url.to_string());
        }
        if state.config_mode == "custom" {
            state.custom_proxy.as_ref().map(|_| {
                state
                    .remote
                    .as_ref()
                    .map(|r| r.probe_url.clone())
                    .unwrap_or_else(|| "https://cp.cloudflare.com/generate_204".into())
            })
        } else {
            state.remote.as_ref().map(|r| r.probe_url.clone())
        }
    }

    fn active_probe_url(&self) -> Option<String> {
        Self::active_probe_url_for(&self.state)
    }

    fn rule_set_dir(&self) -> PathBuf {
        self.state_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("rule-sets")
    }

    fn apply(&mut self, state: &Stored, verify: bool) -> Result<(), String> {
        let was_alive = self.engine.alive();
        self.engine.set_core_settings(state.core_settings.clone());
        let mut ports = self.ports.clone();
        ports.listen = state.proxy_listen.clone();
        ports.proxy = ports.listen.port;
        if state.enabled && state.config_mode == "custom" {
            if let Some(cp) = &state.custom_proxy {
                let rule_set_dir = self.rule_set_dir();
                let mut generated = generate_custom_with_rule_sets(
                    cp,
                    &state.local_groups,
                    &state.local,
                    state.profile,
                    state.custom,
                    &ports,
                    &self.engine_token,
                    &state.core_settings,
                    Some(&rule_set_dir),
                );
                if self.options.tun {
                    let scheme = if cp.tls { "https" } else { "http" };
                    let origin = Url::parse(&format!("{scheme}://{}:{}", cp.host, cp.port))
                        .map_err(|_| "Неверный адрес прокси для TUN")?;
                    let executable = std::env::current_exe()
                        .map_err(|_| "Не удалось определить путь контроллера")?;
                    windows_tun::configure(
                        &mut generated.config,
                        state.profile,
                        state.custom,
                        &origin,
                        &executable,
                        self.options.strict,
                        &state.core_settings,
                    )?;
                }
                let probe_url = Self::active_probe_url_for(state)
                    .unwrap_or_else(|| "https://cp.cloudflare.com/generate_204".into());
                let restarted = self.engine.replace(generated, &probe_url, verify)?;
                self.log.record_agent(
                    "AGENT",
                    &format!(
                        "apply mode=custom profile={:?} enabled=true restarted={restarted}",
                        state.profile
                    ),
                );
                if self.options.tun && (restarted || !was_alive) {
                    let _ = std::thread::Builder::new()
                        .name("hp-flush-dns".into())
                        .spawn(windows_tun::flush_dns_cache);
                    if !was_alive {
                        self.tun_conflict = windows_tun::detect_conflicting_tun();
                    }
                }
            } else {
                self.engine.clear();
                self.log
                    .record_agent("AGENT", "apply mode=custom enabled=false");
                if self.options.tun && was_alive {
                    self.tun_conflict = None;
                    let _ = std::thread::Builder::new()
                        .name("hp-flush-dns".into())
                        .spawn(windows_tun::flush_dns_cache);
                }
            }
        } else if let Some(remote) = state.remote.as_ref().filter(|_| state.enabled) {
            let effective_remote =
                effective_remote_for_local_server(remote, state.enrollment.as_ref());
            let rule_set_dir = self.rule_set_dir();
            let mut generated = generate_with_rule_sets(
                &effective_remote,
                &state.local_groups,
                &state.local,
                state.profile,
                state.custom,
                &ports,
                &self.engine_token,
                &state.core_settings,
                Some(&rule_set_dir),
            );
            if self.options.tun {
                let origin = &state
                    .enrollment
                    .as_ref()
                    .ok_or("Отсутствует адрес сервера")?
                    .url;
                let executable = std::env::current_exe()
                    .map_err(|_| "Не удалось определить путь контроллера")?;
                windows_tun::configure(
                    &mut generated.config,
                    state.profile,
                    state.custom,
                    origin,
                    &executable,
                    self.options.strict,
                    &state.core_settings,
                )?;
            }
            let probe_url =
                Self::active_probe_url_for(state).unwrap_or_else(|| remote.probe_url.clone());
            let restarted = self.engine.replace(generated, &probe_url, verify)?;
            self.log.record_agent(
                "AGENT",
                &format!(
                    "apply mode=subscription rev={} profile={:?} enabled=true restarted={restarted}",
                    remote.revision, state.profile
                ),
            );
            if self.options.tun && (restarted || !was_alive) {
                let _ = std::thread::Builder::new()
                    .name("hp-flush-dns".into())
                    .spawn(windows_tun::flush_dns_cache);
                if !was_alive {
                    self.tun_conflict = windows_tun::detect_conflicting_tun();
                }
            }
        } else {
            self.engine.clear();
            self.log.record_agent(
                "AGENT",
                &format!(
                    "apply stopped enabled={} linked={}",
                    state.enabled,
                    state.enrollment.is_some()
                ),
            );
            if self.options.tun && was_alive {
                self.tun_conflict = None;
                let _ = std::thread::Builder::new()
                    .name("hp-flush-dns".into())
                    .spawn(windows_tun::flush_dns_cache);
            }
        }
        self.ports = ports;
        Ok(())
    }

    fn commit(&mut self, state: Stored, verify: bool) -> Result<(), String> {
        self.apply(&state, verify)?;
        if let Err(error) = self.save(&state) {
            let _ = self.apply(&self.state.clone(), false);
            return Err(error);
        }
        self.state = state;
        Ok(())
    }

    fn parse_link(&self, value: &str) -> Result<(Url, String), String> {
        parse_connect_link(value, self.options.allow_loopback_http)
    }

    fn endpoint(e: &Enrollment, endpoint: &str) -> Result<Url, String> {
        e.url
            .join(&format!("api/v1/{endpoint}"))
            .map_err(|_| "Неверный адрес сервера".into())
    }

    fn send_request<F>(&self, url: &Url, build: F) -> Result<Response, reqwest::Error>
    where
        F: Fn(&Client) -> RequestBuilder,
    {
        match build(&self.http).send() {
            Ok(resp) => Ok(resp),
            Err(err) if url.scheme() == "https" && is_local_or_private_host(url) => {
                build(&self.http_local_tls).send().or(Err(err))
            }
            Err(err) => Err(err),
        }
    }

    fn connect(&mut self, link: &str) -> Result<(), String> {
        if self.state.enrollment.is_some() {
            return Err("Сначала отключите текущую учётную запись".into());
        }
        let (url, token) = self.parse_link(link)?;
        let enrollment = Enrollment {
            url,
            key: random_token()?,
        };
        let connect_url = Self::endpoint(&enrollment, "connect")?;
        let response = self.send_request(&connect_url, |client| {
            client
                .post(connect_url.clone())
                .json(&json!({"token": token, "deviceKey": enrollment.key, "transport": "agent"}))
        });
        if std::env::var_os("HOMEPROXY_DIAGNOSTIC_CORE_STDERR").is_some() {
            if let Err(error) = &response {
                let source = std::error::Error::source(error);
                eprintln!(
                    "Agent connection failed: {}",
                    source.map_or_else(|| error.to_string(), |cause| format!("{cause:?}"))
                );
            }
        }
        match response {
            Ok(response) if response.status() == StatusCode::CREATED => (),
            Ok(response) if response.status().is_client_error() => {
                return Err("Ссылка недействительна, просрочена или использована".into())
            }
            ref other => {
                let config_url = Self::endpoint(&enrollment, "config")?;
                let retry = self.send_request(&config_url, |client| {
                    client.get(config_url.clone()).bearer_auth(&enrollment.key)
                });
                if !retry.is_ok_and(|r| r.status().is_success()) {
                    let is_timeout = matches!(other, Err(err) if err.is_timeout());
                    return Err(if is_timeout {
                        "Сервер не ответил вовремя (проверьте адрес и доступность сервера)"
                    } else {
                        "Сервер подключения недоступен (проверьте, что сервер запущен и адрес доступен)"
                    }
                    .into());
                }
            }
        }
        let mut next = self.state.clone();
        next.enrollment = Some(enrollment);
        next.config_mode = "subscription".into();
        self.commit(next, false)?;
        self.sync_now();
        Ok(())
    }

    fn sync_now(&mut self) {
        match self.sync() {
            Ok(()) => {
                self.last_error = None;
                self.sync_delay = Duration::from_secs(u64::from(
                    self.state.core_settings.sync_interval_sec.max(5),
                ));
            }
            Err(error) => {
                self.sync_delay = (self.sync_delay * 2).min(Duration::from_secs(30));
                self.log.record_agent(
                    "SYNC",
                    &format!("error: {error} (retry in {}s)", self.sync_delay.as_secs()),
                );
                self.last_error = Some(error);
            }
        }
        self.next_sync = Instant::now() + self.sync_delay;
    }

    fn sync(&mut self) -> Result<(), String> {
        let Some(e) = self.state.enrollment.clone() else {
            return Ok(());
        };
        let was_online = self.online;
        let config_url = Self::endpoint(&e, "config")?;
        let app_version =
            option_env!("HOMEPROXY_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
        let etag = self.state.remote_etag.clone().or_else(|| {
            self.state
                .remote
                .as_ref()
                .map(|current| format!("\"{}-{}\"", current.device_id, current.revision))
        });
        self.online = false;
        let response = self
            .send_request(&config_url, |client| {
                let mut req = client
                    .get(config_url.clone())
                    .bearer_auth(&e.key)
                    .header("X-HomeProxy-Version", app_version);
                if let Some(tag) = &etag {
                    req = req.header(IF_NONE_MATCH, tag.as_str());
                }
                req
            })
            .map_err(|err| {
                let host = e.url.host_str().unwrap_or("server");
                self.log
                    .record_agent("SYNC", &format!("request failed ({host}): {err}"));
                "Сервер недоступен. Используется сохранённая конфигурация".to_string()
            })?;
        self.online = matches!(response.status(), StatusCode::OK | StatusCode::NOT_MODIFIED);
        match response.status() {
            StatusCode::UNAUTHORIZED => {
                self.engine.clear();
                self.log.record_agent("SYNC", "revoked (401 unauthorized)");
                let next = Stored {
                    local: self.state.local.clone(),
                    proxy_listen: self.state.proxy_listen.clone(),
                    ..Stored::default()
                };
                // If a disk write fails, keep the revoked credentials in memory
                // for another cleanup attempt while the engine remains stopped.
                self.save(&next)?;
                self.state = next;
                return Err("Сервер отозвал доступ устройства".into());
            }
            StatusCode::NOT_MODIFIED => {
                if !was_online {
                    let rev = self.state.remote.as_ref().map(|r| r.revision).unwrap_or(0);
                    self.log
                        .record_agent("SYNC", &format!("online (unchanged rev={rev})"));
                }
            }
            StatusCode::OK => {
                let next_etag = response
                    .headers()
                    .get(ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let mut config: Configuration = response_json(response)?;
                parse_web(&config.probe_url, self.options.allow_loopback_http)?;
                if !is_compatible_remote_config(self.state.remote.as_ref(), &config) {
                    return Err("Версия конфигурации несовместима".into());
                }
                for rule in &mut config.rules {
                    rule.normalize()?;
                }
                if config.groups.len() > 256 {
                    return Err("Версия конфигурации несовместима".into());
                }
                for group in &mut config.groups {
                    if group.entries.len() > 256 {
                        return Err("Версия конфигурации несовместима".into());
                    }
                    for entry in &mut group.entries {
                        entry.normalize()?;
                    }
                }
                let verify = self.engine.has_selected()
                    && self.state.remote.as_ref().is_some_and(|old| {
                        let removed = old.proxies.iter().any(|known| {
                            !config
                                .proxies
                                .iter()
                                .any(|candidate| candidate.id == known.id)
                        });
                        !removed && (old.home != config.home || old.proxies != config.proxies)
                    });
                let new_rev = config.revision;
                let groups_len = config.groups.len();
                let rules_len = config.rules.len();
                let proxies_len = config.proxies.len();
                let mut next = self.state.clone();
                if next
                    .remote
                    .as_ref()
                    .is_some_and(|old| old.revision > new_rev)
                {
                    next.previous_ack = 0;
                }
                next.remote = Some(config);
                next.remote_etag = next_etag;
                self.commit(next, verify)?;
                self.log.record_agent(
                    "SYNC",
                    &format!(
                        "applied rev={new_rev} groups={groups_len} rules={rules_len} proxies={proxies_len} verify={verify}"
                    ),
                );
            }
            status => {
                self.log
                    .record_agent("SYNC", &format!("unexpected server status {status}"));
                return Err("Сервер временно не может выдать настройки".into());
            }
        }
        if let Some(revision) = self
            .state
            .remote
            .as_ref()
            .map(|c| c.revision)
            .filter(|&rev| rev > self.state.previous_ack)
        {
            if !self.state.enabled || self.engine.alive() {
                let ack_url = Self::endpoint(&e, "ack")?;
                let result = self.send_request(&ack_url, |client| {
                    client
                        .post(ack_url.clone())
                        .bearer_auth(&e.key)
                        .json(&json!({"revision": revision}))
                });
                if !result.is_ok_and(|r| r.status().is_success()) {
                    return Err("Сервер не подтвердил получение версии".into());
                }
                let mut next = self.state.clone();
                next.previous_ack = revision;
                self.save(&next)?;
                self.state = next;
            }
        }
        while let Some(rule) = self.state.queue.first().cloned() {
            let push_url = Self::endpoint(&e, "personal-rules")?;
            let response = self
                .send_request(&push_url, |client| {
                    client.put(push_url.clone()).bearer_auth(&e.key).json(&rule)
                })
                .map_err(|_| "Изменение сохранено для отправки")?;
            if response.status() == StatusCode::CONFLICT {
                return Err(
                    "Конфликт персонального правила. Откройте правила и проверьте текущую версию"
                        .into(),
                );
            }
            if !response.status().is_success() {
                return Err("Сервер не принял персональное правило".into());
            }
            let mut next = self.state.clone();
            next.queue.remove(0);
            self.save(&next)?;
            self.state = next;
            self.sync_delay = Duration::from_secs(1);
        }
        while let Some(rule_id) = self.state.delete_queue.first().cloned() {
            let delete_url = Self::endpoint(&e, &format!("personal-rules/{rule_id}"))?;
            let response = self
                .send_request(&delete_url, |client| {
                    client.delete(delete_url.clone()).bearer_auth(&e.key)
                })
                .map_err(|_| "Удаление правила сохранено для отправки")?;
            if !response.status().is_success() && response.status() != StatusCode::NOT_FOUND {
                return Err("Сервер не принял удаление персонального правила".into());
            }
            let mut next = self.state.clone();
            next.delete_queue.remove(0);
            self.save(&next)?;
            self.state = next;
            self.sync_delay = Duration::from_secs(1);
        }
        Ok(())
    }

    fn status(&mut self) -> Value {
        let remote = self.state.remote.as_ref();
        let routing_mode = if !self.state.enabled {
            "off"
        } else if self.state.routing_mode == "auto" || self.state.routing_mode == "all" {
            self.state.routing_mode.as_str()
        } else if self.state.profile == Profile::DirectInternet
            || (self.state.profile == Profile::Custom && self.state.custom == Action::LocalDirect)
        {
            "auto"
        } else {
            "all"
        };
        let auto_base_route = match self.state.auto_base_route.as_str() {
            "proxy" => "proxy",
            "auto" => "auto",
            _ => "direct",
        };
        let config_mode = if self.state.config_mode == "custom" {
            "custom"
        } else {
            "subscription"
        };
        let browser_dir = self.options.directory.join("browser-extension");
        let browser_crx = browser_dir.join("homeproxy-browser.crx");
        json!({
            "linked": self.state.enrollment.is_some(),
            "serverUrl": self.state.enrollment.as_ref().map(|e| e.url.as_str()),
            "deviceId": remote.map(|r| &r.device_id),
            "online": self.online,
            "enabled": self.state.enabled,
            "tun": self.options.tun,
            "serviceMode": self.options.service_mode,
            "windows": cfg!(windows),
            "strict": self.options.strict,
            "routingActive": self.engine.alive(),
            "revision": remote.map(|r| r.revision),
            "clientUpdatesPaused": remote.is_some_and(|r| r.client_updates_paused),
            "canEditGlobal": remote.is_some_and(|r| r.can_edit_global),
            "configMode": config_mode,
            "customProxy": self.state.custom_proxy.as_ref().map(|cp| json!({
                "protocol": cp.protocol,
                "host": cp.host,
                "port": cp.port,
                "username": cp.username,
                "hasPassword": !cp.password.is_empty(),
                "tls": cp.tls,
                "serverName": cp.server_name,
            })),
            "routingMode": routing_mode,
            "autoBaseRoute": auto_base_route,
            "browserExtensionDir": browser_dir.to_string_lossy(),
            "browserExtensionInstalled": browser_dir.join("manifest.json").is_file(),
            "browserExtensionCrx": browser_crx.is_file().then(|| browser_crx.to_string_lossy().into_owned()),
            "coreSettings": &self.state.core_settings,
            "ack": self.state.previous_ack,
            "proxyPort": self.ports.proxy,
            "proxyListen": {
                "bind": self.state.proxy_listen.bind,
                "port": self.ports.proxy,
                "username": self.state.proxy_listen.username,
                "hasPassword": !self.state.proxy_listen.password.is_empty(),
            },
            "profile": self.state.profile,
            "custom": self.state.custom,
            "error": self.last_error,
            "tunConflict": self.tun_conflict,
            "logPath": self.log.path().to_string_lossy(),
            "rules": self.state.local,
            "localGroups": self.state.local_groups,
            "remoteRules": remote.map(|r| &r.rules),
            "remoteGroups": remote.map(|r| &r.groups),
            "pending": self.state.queue,
            "route": self.engine.status()
        })
    }

    fn command(&mut self, name: &str, data: &Value) -> Result<Value, String> {
        let mut next = self.state.clone();
        match name {
            "status" => (),
            "shutdown" => {
                self.engine.clear();
                self.stopping = true;
            }
            "connect" => self.connect(data["link"].as_str().unwrap_or_default())?,
            "disconnect" => {
                next = Stored {
                    local: next.local,
                    local_groups: next.local_groups,
                    proxy_listen: next.proxy_listen,
                    custom_proxy: next.custom_proxy,
                    core_settings: next.core_settings,
                    ..Stored::default()
                };
                self.commit(next, false)?;
                self.online = false;
                self.last_error = None;
            }
            "sync" => self.sync_now(),
            "probe" => {
                if let Some(url) = self.active_probe_url() {
                    self.engine.probe(&url)?;
                }
            }
            "enable" => {
                next.enabled = data["enabled"].as_bool().ok_or("Укажите состояние")?;
                if next.enabled && next.routing_mode == "off" {
                    next.routing_mode = "auto".into();
                }
                if next.enabled && next.enrollment.is_some() {
                    self.next_sync = Instant::now();
                }
                self.commit(next, false)?;
            }
            "quick-mode" => {
                if let Some(base) = data["baseRoute"].as_str() {
                    if !matches!(base, "auto" | "direct" | "proxy") {
                        return Err("Неверный базовый маршрут".into());
                    }
                    next.auto_base_route = base.into();
                }
                match data["mode"].as_str().unwrap_or_default() {
                    "off" => {
                        next.enabled = false;
                        next.routing_mode = "off".into();
                    }
                    "rules" | "auto" => {
                        next.enabled = true;
                        next.routing_mode = "auto".into();
                        next.profile = if next.auto_base_route == "proxy" {
                            Profile::Auto
                        } else {
                            Profile::DirectInternet
                        };
                    }
                    "all" => {
                        next.enabled = true;
                        next.routing_mode = "all".into();
                        next.profile = Profile::Auto;
                    }
                    _ => return Err("Неверный быстрый режим".into()),
                }
                if next.enabled && next.enrollment.is_some() {
                    self.next_sync = Instant::now();
                }
                self.commit(next, false)?;
            }
            "install-browser-update" => {
                let current_version = data["currentVersion"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                return install_browser_update(&self.options.directory, current_version);
            }
            "auto-proxy-domains" => {
                if data["clear"].as_bool().unwrap_or(false) {
                    let before = next.local_groups.len();
                    next.local_groups
                        .retain(|g| !g.name.eq_ignore_ascii_case(AUTO_PROXY_GROUP_NAME));
                    if next.local_groups.len() != before {
                        self.commit(next, false)?;
                    }
                } else {
                    let raw_domains = data["domains"].as_array().ok_or("Укажите список доменов")?;
                    let mut incoming = Vec::new();
                    for item in raw_domains.iter().take(256) {
                        let Some(raw) = item.as_str() else {
                            continue;
                        };
                        let mut entry = ServiceGroupEntry {
                            id: String::new(),
                            kind: "suffix".into(),
                            pattern: raw.trim().to_ascii_lowercase(),
                            enabled: true,
                        };
                        if entry.normalize().is_ok() {
                            incoming.push(entry);
                        }
                    }
                    if !incoming.is_empty() {
                        let pos = next
                            .local_groups
                            .iter()
                            .position(|g| g.name.eq_ignore_ascii_case(AUTO_PROXY_GROUP_NAME));
                        let mut changed = false;
                        if let Some(idx) = pos {
                            let group = &mut next.local_groups[idx];
                            if group.action != Action::Proxy || !group.enabled {
                                group.action = Action::Proxy;
                                group.enabled = true;
                                changed = true;
                            }
                            for entry in incoming {
                                if group.entries.len() >= 256 {
                                    break;
                                }
                                let duplicate = group
                                    .entries
                                    .iter()
                                    .any(|e| e.kind == entry.kind && e.pattern == entry.pattern);
                                if !duplicate {
                                    group.entries.push(entry);
                                    changed = true;
                                }
                            }
                        } else {
                            let mut entries = Vec::new();
                            for entry in incoming {
                                if entries.len() >= 256 {
                                    break;
                                }
                                let duplicate = entries.iter().any(|e: &ServiceGroupEntry| {
                                    e.kind == entry.kind && e.pattern == entry.pattern
                                });
                                if !duplicate {
                                    entries.push(entry);
                                }
                            }
                            if !entries.is_empty() {
                                next.local_groups.push(ServiceGroup {
                                    id: random_token()?,
                                    name: AUTO_PROXY_GROUP_NAME.into(),
                                    user_id: String::new(),
                                    action: Action::Proxy,
                                    enabled: true,
                                    locked: false,
                                    revision: 0,
                                    entries,
                                });
                                changed = true;
                            }
                        }
                        if changed {
                            self.commit(next, false)?;
                        }
                    }
                }
            }
            "set-config-mode" => {
                let mode = data["mode"].as_str().unwrap_or_default();
                if mode != "subscription" && mode != "custom" {
                    return Err("Неверный источник конфигурации".into());
                }
                next.config_mode = mode.into();
                if mode == "subscription" && next.enrollment.is_some() {
                    self.next_sync = Instant::now();
                }
                self.commit(next, false)?;
            }
            "save-custom-proxy" => {
                let keep_password = data["keepPassword"].as_bool().unwrap_or(false);
                let mut cp: CustomProxy = serde_json::from_value(data.clone())
                    .map_err(|_| "Неверные параметры прокси")?;
                if keep_password && cp.password.is_empty() {
                    if let Some(prev) = &self.state.custom_proxy {
                        cp.password = prev.password.clone();
                    }
                }
                cp.validate()?;
                next.custom_proxy = Some(cp);
                next.config_mode = "custom".into();
                self.commit(next, false)?;
            }
            "select-proxy" => {
                let tag = data["tag"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Укажите выходной узел")?;
                self.engine.select_candidate(tag)?;
            }
            "save-local-group" => {
                let mut group: ServiceGroup =
                    serde_json::from_value(data.clone()).map_err(|_| "Неверная группа ресурсов")?;
                group.validate()?;
                group.locked = false;
                group.user_id.clear();
                group.revision = 0;
                if group.id.is_empty() {
                    group.id = random_token()?;
                }
                if let Some(pos) = next.local_groups.iter().position(|g| g.id == group.id) {
                    next.local_groups[pos] = group;
                } else {
                    next.local_groups
                        .retain(|g| !g.name.eq_ignore_ascii_case(&group.name));
                    next.local_groups.insert(0, group);
                }
                self.commit(next, false)?;
            }
            "delete-local-group" => {
                let id = data["id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Укажите идентификатор группы")?;
                next.local_groups.retain(|g| g.id != id);
                self.commit(next, false)?;
            }
            "save-shared-group" => {
                let Some(e) = next.enrollment.clone() else {
                    return Err("Сначала подключите подписку".into());
                };
                let mut group: ServiceGroup =
                    serde_json::from_value(data.clone()).map_err(|_| "Неверная группа ресурсов")?;
                group.validate()?;
                group.locked = false;
                let shared_url = Self::endpoint(&e, "shared-groups")?;
                let response = self
                    .send_request(&shared_url, |client| {
                        client
                            .put(shared_url.clone())
                            .bearer_auth(&e.key)
                            .json(&group)
                    })
                    .map_err(|_| "Сервер недоступен. Общие ресурсы сейчас нельзя изменить")?;
                if response.status() == StatusCode::FORBIDDEN {
                    return Err("Нет прав на изменение общих ресурсов".into());
                }
                if response.status() == StatusCode::CONFLICT {
                    return Err("Конфликт версии ресурса. Обновите конфигурацию с сервера".into());
                }
                if !response.status().is_success() {
                    return Err("Сервер отклонил сохранение общего ресурса".into());
                }
                self.sync_now();
                if let Some(err) = &self.last_error {
                    return Err(err.clone());
                }
            }
            "delete-shared-group" => {
                let Some(e) = next.enrollment.clone() else {
                    return Err("Сначала подключите подписку".into());
                };
                let id = data["id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Укажите идентификатор группы")?;
                let delete_url = Self::endpoint(&e, &format!("shared-groups/{id}"))?;
                let response = self
                    .send_request(&delete_url, |client| {
                        client.delete(delete_url.clone()).bearer_auth(&e.key)
                    })
                    .map_err(|_| "Сервер недоступен. Общие ресурсы сейчас нельзя изменить")?;
                if response.status() == StatusCode::FORBIDDEN {
                    return Err("Нет прав на изменение общих ресурсов".into());
                }
                if !response.status().is_success() && response.status() != StatusCode::NOT_FOUND {
                    return Err("Сервер отклонил удаление общего ресурса".into());
                }
                self.sync_now();
                if let Some(err) = &self.last_error {
                    return Err(err.clone());
                }
            }
            "proxy-settings" => {
                let bind = data["bind"]
                    .as_str()
                    .unwrap_or(&next.proxy_listen.bind)
                    .to_string();
                let port = data["port"]
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok())
                    .unwrap_or(next.proxy_listen.port);
                let username = data["username"]
                    .as_str()
                    .unwrap_or(&next.proxy_listen.username)
                    .to_string();
                let keep_password = data["keepPassword"].as_bool().unwrap_or(false);
                let password = match data["password"].as_str() {
                    Some(pw) if !pw.is_empty() || !keep_password => pw.to_string(),
                    _ => next.proxy_listen.password.clone(),
                };
                let mut listen = ProxyListen {
                    bind,
                    port,
                    username,
                    password,
                };
                listen.validate()?;
                if listen.username.is_empty() {
                    listen.password.clear();
                }
                let occupied = [self.options.port, self.ports.probe, self.ports.control];
                if occupied.contains(&listen.port)
                    || (2..=4).any(|off| occupied.contains(&(listen.port + off)))
                {
                    return Err("Выбранный порт пересекается со служебными портами агента".into());
                }
                next.proxy_listen = listen;
                self.commit(next, false)?;
            }
            "delete-personal-rule" => {
                let id = data["id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Укажите идентификатор правила")?;
                if next.enrollment.is_none() {
                    return Err("Сначала подключите учётную запись".into());
                }
                if let Some(remote) = next.remote.as_mut() {
                    remote
                        .rules
                        .retain(|r| r.id != id || r.locked || r.user_id.is_empty());
                }
                if !next.delete_queue.iter().any(|existing| existing == id) {
                    next.delete_queue.push(id.to_string());
                }
                self.next_sync = Instant::now();
                self.commit(next, false)?;
            }
            "profile" => {
                next.profile = serde_json::from_value(data["profile"].clone())
                    .map_err(|_| "Неверный профиль")?;
                if next.profile == Profile::Custom {
                    next.custom = serde_json::from_value(data["action"].clone())
                        .map_err(|_| "Выберите маршрут")?;
                    if matches!(next.custom, Action::Auto | Action::Inherit) {
                        return Err("Выберите явный маршрут".into());
                    }
                }
                self.commit(next, false)?;
            }
            "local-rule" | "personal-rule" => {
                let mut rule: Rule =
                    serde_json::from_value(data.clone()).map_err(|_| "Неверное правило")?;
                if rule.kind == "package" {
                    return Err("Правила по имени пакета доступны на Android".into());
                }
                rule.normalize()?;
                rule.locked = false;
                rule.id.clear();
                rule.user_id.clear();
                if name == "local-rule" {
                    rule.revision = 0;
                    next.local.retain(|existing| !existing.same_target(&rule));
                    if rule.action != Action::Inherit {
                        next.local.push(rule);
                    }
                } else {
                    if next.enrollment.is_none() {
                        return Err("Сначала подключите учётную запись".into());
                    }
                    next.queue.retain(|existing| !existing.same_target(&rule));
                    next.queue.push(rule);
                    self.next_sync = Instant::now();
                }
                self.commit(next, false)?;
            }
            "discard-pending" => {
                let pattern = data["pattern"].as_str().unwrap_or_default();
                let kind = data["kind"].as_str().unwrap_or_default();
                next.queue
                    .retain(|r| r.pattern != pattern || r.kind != kind);
                self.commit(next, false)?;
                self.next_sync = Instant::now();
            }
            "list-apps" => return Ok(json!(crate::processes::running()?)),
            "logs" => {
                let limit = data["limit"].as_u64().unwrap_or(200) as usize;
                let mut payload = self.log.snapshot(limit);
                payload["active"] = json!(self.engine.active_connections());
                return Ok(payload);
            }
            "logs-clear" => {
                self.log.clear()?;
                return Ok(json!({
                    "ok": true,
                    "path": self.log.path().to_string_lossy(),
                }));
            }
            "explain" => {
                let host = data["host"]
                    .as_str()
                    .unwrap_or_default()
                    .trim_end_matches('.')
                    .to_lowercase();
                let executable = data["exe"]
                    .as_str()
                    .unwrap_or_default()
                    .trim()
                    .replace('/', "\\")
                    .to_lowercase();
                let app_name = executable.rsplit('\\').next().unwrap_or("");
                let remote = if self.state.config_mode == "custom" {
                    &[]
                } else {
                    self.state
                        .remote
                        .as_ref()
                        .map(|cfg| cfg.rules.as_slice())
                        .unwrap_or(&[])
                };
                let remote_groups = if self.state.config_mode == "custom" {
                    &[]
                } else {
                    self.state
                        .remote
                        .as_ref()
                        .map(|cfg| cfg.groups.as_slice())
                        .unwrap_or(&[])
                };
                let host_ip = host.parse::<std::net::IpAddr>().ok();
                let rule = effective_rules(
                    remote,
                    remote_groups,
                    &self.state.local_groups,
                    &self.state.local,
                )
                .into_iter()
                .find(|r| match r.kind.as_str() {
                    "process" => {
                        r.pattern == executable
                            || (!r.pattern.contains('\\') && r.pattern == app_name)
                    }
                    "domain" => r.pattern == host,
                    "suffix" => {
                        r.pattern == host
                            || host
                                .strip_suffix(&r.pattern)
                                .is_some_and(|prefix| prefix.ends_with('.'))
                    }
                    "ip_cidr" => host_ip.is_some_and(|ip| cidr_contains(&r.pattern, ip)),
                    _ => false,
                });
                let mut action = rule.as_ref().map(|r| r.action).unwrap_or(Action::Auto);
                if action == Action::Auto {
                    action = match self.state.profile {
                        Profile::DirectInternet => Action::LocalDirect,
                        Profile::Custom => self.state.custom,
                        _ => Action::Proxy,
                    };
                }
                let group_name = rule.as_ref().and_then(|matched| {
                    if !matched.id.is_empty() {
                        remote_groups
                            .iter()
                            .find(|g| g.id == matched.id)
                            .map(|g| g.name.clone())
                    } else {
                        self.state
                            .local_groups
                            .iter()
                            .find(|g| {
                                g.enabled
                                    && g.action == matched.action
                                    && g.entries.iter().any(|e| {
                                        e.enabled
                                            && e.kind == matched.kind
                                            && e.pattern == matched.pattern
                                    })
                            })
                            .map(|g| g.name.clone())
                    }
                });
                let scope = rule
                    .as_ref()
                    .map(|r| {
                        if r.locked {
                            "LOCKED"
                        } else if r.id.is_empty() {
                            "LOCAL"
                        } else if r.user_id.is_empty() {
                            "GLOBAL"
                        } else {
                            "PERSONAL"
                        }
                    })
                    .unwrap_or("DEFAULT");
                return Ok(json!({
                    "action": action,
                    "scope": scope,
                    "rule": rule,
                    "groupName": group_name,
                    "route": self.engine.status()
                }));
            }
            "save-core-settings" => {
                let mut core: CoreSettings = serde_json::from_value(data.clone())
                    .map_err(|_| "Некорректные параметры ядра и агента")?;
                core.validate()?;
                next.core_settings = core;
                self.commit(next, false)?;
            }
            _ => return Err("Неизвестная команда".into()),
        }
        Ok(self.status())
    }
}

fn is_compatible_remote_config(old: Option<&Configuration>, next: &Configuration) -> bool {
    next.api == 1
        && next.revision > 0
        && next.proxies.len() <= 16
        && next.rules.len() <= 4096
        && !old.is_some_and(|prev| prev.device_id != next.device_id)
}

fn cidr_contains(cidr: &str, ip: std::net::IpAddr) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(net_ip), Ok(prefix)) = (
        net_str.parse::<std::net::IpAddr>(),
        prefix_str.parse::<u32>(),
    ) else {
        return false;
    };
    match (net_ip, ip) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn valid_connect_token(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn parse_connect_link(value: &str, allow_loopback_http: bool) -> Result<(Url, String), String> {
    parse_connect_link_inner(value, allow_loopback_http, false)
}

fn parse_connect_link_inner(
    value: &str,
    allow_loopback_http: bool,
    nested: bool,
) -> Result<(Url, String), String> {
    let trimmed = value.trim();
    if !nested {
        if let Ok(parsed) = Url::parse(trimmed) {
            if parsed.scheme().eq_ignore_ascii_case("sing-box")
                && parsed.host_str() == Some("import-remote-profile")
            {
                let inner = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "url")
                    .map(|(_, v)| v.into_owned())
                    .ok_or("В ссылке sing-box отсутствует параметр url")?;
                return parse_connect_link_inner(&inner, allow_loopback_http, true);
            }
        }
    }

    let mut url = parse_web(trimmed, allow_loopback_http)?;
    let token = if url.path() == "/connect" {
        if url.query().is_some() {
            return Err("Неверная персональная ссылка".into());
        }
        url.fragment()
            .ok_or("В ссылке отсутствует ключ подключения")?
            .to_string()
    } else if url.path() == "/api/sub/singbox" {
        url.query_pairs()
            .find(|(k, _)| k == "token")
            .map(|(_, v)| v.into_owned())
            .ok_or("В ссылке отсутствует ключ подключения")?
    } else {
        return Err("Неверная персональная ссылка".into());
    };

    if !valid_connect_token(&token) {
        return Err("Неверная персональная ссылка".into());
    }
    url.set_query(None);
    url.set_fragment(None);
    url.set_path("/");
    Ok((url, token))
}

#[cfg(test)]
mod link_tests {
    use super::parse_connect_link;

    const SAMPLE_TOKEN: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklm0123";

    #[test]
    fn parses_native_singbox_sub_and_deep_links() {
        let native = format!("https://hp.example.com/connect#{SAMPLE_TOKEN}");
        let (u1, t1) = parse_connect_link(&native, false).unwrap();
        assert_eq!(u1.as_str(), "https://hp.example.com/");
        assert_eq!(t1, SAMPLE_TOKEN);

        let sub =
            format!("https://hp.example.com/api/sub/singbox?final=proxy&token={SAMPLE_TOKEN}");
        let (u2, t2) = parse_connect_link(&sub, false).unwrap();
        assert_eq!(u2.as_str(), "https://hp.example.com/");
        assert_eq!(t2, SAMPLE_TOKEN);

        let encoded = format!(
            "sing-box://import-remote-profile?url=https%3A%2F%2Fhp.example.com%2Fapi%2Fsub%2Fsingbox%3Ftoken%3D{SAMPLE_TOKEN}#HomeProxy"
        );
        let (u3, t3) = parse_connect_link(&encoded, false).unwrap();
        assert_eq!(u3.as_str(), "https://hp.example.com/");
        assert_eq!(t3, SAMPLE_TOKEN);

        let with_space_and_cyrillic = format!(
            "sing-box://import-remote-profile?url=https%3A%2F%2Fhp.example.com%2Fapi%2Fsub%2Fsingbox%3Ftoken%3D{SAMPLE_TOKEN}#HomeProxy (Телефон)"
        );
        let (u4, t4) = parse_connect_link(&with_space_and_cyrillic, false).unwrap();
        assert_eq!(u4.as_str(), "https://hp.example.com/");
        assert_eq!(t4, SAMPLE_TOKEN);

        let lan_ip = format!("https://192.168.1.10:8443/api/sub/singbox?token={SAMPLE_TOKEN}");
        let (u5, t5) = parse_connect_link(&lan_ip, false).unwrap();
        assert_eq!(u5.as_str(), "https://192.168.1.10:8443/");
        assert_eq!(t5, SAMPLE_TOKEN);

        let loopback_deep = format!(
            "sing-box://import-remote-profile?url=http%3A%2F%2F127.0.0.1%3A8080%2Fapi%2Fsub%2Fsingbox%3Ftoken%3D{SAMPLE_TOKEN}#QA"
        );
        assert!(parse_connect_link(&loopback_deep, false).is_err());
        let (u6, t6) = parse_connect_link(&loopback_deep, true).unwrap();
        assert_eq!(u6.as_str(), "http://127.0.0.1:8080/");
        assert_eq!(t6, SAMPLE_TOKEN);

        assert!(parse_connect_link("https://hp.example.com/other#abc", false).is_err());
        assert!(parse_connect_link(
            "sing-box://import-remote-profile?url=sing-box%3A%2F%2Fimport-remote-profile",
            false
        )
        .is_err());
    }

    #[test]
    fn backs_up_foreign_or_corrupt_state_and_resets_default() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.dpapi");
        std::fs::write(&state_path, b"foreign-dpapi-payload").unwrap();

        let loaded = super::load_stored_or_reset(&state_path).unwrap();
        assert!(loaded.enrollment.is_none());
        assert!(!state_path.exists());
        assert!(dir.path().join("state.dpapi.foreign.bak").exists());
    }

    #[test]
    fn detects_local_and_private_hosts_only() {
        let local_urls = [
            "https://localhost:8443/api/v1/connect",
            "https://home.local:8443/api/v1/connect",
            "https://127.0.0.1:8443/api/v1/connect",
            "https://192.168.1.10:8443/api/v1/connect",
            "https://10.0.0.5:8443/api/v1/connect",
            "https://172.16.10.2:8443/api/v1/connect",
            "https://[::1]:8443/api/v1/connect",
            "https://[fd00::1]:8443/api/v1/connect",
        ];
        for raw in local_urls {
            let parsed = reqwest::Url::parse(raw).unwrap();
            assert!(
                super::is_local_or_private_host(&parsed),
                "expected local/private for {raw}"
            );
        }

        let public_urls = [
            "https://vpn.example.com:8443/api/v1/connect",
            "https://8.8.8.8:8443/api/v1/connect",
            "https://1.1.1.1/api/v1/connect",
        ];
        for raw in public_urls {
            let parsed = reqwest::Url::parse(raw).unwrap();
            assert!(
                !super::is_local_or_private_host(&parsed),
                "expected public for {raw}"
            );
        }
    }

    #[test]
    fn overrides_home_host_to_loopback_for_local_enrollment() {
        use crate::policy::{Configuration, ServerEndpoint};

        let base_remote = Configuration {
            client_updates_paused: false,
            can_edit_global: true,
            api: 1,
            device_id: "dev-1".into(),
            revision: 1,
            rules: vec![],
            groups: vec![],
            home: ServerEndpoint {
                host: "home.example.com".into(),
                port: 8444,
                id: "id-1".into(),
                direct_id: "dir-1".into(),
                server_name: "www.cloudflare.com".into(),
                public_key: "pub".into(),
                short_id: "01234567".into(),
            },
            proxies: vec![],
            probe_url: "https://www.gstatic.com/generate_204".into(),
        };

        let local_v4 = super::Enrollment {
            url: reqwest::Url::parse("https://127.0.0.1:8443/").unwrap(),
            key: "k".into(),
        };
        let adjusted_v4 = super::effective_remote_for_local_server(&base_remote, Some(&local_v4));
        assert_eq!(adjusted_v4.home.host, "127.0.0.1");

        let local_v6 = super::Enrollment {
            url: reqwest::Url::parse("https://[::1]:8443/").unwrap(),
            key: "k".into(),
        };
        let adjusted_v6 = super::effective_remote_for_local_server(&base_remote, Some(&local_v6));
        assert_eq!(adjusted_v6.home.host, "::1");

        let remote_env = super::Enrollment {
            url: reqwest::Url::parse("https://proxy.example.com:8443/").unwrap(),
            key: "k".into(),
        };
        let untouched = super::effective_remote_for_local_server(&base_remote, Some(&remote_env));
        assert_eq!(untouched.home.host, "home.example.com");
    }

    #[test]
    fn allows_same_or_restored_revision_for_same_device() {
        use crate::policy::{Configuration, ServerEndpoint};

        let make_cfg = |device_id: &str, revision: u64| Configuration {
            client_updates_paused: false,
            can_edit_global: true,
            api: 1,
            device_id: device_id.into(),
            revision,
            rules: vec![],
            groups: vec![],
            home: ServerEndpoint {
                host: "home.example.com".into(),
                port: 8444,
                id: "id-1".into(),
                direct_id: "dir-1".into(),
                server_name: "www.cloudflare.com".into(),
                public_key: "pub".into(),
                short_id: "01234567".into(),
            },
            proxies: vec![],
            probe_url: "https://www.gstatic.com/generate_204".into(),
        };

        let current = make_cfg("dev-1", 10);
        assert!(super::is_compatible_remote_config(
            Some(&current),
            &make_cfg("dev-1", 11)
        ));
        assert!(super::is_compatible_remote_config(
            Some(&current),
            &make_cfg("dev-1", 10)
        ));
        assert!(super::is_compatible_remote_config(
            Some(&current),
            &make_cfg("dev-1", 5)
        ));
        assert!(!super::is_compatible_remote_config(
            Some(&current),
            &make_cfg("dev-2", 11)
        ));
        assert!(!super::is_compatible_remote_config(
            Some(&current),
            &make_cfg("dev-1", 0)
        ));
    }

    #[test]
    fn validates_browser_bridge_origins_hosts_and_commands() {
        assert!(super::valid_extension_origin(
            "chrome-extension://paghdiekhmfdmegjkcfbhlafllmneolg"
        ));
        assert!(super::valid_extension_origin("edge-extension://abcdef"));
        assert!(super::valid_extension_origin("moz-extension://1234-5678"));
        assert!(!super::valid_extension_origin("https://evil.example"));
        assert!(!super::valid_extension_origin("chrome-extension://"));
        assert!(!super::valid_extension_origin(
            "chrome-extension://abc/extra"
        ));
        assert!(!super::valid_extension_origin("chrome-extension://abc def"));

        assert!(super::valid_loopback_host("127.0.0.1:17771", 17771));
        assert!(super::valid_loopback_host("localhost:17771", 17771));
        assert!(!super::valid_loopback_host("evil.com:17771", 17771));
        assert!(!super::valid_loopback_host("127.0.0.1:17770", 17771));

        for allowed in [
            "status",
            "quick-mode",
            "sync",
            "local-rule",
            "personal-rule",
            "delete-personal-rule",
            "save-local-group",
            "delete-local-group",
            "save-shared-group",
            "delete-shared-group",
            "install-browser-update",
            "auto-proxy-domains",
        ] {
            assert!(super::is_allowed_browser_command(allowed), "{allowed}");
        }
        for blocked in [
            "shutdown",
            "connect",
            "disconnect",
            "proxy-settings",
            "save-custom-proxy",
            "list-apps",
            "logs",
        ] {
            assert!(!super::is_allowed_browser_command(blocked), "{blocked}");
        }
    }
}
