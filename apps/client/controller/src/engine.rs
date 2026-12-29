use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use reqwest::blocking::Client;
use serde_json::{json, Value};

use crate::{
    policy::{Candidate, CoreSettings, Generated, Ports},
    traffic_log::{classify_outbound, TrafficLog},
};

pub struct Engine {
    path: PathBuf,
    ports: Ports,
    token: String,
    client: Client,
    tun: bool,
    core: CoreSettings,
    log: Arc<TrafficLog>,
    child: Option<Child>,
    installed: Option<Generated>,
    selected: Option<String>,
    manual_selected: Option<String>,
    health: HashMap<String, u8>,
    failures: HashMap<String, u8>,
    latencies: HashMap<String, u32>,
    probe_errors: HashMap<String, String>,
    direct_available: bool,
    probe_generation: u64,
    pub needs_probe: bool,
    #[cfg(windows)]
    job: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    interface_permit: Option<crate::windows_firewall::Session>,
    #[cfg(windows)]
    strict: Option<crate::windows_firewall::StrictGuard>,
}

impl Engine {
    pub fn new(
        path: PathBuf,
        ports: Ports,
        token: String,
        tun: bool,
        strict: bool,
        log: Arc<TrafficLog>,
    ) -> Result<Self, String> {
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(750))
            .build()
            .map_err(|_| "Не удалось создать локальный HTTP-клиент")?;
        #[cfg(windows)]
        let guard = if strict {
            let agent =
                std::env::current_exe().map_err(|_| "Не удалось определить путь контроллера")?;
            let core =
                std::path::absolute(&path).map_err(|_| "Не удалось определить путь sing-box")?;
            Some(crate::windows_firewall::StrictGuard::arm(&agent, &core)?)
        } else {
            None
        };
        #[cfg(not(windows))]
        if strict {
            return Err("Windows STRICT доступен только на Windows".into());
        }
        Ok(Self {
            path,
            ports,
            token,
            client,
            tun,
            core: CoreSettings::default(),
            log,
            child: None,
            installed: None,
            selected: None,
            manual_selected: None,
            health: HashMap::new(),
            failures: HashMap::new(),
            latencies: HashMap::new(),
            probe_errors: HashMap::new(),
            direct_available: false,
            probe_generation: 0,
            needs_probe: false,
            #[cfg(windows)]
            job: create_job().map_err(|_| "Не удалось подготовить Windows Job Object")?,
            #[cfg(windows)]
            interface_permit: None,
            #[cfg(windows)]
            strict: guard,
        })
    }

    fn command(path: &Path, action: &str, pipe_output: bool) -> Command {
        let mut command = Command::new(path);
        command
            .args([action, "--disable-color", "-c", "stdin"])
            .stdin(Stdio::piped());
        if pipe_output {
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
        } else {
            command.stdout(Stdio::null());
            if std::env::var_os("HOMEPROXY_DIAGNOSTIC_CORE_STDERR").is_none() {
                command.stderr(Stdio::null());
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        command
    }

    fn spawn(&self, config: &Value, action: &str, pipe_output: bool) -> Result<Child, String> {
        let bytes = serde_json::to_vec(config).map_err(|_| "Неверная конфигурация")?;
        let mut child = Self::command(&self.path, action, pipe_output)
            .spawn()
            .map_err(|_| "Не удалось запустить sing-box")?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
            if unsafe { AssignProcessToJobObject(self.job, child.as_raw_handle().cast()) } == 0 {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Не удалось взять процесс sing-box под управление".into());
            }
        }
        if child
            .stdin
            .take()
            .ok_or("stdin недоступен")?
            .write_all(&bytes)
            .is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err("sing-box завершился при получении конфигурации".into());
        }
        Ok(child)
    }

    fn spawn_log_reader<R: Read + Send + 'static>(reader: R, log: Arc<TrafficLog>) {
        std::thread::spawn(move || {
            let buffered = BufReader::new(reader);
            for line in buffered.lines().map_while(Result::ok) {
                log.ingest_core_line(&line);
            }
        });
    }

    fn validate(&self, cfg: &Value) -> Result<(), String> {
        let mut child = self.spawn(cfg, "check", false)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().map_err(|_| "Сбой проверки sing-box")?
            {
                return if status.success() {
                    Ok(())
                } else {
                    Err("sing-box отклонил конфигурацию".into())
                };
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Истекло время проверки sing-box".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn launch(&mut self, cfg: &Value) -> Result<(), String> {
        let mut runtime_config = if self.tun {
            crate::windows_tun::with_fresh_interface(cfg)?
        } else {
            cfg.clone()
        };
        runtime_config["log"] = json!({"level": self.core.log_level, "timestamp": false});
        let mut spawned = self.spawn(&runtime_config, "run", true)?;
        if let Some(stdout) = spawned.stdout.take() {
            Self::spawn_log_reader(stdout, self.log.clone());
        }
        if let Some(stderr) = spawned.stderr.take() {
            Self::spawn_log_reader(stderr, self.log.clone());
        }
        self.child = Some(spawned);
        #[cfg(windows)]
        let cfg = &runtime_config;
        let deadline = Instant::now() + Duration::from_secs(if self.tun { 15 } else { 4 });
        while Instant::now() < deadline {
            let child = self.child.as_mut().expect("started sing-box child");
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.stop();
                    return Err(format!("sing-box завершился при запуске ({status})"));
                }
                Err(_) => {
                    self.stop();
                    return Err("Не удалось проверить состояние sing-box".into());
                }
                Ok(None) => (),
            }
            if self
                .client
                .get(self.url("version"))
                .bearer_auth(&self.token)
                .send()
                .is_ok_and(|r| r.status().is_success())
            {
                #[cfg(windows)]
                if self.strict.is_some() {
                    let alias = cfg["inbounds"]
                        .as_array()
                        .and_then(|inbounds| {
                            inbounds
                                .iter()
                                .find(|inbound| inbound["tag"] == "windows-tun")
                        })
                        .and_then(|inbound| inbound["interface_name"].as_str());
                    let permit = alias
                        .ok_or_else(|| "Отсутствует имя адаптера Windows TUN".into())
                        .and_then(crate::windows_firewall::Session::permit_interface);
                    match permit {
                        Ok(permit) => self.interface_permit = Some(permit),
                        Err(error) => {
                            self.stop();
                            return Err(error);
                        }
                    }
                }
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        self.stop();
        Err("Истекло время ожидания запуска sing-box".into())
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}/{}", self.ports.control, path)
    }

    fn select(&mut self, tag: &str) -> Result<(), String> {
        self.client
            .put(self.url("proxies/selected-proxy"))
            .bearer_auth(&self.token)
            .json(&json!({"name": tag}))
            .send()
            .ok()
            .filter(|r| r.status().is_success())
            .ok_or("Не удалось переключить маршрут")?;
        let next = (tag != "unavailable").then(|| tag.to_string());
        if self.selected != next {
            if let Some(selected) = &next {
                let latency_hint = self
                    .latencies
                    .get(selected)
                    .map(|ms| format!(" ({ms}ms)"))
                    .unwrap_or_default();
                self.log
                    .record_agent("PROBE", &format!("selected={selected}{latency_hint}"));
            } else {
                self.log
                    .record_agent("PROBE", "all proxy candidates unavailable");
            }
        }
        self.selected = next;
        Ok(())
    }

    pub fn has_selected(&mut self) -> bool {
        self.alive() && self.selected.is_some()
    }

    pub fn set_core_settings(&mut self, core: CoreSettings) {
        self.core = core;
    }

    pub fn has_degraded_selected(&self) -> bool {
        let threshold = self.core.probe_failures_threshold.max(1);
        self.selected.as_deref().is_some_and(|tag| {
            let fail = self.failures.get(tag).copied().unwrap_or(0);
            fail > 0 && fail < threshold
        })
    }

    pub fn probe_inputs(&self) -> Option<(u64, u16, String, Vec<String>, u64)> {
        let generated = self.installed.as_ref()?;
        let has_server_direct = generated.config["outbounds"]
            .as_array()
            .is_some_and(|outs| outs.iter().any(|o| o["tag"] == "server-direct"));
        let mut tags: Vec<String> = generated.candidates.iter().map(|c| c.tag.clone()).collect();
        if has_server_direct {
            tags.push("server-direct".into());
        }
        if tags.is_empty() {
            return None;
        }
        Some((
            self.probe_generation,
            self.ports.probe,
            self.token.clone(),
            tags,
            u64::from(self.core.probe_timeout_ms.max(1000)),
        ))
    }

    pub fn apply_probe_results(
        &mut self,
        generation: u64,
        results: Vec<(String, bool, Option<u32>, Option<&'static str>)>,
    ) -> Result<(), String> {
        if generation != self.probe_generation {
            return Ok(());
        }
        let Some(generated) = &self.installed else {
            return Ok(());
        };
        let candidates = generated.candidates.clone();
        let threshold = self.core.probe_failures_threshold.max(1);
        for (tag, available, latency, reason) in results {
            if available {
                self.probe_errors.remove(&tag);
            } else if let Some(err) = reason {
                self.probe_errors.insert(tag.clone(), err.to_string());
            }
            record_probe_outcome(
                &mut self.health,
                &mut self.failures,
                &mut self.latencies,
                &tag,
                available,
                latency,
                threshold,
            );
        }
        self.direct_available = self.health.get("server-direct").copied().unwrap_or(0) > 0;
        let selected = self.selected.as_deref();
        let best = select_probe_candidate(
            &candidates,
            selected,
            self.manual_selected.as_deref(),
            &self.health,
            &self.failures,
            threshold,
        );
        if best.as_deref() != selected {
            self.select(best.as_deref().unwrap_or("unavailable"))?;
        }
        Ok(())
    }

    pub fn select_candidate(&mut self, tag: &str) -> Result<(), String> {
        let valid = self
            .installed
            .as_ref()
            .is_some_and(|g| g.candidates.iter().any(|c| c.tag == tag));
        if !valid {
            return Err("Выходной узел не найден".into());
        }
        self.select(tag)?;
        self.manual_selected = Some(tag.to_string());
        Ok(())
    }

    pub fn replace(
        &mut self,
        generated: Generated,
        probe_url: &str,
        require_route: bool,
    ) -> Result<bool, String> {
        let rules_changed = sync_rule_sets(&generated.rule_sets)?;
        if !rules_changed
            && self.alive()
            && self
                .installed
                .as_ref()
                .is_some_and(|current| current.config == generated.config)
        {
            self.installed = Some(generated);
            return Ok(false);
        }
        if require_route {
            if let Err(err) = self.validate(&generated.config) {
                if let Some(previous) = self.installed.as_ref() {
                    let _ = sync_rule_sets(&previous.rule_sets);
                }
                return Err(err);
            }
        }
        let old_candidates: Vec<String> = self
            .installed
            .as_ref()
            .map(|g| g.candidates.iter().map(|c| c.tag.clone()).collect())
            .unwrap_or_default();
        let same_candidates = generated.candidates.len() == old_candidates.len()
            && generated
                .candidates
                .iter()
                .zip(old_candidates.iter())
                .all(|(cand, old_tag)| cand.tag == *old_tag);
        let old = self.installed.take();
        let old_route = self.selected.clone();
        let old_health = self.health.clone();
        let old_failures = self.failures.clone();
        let old_latencies = self.latencies.clone();
        let old_direct = self.direct_available;
        self.stop();
        let result = self.launch(&generated.config).and_then(|()| {
            self.probe_generation = self.probe_generation.wrapping_add(1);
            self.installed = Some(generated);
            if !require_route {
                let fast_reuse = same_candidates
                    && old_route
                        .as_deref()
                        .is_some_and(|tag| old_health.get(tag).copied().unwrap_or(0) > 0);
                if fast_reuse {
                    if let Some(prev_tag) = old_route.as_deref() {
                        self.health = old_health.clone();
                        self.failures = old_failures.clone();
                        self.latencies = old_latencies.clone();
                        self.direct_available = old_direct;
                        self.select(prev_tag)?;
                    }
                } else if let Some(first_tag) = self
                    .installed
                    .as_ref()
                    .and_then(|g| g.candidates.first())
                    .map(|c| c.tag.clone())
                {
                    if self.select(&first_tag).is_ok() {
                        self.health.insert(first_tag, 1);
                    }
                }
                self.needs_probe = true;
                return Ok(());
            }
            self.probe(probe_url)?;
            if require_route
                && self.selected.is_none()
                && self
                    .installed
                    .as_ref()
                    .is_some_and(|g| !g.candidates.is_empty())
            {
                return Err(
                    "Проверка новых прокси не прошла. Сохранена предыдущая конфигурация".into(),
                );
            }
            Ok(())
        });
        if result.is_err() {
            self.stop();
            if let Some(previous) = old {
                let _ = sync_rule_sets(&previous.rule_sets);
                if self.launch(&previous.config).is_ok() {
                    self.health = old_health;
                    self.failures = old_failures;
                    self.latencies = old_latencies;
                    self.direct_available = old_direct;
                    if let Some(tag) = old_route {
                        let _ = self.select(&tag);
                    }
                }
                self.installed = Some(previous);
            } else {
                self.installed = None;
            }
        }
        result.map(|()| true)
    }

    pub fn alive(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    }

    pub fn stop(&mut self) {
        self.probe_generation = self.probe_generation.wrapping_add(1);
        #[cfg(windows)]
        self.interface_permit.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.selected = None;
        self.health.clear();
        self.failures.clear();
        self.latencies.clear();
        self.probe_errors.clear();
        self.direct_available = false;
    }

    pub fn clear(&mut self) {
        self.stop();
        self.installed = None;
        self.manual_selected = None;
        self.needs_probe = false;
    }

    pub fn probe(&mut self, url: &str) -> Result<(), String> {
        self.needs_probe = false;
        let Some((generation, probe_port, token, tags, timeout_ms)) = self.probe_inputs() else {
            return Ok(());
        };
        let results = execute_probe_requests(probe_port, &token, &tags, url, timeout_ms);
        for (tag, ok, _, reason) in &results {
            if !ok {
                let err = reason.unwrap_or("unknown");
                self.log.record_agent(
                    "PROBE",
                    &format!("healthcheck failed tag={tag} reason={err} url={url}"),
                );
            }
        }
        self.apply_probe_results(generation, results)
    }

    pub fn active_connections(&mut self) -> Vec<Value> {
        if !self.alive() {
            return Vec::new();
        }
        let Ok(resp) = self
            .client
            .get(self.url("connections"))
            .bearer_auth(&self.token)
            .send()
        else {
            return Vec::new();
        };
        if !resp.status().is_success() {
            return Vec::new();
        }
        let Ok(body) = resp.json::<Value>() else {
            return Vec::new();
        };
        let Some(items) = body["connections"].as_array() else {
            return Vec::new();
        };
        items
            .iter()
            .filter_map(|conn| {
                let meta = &conn["metadata"];
                let inbound = meta["inbound"].as_str().unwrap_or_default();
                let inbound_name = meta["inboundName"].as_str().unwrap_or_default();
                let chains: Vec<String> = conn["chains"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if inbound == "probe"
                    || inbound_name == "probe"
                    || chains.iter().any(|c| c == "probe")
                {
                    return None;
                }
                let outbound = chains.first().map(String::as_str).unwrap_or("unknown");
                let route = classify_outbound(outbound);
                let host = meta["host"].as_str().unwrap_or_default().to_string();
                let dest_ip = meta["destinationIP"].as_str().unwrap_or_default();
                let dest_port = meta["destinationPort"].as_str().unwrap_or_default();
                let destination = if !dest_ip.is_empty() && !dest_port.is_empty() {
                    format!("{dest_ip}:{dest_port}")
                } else {
                    dest_ip.to_string()
                };
                let process = meta["processPath"].as_str().unwrap_or_default().to_string();
                let network = meta["network"].as_str().unwrap_or_default().to_string();
                let rule = conn["rule"].as_str().unwrap_or_default().to_string();
                let rule_payload = conn["rulePayload"].as_str().unwrap_or_default();
                let full_rule = if !rule.is_empty() && !rule_payload.is_empty() {
                    format!("{rule}={rule_payload}")
                } else if !rule.is_empty() {
                    rule
                } else {
                    rule_payload.to_string()
                };
                Some(json!({
                    "id": conn["id"].as_str().unwrap_or_default(),
                    "host": host,
                    "destination": destination,
                    "network": network,
                    "route": route,
                    "outbound": outbound,
                    "chains": chains,
                    "rule": full_rule,
                    "process": process,
                    "upload": conn["upload"].as_u64().unwrap_or(0),
                    "download": conn["download"].as_u64().unwrap_or(0),
                    "start": conn["start"].as_str().unwrap_or_default(),
                }))
            })
            .collect()
    }

    pub fn status(&self) -> Value {
        let candidates: &[Candidate] = self
            .installed
            .as_ref()
            .map(|g| g.candidates.as_slice())
            .unwrap_or(&[]);
        let primary = candidates.first().map(|c| c.tag.as_str());
        let fallback = self
            .selected
            .as_deref()
            .is_some_and(|tag| primary.is_some_and(|first| first != tag));
        json!({
            "selected": self.selected,
            "fallback": fallback,
            "serverDirectAvailable": self.direct_available,
            "candidates": candidates.iter().map(|c| json!({
                "tag": c.tag,
                "name": c.name,
                "available": self.health.get(&c.tag).copied().unwrap_or(0) > 0,
                "latencyMs": self.latencies.get(&c.tag),
                "probeError": self.probe_errors.get(&c.tag),
            })).collect::<Vec<_>>()
        })
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.job);
        }
    }
}

const BUILTIN_PROBE_URLS: &[&str] = &[
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
    "https://detectportal.firefox.com/canonical.txt",
];

fn probe_target_urls(primary: &str) -> Vec<&str> {
    let trimmed = primary.trim();
    if trimmed.is_empty() {
        return BUILTIN_PROBE_URLS.to_vec();
    }
    let mut urls = vec![trimmed];
    if BUILTIN_PROBE_URLS.contains(&trimmed) {
        for &fallback in BUILTIN_PROBE_URLS {
            if fallback != trimmed {
                urls.push(fallback);
            }
        }
    }
    urls
}

pub(crate) fn classify_probe_error(err: &reqwest::Error) -> &'static str {
    let msg = format!("{err:?} {err}").to_ascii_lowercase();
    if err.is_timeout() || msg.contains("timed out") || msg.contains("timeout") {
        "TCP timeout"
    } else if msg.contains("tls")
        || msg.contains("ssl")
        || msg.contains("schannel")
        || msg.contains("handshake")
        || msg.contains("certificate")
        || msg.contains("unexpected eof")
        || msg.contains("early eof")
        || msg.contains("eof")
        || msg.contains("connection reset")
    {
        "TLS handshake error / EOF"
    } else if msg.contains("proxy")
        || msg.contains("tunnel")
        || msg.contains("407")
        || msg.contains("502")
        || err.is_connect()
    {
        "CONNECT fail"
    } else {
        "request error"
    }
}

fn send_probe_with_reason(client: &Client, target: &str) -> Result<(), &'static str> {
    let acceptable = |status: reqwest::StatusCode| status.is_success() || status.is_redirection();
    match client.head(target).send() {
        Ok(resp) if acceptable(resp.status()) => Ok(()),
        Ok(resp) if matches!(resp.status().as_u16(), 400 | 403 | 405 | 501) => {
            match client.get(target).send() {
                Ok(r) if acceptable(r.status()) => Ok(()),
                Ok(_) => Err("HTTP error"),
                Err(err) => Err(classify_probe_error(&err)),
            }
        }
        Ok(resp) if resp.status().as_u16() == 407 => Err("Auth fail (407)"),
        Ok(resp) if matches!(resp.status().as_u16(), 502 | 503) => Err("Proxy error (502/503)"),
        Ok(_) => Err("HTTP error"),
        Err(err) => Err(classify_probe_error(&err)),
    }
}

#[cfg(test)]
fn send_probe(client: &Client, target: &str) -> bool {
    send_probe_with_reason(client, target).is_ok()
}

pub(crate) fn execute_probe_requests(
    probe_port: u16,
    token: &str,
    tags: &[String],
    url: &str,
    timeout_ms: u64,
) -> Vec<(String, bool, Option<u32>, Option<&'static str>)> {
    let endpoint = format!("http://127.0.0.1:{probe_port}");
    let targets = probe_target_urls(url);
    let per_request_ms = timeout_ms.clamp(2000, 10_000);
    let test = |tag: &str, targets: &[&str]| {
        let Ok(proxy) = reqwest::Proxy::all(&endpoint) else {
            return (false, None, Some("CONNECT fail"));
        };
        let Ok(client) = Client::builder()
            .proxy(proxy.basic_auth(tag, token))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(per_request_ms))
            .build()
        else {
            return (false, None, Some("CONNECT fail"));
        };
        let mut last_reason = None;
        for &target in targets {
            let started = Instant::now();
            match send_probe_with_reason(&client, target) {
                Ok(()) => {
                    let latency = started.elapsed().as_millis().max(1) as u32;
                    return (true, Some(latency), None);
                }
                Err(reason) => {
                    last_reason = Some(reason);
                }
            }
        }
        (false, None, last_reason)
    };
    std::thread::scope(|scope| {
        let tasks: Vec<_> = tags
            .iter()
            .map(|tag| (tag.clone(), scope.spawn(|| test(tag, &targets))))
            .collect();
        tasks
            .into_iter()
            .map(|(tag, job)| {
                let (ok, latency, reason) = job.join().unwrap_or((false, None, Some("panic")));
                if !ok {
                    if let Some(reason) = reason {
                        eprintln!("[PROBE] fail tag={tag} reason={reason}");
                    }
                }
                (tag, ok, latency, reason)
            })
            .collect()
    })
}

fn sync_rule_sets(rule_sets: &[(PathBuf, Value)]) -> Result<bool, String> {
    let mut changed = false;
    for (path, doc) in rule_sets {
        let bytes = serde_json::to_vec(doc).map_err(|_| "Неверные правила маршрутизации")?;
        if std::fs::read(path).ok().as_deref() == Some(bytes.as_slice()) {
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|_| "Не удалось создать каталог правил")?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &bytes).map_err(|_| "Не удалось записать файл правил")?;
        std::fs::rename(&tmp, path).map_err(|_| "Не удалось обновить файл правил")?;
        changed = true;
    }
    Ok(changed)
}

#[cfg(windows)]
fn create_job() -> std::io::Result<windows_sys::Win32::Foundation::HANDLE> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
    };
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of_val(&limits) as u32,
        ) == 0
        {
            let error = std::io::Error::last_os_error();
            CloseHandle(job);
            return Err(error);
        }
        Ok(job)
    }
}

fn record_probe_outcome(
    health: &mut HashMap<String, u8>,
    failures: &mut HashMap<String, u8>,
    latencies: &mut HashMap<String, u32>,
    tag: &str,
    available: bool,
    latency: Option<u32>,
    threshold: u8,
) {
    if available {
        failures.insert(tag.to_string(), 0);
        let count = health.entry(tag.to_string()).or_default();
        *count = count.saturating_add(1);
        if let Some(ms) = latency {
            latencies.insert(tag.to_string(), ms);
        }
    } else {
        let fail = failures.entry(tag.to_string()).or_default();
        *fail = fail.saturating_add(1);
        let count = health.entry(tag.to_string()).or_default();
        if *fail >= threshold || *count == 0 {
            *count = 0;
            latencies.remove(tag);
        }
    }
}

fn select_probe_candidate(
    candidates: &[Candidate],
    selected: Option<&str>,
    manual_selected: Option<&str>,
    health: &HashMap<String, u8>,
    failures: &HashMap<String, u8>,
    threshold: u8,
) -> Option<String> {
    let is_alive = |tag: &str| {
        health.get(tag).copied().unwrap_or(0) > 0
            && failures.get(tag).copied().unwrap_or(0) < threshold
    };
    let still_healthy = selected.is_some_and(is_alive);
    let minimum = if still_healthy { 2 } else { 1 };
    let manual_best = manual_selected
        .filter(|tag| is_alive(tag))
        .filter(|tag| candidates.iter().any(|c| c.tag == *tag))
        .map(str::to_string);
    let recovered_direct = if manual_selected.is_none() && selected == Some("home") {
        candidates
            .iter()
            .find(|c| {
                c.tag.starts_with("direct-")
                    && health.get(&c.tag).copied().unwrap_or(0) >= 2
                    && failures.get(&c.tag).copied().unwrap_or(0) == 0
            })
            .map(|c| c.tag.clone())
    } else {
        None
    };
    manual_best.or(recovered_direct).or_else(|| {
        candidates
            .iter()
            .find(|c| {
                (Some(c.tag.as_str()) == selected && still_healthy)
                    || (health.get(&c.tag).copied().unwrap_or(0) >= minimum
                        && failures.get(&c.tag).copied().unwrap_or(0) == 0)
            })
            .map(|c| c.tag.clone())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_hysteresis_tolerates_transient_jitter_and_fails_over_on_third_failure() {
        let candidates = vec![
            Candidate {
                tag: "p1".into(),
                name: "Primary".into(),
            },
            Candidate {
                tag: "p2".into(),
                name: "Backup".into(),
            },
        ];
        let mut health = HashMap::new();
        let mut failures = HashMap::new();
        let mut latencies = HashMap::new();

        record_probe_outcome(
            &mut health,
            &mut failures,
            &mut latencies,
            "p1",
            true,
            Some(40),
            3,
        );
        record_probe_outcome(
            &mut health,
            &mut failures,
            &mut latencies,
            "p2",
            true,
            Some(90),
            3,
        );
        let mut selected = select_probe_candidate(&candidates, None, None, &health, &failures, 3);
        assert_eq!(selected.as_deref(), Some("p1"));

        // Transient 1st and 2nd probe failures must keep active p1 instead of resetting connection.
        record_probe_outcome(
            &mut health,
            &mut failures,
            &mut latencies,
            "p1",
            false,
            None,
            3,
        );
        selected = select_probe_candidate(
            &candidates,
            selected.as_deref(),
            None,
            &health,
            &failures,
            3,
        );
        assert_eq!(selected.as_deref(), Some("p1"));
        assert_eq!(failures.get("p1").copied(), Some(1));

        record_probe_outcome(
            &mut health,
            &mut failures,
            &mut latencies,
            "p1",
            false,
            None,
            3,
        );
        selected = select_probe_candidate(
            &candidates,
            selected.as_deref(),
            None,
            &health,
            &failures,
            3,
        );
        assert_eq!(selected.as_deref(), Some("p1"));

        // Recovery resets failure counter without switching away.
        record_probe_outcome(
            &mut health,
            &mut failures,
            &mut latencies,
            "p1",
            true,
            Some(45),
            3,
        );
        assert_eq!(failures.get("p1").copied(), Some(0));

        // 3 consecutive failures trigger failover to healthy backup p2 (then unavailable if p2 also fails 3x).
        for _ in 0..3 {
            record_probe_outcome(
                &mut health,
                &mut failures,
                &mut latencies,
                "p1",
                false,
                None,
                3,
            );
        }
        selected = select_probe_candidate(
            &candidates,
            selected.as_deref(),
            None,
            &health,
            &failures,
            3,
        );
        assert_eq!(selected.as_deref(), Some("p2"));

        for _ in 0..3 {
            record_probe_outcome(
                &mut health,
                &mut failures,
                &mut latencies,
                "p2",
                false,
                None,
                3,
            );
        }
        selected = select_probe_candidate(
            &candidates,
            selected.as_deref(),
            None,
            &health,
            &failures,
            3,
        );
        assert_eq!(selected, None);
    }

    #[test]
    fn stale_probe_generation_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = Engine::new(
            PathBuf::from("sing-box.exe"),
            Ports {
                proxy: 17770,
                probe: 17772,
                control: 17773,
                listen: Default::default(),
            },
            "tok".into(),
            false,
            false,
            Arc::new(TrafficLog::new(dir.path())),
        )
        .unwrap();
        engine.installed = Some(Generated {
            config: json!({"outbounds": []}),
            candidates: vec![Candidate {
                tag: "p1".into(),
                name: "Primary".into(),
            }],
            rule_sets: Vec::new(),
        });
        engine.probe_generation = 5;
        engine
            .apply_probe_results(4, vec![("p1".into(), true, Some(25), None)])
            .unwrap();
        assert!(engine.health.is_empty());
        assert!(engine.latencies.is_empty());
    }

    #[test]
    fn probe_targets_keep_custom_and_loopback_urls_isolated() {
        assert_eq!(
            probe_target_urls("http://127.0.0.1:18080/probe"),
            vec!["http://127.0.0.1:18080/probe"]
        );
        assert_eq!(
            probe_target_urls("https://example.com/health"),
            vec!["https://example.com/health"]
        );
        let public = probe_target_urls("https://www.gstatic.com/generate_204");
        assert_eq!(public[0], "https://www.gstatic.com/generate_204");
        assert!(public.contains(&"https://cp.cloudflare.com/generate_204"));
        assert!(public.contains(&"https://detectportal.firefox.com/canonical.txt"));
    }

    #[test]
    fn send_probe_falls_back_from_head_rejection_to_get() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 512];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if idx == 0 && req.starts_with("HEAD ") {
                    "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        assert!(send_probe(&client, &format!("http://{addr}/generate_204")));
        server.join().unwrap();
    }
}
