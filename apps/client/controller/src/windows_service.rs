#[cfg(windows)]
use std::{
    ffi::c_void,
    ptr::null_mut,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
};

#[cfg(windows)]
use crate::controller::{serve, Options};

#[cfg(windows)]
const SERVICE_NAME: &str = "HomeProxyAgent";

#[cfg(windows)]
const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
#[cfg(windows)]
const SERVICE_STOPPED: u32 = 0x0000_0001;
#[cfg(windows)]
const SERVICE_START_PENDING: u32 = 0x0000_0002;
#[cfg(windows)]
const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
#[cfg(windows)]
const SERVICE_RUNNING: u32 = 0x0000_0004;
#[cfg(windows)]
const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
#[cfg(windows)]
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
#[cfg(windows)]
const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
#[cfg(windows)]
const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
#[cfg(windows)]
const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
#[cfg(windows)]
const NO_ERROR: u32 = 0;
#[cfg(windows)]
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

#[cfg(windows)]
#[repr(C)]
struct ServiceStatus {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
}

#[cfg(windows)]
#[repr(C)]
struct ServiceTableEntryW {
    lp_service_name: *const u16,
    lp_service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[cfg(windows)]
type HandlerProc = unsafe extern "system" fn(
    control: u32,
    event_type: u32,
    event_data: *mut c_void,
    context: *mut c_void,
) -> u32;

#[cfg(windows)]
#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        lp_service_name: *const u16,
        lp_handler_proc: HandlerProc,
        lp_context: *mut c_void,
    ) -> isize;
    fn SetServiceStatus(h_service_status: isize, lp_service_status: *const ServiceStatus) -> i32;
}

#[cfg(windows)]
struct ServiceRuntime {
    options: Option<Options>,
    stop_signal: Arc<AtomicBool>,
    status_handle: isize,
}

#[cfg(windows)]
static SERVICE_STATE: OnceLock<Mutex<ServiceRuntime>> = OnceLock::new();

#[cfg(windows)]
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

#[cfg(windows)]
fn report_status(handle: isize, state: u32, exit_code: u32, wait_hint_ms: u32) {
    if handle == 0 {
        return;
    }
    let controls = if state == SERVICE_START_PENDING {
        0
    } else {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    };
    let status = ServiceStatus {
        dw_service_type: SERVICE_WIN32_OWN_PROCESS,
        dw_current_state: state,
        dw_controls_accepted: controls,
        dw_win32_exit_code: exit_code,
        dw_service_specific_exit_code: 0,
        dw_check_point: if matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING) {
            1
        } else {
            0
        },
        dw_wait_hint: wait_hint_ms,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

#[cfg(windows)]
unsafe extern "system" fn control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(lock) = SERVICE_STATE.get() {
                if let Ok(guard) = lock.lock() {
                    report_status(guard.status_handle, SERVICE_STOP_PENDING, NO_ERROR, 5000);
                    guard.stop_signal.store(true, Ordering::SeqCst);
                }
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

#[cfg(windows)]
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name_w = wide(SERVICE_NAME);
    let handle = RegisterServiceCtrlHandlerExW(name_w.as_ptr(), control_handler, null_mut());
    if handle == 0 {
        return;
    }
    report_status(handle, SERVICE_START_PENDING, NO_ERROR, 10_000);

    let (mut options, stop_signal) = {
        let Some(lock) = SERVICE_STATE.get() else {
            report_status(handle, SERVICE_STOPPED, 1, 0);
            return;
        };
        let Ok(mut guard) = lock.lock() else {
            report_status(handle, SERVICE_STOPPED, 1, 0);
            return;
        };
        guard.status_handle = handle;
        let Some(opts) = guard.options.take() else {
            report_status(handle, SERVICE_STOPPED, 1, 0);
            return;
        };
        (opts, guard.stop_signal.clone())
    };

    let log_dir = options.directory.join("logs");
    options.service_mode = true;
    options.stop_signal = Some(stop_signal);
    options.on_ready = Some(Box::new(move || {
        report_status(handle, SERVICE_RUNNING, NO_ERROR, 0);
    }));

    let exit_code = match serve(options) {
        Ok(()) => NO_ERROR,
        Err(err) => {
            let _ = std::fs::create_dir_all(&log_dir);
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log_dir.join("service-boot.log"))
            {
                use std::io::Write;
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let _ = writeln!(file, "[{ts}] service serve error: {err}");
            }
            1
        }
    };
    report_status(handle, SERVICE_STOPPED, exit_code, 0);
}

#[cfg(windows)]
pub fn run_service(options: Options) -> Result<(), String> {
    let stop_signal = Arc::new(AtomicBool::new(false));
    let cell = SERVICE_STATE.get_or_init(|| {
        Mutex::new(ServiceRuntime {
            options: None,
            stop_signal: stop_signal.clone(),
            status_handle: 0,
        })
    });
    {
        let mut guard = cell
            .lock()
            .map_err(|_| "Не удалось инициализировать состояние службы")?;
        guard.options = Some(options);
        guard.stop_signal = stop_signal;
        guard.status_handle = 0;
    }
    let name_w = wide(SERVICE_NAME);
    let table = [
        ServiceTableEntryW {
            lp_service_name: name_w.as_ptr(),
            lp_service_proc: Some(service_main),
        },
        ServiceTableEntryW {
            lp_service_name: std::ptr::null(),
            lp_service_proc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err("Режим service запускается диспетчером служб Windows".into());
    }
    Ok(())
}
