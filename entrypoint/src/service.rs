//! Windows service management module.
//!
//! This module provides functionality to run the application as a Windows service,
//! including service registration, start/stop handling, and graceful restart support.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use ferron_core::loader::ModuleLoader;
use windows_service::{
    define_windows_service,
    service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceStatus, ServiceType},
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

/// Service name for Windows service registration
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const SERVICE_NAME: &str = "Ferron";

/// Service display name
const SERVICE_DISPLAY_NAME: &str = "Ferron web server";

/// Service description
const SERVICE_DESCRIPTION: &str =
    "Ferron is a fast, modern web server built for production debugging.";

/// Command-line parameters passed from `run_service` to the service thread.
struct ServiceParams {
    config_path: Option<String>,
    config_params: Option<String>,
    config_adapter: Option<String>,
    verbose: bool,
}

static PARAMS: OnceLock<ServiceParams> = OnceLock::new();

/// Address of the boxed module loader list handed from `run_service` to the
/// service thread, or 0 when none is waiting. Stored as an exposed address
/// because `Box<dyn ModuleLoader>` is not `Send`.
static MODULE_LOADERS: parking_lot::Mutex<usize> = parking_lot::Mutex::new(0);

/// Entry point for the Windows service
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn run_service(
    config_path: Option<String>,
    config_params: Option<String>,
    config_adapter: Option<String>,
    verbose: bool,
    loaders: Vec<Box<dyn ModuleLoader>>,
) -> Result<(), Box<dyn std::error::Error>> {
    // The dispatcher starts the service once per process, so the cell is empty here.
    let _params_already_set = PARAMS.set(ServiceParams {
        config_path,
        config_params,
        config_adapter,
        verbose,
    });
    *MODULE_LOADERS.lock() = Box::into_raw(Box::new(loaders)).expose_provenance();

    define_windows_service!(ffi_service_entry, service_main);

    service_dispatcher::start(SERVICE_NAME, ffi_service_entry)?;

    Ok(())
}

/// Main service function called by the service dispatcher
/// Receives arguments from the service control manager
fn service_main(_arguments: Vec<std::ffi::OsString>) {
    if let Err(e) = run_service_impl() {
        eprintln!("Service failed: {e}");
    }
}

fn run_service_impl() -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::service::ServiceState;

    // Register service control handler
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop => {
                ferron_core::log_debug!("Service stop signal received");
                ferron_core::shutdown::SHUTDOWN_TOKEN
                    .swap(Arc::new(tokio_util::sync::CancellationToken::new()))
                    .cancel();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::ParamChange => {
                // Treat parameter change as a config reload signal
                ferron_core::log_debug!("Service config reload signal received (ParamChange)");
                ferron_core::shutdown::RELOAD_TOKEN
                    .swap(Arc::new(tokio_util::sync::CancellationToken::new()))
                    .cancel();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Continue
            | ServiceControl::NetBindAdd
            | ServiceControl::NetBindDisable
            | ServiceControl::NetBindEnable
            | ServiceControl::NetBindRemove
            | ServiceControl::Pause
            | ServiceControl::Preshutdown
            | ServiceControl::Shutdown
            | ServiceControl::HardwareProfileChange(_)
            | ServiceControl::PowerEvent(_)
            | ServiceControl::SessionChange(_)
            | ServiceControl::TimeChange
            | ServiceControl::TriggerEvent
            | ServiceControl::UserEvent(_)
            | _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;

    let Some(params) = PARAMS.get() else {
        return Err(anyhow::anyhow!("Windows service command line parameters not set").into());
    };

    ferron_core::log_info!("{} service started", SERVICE_NAME,);

    // Tell the service we're running
    let mut status = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::PARAM_CHANGE,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    status_handle.set_service_status(status.clone())?;

    let loaders_addr = std::mem::take(&mut *MODULE_LOADERS.lock());
    if loaders_addr == 0 {
        return Err(anyhow::anyhow!("Windows service module loaders not set").into());
    }
    // SAFETY: a non-zero address comes only from `Box::into_raw` in `run_service`, with its
    // provenance exposed there, and `take` resets the slot, so the box is rebuilt once.
    // FIXME: the loaders are not `Send`, yet they move from the dispatcher's caller thread
    // to this service thread; that thread is blocked in `service_dispatcher::start` and
    // never touches them again.
    #[expect(
        unsafe_code,
        reason = "`Box<dyn ModuleLoader>` is not `Send`, so the list crosses to the service thread as a raw pointer"
    )]
    let module_loaders = unsafe {
        Box::from_raw(std::ptr::with_exposed_provenance_mut::<
            Vec<Box<dyn ModuleLoader>>,
        >(loaders_addr))
    };

    // Change the current working directory to the program path
    if let Ok(mut program_dir) = std::env::current_exe() {
        program_dir.pop();
        if let Err(e) = std::env::set_current_dir(&program_dir) {
            ferron_core::log_warn!(
                "Failed to change the working directory to {}: {e}",
                program_dir.display()
            );
        }
    }

    let server_result = crate::run(
        params.config_path.clone(),
        params.config_params.clone(),
        params.config_adapter.clone(),
        params.verbose,
        false,
        *module_loaders,
    );

    if let Err(e) = server_result {
        ferron_core::log_error!("Server error: {}", e);
    }

    status.current_state = ServiceState::Stopped;
    status_handle.set_service_status(status)?;

    ferron_core::log_info!("{} service stopped", SERVICE_NAME);

    Ok(())
}

/// Install the service on Windows with optional command-line arguments
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn install_service(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::service::{ServiceAccess, ServiceInfo, ServiceStartType};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager_access = ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE;
    let service_manager = ServiceManager::local_computer(None::<&str>, manager_access)?;

    let exe_path = std::env::current_exe()?;

    // Build launch arguments: always include --service flag plus any user-provided args,
    // to prevent infinite recursion loop.
    let mut launch_arguments: Vec<std::ffi::OsString> = vec!["run".into(), "--service".into()];
    launch_arguments.extend(args.into_iter().map(std::convert::Into::into));

    let service_info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: SERVICE_DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: windows_service::service::ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments,
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };

    let service = service_manager.create_service(&service_info, ServiceAccess::CHANGE_CONFIG)?;

    service.set_description(SERVICE_DESCRIPTION)?;

    println!("Service '{SERVICE_NAME}' installed successfully");
    println!("The service will start with the configured arguments.");
    println!();
    println!("To start the service:");
    println!("  sc start {SERVICE_NAME}");
    println!();
    println!("To view service logs, open Event Viewer and navigate to:");
    println!("  Windows Logs -> Application (look for '{SERVICE_NAME}' source)");

    Ok(())
}

/// Uninstall the service on Windows
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn uninstall_service() -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager_access = ServiceManagerAccess::CONNECT;
    let service_manager = ServiceManager::local_computer(None::<&str>, manager_access)?;

    let service_access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
    let service = service_manager.open_service(SERVICE_NAME, service_access)?;

    // Stop the service if running
    if let Ok(status) = service.query_status() {
        if status.current_state != windows_service::service::ServiceState::Stopped {
            println!("Stopping service...");
            service.stop()?;

            // Wait for service to stop
            let timeout = Duration::from_secs(30);
            let start = std::time::Instant::now();
            while start.elapsed() < timeout {
                std::thread::sleep(Duration::from_secs(1));
                if let Ok(status) = service.query_status() {
                    if status.current_state == windows_service::service::ServiceState::Stopped {
                        break;
                    }
                }
            }
        }
    }

    service.delete()?;

    println!("Service '{SERVICE_NAME}' uninstalled successfully");

    Ok(())
}
