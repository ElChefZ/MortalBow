//! Serviço do Windows: liga o laço (`daemon`) às APIs do sistema.

use crate::daemon::{Daemon, Platform};
use mb_core::store::Dirs;
use mb_core::drivers::ServiceRecord;
use mb_core::fw::FilterSpec;

pub const SERVICE_NAME: &str = "MortalBow";

/// Implementação real, só no Windows.
#[cfg(windows)]
pub struct WinPlatform;

#[cfg(windows)]
impl Platform for WinPlatform {
    fn apply_plan(&mut self, plan: &[FilterSpec]) -> Result<Vec<String>, String> {
        mb_win::wfp::apply(plan).map(|r| r.skipped)
    }
    fn security_events(&mut self, after: u64, ids: &[u32]) -> Result<Vec<String>, String> {
        // 4625 = logon falhou; 5157 = conexão bloqueada; 4688 = processo criado.
        let ids = ids.iter().map(|i| format!("EventID={i}")).collect::<Vec<_>>().join(" or ");
        let q = format!("*[System[({ids}) and EventRecordID>{after}]]");
        mb_win::evlog::query("Security", &q, 500)
    }
    fn device_uses(&mut self) -> Vec<mb_core::privacy::DeviceUse> {
        crate::sys::device_uses()
    }
    fn last_security_record(&mut self) -> u64 {
        mb_win::evlog::last_record_id("Security").unwrap_or(0)
    }
    fn defender_events(&mut self, after: Option<u64>) -> Result<Vec<String>, String> {
        // 1116 = encontrou; 1117 = agiu; 1118/1119 = a ação falhou.
        let since = match after {
            Some(rec) => format!("EventRecordID>{rec}"),
            None => "TimeCreated[timediff(@SystemTime) <= 604800000]".to_string(),
        };
        let q = format!("*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119) and {since}]]");
        mb_win::evlog::query(mb_core::events::DEFENDER_CHANNEL, &q, 200)
    }
    fn last_defender_record(&mut self) -> u64 {
        mb_win::evlog::last_record_id(mb_core::events::DEFENDER_CHANNEL).unwrap_or(0)
    }
    fn driver_services(&mut self) -> Vec<ServiceRecord> {
        crate::sys::read().map(|i| i.services.into_iter().filter(|s| s.is_driver()).collect()).unwrap_or_default()
    }
    fn disable_service(&mut self, name: &str) -> Result<(), String> {
        crate::sys::disable_service(name)
    }
    fn defender_running(&mut self) -> Option<bool> {
        crate::sys::service_running("WinDefend")
    }
    fn dos_map(&mut self) -> Vec<(String, String)> {
        mb_win::util::dos_device_map()
    }
    fn system_root(&self) -> String {
        mb_core::store::system_root()
    }
}

/// Plataforma vazia: roda o laço em primeiro plano em qualquer sistema
/// (vigia de pastas e quarentena funcionam; firewall e eventos não).
#[cfg(not(windows))]
pub struct NullPlatform;

#[cfg(not(windows))]
impl Platform for NullPlatform {
    fn apply_plan(&mut self, _plan: &[FilterSpec]) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
    fn security_events(&mut self, _after: u64, _ids: &[u32]) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
    fn device_uses(&mut self) -> Vec<mb_core::privacy::DeviceUse> {
        Vec::new()
    }
    fn last_security_record(&mut self) -> u64 {
        0
    }
    fn defender_events(&mut self, _after: Option<u64>) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
    fn last_defender_record(&mut self) -> u64 {
        0
    }
    fn driver_services(&mut self) -> Vec<ServiceRecord> {
        Vec::new()
    }
    fn disable_service(&mut self, _name: &str) -> Result<(), String> {
        Err("indisponível".into())
    }
    fn defender_running(&mut self) -> Option<bool> {
        None
    }
    fn dos_map(&mut self) -> Vec<(String, String)> {
        Vec::new()
    }
    fn system_root(&self) -> String {
        mb_core::store::system_root()
    }
}

/// Laço em primeiro plano (desenvolvimento/diagnóstico). Ctrl+C encerra.
pub fn run_foreground() {
    let dirs = Dirs::detect();
    outln!("MortalBow em primeiro plano. Dados: {}", dirs.data.display());
    #[cfg(windows)]
    let mut d = Daemon::new(WinPlatform, dirs);
    #[cfg(not(windows))]
    let mut d = Daemon::new(NullPlatform, dirs);
    loop {
        d.tick();
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;
    use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    define_windows_service!(ffi_service_main, service_main);

    fn service_main(_args: Vec<OsString>) {
        let dirs = Dirs::detect();
        if let Err(e) = run(&dirs) {
            mb_core::store::log_event(&dirs, mb_core::report::Level::High, "svc.erro", "O serviço MortalBow parou com erro", &e.to_string());
        }
    }

    fn status(state: ServiceState, accept: ServiceControlAccept) -> ServiceStatus {
        ServiceStatus { service_type: ServiceType::OWN_PROCESS, current_state: state, controls_accepted: accept, exit_code: ServiceExitCode::Win32(0), checkpoint: 0, wait_hint: Duration::default(), process_id: None }
    }

    fn run(dirs: &Dirs) -> windows_service::Result<()> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        // O aviso "parando" sai de dentro do tratador, que só conhece o
        // identificador do serviço depois do registro.
        let slot: Arc<OnceLock<service_control_handler::ServiceStatusHandle>> = Arc::new(OnceLock::new());
        let slot2 = slot.clone();
        let handle = service_control_handler::register(SERVICE_NAME, move |c| match c {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                flag.store(true, Ordering::SeqCst);
                if let Some(h) = slot2.get() {
                    let mut st = status(ServiceState::StopPending, ServiceControlAccept::empty());
                    st.wait_hint = Duration::from_secs(15);
                    let _ = h.set_service_status(st);
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let _ = slot.set(handle);
        handle.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN))?;
        mb_core::store::log_event(dirs, mb_core::report::Level::Info, "svc.inicio", "Serviço MortalBow iniciado", "");

        let mut d = Daemon::new(WinPlatform, dirs.clone());
        while !stop.load(Ordering::SeqCst) {
            d.tick();
            // Dorme 2 s em fatias, para responder rápido ao pedido de parada.
            for _ in 0..10 {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        mb_core::store::log_event(dirs, mb_core::report::Level::Info, "svc.fim", "Serviço MortalBow parado", "As regras de firewall continuam valendo.");
        handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
        Ok(())
    }

    /// Entrada chamada pelo gerenciador de serviços do Windows.
    pub fn run_as_service() -> Result<(), String> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| format!("não iniciei como serviço: {e}. Este comando é para o Windows chamar; use 'mortalbow install'."))
    }
}

#[cfg(windows)]
pub use win::run_as_service;

#[cfg(not(windows))]
pub fn run_as_service() -> Result<(), String> {
    Err("serviço só existe no Windows; use 'mortalbow service-run --foreground' para testar o laço".to_string())
}
