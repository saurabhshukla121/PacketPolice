// SPDX-License-Identifier: GPL-3.0-only
//! What both services say to the Windows service manager.
use std::time::Duration;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{register, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::Result;

pub struct Host(ServiceStatusHandle);

impl Host {
    /// `on_stop` runs when the service is stopped and, earlier than usual, when Windows shuts down.
    pub fn register(name: &str, on_stop: impl Fn() + Send + 'static) -> Result<Self> {
        register(name, move |control| match control {
            ServiceControl::Stop | ServiceControl::Preshutdown => {
                on_stop();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })
        .map(Self)
    }

    pub fn starting(&self) -> Result<()> { self.report(ServiceState::StartPending, ServiceControlAccept::empty(), 30, 0) }
    pub fn running(&self) -> Result<()> {
        self.report(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::PRESHUTDOWN, 0, 0)
    }
    pub fn stopping(&self) -> Result<()> { self.report(ServiceState::StopPending, ServiceControlAccept::empty(), 15, 0) }
    /// Windows does not restart a service that says it stopped, whatever the code.
    pub fn stopped(&self, code: u32) -> Result<()> {
        self.report(ServiceState::Stopped, ServiceControlAccept::empty(), 0, code)
    }

    fn report(&self, state: ServiceState, accept: ServiceControlAccept, wait_s: u64, code: u32) -> Result<()> {
        self.0.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: if code == 0 { ServiceExitCode::Win32(0) } else { ServiceExitCode::ServiceSpecific(code) },
            checkpoint: 0,
            wait_hint: Duration::from_secs(wait_s),
            process_id: None,
        })
    }
}
