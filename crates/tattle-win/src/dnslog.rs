// SPDX-License-Identifier: GPL-3.0-only
//! Windows reports which program asked for which name, even when the lookup itself is encrypted.
use crate::clock::awake;
use crate::wide;
use std::io;
use std::mem::size_of;
use std::ptr::null;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tattle_core::dns::{answer_in_event, Answer};
use windows_sys::core::GUID;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_HEADER, EVENT_RECORD, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_FLUSH,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_RAW_TIMESTAMP, PROCESS_TRACE_MODE_REAL_TIME,
    TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};

const SESSION: &str = "TattleDns";
const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
const QUERY_COMPLETED: u16 = 3008;

type Listener = Box<dyn Fn(u32, Answer, Duration) + Send>;

/// Listens until dropped. Needs administrator rights.
pub struct DnsLog { session: Session, reader: Option<JoinHandle<()>> }

impl DnsLog {
    /// `on` gets the number of the asking process, what it learned, and when by [`awake`].
    pub fn start(on: impl Fn(u32, Answer, Duration) + Send + 'static) -> io::Result<Self> {
        let session = Session::start()?;
        let (on, mut name) = (Box::new(Box::new(on) as Listener), wide(SESSION));
        let source = unsafe {
            OpenTraceW(&mut EVENT_TRACE_LOGFILEW {
                LoggerName: name.as_mut_ptr(),
                Anonymous1: EVENT_TRACE_LOGFILEW_0 { ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP },
                Anonymous2: EVENT_TRACE_LOGFILEW_1 { EventRecordCallback: Some(received) },
                Context: (&raw const *on).cast_mut().cast(),
                ..std::mem::zeroed()
            })
        };
        if source.Value == u64::MAX { return Err(io::Error::last_os_error()); }
        let source = source.Value;
        let reader = thread::spawn(move || {
            let source = PROCESSTRACE_HANDLE { Value: source };
            unsafe {
                ProcessTrace(&source, 1, null(), null()); // returns when the session ends
                CloseTrace(source);
            }
            drop(on);
        });
        let log = Self { session, reader: Some(reader) };
        let code = unsafe {
            EnableTraceEx2(log.session.handle(), &DNS_CLIENT, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION as u8, 0, 0, 0, null())
        };
        if code == 0 { Ok(log) } else { Err(io::Error::from_raw_os_error(code as i32)) }
    }

    /// Hands over waiting events now instead of within a second.
    pub fn flush(&self) { control(self.session.handle(), EVENT_TRACE_CONTROL_FLUSH); }
}

impl Drop for DnsLog {
    fn drop(&mut self) {
        control(self.session.handle(), EVENT_TRACE_CONTROL_STOP);
        if let Some(reader) = self.reader.take() { let _ = reader.join(); }
    }
}

/// Ends with its owner, because Windows would keep it running.
struct Session(u64);

impl Session {
    fn start() -> io::Result<Self> {
        // One may be left over from a crash.
        control(CONTROLTRACE_HANDLE { Value: 0 }, EVENT_TRACE_CONTROL_STOP);
        let (mut handle, mut p) = (CONTROLTRACE_HANDLE { Value: 0 }, Properties::new());
        match unsafe { StartTraceW(&mut handle, wide(SESSION).as_ptr(), &mut p.all) } {
            0 => Ok(Self(handle.Value)),
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    fn handle(&self) -> CONTROLTRACE_HANDLE { CONTROLTRACE_HANDLE { Value: self.0 } }
}

impl Drop for Session {
    fn drop(&mut self) { control(self.handle(), EVENT_TRACE_CONTROL_STOP); } // a second time does no harm
}

/// Windows writes the names behind the fixed part.
#[repr(C)]
struct Properties { all: EVENT_TRACE_PROPERTIES, names: [u16; 2048] }

impl Properties {
    fn new() -> Self {
        let mut p: Self = unsafe { std::mem::zeroed() };
        p.all.Wnode.BufferSize = size_of::<Self>() as u32;
        p.all.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.all.Wnode.ClientContext = 1; // exact clock
        p.all.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p.all.FlushTimer = 1;
        p.all.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        p.all.LogFileNameOffset = p.all.LoggerNameOffset + 2048;
        p
    }
}

/// A handle of 0 means the session with our name.
fn control(handle: CONTROLTRACE_HANDLE, what: EVENT_TRACE_CONTROL) {
    let (name, by_name) = (wide(SESSION), handle.Value == 0);
    unsafe { ControlTraceW(handle, if by_name { name.as_ptr() } else { null() }, &mut Properties::new().all, what) };
}

unsafe extern "system" fn received(event: *mut EVENT_RECORD) {
    let e = &*event;
    let data: &[u8] = if e.UserData.is_null() { &[] } else { std::slice::from_raw_parts(e.UserData.cast(), e.UserDataLength as usize) };
    if let Some((pid, answer)) = lookup(&e.EventHeader, data) { (*e.UserContext.cast::<Listener>())(pid, answer, time_of(e.EventHeader.TimeStamp)); }
}

/// `ticks` is the exact clock the session uses.
fn time_of(ticks: i64) -> Duration {
    let (mut now, mut per_second) = (0, 0);
    unsafe { (QueryPerformanceCounter(&mut now), QueryPerformanceFrequency(&mut per_second)) };
    awake().saturating_sub(Duration::from_secs_f64((now - ticks).max(0) as f64 / per_second.max(1) as f64))
}

fn lookup(h: &EVENT_HEADER, data: &[u8]) -> Option<(u32, Answer)> {
    let id = |g: &GUID| (g.data1, g.data2, g.data3, g.data4);
    let d = &h.EventDescriptor;
    if id(&h.ProviderId) != id(&DNS_CLIENT) || d.Id != QUERY_COMPLETED || d.Version != 0 { return None; }
    Some((h.ProcessId, answer_in_event(data)?))
}

/// Makes programs ask again, so that names become known that were looked up before we started.
pub fn clear_dns_cache() -> bool { unsafe { DnsFlushResolverCache() != 0 } }

#[link(name = "dnsapi", kind = "raw-dylib")]
extern "system" { fn DnsFlushResolverCache() -> i32; }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_keep_the_time_they_happened() {
        let (mut ticks, before) = (0, awake());
        unsafe { QueryPerformanceCounter(&mut ticks) };
        let after = awake();
        thread::sleep(Duration::from_millis(50));
        let at = time_of(ticks);
        let near = Duration::from_micros(200);
        assert!(at + near >= before && at <= after + near, "{before:?} {at:?} {after:?}");
    }

    fn header(provider: GUID, id: u16, version: u8) -> EVENT_HEADER {
        let mut h: EVENT_HEADER = unsafe { std::mem::zeroed() };
        h.ProviderId = provider;
        h.ProcessId = 77;
        h.EventDescriptor.Id = id;
        h.EventDescriptor.Version = version;
        h
    }

    fn data() -> Vec<u8> {
        let wide = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        [wide("example.com"), vec![0; 16], wide("192.0.2.1;")].concat()
    }

    #[test]
    fn takes_only_event_3008() {
        let (pid, a) = lookup(&header(DNS_CLIENT, 3008, 0), &data()).unwrap();
        assert_eq!((pid, a.name.as_str(), a.addresses), (77, "example.com", vec!["192.0.2.1".parse().unwrap()]));
        assert!(lookup(&header(DNS_CLIENT, 3020, 0), &data()).is_none());
        assert!(lookup(&header(GUID::from_u128(1), 3008, 0), &data()).is_none());
        assert!(lookup(&header(DNS_CLIENT, 3008, 1), &data()).is_none(), "a layout we do not know");
        assert!(lookup(&header(DNS_CLIENT, 3008, 0), &[]).is_none());
    }

    /// An administrator gets a session, everyone else an error.
    #[test]
    fn refused_session_is_an_error_not_a_crash() {
        if let Err(e) = DnsLog::start(|_, _, _| {}) { assert_eq!(e.raw_os_error(), Some(5), "{e}"); }
    }

    #[test]
    #[ignore = "changes the running Windows"]
    fn clears_the_dns_cache() { assert!(clear_dns_cache()); }
}
