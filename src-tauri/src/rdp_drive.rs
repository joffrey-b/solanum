//! A shared folder (schema 10's `rdp_drive` and `rdp_drive_writable`): a
//! folder of this computer the server sees as a drive. Not on Android, which
//! has only the empty channel (`no_device`).
//!
//! - **Which folder.** Saved per server, checked again at every connect for
//!   this computer (`checked_root`): an existing folder, not the filesystem
//!   root, not the home folder or one holding it, nothing the local write
//!   policy refuses (`~/.ssh`, system and start-up folders), and no folder
//!   that holds one (`~/.config`; `Documents`, `AppData` on Windows):
//!   `local_path::share_root_problem`, even for a read-only share, as a
//!   read-only `~/.ssh` still gives keys away. Not Solanum's own data folder
//!   either.
//! - **Inside it.** IronRDP's native backends resolve every server path one
//!   component at a time under the folder and refuse links, junctions and
//!   other mounts (`openat2` with `RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV` on
//!   Linux, `OBJ_DONT_REPARSE` on Windows), so no spelling leads outside.
//! - **Read-only** (the default, owner decision 2026-11-19). IronRDP's Windows
//!   backend has a read-only mode, its Linux and macOS one does not: every
//!   backend is wrapped in `ReadOnly`, which answers anything that would
//!   change the folder itself ("the media is write protected", as Windows says
//!   of a locked USB stick) and takes the write access out of what it lets
//!   through.

use std::path::{Path, PathBuf};

use ironrdp_pdu::PduResult;
use ironrdp_rdpdr::backend::RdpdrBackend;
use ironrdp_rdpdr::pdu::efs::{
    AnyIoCtlCode, ClientDriveLockControlResponse, ClientDriveSetInformationResponse, ClientDriveSetSecurityResponse, CreateDisposition, CreateOptions,
    DecodedDeviceControlRequest, DesiredAccess, DeviceControlRequest, DeviceControlResponse, DeviceCreateResponse,
    DeviceIoRequest, DeviceIoResponse, DeviceWriteResponse, Information, NtStatus, PrinterIoRequest,
    ServerDeviceAnnounceResponse, ServerDriveIoRequest,
};
use ironrdp_rdpdr::pdu::esc::{ScardCall, ScardIoCtlCode};
use ironrdp_rdpdr::pdu::esp::PortIoRequest;
use ironrdp_rdpdr::pdu::RdpdrPdu;
use ironrdp_rdpdr::Rdpdr;
use ironrdp_svc::SvcMessage;

/// The shared folder's device id (any nonzero one: there is one drive).
pub(crate) const DEVICE_ID: u32 = 1;

/// The longest drive name shown to the server.
const MAX_NAME: usize = 32;

/// What the server calls the drive (`\\tsclient\<name>`): the folder's own
/// name when it is plain (letters, digits, space, `-`, `_`, `.`), a space
/// written `_` (as Solanum's patched copy of IronRDP sent it in 1.1.1, so a
/// share keeps its name; IronRDP keeps a space), else "Solanum". IronRDP
/// writes it as single bytes and a NUL, as Windows reads it, and replaces
/// `< > " / \ |`, NUL and a colon that is not last: none of which this
/// gives.
pub(crate) fn drive_name(root: &Path) -> String {
    let name = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let plain = !name.is_empty()
        && name.chars().count() <= MAX_NAME
        && !name.starts_with('.')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'));
    if plain { name.replace(' ', "_") } else { "Solanum".into() }
}

/// The folder to share, canonical, or why it may not be shared from this
/// computer. `data_dir` is Solanum's own data folder (the profiles).
pub(crate) fn checked_root(path: &str, data_dir: Option<&Path>) -> Result<PathBuf, String> {
    checked_root_for(path, data_dir, crate::local_path::share_root_problem)
}

/// `checked_root` with the folder rule given (tests: another home folder,
/// another system's rules).
fn checked_root_for(path: &str, data_dir: Option<&Path>, root_problem: impl Fn(&Path) -> Option<String>) -> Result<PathBuf, String> {
    let shown = crate::open_guard::visible_text(path);
    if let Some(problem) = crate::rdp::saved_drive_problem(path) {
        return Err(problem);
    }
    let given = Path::new(path);
    crate::local_path::check_way(given).map_err(|why| format!("The shared folder cannot be shared. {}", crate::open_guard::visible_text(&why)))?;
    if let Some(problem) = root_problem(given) {
        return Err(format!("The shared folder {shown} cannot be shared: {}.", problem.trim_end_matches('.')));
    }
    let root = given.canonicalize().map_err(|e| format!("The shared folder {shown} cannot be used here ({e})."))?;
    if let Some(data) = data_dir.and_then(|d| d.canonicalize().ok()) {
        if data.starts_with(&root) || root.starts_with(&data) {
            return Err(format!("The shared folder {shown} holds Solanum's own data: choose another one."));
        }
    }
    Ok(root)
}

/// The shared folder as IronRDP's Windows backend takes it: `C:\dir`.
/// `checked_root` canonicalizes, which on Windows gives `\\?\C:\dir`, and the
/// backend refuses that form, device paths and network paths ("must be an
/// absolute path on a logical volume"). A folder on a network drive (`\\?\UNC\`)
/// cannot be shared through it at all.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_backend_root(root: &Path) -> Result<PathBuf, String> {
    let text = root.to_string_lossy();
    if !text.starts_with(r"\\?\") {
        return Ok(root.to_path_buf());
    }
    if text.starts_with(r"\\?\UNC\") {
        return Err("A folder on a network drive cannot be shared: choose one on a drive of this computer.".into());
    }
    match crate::open_guard::simplify_verbatim(&text) {
        Some(short) => Ok(PathBuf::from(short)),
        None => Err("The shared folder's path is too long, or holds a name Windows reads another way: choose another folder.".into()),
    }
}

/// IronRDP's native backend for `root` and the drive it announces.
#[cfg(not(target_os = "android"))]
pub(crate) fn native_backend(root: &Path, writable: bool) -> Result<(Box<dyn RdpdrBackend>, Vec<(u32, String)>), String> {
    use ironrdp_rdpdr::backend::RdpdrBackendFactory as _;
    let name = drive_name(root);
    let failed = |e: &dyn std::fmt::Display| format!("The shared folder could not be prepared ({e}).");
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let factory = {
        let _ = writable;
        ironrdp_rdpdr_native::backend::NixRdpdrBackendFactory::new(root.to_string_lossy().into_owned()).with_drive(DEVICE_ID, name)
    };
    #[cfg(windows)]
    let factory = {
        let root = windows_backend_root(root)?;
        let drive = ironrdp_rdpdr_native::RedirectedDrive::new(DEVICE_ID, name, root, !writable).map_err(|e| failed(&e))?;
        ironrdp_rdpdr_native::WindowsRdpdrBackendFactory::new(drive)
    };
    let (backend, drives) = factory.build_rdpdr_backend().map_err(|e| failed(&e))?.into_parts();
    Ok((backend, drives.into_iter().map(|d| d.into_parts()).collect()))
}

/// The drive channel for a session: the native backend behind `Shared`,
/// which refuses every change unless the server may write, and says in the
/// session's log whether the server took the folder.
#[cfg(not(target_os = "android"))]
pub(crate) fn channel(root: &Path, writable: bool, sink: crate::rdp::Sink) -> Result<Rdpdr, String> {
    let (backend, drives) = native_backend(root, writable)?;
    let name = drives.first().map(|(_, n)| n.clone()).unwrap_or_default();
    let backend = Box::new(Shared { inner: backend, read_only: !writable, name, sink: Some(sink) });
    // What the server shows as the drive's computer: not this computer's name.
    Ok(Rdpdr::new(backend, "solanum".into()).with_drives(Some(drives)))
}

/// The device redirection channel with no device in it. Windows sends a
/// session's sound only to a client that has this channel (just as it takes
/// a shared folder only from one with the sound channel). It announces
/// nothing, and IronRDP ignores requests for a device it did not announce,
/// so they never reach the backend. Wrapped in `Shared` for its bound on
/// what the server sends (`MAX_FILESYSTEM_MESSAGE`), which IronRDP applies
/// with no device too.
pub(crate) fn no_device() -> Rdpdr {
    let backend = Shared { inner: Box::new(ironrdp_rdpdr::NoopRdpdrBackend), read_only: true, name: String::new(), sink: None };
    Rdpdr::new(Box::new(backend), "solanum".into())
}

/// The largest device redirection message IronRDP gathers for the server
/// (`RdpdrBackend::max_filesystem_message_size`): past it the channel fails,
/// and with it the session. IronRDP's Windows backend reads and writes at
/// most 1 MiB a request, its Linux and macOS one reads at most that; the live
/// writable test copies a file of three times this through the share.
pub(crate) const MAX_FILESYSTEM_MESSAGE: usize = 8 * 1024 * 1024;

/// What a read-only share refuses itself.
const WRITE_PROTECTED: NtStatus = NtStatus::MEDIA_WRITE_PROTECTED;

/// The access a read-only share never grants.
fn write_access() -> DesiredAccess {
    DesiredAccess::FILE_WRITE_DATA_OR_FILE_ADD_FILE
        | DesiredAccess::FILE_APPEND_DATA_OR_FILE_ADD_SUBDIRECTORY
        | DesiredAccess::FILE_WRITE_EA
        | DesiredAccess::FILE_DELETE_CHILD
        | DesiredAccess::FILE_WRITE_ATTRIBUTES
        | DesiredAccess::DELETE
        | DesiredAccess::WRITE_DAC
        | DesiredAccess::WRITE_OWNER
        | DesiredAccess::ACCESS_SYSTEM_SECURITY
        | DesiredAccess::GENERIC_WRITE
        | DesiredAccess::GENERIC_ALL
        | DesiredAccess::MAXIMUM_ALLOWED
}

/// A read-only share's verdict on a request: passed on (its write access
/// taken out), or answered here.
pub(crate) enum Screened {
    Pass(ServerDriveIoRequest),
    Answer(Vec<SvcMessage>),
}

fn refuse_create(header: DeviceIoRequest) -> Screened {
    Screened::Answer(vec![SvcMessage::from(RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
        device_io_reply: DeviceIoResponse::new(header, WRITE_PROTECTED),
        file_id: 0,
        information: Information::FILE_SUPERSEDED,
    }))])
}

fn refuse_control(header: DeviceIoRequest) -> Vec<SvcMessage> {
    vec![SvcMessage::from(RdpdrPdu::DeviceControlResponse(DeviceControlResponse {
        device_io_reply: DeviceIoResponse::new(header, NtStatus::NOT_SUPPORTED),
        output_buffer: None,
    }))]
}

/// What a read-only share does with `req`.
pub(crate) fn screen(req: ServerDriveIoRequest) -> PduResult<Screened> {
    use ServerDriveIoRequest as R;
    Ok(match req {
        R::ServerCreateDriveRequest(mut create) => {
            let creates = [CreateDisposition::FILE_SUPERSEDE, CreateDisposition::FILE_CREATE, CreateDisposition::FILE_OVERWRITE, CreateDisposition::FILE_OVERWRITE_IF]
                .contains(&create.create_disposition);
            if creates || create.create_options.contains(CreateOptions::FILE_DELETE_ON_CLOSE) {
                return Ok(refuse_create(create.device_io_request));
            }
            // Open an existing file only: a missing one is not made.
            if create.create_disposition == CreateDisposition::FILE_OPEN_IF {
                create.create_disposition = CreateDisposition::FILE_OPEN;
            }
            let asked = create.desired_access.bits();
            let mut granted = asked & !write_access().bits();
            if asked & (DesiredAccess::GENERIC_ALL | DesiredAccess::MAXIMUM_ALLOWED).bits() != 0 {
                granted |= DesiredAccess::GENERIC_READ.bits();
            }
            // Opened only to change or delete it.
            if granted == 0 && asked != 0 {
                return Ok(refuse_create(create.device_io_request));
            }
            create.desired_access = DesiredAccess::from_bits_retain(granted);
            Screened::Pass(R::ServerCreateDriveRequest(create))
        }
        R::DeviceWriteRequest(write) => Screened::Answer(vec![SvcMessage::from(RdpdrPdu::DeviceWriteResponse(DeviceWriteResponse {
            device_io_reply: DeviceIoResponse::new(write.device_io_request, WRITE_PROTECTED),
            length: 0,
        }))]),
        // Renames, deletions, sizes, times, attributes.
        R::ServerDriveSetInformationRequest(set) => Screened::Answer(vec![SvcMessage::from(RdpdrPdu::ClientDriveSetInformationResponse(
            ClientDriveSetInformationResponse::new(&set, WRITE_PROTECTED).map_err(|e| ironrdp_pdu::pdu_other_err!("set information", source: e))?,
        ))]),
        R::ServerDriveSetSecurityRequest(set) => Screened::Answer(vec![SvcMessage::from(RdpdrPdu::ClientDriveSetSecurityResponse(
            ClientDriveSetSecurityResponse::new(&set, WRITE_PROTECTED).map_err(|e| ironrdp_pdu::pdu_other_err!("set security", source: e))?,
        ))]),
        // File system controls can change a file (sparse, reparse points,
        // compression): none on a read-only share.
        R::DeviceControlRequest(control) => Screened::Answer(refuse_control(control.header)),
        // A byte-range lock changes nothing, but IronRDP's Windows backend
        // takes a real one, which keeps programs on this computer from
        // writing that file until the session ends: granted here, none
        // taken. The server cannot write anyway (D-018).
        R::ServerDriveLockControlRequest(lock) => Screened::Answer(vec![SvcMessage::from(RdpdrPdu::ClientDriveLockControlResponse(ClientDriveLockControlResponse {
            device_io_reply: DeviceIoResponse::new(lock.device_io_request, NtStatus::SUCCESS),
        }))]),
        // What only reads, closes or flushes, passed on as it came. Every
        // variant is named: one IronRDP adds then fails to compile here
        // instead of slipping past a read-only share.
        pass @ (R::ServerDriveQueryInformationRequest(_)
        | R::DeviceCloseRequest(_)
        | R::ServerDriveQueryDirectoryRequest(_)
        | R::ServerDriveNotifyChangeDirectoryRequest(_)
        | R::ServerDriveQueryVolumeInformationRequest(_)
        | R::DeviceReadRequest(_)
        | R::DeviceFlushBuffersRequest(_)
        | R::ServerDriveQuerySecurityRequest(_)) => Screened::Pass(pass),
    })
}

/// IronRDP's backend as a session shares it: read-only unless the server may
/// write (see the module's notes), its acceptance said in the session's log.
pub(crate) struct Shared {
    inner: Box<dyn RdpdrBackend>,
    read_only: bool,
    name: String,
    sink: Option<crate::rdp::Sink>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").field("inner", &self.inner).field("read_only", &self.read_only).finish()
    }
}

ironrdp_core::impl_as_any!(Shared);

impl RdpdrBackend for Shared {
    /// Solanum's bound, or the backend's own if it is smaller.
    fn max_filesystem_message_size(&self) -> Option<usize> {
        Some(self.inner.max_filesystem_message_size().map_or(MAX_FILESYSTEM_MESSAGE, |own| own.min(MAX_FILESYSTEM_MESSAGE)))
    }

    fn supports_drive_security(&self) -> bool {
        self.inner.supports_drive_security()
    }

    fn reset(&mut self) -> PduResult<()> {
        self.inner.reset()
    }

    fn restore_drive(&mut self, device_id: u32) -> PduResult<()> {
        self.inner.restore_drive(device_id)
    }

    fn add_drive(&mut self, device_id: u32) -> PduResult<()> {
        self.inner.add_drive(device_id)
    }

    fn remove_drive(&mut self, device_id: u32) -> PduResult<Vec<SvcMessage>> {
        self.inner.remove_drive(device_id)
    }

    fn handle_server_device_announce_response(&mut self, pdu: ServerDeviceAnnounceResponse) -> PduResult<()> {
        if let Some(sink) = &self.sink {
            use crate::rdp::wire;
            let shown = crate::open_guard::visible_text(&self.name);
            sink(if pdu.result_code == NtStatus::SUCCESS {
                wire::text(wire::LOG, wire::LOG_INFO, &format!("Shared folder: \"{shown}\" ({}).", if self.read_only { "read-only" } else { "the server may change it" }))
            } else {
                wire::text(wire::LOG, wire::LOG_WARN, &format!("The server refused the shared folder ({:?}).", pdu.result_code))
            });
        }
        self.inner.handle_server_device_announce_response(pdu)
    }

    fn handle_scard_call(&mut self, req: DeviceControlRequest<ScardIoCtlCode>, call: ScardCall) -> PduResult<Vec<SvcMessage>> {
        self.inner.handle_scard_call(req, call)
    }

    fn handle_drive_io_request(&mut self, req: ServerDriveIoRequest) -> PduResult<Vec<SvcMessage>> {
        if !self.read_only {
            return self.inner.handle_drive_io_request(req);
        }
        match screen(req)? {
            Screened::Pass(req) => self.inner.handle_drive_io_request(req),
            Screened::Answer(messages) => Ok(messages),
        }
    }

    fn handle_drive_device_control(&mut self, req: DecodedDeviceControlRequest<AnyIoCtlCode>) -> PduResult<Vec<SvcMessage>> {
        if !self.read_only {
            return self.inner.handle_drive_device_control(req);
        }
        Ok(refuse_control(req.request.header))
    }

    fn poll_deferred_messages(&mut self) -> PduResult<Vec<SvcMessage>> {
        self.inner.poll_deferred_messages()
    }

    fn handle_user_logged_on(&mut self, rdpdr: &mut Rdpdr) -> PduResult<Vec<SvcMessage>> {
        self.inner.handle_user_logged_on(rdpdr)
    }

    fn handle_printer_io_request(&mut self, req: PrinterIoRequest) -> PduResult<Vec<SvcMessage>> {
        self.inner.handle_printer_io_request(req)
    }

    fn handle_port_io_request(&mut self, req: PortIoRequest) -> PduResult<Vec<SvcMessage>> {
        self.inner.handle_port_io_request(req)
    }

    fn reject_printer_write(&mut self, req: DeviceIoRequest) -> PduResult<Vec<SvcMessage>> {
        self.inner.reject_printer_write(req)
    }

    fn handle_printer_using_xps(&mut self, device_id: u32) -> PduResult<()> {
        self.inner.handle_printer_using_xps(device_id)
    }

    fn prints_xps(&self) -> bool {
        self.inner.prints_xps()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_rdpdr::pdu::efs::{
        DeviceCreateRequest, DeviceReadRequest, DeviceWriteRequest, FileAttributes, MajorFunction, SharedAccess,
    };

    fn header(major: MajorFunction, file_id: u32) -> DeviceIoRequest {
        DeviceIoRequest { device_id: DEVICE_ID, file_id, completion_id: 7, major_function: major, minor_function: 0.into() }
    }

    fn create(path: &str, access: DesiredAccess, disposition: CreateDisposition, options: CreateOptions) -> ServerDriveIoRequest {
        ServerDriveIoRequest::ServerCreateDriveRequest(DeviceCreateRequest {
            device_io_request: header(MajorFunction::Create, 0),
            desired_access: access,
            allocation_size: 0,
            file_attributes: FileAttributes::empty(),
            shared_access: SharedAccess::FILE_SHARE_READ,
            create_disposition: disposition,
            create_options: options,
            path: path.into(),
        })
    }

    /// The status of a reply (after the RDPDR header, device id and
    /// completion id).
    fn status(messages: &[SvcMessage]) -> u32 {
        let bytes = messages[0].encode_unframed_pdu().unwrap();
        u32::from_le_bytes(bytes[12..16].try_into().unwrap())
    }

    fn passed(req: ServerDriveIoRequest) -> ServerDriveIoRequest {
        match screen(req).unwrap() {
            Screened::Pass(r) => r,
            Screened::Answer(_) => panic!("refused"),
        }
    }

    fn refused(req: ServerDriveIoRequest) -> u32 {
        match screen(req).unwrap() {
            Screened::Answer(m) => status(&m),
            Screened::Pass(_) => panic!("passed"),
        }
    }

    const PROTECTED: u32 = 0xC000_00A2;

    /// Nothing that makes, replaces or deletes a file gets through a
    /// read-only share; reading does, with the write access taken out.
    #[test]
    fn a_read_only_share_refuses_every_change() {
        let none = CreateOptions::empty;
        for d in [CreateDisposition::FILE_CREATE, CreateDisposition::FILE_SUPERSEDE, CreateDisposition::FILE_OVERWRITE, CreateDisposition::FILE_OVERWRITE_IF] {
            assert_eq!(refused(create("new.txt", DesiredAccess::GENERIC_READ, d, none())), PROTECTED);
        }
        assert_eq!(refused(create("a.txt", DesiredAccess::GENERIC_READ, CreateDisposition::FILE_OPEN, CreateOptions::FILE_DELETE_ON_CLOSE)), PROTECTED);
        assert_eq!(refused(create("a.txt", DesiredAccess::DELETE, CreateDisposition::FILE_OPEN, none())), PROTECTED, "opened only to delete it");
        assert_eq!(refused(create("a.txt", DesiredAccess::FILE_WRITE_ATTRIBUTES, CreateDisposition::FILE_OPEN, none())), PROTECTED);

        let ServerDriveIoRequest::ServerCreateDriveRequest(c) =
            passed(create("a.txt", DesiredAccess::GENERIC_READ | DesiredAccess::GENERIC_WRITE | DesiredAccess::DELETE, CreateDisposition::FILE_OPEN_IF, none()))
        else {
            unreachable!()
        };
        assert_eq!(c.desired_access, DesiredAccess::GENERIC_READ);
        assert_eq!(c.create_disposition, CreateDisposition::FILE_OPEN, "a missing file is not made");
        let ServerDriveIoRequest::ServerCreateDriveRequest(c) = passed(create("a.txt", DesiredAccess::MAXIMUM_ALLOWED, CreateDisposition::FILE_OPEN, none())) else {
            unreachable!()
        };
        assert_eq!(c.desired_access, DesiredAccess::GENERIC_READ);

        let write = ServerDriveIoRequest::DeviceWriteRequest(DeviceWriteRequest { device_io_request: header(MajorFunction::Write, 1), offset: 0, write_data: vec![1, 2] });
        assert_eq!(refused(write), PROTECTED);
        let read = ServerDriveIoRequest::DeviceReadRequest(DeviceReadRequest { device_io_request: header(MajorFunction::Read, 1), length: 4, offset: 0 });
        assert!(matches!(passed(read), ServerDriveIoRequest::DeviceReadRequest(_)));
    }

    /// D-018: a lock on a read-only share is granted here, and the backend
    /// takes none (on Windows its lock would keep programs on this computer
    /// from writing that file until the session ends).
    #[test]
    fn a_read_only_share_takes_no_lock() {
        use ironrdp_rdpdr::pdu::efs::{LockOperation, RdpLockInfo, ServerDriveLockControlRequest};
        for operation in [LockOperation::Exclusive, LockOperation::Shared, LockOperation::Unlock] {
            let lock = ServerDriveIoRequest::ServerDriveLockControlRequest(ServerDriveLockControlRequest {
                device_io_request: header(MajorFunction::LockControl, 1),
                operation,
                wait: true,
                locks: vec![RdpLockInfo { length: 10, offset: 0 }],
            });
            assert_eq!(refused(lock), 0, "{operation:?}: answered here, granted");
        }
    }

    /// Through IronRDP's own backend on a real folder: a file is read, and
    /// a write, a new file and a deletion change nothing.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_real_backend_behind_it_only_reads() {
        let dir = std::env::temp_dir().join(format!("solanum-drive-test-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"hello").unwrap();
        let (backend, drives) = native_backend(&dir, false).unwrap();
        assert_eq!(drives, vec![(DEVICE_ID, drive_name(&dir))]);
        let mut share = Shared { inner: backend, read_only: true, name: drive_name(&dir), sink: None };

        let opened = share
            .handle_drive_io_request(create("a.txt", DesiredAccess::GENERIC_READ | DesiredAccess::GENERIC_WRITE, CreateDisposition::FILE_OPEN, CreateOptions::empty()))
            .unwrap();
        assert_eq!(status(&opened), 0, "opened for reading");
        let file_id = u32::from_le_bytes(opened[0].encode_unframed_pdu().unwrap()[16..20].try_into().unwrap());
        let read = share
            .handle_drive_io_request(ServerDriveIoRequest::DeviceReadRequest(DeviceReadRequest { device_io_request: header(MajorFunction::Read, file_id), length: 5, offset: 0 }))
            .unwrap();
        assert_eq!(status(&read), 0);
        assert!(read[0].encode_unframed_pdu().unwrap().ends_with(b"hello"));

        let written = share
            .handle_drive_io_request(ServerDriveIoRequest::DeviceWriteRequest(DeviceWriteRequest {
                device_io_request: header(MajorFunction::Write, file_id),
                offset: 0,
                write_data: b"HACKED".to_vec(),
            }))
            .unwrap();
        assert_eq!(status(&written), PROTECTED);
        let made = share
            .handle_drive_io_request(create("new.txt", DesiredAccess::GENERIC_WRITE, CreateDisposition::FILE_CREATE, CreateOptions::empty()))
            .unwrap();
        assert_eq!(status(&made), PROTECTED);
        let deleted = share
            .handle_drive_io_request(create("a.txt", DesiredAccess::GENERIC_READ, CreateDisposition::FILE_OPEN, CreateOptions::FILE_DELETE_ON_CLOSE))
            .unwrap();
        assert_eq!(status(&deleted), PROTECTED);

        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"hello");
        assert!(!dir.join("new.txt").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// IronRDP's Windows backend gets `C:\dir`, never the `\\?\C:\dir` that
    /// canonicalizing gives (1.1.0 on Windows: "redirected drive root must be
    /// an absolute path on a logical volume"); a network drive is refused
    /// with a sentence.
    #[test]
    fn windows_gets_the_shared_folder_as_a_drive_path() {
        let root = |p: &str| windows_backend_root(Path::new(p));
        assert_eq!(root(r"\\?\C:\Users\someone\Downloads").unwrap(), PathBuf::from(r"C:\Users\someone\Downloads"));
        assert_eq!(root(r"\\?\D:\").unwrap(), PathBuf::from(r"D:\"));
        assert_eq!(root(r"E:\data").unwrap(), PathBuf::from(r"E:\data"), "already short");
        assert_eq!(root("/home/someone/share").unwrap(), PathBuf::from("/home/someone/share"), "other systems: unchanged");
        assert!(root(r"\\?\UNC\nas\share\docs").unwrap_err().contains("network drive"));
        let long = format!(r"\\?\C:\{}", "folder\\".repeat(40));
        assert!(root(&long).unwrap_err().contains("too long"));
        assert!(root(r"\\?\C:\data\trailing.").is_err(), "a name Windows reads another way");
    }

    /// On Windows, a folder goes through `checked_root` (canonical: the long
    /// form) to IronRDP's real Windows backend, which takes it.
    #[cfg(windows)]
    #[test]
    fn a_folder_is_shared_through_the_windows_backend() {
        let dir = std::env::temp_dir().join(format!("solanum-drive-win-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = checked_root_for(dir.to_str().unwrap(), None, |_| None).unwrap();
        assert!(root.to_string_lossy().starts_with(r"\\?\"), "canonicalize gives the long form: {root:?}");
        for writable in [false, true] {
            let (_backend, drives) = native_backend(&root, writable).expect("IronRDP's Windows backend takes the folder");
            assert_eq!(drives, vec![(DEVICE_ID, drive_name(&dir))]);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_drive_is_named_after_a_plain_folder_name() {
        assert_eq!(drive_name(Path::new("/home/alice/Projects")), "Projects");
        assert_eq!(drive_name(Path::new("/srv/my share_2.0")), "my_share_2.0");
        for odd in ["/srv/.hidden", "/srv/naïve", "/srv/a\u{202e}b", "/", "/srv/a-very-long-name-that-goes-on-and-on-for-ever"] {
            assert_eq!(drive_name(Path::new(odd)), "Solanum", "{odd}");
        }
    }

    /// Windows lists a shared folder under the name in its announce's
    /// `DeviceData`, which it reads as single bytes up to the first NUL.
    /// IronRDP 0.9.0 wrote it as UTF-16, so Windows showed the first letter
    /// (`\\tsclient\s`, which a patched copy fixed until 0.9.1 did the same);
    /// IronRDP now writes the name's bytes and a NUL, replacing `< > " / \ |`,
    /// NUL and a colon that is not last. `drive_name` gives only names that
    /// filter leaves as they are.
    #[test]
    fn the_drive_is_announced_under_its_whole_name() {
        fn announced(name: String) -> Vec<u8> {
            let announce = no_device().add_drive(DEVICE_ID, name);
            let mut buf = vec![0u8; 256];
            let mut cursor = ironrdp_core::WriteCursor::new(&mut buf);
            announce.encode(&mut cursor).unwrap();
            let written = cursor.pos();
            // DeviceCount, then DeviceType, DeviceId, PreferredDosName (8
            // bytes), DeviceDataLength and DeviceData.
            let at = |i: usize| u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
            assert_eq!((at(0), at(8)), (1, DEVICE_ID));
            let length = at(20) as usize;
            assert_eq!(written, 24 + length);
            buf[24..24 + length].to_vec()
        }
        assert_eq!(announced(drive_name(Path::new("/srv/my share_2.0"))), b"my_share_2.0\0", "the whole name, single bytes, one NUL");
        // What IronRDP's filter would change never reaches it.
        for odd in ["/srv/a:b", "/srv/a<b", "/srv/a>b", "/srv/a\"b", "/srv/a|b", "/srv/caf\u{e9}"] {
            assert_eq!(drive_name(Path::new(odd)), "Solanum", "{odd}");
        }
    }

    /// Only a folder this computer may share: not the filesystem root, not
    /// the home folder or one holding it, not Solanum's data, and one that
    /// exists here.
    #[cfg(unix)]
    #[test]
    fn which_folders_may_be_shared() {
        let dir = std::env::temp_dir().join(format!("solanum-share-check-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(dir.join("data/profiles")).unwrap();
        std::fs::create_dir_all(dir.join("share")).unwrap();
        let data = dir.join("data/profiles");
        let share = dir.join("share");
        assert_eq!(checked_root(share.to_str().unwrap(), Some(&data)).unwrap(), share.canonicalize().unwrap());
        assert!(checked_root(data.to_str().unwrap(), Some(&data)).unwrap_err().contains("Solanum's own data"));
        assert!(checked_root(dir.join("data").to_str().unwrap(), Some(&data)).unwrap_err().contains("Solanum's own data"), "a folder holding it");
        assert!(checked_root("/", None).is_err());
        assert!(checked_root(dir.join("missing").to_str().unwrap(), None).is_err());
        assert!(checked_root("relative/share", None).is_err());
        if let Some(home) = directories::UserDirs::new().map(|u| u.home_dir().to_path_buf()) {
            assert!(checked_root(home.to_str().unwrap(), None).unwrap_err().contains("home"));
            assert!(checked_root(home.join(".ssh").to_str().unwrap(), None).is_err(), "~/.ssh, even read-only");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The answer is the same for all of `/proc`: neither whether something is
    /// there, nor whether it is a folder, nor where a link in it leads.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_shared_folder_in_proc_says_nothing_of_what_is_there() {
        for there in ["self/cwd", "self/exe", "self/root", "self/status", "self/nothing", "0/cwd"] {
            for proc in ["/proc", "/usr/../proc"] {
                let path = format!("{proc}/{there}");
                let why = checked_root(&path, None).unwrap_err();
                assert_eq!(why, format!("The shared folder cannot be shared. Refusing to read device or kernel files: {path}"));
            }
        }
    }

    /// D-002: a folder that holds start-up or settings folders cannot be
    /// shared, even read-only (with writing allowed the server could plant
    /// what runs at the next login): `~/.config` here, `Documents` and
    /// `AppData` on Windows, wherever Windows has moved them. A folder inside
    /// them can.
    #[test]
    fn a_folder_holding_start_up_folders_cannot_be_shared() {
        use crate::local_path::{share_root_problem_for, LocalOs};
        let base = std::env::temp_dir().join(format!("solanum-share-home-{:016x}", rand::random::<u64>()));
        let home = base.join("home");
        for d in [".config/autostart", ".config/app", "Documents/WindowsPowerShell", "Documents/Exchange", "AppData/Local/Microsoft/WindowsApps", "AppData/Roaming/Microsoft/Windows", "OneDrive/Documents", "Projects"] {
            std::fs::create_dir_all(d.split('/').fold(home.clone(), |p, c| p.join(c))).unwrap();
        }
        let home = home.canonicalize().unwrap();
        // On Windows, Documents is moved into OneDrive here (as its folder
        // backup does), beside the profile's own.
        let documents = home.join("OneDrive").join("Documents");
        let on = |os: LocalOs| {
            let home = home.clone();
            let protected = crate::local_path::where_they_are(crate::local_path::protected_names(os, Some(&home), None, None, None, Some(&documents)));
            move |p: &Path| share_root_problem_for(p, os, Some(&home), &protected)
        };
        let path = |rel: &str| rel.split('/').fold(base.join("home"), |p, c| p.join(c)).to_string_lossy().into_owned();
        let unix = on(LocalOs::Unix);
        let windows = on(LocalOs::Windows);
        assert!(checked_root_for(&path(".config"), None, &unix).is_err(), "~/.config holds autostart, systemd, git's config");
        assert!(checked_root_for(&path(".config/autostart"), None, &unix).is_err());
        assert!(checked_root_for(&path(".config/app"), None, &unix).is_ok(), "a folder inside it");
        assert!(checked_root_for(&path("Projects"), None, &unix).is_ok());
        assert!(checked_root_for(&path("Documents"), None, &unix).is_ok(), "nothing in Documents runs on Linux or macOS");
        for held in ["Documents", "AppData/Local", "AppData/Roaming/Microsoft", "OneDrive/Documents"] {
            assert!(checked_root_for(&path(held), None, &windows).is_err(), "{held} on Windows");
        }
        for fine in ["Documents/Exchange", "Projects"] {
            assert!(checked_root_for(&path(fine), None, &windows).is_ok(), "{fine} on Windows");
        }
        let _ = std::fs::remove_dir_all(base);
    }

    /// D-002 (review): the protected entries are found where they really are:
    /// a `~/.ssh` that is a link into another folder, a Documents moved into
    /// OneDrive under another name. A folder holding one, or inside one,
    /// cannot be shared; a folder merely named Documents elsewhere can.
    #[cfg(unix)]
    #[test]
    fn protected_entries_are_found_where_they_really_are() {
        use crate::local_path::{protected_names, share_root_problem_for, where_they_are, LocalOs};
        let base = std::env::temp_dir().join(format!("solanum-share-real-{:016x}", rand::random::<u64>()));
        for d in ["home/OneDrive/Dokumente/Exchange", "home/Projects", "dotfiles/ssh", "nas/Documents"] {
            std::fs::create_dir_all(d.split('/').fold(base.clone(), |p, c| p.join(c))).unwrap();
        }
        std::os::unix::fs::symlink(base.join("dotfiles/ssh"), base.join("home/.ssh")).unwrap();
        let base = base.canonicalize().unwrap();
        let home = base.join("home");
        let documents = home.join("OneDrive").join("Dokumente");
        let rule = |os: LocalOs, protected: Vec<std::path::PathBuf>| {
            let home = home.clone();
            move |p: &Path| share_root_problem_for(p, os, Some(&home), &protected)
        };
        let unix = rule(LocalOs::Unix, where_they_are(protected_names(LocalOs::Unix, Some(&home), None, None, None, None)));
        let windows = rule(LocalOs::Windows, where_they_are(protected_names(LocalOs::Windows, Some(&home), None, None, None, Some(&documents))));
        let at = |rel: &str| rel.split('/').fold(base.clone(), |p, c| p.join(c)).to_string_lossy().into_owned();
        let verdicts = [
            ("dotfiles", checked_root_for(&at("dotfiles"), None, &unix).is_err()),
            ("dotfiles/ssh", checked_root_for(&at("dotfiles/ssh"), None, &unix).is_err()),
            ("home/OneDrive", checked_root_for(&at("home/OneDrive"), None, &windows).is_err()),
            ("home/OneDrive/Dokumente", checked_root_for(&at("home/OneDrive/Dokumente"), None, &windows).is_err()),
            ("home/OneDrive/Dokumente/Exchange", checked_root_for(&at("home/OneDrive/Dokumente/Exchange"), None, &windows).is_err()),
            ("nas/Documents (Windows)", checked_root_for(&at("nas/Documents"), None, &windows).is_err()),
            ("home/Projects", checked_root_for(&at("home/Projects"), None, &unix).is_err()),
        ];
        let _ = std::fs::remove_dir_all(&base);
        let refused: Vec<&str> = verdicts.iter().filter(|(_, r)| *r).map(|(n, _)| *n).collect();
        assert_eq!(refused, vec!["dotfiles", "dotfiles/ssh", "home/OneDrive", "home/OneDrive/Dokumente"], "refused, of {verdicts:?}");
    }
}
