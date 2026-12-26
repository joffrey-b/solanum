//! The clipboard of an RDP session (schema 9's `rdp_clipboard`, on by
//! default).
//!
//! What crosses: text (`CF_UNICODETEXT`), pictures (`CF_DIB`) and, with the
//! server's `rdp_files` setting, files and folders (`rdp_files.rs`).
//!
//! - **This computer to the server.** When the session's tab becomes the one
//!   shown in the focused window, the window says so (`rdp_clipboard`); Rust
//!   then reads the clipboard here, only if its window has the focus (the
//!   terminal's rule, `clipboard_read_allowed`), and tells the server what it
//!   holds, if that changed. The server fetches it when someone pastes there.
//!   A picture is kept as it was read and converted to the server's format
//!   only if the server asks for it.
//! - **The server to this computer.** Something copied on the server is
//!   fetched (its text, or else its picture) and put in the clipboard here,
//!   but only while the tab is shown in the focused window: a copy made on
//!   the server meanwhile, or the answer to a request that comes after the
//!   tab was left, waits until the tab is back, so a server cannot change
//!   what is pasted in another program or another tab.
//!
//! The server's data is bounded (`MAX_TEXT_BYTES`, `MAX_IMAGE_BYTES`) and its
//! bitmaps are checked by IronRDP's converter before anything is decoded.
//! Nothing here holds an `AppHandle`: the clipboard is written through a
//! `LocalClipboard` (the clipboard plugin in the app, a stand-in in tests).

use ironrdp_cliprdr::backend::CliprdrBackend;
use std::path::PathBuf;

use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardFormatName, ClipboardGeneralCapabilityFlags, FileContentsRequest,
    FileContentsResponse, FileDescriptor, FormatDataRequest, FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};

use crate::rdp_files::{Offered, CHUNK};
use tokio::sync::mpsc;

/// The largest text taken from or given to the server (UTF-16 bytes).
pub(crate) const MAX_TEXT_BYTES: usize = 16 << 20;
/// The largest picture taken from or given to the server (its bitmap bytes,
/// and its decoded pixels).
pub(crate) const MAX_IMAGE_BYTES: usize = 64 << 20;

/// A picture as the clipboard holds it: RGBA, 8 bits a channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rgba {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// What this computer's clipboard holds, as far as a session is concerned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LocalContent {
    /// Nothing, or nothing a session can pass on (files, too large).
    Empty,
    Text(String),
    Image(Rgba),
    /// Files and folders, by path.
    Files(Vec<PathBuf>),
}

impl LocalContent {
    /// What may be offered to a server: anything too large is nothing.
    pub(crate) fn bounded(self) -> LocalContent {
        match self {
            LocalContent::Text(t) if t.is_empty() || t.len() > MAX_TEXT_BYTES / 2 => LocalContent::Empty,
            LocalContent::Image(i) if !image_fits(&i) => LocalContent::Empty,
            LocalContent::Files(f) if f.is_empty() => LocalContent::Empty,
            other => other,
        }
    }
}

/// This computer's clipboard, as a session writes it.
pub(crate) trait LocalClipboard: Send + Sync {
    /// Puts this in the clipboard here. Refused while Solanum's window does
    /// not have the focus.
    fn write(&self, content: LocalContent) -> Result<(), String>;
}

/// What the clipboard channel reports to the session.
#[derive(Debug)]
pub(crate) enum ClipEvent {
    /// The server asks what this computer holds (the channel's start).
    Announce,
    /// The channel is ready for requests.
    Ready,
    /// Something was copied on the server, in these formats; one of them
    /// may be a file list.
    RemoteCopy { formats: Vec<ClipboardFormatId>, file_list: Option<ClipboardFormatId> },
    /// The server wants what this computer announced, in this format.
    DataRequest(ClipboardFormatId),
    /// The server's answer to the format asked of it.
    DataResponse { error: bool, data: Vec<u8> },
    /// The file list asked of the server (IronRDP read and checked it).
    RemoteFiles { files: Vec<FileDescriptor>, data_id: Option<u32> },
    /// The server wants a size or a range of a file announced to it.
    FileRequest(FileContentsRequest),
    /// The server's answer to a size or range asked of it.
    FileData { stream_id: u32, error: bool, data: Vec<u8> },
}

/// IronRDP's clipboard channel calls this; it only passes the calls on to the
/// session, which answers them (the channel cannot be called back from here).
#[derive(Debug)]
pub(crate) struct Bridge {
    events: mpsc::UnboundedSender<ClipEvent>,
    /// Files may cross (the server's `rdp_files` setting).
    files: bool,
}

impl Bridge {
    pub(crate) fn new(events: mpsc::UnboundedSender<ClipEvent>, files: bool) -> Self {
        Bridge { events, files }
    }

    fn send(&self, event: ClipEvent) {
        let _ = self.events.send(event);
    }
}

ironrdp_core::impl_as_any!(Bridge);

impl CliprdrBackend for Bridge {
    fn temporary_directory(&self) -> &str {
        // Files go as streams (below), never as paths on this computer.
        ""
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        if self.files {
            // Files as streams, their list without this computer's paths.
            ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS
        } else {
            ClipboardGeneralCapabilityFlags::empty()
        }
    }

    fn on_ready(&mut self) {
        self.send(ClipEvent::Ready);
    }

    fn on_request_format_list(&mut self) {
        self.send(ClipEvent::Announce);
    }

    fn on_process_negotiated_capabilities(&mut self, _capabilities: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let file_list = available_formats
            .iter()
            .find(|f| f.name.as_ref().is_some_and(|n| n.value() == ClipboardFormatName::FILE_LIST.value()))
            .map(|f| f.id)
            .filter(|_| self.files);
        self.send(ClipEvent::RemoteCopy { formats: available_formats.iter().map(|f| f.id).collect(), file_list });
    }

    fn on_remote_file_list(&mut self, files: &[FileDescriptor], clip_data_id: Option<u32>) {
        if self.files {
            self.send(ClipEvent::RemoteFiles { files: files.to_vec(), data_id: clip_data_id });
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        self.send(ClipEvent::DataRequest(request.format));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        // Too much is refused here, before it is copied.
        let fits = response.data().len() <= MAX_TEXT_BYTES.max(MAX_IMAGE_BYTES);
        let data = if fits { response.data().to_vec() } else { Vec::new() };
        self.send(ClipEvent::DataResponse { error: response.is_error() || !fits, data });
    }

    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        self.send(ClipEvent::FileRequest(request));
    }

    fn on_file_contents_response(&mut self, response: FileContentsResponse<'_>) {
        // Only what was asked (a chunk) is taken; more is an error.
        let fits = response.data().len() <= CHUNK as usize;
        let data = if fits { response.data().to_vec() } else { Vec::new() };
        self.send(ClipEvent::FileData { stream_id: response.stream_id(), error: response.is_error() || !fits, data });
    }

    fn on_lock(&mut self, _data_id: LockDataId) {}

    fn on_unlock(&mut self, _data_id: LockDataId) {}
}

/// A mark of some content, to tell whether it changed.
fn mark(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

fn mark_of(content: &LocalContent) -> Option<[u8; 32]> {
    match content {
        LocalContent::Empty => None,
        LocalContent::Text(t) => Some(mark(t.as_bytes())),
        LocalContent::Image(i) => Some(mark(&i.pixels)),
        LocalContent::Files(f) => Some(mark(f.iter().map(|p| p.to_string_lossy() + "\0").collect::<String>().as_bytes())),
    }
}

/// What the session does next for the clipboard.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Act {
    /// Tell the server what this computer holds now (`Clip::formats`).
    Announce,
    /// Ask the server for what was copied there, in this format.
    Fetch(ClipboardFormatId),
    /// Put this in the clipboard here (files fetched while the tab was not in
    /// use, now that it is).
    Write(LocalContent),
}

/// The clipboard side of a session, across its connections.
pub(crate) struct Clip {
    /// What was last read here, offered to the server.
    offered: Option<LocalContent>,
    /// The last content read here or put here from the server: the same
    /// content is not announced again (nor sent back where it came from).
    last: Option<[u8; 32]>,
    /// The tab is shown in the focused window.
    active: bool,
    /// The server started this connection's channel (Monitor Ready): it was
    /// told what is offered then.
    started: bool,
    /// The channel took that first announce and is ready for requests.
    ready: bool,
    /// Something new was read between the two: announced once ready.
    announce_when_ready: bool,
    /// The format asked of the server, whose answer is awaited.
    asked: Option<ClipboardFormatId>,
    /// Copied on the server while the tab was not active (or before the
    /// channel was ready): fetched once it is.
    waiting: Option<ClipboardFormatId>,
    /// Files may cross (the server's `rdp_files` setting).
    files: bool,
    /// The clipboard here has no pictures (a phone's).
    text_only: bool,
    /// The largest text taken or offered (UTF-16 bytes; `Device::max_clip_text`).
    max_text: usize,
    /// What the user should know (`take_notice`), and what was said on this
    /// connection: each thing once, or a server that copies without end could
    /// keep a notice over its desktop.
    notice: Option<String>,
    said_picture: bool,
    said_long: bool,
    /// The files and folders offered, as announced (`Offered`).
    offered_files: Option<Offered>,
    /// The file list format of the last copy made on the server.
    file_list: Option<ClipboardFormatId>,
    /// What came from the server while the tab was not in use (files fetched,
    /// or an answer the server sent after the tab was left): put here once it
    /// is, unless something newer was copied here meanwhile. `last` keeps the
    /// mark of what the clipboard here still holds until then.
    landed: Option<LocalContent>,
}

impl Clip {
    pub(crate) fn new() -> Self {
        Clip {
            offered: None,
            last: None,
            active: false,
            started: false,
            ready: false,
            announce_when_ready: false,
            asked: None,
            waiting: None,
            files: false,
            text_only: false,
            max_text: MAX_TEXT_BYTES,
            notice: None,
            said_picture: false,
            said_long: false,
            offered_files: None,
            file_list: None,
            landed: None,
        }
    }

    /// Whether files may cross (the server's setting, for this connection).
    pub(crate) fn set_files(&mut self, files: bool) {
        self.files = files;
        if !files {
            self.offered_files = None;
        }
    }

    /// Whether pictures may cross, and the largest text (this device's
    /// clipboard).
    pub(crate) fn set_limits(&mut self, pictures: bool, max_text: usize) {
        self.text_only = !pictures;
        self.max_text = max_text;
    }

    /// What to show over the desktop, if anything new.
    pub(crate) fn take_notice(&mut self) -> Option<String> {
        self.notice.take()
    }

    /// The files offered, when files are what is offered.
    pub(crate) fn offered_files(&self) -> Option<&Offered> {
        self.offered_files.as_ref().filter(|o| !o.is_empty())
    }

    /// A new connection: its channel starts over.
    pub(crate) fn connected(&mut self) {
        self.started = false;
        self.ready = false;
        self.announce_when_ready = false;
        self.asked = None;
        self.waiting = None;
        self.file_list = None;
        self.said_picture = false;
        self.said_long = false;
    }

    /// The formats of what is offered to the server.
    pub(crate) fn formats(&self) -> Vec<ClipboardFormat> {
        match &self.offered {
            Some(LocalContent::Text(_)) => vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)],
            Some(LocalContent::Image(_)) => vec![ClipboardFormat::new(ClipboardFormatId::CF_DIB)],
            _ => Vec::new(),
        }
    }

    /// The window's word: the tab is (or is no longer) shown in the focused
    /// window, with the clipboard as read just now (None when it was not
    /// read). Something new here is announced; else a copy made on the
    /// server meanwhile is fetched.
    pub(crate) fn focus(&mut self, active: bool, content: Option<LocalContent>) -> Vec<Act> {
        self.active = active;
        if !active {
            return Vec::new();
        }
        let landed = self.landed.take();
        let content = content.map(LocalContent::bounded).map(|c| match c {
            LocalContent::Files(_) if !self.files => LocalContent::Empty,
            LocalContent::Image(_) if self.text_only => LocalContent::Empty,
            LocalContent::Text(t) if t.len() > self.max_text / 2 => LocalContent::Empty,
            other => other,
        });
        if let Some(content) = content {
            let current = mark_of(&content);
            if current != self.last {
                self.last = current;
                self.offered_files = match &content {
                    LocalContent::Files(paths) => Some(Offered::from_paths(paths)),
                    _ => None,
                };
                self.offered = Some(content);
                // What was copied here is newer than a copy made there
                // (waiting, or landed meanwhile).
                self.waiting = None;
                // Before the channel's start, the start announces it; while
                // the first announce is answered, it waits for the answer.
                if self.ready {
                    return vec![Act::Announce];
                }
                self.announce_when_ready = self.started;
                return Vec::new();
            }
        }
        if let Some(fetch) = self.fetch_waiting() {
            // Copied there again since what landed: that is the newer copy.
            return vec![Act::Fetch(fetch)];
        }
        match landed {
            Some(content) => {
                self.last = mark_of(&content);
                vec![Act::Write(content)]
            }
            None => Vec::new(),
        }
    }

    /// Files fetched from the server: what to put in the clipboard now (the
    /// tab is in use), or nothing (kept until it is).
    pub(crate) fn landed(&mut self, content: LocalContent) -> Option<LocalContent> {
        if self.active {
            self.last = mark_of(&content);
            Some(content)
        } else {
            self.landed = Some(content);
            None
        }
    }

    /// The server's file list arrived: whether it was asked for.
    pub(crate) fn on_remote_files(&mut self) -> bool {
        let asked = self.asked.is_some() && self.asked == self.file_list;
        if asked {
            self.asked = None;
        }
        asked
    }

    /// The answer to the server asking for a file announced to it.
    pub(crate) fn serve_file(&self, req: &FileContentsRequest) -> FileContentsResponse<'static> {
        match self.offered_files() {
            Some(offered) => offered.serve(req),
            None => FileContentsResponse::new_error(req.stream_id),
        }
    }

    /// The server started the channel and asks what is offered. The start
    /// announces formats only: a file list waits for the channel to be ready
    /// (IronRDP sends one only then).
    pub(crate) fn on_start(&mut self) {
        self.started = true;
        if self.offered_files().is_some() {
            self.announce_when_ready = true;
        }
    }

    /// The channel is ready: what was read since its start is announced, and
    /// a copy made on the server before is fetched.
    pub(crate) fn on_ready(&mut self) -> Vec<Act> {
        self.ready = true;
        let mut acts = Vec::new();
        if std::mem::take(&mut self.announce_when_ready) {
            acts.push(Act::Announce);
        }
        acts.extend(self.fetch_waiting().map(Act::Fetch));
        acts
    }

    fn fetch_waiting(&mut self) -> Option<ClipboardFormatId> {
        if !(self.active && self.ready) {
            return None;
        }
        let format = self.waiting.take()?;
        self.asked = Some(format);
        Some(format)
    }

    /// Something was copied on the server: what to ask it for now (its text,
    /// or else its picture), or None (nothing usable, or the tab is not
    /// active: then it is asked for once the tab is).
    pub(crate) fn on_remote_copy(&mut self, formats: &[ClipboardFormatId], file_list: Option<ClipboardFormatId>) -> Option<ClipboardFormatId> {
        self.file_list = file_list.filter(|_| self.files);
        let wanted: &[ClipboardFormatId] = if self.text_only { &[ClipboardFormatId::CF_UNICODETEXT] } else { &[ClipboardFormatId::CF_UNICODETEXT, ClipboardFormatId::CF_DIB] };
        self.waiting = self.file_list.or_else(|| wanted.iter().copied().find(|f| formats.contains(f)));
        if self.waiting.is_none() && self.text_only && self.active && formats.contains(&ClipboardFormatId::CF_DIB) && !std::mem::replace(&mut self.said_picture, true) {
            self.notice = Some("A picture was copied on the server: on a phone, only text comes here.".into());
        }
        self.fetch_waiting()
    }

    /// The answer to the server asking for what was announced.
    pub(crate) fn on_data_request(&self, format: ClipboardFormatId) -> OwnedFormatDataResponse {
        match (&self.offered, format) {
            (Some(LocalContent::Text(t)), f) if f == ClipboardFormatId::CF_UNICODETEXT => OwnedFormatDataResponse::new_unicode_string(t),
            (Some(LocalContent::Image(i)), f) if f == ClipboardFormatId::CF_DIB => match rgba_to_dib(i) {
                Ok(dib) => OwnedFormatDataResponse::new_data(dib),
                Err(_) => OwnedFormatDataResponse::new_error(),
            },
            _ => OwnedFormatDataResponse::new_error(),
        }
    }

    /// The server's answer: what to put in the clipboard here, or why not
    /// (for the session's log). An answer nobody asked for is ignored.
    pub(crate) fn on_data_response(&mut self, error: bool, data: Vec<u8>) -> Result<Option<LocalContent>, String> {
        let Some(format) = self.asked.take() else { return Ok(None) };
        if error {
            return Err("The server sent nothing for what was copied there (or more than Solanum takes).".into());
        }
        if Some(format) == self.file_list {
            return Err("The server sent no list of the files copied there.".into());
        }
        let content = if format == ClipboardFormatId::CF_UNICODETEXT {
            if data.len() > self.max_text {
                let most = if self.max_text >= 1 << 20 { format!("{} MiB", self.max_text >> 20) } else { format!("{} KiB", self.max_text >> 10) };
                let why = format!("The text copied on the server is over {most}: not copied here.");
                if self.active && !std::mem::replace(&mut self.said_long, true) {
                    self.notice = Some(why.clone());
                }
                return Err(why);
            }
            LocalContent::Text(utf16_text(&data))
        } else {
            if data.len() > MAX_IMAGE_BYTES {
                return Err(format!("The picture copied on the server is over {} MiB: not copied here.", MAX_IMAGE_BYTES >> 20));
            }
            LocalContent::Image(dib_to_rgba(&data)?)
        };
        // Asked while the tab was in use, answered once it was left: a server
        // can hold its answer back for that moment (D-004). It waits for the
        // tab, as files fetched meanwhile do.
        Ok(self.landed(content))
    }
}

/// UTF-16LE text, ending at its first NUL (Windows ends it with one).
pub(crate) fn utf16_text(data: &[u8]) -> String {
    let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
}

fn image_fits(image: &Rgba) -> bool {
    let size = u64::from(image.width) * u64::from(image.height) * 4;
    image.width > 0 && image.height > 0 && size <= MAX_IMAGE_BYTES as u64 && image.pixels.len() as u64 == size
}

/// A picture as the server's `CF_DIB` (through PNG, as IronRDP converts it).
pub(crate) fn rgba_to_dib(image: &Rgba) -> Result<Vec<u8>, String> {
    if !image_fits(image) {
        return Err("The picture is too large or damaged.".into());
    }
    let mut png = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png, image.width, image.height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
        writer.write_image_data(&image.pixels).map_err(|e| e.to_string())?;
    }
    ironrdp_cliprdr_format::bitmap::png_to_cf_dib(&png).map_err(|e| e.to_string())
}

/// The server's `CF_DIB` as RGBA: checked and converted to PNG by IronRDP
/// (which refuses more than 64 MiB of pixels), then decoded here.
pub(crate) fn dib_to_rgba(dib: &[u8]) -> Result<Rgba, String> {
    let unreadable = |e: &dyn std::fmt::Display| format!("The picture copied on the server could not be read ({e}).");
    let png = ironrdp_cliprdr_format::bitmap::dib_to_png(dib).map_err(|e| unreadable(&e))?;
    let mut decoder = png::Decoder::new(std::io::Cursor::new(png));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().map_err(|e| unreadable(&e))?;
    let (width, height) = (reader.info().width, reader.info().height);
    if u64::from(width) * u64::from(height) * 4 > MAX_IMAGE_BYTES as u64 {
        return Err(format!("The picture copied on the server is over {} MiB: not copied here.", MAX_IMAGE_BYTES >> 20));
    }
    let mut buf = vec![0; reader.output_buffer_size().ok_or_else(|| unreadable(&"too large"))?];
    let frame = reader.next_frame(&mut buf).map_err(|e| unreadable(&e))?;
    buf.truncate(frame.buffer_size());
    let pixels = match frame.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => buf.chunks_exact(3).flat_map(|p| [p[0], p[1], p[2], 255]).collect(),
        png::ColorType::GrayscaleAlpha => buf.chunks_exact(2).flat_map(|p| [p[0], p[0], p[0], p[1]]).collect(),
        png::ColorType::Grayscale => buf.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        other => return Err(unreadable(&format!("{other:?}"))),
    };
    Ok(Rgba { width, height, pixels })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(formats: Vec<ClipboardFormat>) -> Vec<ClipboardFormatId> {
        formats.into_iter().map(|f| f.id).collect()
    }

    /// An opaque picture: Windows' bitmaps carry no transparency (IronRDP's
    /// conversion makes every pixel opaque).
    fn picture(w: u32, h: u32) -> Rgba {
        Rgba { width: w, height: h, pixels: (0..w * h * 4).map(|i| if i % 4 == 3 { 255 } else { (i % 251) as u8 }).collect() }
    }

    fn text(s: &str) -> Option<LocalContent> {
        Some(LocalContent::Text(s.into()))
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A ready channel.
    fn ready() -> Clip {
        let mut clip = Clip::new();
        clip.on_start();
        clip.on_ready();
        clip
    }

    /// A ready channel in a tab shown in the focused window.
    fn active() -> Clip {
        let mut clip = ready();
        clip.focus(true, None);
        clip
    }

    /// A clipboard without pictures (Android's): one copied on the server is
    /// not asked for, one read here is nothing, and text goes both ways.
    #[test]
    fn a_text_only_clipboard_neither_takes_nor_gives_pictures() {
        let (text, dib) = (ClipboardFormatId::CF_UNICODETEXT, ClipboardFormatId::CF_DIB);
        let mut clip = Clip::new();
        clip.set_limits(false, 512 << 10);
        clip.on_start();
        clip.on_ready();
        assert_eq!(clip.focus(true, Some(LocalContent::Text("here".into()))), vec![Act::Announce]);
        assert_eq!(clip.on_remote_copy(&[dib], None), None);
        assert!(clip.take_notice().unwrap().contains("only text"));
        assert_eq!(clip.on_remote_copy(&[dib], None), None);
        assert_eq!(clip.take_notice(), None, "said once: a server could copy without end");
        assert_eq!(clip.on_remote_copy(&[dib, text], None), Some(text));
        assert_eq!(clip.take_notice(), None);
        // Not read (Android refused) is not empty: what was offered stays.
        assert!(clip.focus(true, None).is_empty());
        assert_eq!(clip.formats().len(), 1, "the text is still offered");
        let picture = LocalContent::Image(Rgba { width: 1, height: 1, pixels: vec![0; 4] });
        clip.focus(true, Some(picture));
        assert!(clip.formats().is_empty());

        let mut usual = Clip::new();
        usual.on_ready();
        usual.focus(true, None);
        assert_eq!(usual.on_remote_copy(&[dib], None), Some(dib), "a computer takes it");
        assert_eq!(usual.take_notice(), None);

        // A copy made while the desktop is not in use is not said over it,
        // and a new connection may say it again.
        clip.connected();
        clip.on_ready();
        clip.focus(false, None);
        clip.on_remote_copy(&[dib], None);
        assert_eq!(clip.take_notice(), None);
        clip.focus(true, None);
        clip.on_remote_copy(&[dib], None);
        assert!(clip.take_notice().is_some());
    }

    /// A phone's clipboard is one small message to Android: longer text is
    /// neither taken (refused before it is converted, and said once) nor
    /// offered.
    #[test]
    fn text_past_what_a_device_takes_stays_where_it_is() {
        let limit = crate::rdp::Device::PHONE.max_clip_text;
        let mut clip = Clip::new();
        clip.set_limits(false, limit);
        clip.on_start();
        clip.on_ready();
        clip.focus(true, None);
        let answer = |clip: &mut Clip, bytes: usize| {
            assert!(clip.on_remote_copy(&[ClipboardFormatId::CF_UNICODETEXT], None).is_some());
            clip.on_data_response(false, b"a\0".repeat(bytes / 2))
        };
        let Ok(Some(LocalContent::Text(most))) = answer(&mut clip, limit) else { panic!("the most it takes") };
        assert_eq!(most.len(), limit / 2);
        assert_eq!(clip.take_notice(), None);
        let why = answer(&mut clip, limit + 2).unwrap_err();
        assert!(why.contains("512 KiB"), "{why}");
        assert_eq!(clip.take_notice(), Some(why.clone()));
        assert_eq!(answer(&mut clip, limit + 2), Err(why));
        assert_eq!(clip.take_notice(), None, "said once");

        clip.focus(true, Some(LocalContent::Text("b".repeat(limit / 2))));
        assert_eq!(clip.formats().len(), 1);
        clip.focus(true, Some(LocalContent::Text("b".repeat(limit / 2 + 1))));
        assert!(clip.formats().is_empty(), "too long: nothing is offered");
        assert_eq!(crate::rdp::Device::COMPUTER.max_clip_text, MAX_TEXT_BYTES);
    }

    /// Text here is announced when the tab is shown, once until it changes,
    /// and handed over when the server asks for it.
    #[test]
    fn text_here_is_announced_once_and_given_when_asked() {
        let mut clip = ready();
        assert_eq!(clip.formats(), vec![], "nothing read yet: nothing offered");
        assert_eq!(clip.focus(true, text("héllo")), vec![Act::Announce]);
        assert_eq!(ids(clip.formats()), vec![ClipboardFormatId::CF_UNICODETEXT]);
        assert_eq!(clip.focus(true, text("héllo")), vec![], "unchanged: not announced again");
        assert_eq!(clip.on_data_request(ClipboardFormatId::CF_UNICODETEXT).to_unicode_string().unwrap(), "héllo");
        assert!(clip.on_data_request(ClipboardFormatId::CF_DIB).is_error(), "only what was announced");
        assert_eq!(clip.focus(true, text("other")), vec![Act::Announce]);
        assert_eq!(clip.focus(true, Some(LocalContent::Empty)), vec![Act::Announce], "emptied here");
        assert_eq!(clip.formats(), vec![]);
        assert!(clip.on_data_request(ClipboardFormatId::CF_UNICODETEXT).is_error());
    }

    /// A clipboard that was not read (no focus) announces nothing and keeps
    /// what was offered; an empty one at the start has nothing to announce
    /// (the channel's start announces an empty list anyway).
    #[test]
    fn a_clipboard_not_read_changes_nothing() {
        let mut clip = ready();
        assert_eq!(clip.focus(true, Some(LocalContent::Empty)), vec![]);
        assert_eq!(clip.formats(), vec![]);
        assert_eq!(clip.focus(true, text("secret")), vec![Act::Announce]);
        assert_eq!(clip.focus(true, None), vec![]);
        assert_eq!(clip.focus(false, None), vec![]);
        assert_eq!(clip.on_data_request(ClipboardFormatId::CF_UNICODETEXT).to_unicode_string().unwrap(), "secret");
    }

    /// Copied on the server: its text is fetched (rather than its picture),
    /// put here, and not announced back.
    #[test]
    fn text_from_the_server_lands_here_and_is_not_sent_back() {
        let mut clip = active();
        let both = [ClipboardFormatId::CF_DIB, ClipboardFormatId::CF_UNICODETEXT, ClipboardFormatId(49_000)];
        assert_eq!(clip.on_remote_copy(&both, None), Some(ClipboardFormatId::CF_UNICODETEXT));
        let got = clip.on_data_response(false, utf16("from Windows\0garbage")).unwrap();
        assert_eq!(got, text("from Windows"));
        assert_eq!(clip.focus(true, text("from Windows")), vec![], "what the server put here is not announced back to it");
        assert_eq!(clip.on_remote_copy(&[ClipboardFormatId(49_000)], None), None, "nothing it can use");
        assert_eq!(clip.on_data_response(false, vec![0x41, 0]), Ok(None), "an answer nobody asked for is ignored");
    }

    /// A copy made on the server while the tab is hidden or the window is not
    /// focused waits for the tab, unless something newer was copied here.
    #[test]
    fn a_copy_on_the_server_waits_for_the_tab() {
        let mut clip = active();
        clip.focus(true, text("mine"));
        clip.focus(false, None);
        assert_eq!(clip.on_remote_copy(&[ClipboardFormatId::CF_UNICODETEXT], None), None, "not while the tab is not shown");
        assert_eq!(clip.on_data_response(false, utf16("early")), Ok(None));
        assert_eq!(clip.focus(true, text("mine")), vec![Act::Fetch(ClipboardFormatId::CF_UNICODETEXT)]);
        assert_eq!(clip.on_data_response(false, utf16("theirs")).unwrap(), text("theirs"));

        clip.focus(false, None);
        clip.on_remote_copy(&[ClipboardFormatId::CF_DIB], None);
        assert_eq!(clip.focus(true, text("newer here")), vec![Act::Announce], "the copy made here wins");
        assert_eq!(clip.focus(true, text("newer here")), vec![], "and the server's is forgotten");

        let mut early = Clip::new();
        early.focus(true, None);
        assert_eq!(early.on_remote_copy(&[ClipboardFormatId::CF_UNICODETEXT], None), None, "the channel is not ready yet");
        early.on_start();
        assert_eq!(early.on_ready(), vec![Act::Fetch(ClipboardFormatId::CF_UNICODETEXT)]);
        early.connected();
        assert_eq!(early.on_data_response(false, utf16("old link")), Ok(None), "a new connection forgets the old one's request");
    }

    /// D-004: an answer the server held back until the tab was left waits for
    /// the tab, as files do; back in it, it lands (and what was in the
    /// clipboard here all along is not announced again), unless something
    /// newer was copied here meanwhile.
    #[test]
    fn a_late_answer_waits_for_the_tab() {
        let mut clip = active();
        assert_eq!(clip.on_remote_copy(&[ClipboardFormatId::CF_UNICODETEXT], None), Some(ClipboardFormatId::CF_UNICODETEXT));
        clip.focus(false, None);
        assert_eq!(clip.on_data_response(false, utf16("theirs")), Ok(None), "not while another tab is in use");
        assert_eq!(clip.focus(true, None), vec![Act::Write(LocalContent::Text("theirs".into()))]);
        assert_eq!(clip.focus(true, text("theirs")), vec![], "now here: not announced back");

        let mut clip = active();
        assert_eq!(clip.focus(true, text("mine")), vec![Act::Announce]);
        clip.on_remote_copy(&[ClipboardFormatId::CF_UNICODETEXT], None);
        clip.focus(false, None);
        assert_eq!(clip.on_data_response(false, utf16("theirs")), Ok(None));
        assert_eq!(clip.focus(true, text("mine")), vec![Act::Write(LocalContent::Text("theirs".into()))], "the clipboard here unchanged: the server's copy lands");

        let mut clip = active();
        clip.focus(true, text("mine"));
        clip.on_remote_copy(&[ClipboardFormatId::CF_UNICODETEXT], None);
        clip.focus(false, None);
        assert_eq!(clip.on_data_response(false, utf16("theirs")), Ok(None));
        assert_eq!(clip.focus(true, text("newer here")), vec![Act::Announce], "copied here meanwhile: that wins");
        assert_eq!(clip.focus(true, text("newer here")), vec![], "and the server's late answer is forgotten");
    }

    /// Nothing is announced before the server has started the channel (its
    /// start announces what is offered then), nor while that first announce
    /// is answered: then it waits for the answer.
    #[test]
    fn announces_wait_for_the_channel() {
        let mut clip = Clip::new();
        assert_eq!(clip.focus(true, text("before the start")), vec![]);
        clip.on_start();
        assert_eq!(ids(clip.formats()), vec![ClipboardFormatId::CF_UNICODETEXT], "what the start announces");
        assert_eq!(clip.on_ready(), vec![], "already announced");
        clip.connected();
        clip.on_start();
        assert_eq!(clip.focus(true, text("while it is answered")), vec![]);
        assert_eq!(clip.on_ready(), vec![Act::Announce]);
        assert_eq!(clip.focus(true, text("once ready")), vec![Act::Announce]);
    }

    /// With files allowed: a file copy on the server is asked for as a file
    /// list (rather than its text), files fetched while the tab is not in use
    /// land once it is, and files copied here are offered as a list. Without
    /// them, a file list is ignored and files copied here offer nothing.
    #[test]
    fn files_follow_the_servers_setting() {
        let list = ClipboardFormatId(49_500);
        let mut clip = active();
        clip.set_files(true);
        assert_eq!(clip.on_remote_copy(&[ClipboardFormatId::CF_UNICODETEXT, list], Some(list)), Some(list), "the files, not their names as text");
        assert!(clip.on_remote_files(), "the list asked for");
        assert!(!clip.on_remote_files(), "only once");
        let fetched = LocalContent::Files(vec![PathBuf::from("/tmp/solanum-x/report.txt")]);
        assert_eq!(clip.landed(fetched.clone()), Some(fetched.clone()), "the tab is in use");
        clip.focus(false, None);
        assert_eq!(clip.landed(fetched.clone()), None, "kept while it is not");
        assert_eq!(clip.focus(true, Some(fetched.clone())), vec![Act::Write(fetched.clone())], "landed, and not offered back");

        let dir = std::env::temp_dir().join(format!("solanum-clip-files-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"x").unwrap();
        assert_eq!(clip.focus(true, Some(LocalContent::Files(vec![dir.join("a.txt")]))), vec![Act::Announce]);
        assert_eq!(clip.offered_files().map(|o| o.descriptors().len()), Some(1));
        assert_eq!(clip.formats(), vec![], "announced as a file list, not as formats");

        let mut off = active();
        off.set_files(false);
        assert_eq!(off.on_remote_copy(&[ClipboardFormatId::CF_UNICODETEXT, list], Some(list)), Some(ClipboardFormatId::CF_UNICODETEXT));
        assert_eq!(off.focus(true, Some(LocalContent::Files(vec![dir.join("a.txt")]))), vec![], "nothing to offer");
        assert!(off.offered_files().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_servers_answers_are_bounded_and_failures_said() {
        let mut clip = active();
        clip.on_remote_copy(&[ClipboardFormatId::CF_UNICODETEXT], None);
        assert!(clip.on_data_response(true, Vec::new()).is_err());
        clip.on_remote_copy(&[ClipboardFormatId::CF_UNICODETEXT], None);
        assert!(clip.on_data_response(false, vec![0x41; MAX_TEXT_BYTES + 2]).unwrap_err().contains("MiB"));
        clip.on_remote_copy(&[ClipboardFormatId::CF_DIB], None);
        assert!(clip.on_data_response(false, vec![0xFF; 64]).unwrap_err().contains("could not be read"), "a damaged bitmap");
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut bridge = Bridge::new(tx, false);
        bridge.on_format_data_response(FormatDataResponse::new_data(vec![0; MAX_IMAGE_BYTES + 1]));
        match rx.try_recv().unwrap() {
            ClipEvent::DataResponse { error, data } => assert!(error && data.is_empty(), "too much is not even copied"),
            other => panic!("{other:?}"),
        }
    }

    /// A picture goes both ways through Windows' bitmap format.
    #[test]
    fn pictures_go_both_ways() {
        let original = picture(37, 21);
        let mut clip = active();
        assert_eq!(clip.focus(true, Some(LocalContent::Image(original.clone()))), vec![Act::Announce]);
        assert_eq!(ids(clip.formats()), vec![ClipboardFormatId::CF_DIB]);
        let answer = clip.on_data_request(ClipboardFormatId::CF_DIB);
        assert!(!answer.is_error());
        let back = dib_to_rgba(answer.data()).unwrap();
        assert_eq!((back.width, back.height), (37, 21));
        assert_eq!(back.pixels, original.pixels);

        let mut clip = active();
        clip.on_remote_copy(&[ClipboardFormatId::CF_DIB], None);
        assert_eq!(clip.on_data_response(false, rgba_to_dib(&original).unwrap()).unwrap(), Some(LocalContent::Image(original.clone())));
        assert_eq!(clip.focus(true, Some(LocalContent::Image(original))), vec![], "not sent back");
    }

    #[test]
    fn what_is_too_large_or_damaged_is_not_offered() {
        let mut clip = Clip::new();
        clip.focus(true, Some(LocalContent::Image(Rgba { width: 10, height: 10, pixels: vec![0; 12] })));
        assert_eq!(clip.formats(), vec![]);
        clip.focus(true, Some(LocalContent::Text("x".repeat(MAX_TEXT_BYTES / 2 + 1))));
        assert_eq!(clip.formats(), vec![]);
        let huge = Rgba { width: 8192, height: 8192, pixels: Vec::new() };
        assert!(!image_fits(&huge) && rgba_to_dib(&huge).is_err());
    }

    #[test]
    fn utf16_text_stops_at_its_end() {
        let bytes: Vec<u8> = utf16("a\u{1F600}b").into_iter().chain([0, 0, 0x41, 0]).collect();
        assert_eq!(utf16_text(&bytes), "a\u{1F600}b");
        assert_eq!(utf16_text(&[0x41, 0x00, 0x42]), "A", "an odd last byte is dropped");
    }
}
