//! RDP clipboard in the process: text, HTML, images and files in both directions.
//!
//! Data from the server is untrusted: file names go through `safe_relative_path`, the number of
//! items and the total size are limited, and reading local files concerns only items announced
//! earlier (by index, no arbitrary paths, no symbolic links).

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow};
use ironrdp_cliprdr::backend::CliprdrBackend;
use ironrdp_cliprdr::pdu::{
    ClipboardFileAttributes, ClipboardFormat, ClipboardFormatId, ClipboardFormatName,
    ClipboardGeneralCapabilityFlags, FileContentsFlags, FileContentsRequest, FileContentsResponse,
    FileDescriptor, FormatDataRequest, FormatDataResponse, LockDataId,
};
use ironrdp_cliprdr::{Client, Cliprdr, CliprdrSvcMessages};
use ironrdp_core::IntoOwned as _;
use ironrdp_pdu::PduResult;
use ironrdp_pdu::gcc::ChannelName;
use ironrdp_session::ActiveStage;
use ironrdp_svc::{
    CompressionCondition, SvcClientProcessor, SvcMessage, SvcProcessor, SvcProcessorMessages,
};
use rdp_proto::clipfmt;
use rdp_proto::{ClipKind, FromWorker, RemoteFile, ToWorker};

/// The biggest piece of data (text, HTML, image) carried in one transfer.
const DATA_LIMIT: usize = 32 * 1024 * 1024;
/// Size of one chunk when downloading files.
const FILE_CHUNK: u32 = 256 * 1024;
/// The biggest file chunk given to the server in one response.
const SERVE_CHUNK: usize = 4 * 1024 * 1024;
/// Requests of the server for local files that may wait for a read; further ones are refused.
const MAX_FILE_REQUESTS: usize = 64;
/// Total limit of downloaded files.
const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ENTRIES: usize = 5000;
const MAX_DEPTH: usize = 32;
/// Maximum length of a name with its directory in a file descriptor (a field of 260 characters with
/// the terminating zero).
const MAX_WIRE_NAME: usize = 259;
const FILE_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest wait for remote clipboard data we asked for. The response arrives whole only after
/// all fragments are assembled, so the limit is generous (32 MiB of image at about 2 Mb/s); a late
/// response is ignored, so that the server cannot replace the clipboard arbitrarily later.
const DATA_TIMEOUT: Duration = Duration::from_secs(120);
/// The longest wait for the application's answer to the server's request for data. Until then
/// further requests from the server are refused right away (MS-RDPECLIP assumes one request at a
/// time), so a hostile server will not flood the application with requests each of which converts a
/// whole image.
const APP_TIMEOUT: Duration = Duration::from_secs(30);
/// Number of the "HTML Format" format in our announcements (registered formats start at 0xC000).
const HTML_FORMAT_ID: u32 = 0xC0A0;

pub type Out<'a> = dyn FnMut(&[u8]) -> io::Result<()> + 'a;

/// Events from the clipboard channel to the main loop (the backend has no access to the
/// connection).
pub enum ClipEvent {
    /// The server reported readiness (Monitor Ready) and waits for the client's capabilities and
    /// format list.
    InitRequested,
    /// The server accepted the first format list: the channel is initialized.
    Ready,
    RemoteFormats(Vec<ClipboardFormat>),
    DataRequest(ClipboardFormatId),
    /// `None` means the server refused.
    DataResponse(Option<Vec<u8>>),
    RemoteFiles(Vec<FileDescriptor>),
    FileRequest(FileContentsRequest),
    FileResponse {
        stream_id: u32,
        data: Vec<u8>,
        error: bool,
    },
    /// Result of enumerating the local files to announce (from a helper thread, see
    /// `begin_listing`).
    LocalFiles {
        listing: u64,
        files: LocalFiles,
    },
    /// Content of a local file for the server (from a helper thread, see `serve_file`).
    LocalRead {
        read: u64,
        response: FileContentsResponse<'static>,
    },
}

/// Local files to announce: descriptors for the server, entries to serve by index and the number of
/// skipped items.
pub struct LocalFiles {
    descs: Vec<FileDescriptor>,
    entries: Vec<LocalEntry>,
    skipped: usize,
}

/// Temporary directory reported to the server when the channel is initialized (the library always
/// sends `CLIPRDR_TEMP_DIRECTORY`). With `FILECLIP_NO_FILE_PATHS` the server does not use it, so we
/// give a fixed path instead of the real one: on Windows the real one contains the name of the
/// local account, and one longer than 259 characters would block sending the first format list,
/// which means the whole clipboard.
const NEUTRAL_TEMP_DIR: &str = "C:\\Windows\\Temp";

#[derive(Debug)]
pub struct ClipBackend {
    pub tx: Sender<ClipEvent>,
}

ironrdp_core::impl_as_any!(ClipBackend);

impl CliprdrBackend for ClipBackend {
    fn temporary_directory(&self) -> &str {
        NEUTRAL_TEMP_DIR
    }
    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
            | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
            | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS
    }
    fn on_ready(&mut self) {
        let _ = self.tx.send(ClipEvent::Ready);
    }
    fn on_request_format_list(&mut self) {
        let _ = self.tx.send(ClipEvent::InitRequested);
    }
    fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}
    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        let _ = self.tx.send(ClipEvent::RemoteFormats(formats.to_vec()));
    }
    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let _ = self.tx.send(ClipEvent::DataRequest(request.format));
    }
    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        let data = (!response.is_error()).then(|| response.data().to_vec());
        let _ = self.tx.send(ClipEvent::DataResponse(data));
    }
    fn on_remote_file_list(&mut self, files: &[FileDescriptor], _: Option<u32>) {
        let _ = self.tx.send(ClipEvent::RemoteFiles(files.to_vec()));
    }
    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        let _ = self.tx.send(ClipEvent::FileRequest(request));
    }
    fn on_file_contents_response(&mut self, response: FileContentsResponse<'_>) {
        let _ = self.tx.send(ClipEvent::FileResponse {
            stream_id: response.stream_id(),
            data: response.data().to_vec(),
            error: response.is_error(),
        });
    }
    fn on_lock(&mut self, _: LockDataId) {}
    fn on_unlock(&mut self, _: LockDataId) {}
}

/// The library's clipboard channel in which a server message the library cannot decode is skipped
/// with a log entry instead of ending the whole session (like `rdpdr` and `rdpsnd` in `scard`). The
/// channel is always registered, also with the clipboard turned off in the settings.
#[derive(Debug)]
pub struct ClipChannel(Cliprdr<Client>);

impl ClipChannel {
    pub fn new(backend: ClipBackend) -> Self {
        Self(Cliprdr::new(Box::new(backend)))
    }
}

ironrdp_core::impl_as_any!(ClipChannel);

impl SvcProcessor for ClipChannel {
    fn channel_name(&self) -> ChannelName {
        self.0.channel_name()
    }

    fn compression_condition(&self) -> CompressionCondition {
        self.0.compression_condition()
    }

    fn start(&mut self) -> PduResult<Vec<SvcMessage>> {
        self.0.start()
    }

    fn process(&mut self, payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
        Ok(tolerant(self.0.process(payload)))
    }
}

impl SvcClientProcessor for ClipChannel {}

/// Result of processing a server message: an error goes to the log and gives an empty response.
fn tolerant(result: PduResult<Vec<SvcMessage>>) -> Vec<SvcMessage> {
    result.unwrap_or_else(|e| {
        crate::log(format!("clipboard: skipped a server message: {e}"));
        Vec::new()
    })
}

/// The library's messages to send through the channel registered as `ClipChannel`.
fn wrap(msgs: CliprdrSvcMessages<Client>) -> SvcProcessorMessages<ClipChannel> {
    SvcProcessorMessages::new(msgs.into())
}

/// Result of the library building messages: `None` when there is no channel or the build failed
/// (the error then goes to the log with the name of the operation).
fn built(
    what: &str,
    result: Option<PduResult<CliprdrSvcMessages<Client>>>,
) -> Option<CliprdrSvcMessages<Client>> {
    match result? {
        Ok(msgs) => Some(msgs),
        Err(e) => {
            crate::log(format!("clipboard: {what}: {e}"));
            None
        }
    }
}

#[derive(Default)]
struct RemoteFormats {
    text: bool,
    html: Option<ClipboardFormatId>,
    dib: Option<ClipboardFormatId>,
    file_list: Option<ClipboardFormatId>,
}

impl RemoteFormats {
    fn from_list(formats: &[ClipboardFormat]) -> Self {
        let mut r = Self::default();
        for f in formats {
            let name = f.name().map(|n| n.value());
            if f.id() == ClipboardFormatId::CF_UNICODETEXT {
                r.text = true;
            } else if name == Some(ClipboardFormatName::HTML.value()) {
                r.html = Some(f.id());
            } else if name == Some(ClipboardFormatName::FILE_LIST.value()) {
                r.file_list = Some(f.id());
            } else if matches!(
                f.id(),
                ClipboardFormatId::CF_DIB | ClipboardFormatId::CF_DIBV5
            ) {
                // CF_DIB takes priority over CF_DIBV5 regardless of the order on the list.
                if f.id() == ClipboardFormatId::CF_DIB || r.dib.is_none() {
                    r.dib = Some(f.id());
                }
            }
        }
        r
    }

    fn kinds(&self) -> Vec<ClipKind> {
        let mut k = Vec::new();
        if self.text {
            k.push(ClipKind::Text);
        }
        if self.html.is_some() {
            k.push(ClipKind::Html);
        }
        if self.dib.is_some() {
            k.push(ClipKind::Image);
        }
        k
    }
}

/// Stage of the clipboard channel initialization (MS-RDPECLIP 3.2.5.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    /// The server has not reported readiness yet: everything we would send would be lost.
    #[default]
    Waiting,
    /// We sent the capabilities and the first format list, we wait for the confirmation.
    Initializing,
    Ready,
}

/// The last announcement of the local clipboard from the application.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Announced {
    Formats(Vec<ClipKind>),
    Files(Vec<String>),
}

/// Whether the announcement can already be sent to the server. Before reporting readiness the
/// server receives nothing, and a file list requires an initialized channel (the library rejects it
/// earlier).
fn can_send(phase: Phase, files: bool) -> bool {
    match phase {
        Phase::Waiting => false,
        Phase::Initializing => !files,
        Phase::Ready => true,
    }
}

fn kinds_label(kinds: &[ClipKind], files: bool) -> String {
    let mut names: Vec<&str> = kinds
        .iter()
        .map(|k| match k {
            ClipKind::Text => "text",
            ClipKind::Html => "HTML",
            ClipKind::Image => "image",
        })
        .collect();
    if files {
        names.push("files");
    }
    if names.is_empty() {
        "nothing".into()
    } else {
        names.join(", ")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending {
    Data(ClipKind),
    Files,
}

#[derive(Clone)]
pub struct LocalEntry {
    path: PathBuf,
    is_dir: bool,
    /// Identity of the file from the moment of the announcement (device, inode). On read we compare
    /// it with the opened file, so replacing the path with a link after the announcement achieves
    /// nothing.
    id: Option<(u64, u64)>,
}

/// Reads an announced item for the server; links and directories are rejected.
fn read_entry(
    entry: &LocalEntry,
    req: &FileContentsRequest,
) -> Option<FileContentsResponse<'static>> {
    if entry.is_dir {
        return None;
    }
    let meta = fs::symlink_metadata(&entry.path).ok()?;
    if !meta.is_file() || file_id(&meta) != entry.id {
        return None;
    }
    if req.flags.contains(FileContentsFlags::SIZE) {
        return Some(FileContentsResponse::new_size_response(
            req.stream_id,
            meta.len(),
        ));
    }
    if !req.flags.contains(FileContentsFlags::RANGE) {
        return None;
    }
    let want = usize::try_from(req.requested_size).ok()?.min(SERVE_CHUNK);
    let mut f = File::open(&entry.path).ok()?;
    let opened = f.metadata().ok()?;
    if !opened.is_file() || file_id(&opened) != entry.id {
        return None;
    }
    f.seek(SeekFrom::Start(req.position)).ok()?;
    let mut data = Vec::with_capacity(want.min(1 << 20));
    f.take(want as u64).read_to_end(&mut data).ok()?;
    Some(FileContentsResponse::new_data_response(req.stream_id, data))
}

#[cfg(unix)]
fn file_id(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_id(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// The same condition with which ironrdp-cliprdr 0.7 (`is_absolute_path`) rejects file descriptors
/// before sending. We have to skip such descriptors ourselves, because otherwise the server's
/// indexes would drift apart from `local_files`.
fn wire_looks_absolute(first: &str) -> bool {
    let mut c = first.chars();
    first.starts_with('/')
        || first.starts_with("\\\\")
        || first.starts_with("//")
        || matches!((c.next(), c.next()), (Some(a), Some(':')) if a.is_ascii_alphabetic())
}

struct Planned {
    /// Index on the server's list (lindex).
    index: i32,
    dest: PathBuf,
    size: Option<u64>,
    dir: bool,
}

struct Download {
    dir: PathBuf,
    plan: Vec<Planned>,
    cur: usize,
    pos: u64,
    size: u64,
    out: Option<File>,
    stream: u32,
    awaiting_size: bool,
    written: u64,
    last: Instant,
}

#[derive(Default)]
pub struct ClipState {
    phase: Phase,
    /// The last announcement from the application. Kept because it usually arrives before the
    /// server is ready, and the application does not repeat an announcement of the same contents.
    announced: Option<Announced>,
    /// Whether the server got the current announcement.
    in_sync: bool,
    remote: RemoteFormats,
    /// The expected response of the server and the moment of the request (see `DATA_TIMEOUT`).
    pending: Option<(Pending, Instant)>,
    /// A server request for data passed to the application, not answered yet: the kind and the
    /// moment.
    awaiting_app: Option<(ClipKind, Instant)>,
    /// Whether the refusal of another request during `awaiting_app` has already been logged.
    refusal_logged: bool,
    local_files: Vec<LocalEntry>,
    remote_files: Vec<FileDescriptor>,
    download: Option<Download>,
    next_stream: u32,
    /// Event queue of the main loop: the result of enumerating local files comes back this way.
    events: Option<Sender<ClipEvent>>,
    /// Number of the current enumeration of local files; a result with an older number is ignored.
    listing: u64,
    /// Requests of the server for local files waiting for the read in progress, with the item each
    /// one named when it arrived: an index means another file after a new announcement.
    file_requests: VecDeque<(Option<LocalEntry>, FileContentsRequest)>,
    /// Number of the last read of a local file and whether it is still in progress.
    read: u64,
    reading: bool,
}

fn notice(message: impl Into<String>) {
    crate::emit(&FromWorker::Notice {
        message: message.into(),
    });
}

fn send(
    stage: &ActiveStage,
    out: &mut Out<'_>,
    msgs: CliprdrSvcMessages<Client>,
) -> anyhow::Result<()> {
    let bytes = stage
        .process_svc_processor_messages(wrap(msgs))
        .map_err(|e| anyhow!("{}", lang::tr!("clipboard: {e}", "schowek: {e}")))?;
    out(&bytes).context(lang::pick("clipboard: write", "schowek: zapis"))
}

fn kind_of_format(id: ClipboardFormatId) -> Option<ClipKind> {
    match id {
        ClipboardFormatId::CF_UNICODETEXT => Some(ClipKind::Text),
        ClipboardFormatId::CF_DIB => Some(ClipKind::Image),
        ClipboardFormatId(HTML_FORMAT_ID) => Some(ClipKind::Html),
        _ => None,
    }
}

/// UTF-16LE text terminated with a zero or without one.
fn utf16le_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn encode_clip_payload(kind: ClipKind, data: Vec<u8>) -> Option<FormatDataResponse<'static>> {
    if data.is_empty() || data.len() > DATA_LIMIT {
        return None;
    }
    Some(match kind {
        ClipKind::Text => {
            FormatDataResponse::new_unicode_string(&String::from_utf8_lossy(&data)).into_owned()
        }
        ClipKind::Html => {
            FormatDataResponse::new_data(clipfmt::html_to_cf_html(&String::from_utf8_lossy(&data)))
        }
        ClipKind::Image => FormatDataResponse::new_data(data),
    })
}

impl ClipState {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::default()
    }

    /// State with the main loop's event queue (results of the helper threads' work).
    pub fn with_events(events: Sender<ClipEvent>) -> Self {
        Self {
            events: Some(events),
            ..Self::default()
        }
    }

    /// An event from the clipboard channel from the server.
    pub fn on_event(
        &mut self,
        ev: ClipEvent,
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
    ) -> anyhow::Result<()> {
        match ev {
            ClipEvent::InitRequested => {
                // The response to the server's readiness finishes the initialization: the library
                // adds the client's capabilities to the first format list. Without it the clipboard
                // does not work in either direction.
                let kinds = self.begin_init();
                if self.send_formats(&kinds, stage, out)? {
                    crate::log(format!(
                        "clipboard: server ready, format list sent ({})",
                        kinds_label(&kinds, false)
                    ));
                }
            }
            ClipEvent::Ready => {
                self.phase = Phase::Ready;
                crate::log("clipboard: channel initialized");
                self.flush_announcement(stage, out)?;
            }
            ClipEvent::RemoteFormats(formats) => {
                self.remote = RemoteFormats::from_list(&formats);
                // The server took over the clipboard: our announced files are no longer its
                // contents, so it gets none of them by index any more.
                self.local_files.clear();
                self.listing = self.listing.wrapping_add(1);
                // New contents of the remote clipboard invalidate the previous file list, the
                // download in progress and the expected response (otherwise we would decode e.g. an
                // image as text).
                self.remote_files.clear();
                self.pending = None;
                if self.download.is_some() {
                    self.abort_download(lang::pick(
                        "The clipboard on the server changed, the file download was interrupted.",
                        "Schowek na serwerze się zmienił, przerwano pobieranie plików.",
                    ));
                }
                crate::log(format!(
                    "clipboard: the server announced: {}",
                    kinds_label(&self.remote.kinds(), self.remote.file_list.is_some())
                ));
                crate::emit(&FromWorker::ClipRemote {
                    kinds: self.remote.kinds(),
                    files: self.remote.file_list.is_some(),
                });
            }
            ClipEvent::DataRequest(id) => match kind_of_format(id) {
                Some(kind) if self.accept_request(kind, Instant::now()) => {
                    crate::log(format!(
                        "clipboard: the server asks for data: {}",
                        kinds_label(&[kind], false)
                    ));
                    crate::emit(&FromWorker::ClipRequest { kind });
                }
                _ => self.respond_format(stage, out, FormatDataResponse::new_error())?,
            },
            ClipEvent::DataResponse(data) => self.on_data_response(data),
            ClipEvent::RemoteFiles(files) => {
                // A file list is accepted only as the answer to our request for it; otherwise the
                // server could swap the list under a download planned from the previous one.
                if !matches!(self.pending, Some((Pending::Files, _))) {
                    crate::log("clipboard: skipped a file list the program did not ask for");
                    return Ok(());
                }
                self.pending = None;
                let list = describe_remote(&files);
                self.remote_files = files;
                crate::emit(&FromWorker::ClipFiles { files: list });
            }
            ClipEvent::FileRequest(req) => self.serve_file(req, stage, out)?,
            ClipEvent::FileResponse {
                stream_id,
                data,
                error,
            } => {
                self.on_file_response(stream_id, &data, error, stage, out)?;
            }
            ClipEvent::LocalFiles { listing, files } => {
                if let Some(descs) = self.listing_ready(listing, files) {
                    self.send_file_list(descs, stage, out)?;
                }
            }
            ClipEvent::LocalRead { read, response } => {
                self.send_file_contents(response, stage, out)?;
                if read == self.read {
                    self.reading = false;
                    self.next_read(stage, out)?;
                }
            }
        }
        Ok(())
    }

    /// Response to the server's readiness: moves to `Initializing` and returns the formats for the
    /// first list (empty when the application has not announced anything yet or announced files,
    /// which go only after `Ready`).
    fn begin_init(&mut self) -> Vec<ClipKind> {
        self.phase = Phase::Initializing;
        let kinds = match &self.announced {
            Some(Announced::Formats(kinds)) => kinds.clone(),
            _ => Vec::new(),
        };
        self.in_sync = !matches!(self.announced, Some(Announced::Files(_)));
        kinds
    }

    /// A command from the application. Returns `true` if it concerned the clipboard.
    pub fn on_command(
        &mut self,
        cmd: &ToWorker,
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
    ) -> anyhow::Result<bool> {
        match cmd {
            ToWorker::ClipAnnounce { kinds } => {
                self.drop_download_for_local_change();
                self.announced = Some(Announced::Formats(kinds.clone()));
                self.in_sync = false;
                self.flush_announcement(stage, out)?;
            }
            ToWorker::ClipAnnounceFiles { paths } => {
                self.drop_download_for_local_change();
                self.announced = Some(Announced::Files(paths.clone()));
                self.in_sync = false;
                self.flush_announcement(stage, out)?;
            }
            ToWorker::ClipFetch { kind } => {
                let id = match kind {
                    ClipKind::Text => self
                        .remote
                        .text
                        .then_some(ClipboardFormatId::CF_UNICODETEXT),
                    ClipKind::Html => self.remote.html,
                    ClipKind::Image => self.remote.dib,
                };
                if let Some(id) = id {
                    self.pending = Some((Pending::Data(*kind), Instant::now()));
                    if let Some(msgs) = built(
                        "could not ask for the data",
                        stage
                            .get_svc_processor_mut::<ClipChannel>()
                            .map(|c| c.0.initiate_paste(id)),
                    ) {
                        send(stage, out, msgs)?;
                    }
                }
            }
            ToWorker::ClipFetchFiles => {
                if let Some(id) = self.remote.file_list {
                    self.pending = Some((Pending::Files, Instant::now()));
                    if let Some(msgs) = built(
                        "could not ask for the file list",
                        stage
                            .get_svc_processor_mut::<ClipChannel>()
                            .map(|c| c.0.initiate_paste(id)),
                    ) {
                        send(stage, out, msgs)?;
                    }
                }
            }
            ToWorker::ClipDownload { dir } => {
                self.start_download(PathBuf::from(dir), stage, out)?
            }
            ToWorker::ClipData { kind, data } => {
                // A response without a request (or for another kind) does not go to the server: the
                // library would send it as a response to a request that never happened.
                if !self.answered(*kind) {
                    crate::log("clipboard: skipped application data without a server request");
                    return Ok(true);
                }
                let resp = encode_clip_payload(*kind, data.clone())
                    .unwrap_or_else(FormatDataResponse::new_error);
                self.respond_format(stage, out, resp)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Sends the current announcement to the server if it has not got it yet and the channel is
    /// ready for it. Called after every announcement from the application and after the channel
    /// initialization ends.
    fn flush_announcement(
        &mut self,
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
    ) -> anyhow::Result<()> {
        let Some(announced) = self.take_unsent_announcement() else {
            return Ok(());
        };
        match announced {
            Announced::Formats(kinds) => {
                if self.send_formats(&kinds, stage, out)? {
                    crate::log(format!(
                        "clipboard: announced to the server: {}",
                        kinds_label(&kinds, false)
                    ));
                }
                Ok(())
            }
            Announced::Files(paths) => {
                self.begin_listing(paths);
                Ok(())
            }
        }
    }

    /// Returns the announcement the server has not got yet, if the channel is already ready for it,
    /// and marks it as sent.
    fn take_unsent_announcement(&mut self) -> Option<Announced> {
        if self.in_sync {
            return None;
        }
        let announced = self.announced.clone()?;
        if !can_send(self.phase, matches!(announced, Announced::Files(_))) {
            return None;
        }
        self.in_sync = true;
        Some(announced)
    }

    /// Sends the format list to the server; `false` when the library did not build it (a log
    /// entry).
    fn send_formats(
        &mut self,
        kinds: &[ClipKind],
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
    ) -> anyhow::Result<bool> {
        let formats: Vec<ClipboardFormat> = kinds
            .iter()
            .map(|k| match k {
                ClipKind::Text => ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
                ClipKind::Html => ClipboardFormat::new(ClipboardFormatId(HTML_FORMAT_ID))
                    .with_name(ClipboardFormatName::HTML),
                ClipKind::Image => ClipboardFormat::new(ClipboardFormatId::CF_DIB),
            })
            .collect();
        self.local_files.clear();
        // The file enumeration from the previous announcement is already stale.
        self.listing = self.listing.wrapping_add(1);
        match built(
            "could not build the format list",
            stage
                .get_svc_processor_mut::<ClipChannel>()
                .map(|c| c.0.initiate_copy(&formats)),
        ) {
            Some(msgs) => send(stage, out, msgs).map(|()| true),
            None => Ok(false),
        }
    }

    /// Starts enumerating local files in a helper thread: up to 5000 system calls on a slow network
    /// share would hold up the image and input of the session in the main loop. The result comes
    /// back as `ClipEvent::LocalFiles`. Until then the server does not get the files of the
    /// previous announcement.
    fn begin_listing(&mut self, paths: Vec<String>) {
        self.local_files.clear();
        // A read stuck on a network share must not hold up the files announced now.
        self.reading = false;
        self.listing = self.listing.wrapping_add(1);
        let Some(tx) = self.events.clone() else {
            return;
        };
        let listing = self.listing;
        let work = move || {
            let files = build_local_files(&paths);
            let _ = tx.send(ClipEvent::LocalFiles { listing, files });
        };
        if let Err(e) = std::thread::Builder::new()
            .name("clipboard-files".into())
            .spawn(work)
        {
            crate::log(format!("clipboard: could not start listing files: {e}"));
        }
    }

    /// Result of enumerating local files: descriptors to send to the server, or `None` when the
    /// result is stale (a newer announcement arrived in the meantime).
    fn listing_ready(&mut self, listing: u64, files: LocalFiles) -> Option<Vec<FileDescriptor>> {
        if listing != self.listing {
            return None;
        }
        let LocalFiles {
            descs,
            entries,
            skipped,
        } = files;
        if skipped > 0 {
            notice(lang::tr!(
                "Skipped {skipped} items (links, names that are too long, nesting that is too deep or unreadable folders, limit {MAX_ENTRIES}).",
                "Pominięto {skipped} elementów (dowiązania, zbyt długie nazwy, zbyt głęboko zagnieżdżone albo nieczytelne katalogi, limit {MAX_ENTRIES})."
            ));
        }
        self.local_files = entries;
        Some(descs)
    }

    fn send_file_list(
        &mut self,
        descs: Vec<FileDescriptor>,
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
    ) -> anyhow::Result<()> {
        if descs.is_empty() {
            // Nothing to show the server: we announce an empty clipboard instead of leaving the
            // previous list.
            return self.send_formats(&[], stage, out).map(|_| ());
        }
        crate::log(format!(
            "clipboard: announced files to the server ({})",
            descs.len()
        ));
        if let Some(msgs) = built(
            "could not build the file list",
            stage
                .get_svc_processor_mut::<ClipChannel>()
                .map(|c| c.0.initiate_file_copy(descs)),
        ) {
            send(stage, out, msgs)?;
        } else {
            // The server did not get the list, so it must not get the files by index either.
            self.local_files.clear();
            notice(lang::pick(
                "The server does not support file transfer through the clipboard.",
                "Serwer nie obsługuje przesyłania plików przez schowek.",
            ));
        }
        Ok(())
    }

    /// A newer local clipboard ends the download of files from the server: its result would replace
    /// what the user has just copied.
    fn drop_download_for_local_change(&mut self) {
        if self.download.is_some() {
            self.abort_download(lang::pick(
                "The local clipboard changed, the file download was interrupted.",
                "Schowek lokalny się zmienił, przerwano pobieranie plików.",
            ));
        }
    }

    /// Whether to pass the server's request for data to the application. Another request before the
    /// answer to the previous one (and before `APP_TIMEOUT`) is refused.
    fn accept_request(&mut self, kind: ClipKind, now: Instant) -> bool {
        if self
            .awaiting_app
            .is_some_and(|(_, at)| now.saturating_duration_since(at) < APP_TIMEOUT)
        {
            if !std::mem::replace(&mut self.refusal_logged, true) {
                crate::log(
                    "clipboard: the server asks for data before the previous request was answered, refused",
                );
            }
            return false;
        }
        self.awaiting_app = Some((kind, now));
        self.refusal_logged = false;
        true
    }

    /// Whether the data from the application answers the passed server request; closes it.
    fn answered(&mut self, kind: ClipKind) -> bool {
        if self.awaiting_app.is_some_and(|(k, _)| k == kind) {
            self.awaiting_app = None;
            true
        } else {
            false
        }
    }

    /// Called on every pass of the loop: watches the time limits of the file download and of
    /// clipboard data.
    pub fn tick(&mut self) {
        if self
            .pending
            .is_some_and(|(_, at)| at.elapsed() > DATA_TIMEOUT)
        {
            self.pending = None;
            crate::log(
                "clipboard: the server did not answer in time, the data request was skipped",
            );
        }
        if self
            .download
            .as_ref()
            .is_some_and(|d| d.last.elapsed() > FILE_TIMEOUT)
        {
            self.abort_download(lang::pick(
                "Timed out waiting for files from the server.",
                "Przekroczono czas oczekiwania na pliki z serwera.",
            ));
        }
    }

    fn respond_format(
        &self,
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
        resp: FormatDataResponse<'static>,
    ) -> anyhow::Result<()> {
        let msgs = stage
            .get_svc_processor::<ClipChannel>()
            .map(|c| c.0.submit_format_data(resp.into_owned()));
        if let Some(msgs) = built("could not send the data", msgs) {
            send(stage, out, msgs)?;
        }
        Ok(())
    }

    fn on_data_response(&mut self, data: Option<Vec<u8>>) {
        let Some((Pending::Data(kind), _)) = self.pending.take() else {
            return;
        };
        let Some(bytes) = data.filter(|d| d.len() <= DATA_LIMIT) else {
            crate::log(format!(
                "clipboard: the server sent no data ({}) or it exceeded the limit",
                kinds_label(&[kind], false)
            ));
            return;
        };
        crate::log(format!(
            "clipboard: downloaded from the server: {}, {} B",
            kinds_label(&[kind], false),
            bytes.len()
        ));
        let payload = match kind {
            ClipKind::Text => utf16le_to_string(&bytes).into_bytes(),
            ClipKind::Html => match clipfmt::cf_html_to_html(&bytes) {
                Some(h) => h.into_bytes(),
                None => return,
            },
            ClipKind::Image => bytes,
        };
        crate::emit_clip(kind, &payload);
    }

    // ---- local files served to the server ----

    /// Answers a request for a local file. The read happens in a helper thread, one at a time: a slow
    /// disk or a network share that does not answer would hold up the image and the input of the
    /// session. Its result comes back as `ClipEvent::LocalRead`.
    fn serve_file(
        &mut self,
        req: FileContentsRequest,
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
    ) -> anyhow::Result<()> {
        if self.file_requests.len() >= MAX_FILE_REQUESTS {
            let refusal = FileContentsResponse::new_error(req.stream_id);
            return self.send_file_contents(refusal, stage, out);
        }
        let entry = usize::try_from(req.index)
            .ok()
            .and_then(|i| self.local_files.get(i))
            .cloned();
        self.file_requests.push_back((entry, req));
        self.next_read(stage, out)
    }

    fn next_read(&mut self, stage: &mut ActiveStage, out: &mut Out<'_>) -> anyhow::Result<()> {
        while !self.reading
            && let Some((entry, req)) = self.file_requests.pop_front()
        {
            let stream_id = req.stream_id;
            if !entry.is_some_and(|entry| self.begin_read(entry, req)) {
                let refusal = FileContentsResponse::new_error(stream_id);
                self.send_file_contents(refusal, stage, out)?;
            }
        }
        Ok(())
    }

    /// Starts reading a local file; `false` when the thread cannot start.
    fn begin_read(&mut self, entry: LocalEntry, req: FileContentsRequest) -> bool {
        let Some(tx) = self.events.clone() else {
            return false;
        };
        let read = self.read.wrapping_add(1);
        let work = move || {
            let response = read_entry(&entry, &req)
                .unwrap_or_else(|| FileContentsResponse::new_error(req.stream_id));
            let _ = tx.send(ClipEvent::LocalRead { read, response });
        };
        let started = std::thread::Builder::new()
            .name("clipboard-read".into())
            .spawn(work);
        if let Err(e) = started {
            crate::log(format!("clipboard: could not start reading a file: {e}"));
            return false;
        }
        self.read = read;
        self.reading = true;
        true
    }

    fn send_file_contents(
        &self,
        resp: FileContentsResponse<'static>,
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
    ) -> anyhow::Result<()> {
        let msgs = stage
            .get_svc_processor::<ClipChannel>()
            .map(|c| c.0.submit_file_contents(resp));
        if let Some(msgs) = built("could not send the file contents", msgs) {
            send(stage, out, msgs)?;
        }
        Ok(())
    }

    // ---- downloading remote files ----

    fn start_download(
        &mut self,
        dir: PathBuf,
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
    ) -> anyhow::Result<()> {
        let first = self.begin_download(dir);
        self.send_request(first, stage, out)
    }

    /// Plans the download and returns the first request to the server (`None` when nothing is to be
    /// downloaded).
    fn begin_download(&mut self, dir: PathBuf) -> Option<FileContentsRequest> {
        // The newer copy wins: the previous download is aborted, it does not block the new one.
        if self.download.take().is_some() {
            notice(lang::pick(
                "The previous file download was interrupted.",
                "Przerwano poprzednie pobieranie plików.",
            ));
        }
        let (plan, total, skipped) = plan_download(&dir, &self.remote_files);
        if plan.is_empty() {
            notice(lang::pick(
                "No files to download.",
                "Brak plików do pobrania.",
            ));
            return None;
        }
        if plan.len() > MAX_ENTRIES || total > MAX_TOTAL_BYTES {
            notice(lang::tr!(
                "Too much data in the clipboard (limit {} MiB and {MAX_ENTRIES} items).",
                "Zbyt dużo danych w schowku (limit {} MiB i {MAX_ENTRIES} elementów).",
                MAX_TOTAL_BYTES / (1024 * 1024)
            ));
            return None;
        }
        if skipped > 0 {
            notice(lang::tr!(
                "Skipped {skipped} items with unsafe names.",
                "Pominięto {skipped} elementów o niebezpiecznych nazwach."
            ));
        }
        // A file system error (e.g. a full disk) ends only the download, not the whole RDP session.
        if let Err(e) = create_private_dir_all(&dir) {
            notice(lang::tr!(
                "Cannot create the download folder: {e}",
                "Nie można utworzyć katalogu pobierania: {e}"
            ));
            return None;
        }
        self.download = Some(Download {
            dir,
            plan,
            cur: 0,
            pos: 0,
            size: 0,
            out: None,
            stream: 0,
            awaiting_size: false,
            written: 0,
            last: Instant::now(),
        });
        self.advance_step()
    }

    fn abort_download(&mut self, message: &str) {
        self.download = None;
        notice(message);
    }

    fn finish_download(&mut self) {
        let Some(d) = self.download.take() else {
            return;
        };
        let mut tops: Vec<String> = Vec::new();
        for p in &d.plan {
            if let Ok(rel) = p.dest.strip_prefix(&d.dir)
                && let Some(first) = rel.components().next()
            {
                let top = d.dir.join(first).to_string_lossy().into_owned();
                if !tops.contains(&top) {
                    tops.push(top);
                }
            }
        }
        crate::emit(&FromWorker::ClipFilesDone { paths: tops });
    }

    /// Builds a file contents request for the current item of the plan and records the stream
    /// number.
    fn prepare_request(
        &mut self,
        flags: FileContentsFlags,
        position: u64,
        size: u32,
    ) -> Option<FileContentsRequest> {
        self.next_stream = self.next_stream.wrapping_add(1);
        let stream = self.next_stream;
        let d = self.download.as_mut()?;
        d.stream = stream;
        d.last = Instant::now();
        Some(FileContentsRequest {
            stream_id: stream,
            index: d.plan[d.cur].index,
            flags,
            position,
            requested_size: size,
            data_id: None,
        })
    }

    /// Sends a request if the download machine returned one.
    fn send_request(
        &mut self,
        req: Option<FileContentsRequest>,
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
    ) -> anyhow::Result<()> {
        let Some(req) = req else {
            return Ok(());
        };
        match stage
            .get_svc_processor_mut::<ClipChannel>()
            .map(|c| c.0.request_file_contents(req))
        {
            Some(Ok(msgs)) => send(stage, out, msgs),
            _ => {
                self.abort_download(lang::pick(
                    "The server does not support downloading files through the clipboard.",
                    "Serwer nie obsługuje pobierania plików przez schowek.",
                ));
                Ok(())
            }
        }
    }

    /// Moves to the next item of the plan and returns the first request; ends when the plan is
    /// over.
    fn advance_step(&mut self) -> Option<FileContentsRequest> {
        loop {
            let d = self.download.as_mut()?;
            if d.cur >= d.plan.len() {
                self.finish_download();
                return None;
            }
            let (is_dir, dest, size) = {
                let p = &d.plan[d.cur];
                (p.dir, p.dest.clone(), p.size)
            };
            if is_dir {
                if let Err(e) = create_private_dir_all(&dest) {
                    self.abort_download(&lang::tr!(
                        "Cannot create the folder: {e}",
                        "Nie można utworzyć katalogu: {e}"
                    ));
                    return None;
                }
                d.cur += 1;
                continue;
            }
            let created = dest
                .parent()
                .map(create_private_dir_all)
                .transpose()
                .and_then(|_| create_private_file(&dest));
            match created {
                Ok(f) => d.out = Some(f),
                Err(e) => {
                    self.abort_download(&lang::tr!(
                        "Cannot create the file: {e}",
                        "Nie można utworzyć pliku: {e}"
                    ));
                    return None;
                }
            }
            d.pos = 0;
            match size {
                None => {
                    d.awaiting_size = true;
                    return self.prepare_request(FileContentsFlags::SIZE, 0, 8);
                }
                Some(0) => {
                    d.out = None;
                    d.cur += 1;
                }
                Some(s) => {
                    d.size = s;
                    d.awaiting_size = false;
                    let n = u32::try_from(s.min(u64::from(FILE_CHUNK))).unwrap_or(FILE_CHUNK);
                    return self.prepare_request(FileContentsFlags::RANGE, 0, n);
                }
            }
        }
    }

    fn on_file_response(
        &mut self,
        stream_id: u32,
        data: &[u8],
        error: bool,
        stage: &mut ActiveStage,
        out: &mut Out<'_>,
    ) -> anyhow::Result<()> {
        let next = self.file_response_step(stream_id, data, error);
        self.send_request(next, stage, out)
    }

    /// Processes the server's response to a file request and returns the next request (or `None`
    /// when the download ended or was aborted).
    fn file_response_step(
        &mut self,
        stream_id: u32,
        data: &[u8],
        error: bool,
    ) -> Option<FileContentsRequest> {
        let d = self.download.as_mut()?;
        if d.stream != stream_id {
            return None;
        }
        if error {
            self.abort_download(lang::pick(
                "The server refused to read the file.",
                "Serwer odrzucił odczyt pliku.",
            ));
            return None;
        }
        d.last = Instant::now();
        if d.awaiting_size {
            let Ok(raw) = <[u8; 8]>::try_from(data) else {
                self.abort_download(lang::pick(
                    "The server sent an invalid file size.",
                    "Serwer przysłał niepoprawny rozmiar pliku.",
                ));
                return None;
            };
            let size = u64::from_le_bytes(raw);
            if size > MAX_TOTAL_BYTES.saturating_sub(d.written) {
                self.abort_download(lang::pick(
                    "The file exceeds the clipboard size limit.",
                    "Plik przekracza limit rozmiaru schowka.",
                ));
                return None;
            }
            d.size = size;
            d.awaiting_size = false;
            if size == 0 {
                d.out = None;
                d.cur += 1;
                return self.advance_step();
            }
            let n = u32::try_from(size.min(u64::from(FILE_CHUNK))).unwrap_or(FILE_CHUNK);
            return self.prepare_request(FileContentsFlags::RANGE, 0, n);
        }
        let remaining = d.size.saturating_sub(d.pos);
        let take = usize::try_from(remaining.min(data.len() as u64)).unwrap_or(0);
        if take == 0 {
            self.abort_download(lang::pick(
                "The server sent an empty file chunk.",
                "Serwer przysłał pustą porcję pliku.",
            ));
            return None;
        }
        // We check the limit before writing, so that nothing above it reaches the disk.
        if d.written.saturating_add(take as u64) > MAX_TOTAL_BYTES {
            self.abort_download(lang::pick(
                "The clipboard size limit was exceeded.",
                "Przekroczono limit rozmiaru schowka.",
            ));
            return None;
        }
        let write = d.out.as_mut().map(|f| f.write_all(&data[..take]));
        if !matches!(write, Some(Ok(()))) {
            self.abort_download(lang::pick(
                "Cannot write the downloaded file.",
                "Nie można zapisać pobieranego pliku.",
            ));
            return None;
        }
        d.pos += take as u64;
        d.written += take as u64;
        if d.pos >= d.size {
            d.out = None;
            d.cur += 1;
            self.advance_step()
        } else {
            let (pos, n) = (
                d.pos,
                u32::try_from((d.size - d.pos).min(u64::from(FILE_CHUNK))).unwrap_or(FILE_CHUNK),
            );
            self.prepare_request(FileContentsFlags::RANGE, pos, n)
        }
    }
}

/// Directory for files from the remote clipboard (with the missing parents). On Unix for the owner
/// only (0700), like the session log directory: the files stay there until the next start of the
/// application.
fn create_private_dir_all(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// A file from the remote clipboard; on Unix for the owner only (0600). An existing file with the
/// same name (a repeated name on the server's list) is overwritten, as by `File::create`.
fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

fn describe_remote(files: &[FileDescriptor]) -> Vec<RemoteFile> {
    files
        .iter()
        .map(|f| {
            let rel = f.relative_path.as_deref().unwrap_or("").replace('\\', "/");
            let path = if rel.is_empty() {
                f.name.clone()
            } else {
                format!("{rel}/{}", f.name)
            };
            RemoteFile {
                path,
                size: f.file_size.unwrap_or(0),
                dir: f
                    .attributes
                    .is_some_and(|a| a.contains(ClipboardFileAttributes::DIRECTORY)),
            }
        })
        .collect()
}

/// Download plan: safe target paths under `dir`. Also returns the total known size and the number
/// skipped.
fn plan_download(dir: &Path, files: &[FileDescriptor]) -> (Vec<Planned>, u64, usize) {
    let mut plan = Vec::new();
    let (mut total, mut skipped) = (0u64, 0usize);
    for (i, f) in files.iter().enumerate() {
        let Some(rel) = clipfmt::safe_relative_path(f.relative_path.as_deref(), &f.name) else {
            skipped += 1;
            continue;
        };
        let Ok(index) = i32::try_from(i) else {
            skipped += 1;
            continue;
        };
        let dir_entry = f
            .attributes
            .is_some_and(|a| a.contains(ClipboardFileAttributes::DIRECTORY));
        total = total.saturating_add(f.file_size.unwrap_or(0));
        plan.push(Planned {
            index,
            dest: dir.join(rel),
            size: f.file_size,
            dir: dir_entry,
        });
    }
    (plan, total, skipped)
}

/// Descriptors of local files and directories (recursively) together with the entries to serve by
/// index. The descriptor index must match the entry index, which is why we skip everything the
/// library could reject.
fn build_local_files(paths: &[String]) -> LocalFiles {
    let (mut descs, mut entries, mut skipped) = (Vec::new(), Vec::new(), 0usize);
    for p in paths {
        walk(Path::new(p), "", 0, &mut descs, &mut entries, &mut skipped);
    }
    LocalFiles {
        descs,
        entries,
        skipped,
    }
}

fn walk(
    path: &Path,
    rel: &str,
    depth: usize,
    descs: &mut Vec<FileDescriptor>,
    entries: &mut Vec<LocalEntry>,
    skipped: &mut usize,
) {
    // We check the limit before the system call: once it is reached the rest of the tree is only
    // counted as skipped, without touching the disk or the network share.
    if entries.len() >= MAX_ENTRIES {
        *skipped += 1;
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        *skipped += 1;
        return;
    };
    let ft = meta.file_type();
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    // The name field on the wire has 260 UTF-16 units; characters outside the BMP take two each.
    let wire_len = if rel.is_empty() {
        name.encode_utf16().count()
    } else {
        rel.encode_utf16().count() + 1 + name.encode_utf16().count()
    };
    let first = if rel.is_empty() { name } else { rel };
    if ft.is_symlink()
        || !(ft.is_dir() || ft.is_file())
        || name.is_empty()
        || wire_len > MAX_WIRE_NAME
        || wire_looks_absolute(first)
    {
        *skipped += 1;
        return;
    }
    let mut desc = FileDescriptor::new(name);
    if !rel.is_empty() {
        desc = desc.with_relative_path(rel);
    }
    if ft.is_dir() {
        desc = desc.with_attributes(ClipboardFileAttributes::DIRECTORY);
    } else {
        desc = desc.with_file_size(meta.len());
    }
    descs.push(desc);
    entries.push(LocalEntry {
        path: path.to_owned(),
        is_dir: ft.is_dir(),
        id: file_id(&meta),
    });
    if ft.is_dir() && depth >= MAX_DEPTH {
        // The children of a directory this deep will not get on the list: we count them as skipped.
        if fs::read_dir(path).is_ok_and(|mut r| r.next().is_some()) {
            *skipped += 1;
        }
    } else if ft.is_dir() {
        let child_rel = if rel.is_empty() {
            name.to_owned()
        } else {
            format!("{rel}\\{name}")
        };
        let Ok(rd) = fs::read_dir(path) else {
            *skipped += 1;
            return;
        };
        let mut children: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        children.sort();
        for c in children {
            walk(&c, &child_rel, depth + 1, descs, entries, skipped);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mrm-clip-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn range(index: i32, position: u64, size: u32) -> FileContentsRequest {
        FileContentsRequest {
            stream_id: 7,
            index,
            flags: FileContentsFlags::RANGE,
            position,
            requested_size: size,
            data_id: None,
        }
    }

    #[test]
    fn announcements_wait_for_the_server_and_files_for_a_ready_channel() {
        // Before the server reports readiness nothing is sent (earlier it was lost).
        assert!(!can_send(Phase::Waiting, false));
        assert!(!can_send(Phase::Waiting, true));
        // During initialization formats can be announced, but not a file list.
        assert!(can_send(Phase::Initializing, false));
        assert!(!can_send(Phase::Initializing, true));
        assert!(can_send(Phase::Ready, false));
        assert!(can_send(Phase::Ready, true));
        assert_eq!(ClipState::new().phase, Phase::Waiting);
    }

    #[test]
    fn log_labels_name_kinds_without_content() {
        assert_eq!(kinds_label(&[], false), "nothing");
        assert_eq!(
            kinds_label(&[ClipKind::Text, ClipKind::Image], true),
            "text, image, files"
        );
    }

    #[test]
    fn utf16_decoding_stops_at_nul() {
        let bytes: Vec<u8> = "zażółć\0śmieci"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(utf16le_to_string(&bytes), "zażółć");
        assert_eq!(utf16le_to_string(&[0x41, 0x00, 0x42]), "A");
    }

    #[test]
    fn payload_encoding_rejects_empty_and_oversized() {
        assert!(encode_clip_payload(ClipKind::Text, Vec::new()).is_none());
        assert!(encode_clip_payload(ClipKind::Image, vec![0; DATA_LIMIT + 1]).is_none());
        assert!(encode_clip_payload(ClipKind::Html, b"<b>x</b>".to_vec()).is_some());
    }

    #[test]
    fn remote_format_detection() {
        let list = [
            ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
            ClipboardFormat::new(ClipboardFormatId(0xC100)).with_name(ClipboardFormatName::HTML),
            ClipboardFormat::new(ClipboardFormatId(0xC101))
                .with_name(ClipboardFormatName::FILE_LIST),
            ClipboardFormat::new(ClipboardFormatId::CF_DIBV5),
        ];
        let r = RemoteFormats::from_list(&list);
        assert_eq!(
            r.kinds(),
            vec![ClipKind::Text, ClipKind::Html, ClipKind::Image]
        );
        assert_eq!(r.file_list, Some(ClipboardFormatId(0xC101)));
        assert_eq!(r.dib, Some(ClipboardFormatId::CF_DIBV5));
    }

    #[test]
    fn local_files_are_walked_with_relative_paths_and_symlinks_skipped() {
        let root = tmp("walk");
        fs::create_dir_all(root.join("bundle/pod")).unwrap();
        fs::write(root.join("bundle/a.txt"), b"abc").unwrap();
        fs::write(root.join("bundle/pod/b.txt"), b"de").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hostname", root.join("bundle/link")).unwrap();
        let LocalFiles {
            descs,
            entries,
            skipped,
        } = build_local_files(&[root.join("bundle").to_string_lossy().into_owned()]);
        assert_eq!(
            descs.len(),
            entries.len(),
            "descriptor and entry indexes must match"
        );
        let names: Vec<(String, Option<String>)> = descs
            .iter()
            .map(|d| (d.name.clone(), d.relative_path.clone()))
            .collect();
        assert!(names.contains(&("bundle".into(), None)));
        assert!(names.contains(&("a.txt".into(), Some("bundle".into()))));
        assert!(names.contains(&("b.txt".into(), Some("bundle\\pod".into()))));
        // The link is created only on Unix; on other systems nothing is skipped.
        assert_eq!(skipped, usize::from(cfg!(unix)));
        assert!(!names.iter().any(|(n, _)| n == "link"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn directories_deeper_than_the_limit_are_counted_as_skipped() {
        let root = tmp("deep");
        let mut dir = root.clone();
        for _ in 0..=MAX_DEPTH + 2 {
            dir = dir.join("d");
        }
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("f.txt"), b"x").unwrap();
        let LocalFiles { skipped, .. } =
            build_local_files(&[root.join("d").to_string_lossy().into_owned()]);
        assert!(skipped > 0);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn wire_names_that_look_absolute_are_recognised() {
        assert!(wire_looks_absolute("C:"));
        assert!(wire_looks_absolute("\\\\server"));
        assert!(wire_looks_absolute("/etc"));
        assert!(!wire_looks_absolute("data"));
    }

    // Unix only: Windows does not allow creating a directory with a colon in its name or a path
    // this long.
    #[cfg(unix)]
    #[test]
    fn names_the_library_would_drop_are_skipped_so_indexes_stay_aligned() {
        let root = tmp("wire");
        // The name on the wire is "d1\\d2\\file": 191 characters, but 380 UTF-16 units (characters
        // outside the BMP take two each), which is over the field limit. A single name in Linux has
        // at most 255 bytes.
        let part: String = std::iter::repeat_n('\u{1F600}', 63).collect();
        let deep = root.join(&part).join(&part);
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join(&part), b"x").unwrap();
        fs::create_dir_all(root.join("a:data")).unwrap();
        fs::write(root.join("a:data").join("w.txt"), b"w").unwrap();
        fs::write(root.join("ok.txt"), b"ok").unwrap();
        let LocalFiles {
            descs,
            entries,
            skipped,
        } = build_local_files(&[
            root.join(&part).to_string_lossy().into_owned(),
            root.join("a:data").to_string_lossy().into_owned(),
            root.join("ok.txt").to_string_lossy().into_owned(),
        ]);
        // Skipped: the file with a name too long for the wire and the "a:data" directory (together
        // with its contents).
        assert_eq!(skipped, 2);
        assert_eq!(descs.len(), entries.len());
        let names: Vec<_> = entries
            .iter()
            .map(|e| e.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [part.clone(), part, "ok.txt".into()]);
    }

    #[cfg(unix)]
    #[test]
    fn file_swapped_after_announcement_is_not_served() {
        let root = tmp("swap");
        fs::write(root.join("public.txt"), b"public data").unwrap();
        fs::write(root.join("hidden.txt"), b"hidden data").unwrap();
        let LocalFiles { entries, .. } =
            build_local_files(&[root.join("public.txt").to_string_lossy().into_owned()]);
        let st = ClipState {
            local_files: entries,
            ..Default::default()
        };
        assert!(st.read_local(&range(0, 0, 5)).is_some());
        fs::remove_file(root.join("public.txt")).unwrap();
        std::os::unix::fs::symlink(root.join("hidden.txt"), root.join("public.txt")).unwrap();
        assert!(st.read_local(&range(0, 0, 5)).is_none());
        // Replacing by a `rename` of another existing file is rejected too.
        fs::remove_file(root.join("public.txt")).unwrap();
        fs::rename(root.join("hidden.txt"), root.join("public.txt")).unwrap();
        assert!(st.read_local(&range(0, 0, 5)).is_none());
    }

    impl ClipState {
        /// The answer of the reading thread, without the queue.
        fn read_local(&self, req: &FileContentsRequest) -> Option<FileContentsResponse<'static>> {
            read_entry(self.local_files.get(usize::try_from(req.index).ok()?)?, req)
        }
    }

    #[test]
    fn a_file_is_read_in_a_thread_and_the_answer_comes_as_an_event() {
        let root = tmp("thread");
        fs::write(root.join("a.bin"), b"0123456789").unwrap();
        let LocalFiles { entries, .. } =
            build_local_files(&[root.join("a.bin").to_string_lossy().into_owned()]);
        let (tx, rx) = std::sync::mpsc::channel();
        let mut st = ClipState::with_events(tx);
        assert!(st.begin_read(entries[0].clone(), range(0, 3, 4)));
        assert!(st.reading);
        let Ok(ClipEvent::LocalRead { read, response }) = rx.recv_timeout(Duration::from_secs(5))
        else {
            panic!("no answer");
        };
        assert_eq!((read, response.data()), (st.read, &b"3456"[..]));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn serving_is_limited_to_announced_regular_files() {
        let root = tmp("serve");
        fs::write(root.join("a.bin"), (0u8..100).collect::<Vec<_>>()).unwrap();
        fs::create_dir_all(root.join("d")).unwrap();
        let LocalFiles { entries, .. } = build_local_files(&[
            root.join("a.bin").to_string_lossy().into_owned(),
            root.join("d").to_string_lossy().into_owned(),
        ]);
        let st = ClipState {
            local_files: entries,
            ..Default::default()
        };

        let r = st.read_local(&range(0, 10, 5)).unwrap();
        assert_eq!(r.data(), &[10, 11, 12, 13, 14]);
        // A range that reaches beyond the file returns as much as there is.
        assert_eq!(st.read_local(&range(0, 98, 50)).unwrap().data(), &[98, 99]);
        let size = FileContentsRequest {
            flags: FileContentsFlags::SIZE,
            ..range(0, 0, 8)
        };
        assert_eq!(st.read_local(&size).unwrap().data_as_size().unwrap(), 100);
        // An index outside the list, a negative one, a directory.
        assert!(st.read_local(&range(2, 0, 1)).is_none());
        assert!(st.read_local(&range(-1, 0, 1)).is_none());
        assert!(st.read_local(&range(1, 0, 1)).is_none());
        // A file replaced with a link after the announcement is not served.
        #[cfg(unix)]
        {
            fs::remove_file(root.join("a.bin")).unwrap();
            std::os::unix::fs::symlink("/etc/hostname", root.join("a.bin")).unwrap();
            assert!(st.read_local(&range(0, 0, 4)).is_none());
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn download_plan_skips_traversal_and_keeps_indexes() {
        let files = vec![
            FileDescriptor::new("ok.txt").with_file_size(5),
            FileDescriptor::new("..").with_attributes(ClipboardFileAttributes::DIRECTORY),
            FileDescriptor::new("bad.txt").with_relative_path("..\\outside"),
            FileDescriptor::new("c.txt")
                .with_relative_path("good\\dir")
                .with_file_size(7),
            FileDescriptor::new("nul"),
        ];
        let dir = Path::new("/tmp/downloaded");
        let (plan, total, skipped) = plan_download(dir, &files);
        assert_eq!(skipped, 3);
        assert_eq!(total, 12);
        assert_eq!(plan.len(), 2);
        assert_eq!((plan[0].index, plan[1].index), (0, 3));
        assert_eq!(plan[1].dest, dir.join("good/dir/c.txt"));
        assert!(plan.iter().all(|p| p.dest.starts_with(dir)));
    }

    #[test]
    fn remote_listing_uses_forward_slashes() {
        let files = [
            FileDescriptor::new("k").with_attributes(ClipboardFileAttributes::DIRECTORY),
            FileDescriptor::new("a.txt")
                .with_relative_path("k\\s")
                .with_file_size(3),
        ];
        let d = describe_remote(&files);
        assert_eq!(
            d[0],
            RemoteFile {
                path: "k".into(),
                size: 0,
                dir: true
            }
        );
        assert_eq!(
            d[1],
            RemoteFile {
                path: "k/s/a.txt".into(),
                size: 3,
                dir: false
            }
        );
    }

    // ---- channel phase machine (Phase) ----

    fn announced_state(announced: Option<Announced>) -> ClipState {
        ClipState {
            announced,
            ..Default::default()
        }
    }

    #[test]
    fn init_request_without_announcement_answers_with_empty_format_list() {
        let mut st = ClipState::new();
        assert!(st.begin_init().is_empty());
        assert_eq!(st.phase, Phase::Initializing);
        assert!(
            st.in_sync,
            "an empty format list already is a sent announcement"
        );
        assert!(st.take_unsent_announcement().is_none());
    }

    #[test]
    fn formats_announced_before_server_ready_wait_and_go_with_init_response() {
        let mut st = announced_state(Some(Announced::Formats(vec![ClipKind::Text])));
        st.in_sync = false;
        // The server is not ready: the announcement waits.
        assert!(st.take_unsent_announcement().is_none());
        assert!(!st.in_sync);
        // The response to the initialization carries the remembered formats and counts the
        // announcement as sent.
        assert_eq!(st.begin_init(), vec![ClipKind::Text]);
        assert!(st.in_sync);
        st.phase = Phase::Ready;
        assert!(st.take_unsent_announcement().is_none());
    }

    #[test]
    fn file_announcement_waits_for_ready_and_is_sent_once() {
        let files = Announced::Files(vec!["/tmp/a".into()]);
        let mut st = announced_state(Some(files.clone()));
        st.in_sync = false;
        assert!(st.take_unsent_announcement().is_none());
        // The initialization goes with an empty format list, and the files stay in the queue.
        assert!(st.begin_init().is_empty());
        assert!(!st.in_sync);
        assert!(st.take_unsent_announcement().is_none());
        // After `Ready` the file list goes out once.
        st.phase = Phase::Ready;
        assert_eq!(st.take_unsent_announcement(), Some(files));
        assert!(st.in_sync);
        assert!(st.take_unsent_announcement().is_none());
    }

    #[test]
    fn new_announcement_in_ready_phase_goes_out_immediately() {
        let mut st = ClipState {
            phase: Phase::Ready,
            in_sync: true,
            ..Default::default()
        };
        st.announced = Some(Announced::Formats(vec![ClipKind::Html]));
        st.in_sync = false;
        assert_eq!(
            st.take_unsent_announcement(),
            Some(Announced::Formats(vec![ClipKind::Html]))
        );
    }

    // ---- downloading files from the server ----

    fn emitted() -> Vec<FromWorker> {
        crate::EMITTED.with(|e| std::mem::take(&mut *e.borrow_mut()))
    }

    fn notices() -> Vec<String> {
        emitted()
            .into_iter()
            .filter_map(|e| match e {
                FromWorker::Notice { message } => Some(message),
                _ => None,
            })
            .collect()
    }

    fn remote_file(rel: Option<&str>, name: &str, size: Option<u64>) -> FileDescriptor {
        let mut d = FileDescriptor::new(name);
        if let Some(r) = rel {
            d = d.with_relative_path(r);
        }
        if let Some(s) = size {
            d = d.with_file_size(s);
        }
        d
    }

    fn state_with(files: Vec<FileDescriptor>) -> ClipState {
        ClipState {
            remote_files: files,
            ..Default::default()
        }
    }

    /// The download request should point at the plan item with the given index, the kind and the
    /// range.
    fn expect(
        req: &Option<FileContentsRequest>,
        index: i32,
        flags: FileContentsFlags,
        pos: u64,
        n: u32,
    ) -> u32 {
        let r = req.as_ref().expect("expected a request to the server");
        assert_eq!(
            (r.index, r.flags, r.position, r.requested_size),
            (index, flags, pos, n)
        );
        r.stream_id
    }

    #[test]
    fn download_of_several_files_runs_to_completion() {
        let dir = tmp("dl-ok");
        let big = u64::from(FILE_CHUNK) + 10;
        let mut st = state_with(vec![
            FileDescriptor::new("k").with_attributes(ClipboardFileAttributes::DIRECTORY),
            remote_file(Some("k"), "a.txt", Some(3)),
            remote_file(None, "b.txt", None),
            remote_file(None, "empty.txt", Some(0)),
            remote_file(None, "big.bin", Some(big)),
        ]);
        let _ = emitted();
        // The directory is created right away, the first request concerns a.txt.
        let req = st.begin_download(dir.clone());
        assert!(dir.join("k").is_dir());
        let id = expect(&req, 1, FileContentsFlags::RANGE, 0, 3);
        // a.txt: one chunk, then b.txt of unknown size: first a question about the size.
        let req = st.file_response_step(id, b"abc", false);
        let id = expect(&req, 2, FileContentsFlags::SIZE, 0, 8);
        let req = st.file_response_step(id, &5u64.to_le_bytes(), false);
        let id = expect(&req, 2, FileContentsFlags::RANGE, 0, 5);
        // b.txt finished, empty.txt skipped without a request, big.bin goes in two chunks.
        let req = st.file_response_step(id, b"hello", false);
        let id = expect(&req, 4, FileContentsFlags::RANGE, 0, FILE_CHUNK);
        let req = st.file_response_step(id, &vec![7u8; FILE_CHUNK as usize], false);
        let id = expect(&req, 4, FileContentsFlags::RANGE, u64::from(FILE_CHUNK), 10);
        assert!(st.file_response_step(id, &[8u8; 10], false).is_none());
        assert!(
            st.download.is_none(),
            "after the last file the download ends"
        );

        assert_eq!(fs::read(dir.join("k/a.txt")).unwrap(), b"abc");
        assert_eq!(fs::read(dir.join("b.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(dir.join("empty.txt")).unwrap().len(), 0);
        assert_eq!(fs::read(dir.join("big.bin")).unwrap().len() as u64, big);
        let done: Vec<_> = emitted()
            .into_iter()
            .filter_map(|e| match e {
                FromWorker::ClipFilesDone { paths } => Some(paths),
                _ => None,
            })
            .collect();
        let tops = |names: &[&str]| -> Vec<String> {
            names
                .iter()
                .map(|n| dir.join(n).to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(done, vec![tops(&["k", "b.txt", "empty.txt", "big.bin"])]);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn download_over_total_size_limit_is_refused_before_any_request() {
        let dir = tmp("dl-total");
        let half = MAX_TOTAL_BYTES / 2 + 1;
        let mut st = state_with(vec![
            remote_file(None, "a", Some(half)),
            remote_file(None, "b", Some(half)),
        ]);
        let _ = emitted();
        assert!(st.begin_download(dir.join("cel")).is_none());
        assert!(st.download.is_none());
        assert!(
            !dir.join("cel").exists(),
            "the directory is not created for a rejected plan"
        );
        assert!(notices().iter().any(|n| n.starts_with("Too much data")));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn download_over_entry_limit_is_refused() {
        let dir = tmp("dl-count");
        let files = (0..=MAX_ENTRIES)
            .map(|i| remote_file(None, &format!("p{i}"), Some(1)))
            .collect();
        let mut st = state_with(files);
        let _ = emitted();
        assert!(st.begin_download(dir.join("cel")).is_none());
        assert!(st.download.is_none());
        assert!(notices().iter().any(|n| n.starts_with("Too much data")));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn download_with_exactly_max_entries_is_accepted() {
        let dir = tmp("dl-count-ok");
        // Directories need no requests to the server, so the whole plan goes through without
        // responses.
        let files = (0..MAX_ENTRIES)
            .map(|i| {
                FileDescriptor::new(format!("d{i}"))
                    .with_attributes(ClipboardFileAttributes::DIRECTORY)
            })
            .collect();
        let mut st = state_with(files);
        let _ = emitted();
        assert!(st.begin_download(dir.clone()).is_none());
        assert!(st.download.is_none());
        assert!(dir.join("d0").is_dir() && dir.join(format!("d{}", MAX_ENTRIES - 1)).is_dir());
        assert!(!notices().iter().any(|n| n.starts_with("Too much data")));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn names_rejected_by_safe_relative_path_are_skipped_with_notice() {
        let dir = tmp("dl-names");
        let mut st = state_with(vec![
            remote_file(Some("..\\outside"), "bad.txt", Some(1)),
            remote_file(None, "good.txt", Some(2)),
        ]);
        let _ = emitted();
        let req = st.begin_download(dir.clone());
        // The index on the server's list stays 1, even though item 0 dropped out of the plan.
        expect(&req, 1, FileContentsFlags::RANGE, 0, 2);
        assert!(notices().iter().any(|n| n.contains("unsafe names")));
        assert!(!dir.parent().unwrap().join("outside").exists());

        // When all names are rejected, there is nothing to download.
        let mut st = state_with(vec![remote_file(None, "..", None)]);
        let _ = emitted();
        assert!(st.begin_download(dir.clone()).is_none());
        assert!(st.download.is_none());
        assert!(notices().contains(&"No files to download.".to_string()));
        let _ = fs::remove_dir_all(dir);
    }

    fn started(name: &str, files: Vec<FileDescriptor>) -> (ClipState, PathBuf, u32) {
        let dir = tmp(name);
        let mut st = state_with(files);
        let req = st.begin_download(dir.clone());
        let id = req.as_ref().expect("the first request").stream_id;
        let _ = emitted();
        (st, dir, id)
    }

    #[test]
    fn server_sending_more_than_declared_is_truncated_to_the_declared_size() {
        let (mut st, dir, id) = started("dl-more", vec![remote_file(None, "a.txt", Some(3))]);
        assert!(st.file_response_step(id, b"abcdefghij", false).is_none());
        assert!(st.download.is_none());
        assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"abc");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn server_sending_less_than_declared_gets_a_request_for_the_rest() {
        let (mut st, dir, id) = started("dl-less", vec![remote_file(None, "a.txt", Some(10))]);
        let req = st.file_response_step(id, b"abcd", false);
        expect(&req, 0, FileContentsFlags::RANGE, 4, 6);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn empty_chunk_malformed_size_and_oversized_size_abort_the_download() {
        let (mut st, dir, id) = started("dl-bad", vec![remote_file(None, "a.txt", Some(10))]);
        assert!(st.file_response_step(id, b"", false).is_none());
        assert!(st.download.is_none());
        assert!(notices().iter().any(|n| n.contains("empty file chunk")));

        let mut st = state_with(vec![remote_file(None, "b.txt", None)]);
        let id = st.begin_download(dir.clone()).unwrap().stream_id;
        let _ = emitted();
        // A response with a size other than 8 bytes.
        assert!(st.file_response_step(id, &[1, 2, 3], false).is_none());
        assert!(st.download.is_none());
        assert!(notices().iter().any(|n| n.contains("invalid file size")));

        // A size over the remaining total budget (without writing gigabytes: we set the counter).
        let mut st = state_with(vec![remote_file(None, "c.txt", None)]);
        let id = st.begin_download(dir.clone()).unwrap().stream_id;
        st.download.as_mut().unwrap().written = MAX_TOTAL_BYTES - 10;
        let _ = emitted();
        assert!(
            st.file_response_step(id, &11u64.to_le_bytes(), false)
                .is_none()
        );
        assert!(st.download.is_none());
        assert!(
            notices()
                .iter()
                .any(|n| n.contains("exceeds the clipboard size limit"))
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn total_budget_is_enforced_across_files_before_writing() {
        let (mut st, dir, id) = started("dl-budget", vec![remote_file(None, "a.txt", Some(5))]);
        st.download.as_mut().unwrap().written = MAX_TOTAL_BYTES - 2;
        assert!(st.file_response_step(id, b"abcde", false).is_none());
        assert!(st.download.is_none());
        assert!(notices().iter().any(|n| n.contains("clipboard size limit")));
        assert_eq!(
            fs::read(dir.join("a.txt")).unwrap().len(),
            0,
            "nothing above the limit reaches the disk"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stale_stream_is_ignored_and_server_error_aborts() {
        let (mut st, dir, id) = started("dl-stream", vec![remote_file(None, "a.txt", Some(3))]);
        assert!(
            st.file_response_step(id.wrapping_add(1), b"abc", false)
                .is_none()
        );
        assert!(
            st.download.is_some(),
            "a response from a foreign stream changes nothing"
        );
        assert_eq!(st.download.as_ref().unwrap().written, 0);
        assert!(st.file_response_step(id, b"", true).is_none());
        assert!(st.download.is_none());
        assert!(notices().iter().any(|n| n.contains("refused to read")));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn download_times_out_after_silence() {
        let (mut st, dir, _) = started("dl-timeout", vec![remote_file(None, "a.txt", Some(3))]);
        st.tick();
        assert!(st.download.is_some());
        // On a machine running for less than the time limit the monotonic clock does not reach that
        // far back.
        let Some(past) = Instant::now().checked_sub(FILE_TIMEOUT + Duration::from_secs(1)) else {
            let _ = fs::remove_dir_all(dir);
            return;
        };
        st.download.as_mut().unwrap().last = past;
        st.tick();
        assert!(st.download.is_none());
        assert!(notices().iter().any(|n| n.contains("Timed out")));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn server_gets_one_data_request_at_a_time() {
        let mut st = ClipState::new();
        let t = Instant::now();
        assert!(st.accept_request(ClipKind::Image, t));
        // Further requests before the application's answer are refused, without new tasks in the
        // application.
        for i in 1..100 {
            assert!(!st.accept_request(ClipKind::Image, t + Duration::from_millis(i)));
        }
        // Data for another kind or without a request does not go to the server.
        assert!(!st.answered(ClipKind::Text));
        assert!(st.answered(ClipKind::Image));
        assert!(!st.answered(ClipKind::Image));
        // After the answer the next request goes through.
        assert!(st.accept_request(ClipKind::Text, t + Duration::from_secs(1)));
        // An application that did not answer within `APP_TIMEOUT` does not block the clipboard
        // forever.
        assert!(st.accept_request(ClipKind::Html, t + Duration::from_secs(1) + APP_TIMEOUT));
        assert!(st.answered(ClipKind::Html));
    }

    #[test]
    fn data_request_without_answer_expires() {
        let mut st = ClipState::new();
        st.pending = Some((Pending::Data(ClipKind::Text), Instant::now()));
        st.tick();
        assert!(st.pending.is_some());
        let Some(past) = Instant::now().checked_sub(DATA_TIMEOUT + Duration::from_secs(1)) else {
            return;
        };
        st.pending = Some((Pending::Data(ClipKind::Text), past));
        st.tick();
        assert!(st.pending.is_none());
        // A late response is ignored and does not reach the application.
        let _ = emitted();
        st.on_data_response(Some(vec![b'a', 0]));
        assert!(emitted().is_empty());
    }

    #[test]
    fn malformed_server_pdu_does_not_end_the_session() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut ch = ClipChannel::new(ClipBackend { tx });
        assert!(ch.process(&[0xff, 0xff, 0x00]).unwrap().is_empty());
        assert!(ch.process(&[]).unwrap().is_empty());
        let logs: Vec<String> = emitted()
            .into_iter()
            .filter_map(|e| match e {
                FromWorker::Log { message } => Some(message),
                _ => None,
            })
            .collect();
        assert_eq!(logs.len(), 2, "{logs:?}");
        assert!(logs[0].starts_with("clipboard: skipped a server message"));
    }

    #[test]
    fn temporary_directory_does_not_reveal_the_local_account() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let backend = ClipBackend { tx };
        assert_eq!(backend.temporary_directory(), "C:\\Windows\\Temp");
        // It fits in the PDU field, so the first format list always goes out.
        assert!(
            ironrdp_cliprdr::pdu::ClientTemporaryDirectory::new(backend.temporary_directory())
                .is_ok()
        );
    }

    #[cfg(unix)]
    #[test]
    fn downloaded_files_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tmp("dl-private");
        let dir = root.join("clip").join("s").join("0");
        let mut st = state_with(vec![remote_file(Some("k"), "a.txt", Some(3))]);
        let req = st.begin_download(dir.clone());
        let id = expect(&req, 0, FileContentsFlags::RANGE, 0, 3);
        assert!(st.file_response_step(id, b"abc", false).is_none());
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        for d in [root.join("clip"), dir.clone(), dir.join("k")] {
            assert_eq!(mode(&d), 0o700, "{}", d.display());
        }
        assert_eq!(mode(&dir.join("k/a.txt")), 0o600);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn file_listing_runs_off_the_loop_and_stale_results_are_dropped() {
        let root = tmp("listing");
        fs::write(root.join("a.txt"), b"abc").unwrap();
        let path = root.join("a.txt").to_string_lossy().into_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut st = ClipState::with_events(tx);
        st.local_files = build_local_files(std::slice::from_ref(&path)).entries;
        // A new announcement right away takes the files of the previous one from the server; the
        // result comes back through the queue.
        st.begin_listing(vec![path.clone()]);
        assert!(st.local_files.is_empty());
        let Ok(ClipEvent::LocalFiles { listing, files }) = rx.recv_timeout(Duration::from_secs(5))
        else {
            panic!("no enumeration result");
        };
        // The result of an older enumeration (a newer announcement arrived in the meantime) is
        // ignored.
        st.begin_listing(vec![path]);
        assert!(st.listing_ready(listing, files).is_none());
        assert!(st.local_files.is_empty());
        let Ok(ClipEvent::LocalFiles { listing, files }) = rx.recv_timeout(Duration::from_secs(5))
        else {
            panic!("no enumeration result");
        };
        let descs = st
            .listing_ready(listing, files)
            .expect("the current result");
        assert_eq!(descs.len(), 1);
        assert_eq!(st.local_files.len(), 1);
        let _ = fs::remove_dir_all(root);
    }
}
