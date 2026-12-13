//! H.264 decoding on Windows with the Media Foundation H.264 decoder of the system
//! (`CLSID_MSH264DecoderMFT`). Given a Direct3D 11 device manager the decoder runs on the graphics
//! card through DXVA, with any vendor whose driver offers the H.264 decoder profile (AMD, NVIDIA,
//! Intel); without it the same decoder runs in software. This module and `memlimit` are the only
//! modules of the process with `unsafe`: every call into COM, Media Foundation and Direct3D 11 is
//! `unsafe` in the `windows` crate.
//!
//! COM is initialized once per thread (multithreaded apartment, or the apartment the thread already
//! has) and Media Foundation once per process; both stay initialized until the process ends, so
//! decoders can be created and dropped at any time on the session thread.
//!
//! RDP streams have no B-frames, and the decoder runs in low latency mode, so every access unit
//! gives its picture right away. When it does not, the decoder is drained, so a picture is never
//! held back and returned for a later access unit.

use std::cell::Cell;
use std::sync::OnceLock;
use std::thread::ThreadId;

use ironrdp_egfx::decode::Yuv420Frame;
use windows::Win32::Foundation::{E_POINTER, HMODULE, RPC_E_CHANGED_MODE};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_DECODER_PROFILE_H264_VLD_NOFGT,
    D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
    D3D11_USAGE_STAGING, D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread,
    ID3D11Texture2D, ID3D11VideoDevice,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_NV12, DXGI_SAMPLE_DESC};
use windows::Win32::Media::MediaFoundation::{
    CLSID_MSH264DecoderMFT, CODECAPI_AVDecVideoAcceleration_H264, CODECAPI_AVLowLatencyMode,
    IMF2DBuffer2, IMFDXGIBuffer, IMFDXGIDeviceManager, IMFMediaBuffer, IMFMediaType, IMFSample,
    IMFTransform, MF_E_NO_MORE_TYPES, MF_E_NOTACCEPTING, MF_E_TRANSFORM_NEED_MORE_INPUT,
    MF_E_TRANSFORM_STREAM_CHANGE, MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
    MF_MT_MAJOR_TYPE, MF_MT_MINIMUM_DISPLAY_APERTURE, MF_MT_SUBTYPE, MF_SA_D3D11_AWARE, MF_VERSION,
    MF2DBuffer_LockFlags_Read, MFMediaType_Video, MFSTARTUP_NOSOCKET,
    MFSampleExtension_Discontinuity, MFT_MESSAGE_COMMAND_DRAIN, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_END_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
    MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_DATA_BUFFER_FORMAT_CHANGE,
    MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MFVideoFormat_H264,
    MFVideoFormat_NV12, MFVideoInterlace_Progressive,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::core::{HRESULT, Interface, PCSTR, s, w};

use super::{Backend, Candidate};

/// The longest side of a coded picture accepted from the decoder.
const MAX_SIDE: usize = 16384;
/// The largest coded picture area accepted from the decoder (as for the desktop size).
const MAX_AREA: usize = 8192 * 8192;
/// Output steps (pictures, stream changes) in one call before the decoder is considered stuck.
const MAX_OUTPUT_STEPS: usize = 16;
/// Output types looked at when looking for NV12.
const MAX_OUTPUT_TYPES: u32 = 64;
/// Time stamp step of the input samples (100 ns units, 60 pictures per second). The decoder needs
/// increasing time stamps, their values do not matter.
const SAMPLE_DURATION: i64 = 166_667;

/// The Media Foundation decoders, in the order of preference.
pub(crate) fn candidates() -> Vec<Candidate> {
    vec![
        Candidate::new("mf-hw", true, open_hw),
        Candidate::new("mf-sw", false, open_sw),
    ]
}

fn open_hw(_name: &str) -> Result<Box<dyn Backend>, String> {
    Ok(Box::new(MfDecoder::open(true)?))
}

fn open_sw(_name: &str) -> Result<Box<dyn Backend>, String> {
    Ok(Box::new(MfDecoder::open(false)?))
}

/// A Windows error with what was being done, e.g. "creating the decoder failed: Class not
/// registered (HRESULT 0x80040154)".
fn win_err(what: &str, e: &windows::core::Error) -> String {
    let message = e.message();
    let message = message.trim();
    let code = e.code().0 as u32;
    if message.is_empty() {
        format!("{what} failed (HRESULT 0x{code:08X})")
    } else {
        format!("{what} failed: {message} (HRESULT 0x{code:08X})")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Apartment {
    /// The multithreaded apartment, entered by this module.
    Multi,
    /// The thread was already in a single-threaded apartment; the decoder then stays on it.
    Single,
}

thread_local! {
    static APARTMENT: Cell<Option<Apartment>> = const { Cell::new(None) };
}

/// Initializes COM on the current thread once. It is never uninitialized: the thread keeps COM
/// objects of the decoders until it ends.
fn init_com() -> Result<Apartment, String> {
    if let Some(apartment) = APARTMENT.get() {
        return Ok(apartment);
    }
    // SAFETY: no reserved pointer; a call on a thread that already initialized COM is allowed
    // (S_FALSE or RPC_E_CHANGED_MODE).
    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let apartment = if hr.is_ok() {
        Apartment::Multi
    } else if hr == RPC_E_CHANGED_MODE {
        Apartment::Single
    } else {
        return Err(win_err(
            "COM initialization",
            &windows::core::Error::from_hresult(hr),
        ));
    };
    APARTMENT.set(Some(apartment));
    Ok(apartment)
}

type Out = *mut *mut std::ffi::c_void;

/// Functions of `mfplat.dll`, loaded at run time. Windows N and KN editions without the Media
/// Feature Pack (and Windows Server without Media Foundation) have no such library: a load-time
/// import would stop the whole process from starting, also without H.264, so the library is
/// looked up only here and its absence only removes these decoders.
#[derive(Clone, Copy)]
struct Mfplat {
    startup: unsafe extern "system" fn(u32, u32) -> HRESULT,
    create_sample: unsafe extern "system" fn(Out) -> HRESULT,
    create_media_type: unsafe extern "system" fn(Out) -> HRESULT,
    create_memory_buffer: unsafe extern "system" fn(u32, Out) -> HRESULT,
    create_aligned_memory_buffer: unsafe extern "system" fn(u32, u32, Out) -> HRESULT,
    create_dxgi_device_manager: unsafe extern "system" fn(*mut u32, Out) -> HRESULT,
}

impl Mfplat {
    fn load() -> Result<Self, String> {
        // SAFETY: a constant library name, searched only in the system directory; the module is
        // never freed, so the function pointers stay valid until the process ends.
        let module =
            unsafe { LoadLibraryExW(w!("mfplat.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
                .map_err(|e| win_err("loading Media Foundation (mfplat.dll)", &e))?;
        let find = |name: PCSTR| {
            // SAFETY: a valid module and a constant, NUL-terminated name.
            unsafe { GetProcAddress(module, name) }.ok_or_else(|| {
                // SAFETY: the names below are constant ASCII.
                format!("mfplat.dll has no {}", unsafe { name.display() })
            })
        };
        // SAFETY: each pointer comes from `GetProcAddress` for the named function, and the types
        // match its declaration in the Windows SDK (mfapi.h), the same as in the `windows` crate.
        unsafe {
            Ok(Self {
                startup: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn(u32, u32) -> HRESULT,
                >(find(s!("MFStartup"))?),
                create_sample: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn(Out) -> HRESULT,
                >(find(s!("MFCreateSample"))?),
                create_media_type: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn(Out) -> HRESULT,
                >(find(s!("MFCreateMediaType"))?),
                create_memory_buffer: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn(u32, Out) -> HRESULT,
                >(find(s!("MFCreateMemoryBuffer"))?),
                create_aligned_memory_buffer: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn(u32, u32, Out) -> HRESULT,
                >(find(s!(
                    "MFCreateAlignedMemoryBuffer"
                ))?),
                create_dxgi_device_manager: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn(*mut u32, Out) -> HRESULT,
                >(find(s!(
                    "MFCreateDXGIDeviceManager"
                ))?),
            })
        }
    }
}

/// Loads `mfplat.dll` and starts Media Foundation once per process; it stays started until the
/// process ends.
fn mfplat() -> Result<Mfplat, String> {
    static STARTED: OnceLock<Result<Mfplat, String>> = OnceLock::new();
    STARTED
        .get_or_init(|| {
            let mf = Mfplat::load()?;
            // SAFETY: a plain call with constants; COM is initialized on this thread.
            unsafe { (mf.startup)(MF_VERSION, MFSTARTUP_NOSOCKET) }
                .ok()
                .map_err(|e| win_err("starting Media Foundation (MFStartup)", &e))?;
            Ok(mf)
        })
        .clone()
}

fn init_mf() -> Result<(), String> {
    mfplat().map(|_| ())
}

/// A new COM object from a Media Foundation function with one out pointer.
///
/// # Safety
/// `create` must write an owned interface pointer of type `T` (or null on failure).
unsafe fn created<T: Interface>(create: impl FnOnce(Out) -> HRESULT) -> windows::core::Result<T> {
    let mut raw = std::ptr::null_mut();
    create(&mut raw).ok()?;
    if raw.is_null() {
        return Err(E_POINTER.into());
    }
    // SAFETY: an owned pointer of type `T` (the contract of the caller).
    Ok(unsafe { T::from_raw(raw) })
}

fn mf_error(e: String) -> windows::core::Error {
    windows::core::Error::new(E_POINTER, e)
}

fn create_sample() -> windows::core::Result<IMFSample> {
    let mf = mfplat().map_err(mf_error)?;
    // SAFETY: MFCreateSample writes an owned IMFSample.
    unsafe { created(|out| (mf.create_sample)(out)) }
}

fn create_media_type() -> windows::core::Result<IMFMediaType> {
    let mf = mfplat().map_err(mf_error)?;
    // SAFETY: MFCreateMediaType writes an owned IMFMediaType.
    unsafe { created(|out| (mf.create_media_type)(out)) }
}

fn create_memory_buffer(len: u32) -> windows::core::Result<IMFMediaBuffer> {
    let mf = mfplat().map_err(mf_error)?;
    // SAFETY: MFCreateMemoryBuffer writes an owned IMFMediaBuffer.
    unsafe { created(|out| (mf.create_memory_buffer)(len, out)) }
}

/// A memory buffer whose start is a multiple of `alignment` (a power of two).
fn create_aligned_memory_buffer(len: u32, alignment: u32) -> windows::core::Result<IMFMediaBuffer> {
    let mf = mfplat().map_err(mf_error)?;
    // SAFETY: MFCreateAlignedMemoryBuffer writes an owned IMFMediaBuffer; it takes the alignment
    // minus one (the MF_<n>_BYTE_ALIGNMENT constants).
    unsafe { created(|out| (mf.create_aligned_memory_buffer)(len, alignment - 1, out)) }
}

/// The visible part of the decoded picture inside the coded one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Geometry {
    coded_width: usize,
    coded_height: usize,
    x: usize,
    y: usize,
    width: u16,
    height: u16,
}

impl Geometry {
    /// From `MF_MT_FRAME_SIZE` (width in the high 32 bits) and the optional
    /// `MF_MT_MINIMUM_DISPLAY_APERTURE` blob (`MFVideoArea`: two `MFOffset { fract: u16, value:
    /// i16 }`, then `SIZE { cx: i32, cy: i32 }`). An aperture that does not fit the frame, or starts
    /// at an odd position (it would split the chroma samples), is ignored.
    fn new(frame_size: u64, aperture: Option<&[u8; 16]>) -> Result<Self, String> {
        let coded_width = usize::try_from(frame_size >> 32).unwrap_or(usize::MAX);
        let coded_height = usize::try_from(frame_size & 0xffff_ffff).unwrap_or(usize::MAX);
        if !(1..=MAX_SIDE).contains(&coded_width)
            || !(1..=MAX_SIDE).contains(&coded_height)
            || coded_width * coded_height > MAX_AREA
        {
            return Err(format!(
                "the decoder reported an unsupported picture size {coded_width} x {coded_height}"
            ));
        }
        let (mut x, mut y, mut width, mut height) = (0, 0, coded_width, coded_height);
        if let Some(a) = aperture {
            let ax = i16::from_le_bytes([a[2], a[3]]);
            let ay = i16::from_le_bytes([a[6], a[7]]);
            let cx = i32::from_le_bytes([a[8], a[9], a[10], a[11]]);
            let cy = i32::from_le_bytes([a[12], a[13], a[14], a[15]]);
            if let (Ok(ax), Ok(ay), Ok(cx), Ok(cy)) = (
                usize::try_from(ax),
                usize::try_from(ay),
                usize::try_from(cx),
                usize::try_from(cy),
            ) && cx > 0
                && cy > 0
                && ax.is_multiple_of(2)
                && ay.is_multiple_of(2)
                && ax + cx <= coded_width
                && ay + cy <= coded_height
            {
                (x, y, width, height) = (ax, ay, cx, cy);
            }
        }
        let to_u16 = |v: usize| u16::try_from(v).map_err(|_| format!("picture side {v} too large"));
        Ok(Self {
            coded_width,
            coded_height,
            x,
            y,
            width: to_u16(width)?,
            height: to_u16(height)?,
        })
    }
}

/// Copies the visible part of an NV12 picture (`data`: luma rows of `pitch` bytes, the
/// interleaved UV rows from `uv_offset`) into I420 planes.
fn nv12_to_i420(
    data: &[u8],
    pitch: usize,
    uv_offset: usize,
    g: &Geometry,
) -> Result<Yuv420Frame, String> {
    let (width, height) = (usize::from(g.width), usize::from(g.height));
    let (chroma_width, chroma_height) = (width.div_ceil(2), height.div_ceil(2));
    let short = || {
        format!(
            "decoded picture buffer too small ({} bytes, pitch {pitch}, picture {width} x {height})",
            data.len()
        )
    };
    if !g.x.is_multiple_of(2) || !g.y.is_multiple_of(2) || g.x + 2 * chroma_width > pitch {
        return Err(short());
    }
    let mut y = Vec::with_capacity(width * height);
    for row in 0..height {
        let start = (g.y + row)
            .checked_mul(pitch)
            .and_then(|s| s.checked_add(g.x))
            .ok_or_else(short)?;
        let line = data.get(start..start + width).ok_or_else(short)?;
        y.extend_from_slice(line);
    }
    let mut u = Vec::with_capacity(chroma_width * chroma_height);
    let mut v = Vec::with_capacity(chroma_width * chroma_height);
    for row in 0..chroma_height {
        let start = (g.y / 2 + row)
            .checked_mul(pitch)
            .and_then(|s| s.checked_add(uv_offset))
            .and_then(|s| s.checked_add(g.x))
            .ok_or_else(short)?;
        let line = data
            .get(start..start + 2 * chroma_width)
            .ok_or_else(short)?;
        for &[cb, cr] in line.as_chunks::<2>().0 {
            u.push(cb);
            v.push(cr);
        }
    }
    Yuv420Frame::new(g.width, g.height, y, width, u, v, chroma_width).map_err(|e| e.to_string())
}

/// Reads the `MF_MT_MINIMUM_DISPLAY_APERTURE` blob of a media type, when it has one.
fn aperture(media_type: &IMFMediaType) -> Option<[u8; 16]> {
    let mut blob = [0u8; 16];
    let mut size = 0u32;
    // SAFETY: the buffer is passed as a slice with its length, and `size` is a valid out pointer.
    let read =
        unsafe { media_type.GetBlob(&MF_MT_MINIMUM_DISPLAY_APERTURE, &mut blob, Some(&mut size)) };
    (read.is_ok() && size == 16).then_some(blob)
}

/// An input sample with a copy of the access unit.
fn input_sample(data: &[u8], time: i64) -> windows::core::Result<IMFSample> {
    let len =
        u32::try_from(data.len()).map_err(|_| windows::core::Error::from_hresult(E_POINTER))?;
    // SAFETY: the buffer is locked before writing and the write stays within its maximum length,
    // which is checked; the other calls take valid interfaces and plain values.
    unsafe {
        let buffer = create_memory_buffer(len)?;
        let mut ptr = std::ptr::null_mut();
        let mut max = 0u32;
        buffer.Lock(&mut ptr, Some(&mut max), None)?;
        if ptr.is_null() || max < len {
            let _ = buffer.Unlock();
            return Err(E_POINTER.into());
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
        buffer.Unlock()?;
        buffer.SetCurrentLength(len)?;
        let sample = create_sample()?;
        sample.AddBuffer(&buffer)?;
        sample.SetSampleTime(time)?;
        sample.SetSampleDuration(SAMPLE_DURATION)?;
        Ok(sample)
    }
}

/// The input type: H.264 video, progressive.
fn h264_input_type() -> windows::core::Result<IMFMediaType> {
    // SAFETY: plain calls on a new media type with constant GUIDs.
    unsafe {
        let media_type = create_media_type()?;
        media_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        media_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
        media_type.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
        Ok(media_type)
    }
}

/// An output sample with an empty memory buffer, for a decoder that does not allocate its own.
fn output_sample(size: u32, alignment: u32) -> windows::core::Result<IMFSample> {
    // SAFETY: plain calls creating and connecting new objects.
    unsafe {
        let buffer = create_aligned_memory_buffer(size, alignment)?;
        let sample = create_sample()?;
        sample.AddBuffer(&buffer)?;
        Ok(sample)
    }
}

/// The alignment of our output buffers: what the decoder asks for (`cbAlignment`, a power of two
/// or 0), and at least 16 bytes, as the picture copy routines of the decoder use SIMD.
fn output_alignment(asked: u32) -> u32 {
    asked.max(16).checked_next_power_of_two().unwrap_or(16)
}

/// The size of an output buffer for an NV12 picture: the rows of the stride (or the coded width)
/// with the width and the height rounded up to whole macroblocks, as the decoder can write its
/// padded picture, and at least what the decoder asks for (`cbSize`).
fn output_buffer_size(g: &Geometry, stride: Option<usize>, asked: u32) -> Result<u32, String> {
    let pitch = stride
        .unwrap_or(g.coded_width)
        .max(g.coded_width.next_multiple_of(16));
    let rows = g.coded_height.next_multiple_of(16);
    let nv12 = pitch
        .checked_mul(rows + rows / 2)
        .ok_or("output picture too large")?;
    Ok(u32::try_from(nv12)
        .map_err(|_| "output picture too large".to_string())?
        .max(asked))
}

/// The negotiated NV12 output of the decoder.
#[derive(Clone, Copy)]
struct Format {
    geometry: Geometry,
    /// `MF_MT_DEFAULT_STRIDE` when positive (top-down rows).
    stride: Option<usize>,
    /// The decoder allocates output samples (always on the DXVA path).
    provides_samples: bool,
    /// `cbSize` and `cbAlignment` of the output stream information, for error messages.
    info_size: u32,
    info_alignment: u32,
    /// The size of our output buffer (0 when the decoder provides samples).
    buffer_size: u32,
}

/// The Direct3D 11 device given to the decoder and the readback of its pictures.
struct Gpu {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    manager: IMFDXGIDeviceManager,
    /// A CPU-readable copy target, reused while the picture size stays the same.
    staging: Option<(ID3D11Texture2D, u32, u32)>,
}

impl Gpu {
    fn new() -> Result<Self, String> {
        let mut device = None;
        let mut context = None;
        // SAFETY: the out pointers are valid locals; the default adapter and no software module.
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
        }
        .map_err(|e| win_err("creating a Direct3D 11 device with video support", &e))?;
        let (Some(device), Some(context)) = (device, context) else {
            return Err("Direct3D 11 returned no device".into());
        };
        check_h264_profile(&device)?;
        // Media Foundation uses the device from its own threads.
        let multithread: ID3D11Multithread = device
            .cast()
            .map_err(|e| win_err("Direct3D 11 multithread protection", &e))?;
        // SAFETY: a plain call on a valid interface; the returned previous state is not needed.
        let _ = unsafe { multithread.SetMultithreadProtected(true) };
        let mf = mfplat()?;
        let mut token = 0u32;
        // SAFETY: MFCreateDXGIDeviceManager writes the reset token into a valid local and an owned
        // IMFDXGIDeviceManager.
        let manager: IMFDXGIDeviceManager =
            unsafe { created(|out| (mf.create_dxgi_device_manager)(&mut token, out)) }
                .map_err(|e| win_err("creating the DXGI device manager", &e))?;
        // SAFETY: a valid device and the token returned together with the manager.
        unsafe { manager.ResetDevice(&device, token) }
            .map_err(|e| win_err("handing the device to the DXGI device manager", &e))?;
        Ok(Self {
            device,
            context,
            manager,
            staging: None,
        })
    }

    fn staging(&mut self, width: u32, height: u32) -> Result<ID3D11Texture2D, String> {
        if let Some((texture, w, h)) = &self.staging
            && (*w, *h) == (width, height)
        {
            return Ok(texture.clone());
        }
        self.staging = None;
        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_NV12,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut texture = None;
        // SAFETY: a valid description and out pointer.
        unsafe { self.device.CreateTexture2D(&desc, None, Some(&mut texture)) }
            .map_err(|e| win_err("creating the staging texture", &e))?;
        let texture = texture.ok_or("Direct3D 11 returned no staging texture")?;
        self.staging = Some((texture.clone(), width, height));
        Ok(texture)
    }

    /// Copies a decoded texture into the staging texture and reads its planes.
    fn read(&mut self, buffer: &IMFDXGIBuffer, g: &Geometry) -> Result<Yuv420Frame, String> {
        let mut raw = std::ptr::null_mut();
        // SAFETY: the IID matches the interface the pointer is turned into below.
        unsafe { buffer.GetResource(&ID3D11Texture2D::IID, &mut raw) }
            .map_err(|e| win_err("reading the decoded texture", &e))?;
        if raw.is_null() {
            return Err("the decoder returned no texture".into());
        }
        // SAFETY: GetResource returned an owned (AddRef'd) ID3D11Texture2D pointer.
        let texture = unsafe { ID3D11Texture2D::from_raw(raw) };
        // SAFETY: a plain call on a valid interface.
        let subresource = unsafe { buffer.GetSubresourceIndex() }
            .map_err(|e| win_err("reading the texture index", &e))?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: a valid out pointer.
        unsafe { texture.GetDesc(&mut desc) };
        if desc.Format != DXGI_FORMAT_NV12 {
            return Err(format!(
                "the decoder returned a texture in format {} instead of NV12",
                desc.Format.0
            ));
        }
        let (tex_width, tex_height) = (desc.Width as usize, desc.Height as usize);
        if g.x + usize::from(g.width) > tex_width || g.y + usize::from(g.height) > tex_height {
            return Err(format!(
                "the decoded texture ({tex_width} x {tex_height}) is smaller than the picture"
            ));
        }
        let staging = self.staging(desc.Width, desc.Height)?;
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        // SAFETY: both textures belong to this device and have the same size and format; the
        // subresource index comes from the decoder. The device is multithread protected.
        unsafe {
            self.context
                .CopySubresourceRegion(&staging, 0, 0, 0, 0, &texture, subresource, None);
            self.context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
        }
        .map_err(|e| win_err("mapping the staging texture", &e))?;
        let pitch = mapped.RowPitch as usize;
        let result = if mapped.pData.is_null() || pitch < tex_width {
            Err("the mapped texture has no data".to_string())
        } else {
            let len = pitch * (tex_height + tex_height.div_ceil(2));
            // SAFETY: a mapped NV12 staging texture holds `Height` luma rows of `RowPitch` bytes
            // followed by `Height / 2` interleaved chroma rows of the same pitch, and stays mapped
            // until `Unmap` below.
            let data = unsafe { std::slice::from_raw_parts(mapped.pData as *const u8, len) };
            nv12_to_i420(data, pitch, pitch * tex_height, g)
        };
        // SAFETY: the texture was mapped above.
        unsafe { self.context.Unmap(&staging, 0) };
        result
    }
}

/// Whether the driver decodes H.264 (the DXVA profile used by the decoder) into NV12.
fn check_h264_profile(device: &ID3D11Device) -> Result<(), String> {
    let video: ID3D11VideoDevice = device
        .cast()
        .map_err(|e| win_err("Direct3D 11 video interface (ID3D11VideoDevice)", &e))?;
    // SAFETY: a plain call on a valid interface.
    let count = unsafe { video.GetVideoDecoderProfileCount() };
    let found = (0..count).any(|i| {
        // SAFETY: the index is below the count reported by the device.
        unsafe { video.GetVideoDecoderProfile(i) }
            .is_ok_and(|p| p == D3D11_DECODER_PROFILE_H264_VLD_NOFGT)
    });
    if !found {
        return Err(
            "the graphics driver offers no H.264 decoder (D3D11_DECODER_PROFILE_H264_VLD_NOFGT)"
                .into(),
        );
    }
    // SAFETY: valid pointer to a constant GUID.
    let nv12 = unsafe {
        video.CheckVideoDecoderFormat(&D3D11_DECODER_PROFILE_H264_VLD_NOFGT, DXGI_FORMAT_NV12)
    }
    .map_err(|e| win_err("checking the H.264 decoder output format", &e))?;
    if !nv12.as_bool() {
        return Err("the H.264 decoder of the graphics driver does not output NV12".into());
    }
    Ok(())
}

/// One step of collecting output.
enum Step {
    Picture(Yuv420Frame),
    /// A call that returned no sample.
    Nothing,
    NeedInput,
}

/// The Media Foundation H.264 decoder of one stream.
struct MfDecoder {
    transform: IMFTransform,
    gpu: Option<Gpu>,
    format: Option<Format>,
    /// Output sample for a decoder that does not allocate its own (software path).
    out_sample: Option<IMFSample>,
    time: i64,
    /// The thread of a single-threaded apartment the decoder was created in.
    owner: Option<ThreadId>,
    /// The decoder was drained: the next input must carry the discontinuity attribute
    /// (MFT_MESSAGE_COMMAND_DRAIN).
    drained: bool,
}

// SAFETY: the decoder MFT is free-threaded ("Both") and Media Foundation and the Direct3D 11 device
// (multithread protected) may be used from any thread of the multithreaded apartment; access is
// exclusive through `&mut self`. A decoder created in a single-threaded apartment refuses to
// decode on another thread (`owner`).
unsafe impl Send for MfDecoder {}

impl MfDecoder {
    fn open(hardware: bool) -> Result<Self, String> {
        let apartment = init_com()?;
        init_mf()?;
        let gpu = if hardware { Some(Gpu::new()?) } else { None };
        // SAFETY: a constant CLSID, no aggregation.
        let transform: IMFTransform =
            unsafe { CoCreateInstance(&CLSID_MSH264DecoderMFT, None, CLSCTX_INPROC_SERVER) }
                .map_err(|e| win_err("creating the Media Foundation H.264 decoder", &e))?;
        // SAFETY: plain calls on a valid interface with constant GUIDs.
        unsafe {
            let attributes = transform
                .GetAttributes()
                .map_err(|e| win_err("reading the decoder attributes", &e))?;
            attributes
                .SetUINT32(&CODECAPI_AVLowLatencyMode, 1)
                .map_err(|e| win_err("turning on low latency mode", &e))?;
            if let Some(gpu) = &gpu {
                if attributes.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) == 0 {
                    return Err(
                        "the H.264 decoder of the system does not support Direct3D 11".into(),
                    );
                }
                attributes
                    .SetUINT32(&CODECAPI_AVDecVideoAcceleration_H264, 1)
                    .map_err(|e| win_err("turning on hardware acceleration", &e))?;
                transform
                    .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, gpu.manager.as_raw() as usize)
                    .map_err(|e| {
                        win_err(
                            "handing the Direct3D 11 device to the decoder (MFT_MESSAGE_SET_D3D_MANAGER)",
                            &e,
                        )
                    })?;
            }
        }
        let mut decoder = Self {
            transform,
            gpu,
            format: None,
            out_sample: None,
            time: 0,
            owner: (apartment == Apartment::Single).then(|| std::thread::current().id()),
            drained: false,
        };
        decoder.set_input_type()?;
        decoder.negotiate_output()?;
        // SAFETY: plain calls on a valid interface.
        unsafe {
            decoder
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
                .and_then(|()| {
                    decoder
                        .transform
                        .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
                })
        }
        .map_err(|e| win_err("starting the decoder stream", &e))?;
        Ok(decoder)
    }

    fn set_input_type(&self) -> Result<(), String> {
        h264_input_type()
            .and_then(|media_type| {
                // SAFETY: a plain call on valid interfaces.
                unsafe { self.transform.SetInputType(0, &media_type, 0) }
            })
            .map_err(|e| win_err("setting the H.264 input type", &e))
    }

    /// Picks the NV12 output type (at the start and after a stream change).
    fn negotiate_output(&mut self) -> Result<(), String> {
        for index in 0..MAX_OUTPUT_TYPES {
            // SAFETY: a plain call on a valid interface.
            let media_type = match unsafe { self.transform.GetOutputAvailableType(0, index) } {
                Ok(t) => t,
                Err(e) if e.code() == MF_E_NO_MORE_TYPES => break,
                Err(e) => return Err(win_err("listing the decoder output types", &e)),
            };
            // SAFETY: a plain call on a valid interface.
            let subtype = unsafe { media_type.GetGUID(&MF_MT_SUBTYPE) };
            if subtype.is_ok_and(|s| s == MFVideoFormat_NV12) {
                // SAFETY: a plain call on valid interfaces.
                unsafe { self.transform.SetOutputType(0, &media_type, 0) }
                    .map_err(|e| win_err("setting the NV12 output type", &e))?;
                return self.refresh_format();
            }
        }
        Err("the decoder offers no NV12 output".into())
    }

    /// Reads the size of the pictures and the output buffer requirements of the current type.
    fn refresh_format(&mut self) -> Result<(), String> {
        // SAFETY: plain calls on a valid interface.
        let (media_type, info) = unsafe {
            (
                self.transform.GetOutputCurrentType(0),
                self.transform.GetOutputStreamInfo(0),
            )
        };
        let media_type = media_type.map_err(|e| win_err("reading the output type", &e))?;
        let info = info.map_err(|e| win_err("reading the output stream information", &e))?;
        // SAFETY: plain calls on a valid interface.
        let (frame_size, stride) = unsafe {
            (
                media_type.GetUINT64(&MF_MT_FRAME_SIZE),
                media_type.GetUINT32(&MF_MT_DEFAULT_STRIDE),
            )
        };
        let frame_size = frame_size.map_err(|e| win_err("reading the picture size", &e))?;
        let geometry = Geometry::new(frame_size, aperture(&media_type).as_ref())?;
        // The stride is a signed value stored in a UINT32 attribute; negative means bottom-up.
        let stride = stride
            .ok()
            .and_then(|s| usize::try_from(s as i32).ok())
            .filter(|&s| s >= geometry.coded_width);
        let provides_samples = info.dwFlags
            & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0)
                as u32
            != 0;
        self.out_sample = None;
        let mut buffer_size = 0;
        if !provides_samples {
            let size = output_buffer_size(&geometry, stride, info.cbSize)?;
            let alignment = output_alignment(info.cbAlignment);
            self.out_sample = Some(
                output_sample(size, alignment)
                    .map_err(|e| win_err("allocating the output sample", &e))?,
            );
            buffer_size = size;
        }
        self.format = Some(Format {
            geometry,
            stride,
            provides_samples,
            info_size: info.cbSize,
            info_alignment: info.cbAlignment,
            buffer_size,
        });
        Ok(())
    }

    /// One `ProcessOutput` call.
    fn output_once(&mut self) -> Result<Step, String> {
        let format = self.format.ok_or("the decoder has no output type")?;
        let sample = if format.provides_samples {
            None
        } else {
            Some(self.out_sample.clone().ok_or("no output sample")?)
        };
        let mut buffers = [MFT_OUTPUT_DATA_BUFFER {
            dwStreamID: 0,
            pSample: std::mem::ManuallyDrop::new(sample),
            dwStatus: 0,
            pEvents: std::mem::ManuallyDrop::new(None),
        }];
        let mut status = 0u32;
        // SAFETY: one output buffer for stream 0 and a valid status pointer. The references the
        // structure holds afterwards (our sample or one from the decoder, events) are taken over
        // below and released once.
        let result = unsafe { self.transform.ProcessOutput(0, &mut buffers, &mut status) };
        let [buffer] = buffers;
        let sample = std::mem::ManuallyDrop::into_inner(buffer.pSample);
        drop(std::mem::ManuallyDrop::into_inner(buffer.pEvents));
        match result {
            Ok(()) => {
                if buffer.dwStatus & MFT_OUTPUT_DATA_BUFFER_FORMAT_CHANGE.0 as u32 != 0 {
                    self.refresh_format()?;
                }
                match sample {
                    Some(sample) => self.read(&sample).map(Step::Picture),
                    None => Ok(Step::Nothing),
                }
            }
            Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(Step::NeedInput),
            Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                self.negotiate_output()?;
                Ok(Step::Nothing)
            }
            Err(e) => Err(format!("{} ({})", win_err("decoding", &e), self.describe())),
        }
    }

    /// The state of the decoder for an error message: no picture data, only sizes and flags.
    fn describe(&self) -> String {
        let units = self.time / SAMPLE_DURATION;
        match &self.format {
            Some(f) => format!(
                "{units} access units passed, drained {}, picture {} x {} in {} x {} at ({}, {}), stride {:?}, decoder samples {}, buffer {} bytes, stream info {} bytes aligned to {}",
                self.drained,
                f.geometry.width,
                f.geometry.height,
                f.geometry.coded_width,
                f.geometry.coded_height,
                f.geometry.x,
                f.geometry.y,
                f.stride,
                f.provides_samples,
                f.buffer_size,
                f.info_size,
                f.info_alignment,
            ),
            None => format!("{units} access units passed, no output type"),
        }
    }

    /// Collects output until the decoder needs input; the last picture is the newest one.
    fn collect(&mut self) -> Result<Option<Yuv420Frame>, String> {
        let mut last = None;
        for _ in 0..MAX_OUTPUT_STEPS {
            match self.output_once()? {
                Step::Picture(picture) => last = Some(picture),
                Step::Nothing => {}
                Step::NeedInput => return Ok(last),
            }
        }
        Err("the decoder does not stop producing output".into())
    }

    /// The picture of a decoded sample: from the texture on the DXVA path, otherwise from memory.
    fn read(&mut self, sample: &IMFSample) -> Result<Yuv420Frame, String> {
        let format = self.format.ok_or("the decoder has no output type")?;
        if let Some(gpu) = self.gpu.as_mut() {
            // SAFETY: a plain call on a valid interface.
            let buffer = unsafe { sample.GetBufferByIndex(0) }
                .map_err(|e| win_err("reading the output buffer", &e))?;
            if let Ok(dxgi) = buffer.cast::<IMFDXGIBuffer>() {
                return gpu.read(&dxgi, &format.geometry);
            }
        }
        read_memory(sample, &format)
    }
}

/// Reads an NV12 picture from a sample in system memory.
fn read_memory(sample: &IMFSample, format: &Format) -> Result<Yuv420Frame, String> {
    let g = &format.geometry;
    // SAFETY: a plain call on a valid interface.
    let buffer = unsafe { sample.ConvertToContiguousBuffer() }
        .map_err(|e| win_err("reading the output buffer", &e))?;
    if let Ok(buffer2d) = buffer.cast::<IMF2DBuffer2>() {
        let mut scan0 = std::ptr::null_mut();
        let mut pitch = 0i32;
        let mut start = std::ptr::null_mut();
        let mut length = 0u32;
        // SAFETY: valid out pointers; the buffer is unlocked below.
        unsafe {
            buffer2d.Lock2DSize(
                MF2DBuffer_LockFlags_Read,
                &mut scan0,
                &mut pitch,
                &mut start,
                &mut length,
            )
        }
        .map_err(|e| win_err("locking the output buffer", &e))?;
        let offset = (scan0 as usize).checked_sub(start as usize);
        let available = offset.and_then(|o| (length as usize).checked_sub(o));
        let result = match (usize::try_from(pitch), available) {
            (Ok(pitch), Some(available)) if pitch > 0 && !scan0.is_null() => {
                // SAFETY: the locked buffer spans `length` bytes from `start`, and `scan0` lies
                // `offset` bytes into it; it stays locked until `Unlock2D` below.
                let data = unsafe { std::slice::from_raw_parts(scan0.cast_const(), available) };
                nv12_to_i420(data, pitch, pitch * g.coded_height, g)
            }
            _ => Err("the output buffer has an unsupported layout".to_string()),
        };
        // SAFETY: the buffer was locked above.
        let _ = unsafe { buffer2d.Unlock2D() };
        return result;
    }
    let mut data = std::ptr::null_mut();
    let mut current = 0u32;
    // SAFETY: valid out pointers; the buffer is unlocked below.
    unsafe { buffer.Lock(&mut data, None, Some(&mut current)) }
        .map_err(|e| win_err("locking the output buffer", &e))?;
    let result = if data.is_null() {
        Err("the output buffer has no data".to_string())
    } else {
        let pitch = format.stride.unwrap_or(g.coded_width);
        // SAFETY: the locked buffer holds `current` valid bytes from `data` until `Unlock` below.
        let bytes = unsafe { std::slice::from_raw_parts(data.cast_const(), current as usize) };
        nv12_to_i420(bytes, pitch, pitch * g.coded_height, g)
    };
    // SAFETY: the buffer was locked above.
    let _ = unsafe { buffer.Unlock() };
    result
}

impl Backend for MfDecoder {
    fn decode(&mut self, access_unit: &[u8]) -> Result<Yuv420Frame, String> {
        if let Some(owner) = self.owner
            && owner != std::thread::current().id()
        {
            return Err("the decoder was created on another thread".into());
        }
        init_com()?;
        if access_unit.is_empty() {
            return Err("empty access unit".into());
        }
        let sample =
            input_sample(access_unit, self.time).map_err(|e| win_err("preparing the input", &e))?;
        if std::mem::take(&mut self.drained) {
            // SAFETY: a plain call on a valid sample with a constant GUID.
            unsafe { sample.SetUINT32(&MFSampleExtension_Discontinuity, 1) }
                .map_err(|e| win_err("marking the input after a drain", &e))?;
        }
        self.time = self.time.wrapping_add(SAMPLE_DURATION);
        // SAFETY: a plain call on valid interfaces.
        match unsafe { self.transform.ProcessInput(0, &sample, 0) } {
            Ok(()) => {}
            Err(e) if e.code() == MF_E_NOTACCEPTING => {
                // Output of an earlier access unit is still waiting; it is not the picture of
                // this one, so it is dropped.
                self.collect()?;
                // SAFETY: as above.
                unsafe { self.transform.ProcessInput(0, &sample, 0) }
                    .map_err(|e| win_err("passing the access unit to the decoder", &e))?;
            }
            Err(e) => return Err(win_err("passing the access unit to the decoder", &e)),
        }
        if let Some(picture) = self.collect()? {
            return Ok(picture);
        }
        // The decoder kept the picture back (it should not in low latency mode): drain it, so
        // that it does not come out later in place of another access unit's picture.
        // SAFETY: a plain call on a valid interface.
        unsafe { self.transform.ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0) }
            .map_err(|e| win_err("draining the decoder", &e))?;
        self.drained = true;
        self.collect()?
            .ok_or_else(|| "the decoder returned no picture for the access unit".into())
    }
}

impl Drop for MfDecoder {
    fn drop(&mut self) {
        // SAFETY: plain calls on a valid interface; a null manager detaches the device.
        unsafe {
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            if self.gpu.is_some() {
                let _ = self
                    .transform
                    .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h264::testdata::check_stream;

    fn frame_size(width: u64, height: u64) -> u64 {
        (width << 32) | height
    }

    fn area(x: i16, y: i16, cx: i32, cy: i32) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[2..4].copy_from_slice(&x.to_le_bytes());
        a[6..8].copy_from_slice(&y.to_le_bytes());
        a[8..12].copy_from_slice(&cx.to_le_bytes());
        a[12..16].copy_from_slice(&cy.to_le_bytes());
        a
    }

    #[test]
    fn geometry_uses_a_fitting_aperture() {
        let g = Geometry::new(frame_size(1920, 1088), Some(&area(0, 0, 1920, 1080))).unwrap();
        assert_eq!(
            (g.coded_width, g.coded_height, g.width, g.height),
            (1920, 1088, 1920, 1080)
        );
        let g = Geometry::new(frame_size(80, 64), Some(&area(2, 4, 66, 50))).unwrap();
        assert_eq!((g.x, g.y, g.width, g.height), (2, 4, 66, 50));
    }

    #[test]
    fn geometry_ignores_a_bad_aperture() {
        for bad in [
            area(0, 0, 2000, 1080),
            area(-2, 0, 100, 100),
            area(1, 0, 100, 100),
            area(0, 0, 0, 100),
        ] {
            let g = Geometry::new(frame_size(1920, 1088), Some(&bad)).unwrap();
            assert_eq!((g.x, g.y, g.width, g.height), (0, 0, 1920, 1088));
        }
    }

    #[test]
    fn geometry_rejects_bad_sizes() {
        assert!(Geometry::new(frame_size(0, 1080), None).is_err());
        assert!(Geometry::new(frame_size(20000, 1080), None).is_err());
        assert!(Geometry::new(frame_size(16384, 16384), None).is_err());
        assert!(Geometry::new(u64::MAX, None).is_err());
    }

    #[test]
    fn nv12_is_split_into_planes() {
        // Coded 8 x 4 with pitch 10, visible 3 x 3 at (2, 0).
        let pitch = 10;
        let mut data = vec![0u8; pitch * 4 + pitch * 2];
        for row in 0..4 {
            for col in 0..pitch {
                data[row * pitch + col] = (row * 16 + col) as u8;
            }
        }
        for row in 0..2 {
            for col in 0..pitch / 2 {
                data[pitch * 4 + row * pitch + 2 * col] = 100 + (row * 10 + col) as u8;
                data[pitch * 4 + row * pitch + 2 * col + 1] = 200 + (row * 10 + col) as u8;
            }
        }
        let g = Geometry::new(frame_size(8, 4), Some(&area(2, 0, 3, 3))).unwrap();
        let p = nv12_to_i420(&data, pitch, pitch * 4, &g).unwrap();
        assert_eq!((p.width(), p.height()), (3, 3));
        assert_eq!(p.luma_row(0).unwrap(), &[2, 3, 4]);
        assert_eq!(p.luma_row(2).unwrap(), &[34, 35, 36]);
        assert_eq!(p.u_row(0).unwrap(), &[101, 102]);
        assert_eq!(p.v_row(1).unwrap(), &[211, 212]);
    }

    #[test]
    fn output_buffers_cover_whole_macroblocks_and_are_aligned() {
        let g = Geometry::new(frame_size(66, 50), None).unwrap();
        // 80 x 64 rows of NV12, more than the 66 x 50 picture needs.
        assert_eq!(output_buffer_size(&g, None, 0), Ok(80 * 96));
        assert_eq!(output_buffer_size(&g, Some(128), 0), Ok(128 * 96));
        assert_eq!(output_buffer_size(&g, None, 100_000), Ok(100_000));
        assert_eq!(output_alignment(0), 16);
        assert_eq!(output_alignment(1), 16);
        assert_eq!(output_alignment(64), 64);
    }

    #[test]
    fn short_nv12_buffer_is_an_error() {
        let g = Geometry::new(frame_size(8, 4), None).unwrap();
        assert!(nv12_to_i420(&[0; 40], 8, 32, &g).is_err());
        assert!(nv12_to_i420(&[0; 48], 6, 24, &g).is_err());
    }

    #[test]
    fn software_decoder_returns_each_picture() {
        // Windows editions without the media features have no H.264 decoder.
        match open_sw("mf-sw") {
            Ok(decoder) => check_stream(decoder),
            Err(e) => eprintln!("skipped: {e}"),
        }
    }

    #[test]
    fn hardware_decoder_returns_each_picture_or_refuses_to_start() {
        // Machines without a graphics card with H.264 decoding (CI) refuse to start.
        match open_hw("mf-hw") {
            Ok(decoder) => check_stream(decoder),
            Err(e) => eprintln!("skipped: {e}"),
        }
    }
}
