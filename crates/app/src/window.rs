//! The main window and its hardware acceleration (`Config::hardware_acceleration`).
//!
//! With acceleration on (the default) both engines keep their defaults, which already use the
//! graphics card: WebKitGTK composites on the GPU when the page needs it (WebGL in the terminal and
//! RDP), WebView2 always. Forcing the `Always` policy in WebKitGTK would also composite the unlock
//! screen on the GPU, so a driver that gives a blank window (the DMA-BUF renderer with the NVIDIA
//! driver) would hide the switch that turns acceleration off. Off means the processor only: the
//! `Never` policy in WebKitGTK and `--disable-gpu` in WebView2. The interface then also skips WebGL
//! (the terminal falls back to the DOM renderer and the RDP image to a 2D canvas), and RDP sessions
//! decode H.264 in software.

use tauri::{App, WebviewWindowBuilder};

/// The arguments wry passes to WebView2 by default (wry 0.58, with autoplay on, its default);
/// setting our own replaces them, so they are repeated here.
#[cfg_attr(not(windows), allow(dead_code))]
const WEBVIEW2_DEFAULT_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --autoplay-policy=no-user-gesture-required";

/// WebView2 arguments with acceleration off.
#[cfg_attr(not(windows), allow(dead_code))]
fn webview2_args(hardware: bool) -> Option<String> {
    (!hardware).then(|| format!("{WEBVIEW2_DEFAULT_ARGS} --disable-gpu"))
}

/// Creates the `main` window from its configuration (`create: false` in `tauri.conf.json`).
pub fn create_main(app: &App, hardware: bool) -> tauri::Result<()> {
    let config = app
        .config()
        .app
        .windows
        .iter()
        .find(|w| w.label == "main")
        .cloned()
        .ok_or_else(|| {
            tauri::Error::Io(std::io::Error::other(
                "the main window is missing from the configuration",
            ))
        })?;
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut builder = WebviewWindowBuilder::from_config(app.handle(), &config)?;
    #[cfg(windows)]
    if let Some(args) = webview2_args(hardware) {
        builder = builder.additional_browser_args(&args);
    }
    let window = builder.build()?;
    #[cfg(target_os = "linux")]
    if !hardware {
        window.with_webview(|webview| {
            use webkit2gtk::{HardwareAccelerationPolicy, SettingsExt as _, WebViewExt as _};
            if let Some(settings) = webview.inner().settings() {
                settings.set_hardware_acceleration_policy(HardwareAccelerationPolicy::Never);
            }
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (window, hardware);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webview2_gets_arguments_only_without_acceleration() {
        assert_eq!(webview2_args(true), None);
        let args = webview2_args(false).unwrap();
        assert!(args.ends_with(" --disable-gpu"), "{args}");
        // The defaults of wry stay: a replaced argument list would turn them off.
        assert!(args.starts_with(WEBVIEW2_DEFAULT_ARGS), "{args}");
    }
}
