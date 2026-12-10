// On Windows (MSVC) the process links the VC++ runtime (vcruntime) statically and the Universal CRT
// dynamically, the same way as the application (tauri-build does it through
// `static_vcruntime::metabuild`, the default `build.windows.staticVCRuntime`). Without this the
// process would require VCRUNTIME140.dll, which a clean Windows does not have, and every RDP
// connection would end with a process start error. UCRT is part of Windows 10 and 11. The list of
// libraries comes from `static_vcruntime` 3.0 (MIT OR Apache-2.0); a separate dependency is not
// needed for a few lines. The result is checked by a step of the `wydanie` workflow.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    for lib in [
        "libvcruntimed.lib",
        "vcruntime.lib",
        "vcruntimed.lib",
        "libcmtd.lib",
        "msvcrt.lib",
        "msvcrtd.lib",
        "libucrt.lib",
        "libucrtd.lib",
    ] {
        println!("cargo:rustc-link-arg=/NODEFAULTLIB:{lib}");
    }
    for lib in ["libcmt.lib", "libvcruntime.lib", "ucrt.lib"] {
        println!("cargo:rustc-link-arg=/DEFAULTLIB:{lib}");
    }
}
