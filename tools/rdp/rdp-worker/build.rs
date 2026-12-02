// Na Windows (MSVC) proces łączy środowisko VC++ (vcruntime) statycznie, a Universal CRT dynamicznie,
// tak samo jak aplikacja (tauri-build robi to przez `static_vcruntime::metabuild`, domyślne
// `build.windows.staticVCRuntime`). Bez tego proces wymagałby VCRUNTIME140.dll, którego czysty
// Windows nie ma, a każde połączenie RDP kończyłoby się błędem uruchomienia procesu. UCRT jest częścią
// Windows 10 i 11. Lista bibliotek pochodzi z `static_vcruntime` 3.0 (MIT OR Apache-2.0); osobna
// zależność nie jest potrzebna dla kilku wierszy. Wynik sprawdza krok workflow `wydanie`.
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
