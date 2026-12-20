fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Unoptimized ML-DSA key generation and certificate verification can
    // exhaust the default Windows executable stack. Reserve address space
    // only for the debug CLI, leaving release and library targets unchanged.
    if std::env::var("PROFILE").as_deref() == Ok("debug")
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
    {
        let arg = match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
            Ok("msvc") => "/STACK:16777216",
            Ok("gnu") => "-Wl,--stack,16777216",
            _ => return,
        };
        println!("cargo:rustc-link-arg-bin=secure-transmit={arg}");
    }
}
