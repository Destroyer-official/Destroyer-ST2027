fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Large post-quantum key generation frames also occur in optimized builds.
    // Reserve virtual address space for the CLI only.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let arg = match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
            Ok("msvc") => "/STACK:16777216",
            Ok("gnu") => "-Wl,--stack,16777216",
            _ => return,
        };
        println!("cargo:rustc-link-arg-bin=secure-transmit={arg}");
    }
}
