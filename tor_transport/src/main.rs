//! secure-transmit-tor — privilege-separated embedded Arti Tor v3 transport bridge.
//!
//! Cryptographic Isolation Boundary (MILS):
//! This process holds ONLY ephemeral Tor v3 onion identity keys (`ArtiEphemeralKeystore`),
//! Restricted Discovery (`ClientAuthV3`) x25519 credentials, and Tor circuit handles.
//! It NEVER receives `--psk-file`, `ML-DSA-87` signing keys, `ML-KEM-1024` / `P-384`
//! session secrets, TPM/HSM handles, or unencrypted ST2027 payloads.
//! All communication with `secure-transmit` flows strictly over anonymous OS pipes
//! (`stdin` / `stdout` length-prefixed frames) — zero localhost SOCKS5 ports opened.

use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BridgeConfigBuilder, CfgPath, TorClientConfigBuilder};
use arti_client::{ErrorKind, HasKind, KeystoreSelector, TorClient};
use futures::StreamExt;
use safelog::DisplayRedacted;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tor_cell::relaycell::msg::{Connected, End};
use tor_config::ExplicitOrAuto;
use tor_guardmgr::VanguardMode;
use tor_hscrypto::pk::{HsClientDescEncKey, HsClientDescEncSecretKey, HsId};
use tor_hsservice::config::restricted_discovery::HsClientNickname;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_keymgr::config::ArtiKeystoreKind;
use tor_llcrypto::pk::curve25519;
use tor_persist::hsnickname::HsNickname;
use tor_proto::stream::IncomingStreamRequest;
use zeroize::Zeroizing;

/// Max frame size relayed between `secure-transmit` pipe and Arti `DataStream`
/// (covers Noise M2 = 8916B during handshake and quantized cells up to 1232B).
const MAX_IPC_FRAME_LEN: usize = 16 * 1024;
const DEFAULT_ONION_PORT: u16 = 443;

fn usage() -> ! {
    eprintln!(
        "secure-transmit-tor — privilege-separated embedded Arti v3 onion bridge\n\
         \n\
         Modes:\n\
           --mode client-auth-keygen --out-pk PATH --out-sk PATH\n\
           --mode responder [--port 443] [--client-auth-pk KEY|PATH] [--require-restricted-discovery]\n\
                            [--quantum BYTES] [--tor-circuits 1..4] [--pt-binary PATH --pt-type webtunnel|obfs4 --pt-bridge LINE]\n\
           --mode multi-responder [--port 443] [--client-auth-pk KEY|PATH] [--require-restricted-discovery]\n\
                            [--quantum BYTES] [--pt-binary PATH --pt-type webtunnel|obfs4 --pt-bridge LINE]\n\
           --mode initiator --to <56-char>.onion:<port> [--auth-sk-file PATH | --auth-sk-stdin]\n\
                            [--quantum BYTES] [--tor-circuits 1..4] [--pt-binary PATH --pt-type webtunnel|obfs4 --pt-bridge LINE]\n"
    );
    std::process::exit(2);
}

fn requests_production(value: &std::ffi::OsStr) -> bool {
    // Treat misspellings and non-Unicode data as strict. Never log raw values.
    value.to_str().is_none_or(|s| {
        !matches!(s.trim().to_ascii_lowercase().as_str(), "" | "0" | "false" | "no" | "off")
    })
}

/// Match the production and strict deployment switches across native processes.
fn is_production_env() -> bool {
    ["P2P_PRODUCTION", "SECURE_P2P_PRODUCTION", "P2P_TS_MODE"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|v| requests_production(&v)))
}

fn parse_enforced_quantum(args: &[String]) -> Result<Option<usize>, String> {
    let Some(raw) = get_flag(args, "--quantum") else {
        return Ok(None);
    };
    let q: usize = raw
        .parse()
        .map_err(|_| format!("invalid --quantum '{raw}'"))?;
    if !matches!(q, 256 | 496 | 512 | 994 | 1232) {
        return Err(format!(
            "bad --quantum '{q}': must be 256, 496, 512, 994, or 1232"
        ));
    }
    Ok(Some(q))
}

fn is_strategic_mode(args: &[String]) -> bool {
    has_flag(args, "--strategic-mode")
        || std::env::var("P2P_STRATEGIC_MODE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
}

fn parse_tor_circuits(args: &[String]) -> Result<usize, String> {
    let Some(raw) = get_flag(args, "--tor-circuits") else {
        return Ok(1);
    };
    let n: usize = raw
        .parse()
        .map_err(|_| format!("invalid --tor-circuits '{raw}'"))?;
    if !(1..=4).contains(&n) {
        return Err(format!("bad --tor-circuits '{n}': must be 1..=4"));
    }
    if is_strategic_mode(args) && n != 1 {
        return Err(
            "STRATEGIC REFUSAL: --tor-circuits locked to 1 under --strategic-mode".to_string(),
        );
    }
    Ok(n)
}

fn get_flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn fail(msg: &str) -> ! {
    eprintln!("[TOR-BRIDGE-ERROR] {msg}");
    std::process::exit(1);
}

/// Restrictive volatile work directory wiped with 3-pass cryptographic purge on drop.
struct VolatileWorkDir {
    path: PathBuf,
}

impl VolatileWorkDir {
    fn create() -> io::Result<Self> {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).map_err(|_| io::Error::other("CSPRNG failure"))?;
        let tag = format!(
            "st2027_arti_{}_{:016x}",
            std::process::id(),
            u64::from_ne_bytes(r)
        );

        #[cfg(target_os = "linux")]
        let base = {
            let shm = Path::new("/dev/shm");
            if shm.is_dir() {
                shm.to_path_buf()
            } else {
                std::env::temp_dir()
            }
        };
        #[cfg(not(target_os = "linux"))]
        let base = std::env::temp_dir();

        let dir = base.join(tag);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut db = fs::DirBuilder::new();
            db.mode(0o700);
            db.create(&dir)?;
            db.create(dir.join("state"))?;
            db.create(dir.join("cache"))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&dir)?;
            let user = validated_windows_username()?;
            let icacls = system_icacls_exe();
            let grant = format!("{user}:(OI)(CI)F");
            let acl_ok = std::process::Command::new(&icacls)
                .arg(&dir)
                .args(["/inheritance:r", "/grant:r", &grant])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !acl_ok {
                let _ = fs::remove_dir(&dir);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "failed enforcing owner-only ACL on Tor work directory",
                ));
            }
            fs::create_dir(dir.join("state"))?;
            fs::create_dir(dir.join("cache"))?;
        }

        Ok(Self { path: dir })
    }

    fn state_dir(&self) -> PathBuf {
        self.path.join("state")
    }

    fn cache_dir(&self) -> PathBuf {
        self.path.join("cache")
    }
}

fn purge_file_3pass(p: &Path) {
    let Ok(link_meta) = fs::symlink_metadata(p) else {
        return;
    };
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return;
    }
    #[cfg(not(unix))]
    {
        use std::os::windows::fs::MetadataExt;
        if (link_meta.file_attributes() & 0x400) != 0 {
            return;
        }
    }
    let mut perms = link_meta.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    let _ = fs::set_permissions(p, perms);

    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    if let Ok(mut f) = opts.open(p) {
        let Ok(fd_meta) = f.metadata() else {
            return;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fd_meta.dev() != link_meta.dev()
                || fd_meta.ino() != link_meta.ino()
                || !fd_meta.is_file()
            {
                return;
            }
        }
        #[cfg(not(unix))]
        {
            if !fd_meta.is_file() {
                return;
            }
        }
        let total_len = fd_meta.len().max(512);
        let mut buf = Zeroizing::new([0u8; 64 * 1024]);
        for pass in 0u8..3u8 {
            if f.seek(SeekFrom::Start(0)).is_err() {
                break;
            }
            let mut rem = total_len;
            while rem > 0 {
                let n = usize::try_from(rem.min(buf.len() as u64)).unwrap_or(buf.len());
                match pass {
                    0 => {
                        if getrandom::fill(&mut buf[..n]).is_err() {
                            buf[..n].fill(0xAA);
                        }
                    }
                    1 => buf[..n].fill(0xFF),
                    _ => buf[..n].fill(0x00),
                }
                if f.write_all(&buf[..n]).is_err() {
                    break;
                }
                rem -= n as u64;
            }
            let _ = f.sync_all();
        }
        let _ = f.set_len(0);
        let _ = f.sync_all();
    }
    let _ = fs::remove_file(p);
}

fn purge_dir_recursive(dir: &Path) {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return;
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if m.file_type().is_symlink() {
                    let _ = fs::remove_file(&p);
                } else if m.file_type().is_dir() {
                    purge_dir_recursive(&p);
                } else {
                    purge_file_3pass(&p);
                }
            }
        }
    }
    let _ = fs::remove_dir(dir);
}

impl Drop for VolatileWorkDir {
    fn drop(&mut self) {
        purge_dir_recursive(&self.path);
    }
}

/// Strictly validate a Tor v3 `<56-char-base32>.onion:<port>` endpoint (no clearnet/IP/DNS).
pub fn parse_onion_v3_target(target: &str) -> Result<(String, u16, HsId), String> {
    let trimmed = target.trim();
    let (host, port) = if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        let port: u16 = p_str
            .parse()
            .map_err(|_| "invalid Tor .onion target port".to_string())?;
        if port == 0 {
            return Err("invalid port 0 for Tor target".to_string());
        }
        (h.to_ascii_lowercase(), port)
    } else {
        (trimmed.to_ascii_lowercase(), DEFAULT_ONION_PORT)
    };

    if !host.ends_with(".onion") || host.len() != 62 {
        return Err("target must be a valid 56-char Tor v3 <addr>.onion[:port]".to_string());
    }
    let hsid = HsId::from_str(&host).map_err(|e| format!("invalid Tor v3 .onion address: {e}"))?;
    Ok((host, port, hsid))
}

#[cfg(not(unix))]
fn system_icacls_exe() -> PathBuf {
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    Path::new(&sysroot).join("System32").join("icacls.exe")
}

#[cfg(not(unix))]
fn validated_windows_username() -> Result<String, io::Error> {
    let user = std::env::var("USERNAME").map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "USERNAME unavailable for Windows owner-only ACL enforcement",
        )
    })?;
    if user.is_empty() || user.contains(['\\', '"', ':', '/']) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "USERNAME contains invalid characters for Windows ACL",
        ));
    }
    Ok(user)
}

#[cfg(not(unix))]
fn verify_windows_owner_dacl(path: &Path) -> Result<(), String> {
    let user = validated_windows_username().map_err(|e| e.to_string())?;
    let user_lc = user.to_lowercase();
    let out = std::process::Command::new(system_icacls_exe())
        .arg(path)
        .output()
        .map_err(|e| format!("failed querying ACL for {}: {e}", path.display()))?;
    if !out.status.success() {
        return Err(format!("icacls query failed for {}", path.display()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout).to_lowercase();
    let prefix = path.to_string_lossy().to_lowercase();
    let mut ace_text = String::new();
    for raw in stdout.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("successfully processed")
            || trimmed.starts_with("processed ")
        {
            continue;
        }
        let rem = trimmed
            .strip_prefix(&prefix)
            .map(str::trim_start)
            .unwrap_or(trimmed);
        if !rem.is_empty() {
            ace_text.push_str(rem);
            ace_text.push('\n');
        }
    }
    for forbidden in [
        "everyone",
        "authenticated users",
        "builtin\\users",
        "nt authority\\interactive",
        "nt authority\\network",
    ] {
        if ace_text.contains(forbidden) {
            return Err(format!(
                "refusing '{}' with insecure Windows principal ACL ({forbidden})",
                path.display()
            ));
        }
    }
    let has_user = ace_text.lines().any(|line| {
        line.contains(&format!("\\{user_lc}:")) || line.starts_with(&format!("{user_lc}:"))
    });
    if !has_user {
        return Err(format!(
            "refusing '{}' without explicit owner ACE for '{user}'",
            path.display()
        ));
    }
    Ok(())
}

fn ensure_regular_non_symlink(path: &Path, label: &str) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {label} ({}): {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular file for {label}: {}",
            path.display()
        ));
    }
    #[cfg(not(unix))]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & 0x400) != 0 {
            return Err(format!(
                "refusing Windows reparse point for {label}: {}",
                path.display()
            ));
        }
    }
    Ok(meta)
}

fn write_new_file_strict(path: &Path, content: &str, restrict_mode: bool) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink output target: {}",
                path.display()
            ));
        }
        return Err(format!(
            "refusing to overwrite existing file: {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if restrict_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    if restrict_mode {
        use std::os::windows::fs::OpenOptionsExt;
        // Hold write/delete lock and verify owner-only ACL BEFORE writing secret material
        opts.share_mode(0x0000_0001).custom_flags(0x0020_0000);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed creating {}: {e}", path.display()))?;
    #[cfg(not(unix))]
    if restrict_mode {
        let user = match validated_windows_username() {
            Ok(u) => u,
            Err(e) => {
                drop(f);
                let _ = fs::remove_file(path);
                return Err(e.to_string());
            }
        };
        let grant = format!("{user}:F");
        let ok = std::process::Command::new(system_icacls_exe())
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &grant])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok {
            drop(f);
            let _ = fs::remove_file(path);
            return Err(format!(
                "failed enforcing owner-only ACL on {}",
                path.display()
            ));
        }
        if let Err(e) = verify_windows_owner_dacl(path) {
            drop(f);
            let _ = fs::remove_file(path);
            return Err(e);
        }
    }
    f.write_all(content.as_bytes())
        .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
    f.sync_all().map_err(|_| "failed syncing key output".to_string())
}

fn parse_client_auth_pk(arg: &str) -> Result<HsClientDescEncKey, String> {
    let raw = if let Ok(meta) = fs::symlink_metadata(arg) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "refusing symlink or non-regular file for --client-auth-pk: {arg}"
            ));
        }
        fs::read_to_string(arg).map_err(|e| format!("failed to read client auth pk: {e}"))?
    } else {
        arg.to_string()
    };
    let s = raw.trim();
    HsClientDescEncKey::from_str(s).map_err(|e| {
        format!("invalid ClientAuthV3 public key (expected descriptor:x25519:<base32>): {e}")
    })
}

fn parse_client_auth_sk_hex(hex_str: &str) -> Result<HsClientDescEncSecretKey, String> {
    let clean = Zeroizing::new(hex_str.trim().to_string());
    if clean.len() != 64 {
        return Err("ClientAuthV3 secret key must be 64 hex characters (32 bytes)".to_string());
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    let (chunks, _) = clean.as_bytes().as_chunks::<2>();
    for (i, chunk) in chunks.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "invalid UTF-8 in secret key")?;
        raw[i] = u8::from_str_radix(s, 16).map_err(|_| "invalid hex in secret key")?;
    }
    let secret = curve25519::StaticSecret::from(*raw);
    Ok(HsClientDescEncSecretKey::from(secret))
}

fn cmd_client_auth_keygen(args: &[String]) -> Result<(), String> {
    use std::fmt::Write as _;
    let output = |flag: &str| {
        if args.iter().filter(|s| s.as_str() == flag).count() != 1 {
            return Err(format!("exactly one {flag} path required"));
        }
        get_flag(args, flag)
            .filter(|s| !s.trim().is_empty() && !s.starts_with('-'))
            .ok_or_else(|| format!("missing {flag} path"))
    };
    let public = output("--out-pk")?;
    let private = output("--out-sk")?;
    if public == private {
        return Err("distinct key output paths required".into());
    }
    for path in [&public, &private] {
        if !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
            return Err("refusing to overwrite existing or inaccessible key output".into());
        }
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| "client key generation failed")?;
    let sk = curve25519::StaticSecret::from(*seed);
    let pk = curve25519::PublicKey::from(&sk);
    let desc_pk = HsClientDescEncKey::from(pk).to_string();
    let mut sk_hex = Zeroizing::new(String::with_capacity(65));
    for b in seed.iter() {
        write!(&mut *sk_hex, "{b:02x}").map_err(|_| "client key encoding failed")?;
    }
    sk_hex.push('\n');
    // Publish the descriptor key only after durable private key storage.
    write_new_file_strict(Path::new(&private), &sk_hex, true)?;
    write_new_file_strict(Path::new(&public), &format!("{desc_pk}\n"), false)
        .map_err(|_| "public key write failed, private output already exists".to_string())
}

fn build_tor_config(
    work: &VolatileWorkDir,
    args: &[String],
) -> Result<arti_client::TorClientConfig, String> {
    let mut cfg = TorClientConfigBuilder::from_directories(work.state_dir(), work.cache_dir());
    cfg.storage()
        .keystore()
        .primary()
        .kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));
    cfg.vanguards()
        .mode(ExplicitOrAuto::Explicit(VanguardMode::Full));

    if let Some(pt_bin) = get_flag(args, "--pt-binary") {
        let pt_path = Path::new(&pt_bin);
        ensure_regular_non_symlink(pt_path, "--pt-binary")?;
        let pt_type = get_flag(args, "--pt-type").ok_or_else(|| {
            "--pt-type <webtunnel|obfs4> is required with --pt-binary".to_string()
        })?;
        if is_strategic_mode(args) && pt_type != "webtunnel" {
            return Err(format!(
                "STRATEGIC REFUSAL: --strategic-mode requires --pt-type webtunnel (got '{pt_type}')"
            ));
        }
        let bridge_line = get_flag(args, "--pt-bridge")
            .ok_or_else(|| "--pt-bridge <bridge-line> is required with --pt-binary".to_string())?;

        let bridge: BridgeConfigBuilder = bridge_line
            .parse()
            .map_err(|e| format!("invalid --pt-bridge line: {e}"))?;
        cfg.bridges().bridges().push(bridge);

        let proto = pt_type
            .parse()
            .map_err(|e| format!("invalid --pt-type '{pt_type}': {e}"))?;
        let mut transport = TransportConfigBuilder::default();
        transport
            .protocols(vec![proto])
            .path(CfgPath::new_literal(pt_path.to_path_buf()))
            .run_on_startup(true);
        cfg.bridges().transports().push(transport);
    }

    cfg.build()
        .map_err(|e| format!("failed to build TorClientConfig: {e}"))
}

async fn write_ipc_frame<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.is_empty() || data.len() > MAX_IPC_FRAME_LEN || data.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC frame size out of bounds",
        ));
    }
    w.write_all(&(data.len() as u16).to_be_bytes()).await?;
    w.write_all(data).await?;
    w.flush().await
}

fn incomplete_frame(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::NotConnected {
        io::Error::new(io::ErrorKind::UnexpectedEof, "connection lost within frame")
    } else {
        e
    }
}

async fn read_ipc_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    enforced_quantum: Option<usize>,
) -> io::Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 2];
    if r.read(&mut hdr[..1]).await? == 0 {
        return Ok(None);
    }
    // A partial header is a broken frame, never a clean stream boundary.
    r.read_exact(&mut hdr[1..]).await.map_err(incomplete_frame)?;
    let len = u16::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_IPC_FRAME_LEN || enforced_quantum.is_some_and(|q| len != q) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed or non-quantum IPC frame length",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.map_err(incomplete_frame)?;
    Ok(Some(buf))
}

/// Symmetrically bridge anonymous OS pipe (`stdin`/`stdout`) and an Arti `DataStream`,
/// optionally enforcing constant `enforced_quantum` frame lengths at the MILS process boundary.
async fn pump_pipe_to_tor_stream<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: S,
    enforced_quantum: Option<usize>,
) -> io::Result<()> {
    pump_single_io(stream, tokio::io::stdin(), tokio::io::stdout(), enforced_quantum).await
}

async fn pump_single_io<S, R, W>(
    stream: S,
    mut pipe_in: R,
    mut pipe_out: W,
    enforced_quantum: Option<usize>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut tor_r, mut tor_w) = tokio::io::split(stream);
    let up = async {
        while let Some(frame) = read_ipc_frame(&mut pipe_in, enforced_quantum).await? {
            write_ipc_frame(&mut tor_w, &frame).await?;
        }
        tor_w.flush().await
    };
    let down = async {
        loop {
            match read_ipc_frame(&mut tor_r, enforced_quantum).await {
                Ok(Some(frame)) => write_ipc_frame(&mut pipe_out, &frame).await?,
                Ok(None) => break,
                // Only a disconnect before the first header byte qualifies.
                // incomplete_frame converts every mid-frame loss to UnexpectedEof.
                Err(e) if e.kind() == io::ErrorKind::NotConnected => {
                    pipe_out.flush().await?;
                    return Ok(Some(e));
                }
                Err(e) => return Err(e),
            }
        }
        pipe_out.flush().await?;
        Ok(None)
    };
    tokio::pin!(down);
    tokio::select! {
        biased;
        res = up => {
            res?;
            // A successful Arti flush queues cells. Keep the circuit alive
            // briefly so the final authenticated close can reach the peer.
            // Never wait for both endpoints to close their writers first.
            match tokio::time::timeout(std::time::Duration::from_secs(4), down).await {
                // Local EOF and a successful flush are both required before
                // treating Arti's boundary disconnect as transport teardown.
                Ok(result) => result.map(|_| ()),
                Err(_) => tor_w.shutdown().await,
            }
        },
        res = &mut down => match res? {
            Some(e) => Err(e),
            None => Ok(()),
        },
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

const MAX_MULTIPATH_OOO: usize = 2048;
type MultipathRxItem = io::Result<(u32, Vec<u8>)>;

async fn write_multipath_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    seq: u32,
    data: &[u8],
) -> io::Result<()> {
    if data.is_empty() || data.len() > MAX_IPC_FRAME_LEN || (data.len() + 4) > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "multipath frame size out of bounds",
        ));
    }
    w.write_all(&((4 + data.len()) as u16).to_be_bytes())
        .await?;
    w.write_all(&seq.to_be_bytes()).await?;
    w.write_all(data).await?;
    w.flush().await
}

async fn read_multipath_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    enforced_quantum: Option<usize>,
) -> io::Result<Option<(u32, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    match r.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let total_len = u16::from_be_bytes(hdr) as usize;
    if total_len <= 4 || total_len > MAX_IPC_FRAME_LEN + 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed multipath frame length",
        ));
    }
    let mut seq_buf = [0u8; 4];
    r.read_exact(&mut seq_buf).await?;
    let payload_len = total_len - 4;
    if enforced_quantum.is_some_and(|q| payload_len != q) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-quantum multipath frame rejected by MILS guard",
        ));
    }
    let mut buf = vec![0u8; payload_len];
    r.read_exact(&mut buf).await?;
    Ok(Some((u32::from_be_bytes(seq_buf), buf)))
}

type MultipathWriter<S> = std::sync::Arc<tokio::sync::Mutex<tokio::io::WriteHalf<S>>>;

async fn register_multipath_leg<S>(
    stream: S,
    writers: &std::sync::Arc<tokio::sync::Mutex<Vec<MultipathWriter<S>>>>,
    down_tx: tokio::sync::mpsc::Sender<MultipathRxItem>,
    leg_notify: std::sync::Arc<tokio::sync::Notify>,
    enforced_quantum: Option<usize>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sr, sw) = tokio::io::split(stream);
    let writer_arc = std::sync::Arc::new(tokio::sync::Mutex::new(sw));
    writers.lock().await.push(writer_arc.clone());
    leg_notify.notify_waiters();
    let writers_c = writers.clone();
    let notify_c = leg_notify.clone();
    tokio::spawn(async move {
        loop {
            match read_multipath_frame(&mut sr, enforced_quantum).await {
                Ok(Some(item)) => {
                    if down_tx.send(Ok(item)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = down_tx.send(Err(e)).await;
                    break;
                }
            }
        }
        writers_c
            .lock()
            .await
            .retain(|entry| !std::sync::Arc::ptr_eq(entry, &writer_arc));
        notify_c.notify_waiters();
    });
}

async fn pump_pipe_to_multipath_streams_io<S, R, W>(
    first_stream: S,
    mut leg_rx: tokio::sync::mpsc::Receiver<S>,
    mut pipe_in: R,
    mut pipe_out: W,
    enforced_quantum: Option<usize>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let writers = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<MultipathWriter<S>>::new()));
    let (down_tx, mut down_rx) = tokio::sync::mpsc::channel::<MultipathRxItem>(128);
    let leg_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    let legs_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    register_multipath_leg(
        first_stream,
        &writers,
        down_tx.clone(),
        leg_notify.clone(),
        enforced_quantum,
    )
    .await;
    while let Ok(extra) = leg_rx.try_recv() {
        register_multipath_leg(
            extra,
            &writers,
            down_tx.clone(),
            leg_notify.clone(),
            enforced_quantum,
        )
        .await;
    }
    let accept_writers = writers.clone();
    let accept_dtx = down_tx.clone();
    let accept_notify = leg_notify.clone();
    let accept_done = legs_done.clone();
    drop(down_tx);
    let leg_join = tokio::spawn(async move {
        while let Some(extra) = leg_rx.recv().await {
            register_multipath_leg(
                extra,
                &accept_writers,
                accept_dtx.clone(),
                accept_notify.clone(),
                enforced_quantum,
            )
            .await;
        }
        accept_done.store(true, std::sync::atomic::Ordering::Release);
        accept_notify.notify_waiters();
    });

    let up_writers = writers.clone();
    let up_notify = leg_notify.clone();
    let up_done = legs_done.clone();
    let up = async {
        let mut next_seq = 0u32;
        let mut rr_idx = 0usize;
        while let Some(frame) = read_ipc_frame(&mut pipe_in, enforced_quantum).await? {
            loop {
                let maybe_writer = {
                    let guard = up_writers.lock().await;
                    if guard.is_empty() {
                        None
                    } else {
                        let idx = rr_idx % guard.len();
                        rr_idx = rr_idx.wrapping_add(1);
                        Some(guard[idx].clone())
                    }
                };
                let Some(writer_arc) = maybe_writer else {
                    if !up_done.load(std::sync::atomic::Ordering::Acquire)
                        && tokio::time::timeout(
                            std::time::Duration::from_secs(5),
                            up_notify.notified(),
                        )
                        .await
                        .is_ok()
                    {
                        continue;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "all multipath Tor circuits closed",
                    ));
                };
                let write_ok = {
                    let mut w = writer_arc.lock().await;
                    write_multipath_frame(&mut *w, next_seq, &frame)
                        .await
                        .is_ok()
                };
                if write_ok {
                    break;
                }
                let mut guard = up_writers.lock().await;
                guard.retain(|entry| !std::sync::Arc::ptr_eq(entry, &writer_arc));
            }
            next_seq = next_seq.wrapping_add(1);
        }
        let snapshot = up_writers.lock().await.clone();
        for writer_arc in snapshot {
            let _ = writer_arc.lock().await.shutdown().await;
        }
        io::Result::<()>::Ok(())
    };

    let down = async {
        let mut expected_seq = 0u32;
        let mut pending = std::collections::BTreeMap::<u32, Vec<u8>>::new();
        while let Some(item) = down_rx.recv().await {
            let (seq, frame) = item?;
            let delta = seq.wrapping_sub(expected_seq);
            if delta == 0 {
                write_ipc_frame(&mut pipe_out, &frame).await?;
                expected_seq = expected_seq.wrapping_add(1);
                while let Some(ready) = pending.remove(&expected_seq) {
                    write_ipc_frame(&mut pipe_out, &ready).await?;
                    expected_seq = expected_seq.wrapping_add(1);
                }
            } else if (delta as usize) <= MAX_MULTIPATH_OOO {
                if pending.len() >= MAX_MULTIPATH_OOO || pending.contains_key(&seq) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "multipath reorder window overflow/duplicate",
                    ));
                }
                pending.insert(seq, frame);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stale or out-of-window multipath sequence",
                ));
            }
        }
        if !pending.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "multipath stream ended with gaps in reorder buffer",
            ));
        }
        let _ = pipe_out.flush().await;
        io::Result::<()>::Ok(())
    };

    tokio::pin!(down);
    let res = tokio::select! {
        res = up => match res {
            Ok(()) => {
                match tokio::time::timeout(std::time::Duration::from_millis(250), &mut down).await {
                    Ok(r) => r,
                    Err(_) => Ok(()),
                }
            }
            Err(e) => Err(e),
        },
        res = &mut down => res,
    };
    leg_join.abort();
    res
}

async fn pump_pipe_to_multipath_streams<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    first_stream: S,
    leg_rx: tokio::sync::mpsc::Receiver<S>,
    enforced_quantum: Option<usize>,
) -> io::Result<()> {
    tokio::select! {
        res = pump_pipe_to_multipath_streams_io(
            first_stream,
            leg_rx,
            tokio::io::stdin(),
            tokio::io::stdout(),
            enforced_quantum,
        ) => res,
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

const MUX_OP_OPEN: u8 = 0x01;
const MUX_OP_DATA: u8 = 0x02;
const MUX_OP_CLOSE: u8 = 0x03;
const MAX_MUX_CONNECTIONS: usize = 64;

fn encode_mux_packet(conn_id: u32, op: u8, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(5 + payload.len());
    pkt.extend_from_slice(&conn_id.to_be_bytes());
    pkt.push(op);
    pkt.extend_from_slice(payload);
    pkt
}

fn decode_mux_packet(buf: &[u8]) -> io::Result<(u32, u8, &[u8])> {
    if buf.len() < 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated mux IPC packet",
        ));
    }
    let conn_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let op = buf[4];
    Ok((conn_id, op, &buf[5..]))
}

async fn wait_for_publication(
    mut events: impl futures::Stream<Item = bool> + Unpin,
    startup_bounded: bool,
) -> Result<(), String> {
    let published = async {
        while let Some(reachable) = events.next().await {
            if reachable {
                return Ok(());
            }
        }
        Err("onion status stream closed before publication".to_string())
    };
    // With a parent budget, main already covers bootstrap, publication
    // and first connection with one timer. Never restart that timer here.
    if startup_bounded {
        published.await
    } else {
        tokio::time::timeout(std::time::Duration::from_secs(120), published)
            .await
            .map_err(|_| "onion publication timed out".to_string())?
    }
}

async fn setup_responder_onion(
    args: &[String],
    work: &VolatileWorkDir,
) -> Result<
    (
        std::sync::Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
        std::sync::Arc<tor_hsservice::RunningOnionService>,
        impl futures::Stream<Item = tor_hsservice::RendRequest>,
        u16,
    ),
    String,
> {
    let port: u16 = get_flag(args, "--port")
        .map(|s| s.parse().map_err(|_| "invalid --port".to_string()))
        .transpose()?
        .unwrap_or(DEFAULT_ONION_PORT);
    if port == 0 {
        return Err("--port must be 1..=65535".to_string());
    }

    let require_restricted = has_flag(args, "--require-restricted-discovery") || is_production_env();
    let client_auth_pk = get_flag(args, "--client-auth-pk")
        .map(|s| parse_client_auth_pk(&s))
        .transpose()?;
    if require_restricted && client_auth_pk.is_none() {
        return Err("--require-restricted-discovery requires --client-auth-pk".to_string());
    }

    let tor_cfg = build_tor_config(work, args)?;
    eprintln!("[TOR-BRIDGE] Bootstrapping ephemeral Arti Tor client (Vanguards + RAM keystore)...");
    let client = TorClient::create_bootstrapped(tor_cfg)
        .await
        .map_err(|e| format!("Arti bootstrap failed: {e}"))?;

    let mut svc_cfg = OnionServiceConfigBuilder::default();
    let nickname = HsNickname::new("st2027_ephem".to_string())
        .map_err(|e| format!("invalid HS nickname: {e}"))?;
    svc_cfg.nickname(nickname);

    if let Some(auth_pk) = client_auth_pk {
        let client_nick = HsClientNickname::from_str("peer0")
            .map_err(|e| format!("invalid client nickname: {e}"))?;
        let rd = svc_cfg.restricted_discovery();
        rd.enabled(true);
        rd.static_keys().access().push((client_nick, auth_pk));
        eprintln!("[TOR-BRIDGE] Restricted Discovery (ClientAuthV3) ENFORCED on descriptor");
    }

    let built_svc = svc_cfg
        .build()
        .map_err(|e| format!("OnionServiceConfig build failed: {e}"))?;

    let (svc, rend_requests) = client
        .launch_onion_service(built_svc)
        .map_err(|e| format!("launch_onion_service failed: {e}"))?
        .ok_or_else(|| "onion service returned None".to_string())?;

    let hsid = svc
        .onion_address()
        .ok_or_else(|| "ephemeral onion address unavailable".to_string())?;
    let onion_str = hsid.display_unredacted().to_string();

    eprintln!("[TOR-BRIDGE] Publishing ephemeral v3 onion descriptor & building intro circuits...");
    wait_for_publication(
        svc.status_events().map(|st| st.state().is_fully_reachable()),
        startup_budget(args)?.is_some(),
    ).await?;
    eprintln!("[ONION] {onion_str}:{port}");
    Ok((client, svc, rend_requests, port))
}

type MuxConnMap = std::sync::Arc<
    tokio::sync::Mutex<std::collections::HashMap<u32, tokio::sync::mpsc::Sender<Option<Vec<u8>>>>>,
>;

async fn pump_mux_loop_io<S, R, W>(
    mut incoming_rx: tokio::sync::mpsc::Receiver<S>,
    mut pipe_in: R,
    mut pipe_out: W,
    enforced_quantum: Option<usize>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let conns: MuxConnMap = std::sync::Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    let conn_handles: std::sync::Arc<tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> =
        std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);

    let out_fut = async move {
        while let Some(pkt) = out_rx.recv().await {
            write_ipc_frame(&mut pipe_out, &pkt).await?;
        }
        let _ = pipe_out.flush().await;
        io::Result::<()>::Ok(())
    };

    let conns_in = conns.clone();
    let handles_in = conn_handles.clone();
    let in_fut = async {
        while let Some(raw_pkt) = read_ipc_frame(&mut pipe_in, None).await? {
            let (conn_id, op, payload) = decode_mux_packet(&raw_pkt)?;
            match op {
                MUX_OP_DATA => {
                    if payload.is_empty()
                        || enforced_quantum.is_some_and(|q| payload.len() != q)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "mux DATA violates enforced quantum size",
                        ));
                    }
                    let tx_opt = conns_in.lock().await.get(&conn_id).cloned();
                    if let Some(tx) = tx_opt {
                        let _ = tx.send(Some(payload.to_vec())).await;
                    }
                }
                MUX_OP_CLOSE => {
                    let tx_opt = conns_in.lock().await.remove(&conn_id);
                    if let Some(tx) = tx_opt {
                        let _ = tx.send(None).await;
                    }
                }
                _ => {}
            }
        }
        // Gracefully signal all active connections to flush queued frames and close Tor streams.
        let drained: Vec<_> = conns_in.lock().await.drain().map(|(_, tx)| tx).collect();
        for tx in drained {
            let _ = tx.send(None).await;
        }
        let active_handles: Vec<_> = std::mem::take(&mut *handles_in.lock().await);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(12), async move {
            for h in active_handles {
                let _ = h.await;
            }
        })
        .await;
        io::Result::<()>::Ok(())
    };

    let conns_accept = conns.clone();
    let handles_accept = conn_handles.clone();
    let out_tx_accept = out_tx.clone();
    let accept_fut = async move {
        let mut next_id: u32 = 1;
        while let Some(stream) = incoming_rx.recv().await {
            if conns_accept.lock().await.len() >= MAX_MUX_CONNECTIONS {
                drop(stream);
                continue;
            }
            let conn_id = next_id;
            next_id = next_id.wrapping_add(1).max(1);
            let (up_tx, mut up_rx) = tokio::sync::mpsc::channel::<Option<Vec<u8>>>(64);
            conns_accept.lock().await.insert(conn_id, up_tx);

            if out_tx_accept
                .send(encode_mux_packet(conn_id, MUX_OP_OPEN, &[]))
                .await
                .is_err()
            {
                break;
            }
            let out_tx_c = out_tx_accept.clone();
            let conns_c = conns_accept.clone();
            let jh = tokio::spawn(async move {
                let (mut tor_r, mut tor_w) = tokio::io::split(stream);
                let (peer_closed_tx, mut peer_closed_rx) = tokio::sync::watch::channel(false);
                let up_writer = tokio::spawn(async move {
                    while let Some(maybe_frame) = up_rx.recv().await {
                        match maybe_frame {
                            Some(frame) => {
                                if write_ipc_frame(&mut tor_w, &frame).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    let _ = tor_w.flush().await;
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        peer_closed_rx.wait_for(|&closed| closed),
                    )
                    .await;
                    let _ = tor_w.shutdown().await;
                });
                let out_tx_r = out_tx_c.clone();
                let down_reader = tokio::spawn(async move {
                    let mut down_frames = 0usize;
                    loop {
                        match read_ipc_frame(&mut tor_r, enforced_quantum).await {
                            Ok(Some(frame)) => {
                                down_frames += 1;
                                if out_tx_r
                                    .send(encode_mux_packet(conn_id, MUX_OP_DATA, &frame))
                                    .await
                                    .is_err()
                                {
                                    eprintln!("[TOR-MUX] conn={conn_id} out_tx_r closed at frame {down_frames}");
                                    break;
                                }
                            }
                            Ok(None) => {
                                eprintln!("[TOR-MUX] conn={conn_id} tor_r clean EOF after {down_frames} frames");
                                break;
                            }
                            Err(e) => {
                                eprintln!("[TOR-MUX] conn={conn_id} tor_r error after {down_frames} frames: {e}");
                                break;
                            }
                        }
                    }
                    let _ = peer_closed_tx.send(true);
                });
                let _ = tokio::join!(up_writer, down_reader);
                conns_c.lock().await.remove(&conn_id);
                let _ = out_tx_c
                    .send(encode_mux_packet(conn_id, MUX_OP_CLOSE, &[]))
                    .await;
            });
            let mut guard = handles_accept.lock().await;
            guard.retain(|h| !h.is_finished());
            guard.push(jh);
        }
        std::future::pending::<()>().await;
    };

    let in_and_accept = async {
        tokio::select! {
            r = in_fut => r,
            _ = accept_fut => Ok(()),
        }
    };

    tokio::select! {
        r = in_and_accept => {
            drop(out_tx);
            r
        }
        r = out_fut => r,
    }
}

async fn run_responder(
    args: &[String],
    work: &VolatileWorkDir,
    ready: tokio::sync::oneshot::Sender<()>,
) -> Result<(), String> {
    let enforced_quantum = parse_enforced_quantum(args)?;
    let tor_circuits = parse_tor_circuits(args)?;
    let (_client, _svc, rend_requests, port) = setup_responder_onion(args, work).await?;

    let mut stream_reqs = Box::pin(tor_hsservice::handle_rend_requests(rend_requests));
    let mut accepted = None;
    while let Some(req) = stream_reqs.next().await {
        match req.request() {
            IncomingStreamRequest::Begin(begin) if begin.port().get() == port => {
                let ds = req
                    .accept(Connected::new_empty())
                    .await
                    .map_err(|e| format!("failed to accept rendezvous stream: {e}"))?;
                accepted = Some(ds);
                break;
            }
            _ => {
                let _ = req.reject(End::new_misc()).await;
            }
        }
    }

    let Some(data_stream) = accepted else {
        return Err("onion service closed before receiving an authorized stream".to_string());
    };
    let _ = ready.send(());
    eprintln!("[CONNECTED]");

    if tor_circuits == 1 {
        // Reject any concurrent secondary rendezvous attempts when single-circuit mode is selected.
        let reject_extra = async {
            while let Some(extra) = stream_reqs.next().await {
                let _ = extra.shutdown_circuit();
            }
        };

        tokio::select! {
            res = pump_pipe_to_tor_stream(data_stream, enforced_quantum) => res.map_err(|e| format!("stream bridge IO error: {e}")),
            _ = reject_extra => Ok(()),
        }
    } else {
        let (leg_tx, leg_rx) = tokio::sync::mpsc::channel(8);
        let accept_extra = async move {
            let mut active = 1usize;
            while let Some(req) = stream_reqs.next().await {
                if active >= tor_circuits {
                    let _ = req.shutdown_circuit();
                    continue;
                }
                match req.request() {
                    IncomingStreamRequest::Begin(begin) if begin.port().get() == port => {
                        let Ok(ds) = req.accept(Connected::new_empty()).await else {
                            continue;
                        };
                        if leg_tx.send(ds).await.is_ok() {
                            active += 1;
                        }
                    }
                    _ => {
                        let _ = req.reject(End::new_misc()).await;
                    }
                }
            }
        };

        tokio::select! {
            res = pump_pipe_to_multipath_streams(data_stream, leg_rx, enforced_quantum) => res.map_err(|e| format!("multipath stream bridge IO error: {e}")),
            _ = accept_extra => Ok(()),
        }
    }
}

async fn run_multi_responder(
    args: &[String],
    work: &VolatileWorkDir,
    ready: tokio::sync::oneshot::Sender<()>,
) -> Result<(), String> {
    let enforced_quantum = parse_enforced_quantum(args)?;
    let (_client, _svc, rend_requests, port) = setup_responder_onion(args, work).await?;

    let (inc_tx, inc_rx) = tokio::sync::mpsc::channel(MAX_MUX_CONNECTIONS);
    let accept_task = tokio::spawn(async move {
        let mut ready = Some(ready);
        let mut stream_reqs = Box::pin(tor_hsservice::handle_rend_requests(rend_requests));
        while let Some(req) = stream_reqs.next().await {
            match req.request() {
                IncomingStreamRequest::Begin(begin) if begin.port().get() == port => {
                    let Ok(ds) = req.accept(Connected::new_empty()).await else {
                        continue;
                    };
                    if inc_tx.send(ds).await.is_err() {
                        break;
                    }
                    if let Some(sender) = ready.take() {
                        let _ = sender.send(());
                    }
                }
                _ => {
                    let _ = req.reject(End::new_misc()).await;
                }
            }
        }
    });

    let res = pump_mux_loop_io(inc_rx, tokio::io::stdin(), tokio::io::stdout(), enforced_quantum)
        .await
        .map_err(|e| format!("multi-responder bridge IO error: {e}"));
    accept_task.abort();
    res
}

// A bounded worker can use the remaining startup budget for transient
// rendezvous failures. Never reconnect after accepting a stream.
fn rendezvous_retry(kind: ErrorKind, attempt: usize, bounded: bool) -> Option<std::time::Duration> {
    if attempt >= (if bounded { 32 } else { 12 })
        || !matches!(kind, ErrorKind::BootstrapRequired
            | ErrorKind::OnionServiceNotFound
            | ErrorKind::TorNetworkTimeout
            | ErrorKind::RemoteNetworkTimeout
            | ErrorKind::OnionServiceConnectionFailed
            | ErrorKind::TorDirectoryUnusable
            | ErrorKind::TransientFailure)
    {
        return None;
    }
    let seconds = if bounded { (attempt * 3).clamp(3, 20) } else { 3 };
    Some(std::time::Duration::from_secs(seconds as u64))
}

async fn connect_with_retry<T, F, Fut>(bounded: bool, mut dial: F) -> Result<T, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, ErrorKind>>,
{
    let mut attempt = 0;
    loop {
        attempt += 1;
        match dial().await {
            Ok(stream) => return Ok(stream),
            Err(kind) => {
                let Some(delay) = rendezvous_retry(kind, attempt, bounded) else {
                    return Err(format!("Tor rendezvous failed: {kind}"));
                };
                eprintln!("[TOR-BRIDGE] Rendezvous retry {attempt}: {kind}");
                tokio::time::sleep(delay).await;
            }
        }
    }
}

async fn run_initiator(
    args: &[String],
    work: &VolatileWorkDir,
    ready: tokio::sync::oneshot::Sender<()>,
) -> Result<(), String> {
    let enforced_quantum = parse_enforced_quantum(args)?;
    let tor_circuits = parse_tor_circuits(args)?;
    let target = get_flag(args, "--to")
        .ok_or_else(|| "--to <56-char>.onion:<port> is required in initiator mode".to_string())?;
    let (host, port, hsid) = parse_onion_v3_target(&target)?;

    let auth_sk_hex = if has_flag(args, "--auth-sk-stdin") {
        let mut s = Zeroizing::new(String::new());
        io::stdin()
            .read_line(&mut s)
            .map_err(|e| format!("failed reading --auth-sk-stdin: {e}"))?;
        Some(s)
    } else if let Some(path) = get_flag(args, "--auth-sk-file") {
        let meta = ensure_regular_non_symlink(Path::new(&path), "--auth-sk-file")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o077) != 0 {
                return Err(format!(
                    "--auth-sk-file '{path}' must not have group/other permissions (require 0600)"
                ));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            verify_windows_owner_dacl(Path::new(&path))?;
        }
        let s =
            fs::read_to_string(&path).map_err(|e| format!("failed reading --auth-sk-file: {e}"))?;
        Some(Zeroizing::new(s))
    } else {
        if is_production_env() {
            return Err(
                "PRODUCTION REFUSAL: Tor initiator requires ClientAuthV3 (--auth-sk-file or --auth-sk-stdin) under P2P_PRODUCTION=1"
                    .to_string(),
            );
        }
        None
    };

    let tor_cfg = build_tor_config(work, args)?;
    eprintln!("[TOR-BRIDGE] Bootstrapping ephemeral Arti Tor client...");
    let client = TorClient::create_bootstrapped(tor_cfg)
        .await
        .map_err(|e| format!("Arti bootstrap failed: {e}"))?;

    if let Some(ref sk_hex) = auth_sk_hex {
        let sk = parse_client_auth_sk_hex(sk_hex)?;
        client
            .insert_service_discovery_key(KeystoreSelector::Primary, hsid, sk)
            .map_err(|e| format!("failed inserting ClientAuthV3 key into RAM keystore: {e}"))?;
        eprintln!("[TOR-BRIDGE] ClientAuthV3 discovery key loaded into RAM keystore");
    }

    eprintln!("[TOR-BRIDGE] Starting Tor rendezvous");
    let bounded = startup_budget(args)?.is_some();
    let data_stream = connect_with_retry(bounded, || async {
        client.connect((host.as_str(), port)).await.map_err(|e| e.kind())
    }).await?;
    let _ = ready.send(());
    eprintln!("[CONNECTED]");

    if tor_circuits == 1 {
        pump_pipe_to_tor_stream(data_stream, enforced_quantum)
            .await
            .map_err(|e| format!("stream bridge IO error: {e}"))
    } else {
        let (leg_tx, leg_rx) = tokio::sync::mpsc::channel(8);
        for _ in 1..tor_circuits {
            let leg_client = client.isolated_client();
            let leg_host = host.clone();
            let leg_tx_c = leg_tx.clone();
            tokio::spawn(async move {
                for _attempt in 1..=6usize {
                    match leg_client.connect((leg_host.as_str(), port)).await {
                        Ok(ds) => {
                            let _ = leg_tx_c.send(ds).await;
                            break;
                        }
                        Err(_) => tokio::time::sleep(std::time::Duration::from_secs(2)).await,
                    }
                }
            });
        }
        drop(leg_tx);
        pump_pipe_to_multipath_streams(data_stream, leg_rx, enforced_quantum)
            .await
            .map_err(|e| format!("multipath stream bridge IO error: {e}"))
    }
}

#[cfg(windows)]
fn suppress_core_dumps() {
    use std::ffi::{c_char, c_void};
    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
    const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;
    const WER_FAULT_REPORTING_NO_UI: u32 = 0x0020;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const PROCESS_DYNAMIC_CODE_POLICY: u32 = 2;
    const PROCESS_EXTENSION_POINT_DISABLE_POLICY: u32 = 6;
    const PROCESS_IMAGE_LOAD_POLICY: u32 = 10;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetErrorMode(u_mode: u32) -> u32;
        fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
        fn LoadLibraryExA(
            lp_lib_file_name: *const c_char,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn SetProcessMitigationPolicy(
            mitigation_policy: u32,
            lp_buffer: *const c_void,
            dw_length: usize,
        ) -> i32;
    }

    // SAFETY: Setting error-mode bitmask, restricting DLL search to System32, and enabling ACG/extension point blocks.
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
        let flags_one: u32 = 1;
        let _ = SetProcessMitigationPolicy(
            PROCESS_DYNAMIC_CODE_POLICY,
            (&flags_one as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>(),
        );
        let _ = SetProcessMitigationPolicy(
            PROCESS_EXTENSION_POINT_DISABLE_POLICY,
            (&flags_one as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>(),
        );
        // NoRemoteImages (0x1) | PreferSystem32Images (0x2) | NoLowMandatoryLabelImages (0x4)
        let image_load_flags: u32 = 0x1 | 0x2 | 0x4;
        let _ = SetProcessMitigationPolicy(
            PROCESS_IMAGE_LOAD_POLICY,
            (&image_load_flags as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>(),
        );
        let wer = LoadLibraryExA(
            c"wer.dll".as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if !wer.is_null() {
            let sym = GetProcAddress(wer, c"WerSetFlags".as_ptr());
            if !sym.is_null() {
                let wer_set_flags: extern "system" fn(u32) -> i32 = std::mem::transmute(sym);
                let _ = wer_set_flags(WER_FAULT_REPORTING_NO_UI);
            }
            let _ = FreeLibrary(wer);
        }
    }
}

#[cfg(target_os = "linux")]
fn suppress_core_dumps() {
    const PR_SET_DUMPABLE: i32 = 4;
    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    const RLIMIT_CORE: i32 = 4;

    #[repr(C)]
    struct RLimit {
        rlim_cur: u64,
        rlim_max: u64,
    }

    extern "C" {
        fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
        fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
    }

    let zero_lim = RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Standard Linux syscalls disabling ptrace/core dumps and privilege escalation.
    unsafe {
        let _ = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
        let _ = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        let _ = setrlimit(RLIMIT_CORE, &zero_lim as *const RLimit);
    }
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn suppress_core_dumps() {}

fn startup_budget(args: &[String]) -> Result<Option<std::time::Duration>, String> {
    let flag = "--startup-timeout-ms";
    match args.iter().filter(|s| s.as_str() == flag).count() {
        0 => Ok(None),
        1 => get_flag(args, flag)
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|n| *n > 0)
            .map(|n| Some(std::time::Duration::from_millis(n)))
            .ok_or_else(|| "invalid startup timeout".into()),
        _ => Err("duplicate startup timeout".into()),
    }
}

async fn startup_expired(
    budget: Option<std::time::Duration>,
    connected: tokio::sync::oneshot::Receiver<()>,
) {
    let Some(duration) = budget else {
        return std::future::pending::<()>().await;
    };
    if tokio::time::timeout(duration, connected).await.is_err() {
        return;
    }
    // The deadline applies only before connection. If the sender was
    // dropped, let the worker return its own error.
    std::future::pending::<()>().await;
}

fn main() {
    suppress_core_dumps();
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|s| s.starts_with("--production=")) {
        fail("use --production as a standalone flag");
    }
    if has_flag(&args, "--production") {
        std::env::set_var("P2P_PRODUCTION", "1");
    }
    let mode = get_flag(&args, "--mode").unwrap_or_else(|| usage());

    if mode == "client-auth-keygen" {
        cmd_client_auth_keygen(&args).unwrap_or_else(|e| fail(&e));
        return;
    }

    let budget = startup_budget(&args).unwrap_or_else(|e| fail(&e));
    let started = std::time::Instant::now();
    let work = VolatileWorkDir::create()
        .unwrap_or_else(|e| fail(&format!("failed creating volatile Arti dir: {e}")));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail(&format!("tokio runtime error: {e}")));

    let res = rt.block_on(async {
        let (ready, connected) = tokio::sync::oneshot::channel();
        let remaining = budget.map(|d| d.saturating_sub(started.elapsed()));
        if remaining == Some(std::time::Duration::ZERO) {
            return Err("bridge startup timed out".into());
        }
        tokio::select! {
            _ = startup_expired(remaining, connected) => Err("bridge startup timed out".into()),
            r = async {
                match mode.as_str() {
                    "responder" => run_responder(&args, &work, ready).await,
                    "multi-responder" => run_multi_responder(&args, &work, ready).await,
                    "initiator" => run_initiator(&args, &work, ready).await,
                    _ => Err(format!("unknown --mode '{mode}'")),
                }
            } => r,
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    });

    // Shut down Arti's background Tokio tasks so SQLite handles (dir.sqlite3)
    // are released before VolatileWorkDir wipes and unlinks the temp tree.
    rt.shutdown_timeout(std::time::Duration::from_millis(250));
    let work_path = work.path.clone();
    drop(work);
    if !matches!(fs::symlink_metadata(work_path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        fail("temporary bridge directory cleanup incomplete");
    }
    if let Err(e) = res {
        fail(&e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendezvous_retries_are_bounded_and_transient_only() {
        use std::time::Duration;
        let kind = ErrorKind::TorNetworkTimeout;
        assert_eq!(rendezvous_retry(kind, 1, true), Some(Duration::from_secs(3)));
        assert_eq!(rendezvous_retry(kind, 12, false), None);
        assert_eq!(rendezvous_retry(kind, 12, true), Some(Duration::from_secs(20)));
        assert_eq!(rendezvous_retry(kind, 32, true), None);
        assert_eq!(rendezvous_retry(ErrorKind::Internal, 1, true), None);
    }

    #[tokio::test]
    async fn transient_failure_recovers_once_without_redialing() {
        let mut attempts = 0;
        let connected = connect_with_retry(true, || {
            attempts += 1;
            std::future::ready(match attempts {
                1 => Err(ErrorKind::TorNetworkTimeout),
                2 => Ok("stream"),
                _ => panic!("redial after success"),
            })
        }).await;
        assert_eq!(connected.unwrap(), "stream");
        assert_eq!(attempts, 2);
    }

    #[tokio::test]
    async fn permanent_failure_does_not_retry() {
        let mut attempts = 0;
        let result = connect_with_retry(true, || {
            attempts += 1;
            assert_eq!(attempts, 1);
            std::future::ready(Err::<(), _>(ErrorKind::Internal))
        }).await;
        assert!(result.is_err());
        assert_eq!(attempts, 1);
    }

    #[tokio::test]
    async fn startup_deadline_cancels_backoff_and_stalled_dial() {
        use std::time::Duration;
        for stall in [false, true] {
            let attempts = std::cell::Cell::new(0);
            let (_ready, rx) = tokio::sync::oneshot::channel();
            tokio::select! {
                biased;
                _ = connect_with_retry(true, || async {
                    attempts.set(attempts.get() + 1);
                    if stall {
                        std::future::pending::<()>().await;
                    }
                    Err::<(), _>(ErrorKind::TransientFailure)
                }) => panic!("unexpected completion"),
                _ = startup_expired(Some(Duration::from_millis(25)), rx) => (),
                _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("deadline missed"),
            }
            assert_eq!(attempts.get(), 1);
        }
    }

    #[tokio::test]
    async fn publication_requires_reachable_status_and_respects_outer_deadline() {
        use futures::stream;
        for bounded in [false, true] {
            assert!(wait_for_publication(stream::iter([false, false]), bounded)
                .await.unwrap_err().contains("closed"));
            wait_for_publication(stream::iter([false, true]), bounded).await.unwrap();
        }
        let (_sender, rx) = tokio::sync::oneshot::channel();
        tokio::select! {
            _ = startup_expired(Some(std::time::Duration::from_millis(10)), rx) => (),
            _ = wait_for_publication(stream::pending(), true) => panic!("published without readiness"),
            _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => panic!("startup deadline lost"),
        }
    }

    #[tokio::test]
    async fn startup_budget_only_limits_unconnected_workers() {
        use std::time::Duration;
        let flag = "--startup-timeout-ms".to_owned();
        assert_eq!(startup_budget(&[]).unwrap(), None);
        for invalid in ["0", "-1", "bad"] {
            assert!(startup_budget(&[flag.clone(), invalid.into()]).is_err());
        }
        assert!(startup_budget(&[flag.clone(), "1".into(), flag.clone(), "2".into()]).is_err());
        let budget = startup_budget(&[flag, "10".into()]).unwrap();
        let (sender, rx) = tokio::sync::oneshot::channel();
        tokio::time::timeout(Duration::from_secs(1), startup_expired(budget, rx))
            .await.expect("unconnected worker never timed out");
        drop(sender);
        let (sender, rx) = tokio::sync::oneshot::channel();
        sender.send(()).unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(60), startup_expired(budget, rx))
            .await.is_err());
    }

    #[tokio::test]
    async fn truncated_headers_and_payloads_are_not_clean_eof() {
        for bytes in [&[0u8][..], &[0, 2, 1]] {
            let mut reader = bytes;
            let error = read_ipc_frame(&mut reader, None).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
        assert!(read_ipc_frame(&mut tokio::io::empty(), None).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn boundary_disconnect_requires_local_eof_and_complete_frames() {
        struct Disconnected;
        impl AsyncRead for Disconnected {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
            }
        }
        let stream = |prefix: &'static [u8]| {
            tokio::io::join(prefix.chain(Disconnected), tokio::io::sink())
        };
        pump_single_io(stream(&[]), tokio::io::empty(), tokio::io::sink(), None)
            .await.unwrap();
        let (open, _writer) = tokio::io::duplex(32);
        let err = pump_single_io(stream(&[]), open, tokio::io::sink(), None)
            .await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        for prefix in [&[0u8][..], &[0, 2, 1]] {
            let err = pump_single_io(stream(prefix), tokio::io::empty(), tokio::io::sink(), None)
                .await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[tokio::test]
    async fn ipc_eof_does_not_require_another_remote_close() {
        let (stream, _peer) = tokio::io::duplex(1024);
        let pump = pump_single_io(stream, tokio::io::empty(), tokio::io::sink(), None);
        tokio::time::timeout(std::time::Duration::from_secs(7), pump)
            .await
            .expect("bridge waited for a second EOF")
            .unwrap();
    }

    #[tokio::test]
    async fn single_stream_simultaneous_eof_completes_without_parent_kill() {
        let (a, b) = tokio::io::duplex(1024);
        let exchange = async {
            tokio::try_join!(
                pump_single_io(a, tokio::io::empty(), tokio::io::sink(), None),
                pump_single_io(b, tokio::io::empty(), tokio::io::sink(), None),
            )
        };
        tokio::time::timeout(std::time::Duration::from_secs(7), exchange)
            .await
            .expect("bridges deadlocked on EOF")
            .unwrap();
    }

    #[test]
    fn production_only_accepts_explicit_opt_outs() {
        for value in ["", "  ", " 0", "Off", "NO", "false"] {
            assert!(!requests_production(value.as_ref()));
        }
        for value in ["1", "on", "true", "yes", "prod", "enabled", "typo", "2"] {
            assert!(requests_production(value.as_ref()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert!(requests_production(std::ffi::OsStr::from_bytes(&[0xff])));
        }
    }


    #[test]
    fn onion_v3_validation_rejects_clearnet_and_malformed() {
        // Reject clearnet / IPs / v2 / bad checksum (no local DNS leaks possible).
        assert!(parse_onion_v3_target("example.com:443").is_err());
        assert!(parse_onion_v3_target("127.0.0.1:9050").is_err());
        assert!(parse_onion_v3_target("facebookcorewwwi.onion:80").is_err());
        assert!(parse_onion_v3_target("a".repeat(56).as_str()).is_err());

        // Real valid v3 checksum onion (Tor Project v3 example address):
        let valid = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion:443";
        let (host, port, _id) = parse_onion_v3_target(valid).expect("valid v3 onion");
        assert_eq!(port, 443);
        assert_eq!(host.len(), 62);
    }

    #[test]
    fn client_auth_hex_and_descriptor_parse() {
        let seed = [0x11u8; 32];
        let sk_hex = "11".repeat(32);
        let sk = parse_client_auth_sk_hex(&sk_hex).expect("valid hex");
        let pk_str = HsClientDescEncKey::from(&sk).to_string();
        let parsed = parse_client_auth_pk(&pk_str).expect("valid descriptor:x25519");
        let expected = HsClientDescEncKey::from(curve25519::PublicKey::from(
            &curve25519::StaticSecret::from(seed),
        ));
        assert_eq!(parsed, expected);
        assert!(parse_client_auth_sk_hex("abcd").is_err());
    }

    #[test]
    fn volatile_workdir_wipes_and_unlinks_cleanly() {
        let dir_path;
        let secret_file;
        {
            let w = VolatileWorkDir::create().unwrap();
            dir_path = w.path.clone();
            secret_file = w.state_dir().join("ephem_test.bin");
            fs::write(&secret_file, b"TOP-SECRET-TOR-CACHE-DATA").unwrap();
            assert!(secret_file.exists());
        }
        assert!(!secret_file.exists());
        assert!(!dir_path.exists());
    }

    #[tokio::test]
    async fn ipc_frame_pump_enforces_bounds() {
        let (mut w, mut r) = tokio::io::duplex(4096);
        assert!(write_ipc_frame(&mut w, &[]).await.is_err());
        write_ipc_frame(&mut w, b"hello-tor-cell").await.unwrap();
        let got = read_ipc_frame(&mut r, None).await.unwrap().unwrap();
        assert_eq!(got, b"hello-tor-cell");

        w.write_all(&((MAX_IPC_FRAME_LEN + 1) as u16).to_be_bytes())
            .await
            .unwrap();
        w.flush().await.unwrap();
        assert!(read_ipc_frame(&mut r, None).await.is_err());

        // Strictly reject non-quantum IPC frame when MILS quantum gate is active.
        let (mut w2, mut r2) = tokio::io::duplex(4096);
        write_ipc_frame(&mut w2, &[0x42u8; 496]).await.unwrap();
        assert_eq!(
            read_ipc_frame(&mut r2, Some(496))
                .await
                .unwrap()
                .unwrap()
                .len(),
            496
        );
        write_ipc_frame(&mut w2, &[0x42u8; 256]).await.unwrap();
        assert!(read_ipc_frame(&mut r2, Some(496)).await.is_err());
    }

    #[test]
    fn strict_file_write_refuses_overwrite() {
        let work = VolatileWorkDir::create().unwrap();
        let target = work.path.join("client_auth.sk");
        write_new_file_strict(&target, "deadbeef\n", true).unwrap();
        assert!(ensure_regular_non_symlink(&target, "test").is_ok());
        assert!(write_new_file_strict(&target, "overwrite\n", true).is_err());
    }

    #[test]
    fn parse_tor_circuits_enforces_bounds() {
        assert_eq!(parse_tor_circuits(&[]).unwrap(), 1);
        assert_eq!(
            parse_tor_circuits(&["--tor-circuits".into(), "3".into()]).unwrap(),
            3
        );
        assert!(parse_tor_circuits(&["--tor-circuits".into(), "0".into()]).is_err());
        assert!(parse_tor_circuits(&["--tor-circuits".into(), "5".into()]).is_err());
        assert!(
            parse_tor_circuits(&[
                "--strategic-mode".into(),
                "--tor-circuits".into(),
                "2".into()
            ])
            .is_err()
        );
        assert_eq!(
            parse_tor_circuits(&[
                "--strategic-mode".into(),
                "--tor-circuits".into(),
                "1".into()
            ])
            .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn multipath_conflux_reorders_out_of_order_cells_and_enforces_quantum() {
        let (leg0_local, mut leg0_remote) = tokio::io::duplex(8192);
        let (leg1_local, mut leg1_remote) = tokio::io::duplex(8192);
        let (mut pipe_in_w, pipe_in_r) = tokio::io::duplex(8192);
        let (pipe_out_w, mut pipe_out_r) = tokio::io::duplex(8192);
        let (leg_tx, leg_rx) = tokio::sync::mpsc::channel(4);
        leg_tx.send(leg1_local).await.unwrap();
        drop(leg_tx);

        let pump = tokio::spawn(async move {
            pump_pipe_to_multipath_streams_io(leg0_local, leg_rx, pipe_in_r, pipe_out_w, Some(496))
                .await
        });

        let c0 = [0x10u8; 496];
        let c1 = [0x20u8; 496];
        let c2 = [0x30u8; 496];
        // Deliver out-of-order across two independent legs (seq 2 then 0 then 1)
        write_multipath_frame(&mut leg1_remote, 2, &c2)
            .await
            .unwrap();
        write_multipath_frame(&mut leg0_remote, 0, &c0)
            .await
            .unwrap();
        write_multipath_frame(&mut leg1_remote, 1, &c1)
            .await
            .unwrap();

        let r0 = read_ipc_frame(&mut pipe_out_r, Some(496))
            .await
            .unwrap()
            .unwrap();
        let r1 = read_ipc_frame(&mut pipe_out_r, Some(496))
            .await
            .unwrap()
            .unwrap();
        let r2 = read_ipc_frame(&mut pipe_out_r, Some(496))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (r0.as_slice(), r1.as_slice(), r2.as_slice()),
            (&c0[..], &c1[..], &c2[..])
        );

        // Uplink striping over multiple frames
        write_ipc_frame(&mut pipe_in_w, &c0).await.unwrap();
        write_ipc_frame(&mut pipe_in_w, &c1).await.unwrap();
        let (s0, u0) = read_multipath_frame(&mut leg0_remote, Some(496))
            .await
            .unwrap()
            .unwrap();
        let (s1, u1) = read_multipath_frame(&mut leg1_remote, Some(496))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (s0, u0.as_slice(), s1, u1.as_slice()),
            (0, &c0[..], 1, &c1[..])
        );

        drop(pipe_in_w);
        drop(leg0_remote);
        drop(leg1_remote);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), pump).await;
    }

    #[tokio::test]
    async fn multipath_slow_writer_does_not_block_new_leg_registration() {
        // Tiny 64B duplex buffer causes a 496B frame write to stall inside write_multipath_frame.
        // Ensuring `writers` mutex is released before `.await` lets `leg1` register and deliver cells.
        let (leg0_local, _leg0_remote_unread) = tokio::io::duplex(64);
        let (leg1_local, mut leg1_remote) = tokio::io::duplex(8192);
        let (mut pipe_in_w, pipe_in_r) = tokio::io::duplex(8192);
        let (pipe_out_w, mut pipe_out_r) = tokio::io::duplex(8192);
        let (leg_tx, leg_rx) = tokio::sync::mpsc::channel(4);

        let pump = tokio::spawn(async move {
            pump_pipe_to_multipath_streams_io(leg0_local, leg_rx, pipe_in_r, pipe_out_w, Some(496))
                .await
        });

        let c0 = [0xAAu8; 496];
        write_ipc_frame(&mut pipe_in_w, &c0).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        leg_tx.send(leg1_local).await.unwrap();
        drop(leg_tx);
        write_multipath_frame(&mut leg1_remote, 0, &c0)
            .await
            .unwrap();
        let got = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_ipc_frame(&mut pipe_out_r, Some(496)),
        )
        .await
        .expect("downlink must not stall behind blocked writer mutex")
        .unwrap()
        .unwrap();
        assert_eq!(got.as_slice(), &c0[..]);

        pump.abort();
    }

    #[tokio::test]
    async fn multipath_prunes_dead_leg_and_continues_on_surviving_leg() {
        let (leg0_local, leg0_remote) = tokio::io::duplex(8192);
        let (leg1_local, mut leg1_remote) = tokio::io::duplex(8192);
        let (mut pipe_in_w, pipe_in_r) = tokio::io::duplex(8192);
        let (pipe_out_w, _pipe_out_r) = tokio::io::duplex(8192);
        let (leg_tx, leg_rx) = tokio::sync::mpsc::channel(4);

        leg_tx.send(leg1_local).await.unwrap();
        drop(leg_tx);

        let pump = tokio::spawn(async move {
            pump_pipe_to_multipath_streams_io(leg0_local, leg_rx, pipe_in_r, pipe_out_w, Some(496))
                .await
        });

        // Close leg0 from remote peer side so its reader task exits and prunes leg0's writer.
        drop(leg0_remote);
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;

        for tag in [0x11u8, 0x22u8, 0x33u8] {
            let cell = [tag; 496];
            write_ipc_frame(&mut pipe_in_w, &cell).await.unwrap();
        }

        let mut received = Vec::new();
        for expected_seq in 0..3u32 {
            let (seq, data) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                read_multipath_frame(&mut leg1_remote, Some(496)),
            )
            .await
            .expect("surviving leg must receive all frames after leg0 closed")
            .unwrap()
            .unwrap();
            assert_eq!(seq, expected_seq);
            received.push(data[0]);
        }
        assert_eq!(received, vec![0x11u8, 0x22u8, 0x33u8]);

        drop(pipe_in_w);
        drop(leg1_remote);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), pump).await;
    }

    #[tokio::test]
    async fn multi_responder_mux_routes_concurrent_streams_and_enforces_quantum() {
        let (inc_tx, inc_rx) = tokio::sync::mpsc::channel(8);
        let (mut pipe_in_w, pipe_in_r) = tokio::io::duplex(16 * 1024);
        let (pipe_out_w, mut pipe_out_r) = tokio::io::duplex(16 * 1024);

        let (s1_local, s1_remote) = tokio::io::duplex(8192);
        let (s2_local, mut s2_remote) = tokio::io::duplex(8192);
        inc_tx.send(s1_local).await.unwrap();
        inc_tx.send(s2_local).await.unwrap();

        let mux = tokio::spawn(async move {
            pump_mux_loop_io(inc_rx, pipe_in_r, pipe_out_w, Some(496)).await
        });

        // Expect OPEN events for conn_id 1 and 2
        let open1 = read_ipc_frame(&mut pipe_out_r, None).await.unwrap().unwrap();
        let (id1, op1, p1) = decode_mux_packet(&open1).unwrap();
        assert_eq!((id1, op1, p1.len()), (1, MUX_OP_OPEN, 0));

        let open2 = read_ipc_frame(&mut pipe_out_r, None).await.unwrap().unwrap();
        let (id2, op2, p2) = decode_mux_packet(&open2).unwrap();
        assert_eq!((id2, op2, p2.len()), (2, MUX_OP_OPEN, 0));

        // Peer 2 sends a valid 496B frame, parent replies on conn_id 2
        let req2 = [0xA2u8; 496];
        write_ipc_frame(&mut s2_remote, &req2).await.unwrap();
        let got_pkt = read_ipc_frame(&mut pipe_out_r, None).await.unwrap().unwrap();
        let (gid, gop, gdata) = decode_mux_packet(&got_pkt).unwrap();
        assert_eq!((gid, gop, gdata), (2, MUX_OP_DATA, &req2[..]));

        let rep2 = [0xB2u8; 496];
        write_ipc_frame(&mut pipe_in_w, &encode_mux_packet(2, MUX_OP_DATA, &rep2))
            .await
            .unwrap();
        let recv_s2 = read_ipc_frame(&mut s2_remote, Some(496)).await.unwrap().unwrap();
        assert_eq!(recv_s2.as_slice(), &rep2[..]);

        // Non-quantum frame on upstream rejects cleanly
        write_ipc_frame(&mut pipe_in_w, &encode_mux_packet(1, MUX_OP_DATA, &[0x44u8; 128]))
            .await
            .unwrap();
        drop(s1_remote);
        drop(s2_remote);
        drop(inc_tx);
        drop(pipe_in_w);
        assert!(mux.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn multi_responder_mux_and_pipe_deliver_full_67_cell_stmix_burst() {
        let (inc_tx, inc_rx) = tokio::sync::mpsc::channel(8);
        let (mut pipe_in_w, pipe_in_r) = tokio::io::duplex(128 * 1024);
        let (pipe_out_w, mut pipe_out_r) = tokio::io::duplex(128 * 1024);

        let (srv_stream, cli_stream) = tokio::io::duplex(128 * 1024);
        inc_tx.send(srv_stream).await.unwrap();

        let mux = tokio::spawn(async move {
            pump_mux_loop_io(inc_rx, pipe_in_r, pipe_out_w, Some(496)).await
        });

        // Client side writes 3 CKR1/CKC1/CKS1 cells + 67 STMIX1 496B cells via Tor-stream write_ipc_frame.
        let (mut cli_r, mut cli_w) = tokio::io::split(cli_stream);
        let client_task = tokio::spawn(async move {
            write_ipc_frame(&mut cli_w, &[0x01u8; 496]).await.unwrap();
            let chal = read_ipc_frame(&mut cli_r, Some(496)).await.unwrap().unwrap();
            assert_eq!(chal[0], 0x02u8);
            write_ipc_frame(&mut cli_w, &[0x03u8; 496]).await.unwrap();
            for seq in 0u8..67u8 {
                let mut cell = [seq; 496];
                cell[1] = 0xEE;
                write_ipc_frame(&mut cli_w, &cell).await.unwrap();
            }
            cli_w.flush().await.unwrap();
            cli_w.shutdown().await.unwrap();
        });

        let open = read_ipc_frame(&mut pipe_out_r, None).await.unwrap().unwrap();
        let (cid, op, _) = decode_mux_packet(&open).unwrap();
        assert_eq!((cid, op), (1, MUX_OP_OPEN));

        let ckr = read_ipc_frame(&mut pipe_out_r, None).await.unwrap().unwrap();
        let (_, _, d1) = decode_mux_packet(&ckr).unwrap();
        assert_eq!(d1[0], 0x01);

        write_ipc_frame(&mut pipe_in_w, &encode_mux_packet(cid, MUX_OP_DATA, &[0x02u8; 496]))
            .await
            .unwrap();
        let cks = read_ipc_frame(&mut pipe_out_r, None).await.unwrap().unwrap();
        let (_, _, d3) = decode_mux_packet(&cks).unwrap();
        assert_eq!(d3[0], 0x03);

        for seq in 0u8..67u8 {
            let pkt = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                read_ipc_frame(&mut pipe_out_r, None),
            )
            .await
            .expect("67-cell burst must not stall in mux")
            .unwrap()
            .unwrap();
            let (id, op, data) = decode_mux_packet(&pkt).unwrap();
            assert_eq!((id, op, data.len(), data[0], data[1]), (cid, MUX_OP_DATA, 496, seq, 0xEE));
        }

        client_task.await.unwrap();
        write_ipc_frame(&mut pipe_in_w, &encode_mux_packet(cid, MUX_OP_CLOSE, &[]))
            .await
            .unwrap();
        drop(inc_tx);
        drop(pipe_in_w);
        assert!(mux.await.unwrap().is_ok());
    }
}
