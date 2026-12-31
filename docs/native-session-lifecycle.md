# Native session lifecycle

## Windows platform policy

Run `secure-transmit.exe windows-platform-check` against the verified release. Windows production sessions require TPM 2.0 and Secure Boot automatically in the station launcher and native client, including Tor sessions. Strict hardware diagnostics check these prerequisites before attempting signing. Windows deployment requires explicit Secure Boot evidence from the updated binary. Rebuild and independently repin the client before use.

For developer sessions, use `--require-windows-platform` on the native `node` command or `-RequireWindowsPlatform` on the launcher to require the same platform checks. The explicit switch fails on other operating systems. The station script uses loopback by default. This switch does not select Tor.

The launcher holds read-sharing handles on the PSK and the seed or PIN file through child exit. Use 64 hex characters with an optional LF or CRLF for the PSK and seed. The launcher checks size and the native client validates key contents. The launcher removes both station environment prefixes and redundant secret paths before invoking the diagnostic or node. Only the hardware node receives the selected PIN path. Separate processes under one account still share file access.

For an isolated software preflight with disposable, separately pinned fixtures, run `powershell.exe -NoProfile -File .\scripts\start_station.ps1 -Station alpha -DeveloperSoftware -RequireWindowsPlatform -Preflight`. Preflight opens no peer session. Remove `-DeveloperSoftware` for the default hardware policy. Provision and independently pin the approved PKCS#11 driver and enroll the matching identity before testing hardware custody. Missing provisioning must stop startup.

The check reads the TPM version through Windows TBS and the Secure Boot state reported by Windows. Unavailable or disabled status fails the requirement. This does not attest measured boot, seal keys, verify the signer or change firmware settings.

**Deployment remains blocked.** This profile is for controlled evaluation with non-operational messages. Install the same reviewed release on both peers. Older peers lack the authenticated stream close cell and can use a different rekey format. There is no compatibility downgrade.

For Python deployment, follow the [production boot configuration migration](boot-config-trust.md). The production loaders require a pinned ML-DSA-87 signer and a fresh signed counter.

The threshold certificate profile now encodes serials as minimal positive DER integers. Verification restores each serial to 16 bytes for signed data and revocation lookup. Reissue any old certificates and revocation lists with nonminimal integers through the trusted issuer before upgrading. Retain the revocation history.

## Stream rotation compatibility

Upgrade both stations together. The initiator coordinates key rotation in ordered streams. Either operator can still use `/rekey`. When the responder requests a change, it pauses application sends and issues one authenticated, sequenced control cell. The initiator can combine this with an automatic change already underway. An authenticated request by itself never advances the epoch. The existing signed step, peer key checks, confirmation and timeout remain in force. Older clients may reject the new request. There is no fallback to weaker checks. Datagram behavior is unchanged.

When the responder quits first, it sends a separate authenticated request and continues processing any rotation in flight. The initiator drains pending work before sending the first close frame. A request cannot substitute for either authenticated close frame. This change also requires upgrading both peers.

For a bounded Tor startup the client reserves up to five seconds of the existing deadline for worker shutdown. Bootstrap, publication and first connection share the worker budget. An explicit longer startup budget no longer encounters a separate 120-second publication cutoff. The native stream default remains 120 seconds. The standalone bridge retains a 120-second publication limit when no startup budget is supplied. An ended status stream is an error. Publication still requires Arti to report full reachability.

The worker timer stops on connection, including the first accepted stream handed to the multi-responder. The client continues to enforce its own deadline through authentication. This does not guarantee cleanup after forced termination, interruption during key exchange or power loss. Rebuild the Tor bridge and verify its new SHA-384 pin independently before use.

## Native worker isolation

To exercise the actual connection retry loop without contacting Tor, run `cargo test --release --locked --offline --manifest-path tor_transport/Cargo.toml --bin secure-transmit-tor -- transient_failure_recovers_once permanent_failure_does_not_retry startup_deadline_cancels_backoff rendezvous_retries_are_bounded` with the dependencies cached. These tests substitute controlled dial outcomes and use the worker's own retry and deadline code. They do not diagnose the earlier live timeout.

For a bounded startup, the initiator retries only transient rendezvous errors before a stream opens. Retry delays grow from three to twenty seconds, with a maximum of 32 attempts within the original deadline. No retry occurs after stream acceptance. A standalone worker without a startup budget retains the twelve-attempt limit.

The initiator uses a generic peer label in the active banner and omits the target from its rendezvous progress messages. The responder still emits the service address for pairing. The target may still be present in process arguments. Treat local process access and terminal history as sensitive. The two-console exercise checks the initiator output for the service address and records startup phases and retry counts without copying arbitrary worker text.

The Rust client resolves the bridge executable to an absolute path before checking its digest. It clears inherited environment variables before starting the bridge. On Windows it forwards SystemRoot, WINDIR, USERNAME, TMP and TEMP when available. On Unix it forwards TMPDIR when set. The client passes production and strategic mode explicitly. The worker no longer inherits the caller's proxy, token provider settings, PIN paths or other application variables. Use absolute paths for transport executables and check any external transport dependencies in the target environment.

After the bridge connects, an unsuccessful cookie check, key exchange failure or startup cancellation closes the IPC pipes. The client then waits up to 15 seconds for worker teardown before requesting termination. This cleanup period does not extend the authentication deadline. Forced termination can still leave files. The two processes run as the same account, so environment filtering provides no account or filesystem isolation.

## Repeat the public Tor exercise

Use a disposable Windows account with Python, pytest and psutil. The script opens two separate console processes on one host using temporary software credentials. It connects to the public Tor network and publishes a temporary service with client authorization. Run it only on an approved network. Normal tests never invoke this script. The default station launcher stays on loopback.

Set `CARGO_TARGET_DIR` to the absolute shared Cargo build directory. Build the release client with default features disabled and the release bridge with its normal features. Set `CHECK_SECURE_TRANSMIT` and `CHECK_SECURE_TRANSMIT_TOR` to the expected SHA-256 digests of the client and bridge from the reviewed build record. The script checks both files before starting either one. A local checksum comparison does not authenticate the publisher.

```powershell
python -Bu tests/live_tor_consoles.py timeout
python -Bu tests/live_tor_consoles.py alpha
python -Bu tests/live_tor_consoles.py bravo
python -Bu tests/live_tor_consoles.py alpha --extended
```

Run each separately and check its exit code. The first case intentionally leaves the responder without a peer and requires a startup timeout before any active session. Each other case uses a fresh pair, compares authentication strings and asks the named side to close. Standard runs check six deliveries and two rotation requests. The extended option checks 16 deliveries and seven alternating requests. The driver compares each station's complete received message sequence to detect duplicates, omissions or reordering. Require both authenticated closures, zero reported drops, no unexpected sampled sockets and no remaining bridge processes or work directories. Sampling can miss short-lived sockets. The same host controls both identities, so repeat with independent devices before relying on the results.

The monitor checks executable paths and allows only the bridge and the Windows System32 console host as direct children. It rejects any observed socket on the client or console host. Each successful pair requires a sampled established connection to a globally routable unicast address from each bridge. Socket reports contain only station indices, process names, socket states and aggregate results. The script supplies a minimal Windows environment to the native processes. Both stations still run under the same account and can access the same files.

The live exercise uses a shared ten-minute startup budget. The second station gets the remaining time less ten seconds for cleanup. The test checks each requested rotation against both histories because automatic rotations can occur between message deliveries. A new matching step and confirmation must exceed both previous epoch numbers.

## What the session protects

The native messaging path combines P-384 and ML-KEM-1024 for key establishment, ML-DSA-87 for identity signatures and a separately provisioned 32-byte pre-shared key. AES-256-GCM protects message frames. This is hybrid cryptography. The presence of algorithms described in [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) does not validate this protocol or its implementation.

| Phase | Required behavior |
| --- | --- |
| Start | An administrator protects releases, driver files, configuration, public pins and launchers from modification. The Windows launcher checks the approved SHA-384 release digest and holds the executable open. The Python production dispatcher checks the release digest and refuses a debug fallback. The legacy Python methods that split key exchange and messaging across processes refuse production use before creating a key file or launching a child. Direct binary invocation assumes an independently verified executable. |
| Connect | The native production session requires a release build without lab features, a PKCS#11 signer, a protected PSK and RAM-only session state. Stream peers use a pre-handshake cookie, distinct local and peer identities and reciprocal authenticated confirmation before the active banner. A wrong pin or PSK must stop the connection. The stream startup deadline includes listening or connecting, cookie validation, key exchange and signed peer confirmation. Authenticated UDP waits for the initial signed advertisements before counting traffic ticks and allows up to 120 seconds for this exchange, subject to the session timeout. UDP also supports the certificate path. |
| Send and receive | The CLI refuses production message arguments. Enter messages on stdin. The receiver authenticates frames before marking the replay window. Ordered streams reject gaps, repeats and invalid cells. Terminal rendering escapes control characters. |
| Receive a document | Provision a private, trusted directory before using `--recv-dir`. Prevent other users from modifying any part of its path. The receiver limits documents to 256 KiB, checks the content digest and refuses reserved names or existing files. It creates an owner-only file and checks the write and sync result. A storage failure ends the session. Inspect the directory after an interrupted write. |
| Rotate | The session keeps the original signing identity and verified peer key. Both transport paths verify ML-DSA-87 signatures on new key advertisements, steps and epoch rollovers. Application sends pause during a pending step. A failed signature, invalid rekey or expired rekey deadline ends the session. |
| Exit | Use `/quit` to drain queued text. A normal stream exit exchanges authenticated, padded close cells (type `0x09`) after cover traffic. A broken stream or EOF without that exchange is an error. UDP exit is local and provides no delivery receipt. `/zeroize` interrupts the session without waiting for a peer. |

No claim is made about message storage by the recipient, terminal history, device compromise, traffic correlation, disk remnants or complete erasure of RAM. The application deliberately displays received text. Protect the console and avoid output redirection. RAM-only mode covers session keys and replay state. Provisioned credentials and requested document output remain separate. Emergency exit cannot establish that a peer has erased anything.

## Enroll both identities before launching

Both Windows modes require independently authenticated SHA-384 fingerprints. Set `P2P_AUTH_PK_SHA384` for the local public file and `P2P_PEER_AUTH_PK_SHA384` for the peer file after provisioning. Use 96 hexadecimal characters per digest. Hash the exact file bytes including any final LF or CRLF. Each ML-DSA-87 public file contains 5184 ASCII hex characters plus that optional line ending. Do not reformat files in transit.

Display the candidate hashes for comparison with the independent enrollment record.

```powershell
Get-FileHash -LiteralPath $env:P2P_AUTH_PK_FILE -Algorithm SHA384
Get-FileHash -LiteralPath $env:P2P_PEER_AUTH_PK_FILE -Algorithm SHA384
```

Never automatically trust hashes taken from the files being checked. Verify the station mapping and authorize changes through the enrollment process. Paired tests use `P2P_ALPHA_AUTH_PK_SHA384`, `P2P_ALPHA_PEER_AUTH_PK_SHA384` and the corresponding `P2P_BRAVO_` variables. Protect the launcher, enrollment records, environment, manifests, executables and parent directories with host access controls. The launcher holds read handles on the public files until exit. Direct CLI users must independently enforce file identity and custody.

## Windows network boundary

The station launcher defaults to `127.0.0.1:9060` or `[::1]:9060` with `-IPv6`. Only these two literal loopback hosts are accepted by default. An explicit endpoint overrides port and address family. Only Alpha may use port zero on loopback. Both hardware and software modes reject DNS names, wildcard listeners, public addresses and ordinary LAN addresses. There is no automatic fallback to Tor, a broker or a public address.

For two test devices, use a dedicated isolated cable with IPv4 link-local addresses. Use the address assigned to Alpha's dedicated adapter on both ends, with a fixed nonzero port. The allowed range is 169.254.1.0 through 169.254.254.255. Start the PowerShell script separately on each device with `-IsolatedLink`. Paired launchers always remain on loopback. The flag checks address syntax and range only. Independently verify physical isolation and host network policy before testing.

Alpha listens and Bravo initiates. No third-party messaging server is required. Each peer can identify the other, and observers on a shared link may see addressing and timing. Loopback cannot distinguish a local peer from a local proxy that forwards traffic elsewhere. The launcher does not control other programs, provider traffic, OS routing or direct invocation of the native executable. Use isolated hosts when internet access must be physically excluded.

 For test scope and remaining blockers see the [software handoff](software-handoff.md).

## Development without a hardware signer

Use disposable credentials and synthetic messages. The Windows launcher defaults to hardware and never retries with a software key. Explicitly select `-DeveloperSoftware` for a development session on each station that lacks a token. Software keys are readable by the account running the program. They do not provide hardware isolation. Use a restricted local directory on an encrypted volume. Keep it outside the checkout and cloud sync. Do not reuse production credentials.

Build the same release on both stations using the command below. Independently verify the executable and configure its approved SHA-384 digest in P2P_NATIVE_SHA384. A digest computed from an untrusted download does not establish its origin. Run these commands from the repository root after setting P2P_DEV_DIR to an existing private directory.

```powershell
$exe = '.\rust_data_plane\target\release\secure-transmit.exe'
$env:P2P_AUTH_SK_FILE = Join-Path $env:P2P_DEV_DIR 'local.sk'
$env:P2P_AUTH_PK_FILE = Join-Path $env:P2P_DEV_DIR 'local.pk'
$env:P2P_PEER_AUTH_PK_FILE = Join-Path $env:P2P_DEV_DIR 'peer.pk'
$env:P2P_PSK_FILE = Join-Path $env:P2P_DEV_DIR 'shared.psk'
& $exe auth-keygen --out-sk $env:P2P_AUTH_SK_FILE --out-pk $env:P2P_AUTH_PK_FILE
if ($LASTEXITCODE) { throw 'Identity generation failed. Inspect the output directory.' }
```

Run identity generation once on each station. Output files must be new. On Alpha only, run `& $exe keygen --out $env:P2P_PSK_FILE`. Provision that PSK confidentially to Bravo through an independent authenticated channel. Exchange only public identity files, verify each fingerprint independently and install the other station's local.pk as peer.pk. Keep local.sk private. Set both enrolled fingerprints as described above. The native process checks the seed against local.pk before listening.

Set P2P_BIND_ENDPOINT on Alpha and P2P_PEER_ENDPOINT on Bravo to the direct TCP endpoint. For a local test use 127.0.0.1:9060 and separate station directories and environments. Run the corresponding command in each console.

```powershell
powershell.exe -NoProfile -File .\scripts\start_station.ps1 -Station alpha -DeveloperSoftware
powershell.exe -NoProfile -File .\scripts\start_station.ps1 -Station bravo -DeveloperSoftware
```

Verify the development warning, cookie exchange, active status and matching short authentication strings before sending test messages. Exercise /rekey, then /quit and require AUTHENTICATED_CLOSE on both sides. This profile uses direct streams only. On a physical link the peers see each other’s addresses. The identity and PSK persist on disk. Session state is in memory. Preflight checks configuration only.

When the hardware signer becomes available, use the hardware enrollment procedure below and update the peer's pin through a trusted channel. Omit -DeveloperSoftware. Never clear an administrator's hardware or production requirement to make software mode start. The launcher checks configured hardware settings and rejects mixed custody. An attached device by itself does not prove enrollment or authorize use.

## Windows station evaluation

Follow the [hardware setup and acceptance procedure](hw_tpm_hsm_setup.md#native-production-signing) before any token operation. Use two independent test stations. Obtain trusted hashes and public keys through separate authenticated channels. Never enter a PIN in a command or set a plaintext PIN variable.

1. Install the reviewed binary at `rust_data_plane\target\release\secure-transmit.exe`. Configure `P2P_NATIVE_SHA384`, `P2P_PKCS11_MODULE`, `P2P_PKCS11_SHA384` and any required slot or token selectors.
2. On each station set `P2P_AUTH_PKCS11_LABEL`, `P2P_AUTH_PK_FILE` for the local enrolled public key, `P2P_PEER_AUTH_PK_FILE` for the peer, `P2P_PSK_FILE` and `P2P_HSM_PIN_FILE`. Use absolute paths and set both enrolled fingerprints as described above. Public keys are 2592 bytes encoded as hex. The launcher expects a PIN file. The native process performs the provider and credential checks.
3. On Alpha, set `P2P_BIND_ENDPOINT` to the local test address and port. On Bravo, set `P2P_PEER_ENDPOINT` to Alpha's address and port. For separate devices on the isolated link, run `powershell.exe -NoProfile -File .\scripts\start_station.ps1 -Station alpha -IsolatedLink`. Wait for the listening banner, then run the same command with `-Station bravo` on Bravo. The batch files only support same-host evaluation.
4. Require both active banners and compare the short authentication strings over an independent authenticated channel. Abort if they differ. Exchange synthetic text both ways, request `/rekey`, confirm matching epochs, repeat and finish with `/quit`. Require `AUTHENTICATED_CLOSE` at both stations. Check for unintended session files. Repeat with a missing test token, a mismatched peer pin and a disconnected link. Each must fail safely. Do not submit incorrect PINs.

Paired launchers use `P2P_ALPHA_` and `P2P_BRAVO_` prefixes for the station settings in steps 2 and 3. They default to loopback and cannot establish independent-device evidence. PowerShell `-Preflight` only checks configuration. No test here establishes the suitability of a specific token, host or release.

## Attestation and local reporting

The interactive menu offers diagnostics and setup guidance. It never provisions both peers or starts a network session. Use the documented launchers. The native production check requires explicit `--strict-hardware` for hardware signing.

A token signature test and a TPM service availability check cannot establish measured boot. The local evidence report leaves G4 failed until an independent verifier can validate fresh quotes against enrolled devices and approved PCR measurements. Local monitoring never issues deployment authority. Missing historical telemetry fails verification. New canary simulations use `target/canary/`. Packet checks compare archive members against the inventory and verify internal signatures. Independently authenticate the signers.

## Software evidence

The Windows x86-64 certificate update was built offline with locked dependencies and default features disabled. Its test SHA-256 was `31c22bffbd6e2b05a2537e098ea92f92f0775d12c646f03eff7a7eacfca4e492`. Clippy with warnings denied, the release self-test and eight selected Rust PKI tests passed. The rebuilt Python extension verified a three-signature certificate after a Python round trip. The revocation tests covered 16-byte serials requiring sign padding and leading-zero restoration. This interoperability check is specific to the custom threshold profile.

### Prior Windows measurements

The previous Windows test build had SHA-256 `46496fe9f52b54d07dde000c9854db43b924cde7e82c9dc850b54cd50c28ad29`. Independently authenticate releases before setting any trust pins.

- The release CLI passed Clippy with warnings denied and the native self-test. The separate release library run passed 183 tests with 133 outside the selection.
- The Windows startup, custody and packet verification selection passed 318 tests. Two Linux NV checks were skipped.
- All 26 lifecycle and provisioning tests passed on loopback with software identities. These covered both developer entry points, configuration conflicts, mismatched pins, file collisions, short UDP sessions, signed rotations, wrong credentials, interrupted streams and authenticated close.
- The [bridge migration](software-handoff.md#tor-bridge-dependency-migration) replaced rsa 0.9.10 and removed crypto-bigint 0.5.5 from the bridge lockfile. Local cargo-deny and offline tests passed. The launcher still uses direct streams. A [same-host Tor exercise](software-handoff.md#final-retest) passed with a debug bridge. Independent verification of the release build remains outstanding.

### Earlier software evidence

The following results predate the developer profile. They are historical and do not establish current release readiness.

- All 34 selected session and transport tests passed. These used software keys and local loopback. They covered two key rotations per interactive and headless session on UDP and direct streams, interruption, controlled shutdown, incorrect PSKs and pins, stalled startup, fresh sessions, short UDP sessions, document transfer and collision handling, wire sizes, cookies and refusal of missing Tor prerequisites.
- In a separate Windows lab build, eight channel and terminal tests passed. Seven selected certificate tests passed with software identities, including rejection of untrusted certificates and termination after peer revocation. These checks excluded the hardware counter and Python extension cases.
- [Earlier custody checks](native-custody-verification.md) and the [acceptance register](stage9/current.csv) are historical. The missing original evidence and unresolved cases V04, V05, V08, V11, V13 and V15 still block release. No live hardware signing, public Tor connection, physical recovery, release signing or independent authorization was performed.

Repeat the session suite after building the CLI in the default release output directory. Use an isolated test account without live credentials.

```powershell
cargo build --locked --offline --release --no-default-features --manifest-path rust_data_plane/Cargo.toml --bin secure-transmit
python -m pytest -q tests/test_native_session_lifecycle.py tests/test_secure_station_startup.py
```
