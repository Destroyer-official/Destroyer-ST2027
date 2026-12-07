# Concept of Operations (CONOPS): Operator-Controlled P2P Communications Mesh

## 1. Document Control & Classification
- **Document ID:** `CONOPS-TACTICAL-P2P-2028-V1`
- **Classification:** UNCLASSIFIED TECHNICAL SPECIFICATION (Pre-Evaluation Baseline)
- **Compliance Standards (Target):** DoD Risk Management Framework (RMF), NIST SP 800-53 Rev 5, CNSSI 1253, NSA CNSA Suite 2.0 Strict
- **System Impact Target:** FIPS 199 High-High-High (design target only; no government ATO granted)
- **Operational Target:** Post-Quantum Authenticated Data Plane & Simplex Optical Cross-Domain Transit

---

## 2. Operational Mission & Purpose
The Secure P2P Communications Mesh (`ST2027`) provides quantum-secure, decentralized, point-to-point tactical voice, messaging, telemetry, and file exchange without dependency on centralized infrastructure, cloud brokers, or unauthenticated third-party relays.

The system is engineered for high-consequence national security operations where communication links are subject to active Electronic Warfare (EW), pervasive Signals Intelligence (SIGINT), physical capture risks, and Harvest-Now-Decrypt-Later quantum collection.

---

## 3. Operational Environments & Enclave Topology

| Environment ID | Designation | Network Topology | Threat Tier | Security Posture |
| :--- | :--- | :--- | :--- | :--- |
| **ENV-AIRGAP** | Strategic Command Post (C2) | Isolated Fiber / Air-gapped LAN | Tier-6 (Nation-State Strategic) | Strict HW TPM 2.0, Simplex Optical Diode, No Internet Gateways |
| **ENV-EDGE** | Tactical Edge Mobile Relay | Private Cellular APN / UHF Mesh | Tier-5 (EW / SIGINT Intercept) | Tactical Cloak Active, Fixed Quantum Sizing, Constant-Rate Pacing |
| **ENV-DDIL** | Disconnected / Reconnaissance | Peer-to-Peer Ad-Hoc Direct UDP | Tier-6 (Intermittent Tactical Link) | Tactical Framing, Out-of-Band Safety Pins, Controlled Zeroize Mesh |
| **ENV-WAN-COVERT** | Adversarial Public WAN | Privilege-Separated Embedded Arti Tor v3 (`tor_transport`) | Tier-5 / ISP Surveillance | `ClientAuthV3` Restricted Discovery, `--tor-bridge-sha384`, `TamarawShaper` `496B` cells, `--zero-footprint` |
| **ENV-CROSS-DOMAIN** | Isolated Enclave Transfer | Simplex Single-Strand Optical Diode | Tier-6 (Multi-Enclave Boundary) | Unidirectional Cauchy-RS FEC, Zero Reverse Wire, Air-Gap Enforcement |

---

## 4. Operational Roles & Custodianship

1. **Designated Authorizing Official (AO)**:
   - Maintains statutory responsibility under DoD Instruction 8510.01 for system risk acceptance.
   - Evaluates automated OSCAL System Security Plans, ACVP validation reports, and continuous monitoring telemetry.
   - Grants Full Authority to Operate (ATO) and Continuous ATO (cATO).

2. **Cryptographic Officer (CO)**:
   - Oversees generation and registration of root identity keys (FIPS 204 ML-DSA-87 / FIPS 205 SLH-DSA-256f).
   - Manages physical Hardware Root-of-Trust (Win32 TBS TPM 2.0 / PKCS#11 HSM) and sealed PCR measurements.
   - Authorizes key revocation and superintends multi-custodian ceremonies (3-of-5 threshold quorum).

3. **Tactical Node Operator (TNO)**:
   - Deploys and manages localized communications nodes in forward operating positions.
   - Verifies Out-Of-Band (OOB) TOFU safety number hashes before initial operational messaging.
   - Enforces `--tactical-cloak` and executes emergency sanitization commands upon breach warning.

4. **Incident Response Commander (IRC)**:
   - Continuously audits remote SIEM forward-secure HMAC-SHA384 log chains.
   - Analyzes automated black-hole silent drop telemetry and probe rate-limiting events.
   - Directs post-compromise key replacement and forensic head anchor verification.

---

## 5. Operational Modes of Operation

### 5.1 Normal Tactical Mode
- **Transport**: Direct peer-to-peer UDP Data Plane leveraging native Rust engine (`destroyer_core`).
- **Framing**: Strict fixed quantum padding (256B, 512B, 1232B) eliminating message length side-channels.
- **Traffic Shaping**: Poisson background chaff (`0xFF` frames) with randomized jitter.
- **Rate Limiting**: Token-bucket per source IP (64 burst capacity, 16 refill tokens/sec).

### 5.2 Tactical Cloaked Mode (`P2P_TACTICAL_CLOAK=1`)
- **Prohibition**: Zero direct sockets bound to or communicating across unencapsulated public IPv4/IPv6 networks.
- **Permitted Paths**: Loopback, RFC 1918 private subnets, and tactical overlay tunnels (`10.99.0.0/16`).
- **Scanner Stealth**: Non-whitelisted packets or malformed payloads elicit 0 bytes of response (silent black-hole).

### 5.3 Unidirectional Simplex Optical Data Diode Mode
- **Physical Boundary**: Transmission physically restricted to a single optical strand (Tx LED/Laser connected to Rx photodiode with return fiber removed).
- **Zero Reverse Channel**: Mathematically zero acknowledgment packets, zero return sockets, zero TCP handshakes.
- **Loss Recovery**: Employs Galois Field $GF(2^8)$ systematic Cauchy-Reed-Solomon Forward Error Correction (FEC). Files are partitioned into $K$ data chunks and $M$ Cauchy parity chunks. The receiving node reconstructs the complete payload from ANY $K$ chunks out of $K+M$.
- **Anti-Penetration Assurance**: Compromise of the receiving station cannot physically pivot across the optical diode into the transmitting classified enclave.

### 5.4 Anti-SIGINT Wire Camouflage Mode (Hardware-Paced Chaff Clock)
- **Continuous Wire Pacing**: Drift-compensated scheduler (`PacedScheduler`) emits wire cells at exact monotonic clock intervals (e.g. 50ms ticks).
- **Cell Quantization**: Every transmission is formatted to the exact 1232-byte non-fragmented IPv6 MTU boundary.
- **Synthetic Chaff Generation**: When application payload is idle, the node emits authenticated synthetic cover frames (`FTYPE_CHAFF` = `0xFF`) populated with OS CSPRNG entropy and encrypted under the active session key.
- **Statistical Wire Pacing**: External signals intelligence collectors observe uniform Shannon entropy ($H > 7.95$ bits/byte), masking burst timing and message lengths against localized wire observers.

### 5.5 Emergency Zeroization Mode
- **Triggers**: Repeated TPM PCR tamper alert, unauthorized enclosure tampering, physical capture threat.
- **Execution Protocol**:
  1. Instantly shred active symmetric keys and KEM secrets in physical RAM (`VirtualLock`/`mlock` + `ZeroizeOnDrop`).
  2. Overwrite mutable memory buffers with `0x00` using volatile compiler fences.
  3. Close all open UDP/TCP sockets without transmitting RST or teardown notifications.
  4. Transmit signed tamper alert to remote SIEM audit stream.
  5. Invalidate TPM 2.0 session handle and purge local state files.

---

### 5.6 Full-Duplex Continuous Paced Enclave Channel Mode (`channel`)
- **Bidirectional Invariance**: Both transmitting and receiving enclaves maintain continuous, constant-rate packet emission paced at exact monotonic intervals (e.g. 15ms or 50ms).
- **Directional Nonce Separation**: Enclaves enforce strict directional domain separation (`DIR_SEND` 0x00 vs `DIR_RECV` 0x01) within the AES-256-GCM 12-byte nonce, preventing nonce collisions even under identical sequence counters.
- **In-Band Quantum Padding**: All application payloads are pre-padded to the exact fixed quantum (256B, 512B, 1232B) with OS CSPRNG filler, ensuring physical and statistical indistinguishability from idle synthetic chaff frames.
- **Real-Time Reactive Dispatch**: Supports in-band message queues, automated reply triggers (`--reply`), and sequence-compacted graceful drain (`--drain-ticks`).

---

## 6. Tactical Deployment Topologies & Workflows

### Topology A: Enclave-to-Enclave Simplex Cross-Domain Transfer
```
+---------------------------+                      +---------------------------+
| Isolated Enclave (RED)    |                      | Deployed Receiver (BLACK) |
|                           |                      |                           |
| [Tactical Workstation]    |                      | [Station Terminal]        |
|            │              |                      |            ▲              |
|            ▼              |                      |            │              |
| [secure-transmit]         |                      | [secure-transmit]         |
|   diode-send mode         |                      |   diode-recv mode         |
|   Cauchy-RS FEC (K+M)     |                      |   FEC Reconstruction      |
|            │              |                      |            ▲              |
|            ▼              |                      |            │              |
| [Tx Optical Interface]    |                      | [Rx Photodiode Interface] |
+------------│--------------+                      +------------│--------------+
             │                                                  │
             └──────────── Single Optical Strand ───────────────┘
                       (Physical One-Way Glass Fiber)
                       (Zero Return Wire / Zero ACKs)
```

1. Sender executes `secure-transmit diode-send --file <payload> --parity-ratio 0.3`.
2. Transmitter splits payload into 1024-byte chunks, computes Cauchy parity chunks in $GF(2^8)$, and emits simplex UDP frames.
3. Receiver executes `secure-transmit diode-recv --out <dest> --timeout-ms 15000`.
4. Receiver captures chunks, inverts the Cauchy generator submatrix, verifies the SHA-384 root hash, and writes the recovered file fail-closed.

---

### Topology B: Disconnected Field Patrol (DDIL Constant-Paced Stealth)
```
[Patrol Unit Alpha]                                [Patrol Unit Bravo]
       │                                                    │
       │<──────────── Continuous 50ms Chaff Stream ────────>│
       │               (Exact 1232B Quantized Cells)        │
       │                                                    │
       │    [Tactical Burst Message Injected Into Stream]    │
       │───────────────────────────────────────────────────>│
       │                                                    │
       │<──────────── Continuous 50ms Chaff Stream ────────>│
```

- Both units run `stream-chaff` continuously over ad-hoc tactical radios.
- An eavesdropper monitoring the radio frequency (RF) spectrum observes unbroken, uniform signal power and constant packet timing.
- Real messages are injected seamlessly into scheduled tick slots without altering the packet size or transmission interval.

---

### Topology C: Enclave-to-Enclave Full-Duplex Continuous Paced Link
```
[Enclave Alpha (Initiator)]                         [Enclave Bravo (Responder)]
       │                                                    │
       │════════════ Paced Outbound Cells (DIR_SEND) ══════>│
       │<═══════════ Paced Outbound Cells (DIR_RECV) ═══════│
       │                                                    │
       │ [Tactical Command Message Embedded In 1232B Cell]  │
       │───────────────────────────────────────────────────>│
       │                                                    │
       │ [Tactical Response Message Embedded In 1232B Cell] │
       │<───────────────────────────────────────────────────│
```

- Directional separation ensures independent sequence counters without cross-collision.
- Both enclaves stream continuous CSPRNG chaff when no messages are queued.
- Traffic analysis, packet arrival intervals, and burst detection yield zero actionable signals to hostile electronic intercept systems.

---

## 7. Standard Operating Procedures (SOP) for Field Operators

### SOP-1: Initializing Monotonic State & Key Provisioning
Every operational node MUST initialize an atomic 328-byte HMAC-SHA384 state record (`STSTATE3`) before transmission:

```bash
# Step 1: Generate fresh 32-byte frame key into protected key file (mode 0600)
./rust_data_plane/target/release/secure-transmit keygen --out /etc/st2027/node_session.key

# Step 2: Initialize locked monotonic state (reserves sequence space, eliminates nonce reuse)
# State file is created automatically on first invocation with exclusive OS locking (fs2).
```

### SOP-2: Initiating Cross-Enclave Simplex Diode Transmission
```bash
# On the Receiving Station (Unclassified Enclave):
./rust_data_plane/target/release/secure-transmit diode-recv \
  --key-file /etc/st2027/node_session.key \
  --state /var/run/st2027/recv.state \
  --bind 0.0.0.0:8888 \
  --out /var/spool/incoming_intel.bin \
  --timeout-ms 30000

# On the Transmitting Station (Isolated Enclave):
./rust_data_plane/target/release/secure-transmit diode-send \
  --key-file /etc/st2027/node_session.key \
  --state /var/run/st2027/send.state \
  --to 10.0.1.50:8888 \
  --file /var/spool/classified_order.tar \
  --parity-ratio 0.3
```

### SOP-3: Engaging Wire Camouflage Under SIGINT Surveillance
```bash
# Launch unbroken constant-rate wire pacing:
./rust_data_plane/target/release/secure-transmit stream-chaff \
  --key-file /etc/st2027/node_session.key \
  --state /var/run/st2027/chaff.state \
  --to 10.0.1.50:8888 \
  --interval-ms 50 \
  --quantum 1232 \
  --count 0
```

### SOP-4: Negotiating Authenticated SecP384r1MLKEM1024 Session
```bash
# On the Responder Node:
./rust_data_plane/target/release/secure-transmit kex-listen \
  --bind 10.0.1.50:9000 \
  --out-key /etc/st2027/session.key \
  --psk-file /etc/st2027/pre_shared_secret.hex \
  --timeout-ms 30000

# On the Initiator Node:
./rust_data_plane/target/release/secure-transmit kex-connect \
  --to 10.0.1.50:9000 \
  --out-key /etc/st2027/session.key \
  --psk-file /etc/st2027/pre_shared_secret.hex \
  --timeout-ms 30000

# Operator Verification: Confirm matching 16-character Short Authentication String (SAS)
# emitted on both console outputs (e.g., [SAS: 3F8A-7B1C-9E4D-20A5]).
```

### SOP-5: Deploying Full-Duplex Paced Tactical Enclave Channel
```bash
# On the Responder Node:
./rust_data_plane/target/release/secure-transmit channel \
  --key-file /etc/st2027/session.key \
  --state /var/run/st2027/resp.state \
  --bind 10.0.1.50:8888 \
  --to 10.0.1.60:8888 \
  --role responder \
  --interval-ms 20 \
  --quantum 1232 \
  --reply "TAC_ACK_RECEIVED"

# On the Initiator Node:
./rust_data_plane/target/release/secure-transmit channel \
  --key-file /etc/st2027/session.key \
  --state /var/run/st2027/init.state \
  --bind 10.0.1.60:8888 \
  --to 10.0.1.50:8888 \
  --role initiator \
  --interval-ms 20 \
  --quantum 1232 \
  --msg "COORDINATES_ENCLAVE_ALPHA"
```

### SOP-6: Executing NIST SP 800-88 Cryptographic Media Purge
```bash
# Execute immediate 3-pass sanitization (CSPRNG -> 0xFF -> 0x00) and permanent unlink:
./rust_data_plane/target/release/secure-transmit zeroize \
  --key-file /etc/st2027/session.key \
  --state /var/run/st2027/node.state \
  --target /var/spool/classified_intel.bin
```

### SOP-7: Deploying Unified Terminal Interface & Field Nodes
*(Lab-only demonstration launchers below invoke compatibility shim `destroyer_tactical_p2p.py` -> `secure_p2p.py`; `start_tactical_alpha.bat`/`start_tactical_bravo.bat` pass `--auth-sk-file` and require switching to `--auth-tpm-sealed` or `--auth-pkcs11-label` when `P2P_PRODUCTION=1`.)*
```bash
# Automated Dual-Terminal Verification Drill:
python secure_p2p.py demo

# Operator Terminal 1 (Base Alpha / Responder):
start_tactical_alpha.bat
# Or CLI:
python secure_p2p.py node --role responder --bind 127.0.0.1 --peer 127.0.0.1 --name STATION_ALPHA

# Operator Terminal 2 (Base Bravo / Initiator):
start_tactical_bravo.bat
# Or CLI:
python secure_p2p.py node --role initiator --bind 127.0.0.1 --peer 127.0.0.1 --name STATION_BRAVO

# Spawning Both Field Terminals Simultaneously:
launch_tactical_terminals.bat
```

Interactive field commands:
- `<text>`: Instant encrypted in-band chat embedded in 20ms paced cell
- `/status`: Displays cryptographic parameters, SAS code, packet counts, and Shannon entropy
- `/attest`: Displays platform TPM 2.0 PCR-0/7/11 hardware measurements
- `/cot <lat> <lon> <call>`: Emits signed Cursor-on-Target tactical military beacon
- `/file <path>` / `/diode <path>`: Transmits file across Simplex Optical Diode Cauchy-RS FEC
- `/zeroize`: Triggers emergency NIST SP 800-88 3-pass hardware sanitization
- `/quit`: Compacts session state and disconnects

### SOP-8: Launching Lab-Only Tactical Web Operations Console
```bash
# Automated Windows launcher (Lab Only; blocked under P2P_PRODUCTION=1):
launch_tactical_web.bat

# Or CLI (delegates via destroyer_tactical_p2p.py compatibility shim -> secure_p2p.py):
python secure_p2p.py web --host 127.0.0.1 --port 8443
```
Accessible via TLS 1.3 mTLS at `https://127.0.0.1:8443` featuring:
- Real-time 50 Hz Wire Frame Telemetry (20ms cadence, 1232B cell invariance)
- Continuous Shannon Entropy Dial ($H \ge 7.95$ bits/byte)
- Dual-Node Enclave Topography with Mutual SAS Code verification
- In-Band Encrypted Communications & MIL-STD-6090 Cursor-on-Target dispatcher
- Cauchy-Reed-Solomon $GF(2^8)$ Simplex Optical Data Diode matrix visualizer
- Two-Person Integrity (TPI) Dual-Key Emergency Purge Station
- Architectural comparison matrix table
- Local-Only Air-Gapped Asset Serving with zero external CDNs or cloud dependencies

### SOP-9: Tactical C4ISR Operator Console & Lab Diagnostic Utilities
```bash
# Launch interactive Tactical C4ISR Operator Console:
python tactical_operator_console.py

# Launch automated readiness verification drill:
python tactical_operator_console.py --drill

# Native Rust CLI Lab Subcommands (--features lab-surfaces only):
# 1. Generate & sign NATO MIL-STD-6090 Cursor-on-Target beacon:
./rust_data_plane/target/release/secure-transmit cot-beacon \
  --callsign NODE-ALPHA-01 --lat 38.8719 --lon -77.0563 \
  --sk-file keys/operator.sk --out /tmp/node_alpha_beacon.xml

# 2. Format MIL-STD-6040 tactical message with RTB dirty-word filter:
./rust_data_plane/target/release/secure-transmit tactical-msg \
  --precedence Y --clearance TOP_SECRET --caveats NOFORN \
  --msg "SENSOR TRACK REPORT GRID 14S" --scan-rtb

# 3. File-based Two-Person Integrity EAM lab validation (for production use eam-auth-hw with physical tokens):
./rust_data_plane/target/release/secure-transmit eam-auth \
  --directive "TEST-EAM-DIRECTIVE-01" \
  --officer1-pk keys/officer1.pk --officer1-sig keys/officer1.sig \
  --officer2-pk keys/officer2.pk --officer2-sig keys/officer2.sig
```
The console integrates:
- Real-time MIL-STD-6090 CoT situational awareness dispatcher.
- Push-to-Talk (PTT) tactical voice burst simulator with cryptographic integrity headers.
- ATAK/WinTAK multicast bridge emitting on `239.2.3.1:6969` (and unicast port 4242).
- Two-Person Integrity (TPI) dual-custody authorization for emergency directives.

### SOP-10: Deploying Ephemeral Tor v3 Enclave Link (`--tor --zero-footprint`)
```bash
# 1. Generate ClientAuthV3 Restricted Discovery keypair and capture SHA-384 bridge pin:
./tor_transport/target/release/secure-transmit-tor --mode client-auth-keygen \
  --out-pk keys/client_auth.pk --out-sk keys/client_auth.sk
# Record CLIENT_AUTH_PK (descriptor:x25519:...) and SHA-384 digest of secure-transmit-tor

# 2. Launch Responder (0 host listening TCP/UDP ports; RAM keystore; 496B Tor-aligned Tamaraw shaping):
python secure_p2p.py node \
  --role responder \
  --tor --zero-footprint \
  --tor-bridge-sha384 <96_HEX_SHA384_OF_SECURE_TRANSMIT_TOR> \
  --onion-client-auth-pk descriptor:x25519:<52_CHAR_B32> \
  --psk-file keys/tactical_shared.psk \
  --auth-tpm-sealed keys/resp_mldsa87.tpm.priv --auth-tpm-pub keys/resp_mldsa87.tpm.pub \
  --peer-auth-pk-file keys/init_mldsa87.pk \
  --recv-dir received_docs \
  --quantum 496 --interval-ms 20 --tamaraw-l 16

# 3. Launch Initiator after Responder prints [ONION] <56_char>.onion:443:
python secure_p2p.py node \
  --role initiator \
  --tor --zero-footprint \
  --tor-bridge-sha384 <96_HEX_SHA384_OF_SECURE_TRANSMIT_TOR> \
  --to <56_char>.onion:443 \
  --onion-auth-sk-file keys/client_auth.sk \
  --psk-file keys/tactical_shared.psk \
  --auth-tpm-sealed keys/init_mldsa87.tpm.priv --auth-tpm-pub keys/init_mldsa87.tpm.pub \
  --peer-auth-pk-file keys/resp_mldsa87.pk \
  --quantum 496 --interval-ms 20 --tamaraw-l 16
```
In `--zero-footprint` Tor mode:
- `--tor-bridge-sha384` (or `P2P_TOR_BRIDGE_SHA384`) is verified constant-time on a non-symlink binary **before** hardware key custody unlocks in `P2P_PRODUCTION=1`.
- `Noise_XXhfs` (`SecP384r1MLKEM1024` + `ML-DSA-87` + `--psk-file`) executes in-band over the single Tor `DataStream` (`tokio::io::split` cancel-safe reader task) with keys locked exclusively in RAM (`VirtualLock`/`mlock`, OS crash-dump suppression active).
- Static `--key-file` / `--key-stdin` and plaintext disk keys under `P2P_PRODUCTION=1` are refused fail-closed.
- Interactive `/rekey` and chunked SHA-384-verified `/doc <path>` transfers (up to 256 KiB; saved only when `--recv-dir <dir>` is explicitly supplied) flow across `496B` Tor-aligned Tamaraw cells without leaking host files or open sockets.
- Closing `/quit`, `/zeroize`, or `Ctrl+C` shuts down Arti handles (`shutdown_timeout(250ms)`) and runs NIST SP 800-88 3-pass wipe on the volatile cache before exiting.

---

## 8. Communications Security (COMSEC) & Emission Security (EMSEC)

1. **Anti-DMA Bus Gating**:
   - The platform verifies kernel DMA remapping (IOMMU) on boot.
   - Any external bus attachment (Thunderbolt 3/4, USB4) without OS Kernel DMA Protection triggers immediate abort.

2. **Physical RED/BLACK Network Separation**:
   - RED interfaces (plaintext isolated) and BLACK interfaces (encrypted ciphertext) MUST remain bound to physically distinct network interface controllers (NICs).
   - No cross-binding or IP forwarding between RED and BLACK interfaces is permitted.

3. **Non-Pageable Memory Locking**:
   - Secret key material is locked into physical RAM via `VirtualLock` (Windows) / `mlock` (POSIX).
   - Swapping key material to solid-state drives or swap partitions is strictly prevented.

4. **Cryptographic Policy Purity**:
   - Strict adherence to NSA CNSA Suite 2.0: ML-KEM-1024, ML-DSA-87, SHA-384, AES-256-GCM.
   - Zero classical-only fallback allowed; all connections fail closed upon policy deviation.

---

## 9. Architectural Comparison & Assurance Metrics

The ST2027 baseline is empirically benchmarked against consumer messaging standards (Signal, WhatsApp) across five verifiable physical and mathematical defense vectors:

| Defense Vector | Consumer Messaging Standard | ST2027 Baseline | Advantage Factor |
| :--- | :--- | :--- | :--- |
| **Traffic Flow & Metadata Camouflage** | Variable-length bursts emitted only during user activity; leaks keystroke timing and identity | Constant-rate hardware-paced scheduler emitting fixed-size wire cells (`1232B` UDP or `496B`/`994B` Tor-aligned Tamaraw cells) with continuous CSPRNG chaff ($H > 7.95$ bits/byte) | **Constant-Rate Masking** (Continuous statistical wire pacing) |
| **Open-Internet Metadata Anonymity** | Direct IP socket or cloud broker exposes endpoint IP addresses | Privilege-separated embedded Arti (`secure-transmit-tor`, `arti-client 0.48.0`) with `ClientAuthV3` Restricted Discovery, `vanguards = Full`, and zero host listening ports | **Onion Rendezvous + Restricted Discovery** |
| **Unidirectional Cross-Domain Transit** | Bidirectional TCP/TLS network stack exposed to reverse socket channels | Physical simplex optical single-strand fiber with Cauchy-Reed-Solomon $GF(2^8)$ FEC; zero return wire | **Simplex Isolation** (Physically severed return strand) |
| **Post-Quantum Security Margin** | Classical Curve25519 or partial hybrid schemes vulnerable to quantum collection | FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87 + AES-256-GCM + SHA-384 with transcript hash binding | **NIST Category 5 Margin** (Strict CNSA 2.0 Compliance) |
| **Monotonic Nonce Collision Safety** | In-memory nonce counters susceptible to reset, rollback, or thread race collisions | Persistent locked 328-byte HMAC-SHA384 state file (`STSTATE3`) with sequence reservation before encryption and directional domain separation | **Deterministic Zero Nonce Collision** (NIST SP 800-38D) |
| **Media Sanitization & Anti-Forensics** | Standard filesystem deletion leaving secret keys and plaintext in flash wear-leveling blocks | NIST SP 800-88 Rev 2 & DoD 5220.22-M 3-pass hardware overwrite (CSPRNG -> 0xFF -> 0x00), cache sync, and unlink | **NIST SP 800-88 Sanitization** |

Automated empirical evaluation script: `scripts/verify_ratchet_performance.py`.