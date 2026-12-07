# Program SOP — Sovereign Secure P2P Operations

## 1. Roles

| Role | Owns |
|---|---|
| Operator (each station) | Firewall rules, env flags, OOB ceremony, session monitoring |
| Key custodian | Provisioning (`tactical_key_provisioner.py`), fingerprint whitelist distribution |
| Auditor | `verify_all_dependencies()`, suite runs, log review, report sign-off |

## 2. Environment baseline (both stations)

```powershell
$env:P2P_REQUIRE_AUTH='true'     # default true; never set false for real links
$env:P2P_DATA_PLANE='rust'       # authoritative native Rust production data plane
# $env:P2P_ALLOW_LOOPBACK='1'    # LAB ONLY. Never on operational machines.
```

## 3. Pre-session checklist

- [ ] `cargo test --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features` (**358** passed on Windows / **357** on Linux) and `cargo test --manifest-path tor_transport/Cargo.toml --locked` (**9** passed)
- [ ] `verify_all_dependencies()` and `verify_deployment.py` (`FAIL: 0`; on dev workstations lacking physical CCID smartcards or `tpm2_nvread`, expect the 2 honest hardware `WARN`s rather than masked checks)
- [ ] For Tor v3 links (`--tor`), verify SHA-384 pin of `secure-transmit-tor` (`--tor-bridge-sha384` / `P2P_TOR_BRIDGE_SHA384`) and `ClientAuthV3` Restricted Discovery credentials (enforced fail-closed in `P2P_PRODUCTION=1`)
- [ ] Firewall: allow ONLY peer /64 on direct P2P port, DROP rest (or use zero-open-port Tor onion mode)
- [ ] OOB channel (verified voice / in person) available for ceremony & SAS check

## 4. Connection ceremony (every session)

### 4.1. 2027 Top-Secret Transmission Path (Primary)
1. **Receiver Node (Server)**:
   ```powershell
   python secure_transmit_2027.py --listen 50007 --peer <sender_host>
   ```
2. **Transmitter Node (Client)**:
   ```powershell
   # Single Persona Operator:
   python secure_transmit_2027.py --peer <receiver_host>:50007 --payload "FLASH-DEFCON1-ALPHA"
   
   # Dual Persona Operator (DoD S-5210.41M Two-Person Integrity):
   python secure_transmit_2027.py --peer <receiver_host>:50007 --payload "FLASH-DEFCON1-ALPHA" --dpo
   ```
3. **Power-Up Verification**:
   - The node automatically runs `crypto_selftest.py` power-up KATs (AES-256-GCM, HKDF-SHA384, X25519, P-384, SHA-384).
   - Validates OpenSSL 3.5.9 FIPS provider + CMVP #4985 Level 1 `P2P_FIPS_RECORD`, hardware TPM 2.0 posture, and hardware PKCS#11 middleware (`libykcs11.dll`/`libykcs11.so`, `opensc-pkcs11.dll`, `cryptoki.dll`; `SoftHSM2` `softhsm2-x64.dll` refused under `P2P_PRODUCTION=1`).
4. **Hardware Root Validation**:
   - Both nodes exchange and verify offline 3-of-5 threshold ML-DSA-87 root certificates (`trust_anchor.py`). TOFU is eliminated in strict mode.
5. **Inner Hybrid Noise_XXhfs Handshake**:
   - Nodes exchange ephemeral `SecP384r1MLKEM1024` keys and authenticate transcripts via `ML-DSA-87`.
6. **Traffic Shaping & Asynchronous Store-and-Forward**:
   - Direct LAN/IPv6 mode transmits quantized frames (`256B`/`512B`/`1232B`) with constant-rate or Poisson cover traffic (keeping KEX keys strictly in locked RAM); public-WAN Tor v3 mode (`secure_p2p.py node --tor --zero-footprint`) routes via privilege-separated `secure-transmit-tor` (`ArtiEphemeralKeystore`, `ClientAuthV3`, `--tor-bridge-sha384`, `--tor-circuits 1..=4` Conflux multipath striping via `TorClient::isolated_client()`, MILS `--quantum 496` guard, constant-quantum paced `Noise_XXhfs` KEX from byte 0, `--poisson`, `--pre-cover-ticks`, `--post-cover-ticks`, `--min-session-cells`, `--burst-only`, and `/doc <path>` with `--recv-dir`). For disconnected uptime-decoupled relays and private mailbox retrieval across untrusted hops/mirrors, use `secure-transmit dtn-keygen` / `dtn-seal --anonymous` / `dtn-open --anonymous` / `dtn-decoy` (`RFC 9171` 0-RTT ML-KEM-1024 + pinned ML-DSA-87 inside `BP7AN1` Key-Private sealed-sender fixed-bucket envelopes), `mix-keygen` / `mix-seal` / `mix-peel` / `mix-decoy` / `mix-relay --replay-db` (`STMIX1` `1..=4`-hop fixed-`32,768B` PQ onion mixnet with Stop-and-Go Poisson delays), and `pir-query` / `pir-serve` / `pir-recover` / `pir-server` / `pir-fetch` (`PIRQ1`/`PIRR1` `2..=8`-server Information-Theoretic XOR-PIR). Run `secure-transmit production-check --strict-hardware` and `python scripts/deploy_production.py --check-only` prior to deployment (`accredited_government_ato` remains `false` until lab certification and hardware provisioning).

### 4.2. Legacy Prototype Chat (Research Lab Mode Only)
1. Server: `python secure_p2p.py chat --lab` (explicit `--lab` opt-in; blocked in `P2P_PRODUCTION=1`).
2. Client: peer IPv6 + port in isolated lab harness only.
3. TOFU safety number check and interactive chat exchange.

## 5. During operation

- Investigate (never ignore): pin `CHANGED`, reconnect storms, TOFU on a
  supposedly known peer, dependency-verification failures.
- Heartbeats/chaff are automatic (jittered). Do not suppress cover traffic
  by disabling chaff generation on active tactical links.

## 6. Shutdown

- `exit` both ends → sessions terminate, profiles shred (DoD wipe); persistent device registries (`devices.json`, unsent queues) seal with per-file 32-byte CSPRNG salts (`DEVENC_V2:`, `ENC_QUEUE_V2`, `0o600` permissions) when `P2P_STORAGE_PASSPHRASE` / wrapping is active.
- Verify `pins.json` persists (continuity) and no ephemeral session artifacts remain.

## 7. Incident response (suspected compromise)

1. `exit` + power off affected endpoint (cold-boot: RAM decays; do NOT
   hibernate).
2. Preserve `logs/` + `secure_p2p_audit.db` copies for forensics.
3. Rotate identities: reprovision via `tactical_key_provisioner.py`,
   redistribute fingerprints OOB, delete old pins.
4. Root-cause from audit chain before reconnecting anything.