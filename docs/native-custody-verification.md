# Native signing and deployment verification

20 December 2026 · Windows x86-64 · **Deployment blocked**

These results describe the earlier custody build at `7e58e03`. See [session verification](native-session-lifecycle.md) for later changes. These identifiers describe local outputs only. Do not use them as trusted deployment pins.

| Item | SHA-256 |
| --- | --- |
| Native release executable, default features disabled | `04835e8d508ed2b151ff065761d4cb010f3af4bf3e81089cb707ffbf60201e1f` |
| Debug Tor bridge used for a local hash check | `133605cdd539068013c2d52ea5122823da4e1cfe40d77c4a451e110071d399f1` |
| Local critical source manifest | `d5da56cd5d8779a3657a0e7afccd32d9c0315a21813810c615979fc0f7b7587d` |

## Results

| Scope | Result | Evidence boundary |
| --- | --- | --- |
| Tor bridge unit tests | 12 passed | Local debug build. No live Tor service or release bridge evaluation. |
| Python and native CLI regression tests | 249 passed, 2 skipped | Windows tests with Python 3.15.2. Both skipped cases exercise Linux NV reads. The successful deployment evidence test uses a mocked subprocess. |
| Native diagnostic | Exit 0 | Self-tests, Windows memory lock, dump suppression and TPM availability reported success. Signing verification remained false. |
| Native strict check | Exit 1 | With a synthetic enrollment file and deliberately absent driver, the bridge hash matched and signing failed. A separate run refused a mismatched bridge pin. Neither run created additional files in the temporary working directory. |
| Deployment preparation | Exit 1 | Verification stopped before device login or installation. The cumulative verifier could not read `target/stage9-evidence/original/docs/stage9/results.json`. |

## Repeat the software checks

Use a clean test environment without operational credentials or configured tokens. The default GNU toolchain could not assemble import libraries here. The successful run used Rust 1.99.1 MSVC with project-local Cargo output directories, locked offline dependencies and no global toolchain change.

```powershell
$env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-msvc'
$env:CARGO_PROFILE_DEV_DEBUG = '0'
$env:CARGO_TARGET_DIR = Join-Path $PWD 'target/strict-custody-msvc'
cargo test --offline --locked --manifest-path tor_transport/Cargo.toml
cargo build --offline --locked --manifest-path tor_transport/Cargo.toml
$env:CARGO_TARGET_DIR = Join-Path $PWD 'target/strict-release-msvc'
cargo build --offline --locked --manifest-path rust_data_plane/Cargo.toml --release --no-default-features --bin secure-transmit
cargo test --offline --locked --release --no-default-features --manifest-path rust_data_plane/Cargo.toml --lib -- auth::tests:: policy::tests:: kex_auth::tests:: keystore::tests:: tpm_nv::tests:: aead::tests:: handshake::tests:: ratchet::tests:: replay::tests:: session::tests:: net::tests:: stream_transport::tests:: pipeline::tests:: pki::tests:: x509::tests:: frame::tests:: cookie::tests:: --skip test_windows_tbs_availability_check --test-threads=1
```

The Rust library command above provides additional regression coverage. The Python run used an installed native extension, retained the repository's pytest isolation fixtures and excluded Cargo from the Python process search path to avoid automatic builds or installation. Run the following in a disposable PowerShell session after the release build.

```powershell
$python = (Get-Command python).Source
$tmp = New-Item -ItemType Directory -Path (Join-Path $PWD ("target/custody-tests-" + [guid]::NewGuid()))
$env:HOME = $env:USERPROFILE = $tmp.FullName
$env:PYTHONPATH = $PWD.Path
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'
$env:PATH = "$(Split-Path $python);$env:SystemRoot\System32;$env:SystemRoot"
& $python -B -m pytest --basetemp "$tmp/pytest" -c NUL -p no:cacheprovider -q --tb=short tests/test_native_custody_gate.py tests/test_production_gate.py tests/test_deployment_acceptance.py tests/test_hardware_providers.py tests/test_hw_readiness.py tests/test_tor_and_stream_plane.py::test_deployment_refuses_open_acceptance_cases -rs
python -B -m scripts.verify_stage9_current --require-all
python -B scripts/deploy_production.py --check-only
```

Use the [target acceptance procedure](hw_tpm_hsm_setup.md#acceptance-procedure) for the remaining work. No signed release, physical HSM success, two-device messaging, physical reboot recovery or independent authorization was established.
