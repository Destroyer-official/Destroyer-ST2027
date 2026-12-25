# Production boot configuration

This procedure covers the Python deployment checker and both Python configuration loaders. The native command-line station has its own launch policy. Boot configuration signing does not authorize release or prove hardware custody.

## Prepare a new bundle

1. Use an isolated administrative environment. Set a top-level JSON integer named `monotonic_counter` between 1 and 18446744073709551615. Each production load requires a higher value than the last accepted value. Plan a freshly signed configuration for each restart or reload. Use unique JSON fields and UTF-8.
2. Sign the exact bytes of `config_production.json` with the enrolled ML-DSA-87 signer. Preserve the exact file encoding and line endings. The supplied offline `scripts/sign_boot_config.py` uses software keys. When no signing key is specified it creates a private key beside the input. Never run it in a deployment directory or copy that private key to a station.
3. Transfer only the JSON, `config_production.json.mldsa87.sig` and `config_production.json.mldsa87.pub`. The public key contains 2592 raw bytes. The detached signature contains 4627 bytes. A shared `certs/config_trust_root.pub` is accepted when the public sidecar is absent.
4. Authenticate the public key through an independent channel and provision its lowercase SHA-384 hex digest in the administrator-controlled `P2P_CONFIG_SIGNER_SHA384` setting. The old SHA3-384 fingerprint of an Ed25519 PEM key is incompatible. A fingerprint shipped with an untrusted bundle cannot establish trust.

## Verify installation and recovery

Run `python -B -m scripts.deploy_production --check-only` from the repository root. Missing acceptance evidence stops the check before configuration processing. Installation requires a detached signature, completed checks and an unchanged bundle. It stages three files and publishes `config.json` last. Individual replacements are atomic. The three-file update can be interrupted. Stop the station on any mismatch and recover a complete authenticated bundle with a fresh counter.

Production boot also accepts a pinned ML-DSA-87 DSSE envelope with the boot configuration payload type when no detached signature exists. Invalid detached signatures block startup. The original repository's Ed25519 fixtures are for laboratory checks only.

The counter is local software state. Protect the application, configuration, environment, and `certs` directory against unauthorized writes. An interrupted update can leave `certs/config_counter.json.pending`. Stop all writers and have the custodian reconcile the last accepted and pending states against independent records before recovery. Never reset or delete counter state to get past a rejection. Restoration of the whole filesystem can roll back software state. Hardware-backed rollback protection still requires separate validation.
