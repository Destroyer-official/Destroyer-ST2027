# Bridge compatibility patches

The following sources were extracted from crates.io packages after verifying their SHA-256 hashes against the prior Cargo.lock at 11b99cf.

- ssh-key-fork-arti-0.6.7 `433782176b73ea7907763dc314c4a17438a231864d4aa683ba47c07c1cf0a388`
- tor-key-forge-0.49.0 `2788d37b8b723a83da9c3f22ee44530ffef4bf0fb13588bd88f44c90cdaa9bae`
- tor-llcrypto-0.49.0 `e1f114c13c14b0b2668304e2c9f102534ef95a2a004d1294ede969211c9bc60d`

The Tor Project, Inc. authored tor-llcrypto and tor-key-forge. This distribution uses the Apache-2.0 option. The Apache license text is in [LICENSE-APACHE](ssh-key-fork-arti-0.6.7/LICENSE-APACHE). The SSH fork retains its original license files. Each .cargo_vcs_info.json records the source revision. This is a downstream adaptation for the ST2027 bridge, without upstream endorsement.

- tor-llcrypto changes Cargo.toml, src/pk/rsa.rs and src/util.rs to use RustCrypto rsa 0.10, the current RNG API and library PKCS#1 DER encoding. Trailing documentation whitespace in src/cipher.rs was removed. The legacy signature format is needed for interoperability. The library's standard key validation remains in force.
- tor-key-forge changes Cargo.toml, src/ssh.rs and src/traits.rs to reject RSA SSH keystore import and export. The ephemeral bridge does not provision SSH RSA identities. Other consumers requiring that feature must not use this patch.
- ssh-key-fork-arti changes Cargo.toml and src/lib.rs to exclude its obsolete optional RSA backend, fail compilation on an RSA feature request and drop inactive optional curve STD forwarding. Standalone SSH tests, development metadata and nested lockfiles are omitted. No application cipher selection changes.
- Only build these dependencies via the parent bridge manifest. When upstream publishes equivalent fixes, remove all three local overrides together and repeat the locked audit, bridge tests and interoperability checks. Do not run cargo update inside vendor directories.
