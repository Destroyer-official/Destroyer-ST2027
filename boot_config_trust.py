"""Pinned production configuration verification shared by installer and loaders."""

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class VerifiedConfig:
    raw: bytes
    signature: bytes
    public: bytes
    counter: int
    signer: str
    detached: bool


def _read(path: Path, limit: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected regular boot configuration input")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("Invalid boot configuration input size")
    return data


def _unique(pairs):
    obj = {}
    for name, value in pairs:
        if name in obj:
            raise ValueError("Duplicate configuration field")
        obj[name] = value
    return obj


def _invalid_constant(_):
    raise ValueError("Invalid JSON number")


# Both Python configuration formats use this policy before any side effects.
# Omitted settings retain their secure defaults. Explicit values must have
# exactly the required JSON type, including boolean values.
_REQUIRED = {
    "security_level": "MAXIMUM",
    "security.level": "MAXIMUM",
    "networking.tls.version": "1.3",
    "networking.tls.min_version": "1.3",
    **dict.fromkeys((
        "audit_enabled", "memory_protection", "anti_debugging", "enable_hsm",
        "security.enable_memory_protection", "security.enable_integrity_checks",
        "security.hardware_security.enabled", "security.hardware_security.tpm_required",
        "security.hardware_security.hsm_required", "security.hardware_security.fail_on_software_fallback",
        "security.quantum_resistance.enabled", "security.hybrid_kex.enabled",
        "security.double_ratchet.enabled", "security.audit_logging.enabled",
        "security.memory_protection.enabled", "security.memory_protection.secure_erase",
        "security.key_management.mandatory_key_rotation",
        "security.key_management.forward_secrecy.enabled",
        "security.key_management.forward_secrecy.ephemeral_keys_only",
        "security.strict_encrypt.auto_on_production",
        "cryptography.ephemeral_keys", "cryptography.in_memory_only",
        "networking.certificate_validation", "networking.secure_channels.mutual_authentication",
        "networking.secure_channels.mandatory_authentication", "authentication.required",
        "hsm_tpm.enable_hsm", "hsm_tpm.enable_tpm", "hsm_tpm.fail_on_software_fallback",
        "logging.security_events",
    ), True),
    **dict.fromkeys((
        "authentication.anonymous_mode", "networking.tls.allow_plaintext_fallback",
        "networking.tls.allow_unauthenticated_fallback", "security.double_ratchet.fallback_to_basic",
        "security.hybrid_kex.fallback_to_x25519", "security.audit_logging.fallback_to_file",
    ), False),
}


def _check_security_policy(data):
    for path, required in _REQUIRED.items():
        value = data
        for part in path.split("."):
            if not isinstance(value, dict):
                raise ValueError("Invalid production configuration section")
            if part not in value:
                break
            value = value[part]
        else:
            if type(value) is not type(required) or value != required:
                raise ValueError(f"Unsafe production setting {path}")
    if data.get("hsm_tpm", {}).get("hsm_pin") not in (None, ""):
        raise ValueError("Do not embed the hardware PIN in configuration")


def verify_boot_config(filename, *, require_detached=False) -> VerifiedConfig:
    """Authenticate the exact bytes consumed at boot using an external signer pin."""
    path = Path(filename)
    if any(os.path.lexists(p) for p in (
        str(path) + ".mldsa87.sk", "config_production.json.mldsa87.sk",
        "config.json.mldsa87.sk", "certs/config_signer.key", "certs/sbom_mldsa87_signer.sk",
    )):
        raise ValueError("Private signing material in runtime tree")
    anchor = Path(str(path) + ".mldsa87.pub")
    if not os.path.lexists(anchor):
        anchor = Path("certs/config_trust_root.pub")
    public = _read(anchor, 2592)
    signer = hashlib.sha384(public).hexdigest()
    pin = os.environ.get("P2P_CONFIG_SIGNER_SHA384", "").strip().lower()
    if len(public) != 2592 or not hmac.compare_digest(pin, signer):
        raise ValueError("Untrusted boot configuration signer")
    raw = _read(path, 4 * 1024 * 1024)
    sig_path = Path(str(path) + ".mldsa87.sig")
    detached = os.path.lexists(sig_path)
    if detached or require_detached:
        signature = _read(sig_path, 4627)
        message = raw
    else:
        envelope = json.loads(_read(Path(str(path) + ".dsse"), 6 * 1024 * 1024),
                              object_pairs_hook=_unique)
        kind = b"application/vnd.p2p.boot-config+json"
        entries = envelope["signatures"]
        if (envelope["payloadType"] != kind.decode() or not isinstance(entries, list)
                or len(entries) != 1 or entries[0]["alg"] != "ML-DSA-87"
                or base64.b64decode(envelope["payload"], validate=True) != raw):
            raise ValueError("Invalid boot configuration envelope")
        signature = base64.b64decode(entries[0]["sig"], validate=True)
        message = b"DSSEv1 %d %s %d " % (len(kind), kind, len(raw)) + raw

    from liboqs_wrapper import LibOQS_MLDSA_87
    if len(signature) != 4627 or LibOQS_MLDSA_87().verify(public, message, signature) is not True:
        raise ValueError("Invalid boot configuration signature")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant)
    _check_security_policy(data)
    counter = data["monotonic_counter"]
    if type(counter) is not int or not 0 < counter < 2**64:
        raise ValueError("Positive monotonic counter required")
    return VerifiedConfig(raw, signature, public, counter, signer, detached)


def check_counter(bundle: VerifiedConfig, filename="certs/config_counter.json", *, advance=False):
    """Serialize production writers with an exclusive same-directory staging file."""
    state = Path(filename)
    staging = state.with_name(state.name + ".pending")
    if state.parent.is_symlink() or os.path.lexists(staging):
        raise ValueError("Configuration counter busy or interrupted")

    def check():
        if os.path.lexists(state):
            stored = json.loads(_read(state, 4096), object_pairs_hook=_unique)
            last = stored["last_counter"]
            if type(last) is not int or not 0 <= last < bundle.counter:
                raise ValueError("Configuration rollback or invalid counter")

    if not advance:
        check()
        return

    state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Exclusive creation occurs before the read, preventing two concurrent
    # boots from both accepting a given counter. A crash leaves a visible
    # pending file for recovery. Never remove a competing writer's file.
    fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            check()
            json.dump({"signer_id": bundle.signer, "last_counter": bundle.counter}, output)
            output.flush()
            os.fsync(output.fileno())
        os.replace(staging, state)
    except Exception:
        staging.unlink(missing_ok=True)
        raise
    if os.name == "posix":
        directory = os.open(state.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
