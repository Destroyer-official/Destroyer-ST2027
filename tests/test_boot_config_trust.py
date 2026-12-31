"""Disposable software signatures only. Never access a station credential."""

import hashlib
import json
from pathlib import Path

import pytest

import boot_config_trust as trust
import config
from liboqs_wrapper import LibOQS_MLDSA_87
from scripts.deploy_production import ProductionDeployer
from utils import config_manager


@pytest.fixture
def signed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    signer = LibOQS_MLDSA_87()
    public, private = signer.keygen()
    monkeypatch.setenv("P2P_CONFIG_SIGNER_SHA384", hashlib.sha384(public).hexdigest())

    def write(raw, name="config_production.json"):
        Path(name).write_bytes(raw)
        Path(name + ".mldsa87.pub").write_bytes(public)
        Path(name + ".mldsa87.sig").write_bytes(signer.sign_verified(private, raw, public))
    write(b'{"monotonic_counter":1,"test_marker":"signed"}')
    return write


@pytest.mark.parametrize("module", [config, config_manager])
def test_installed_snapshot_is_consumed_once(signed, monkeypatch, module):
    deploy = ProductionDeployer()
    deploy.pending_cases = []
    assert deploy.setup_production_config()
    deploy.local_checks_complete = True
    assert deploy.setup_production_config()
    assert not Path("config.json.sig").exists()
    monkeypatch.setattr(module, "_is_production", lambda *args: True)
    verify = trust.verify_boot_config

    def swap_after_verification(path):
        bundle = verify(path)
        Path(path).write_bytes(b'{"monotonic_counter":999,"test_marker":"changed"}')
        return bundle

    monkeypatch.setattr(trust, "verify_boot_config", swap_after_verification)
    loaded = module.ConfigManager("config.json")
    assert loaded.config["test_marker"] == "signed"
    state = json.loads(Path("certs/config_counter.json").read_bytes())
    assert state["last_counter"] == 1
    assert state["signer_id"] == hashlib.sha384(Path("config.json.mldsa87.pub").read_bytes()).hexdigest()
    monkeypatch.setattr(trust, "verify_boot_config", verify)
    with pytest.raises(module.ConfigurationError):
        module.ConfigManager("config.json")
    signed(b'{"monotonic_counter":1}', "config.json")
    with pytest.raises(module.ConfigurationError):
        module.ConfigManager("config.json")


@pytest.mark.parametrize("raw", [b'{}', b'{"monotonic_counter":true}', b'{"monotonic_counter":0}',
                                 b'{"monotonic_counter":1,"monotonic_counter":2}'])
def test_invalid_signed_inputs_do_not_install(signed, raw):
    signed(raw)
    assert not ProductionDeployer().setup_production_config()
    assert not Path("config.json").exists()


@pytest.mark.parametrize("module", [config, config_manager])
def test_no_unsigned_defaults_or_substituted_keys(signed, monkeypatch, module):
    monkeypatch.setattr(module, "_is_production", lambda *args: True)
    with pytest.raises(module.ConfigurationError):
        module.ConfigManager("missing.json")
    monkeypatch.setenv("P2P_CONFIG_SIGNER_SHA384", "0" * 96)
    with pytest.raises(module.ConfigurationError):
        module.ConfigManager("config_production.json")
    assert not Path("certs/config_counter.json").exists()


def test_installer_refuses_legacy_only_and_exposed_private_key(signed):
    path = Path("config_production.json.mldsa87.sk")
    path.write_bytes(b"fixture")
    assert not ProductionDeployer().setup_production_config()
    path.unlink()
    Path("config_production.json.mldsa87.sig").rename("config_production.json.sig")
    assert not ProductionDeployer().setup_production_config()


@pytest.mark.parametrize("invalid", [b"{}", b'{"last_counter":-1}', b'{"last_counter":false}',
                                     b'{"last_counter":0,"last_counter":1}', b"unreadable"])
def test_counter_corruption_blocks_installation(signed, invalid):
    Path("certs").mkdir()
    state = Path("certs/config_counter.json")
    state.write_bytes(invalid)
    assert not ProductionDeployer().setup_production_config()
    assert state.read_bytes() == invalid


def test_interrupted_counter_never_gets_overwritten(signed, monkeypatch):
    bundle = trust.verify_boot_config("config_production.json")
    Path("certs").mkdir()
    staging = Path("certs/config_counter.json.pending")
    staging.write_bytes(b"interrupted")
    with pytest.raises(ValueError):
        trust.check_counter(bundle, advance=True)
    assert staging.read_bytes() == b"interrupted"
    staging.unlink()

    def interrupted(*args):
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(trust.os, "fsync", interrupted)
    with pytest.raises(OSError):
        trust.check_counter(bundle, advance=True)
    assert not Path("certs/config_counter.json").exists()


def test_offline_signing_detached_and_dsse(tmp_path, monkeypatch):
    import sys
    from scripts import sign_boot_config

    monkeypatch.chdir(tmp_path)
    offline = tmp_path / "offline"
    offline.mkdir()
    source = offline / "fixture.json"
    source.write_bytes(b'{"monotonic_counter":3}')
    monkeypatch.setattr(sys, "argv", ["sign_boot_config", "--config", str(source), "--dsse"])
    assert sign_boot_config.main() == 0
    for suffix in ("", ".mldsa87.sig", ".mldsa87.pub", ".dsse"):
        Path("config.json" + suffix).write_bytes(Path(str(source) + suffix).read_bytes())
    public = Path("config.json.mldsa87.pub").read_bytes()
    monkeypatch.setenv("P2P_CONFIG_SIGNER_SHA384", hashlib.sha384(public).hexdigest())
    assert trust.verify_boot_config("config.json").detached
    Path("config.json.mldsa87.sig").unlink()
    assert not trust.verify_boot_config("config.json").detached
    envelope = json.loads(Path("config.json.dsse").read_bytes())
    envelope["payloadType"] = "text/plain"
    Path("config.json.dsse").write_text(json.dumps(envelope))
    with pytest.raises(ValueError):
        trust.verify_boot_config("config.json")


def test_legacy_signature_without_lab_signer_is_never_accepted(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config, "_is_production", lambda *args: False)
    Path("config_production.json").write_bytes(b"{}")
    Path("config_production.json.sig").write_bytes(b"fixture")
    with pytest.raises(config.ConfigurationError):
        config.ConfigManager("config_production.json")


@pytest.mark.parametrize("unsafe", [
    {"security_level": "LOW"},
    {"security": {"level": "HIGH"}},
    {"security": {"double_ratchet": {"fallback_to_basic": "false"}}},
    {"security": {"hybrid_kex": {"fallback_to_x25519": 1}}},
    {"security": {"hardware_security": {"tpm_required": False}}},
    {"networking": {"tls": {"allow_plaintext_fallback": True}}},
    {"networking": {"certificate_validation": False}},
    {"authentication": {"required": 1}},
    {"authentication": {"anonymous_mode": "true"}},
    {"authentication": None},
    {"hsm_tpm": {"hsm_pin": "fixture"}},
])
def test_signed_downgrade_refused_before_state_changes(signed, monkeypatch, unsafe):
    signed(json.dumps({"monotonic_counter": 2, **unsafe}).encode())
    assert not ProductionDeployer().setup_production_config()
    for module in (config, config_manager):
        monkeypatch.setattr(module, "_is_production", lambda *args: True)
        with pytest.raises(module.ConfigurationError):
            module.ConfigManager("config_production.json")
    assert not Path("certs/config_counter.json").exists()
    assert not Path("config.json").exists()


@pytest.mark.parametrize("module", [config, config_manager])
def test_signed_settings_cannot_be_mutated_or_saved(signed, monkeypatch, module):
    monkeypatch.setattr(module, "_is_production", lambda *args: True)
    signed(b'{"monotonic_counter":1,"authentication":{"required":true}}')
    manager = module.ConfigManager("config_production.json")
    manager.get("authentication")["required"] = False
    manager.config["authentication"]["required"] = False
    with pytest.raises(module.ConfigurationError):
        manager.set("authentication", {"required": False})
    with pytest.raises(module.ConfigurationError):
        manager.config = {}
    if module is config_manager:
        manager.get_all()["authentication"]["required"] = False
        assert not manager.save("unsigned.json")
        assert not Path("unsigned.json").exists()
        assert not manager.should_fallback("hybrid_kex")
    else:
        manager.to_dict()["authentication"]["required"] = False
    assert manager.get("authentication")["required"] is True


def test_cached_lab_settings_never_survive_production_transition(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config_manager, "_config_instance", None)
    monkeypatch.setattr(config_manager, "_is_production", lambda: False)
    config_manager.get_config()
    monkeypatch.setattr(config_manager, "_is_production", lambda: True)
    with pytest.raises(config_manager.ConfigurationError):
        config_manager.get_config()
    assert config_manager._config_instance is None


def test_recursive_redaction_never_emits_secret_values(tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config, "_is_production", lambda *args: False)
    manager = config.ConfigManager()
    with caplog.at_level("DEBUG"):
        manager.set("devices", [{"hsm_pin": "secret-fixture", "token": "secret-fixture"}])
    assert "secret-fixture" not in caplog.text
    assert manager.to_dict()["devices"] == [{"hsm_pin": "[REDACTED]", "token": "[REDACTED]"}]
