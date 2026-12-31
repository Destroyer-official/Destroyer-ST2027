//! Native ML-DSA-87 authentication (FIPS 204, CNSA 2.0) and PKCS#11 Hardware Key Custody.
//!
//! Native production signing requires a pinned driver, hardware ML-DSA
//! capabilities and positive key custody attributes. Driver names alone
//! do not establish support or device validation.
//! Upstream pure-Rust `ml-dsa` crate (FIPS 204 final) is used for in-memory
//! operations with verified zeroizing Drop.

use std::path::PathBuf;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::dsa::{HedgeType, SignAdditionalContext};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::MlDsaParameterSetType;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use zeroize::Zeroizing;

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, KeyExport, Keypair, MlDsa87, Signature,
    SignatureEncoding, Signer, SigningKey, Verifier, VerifyingKey,
};

use crate::ct::ct_eq;
use crate::policy::{
    CoreError, DOMAIN_SIG_INITIATOR, DOMAIN_SIG_RESPONDER, MLDSA87_PK, MLDSA87_SIG,
};

/// HSM hardware error variants surfaced during silicon key custody operations.
#[derive(Debug)]
pub enum HsmError {
    /// PKCS#11 driver/token error
    Pkcs11(cryptoki::error::Error),
    /// Target physical device not found or driver missing
    DeviceNotFound(String),
    /// Specified token slot not found
    SlotNotFound(String),
    /// Private key object not found on token
    KeyNotFound(String),
    /// Requested cryptographic mechanism not supported by token silicon
    MechanismUnsupported(String),
    /// PIN authentication failed
    InvalidPin,
    /// Physical silicon security boundary refusal
    HardwareRefusal(String),
    /// I/O error communicating with hardware driver
    Io(std::io::Error),
}

impl std::fmt::Display for HsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HsmError::Pkcs11(e) => write!(f, "PKCS#11 error: {e}"),
            HsmError::DeviceNotFound(d) => write!(f, "HSM hardware device not found: {d}"),
            HsmError::SlotNotFound(s) => write!(f, "HSM token slot not found: {s}"),
            HsmError::KeyNotFound(k) => write!(f, "Hardware key object not found: {k}"),
            HsmError::MechanismUnsupported(m) => {
                write!(f, "Cryptographic mechanism unsupported by token: {m}")
            }
            HsmError::InvalidPin => write!(f, "HSM hardware PIN authentication failed"),
            HsmError::HardwareRefusal(r) => write!(f, "HSM silicon security boundary refusal: {r}"),
            HsmError::Io(e) => write!(f, "I/O error during hardware communication: {e}"),
        }
    }
}

impl std::error::Error for HsmError {}

impl From<cryptoki::error::Error> for HsmError {
    fn from(e: cryptoki::error::Error) -> Self {
        HsmError::Pkcs11(e)
    }
}

impl From<std::io::Error> for HsmError {
    fn from(e: std::io::Error) -> Self {
        HsmError::Io(e)
    }
}

/// Supported physical hardware token / HSM device classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsmDeviceType {
    /// YubiKey 5 Series (including 5 FIPS, 5 Nano, 5C NFC) via ykcs11 or OpenSC
    YubiKey5Fips,
    /// Thales SafeNet Luna PCIe / Network HSM via SafeNet Cryptoki driver
    ThalesLunaPcie,
    /// Nitrokey HSM / SmartCard-HSM via OpenSC driver
    NitrokeyHsm,
    /// Generic PKCS#11 compliant token
    GenericPkcs11,
}

impl HsmDeviceType {
    /// Detect device type from token information strings.
    pub fn from_token_info(manufacturer: &str, model: &str, label: &str) -> Self {
        let m = manufacturer.to_lowercase();
        let md = model.to_lowercase();
        let l = label.to_lowercase();

        if m.contains("yubico") || md.contains("yubikey") || l.contains("yubikey") {
            HsmDeviceType::YubiKey5Fips
        } else if m.contains("safenet")
            || m.contains("chrysalis")
            || md.contains("luna")
            || l.contains("luna")
        {
            HsmDeviceType::ThalesLunaPcie
        } else if m.contains("nitrokey")
            || m.contains("cardcontact")
            || md.contains("smartcard-hsm")
            || l.contains("smartcard-hsm")
        {
            HsmDeviceType::NitrokeyHsm
        } else {
            HsmDeviceType::GenericPkcs11
        }
    }

    /// Default PKCS#11 driver candidate library paths on the current operating system.
    pub fn default_driver_paths(&self) -> Vec<PathBuf> {
        #[cfg(target_os = "windows")]
        fn windows_program_dirs() -> Vec<PathBuf> {
            let mut dirs = Vec::new();
            for var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
                if let Some(val) = std::env::var_os(var) {
                    let p = PathBuf::from(val);
                    if !dirs.contains(&p) {
                        dirs.push(p);
                    }
                }
            }
            if dirs.is_empty() {
                if let Some(sys_drive) = std::env::var_os("SystemDrive") {
                    let base = PathBuf::from(format!("{}\\", sys_drive.to_string_lossy()));
                    dirs.push(base.join("Program Files"));
                    dirs.push(base.join("Program Files (x86)"));
                }
            }
            dirs
        }

        #[cfg(target_os = "windows")]
        fn push_under_program_dirs(paths: &mut Vec<PathBuf>, rel: &str) {
            for base in windows_program_dirs() {
                paths.push(base.join(rel));
            }
        }

        let mut paths = Vec::new();
        match self {
            HsmDeviceType::YubiKey5Fips => {
                #[cfg(target_os = "windows")]
                {
                    push_under_program_dirs(
                        &mut paths,
                        r"Yubico\Yubico PIV Tool\bin\libykcs11.dll",
                    );
                    push_under_program_dirs(&mut paths, r"Yubico\Yubico PIV Tool\bin\ykcs11.dll");
                    push_under_program_dirs(
                        &mut paths,
                        r"OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",
                    );
                }
                #[cfg(target_os = "linux")]
                {
                    paths.push(PathBuf::from("/usr/lib/x86_64-linux-gnu/libykcs11.so"));
                    paths.push(PathBuf::from("/usr/lib64/libykcs11.so"));
                    paths.push(PathBuf::from("/usr/local/lib/libykcs11.so"));
                    paths.push(PathBuf::from("/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"));
                    paths.push(PathBuf::from("/usr/lib64/pkcs11/opensc-pkcs11.so"));
                }
                #[cfg(target_os = "macos")]
                {
                    paths.push(PathBuf::from("/usr/local/lib/libykcs11.dylib"));
                    paths.push(PathBuf::from("/opt/homebrew/lib/libykcs11.dylib"));
                    paths.push(PathBuf::from("/Library/OpenSC/lib/opensc-pkcs11.so"));
                }
            }
            HsmDeviceType::ThalesLunaPcie => {
                #[cfg(target_os = "windows")]
                {
                    push_under_program_dirs(&mut paths, r"SafeNet\LunaClient\bin\cryptoki.dll");
                    push_under_program_dirs(&mut paths, r"SafeNet\LunaClient\bin64\cryptoki.dll");
                }
                #[cfg(target_os = "linux")]
                {
                    paths.push(PathBuf::from(
                        "/usr/safenet/lunaclient/lib/libCryptoki2_64.so",
                    ));
                    paths.push(PathBuf::from(
                        "/opt/safenet/lunaclient/lib/libCryptoki2_64.so",
                    ));
                    paths.push(PathBuf::from("/usr/lib/libCryptoki2_64.so"));
                }
                #[cfg(target_os = "macos")]
                {
                    paths.push(PathBuf::from(
                        "/usr/safenet/lunaclient/lib/libCryptoki2_64.dylib",
                    ));
                }
            }
            HsmDeviceType::NitrokeyHsm => {
                #[cfg(target_os = "windows")]
                {
                    push_under_program_dirs(
                        &mut paths,
                        r"OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",
                    );
                }
                #[cfg(target_os = "linux")]
                {
                    paths.push(PathBuf::from("/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"));
                    paths.push(PathBuf::from("/usr/lib64/pkcs11/opensc-pkcs11.so"));
                    paths.push(PathBuf::from("/usr/lib/opensc-pkcs11.so"));
                    paths.push(PathBuf::from("/usr/local/lib/opensc-pkcs11.so"));
                }
                #[cfg(target_os = "macos")]
                {
                    paths.push(PathBuf::from("/Library/OpenSC/lib/opensc-pkcs11.so"));
                    paths.push(PathBuf::from("/usr/local/lib/opensc-pkcs11.so"));
                    paths.push(PathBuf::from("/opt/homebrew/lib/opensc-pkcs11.so"));
                }
            }
            HsmDeviceType::GenericPkcs11 => {
                #[cfg(target_os = "windows")]
                {
                    push_under_program_dirs(
                        &mut paths,
                        r"OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",
                    );
                    if !crate::policy::is_production_env() {
                        if let Some(lib_env) = std::env::var_os("SOFTHSM2_LIB") {
                            paths.push(PathBuf::from(lib_env));
                        }
                        if let Some(root_env) = std::env::var_os("SOFTHSM2_ROOT") {
                            paths
                                .push(PathBuf::from(root_env).join("lib").join("softhsm2-x64.dll"));
                        }
                        push_under_program_dirs(&mut paths, r"SoftHSM2\lib\softhsm2-x64.dll");
                        if let Some(sys_drive) = std::env::var_os("SystemDrive") {
                            paths.push(
                                PathBuf::from(format!("{}\\", sys_drive.to_string_lossy()))
                                    .join("SoftHSM2")
                                    .join("lib")
                                    .join("softhsm2-x64.dll"),
                            );
                        }
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    paths.push(PathBuf::from("/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"));
                    paths.push(PathBuf::from("/usr/lib64/pkcs11/opensc-pkcs11.so"));
                    if !crate::policy::is_production_env() {
                        paths.push(PathBuf::from("/usr/lib/softhsm/libsofthsm2.so"));
                    }
                }
                #[cfg(target_os = "macos")]
                {
                    if !crate::policy::is_production_env() {
                        paths.push(PathBuf::from("/usr/local/lib/softhsm/libsofthsm2.so"));
                    }
                    paths.push(PathBuf::from("/Library/OpenSC/lib/opensc-pkcs11.so"));
                }
            }
        }
        paths
    }
}

/// Configuration for establishing a hardware silicon custody session.
pub struct HsmConfig {
    pub device_type: HsmDeviceType,
    pub module_path: Option<PathBuf>,
    pub slot_index: Option<usize>,
    pub token_label: Option<String>,
    pub pin: Option<Zeroizing<String>>,
    pub key_label: Option<String>,
    pub key_id: Option<Vec<u8>>,
}

impl Default for HsmConfig {
    fn default() -> Self {
        Self {
            device_type: HsmDeviceType::YubiKey5Fips,
            module_path: None,
            slot_index: None,
            token_label: None,
            pin: None,
            key_label: None,
            key_id: None,
        }
    }
}

fn parse_key_id(hex: &str) -> Result<Vec<u8>, HsmError> {
    let hex = hex.trim();
    if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(HsmError::HardwareRefusal("Invalid P2P_HSM_KEY_ID".into()));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|_| HsmError::HardwareRefusal("Invalid P2P_HSM_KEY_ID".into()))
        })
        .collect()
}

impl HsmConfig {
    /// Invalid selectors must never turn into first-slot or first-key selection.
    pub fn from_env() -> Result<Self, HsmError> {
        fn setting(name: &str) -> Result<Option<String>, HsmError> {
            match std::env::var(name) {
                Ok(value) if !value.trim().is_empty() => Ok(Some(value)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                _ => Err(HsmError::HardwareRefusal(format!("Invalid {name}"))),
            }
        }
        let module_path = setting("P2P_PKCS11_MODULE")?.map(PathBuf::from);
        let device_type = match setting("P2P_HSM_TYPE")?
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "luna" | "thales" => HsmDeviceType::ThalesLunaPcie,
            "nitrokey" | "smartcard-hsm" => HsmDeviceType::NitrokeyHsm,
            "generic" => HsmDeviceType::GenericPkcs11,
            "softhsm" if !crate::policy::is_production_env() => HsmDeviceType::GenericPkcs11,
            "" | "yubikey" | "yubikey5" | "yubikey5fips" => HsmDeviceType::YubiKey5Fips,
            _ => return Err(HsmError::HardwareRefusal("Unsupported P2P_HSM_TYPE".into())),
        };
        let slot_index = setting("P2P_HSM_SLOT")?
            .map(|s| s.parse())
            .transpose()
            .map_err(|_| HsmError::HardwareRefusal("Invalid P2P_HSM_SLOT".into()))?;
        let token_label = setting("P2P_HSM_TOKEN_LABEL")?;
        let key_label = setting("P2P_HSM_KEY_LABEL")?;
        let key_id = setting("P2P_HSM_KEY_ID")?
            .as_deref()
            .map(parse_key_id)
            .transpose()?;
        let pin_file = setting("P2P_HSM_PIN_FILE")?;
        if std::env::var_os("P2P_HSM_PIN").is_some()
            && (crate::policy::is_production_env() || pin_file.is_some())
        {
            return Err(HsmError::HardwareRefusal(
                "Remove P2P_HSM_PIN and use P2P_HSM_PIN_FILE".into(),
            ));
        }
        let pin =
            match pin_file {
                Some(path) => Some(crate::keystore::read_secret_text_file(&path, 256).map_err(
                    |_| HsmError::HardwareRefusal("PIN file custody check failed".into()),
                )?),
                None => setting("P2P_HSM_PIN")?.map(Zeroizing::new),
            };
        Ok(Self {
            device_type,
            module_path,
            slot_index,
            token_label,
            pin,
            key_label,
            key_id,
        })
    }

    /// Resolve effective driver library path.
    pub fn resolve_module_path(&self) -> Result<PathBuf, HsmError> {
        let candidate = if let Some(ref p) = self.module_path {
            if !p.exists() {
                return Err(HsmError::DeviceNotFound(format!(
                    "Configured PKCS#11 module not found at: {}",
                    p.display()
                )));
            }
            p.clone()
        } else {
            let candidates = self.device_type.default_driver_paths();
            candidates.into_iter().find(|p| p.exists()).ok_or_else(|| {
                HsmError::DeviceNotFound(format!(
                    "No PKCS#11 driver found for device type {:?}. Set P2P_PKCS11_MODULE.",
                    self.device_type
                ))
            })?
        };

        validate_pkcs11_module_path(&candidate)?;
        Ok(candidate)
    }
}

fn validate_pkcs11_module_path(path: &std::path::Path) -> Result<(), HsmError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        HsmError::DeviceNotFound(format!(
            "Cannot stat PKCS#11 module {}: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(HsmError::HardwareRefusal(format!(
            "Refusing symlink or non-regular PKCS#11 module: {}",
            path.display()
        )));
    }
    #[cfg(not(unix))]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & 0x400) != 0 {
            return Err(HsmError::HardwareRefusal(format!(
                "Refusing Windows reparse-point PKCS#11 module: {}",
                path.display()
            )));
        }
    }
    if crate::policy::is_production_env() {
        if !path.is_absolute() {
            return Err(HsmError::HardwareRefusal(format!(
                "Production PKCS#11 module path must be absolute: {}",
                path.display()
            )));
        }
        let lower_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower_name.contains("softhsm") {
            return Err(HsmError::HardwareRefusal(
                "SoftHSM2 software module refused in P2P_PRODUCTION=1 mode".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o022) != 0 {
                return Err(HsmError::HardwareRefusal(format!(
                    "PKCS#11 module {} is group/world-writable",
                    path.display()
                )));
            }
        }
    }
    let pin_raw = match std::env::var("P2P_PKCS11_SHA384") {
        Ok(pin) => pin,
        Err(std::env::VarError::NotPresent) if !crate::policy::is_production_env() => return Ok(()),
        _ => {
            return Err(HsmError::HardwareRefusal(
                "P2P_PKCS11_SHA384 pin required".into(),
            ))
        }
    };
    {
        let pin = pin_raw.trim();
        if pin.len() != 96 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HsmError::HardwareRefusal(
                "Invalid P2P_PKCS11_SHA384 digest format (expected 96 hex chars)".into(),
            ));
        }
        let mut expected = [0u8; 48];
        for (i, dst) in expected.iter_mut().enumerate() {
            *dst = u8::from_str_radix(&pin[i * 2..i * 2 + 2], 16)
                .map_err(|_| HsmError::HardwareRefusal("Invalid P2P_PKCS11_SHA384 hex".into()))?;
        }
        use sha2::{Digest, Sha384};
        let mut module = std::fs::File::open(path)?;
        let mut hasher = Sha384::new();
        use std::io::Read;
        let mut buf = [0u8; 16384];
        loop {
            let n = module.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = hasher.finalize();
        if !ct_eq(actual.as_slice(), &expected) {
            return Err(HsmError::HardwareRefusal(format!(
                "PKCS#11 module {} failed P2P_PKCS11_SHA384 integrity pin",
                path.display()
            )));
        }
    }
    Ok(())
}

fn select_key<T>(mut matches: Vec<T>, strict: bool) -> Result<T, HsmError> {
    if matches.is_empty() || (strict && matches.len() != 1) {
        return Err(HsmError::KeyNotFound(
            "Missing or ambiguous token key".into(),
        ));
    }
    Ok(matches.swap_remove(0))
}

/// An authenticated session bound to a physical hardware security token.
pub struct HsmSession {
    _pkcs11: Pkcs11,
    session: Session,
    device_type: HsmDeviceType,
    slot_index: usize,
    token_serial: Option<String>,
}

impl HsmSession {
    /// Initialize PKCS#11 runtime, discover slot, and open authenticated session.
    pub fn open(config: &HsmConfig) -> Result<Self, HsmError> {
        let mod_path = config.resolve_module_path()?;
        let pkcs11 = Pkcs11::new(mod_path)?;
        pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;

        let slots = pkcs11.get_slots_with_token()?;
        if slots.is_empty() {
            return Err(HsmError::SlotNotFound(
                "No slots with connected hardware tokens found".into(),
            ));
        }

        let strict = crate::policy::is_production_env();
        let mut candidates = Vec::new();
        for (index, slot) in slots.into_iter().enumerate() {
            if config.slot_index.is_some_and(|wanted| wanted != index) {
                continue;
            }
            let info = pkcs11.get_token_info(slot)?;
            if config
                .token_label
                .as_ref()
                .is_some_and(|label| info.label().trim() != label.trim())
            {
                continue;
            }
            candidates.push((slot, index, info));
            if !strict {
                break;
            }
        }
        let [(target_slot, actual_slot_index, ti)] = candidates.as_slice() else {
            return Err(HsmError::SlotNotFound(
                "Expected exactly one matching token".into(),
            ));
        };
        let (target_slot, actual_slot_index) = (*target_slot, *actual_slot_index);
        // Complete device checks before handing a credential to the driver.
        reject_software_token_when(strict, ti.manufacturer_id(), ti.model(), ti.label())?;
        if strict {
            let slot = pkcs11.get_slot_info(target_slot)?;
            let mech = pkcs11.get_mechanism_info(target_slot, MechanismType::ML_DSA)?;
            if !slot.hardware_slot()
                || !mech.hardware()
                || !mech.sign()
                || !ti.token_initialized()
                || ti.error_state()
                || ti.serial_number().trim().is_empty()
                || ti.user_pin_locked()
                || ti.user_pin_final_try()
                || ti.user_pin_to_be_changed()
            {
                return Err(HsmError::HardwareRefusal(
                    "Hardware ML-DSA signing or token status unconfirmed".into(),
                ));
            }
        }
        let detected_type =
            HsmDeviceType::from_token_info(ti.manufacturer_id(), ti.model(), ti.label());
        let token_serial = Some(ti.serial_number().trim().to_string());
        let session = pkcs11.open_ro_session(target_slot)?;
        if let Some(ref pin) = config.pin {
            session
                .login(UserType::User, Some(&AuthPin::from(pin.to_string())))
                .map_err(|_| HsmError::InvalidPin)?;
        }

        Ok(Self {
            _pkcs11: pkcs11,
            session,
            device_type: detected_type,
            slot_index: actual_slot_index,
            token_serial,
        })
    }

    /// Access the underlying cryptoki Session.
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Identified hardware device type.
    pub fn device_type(&self) -> HsmDeviceType {
        self.device_type
    }

    /// Slot index of the token on the PKCS#11 subsystem.
    pub fn slot_index(&self) -> usize {
        self.slot_index
    }

    /// Serial number of the physical token hardware.
    pub fn token_serial(&self) -> Option<&str> {
        self.token_serial.as_deref()
    }

    /// Locate private key object handle by optional label or ID.
    pub fn find_private_key(
        &self,
        label: Option<&str>,
        id: Option<&[u8]>,
    ) -> Result<ObjectHandle, HsmError> {
        let mut template = vec![Attribute::Class(ObjectClass::PRIVATE_KEY)];
        if let Some(l) = label {
            template.push(Attribute::Label(l.as_bytes().to_vec()));
        }
        if let Some(i) = id {
            template.push(Attribute::Id(i.to_vec()));
        }

        select_key(
            self.session.find_objects(&template)?,
            crate::policy::is_production_env(),
        )
    }

    /// Locate public key object handle by optional label or ID.
    pub fn find_public_key(
        &self,
        label: Option<&str>,
        id: Option<&[u8]>,
    ) -> Result<ObjectHandle, HsmError> {
        let mut template = vec![Attribute::Class(ObjectClass::PUBLIC_KEY)];
        if let Some(l) = label {
            template.push(Attribute::Label(l.as_bytes().to_vec()));
        }
        if let Some(i) = id {
            template.push(Attribute::Id(i.to_vec()));
        }

        select_key(
            self.session.find_objects(&template)?,
            crate::policy::is_production_env(),
        )
    }

    /// Read public key raw bytes from hardware object handle.
    pub fn get_public_key_bytes(&self, key_handle: ObjectHandle) -> Result<Vec<u8>, HsmError> {
        // Try Value attribute first (common for ML-DSA / PQC and raw keys)
        let attrs = self
            .session
            .get_attributes(key_handle, &[AttributeType::Value]);
        if let Ok(attr_list) = attrs {
            for attr in attr_list {
                if let Attribute::Value(val) = attr {
                    if !val.is_empty() {
                        return Ok(val);
                    }
                }
            }
        }
        Err(HsmError::KeyNotFound(
            "Unable to read public key bytes from token object".into(),
        ))
    }

    /// Perform hardware signature inside token silicon.
    pub fn sign(&self, key_handle: ObjectHandle, digest: &[u8]) -> Result<Vec<u8>, HsmError> {
        sign_with_hsm(&self.session, key_handle, digest)
    }
}

/// Enforce CNSA 2.0 / FIPS 204 algorithm purity on PKCS#11 HSM signing.
/// Under production posture (`P2P_PRODUCTION=1` / `SECURE_P2P_PRODUCTION=1`),
/// classical signing mechanisms (ECDSA, EdDSA, RSA) and fallback cascades
/// are unconditionally rejected — only FIPS 204 ML-DSA is permitted.
fn reject_classical_when(is_prod: bool, mechanism_name: &str) -> Result<(), HsmError> {
    if is_prod {
        return Err(HsmError::MechanismUnsupported(format!(
            "CNSA 2.0 production posture refuses classical signing mechanism: {mechanism_name} (only FIPS 204 ML-DSA permitted)"
        )));
    }
    Ok(())
}

fn reject_classical_in_production(mechanism_name: &str) -> Result<(), HsmError> {
    reject_classical_when(crate::policy::is_production_env(), mechanism_name)
}

/// Refuse software-emulated PKCS#11 tokens (e.g. SoftHSM2) in production posture.
fn reject_software_token_when(
    is_prod: bool,
    manufacturer: &str,
    model: &str,
    label: &str,
) -> Result<(), HsmError> {
    if !is_prod {
        return Ok(());
    }
    let m = manufacturer.to_lowercase();
    let md = model.to_lowercase();
    let l = label.to_lowercase();
    if m.contains("softhsm") || md.contains("softhsm") || l.contains("softhsm") {
        return Err(HsmError::HardwareRefusal(
            "SoftHSM software token cannot satisfy production hardware custody".into(),
        ));
    }
    Ok(())
}

fn required_signing_attributes() -> [Attribute; 10] {
    [
        Attribute::KeyType(KeyType::ML_DSA),
        Attribute::ParameterSet(MlDsaParameterSetType::ML_DSA_87.into()),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sign(true),
        Attribute::Local(true),
        Attribute::Sensitive(true),
        Attribute::AlwaysSensitive(true),
        Attribute::Extractable(false),
        Attribute::NeverExtractable(true),
    ]
}

fn validate_signing_attributes(attrs: &[Attribute]) -> Result<(), HsmError> {
    let required = required_signing_attributes();
    if attrs.len() != required.len() || !required.iter().all(|attr| attrs.contains(attr)) {
        return Err(HsmError::HardwareRefusal(
            "ML-DSA-87 key origin, signing permission or non-extractable custody unconfirmed"
                .into(),
        ));
    }
    Ok(())
}

fn check_signing_key(session: &Session, key: ObjectHandle) -> Result<(), HsmError> {
    let types = required_signing_attributes().map(|attr| attr.attribute_type());
    validate_signing_attributes(&session.get_attributes(key, &types)?)
}

/// Native PKCS#11 hardware signature generation inside HSM / secure element silicon.
///
/// Private key material never leaves hardware containment. Enforces CNSA 2.0
/// FIPS 204 ML-DSA-87 exclusively in production (`is_production_env()`), refusing
/// classical ECDSA / EDDSA / RSA key types or fallback downgrades fail-closed.
pub fn sign_with_hsm(
    session: &Session,
    key_handle: ObjectHandle,
    digest: &[u8],
) -> Result<Vec<u8>, HsmError> {
    if crate::policy::is_production_env() {
        // Enforce custody at use, including direct callers outside AuthSigner.
        check_signing_key(session, key_handle)?;
        let mechanism = Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None));
        let sig = session.sign(&mechanism, key_handle, digest)?;
        if sig.len() != MLDSA87_SIG {
            return Err(HsmError::HardwareRefusal(
                "Invalid ML-DSA-87 signature size".into(),
            ));
        }
        return Ok(sig);
    }
    // Lab-only compatibility probes.
    // 1. Check KeyType attribute if obtainable from token
    let attrs = session.get_attributes(key_handle, &[AttributeType::KeyType]);
    let mut key_type = None;
    if let Ok(attr_list) = attrs {
        for attr in attr_list {
            if let Attribute::KeyType(kt) = attr {
                key_type = Some(kt);
                break;
            }
        }
    }

    // 2. Select mechanism based on token-reported KeyType
    if let Some(kt) = key_type {
        if kt == KeyType::ML_DSA {
            let mech = Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None));
            match session.sign(&mech, key_handle, digest) {
                Ok(sig) => return Ok(sig),
                Err(e) => {
                    let hmech = Mechanism::HashMlDsaSha384(SignAdditionalContext::new(
                        HedgeType::Preferred,
                        None,
                    ));
                    if let Ok(sig) = session.sign(&hmech, key_handle, digest) {
                        return Ok(sig);
                    }
                    return Err(HsmError::Pkcs11(e));
                }
            }
        } else if kt == KeyType::EC {
            reject_classical_in_production("ECDSA (KeyType::EC)")?;
            let mech = Mechanism::Ecdsa;
            return session
                .sign(&mech, key_handle, digest)
                .map_err(HsmError::Pkcs11);
        } else if kt == KeyType::EC_EDWARDS {
            reject_classical_in_production("EdDSA (KeyType::EC_EDWARDS)")?;
            let mech = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
            return session
                .sign(&mech, key_handle, digest)
                .map_err(HsmError::Pkcs11);
        } else if kt == KeyType::RSA {
            reject_classical_in_production("RSA (KeyType::RSA)")?;
            let mech = Mechanism::RsaPkcs;
            return session
                .sign(&mech, key_handle, digest)
                .map_err(HsmError::Pkcs11);
        }
    }

    // 3. Unknown/unreported KeyType: attempt FIPS 204 ML-DSA / Hash-ML-DSA first.
    let mldsa_mech = Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None));
    if let Ok(sig) = session.sign(&mldsa_mech, key_handle, digest) {
        return Ok(sig);
    }
    let hmldsa_mech =
        Mechanism::HashMlDsaSha384(SignAdditionalContext::new(HedgeType::Preferred, None));
    if let Ok(sig) = session.sign(&hmldsa_mech, key_handle, digest) {
        return Ok(sig);
    }

    // Fail-closed in CNSA 2.0 production: never silently downgrade to classical mechanisms.
    reject_classical_in_production("classical ECDSA/EdDSA/RSA fallback")?;

    let ecdsa_mech = Mechanism::Ecdsa;
    if let Ok(sig) = session.sign(&ecdsa_mech, key_handle, digest) {
        return Ok(sig);
    }
    let eddsa_mech = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
    if let Ok(sig) = session.sign(&eddsa_mech, key_handle, digest) {
        return Ok(sig);
    }
    let rsa_mech = Mechanism::RsaPkcs;
    if let Ok(sig) = session.sign(&rsa_mech, key_handle, digest) {
        return Ok(sig);
    }

    Err(HsmError::MechanismUnsupported(
        "Token refused all attempted signing mechanisms (ML-DSA, ECDSA, EDDSA, RSA)".to_string(),
    ))
}

/// ML-DSA-87 signing key. The inner `SigningKey` wipes itself on drop
/// (upstream `Drop` impl); this wrapper never exposes it.
pub struct Mldsa87SigningKey {
    inner: SigningKey<MlDsa87>,
}

impl Mldsa87SigningKey {
    /// Generate a fresh keypair from OS randomness.
    pub fn generate() -> Result<(Self, Mldsa87VerifyingKey), CoreError> {
        let sk = SigningKey::<MlDsa87>::generate();
        let vk = sk.verifying_key().clone();
        Ok((Self { inner: sk }, Mldsa87VerifyingKey { inner: vk }))
    }

    /// Generate deterministically from a 32-byte FIPS 204 seed (xi).
    pub fn from_seed(seed: &[u8; 32]) -> (Self, Mldsa87VerifyingKey) {
        let sk = SigningKey::<MlDsa87>::from_seed(seed.into());
        let vk = sk.verifying_key().clone();
        (Self { inner: sk }, Mldsa87VerifyingKey { inner: vk })
    }

    /// Sign `domain || message`. Domain MUST be a role-separated constant
    /// from `crate::policy` (prevents cross-role reflection).
    pub fn sign(&self, domain: &[u8], message: &[u8]) -> Vec<u8> {
        let mut m = Zeroizing::new(Vec::with_capacity(domain.len() + message.len()));
        m.extend_from_slice(domain);
        m.extend_from_slice(message);
        let sig: Signature<MlDsa87> = self.inner.sign(&m);
        sig.to_bytes().to_vec()
    }

    /// Export the verifying key bytes (2592, FIPS 204).
    pub fn verifying_bytes(&self) -> Vec<u8> {
        self.inner.verifying_key().to_bytes().to_vec()
    }
}

/// Hardware-agnostic ML-DSA-87 signing authority (in-silicon PKCS#11 HSM,
/// TPM 2.0 PCR-unsealed key, or non-production disk seed).
pub enum AuthSigner {
    SoftwareOrTpmUnsealed(Mldsa87SigningKey),
    Pkcs11 {
        session: HsmSession,
        priv_handle: ObjectHandle,
        pub_bytes: Vec<u8>,
    },
}

// Release a signature only after verification against the selected public key
// and the exact wire transcript. A faulty provider never triggers a retry.
fn verified_signature(
    public: &[u8],
    domain: &[u8],
    message: &[u8],
    signature: Vec<u8>,
) -> Result<Vec<u8>, CoreError> {
    Mldsa87VerifyingKey::from_bytes(public)?.verify(domain, message, &signature)?;
    Ok(signature)
}

impl AuthSigner {
    /// Open a hardware-resident signing key inside a PKCS#11 token / HSM.
    /// Rejects extractable private keys (`CKA_EXTRACTABLE = true`) in production.
    pub fn open_pkcs11(
        label: Option<&str>,
        id_bytes: Option<&[u8]>,
        pub_override: Option<Vec<u8>>,
    ) -> Result<Self, HsmError> {
        if crate::policy::is_production_env()
            && pub_override
                .as_ref()
                .is_none_or(|key| key.len() != MLDSA87_PK)
        {
            return Err(HsmError::HardwareRefusal(
                "Production requires an enrolled ML-DSA-87 public key".into(),
            ));
        }
        let mut cfg = HsmConfig::from_env()?;
        if let Some(l) = label {
            cfg.key_label = Some(l.to_string());
        }
        if let Some(i) = id_bytes {
            cfg.key_id = Some(i.to_vec());
        }
        let eff_label = cfg.key_label.as_deref();
        let eff_id = cfg.key_id.as_deref();
        if eff_label.is_some_and(|l| l.trim().is_empty()) || eff_id.is_some_and(<[u8]>::is_empty) {
            return Err(HsmError::KeyNotFound("Empty key selector".into()));
        }
        let session = HsmSession::open(&cfg)?;
        let priv_handle = session.find_private_key(eff_label, eff_id)?;
        if crate::policy::is_production_env() {
            check_signing_key(session.session(), priv_handle)?;
        }

        let pub_bytes = if let Some(pb) = pub_override {
            pb
        } else {
            let pub_handle = session.find_public_key(eff_label, eff_id)?;
            session.get_public_key_bytes(pub_handle)?
        };
        if pub_bytes.len() != MLDSA87_PK {
            return Err(HsmError::KeyNotFound(format!(
                "PKCS#11 public key length {} != MLDSA87_PK ({})",
                pub_bytes.len(),
                MLDSA87_PK
            )));
        }

        Ok(Self::Pkcs11 {
            session,
            priv_handle,
            pub_bytes,
        })
    }

    pub fn sign(&self, domain: &[u8], message: &[u8]) -> Result<Vec<u8>, CoreError> {
        let signature = match self {
            Self::SoftwareOrTpmUnsealed(sk) => sk.sign(domain, message),
            Self::Pkcs11 {
                session,
                priv_handle,
                ..
            } => {
                let mut m = Zeroizing::new(Vec::with_capacity(domain.len() + message.len()));
                m.extend_from_slice(domain);
                m.extend_from_slice(message);
                session
                    .sign(*priv_handle, &m)
                    .map_err(|_| CoreError::BadSignature)?
            }
        };
        verified_signature(&self.verifying_bytes(), domain, message, signature)
    }

    pub fn verifying_bytes(&self) -> Vec<u8> {
        match self {
            Self::SoftwareOrTpmUnsealed(sk) => sk.verifying_bytes(),
            Self::Pkcs11 { pub_bytes, .. } => pub_bytes.clone(),
        }
    }
}

/// Sign responder transcript leg via `AuthSigner` (PKCS#11 HSM, TPM-unsealed, or non-prod seed).
pub fn sign_responder_auth(
    signer: &AuthSigner,
    transcript: &[u8; 48],
) -> Result<Vec<u8>, CoreError> {
    signer.sign(DOMAIN_SIG_RESPONDER, transcript)
}

/// Sign initiator transcript leg via `AuthSigner` (PKCS#11 HSM, TPM-unsealed, or non-prod seed).
pub fn sign_initiator_auth(
    signer: &AuthSigner,
    transcript: &[u8; 48],
) -> Result<Vec<u8>, CoreError> {
    signer.sign(DOMAIN_SIG_INITIATOR, transcript)
}

/// ML-DSA-87 verifying key (public, enrolled out-of-band).
#[derive(Debug, Clone)]
pub struct Mldsa87VerifyingKey {
    inner: VerifyingKey<MlDsa87>,
}

impl Mldsa87VerifyingKey {
    /// Parse enrolled public bytes. Exact length required (fail-closed).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != MLDSA87_PK {
            return Err(CoreError::Malformed);
        }
        let arr: [u8; MLDSA87_PK] = bytes.try_into().map_err(|_| CoreError::Malformed)?;
        let enc: EncodedVerifyingKey<MlDsa87> = arr.into();
        let inner = VerifyingKey::<MlDsa87>::decode(&enc);
        Ok(Self { inner })
    }

    /// Canonical encoded bytes (for enrollment-pin comparison).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes().to_vec()
    }

    /// Verify `domain || message` against `sig_bytes`. Fixed-size sig only.
    pub fn verify(&self, domain: &[u8], message: &[u8], sig_bytes: &[u8]) -> Result<(), CoreError> {
        if sig_bytes.len() != MLDSA87_SIG {
            return Err(CoreError::Malformed);
        }
        let arr: [u8; MLDSA87_SIG] = sig_bytes.try_into().map_err(|_| CoreError::Malformed)?;
        let enc: EncodedSignature<MlDsa87> = arr.into();
        let sig = Signature::<MlDsa87>::decode(&enc).ok_or(CoreError::Malformed)?;
        let mut m = Zeroizing::new(Vec::with_capacity(domain.len() + message.len()));
        m.extend_from_slice(domain);
        m.extend_from_slice(message);
        self.inner
            .verify(&m, &sig)
            .map_err(|_| CoreError::BadSignature)
    }

    /// Constant-time enrollment-pin equality (for trust-anchor stores).
    pub fn ct_pin_eq(&self, enrolled_bytes: &[u8]) -> bool {
        ct_eq(&self.to_bytes(), enrolled_bytes)
    }
}

/// Convenience: responder-side sign over a handshake transcript hash.
pub fn sign_responder(sk: &Mldsa87SigningKey, transcript: &[u8; 48]) -> Vec<u8> {
    sk.sign(DOMAIN_SIG_RESPONDER, transcript)
}

/// Convenience: initiator-side sign over a handshake transcript hash.
pub fn sign_initiator(sk: &Mldsa87SigningKey, transcript: &[u8; 48]) -> Vec<u8> {
    sk.sign(DOMAIN_SIG_INITIATOR, transcript)
}

/// Convenience: verify-before-derive gate for the responder leg.
pub fn verify_responder(
    vk: &Mldsa87VerifyingKey,
    transcript: &[u8; 48],
    sig: &[u8],
) -> Result<(), CoreError> {
    vk.verify(DOMAIN_SIG_RESPONDER, transcript, sig)
}

/// Convenience: verify-before-derive gate for the initiator leg.
pub fn verify_initiator(
    vk: &Mldsa87VerifyingKey,
    transcript: &[u8; 48],
    sig: &[u8],
) -> Result<(), CoreError> {
    vk.verify(DOMAIN_SIG_INITIATOR, transcript, sig)
}

/// FIPS 205 SLH-DSA-SHA2-256s verifying key size (bytes).
pub const SLHDSA256S_PK: usize = 64;
/// FIPS 205 SLH-DSA-SHA2-256s signing key size (bytes).
pub const SLHDSA256S_SK: usize = 128;
/// FIPS 205 SLH-DSA-SHA2-256s signature size (bytes).
pub const SLHDSA256S_SIG: usize = 29_792;
const SLHDSA_CONTEXT_DOMAIN: &[u8] = b"ST2027-SLH-DSA-SHA2-256s-v1";

/// Stateless hash-based FIPS 205 `SLH-DSA-SHA2-256s` signing key (`ZeroizeOnDrop`).
/// Enforces Verify-After-Sign fault-attack checking before returning any signature.
pub struct SlhDsa256sSigningKey {
    inner: slh_dsa::SigningKey<slh_dsa::Sha2_256s>,
}

impl SlhDsa256sSigningKey {
    /// Generate a fresh CSPRNG-seeded `SLH-DSA-SHA2-256s` keypair.
    pub fn generate() -> Result<(Self, SlhDsa256sVerifyingKey), CoreError> {
        use zeroize::Zeroizing;
        let mut seeds = Zeroizing::new([0u8; 96]);
        getrandom::fill(&mut *seeds).map_err(|_| CoreError::OsRandom)?;
        let inner = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
            &seeds[..32],
            &seeds[32..64],
            &seeds[64..96],
        );
        let sk = Self { inner };
        let vk = sk.verifying_key();
        Ok((sk, vk))
    }

    /// Reconstruct from 128 raw private key bytes (`sk_seed || sk_prf || pk_seed || pk_root`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != SLHDSA256S_SK {
            return Err(CoreError::Malformed);
        }
        let inner = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::try_from(bytes)
            .map_err(|_| CoreError::Malformed)?;
        Ok(Self { inner })
    }

    pub fn to_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(self.inner.to_bytes().as_slice().to_vec())
    }

    pub fn verifying_key(&self) -> SlhDsa256sVerifyingKey {
        let sk_bytes = self.inner.to_bytes();
        let vk = slh_dsa::VerifyingKey::<slh_dsa::Sha2_256s>::try_from(&sk_bytes[64..128])
            .expect("SLH-DSA verifying key embedded in signing key");
        SlhDsa256sVerifyingKey { inner: vk }
    }

    /// Sign `domain || message` with hedged CSPRNG randomness + Verify-After-Sign check.
    pub fn sign(&self, domain: &[u8], message: &[u8]) -> Result<Vec<u8>, CoreError> {
        let mut opt_rand = [0u8; 32];
        getrandom::fill(&mut opt_rand).map_err(|_| CoreError::OsRandom)?;
        let mut m = Zeroizing::new(Vec::with_capacity(domain.len() + message.len()));
        m.extend_from_slice(domain);
        m.extend_from_slice(message);
        let sig = self
            .inner
            .try_sign_with_context(&m, SLHDSA_CONTEXT_DOMAIN, Some(&opt_rand))
            .map_err(|_| CoreError::BadSignature)?;
        let sig_bytes = sig.to_bytes().as_slice().to_vec();
        if sig_bytes.len() != SLHDSA256S_SIG {
            return Err(CoreError::Malformed);
        }
        // Mandatory Verify-After-Sign check to catch transient bit-flip / fault injection.
        self.verifying_key().verify(domain, message, &sig_bytes)?;
        Ok(sig_bytes)
    }
}

/// Stateless hash-based FIPS 205 `SLH-DSA-SHA2-256s` verifying key (64 bytes).
#[derive(Debug, Clone)]
pub struct SlhDsa256sVerifyingKey {
    inner: slh_dsa::VerifyingKey<slh_dsa::Sha2_256s>,
}

impl SlhDsa256sVerifyingKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != SLHDSA256S_PK {
            return Err(CoreError::Malformed);
        }
        let inner = slh_dsa::VerifyingKey::<slh_dsa::Sha2_256s>::try_from(bytes)
            .map_err(|_| CoreError::Malformed)?;
        Ok(Self { inner })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes().as_slice().to_vec()
    }

    pub fn verify(&self, domain: &[u8], message: &[u8], sig_bytes: &[u8]) -> Result<(), CoreError> {
        if sig_bytes.len() != SLHDSA256S_SIG {
            return Err(CoreError::Malformed);
        }
        let sig = slh_dsa::Signature::<slh_dsa::Sha2_256s>::try_from(sig_bytes)
            .map_err(|_| CoreError::Malformed)?;
        let mut m = Zeroizing::new(Vec::with_capacity(domain.len() + message.len()));
        m.extend_from_slice(domain);
        m.extend_from_slice(message);
        self.inner
            .try_verify_with_context(&m, SLHDSA_CONTEXT_DOMAIN, &sig)
            .map_err(|_| CoreError::BadSignature)
    }

    pub fn ct_pin_eq(&self, enrolled_bytes: &[u8]) -> bool {
        ct_eq(&self.to_bytes(), enrolled_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_role_separation() {
        let (sk, vk) = Mldsa87SigningKey::generate().expect("keygen");
        let t = [0xA5u8; 48];
        let sr = sign_responder(&sk, &t);
        let si = sign_initiator(&sk, &t);
        assert_eq!(sr.len(), MLDSA87_SIG);
        // Correct roles verify.
        verify_responder(&vk, &t, &sr).expect("responder leg");
        verify_initiator(&vk, &t, &si).expect("initiator leg");
        // Cross-role reflection refused.
        assert!(verify_initiator(&vk, &t, &sr).is_err());
        assert!(verify_responder(&vk, &t, &si).is_err());
        // Tampered transcript refused.
        let mut t2 = t;
        t2[0] ^= 1;
        assert!(verify_responder(&vk, &t2, &sr).is_err());
    }

    #[test]
    fn malformed_inputs_fail_closed() {
        let (_, vk) = Mldsa87SigningKey::generate().expect("keygen");
        let t = [0u8; 48];
        assert_eq!(
            vk.verify(DOMAIN_SIG_RESPONDER, &t, &[0u8; 10]).unwrap_err(),
            CoreError::Malformed
        );
        assert!(Mldsa87VerifyingKey::from_bytes(&[0u8; 100]).is_err());
        // Pin encode round-trips through enrollment parse.
        let raw = vk.to_bytes();
        assert_eq!(raw.len(), MLDSA87_PK);
        let vk2 = Mldsa87VerifyingKey::from_bytes(&raw).expect("reparse");
        assert!(vk2.ct_pin_eq(&raw));
        // Enrollment pin compare is constant-time equality, not pointer eq.
        let mut other = raw.clone();
        other[0] = other[0].wrapping_add(1);
        // NOTE: re-parsed key still compares against the ORIGINAL pin only.
        assert!(!vk2.ct_pin_eq(&other));
    }

    #[test]
    fn require_positive_key_custody_evidence() {
        let mut attrs = required_signing_attributes().to_vec();
        attrs.reverse();
        validate_signing_attributes(&attrs).unwrap();
        for i in 0..attrs.len() {
            let mut partial = attrs.clone();
            partial.remove(i);
            assert!(validate_signing_attributes(&partial).is_err());
        }
        for invalid in [
            Attribute::KeyType(KeyType::RSA),
            Attribute::ParameterSet(MlDsaParameterSetType::ML_DSA_65.into()),
            Attribute::Sensitive(false),
            Attribute::AlwaysSensitive(false),
            Attribute::Extractable(true),
            Attribute::NeverExtractable(false),
            Attribute::Private(false),
            Attribute::Sign(false),
            Attribute::Local(false),
            Attribute::Token(false),
        ] {
            let mut altered = attrs.clone();
            let index = altered
                .iter()
                .position(|a| a.attribute_type() == invalid.attribute_type())
                .unwrap();
            altered[index] = invalid;
            assert!(validate_signing_attributes(&altered).is_err());
        }
        attrs.push(Attribute::Extractable(true));
        assert!(validate_signing_attributes(&attrs).is_err());
    }

    #[test]
    fn invalid_or_ambiguous_key_selection_is_refused() {
        for bad in ["", " ", "a", "gg", "aé1"] {
            assert!(parse_key_id(bad).is_err());
        }
        assert_eq!(parse_key_id("00aF").unwrap(), [0, 175]);
        assert!(select_key(Vec::<u8>::new(), true).is_err());
        assert!(select_key(vec![1, 2], true).is_err());
        assert_eq!(select_key(vec![1], true).unwrap(), 1);
        assert_eq!(select_key(vec![1, 2], false).unwrap(), 1);
    }

    #[test]
    fn release_only_verified_signatures() {
        let (sk, vk) = Mldsa87SigningKey::from_seed(&[7; 32]);
        let (_, other) = Mldsa87SigningKey::from_seed(&[8; 32]);
        let signer = AuthSigner::SoftwareOrTpmUnsealed(sk);
        let sig = signer.sign(b"test", b"challenge").unwrap();
        vk.verify(b"test", b"challenge", &sig).unwrap();
        for (pk, domain, message) in [
            (other.to_bytes(), "test", "challenge"),
            (vk.to_bytes(), "other", "challenge"),
            (vk.to_bytes(), "test", "changed"),
        ] {
            assert!(
                verified_signature(&pk, domain.as_bytes(), message.as_bytes(), sig.clone())
                    .is_err()
            );
        }
        let mut damaged = sig;
        damaged[1] ^= 1;
        assert!(verified_signature(&vk.to_bytes(), b"test", b"challenge", damaged).is_err());
        assert!(verified_signature(&vk.to_bytes(), b"test", b"challenge", vec![]).is_err());
    }

    #[test]
    fn hsm_device_type_detection() {
        assert_eq!(
            HsmDeviceType::from_token_info("Yubico", "YubiKey OTP+FIDO+CCID", "YubiKey PIV"),
            HsmDeviceType::YubiKey5Fips
        );
        assert_eq!(
            HsmDeviceType::from_token_info("SafeNet, Inc.", "Luna PCIe HSM", "Partition_ALPHA"),
            HsmDeviceType::ThalesLunaPcie
        );
        assert_eq!(
            HsmDeviceType::from_token_info(
                "CardContact (www.cardcontact.de)",
                "SmartCard-HSM",
                "UserPIN (SmartCard-HSM)"
            ),
            HsmDeviceType::NitrokeyHsm
        );
        assert_eq!(
            HsmDeviceType::from_token_info("UnknownVendor", "GenericToken", "Token_1"),
            HsmDeviceType::GenericPkcs11
        );
    }

    #[test]
    fn hsm_default_paths_exist_for_all_devices() {
        let yk = HsmDeviceType::YubiKey5Fips.default_driver_paths();
        assert!(!yk.is_empty());
        #[cfg(target_os = "windows")]
        assert!(
            yk.iter()
                .any(|p| p.to_string_lossy().ends_with("libykcs11.dll")),
            "Windows YubiKey candidates must include libykcs11.dll"
        );
        let luna = HsmDeviceType::ThalesLunaPcie.default_driver_paths();
        assert!(!luna.is_empty());
        let nitro = HsmDeviceType::NitrokeyHsm.default_driver_paths();
        assert!(!nitro.is_empty());
        let generic = HsmDeviceType::GenericPkcs11.default_driver_paths();
        assert!(!generic.is_empty());
    }

    #[test]
    fn hsm_refuses_software_token_in_production() {
        let err = reject_software_token_when(true, "SoftHSM project", "SoftHSM v2", "DevToken")
            .expect_err("production must reject SoftHSM software custody");
        assert!(matches!(err, HsmError::HardwareRefusal(_)));
        assert!(
            reject_software_token_when(false, "SoftHSM project", "SoftHSM v2", "DevToken").is_ok()
        );
        assert!(reject_software_token_when(true, "Yubico", "YubiKey", "YubiKey PIV").is_ok());
    }

    #[test]
    fn hsm_error_display_formatting() {
        let err = HsmError::DeviceNotFound("YubiKey 5 FIPS".into());
        assert!(format!("{err}").contains("YubiKey 5 FIPS"));
        let err_pin = HsmError::InvalidPin;
        assert!(format!("{err_pin}").contains("PIN authentication failed"));
        let err_refusal = HsmError::HardwareRefusal("Physical tamper detection tripped".into());
        assert!(format!("{err_refusal}").contains("silicon security boundary"));
    }

    #[test]
    fn hsm_refuses_classical_mechanisms_in_production() {
        for alg in [
            "ECDSA (KeyType::EC)",
            "EdDSA (KeyType::EC_EDWARDS)",
            "RSA (KeyType::RSA)",
            "classical ECDSA/EdDSA/RSA fallback",
        ] {
            let err = reject_classical_when(true, alg)
                .expect_err("CNSA 2.0 production must refuse classical HSM fallback");
            assert!(
                matches!(err, HsmError::MechanismUnsupported(ref msg) if msg.contains("ML-DSA")),
                "unexpected error for {alg}: {err}"
            );
            assert!(
                reject_classical_when(false, alg).is_ok(),
                "non-production lab mode may still permit {alg}"
            );
        }
    }

    #[test]
    fn slh_dsa_256s_roundtrip_and_tamper_rejected() {
        let (sk, vk) = SlhDsa256sSigningKey::generate().expect("SLH-DSA keygen");
        assert_eq!(vk.to_bytes().len(), SLHDSA256S_PK);
        assert_eq!(sk.to_bytes().len(), SLHDSA256S_SK);

        let domain = b"ST2027-BP7AN2-INNER";
        let msg = b"top-secret-directive-payload";
        let sig = sk.sign(domain, msg).expect("SLH-DSA sign");
        assert_eq!(sig.len(), SLHDSA256S_SIG);

        vk.verify(domain, msg, &sig).expect("SLH-DSA verify");

        // Wrong domain or tampered msg rejected
        assert_eq!(
            vk.verify(b"WRONG", msg, &sig).unwrap_err(),
            CoreError::BadSignature
        );
        assert_eq!(
            vk.verify(domain, b"tampered", &sig).unwrap_err(),
            CoreError::BadSignature
        );

        // Reload key from raw bytes
        let sk2 = SlhDsa256sSigningKey::from_bytes(&sk.to_bytes()).expect("reparse");
        let sig2 = sk2.sign(domain, msg).expect("sign reloaded");
        vk.verify(domain, msg, &sig2).expect("verify reloaded");
    }
}
