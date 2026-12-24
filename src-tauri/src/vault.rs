/*!
 * Encrypted vault for profiles and secrets at rest.
 *
 * The whole store (servers, sources, settings) is one AES-256-GCM
 * blob, keyed either by a device key kept beside it or, when the
 * user sets a password, by an Argon2-derived key. Writes are atomic
 * so a crash mid-save cannot corrupt the only copy.
 */
use crate::{err, Result};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::Argon2;
use rand::RngCore;
use serde_json::{json, Value};
use std::{fs, io::Write, path::PathBuf, sync::Mutex};
use zeroize::Zeroizing;
type Key = Zeroizing<[u8; 32]>;
pub struct Vault {
    pub base: PathBuf,
    key: Mutex<Option<(Key, [u8; 16], bool)>>,
}
fn random<const N: usize>() -> [u8; N] {
    let mut buf = [0; N];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}
fn secret(pass: &str, salt: &[u8; 16]) -> Result<Key> {
    if pass.chars().count() < 8 {
        return Err("Use at least 8 characters".into());
    }
    let mut key = Zeroizing::new([0; 32]);
    Argon2::default()
        .hash_password_into(pass.as_bytes(), salt, &mut *key)
        .map_err(err)?;
    Ok(key)
}
impl Vault {
    /// Open (creating if needed) the vault directory.
    pub fn new(base: PathBuf) -> Result<Self> {
        fs::create_dir_all(&base).map_err(err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).map_err(err)?;
        }
        Ok(Self {
            base,
            key: Mutex::new(None),
        })
    }
    fn atomic(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let mut f = tempfile::NamedTempFile::new_in(&self.base).map_err(err)?;
        f.write_all(bytes).map_err(err)?;
        f.as_file().sync_all().map_err(err)?;
        f.persist(self.base.join(name)).map_err(err)?;
        Ok(())
    }
    fn device_key(&self, create: bool) -> Result<Key> {
        let path = self.base.join("device.key");
        if create && !path.exists() {
            self.atomic("device.key", &random::<32>())?
        }
        Ok(Zeroizing::new(
            fs::read(path)
                .map_err(err)?
                .try_into()
                .map_err(|_| "Invalid device key")?,
        ))
    }
    /// Load and decrypt the store, reporting locked/protected state.
    pub fn load(&self, pass: Option<String>) -> Result<Value> {
        let mut slot = self.key.lock().map_err(err)?;
        let file = self.base.join("profiles.vlt");
        if !file.try_exists().map_err(err)? {
            *slot = Some((self.device_key(true)?, random(), false));
            return Ok(json!({"data":null,"locked":false,"protected":false}));
        }
        let buf = fs::read(file).map_err(err)?;
        if buf.len() < 49 || &buf[..4] != b"VLC1" {
            return Err("Invalid vault".into());
        }
        let protected = buf[4] == 1;
        if protected && pass.is_none() {
            return Ok(json!({"locked":true}));
        }
        let salt = buf[5..21].try_into().unwrap();
        let key = if protected {
            secret(&Zeroizing::new(pass.unwrap()), &salt)?
        } else {
            self.device_key(false)?
        };
        let aes = Aes256Gcm::new_from_slice(&*key).map_err(err)?;
        let data = Zeroizing::new(
            aes.decrypt(Nonce::from_slice(&buf[21..33]), &buf[33..])
                .map_err(|_| "Wrong password or damaged vault")?,
        );
        let parsed: Value = serde_json::from_slice(&data).map_err(err)?;
        *slot = Some((key, salt, protected));
        Ok(json!({"data":parsed,"locked":false,"protected":protected}))
    }
    /// Encrypt and atomically persist the store.
    pub fn save(&self, data: Value, new_pass: Option<String>) -> Result<()> {
        let mut slot = self.key.lock().map_err(err)?;
        let mut key = slot.clone().ok_or("Locked")?;
        if let Some(pass) = new_pass {
            let salt = random();
            key = if pass.is_empty() {
                (self.device_key(true)?, salt, false)
            } else {
                (secret(&Zeroizing::new(pass), &salt)?, salt, true)
            };
        }
        let nonce = random::<12>();
        let mut buf = b"VLC1".to_vec();
        buf.push(key.2 as u8);
        buf.extend(key.1);
        buf.extend(nonce);
        let aes = Aes256Gcm::new_from_slice(&*key.0).map_err(err)?;
        let raw = Zeroizing::new(serde_json::to_vec(&data).map_err(err)?);
        buf.extend(
            aes.encrypt(Nonce::from_slice(&nonce), raw.as_slice())
                .map_err(err)?,
        );
        self.atomic("profiles.vlt", &buf)?;
        *slot = Some(key);
        Ok(())
    }
}
#[test]
fn vault_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::new(dir.path().into()).unwrap();
    let data = json!({"name":"my secret node"});
    v.load(None).unwrap();
    v.save(data.clone(), None).unwrap();
    assert_eq!(v.load(None).unwrap()["data"], data);
    v.save(data.clone(), Some("my password".into())).unwrap();
    assert_eq!(v.load(None).unwrap()["locked"], true);
    assert!(v.load(Some("wrong pass".into())).is_err());
    assert_eq!(v.load(Some("my password".into())).unwrap()["data"], data);
    let path = dir.path().join("profiles.vlt");
    let mut bytes = fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("secret node"));
    bytes[36] ^= 1;
    fs::write(path, bytes).unwrap();
    assert!(v.load(Some("my password".into())).is_err());
}
