//! The key file: one JSON object, with the two secrets in the clear or
//! encrypted under a passphrase.
//!
//! In the clear:
//!
//!   { "secretSeed": "0x…", "prfKey": "0x…", "publicSeed": "0x…", "publicRoot": "0x…" }
//!
//! Encrypted:
//!
//!   { "version": 1, "kdf": "argon2id", "memoryKiB": …, "iterations": …, "parallelism": …,
//!     "salt": "0x…", "cipher": "xchacha20-poly1305", "nonce": "0x…", "ciphertext": "0x…",
//!     "publicSeed": "0x…", "publicRoot": "0x…" }
//!
//! The ciphertext is SK.seed ‖ SK.prf and a 16-byte tag, under a 256-bit key
//! that Argon2id derives from the passphrase and the salt. Every other field
//! is authenticated with it, so a file whose cost, salt or public key was
//! changed does not open.
//!
//! Nothing here is public-key cryptography, which is what a quantum computer
//! breaks outright. Against the symmetric parts Grover's search is the known
//! attack: it leaves a 256-bit key with about 128 bits, and it would also
//! take the square root of the number of passphrases to try, so the
//! passphrase is the part to make long. Argon2id's memory cost applies to
//! each of those tries.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::{hex, random_hash, Hash, PrivateKey, PublicKey};

const VERSION: u64 = 1;
const KDF: &str = "argon2id";
const CIPHER: &str = "xchacha20-poly1305";
const DOMAIN: &[u8] = b"slh-dsa-keccak key file v1";
const NONCE_LENGTH: usize = 24;
/// SK.seed, SK.prf and the tag.
const CIPHERTEXT_LENGTH: usize = 80;

/// What Argon2id costs for one passphrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Cost {
    /// 256 MiB, 3 passes, 4 lanes: a few tenths of a second on a laptop.
    pub const DEFAULT: Cost = Cost {
        memory_kib: 256 * 1024,
        iterations: 3,
        parallelism: 4,
    };
    /// The most a file may ask for: opening a file must not take the machine.
    const LIMIT: Cost = Cost {
        memory_kib: 4 * 1024 * 1024,
        iterations: 64,
        parallelism: 64,
    };
}

/// An encrypted key file's fields.
pub struct Encrypted {
    cost: Cost,
    salt: Hash,
    nonce: [u8; NONCE_LENGTH],
    ciphertext: [u8; CIPHERTEXT_LENGTH],
    public: PublicKey,
}

/// A parsed key file.
pub enum KeyFile {
    Plain(PrivateKey),
    Encrypted(Encrypted),
}

/// The key file with the secrets in the clear. The caller wipes it.
pub fn plain(key: &PrivateKey) -> String {
    let (secret_seed, prf_key) = key.secrets();
    let public = key.public();
    format!(
        "{{\n  \"secretSeed\": \"{}\",\n  \"prfKey\": \"{}\",\n  \"publicSeed\": \"{}\",\n  \"publicRoot\": \"{}\"\n}}\n",
        hex::encode(secret_seed),
        hex::encode(prf_key),
        hex::encode(&public.seed),
        hex::encode(&public.root)
    )
}

/// The key file with the secrets encrypted under `passphrase`.
pub fn encrypted(key: &PrivateKey, passphrase: &[u8], cost: Cost) -> Result<String, String> {
    let salt = random_hash().map_err(|error| error.to_string())?;
    let mut nonce = [0u8; NONCE_LENGTH];
    nonce.copy_from_slice(&random_hash().map_err(|error| error.to_string())?[..NONCE_LENGTH]);
    let public = key.public();

    let (secret_seed, prf_key) = key.secrets();
    let mut secrets = Zeroizing::new([0u8; 64]);
    secrets[..32].copy_from_slice(secret_seed);
    secrets[32..].copy_from_slice(prf_key);
    let associated = associated_data(cost, &salt, &public);
    let payload = Payload {
        msg: &secrets[..],
        aad: &associated,
    };
    let ciphertext = cipher(passphrase, cost, &salt)?
        .encrypt(&XNonce::from(nonce), payload)
        .map_err(|_| "encrypting the key failed".to_string())?;

    Ok(format!(
        "{{\n  \"version\": {VERSION},\n  \"kdf\": \"{KDF}\",\n  \"memoryKiB\": {},\n  \"iterations\": {},\n  \"parallelism\": {},\n  \"salt\": \"{}\",\n  \"cipher\": \"{CIPHER}\",\n  \"nonce\": \"{}\",\n  \"ciphertext\": \"{}\",\n  \"publicSeed\": \"{}\",\n  \"publicRoot\": \"{}\"\n}}\n",
        cost.memory_kib,
        cost.iterations,
        cost.parallelism,
        hex::encode(&salt),
        hex::encode(&nonce),
        hex::encode(&ciphertext),
        hex::encode(&public.seed),
        hex::encode(&public.root)
    ))
}

/// Parses a key file of either form. Neither form's root is checked against
/// its seeds here: see `Signer::check_key`.
pub fn parse(text: &str) -> Result<KeyFile, String> {
    let fields: serde_json::Value =
        serde_json::from_str(text).map_err(|_| "not a key file: expected a JSON object".to_string())?;
    // serde_json's own copies of a clear file's two hex strings are freed
    // without being wiped; the file they came from holds the same bytes.
    let public = PublicKey {
        seed: hash_field(&fields, "publicSeed")?,
        root: hash_field(&fields, "publicRoot")?,
    };
    if fields.get("ciphertext").is_none() {
        let (mut secret_seed, mut prf_key) = (hash_field(&fields, "secretSeed")?, hash_field(&fields, "prfKey")?);
        let key = PrivateKey::from_parts(secret_seed, prf_key, public);
        secret_seed.zeroize();
        prf_key.zeroize();
        return Ok(KeyFile::Plain(key));
    }

    if fields.get("version").and_then(|v| v.as_u64()) != Some(VERSION) {
        return Err(format!("not a key file this version reads: version must be {VERSION}"));
    }
    for (name, expected) in [("kdf", KDF), ("cipher", CIPHER)] {
        if fields.get(name).and_then(|v| v.as_str()) != Some(expected) {
            return Err(format!("not a key file this version reads: {name} must be {expected}"));
        }
    }
    let cost = Cost {
        memory_kib: number_field(&fields, "memoryKiB", Cost::LIMIT.memory_kib)?,
        iterations: number_field(&fields, "iterations", Cost::LIMIT.iterations)?,
        parallelism: number_field(&fields, "parallelism", Cost::LIMIT.parallelism)?,
    };
    Ok(KeyFile::Encrypted(Encrypted {
        cost,
        salt: hash_field(&fields, "salt")?,
        nonce: bytes_field(&fields, "nonce")?,
        ciphertext: bytes_field(&fields, "ciphertext")?,
        public,
    }))
}

impl Encrypted {
    pub fn public(&self) -> PublicKey {
        self.public
    }

    /// The key, if `passphrase` is the one the file was encrypted under and
    /// no field of the file has changed since.
    pub fn open(&self, passphrase: &[u8]) -> Result<PrivateKey, String> {
        let associated = associated_data(self.cost, &self.salt, &self.public);
        let payload = Payload {
            msg: &self.ciphertext,
            aad: &associated,
        };
        let secrets = cipher(passphrase, self.cost, &self.salt)?
            .decrypt(&XNonce::from(self.nonce), payload)
            .map(Zeroizing::new)
            .map_err(|_| "wrong passphrase, or the key file has been changed".to_string())?;
        let (mut secret_seed, mut prf_key): (Hash, Hash) =
            (secrets[..32].try_into().unwrap(), secrets[32..].try_into().unwrap());
        let key = PrivateKey::from_parts(secret_seed, prf_key, self.public);
        secret_seed.zeroize();
        prf_key.zeroize();
        Ok(key)
    }
}

/// The cipher under the key Argon2id derives from the passphrase.
fn cipher(passphrase: &[u8], cost: Cost, salt: &Hash) -> Result<XChaCha20Poly1305, String> {
    let params = Params::new(cost.memory_kib, cost.iterations, cost.parallelism, Some(32))
        .map_err(|error| format!("Argon2id cost: {error}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut key[..])
        .map_err(|error| format!("Argon2id: {error}"))?;
    XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| "the derived key has the wrong length".to_string())
}

/// Everything in an encrypted file but its nonce and ciphertext, at fixed
/// widths.
fn associated_data(cost: Cost, salt: &Hash, public: &PublicKey) -> Vec<u8> {
    let mut data = DOMAIN.to_vec();
    for number in [cost.memory_kib, cost.iterations, cost.parallelism] {
        data.extend_from_slice(&number.to_be_bytes());
    }
    for value in [salt, &public.seed, &public.root] {
        data.extend_from_slice(value);
    }
    data
}

fn string_field<'a>(fields: &'a serde_json::Value, name: &str) -> Result<&'a str, String> {
    fields
        .get(name)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("not a key file: {name} is missing"))
}

fn hash_field(fields: &serde_json::Value, name: &str) -> Result<Hash, String> {
    hex::decode32(name, string_field(fields, name)?)
}

fn bytes_field<const LENGTH: usize>(fields: &serde_json::Value, name: &str) -> Result<[u8; LENGTH], String> {
    hex::decode(name, string_field(fields, name)?)?
        .try_into()
        .map_err(|_| format!("{name} must be {LENGTH} bytes"))
}

fn number_field(fields: &serde_json::Value, name: &str, limit: u32) -> Result<u32, String> {
    let number = fields
        .get(name)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| format!("not a key file: {name} is missing"))?;
    if number == 0 || number > limit as u64 {
        return Err(format!("{name} must be between 1 and {limit}"));
    }
    Ok(number as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Enough for a test: 8 MiB, one pass.
    const QUICK: Cost = Cost {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    };

    fn key() -> PrivateKey {
        let public = PublicKey {
            seed: [3; 32],
            root: [4; 32],
        };
        PrivateKey::from_parts([1; 32], [2; 32], public)
    }

    fn open(text: &str, passphrase: &[u8]) -> Result<PrivateKey, String> {
        match parse(text)? {
            KeyFile::Encrypted(file) => file.open(passphrase),
            KeyFile::Plain(_) => Err("the file is not encrypted".into()),
        }
    }

    #[test]
    fn a_clear_file_reads_back() {
        let KeyFile::Plain(read) = parse(&plain(&key())).unwrap() else {
            panic!("the file is encrypted")
        };
        assert_eq!(read.secrets(), key().secrets());
        assert_eq!(read.public(), key().public());
    }

    #[test]
    fn an_encrypted_file_opens_with_its_passphrase_only() {
        let text = encrypted(&key(), b"correct horse", QUICK).unwrap();
        for secret in [[1u8; 32], [2u8; 32]] {
            assert!(!text.contains(&hex::encode(&secret)[2..]));
        }
        let read = open(&text, b"correct horse").unwrap();
        assert_eq!(read.secrets(), key().secrets());
        assert_eq!(read.public(), key().public());
        assert!(open(&text, b"correct horsf").is_err());
        assert!(open(&text, b"").is_err());
    }

    #[test]
    fn two_files_of_one_key_and_passphrase_share_nothing() {
        let (first, second) = (
            encrypted(&key(), b"p", QUICK).unwrap(),
            encrypted(&key(), b"p", QUICK).unwrap(),
        );
        let field = |text: &str, name: &str| serde_json::from_str::<serde_json::Value>(text).unwrap()[name].to_string();
        for name in ["salt", "nonce", "ciphertext"] {
            assert_ne!(field(&first, name), field(&second, name), "{name}");
        }
    }

    #[test]
    fn a_file_with_any_field_changed_does_not_open() {
        let text = encrypted(&key(), b"p", QUICK).unwrap();
        let original: serde_json::Value = serde_json::from_str(&text).unwrap();
        for name in ["salt", "nonce", "ciphertext", "publicSeed", "publicRoot"] {
            let mut changed = original.clone();
            let value = changed[name].as_str().unwrap().to_owned();
            let last = if value.ends_with('0') { "1" } else { "0" };
            changed[name] = format!("{}{last}", &value[..value.len() - 1]).into();
            assert!(open(&changed.to_string(), b"p").is_err(), "{name}");
        }
        for (name, value) in [("memoryKiB", 16 * 1024), ("iterations", 2), ("parallelism", 2)] {
            let mut changed = original.clone();
            changed[name] = value.into();
            assert!(open(&changed.to_string(), b"p").is_err(), "{name}");
        }
        assert!(open(&original.to_string(), b"p").is_ok());
    }

    #[test]
    fn a_file_asking_for_too_much_or_another_scheme_is_refused_unopened() {
        let text = encrypted(&key(), b"p", QUICK).unwrap();
        let original: serde_json::Value = serde_json::from_str(&text).unwrap();
        let changes: [(&str, serde_json::Value); 8] = [
            ("memoryKiB", (Cost::LIMIT.memory_kib as u64 + 1).into()),
            ("memoryKiB", 0.into()),
            ("iterations", 65.into()),
            ("parallelism", 65.into()),
            ("version", 2.into()),
            ("kdf", "pbkdf2".into()),
            ("cipher", "aes-256-gcm".into()),
            ("nonce", "0x00".into()),
        ];
        for (name, value) in changes {
            let mut changed = original.clone();
            changed[name] = value;
            assert!(parse(&changed.to_string()).is_err(), "{name}");
        }
    }
}
