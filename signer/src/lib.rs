//! Key generation, signing and verification for SlhDsaKeccakSigner.sol:
//! SLH-DSA-SHAKE-256s (FIPS 205) with every SHAKE256 call replaced by
//! keccak256, over a bare 32-byte hash. It leaves the standard in three
//! places: keccak256's padding byte, H_msg made of two calls (`scheme::message_digest`),
//! and a message signed with no domain byte or context string.
//!
//! The bulk hashing of key generation and signing runs on the CPU cores
//! (`backend::Cpu`, what the command line uses unless told otherwise) or,
//! built with the `opencl` feature, on an OpenCL device with the CPU cores
//! beside it (`opencl::OpenCl`), which is faster and puts SK.seed on that
//! device while a call runs. Verification is about 4,400 hash calls and
//! always runs on the CPU.
//!
//! What keeps a fast signer safe:
//!
//! - `Signer::sign` computes every value a WOTS+ key is about to sign (the
//!   FORS public key and the roots of the 7 trees below the top one) twice,
//!   the second time on the CPU alone, and signs only if the two agree. A
//!   fault could otherwise make a one-time WOTS+ key sign a wrong root now
//!   and the right one later, which is enough to forge, in a signature that
//!   still verifies: a wrong root comes with a path that agrees with it.
//! - It then verifies every signature on the CPU, with code that shares
//!   nothing with the device, before returning it. A signature that fails
//!   either check is wiped and never returned.
//! - The work a backend does never depends on a secret: fixed counts, no
//!   secret-dependent branch or memory access. The only variable-length work,
//!   the WOTS+ signing chains, depends on the value being signed, which the
//!   signature reveals anyway.
//! - Secrets are wiped from this process's memory when a key is dropped and
//!   from the device's key buffer after every call.

#[cfg(all(fips205_check, feature = "opencl"))]
compile_error!("a fips205_check build hashes with SHAKE256, which the OpenCL kernels do not");

pub mod backend;
pub mod hex;
pub mod keccak;
pub mod keystore;
#[cfg(feature = "opencl")]
pub mod opencl;
pub mod scheme;

use std::fmt;

use zeroize::Zeroize;

use backend::Backend;
pub use scheme::{verify, Hash, SIGNATURE_LENGTH};
use scheme::{Selection, Tweak, LAYERS};

#[derive(Debug)]
pub enum Error {
    /// The OpenCL platform, device, compiler or a command failed, or this
    /// build has no OpenCL backend.
    OpenCl(String),
    /// Two computations of a value a WOTS+ key was about to sign disagreed.
    /// Nothing was signed with that key and nothing was returned.
    RootCheck,
    /// A freshly made signature did not verify. It was wiped, not returned.
    SignatureCheck,
    /// A key's public root is not the root its seeds derive.
    KeyCheck,
    /// The operating system's random source failed.
    Random(String),
    /// A thread of the signer panicked.
    Thread,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::OpenCl(message) => write!(f, "OpenCL: {message}"),
            Error::RootCheck => write!(
                f,
                "two computations of a tree root or of the FORS public key disagree; nothing was signed"
            ),
            Error::SignatureCheck => write!(
                f,
                "the signature does not verify under the key that made it; it was not returned"
            ),
            Error::KeyCheck => write!(f, "the key's public root is not the root its seeds derive"),
            Error::Random(message) => write!(f, "the system random source failed: {message}"),
            Error::Thread => write!(f, "a thread of the signer panicked"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(feature = "opencl")]
impl From<ocl::Error> for Error {
    fn from(error: ocl::Error) -> Self {
        Error::OpenCl(error.to_string())
    }
}

/// PK.seed and PK.root: the contract's two constructor arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub seed: Hash,
    pub root: Hash,
}

/// SK.seed, SK.prf and the public key. It signs up to 2^64 hashes and holds
/// no state between signatures. The secrets are wiped on drop.
pub struct PrivateKey {
    secret_seed: Hash,
    prf_key: Hash,
    public: PublicKey,
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.secret_seed.zeroize();
        self.prf_key.zeroize();
    }
}

impl PrivateKey {
    /// A key from its stored parts, without checking that `public.root` is
    /// the root the seeds derive: see `Signer::check_key`.
    pub fn from_parts(secret_seed: Hash, prf_key: Hash, public: PublicKey) -> Self {
        Self {
            secret_seed,
            prf_key,
            public,
        }
    }

    pub fn public(&self) -> PublicKey {
        self.public
    }

    /// SK.seed and SK.prf, for writing a key file.
    pub fn secrets(&self) -> (&Hash, &Hash) {
        (&self.secret_seed, &self.prf_key)
    }
}

/// 32 bytes from the operating system's cryptographic random source.
pub fn random_hash() -> Result<Hash, Error> {
    let mut out = [0u8; 32];
    getrandom::getrandom(&mut out).map_err(|error| Error::Random(error.to_string()))?;
    Ok(out)
}

pub struct Signer {
    backend: Box<dyn Backend>,
}

impl Signer {
    pub fn new(backend: Box<dyn Backend>) -> Self {
        Self { backend }
    }

    /// The first OpenCL GPU, or device `index` of `opencl::devices()`, with
    /// the CPU cores beside it.
    #[cfg(feature = "opencl")]
    pub fn opencl(index: Option<usize>) -> Result<Self, Error> {
        Ok(Self::new(Box::new(opencl::OpenCl::new(
            index,
            opencl::Split::Adaptive,
        )?)))
    }

    pub fn cpu() -> Self {
        Self::new(Box::new(backend::Cpu))
    }

    pub fn backend_name(&self) -> String {
        self.backend.name()
    }

    /// PK.root: the root of the one XMSS tree at the top layer.
    fn public_root(&mut self, secret_seed: &Hash, public_seed: &Hash) -> Result<Hash, Error> {
        let top = LAYERS as u32 - 1;
        let leaves = self.backend.xmss_leaves(secret_seed, public_seed, &[(top, 0)])?;
        Ok(scheme::xmss_root_and_path(&Tweak::new(public_seed), &leaves, top, 0, 0).0)
    }

    /// slh_keygen_internal (Algorithm 18): a key from 96 bytes that must come
    /// from a cryptographic random source, read as SK.seed ‖ SK.prf ‖ PK.seed.
    ///
    /// The root comes from the backend unchecked. A wrong root cannot help a
    /// forger, but a contract deployed with it accepts nothing, so check a new
    /// key with `check_key` on another backend before deploying.
    pub fn key_from_seeds(&mut self, seeds: &[u8; 96]) -> Result<PrivateKey, Error> {
        let secret_seed: Hash = seeds[..32].try_into().unwrap();
        let prf_key: Hash = seeds[32..64].try_into().unwrap();
        let seed: Hash = seeds[64..].try_into().unwrap();
        let root = self.public_root(&secret_seed, &seed)?;
        Ok(PrivateKey {
            secret_seed,
            prf_key,
            public: PublicKey { seed, root },
        })
    }

    /// A new key from the operating system's random source.
    pub fn generate_key(&mut self) -> Result<PrivateKey, Error> {
        let mut seeds = [0u8; 96];
        getrandom::getrandom(&mut seeds).map_err(|error| Error::Random(error.to_string()))?;
        let key = self.key_from_seeds(&seeds);
        seeds.zeroize();
        key
    }

    /// Whether the key's public root is the root this backend derives from
    /// its seeds.
    pub fn check_key(&mut self, key: &PrivateKey) -> Result<(), Error> {
        if self.public_root(&key.secret_seed, &key.public.seed)? != key.public.root {
            return Err(Error::KeyCheck);
        }
        Ok(())
    }

    /// slh_sign_internal (Algorithm 19): the 29,792-byte signature of `hash`.
    /// `opt_rand` randomizes it; it only needs to be fresh, and with PK.seed
    /// in its place signing is deterministic.
    pub fn sign_with(&mut self, key: &PrivateKey, hash: &Hash, opt_rand: &Hash) -> Result<Vec<u8>, Error> {
        let public = key.public;
        let randomizer = scheme::message_randomizer(&key.prf_key, opt_rand, hash);
        let digest = scheme::message_digest(&randomizer, &public.seed, &public.root, hash);
        let selection = Selection::new(&digest);

        // The second computation runs beside the backend's, on the backend's
        // own CPU threads if it has some: a device takes more of the first
        // while the CPU is busy with the second.
        let pool = self.backend.cpu_pool();
        let backend = &mut self.backend;
        let (material, twin) = std::thread::scope(|scope| {
            let twin = scope.spawn(|| {
                let twin = || backend::twin_material(&key.secret_seed, &public.seed, &selection);
                match &pool {
                    Some(pool) => pool.install(twin),
                    None => twin(),
                }
            });
            let material = backend.material(&key.secret_seed, &public.seed, &selection);
            (material, twin.join())
        });
        let twin = twin.map_err(|_| Error::Thread)?;
        let material = material?;
        let signature = scheme::assemble(
            &key.secret_seed,
            &public.seed,
            &randomizer,
            &selection,
            &material,
            &twin,
        );
        let Some(mut signature) = signature else {
            return Err(Error::RootCheck);
        };
        if !verify(&public.seed, &public.root, hash, &signature) {
            signature.zeroize();
            return Err(Error::SignatureCheck);
        }
        Ok(signature)
    }

    /// `sign_with` with fresh randomness.
    pub fn sign(&mut self, key: &PrivateKey, hash: &Hash) -> Result<Vec<u8>, Error> {
        self.sign_with(key, hash, &random_hash()?)
    }
}
