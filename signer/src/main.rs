//! The command line of the signer.
//!
//!   slh-dsa-keccak keygen --out <key file> [--encrypt]
//!   slh-dsa-keccak sign --key <key file> (--hash 0x<32 bytes> | --data 0x<bytes>) [--out <signature file>]
//!   slh-dsa-keccak encrypt --key <key file> --out <encrypted key file>
//!   slh-dsa-keccak decrypt --key <encrypted key file> --out <key file>
//!   slh-dsa-keccak verify --public-seed 0x… --public-root 0x… (--hash … | --data …) --signature <0x… | file>
//!   slh-dsa-keccak bench [--iterations <n>]
//!   slh-dsa-keccak devices
//!
//! keygen, sign and bench hash on the CPU cores. With --gpu they add the
//! first OpenCL GPU, or with --device <n> a device from `devices`, which is
//! faster and puts SK.seed on that device while a call runs.
//!
//! THE KEY FILE is one JSON object, see `keystore.rs`. Without --encrypt its
//! two secrets are in the clear: whoever can read it can sign. With --encrypt
//! they are encrypted under a passphrase, which is asked for on the terminal,
//! or read from the first line of --passphrase-file. Either way the file is
//! created readable by its owner only, and never written over.
//!
//! WHAT IS SIGNED: --hash signs the 32 bytes themselves, which is what
//! isValidSignature(bytes32,bytes) checks. --data signs keccak256 of the
//! bytes, which is what isValidSignature(bytes,bytes) checks. The signature
//! commits to those 32 bytes and nothing else: not a chain, a contract or a
//! caller. The hash must already commit to all of that.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use slh_dsa_keccak::keccak::keccak256;
use slh_dsa_keccak::keystore::{self, Cost, KeyFile};
use slh_dsa_keccak::{hex, random_hash, verify, Hash, PrivateKey, PublicKey, Signer};
use zeroize::Zeroizing;

const USAGE: &str = "usage:
  slh-dsa-keccak keygen --out <key file> [--encrypt] [--passphrase-file <file>] [--gpu | --device <n>]
  slh-dsa-keccak sign --key <key file> (--hash 0x<32 bytes> | --data 0x<bytes>) [--out <signature file>] [--passphrase-file <file>] [--gpu | --device <n>]
  slh-dsa-keccak encrypt --key <key file> --out <encrypted key file> [--passphrase-file <file>]
  slh-dsa-keccak decrypt --key <encrypted key file> --out <key file> [--passphrase-file <file>]
  slh-dsa-keccak verify --public-seed 0x<32 bytes> --public-root 0x<32 bytes> (--hash 0x<32 bytes> | --data 0x<bytes>) --signature <0x… | file>
  slh-dsa-keccak bench [--iterations <n>] [--gpu | --device <n>]
  slh-dsa-keccak devices";

const VALUE_FLAGS: [&str; 10] = [
    "--out",
    "--key",
    "--hash",
    "--data",
    "--signature",
    "--public-seed",
    "--public-root",
    "--iterations",
    "--device",
    "--passphrase-file",
];

/// Prints a line to stdout. A reader that has gone away (`sign | head -c 10`)
/// ends the command quietly with a failure status, by an error with no
/// message that unwinds through the callers, so that keys are still wiped.
fn print_line(line: std::fmt::Arguments) -> Result<(), String> {
    match writeln!(std::io::stdout(), "{line}") {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Err(String::new()),
        Err(error) => Err(format!("stdout: {error}")),
    }
}

macro_rules! out {
    ($($argument:tt)*) => {
        print_line(format_args!($($argument)*))?
    };
}

/// Prints a line to stderr, and carries on if nothing is reading it.
macro_rules! note {
    ($($argument:tt)*) => {
        let _ = writeln!(std::io::stderr(), $($argument)*);
    };
}

struct Arguments {
    values: HashMap<String, String>,
    gpu: bool,
    encrypt: bool,
}

impl Arguments {
    fn parse(arguments: &[String]) -> Result<Self, String> {
        let mut values = HashMap::new();
        let (mut gpu, mut encrypt) = (false, false);
        let mut rest = arguments.iter();
        while let Some(flag) = rest.next() {
            if flag == "--gpu" {
                gpu = true;
            } else if flag == "--encrypt" {
                encrypt = true;
            } else if VALUE_FLAGS.contains(&flag.as_str()) {
                let value = rest.next().ok_or_else(|| format!("{flag} needs a value"))?;
                if values.insert(flag.clone(), value.clone()).is_some() {
                    return Err(format!("{flag} is given twice"));
                }
            } else {
                return Err(format!("unknown argument {flag}\n{USAGE}"));
            }
        }
        Ok(Self { values, gpu, encrypt })
    }

    fn get(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).map(String::as_str)
    }

    fn require(&self, flag: &str) -> Result<&str, String> {
        self.get(flag).ok_or_else(|| format!("{flag} is required"))
    }

    /// The CPU cores, or with --gpu or --device an OpenCL device beside them.
    fn signer(&self) -> Result<Signer, String> {
        let device = self
            .get("--device")
            .map(|n| n.parse::<usize>().map_err(|_| "--device must be a number"))
            .transpose()?;
        if !self.gpu && device.is_none() {
            return Ok(Signer::cpu());
        }
        opencl_signer(device)
    }

    /// The passphrase of an encrypted key file: the first line of
    /// --passphrase-file, or what is typed at the terminal, twice for a new
    /// file. It is never taken from the command line, which other users of
    /// the machine can read.
    fn passphrase(&self, new: bool) -> Result<Zeroizing<String>, String> {
        let passphrase = match self.get("--passphrase-file") {
            Some(path) => {
                let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?);
                Zeroizing::new(text.lines().next().unwrap_or("").to_owned())
            }
            None => {
                let typed = prompt("passphrase: ")?;
                if new && *prompt("passphrase again: ")? != *typed {
                    return Err("the two passphrases differ".into());
                }
                typed
            }
        };
        if passphrase.is_empty() {
            return Err("the passphrase is empty".into());
        }
        Ok(passphrase)
    }

    /// The key in --key, opened with the passphrase if it is encrypted. The
    /// caller checks that its root is the one its seeds derive.
    fn key(&self) -> Result<PrivateKey, String> {
        let path = self.require("--key")?;
        let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?);
        match keystore::parse(&text).map_err(|error| format!("{path}: {error}"))? {
            KeyFile::Plain(key) => Ok(key),
            KeyFile::Encrypted(file) => file.open(self.passphrase(false)?.as_bytes()),
        }
    }

    /// The 32 bytes to sign or verify: --hash as it is, or keccak256 of --data.
    fn hash(&self) -> Result<Hash, String> {
        match (self.get("--hash"), self.get("--data")) {
            (Some(hash), None) => hex::decode32("--hash", hash),
            (None, Some(data)) => Ok(keccak256(&[&hex::decode("--data", data)?])),
            _ => Err("exactly one of --hash and --data is required".into()),
        }
    }
}

fn prompt(text: &str) -> Result<Zeroizing<String>, String> {
    rpassword::prompt_password(text)
        .map(Zeroizing::new)
        .map_err(|error| format!("reading the passphrase from the terminal: {error}; use --passphrase-file"))
}

/// Writes a key file, readable by its owner only. create_new fails if the
/// path exists: a key that is written over is gone.
fn write_key_file(path: &str, text: &str) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(|error| format!("{path}: {error}"))
}

/// Writes `key` to `path`, encrypted under a passphrase or in the clear.
fn write_key(arguments: &Arguments, path: &str, key: &PrivateKey, encrypt: bool) -> Result<(), String> {
    let text = if encrypt {
        let passphrase = arguments.passphrase(true)?;
        Zeroizing::new(keystore::encrypted(key, passphrase.as_bytes(), Cost::DEFAULT)?)
    } else {
        Zeroizing::new(keystore::plain(key))
    };
    write_key_file(path, &text)?;
    if encrypt {
        note!("wrote the key to {path}, its secret seeds encrypted under the passphrase");
    } else {
        note!("wrote the key to {path}; it holds the secret seeds unencrypted");
    }
    Ok(())
}

fn public_json(public: &PublicKey) -> String {
    format!(
        "{{\n  \"publicSeed\": \"{}\",\n  \"publicRoot\": \"{}\"\n}}",
        hex::encode(&public.seed),
        hex::encode(&public.root)
    )
}

fn keygen(arguments: &Arguments) -> Result<(), String> {
    let out = arguments.require("--out")?;
    let mut signer = arguments.signer()?;
    let key = signer.generate_key().map_err(|error| error.to_string())?;
    // A contract deployed with a wrong root accepts nothing, so the root is
    // derived a second time on the CPU before the key is written.
    Signer::cpu()
        .check_key(&key)
        .map_err(|error| format!("deriving the key a second time on the CPU gave another root: {error}"))?;

    write_key(arguments, out, &key, arguments.encrypt)?;
    out!("{}", public_json(&key.public()));
    Ok(())
}

/// `encrypt` and `decrypt`: the key of --key written to --out in the other
/// form, after checking that its root is the one its seeds derive.
fn convert(arguments: &Arguments, encrypt: bool) -> Result<(), String> {
    let out = arguments.require("--out")?;
    let path = arguments.require("--key")?;
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?);
    let key = match (
        keystore::parse(&text).map_err(|error| format!("{path}: {error}"))?,
        encrypt,
    ) {
        (KeyFile::Plain(key), true) => key,
        (KeyFile::Encrypted(file), false) => file.open(arguments.passphrase(false)?.as_bytes())?,
        (KeyFile::Plain(_), false) => return Err(format!("{path} is not encrypted")),
        (KeyFile::Encrypted(_), true) => return Err(format!("{path} is already encrypted")),
    };
    Signer::cpu().check_key(&key).map_err(|error| error.to_string())?;
    write_key(arguments, out, &key, encrypt)?;
    note!("{path} is still there; delete it once the new file is known to work");
    Ok(())
}

fn sign(arguments: &Arguments) -> Result<(), String> {
    let hash = arguments.hash()?;
    let key = arguments.key()?;
    let mut signer = arguments.signer()?;
    // Catches a key file that was edited or damaged, or whose public half
    // belongs to another key, before anything is signed with it.
    signer.check_key(&key).map_err(|error| error.to_string())?;
    let signature = hex::encode(&signer.sign(&key, &hash).map_err(|error| error.to_string())?);
    match arguments.get("--out") {
        None => out!("{signature}"),
        Some(out) => OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out)
            .and_then(|mut file| writeln!(file, "{signature}"))
            .map_err(|error| format!("{out}: {error}"))?,
    }
    note!(
        "signed {} under publicRoot {}",
        hex::encode(&hash),
        hex::encode(&key.public().root)
    );
    Ok(())
}

fn verify_command(arguments: &Arguments) -> Result<bool, String> {
    let seed = hex::decode32("--public-seed", arguments.require("--public-seed")?)?;
    let root = hex::decode32("--public-root", arguments.require("--public-root")?)?;
    let hash = arguments.hash()?;
    let given = arguments.require("--signature")?;
    let text = if given.starts_with("0x") {
        given.to_owned()
    } else {
        std::fs::read_to_string(given).map_err(|error| format!("{given}: {error}"))?
    };
    let signature = hex::decode("--signature", text.trim())?;
    let valid = verify(&seed, &root, &hash, &signature);
    out!("{}", if valid { "valid" } else { "invalid" });
    Ok(valid)
}

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

fn bench(arguments: &Arguments) -> Result<(), String> {
    let iterations: usize = arguments
        .get("--iterations")
        .unwrap_or("20")
        .parse()
        .map_err(|_| "--iterations must be a number")?;
    if iterations == 0 {
        return Err("--iterations must be at least 1".into());
    }
    let mut signer = arguments.signer()?;
    out!("backend: {}", signer.backend_name());

    let fail = |error: slh_dsa_keccak::Error| error.to_string();
    // One of each first: the first OpenCL call pays for lazy driver setup.
    let mut key = signer.generate_key().map_err(fail)?;
    signer.sign(&key, &random_hash().map_err(fail)?).map_err(fail)?;

    let (mut keygen, mut signing, mut verifying) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..iterations {
        let start = Instant::now();
        key = signer.generate_key().map_err(fail)?;
        keygen.push(start.elapsed());

        let hash = random_hash().map_err(fail)?;
        let start = Instant::now();
        let signature = signer.sign(&key, &hash).map_err(fail)?;
        signing.push(start.elapsed());

        let public = key.public();
        let start = Instant::now();
        let valid = verify(&public.seed, &public.root, &hash, &signature);
        verifying.push(start.elapsed());
        if !valid {
            return Err("a signature did not verify".into());
        }
    }
    out!("median of {iterations}:");
    out!("  keygen  {:>10.3?}", median(keygen));
    out!("  sign    {:>10.3?}   (includes its own verification)", median(signing));
    out!("  verify  {:>10.3?}   (always on the CPU)", median(verifying));
    Ok(())
}

#[cfg(not(feature = "opencl"))]
const NO_OPENCL: &str = "this build has no OpenCL backend; rebuild with `cargo build --release --features opencl`";

#[cfg(feature = "opencl")]
fn opencl_signer(device: Option<usize>) -> Result<Signer, String> {
    Signer::opencl(device).map_err(|error| error.to_string())
}

#[cfg(not(feature = "opencl"))]
fn opencl_signer(_device: Option<usize>) -> Result<Signer, String> {
    Err(NO_OPENCL.into())
}

#[cfg(feature = "opencl")]
fn device_names() -> Result<Vec<String>, String> {
    Ok(slh_dsa_keccak::opencl::devices()
        .into_iter()
        .map(|(_, _, name)| name)
        .collect())
}

#[cfg(not(feature = "opencl"))]
fn device_names() -> Result<Vec<String>, String> {
    Err(NO_OPENCL.into())
}

fn run() -> Result<bool, String> {
    let all: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = all.split_first().ok_or(USAGE)?;
    let arguments = Arguments::parse(rest)?;
    match command.as_str() {
        "keygen" => keygen(&arguments).map(|()| true),
        "sign" => sign(&arguments).map(|()| true),
        "encrypt" => convert(&arguments, true).map(|()| true),
        "decrypt" => convert(&arguments, false).map(|()| true),
        "verify" => verify_command(&arguments),
        "bench" => bench(&arguments).map(|()| true),
        "devices" => {
            for (index, name) in device_names()?.iter().enumerate() {
                out!("{index}: {name}");
            }
            Ok(true)
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    if cfg!(fips205_check) {
        note!("this is a fips205_check build, which signs with SHAKE256 and exists only for tests/fips205.rs");
        return ExitCode::FAILURE;
    }
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(message) => {
            // No error raised here carries secret material in its message.
            if !message.is_empty() {
                note!("{message}");
            }
            ExitCode::FAILURE
        }
    }
}
