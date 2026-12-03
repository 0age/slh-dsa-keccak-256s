//! The command line end to end: a key made encrypted, signed with, verified,
//! and converted between the two forms of key file.

#![cfg(not(fips205_check))]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A fresh directory for one test, with a passphrase file in it.
fn directory(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("passphrase"), "a passphrase for the tests\n").unwrap();
    std::fs::write(path.join("other"), "another passphrase\n").unwrap();
    path
}

fn run(directory: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_slh-dsa-keccak"))
        .current_dir(directory)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn succeed(directory: &Path, arguments: &[&str]) -> String {
    let output = run(directory, arguments);
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn fail(directory: &Path, arguments: &[&str]) -> String {
    let output = run(directory, arguments);
    assert!(!output.status.success(), "{arguments:?} succeeded");
    String::from_utf8(output.stderr).unwrap()
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap()
}

const HASH: &str = "0x00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

#[test]
fn an_encrypted_key_signs_with_its_passphrase_only() {
    let dir = directory("encrypted");
    let with_passphrase = ["--passphrase-file", "passphrase"];
    let public = json(&succeed(
        &dir,
        &[&["keygen", "--out", "key.json", "--encrypt"], &with_passphrase[..]].concat(),
    ));
    let (seed, root) = (
        public["publicSeed"].as_str().unwrap(),
        public["publicRoot"].as_str().unwrap(),
    );

    let file = json(&std::fs::read_to_string(dir.join("key.json")).unwrap());
    assert!(file.get("secretSeed").is_none() && file.get("prfKey").is_none());
    assert_eq!(file["kdf"], "argon2id");
    assert_eq!(file["publicRoot"], root);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("key.json")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let sign = ["sign", "--key", "key.json", "--hash", HASH];
    let signature = succeed(&dir, &[&sign[..], &with_passphrase[..]].concat());
    let verify = [
        "verify",
        "--public-seed",
        seed,
        "--public-root",
        root,
        "--hash",
        HASH,
        "--signature",
        signature.trim(),
    ];
    assert_eq!(succeed(&dir, &verify).trim(), "valid");

    let refused = fail(&dir, &[&sign[..], &["--passphrase-file", "other"]].concat());
    assert!(refused.contains("wrong passphrase"), "{refused}");
    // With no passphrase file and no terminal there is nothing to ask.
    fail(&dir, &sign);
    // A key file is never written over.
    fail(
        &dir,
        &[&["keygen", "--out", "key.json", "--encrypt"], &with_passphrase[..]].concat(),
    );
}

#[test]
fn a_key_converts_between_the_two_forms_and_stays_the_same_key() {
    let dir = directory("converted");
    let with_passphrase = ["--passphrase-file", "passphrase"];
    let public = json(&succeed(&dir, &["keygen", "--out", "clear.json"]));
    let clear = json(&std::fs::read_to_string(dir.join("clear.json")).unwrap());

    succeed(
        &dir,
        &[
            &["encrypt", "--key", "clear.json", "--out", "encrypted.json"],
            &with_passphrase[..],
        ]
        .concat(),
    );
    let encrypted = std::fs::read_to_string(dir.join("encrypted.json")).unwrap();
    assert_eq!(json(&encrypted)["publicRoot"], public["publicRoot"]);
    for secret in ["secretSeed", "prfKey"] {
        assert!(!encrypted.contains(&clear[secret].as_str().unwrap()[2..]), "{secret}");
    }

    succeed(
        &dir,
        &[
            &["decrypt", "--key", "encrypted.json", "--out", "again.json"],
            &with_passphrase[..],
        ]
        .concat(),
    );
    assert_eq!(json(&std::fs::read_to_string(dir.join("again.json")).unwrap()), clear);

    fail(
        &dir,
        &[
            &["encrypt", "--key", "encrypted.json", "--out", "twice.json"],
            &with_passphrase[..],
        ]
        .concat(),
    );
    fail(&dir, &["decrypt", "--key", "clear.json", "--out", "never.json"]);
    fail(
        &dir,
        &[
            "decrypt",
            "--key",
            "encrypted.json",
            "--out",
            "never.json",
            "--passphrase-file",
            "other",
        ],
    );
    assert!(!dir.join("twice.json").exists() && !dir.join("never.json").exists());
}
