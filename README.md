# slh-dsa-keccak-256s

Key generation, signing and verification for [`SlhDsaKeccakSigner.sol`](src/SlhDsaKeccakSigner.sol), in Rust. The tree hashing runs on the CPU cores, and with `--gpu` on an OpenCL device beside them.

The scheme is SLH-DSA-SHAKE-256s (FIPS 205) with every SHAKE256 call replaced by keccak256, over a bare 32-byte hash. It differs from the standard's parameter set in three places, listed [below](#where-it-leaves-fips-205). A signature is 29,792 bytes and costs about 6.3 million hash calls to make, nearly half of them a second computation that guards against faults, and about 4,400 to check.

| | CPU (the default) | `--gpu` |
|---|---|---|
| Key generation | 1.4 ms | 1.3 ms |
| Signing, including its own checks | 27.2 ms | 14.8 ms |
| Verification | 0.30 ms | 0.30 ms |

Medians on an Apple M5 Pro (20-core GPU, 18 CPU cores), from `slh-dsa-keccak bench`.

## Layout

- `src/SlhDsaKeccakSigner.sol`: the EIP-1271 verifier, with the scheme's layouts and the reasoning for each step in its comments.
- `test/`: Foundry tests of the contract against the vectors in `testdata/`.
- `testdata/go_signer_vector.json`: a key and signature made by an independent Go implementation of the scheme, from fixed seeds. This signer has to reproduce both byte for byte.
- `testdata/rust_signer_vector.json`: a key and signature made by this signer. `signer/tests/vectors.rs` writes and checks it.
- `signer/tests/`: the signer against the vectors, the backends against each other, the scheme against a FIPS 205 implementation, and the command line end to end.
- `signer/`: the Rust crate. `scheme.rs` is the scheme on the CPU, `keccak.rs` the hash, `backend.rs` the CPU's bulk hashing, `opencl.rs` and `kernels/slh_dsa_keccak.cl` the device's, `keystore.rs` the key file and its encryption, `main.rs` the command line.

## Build and test

Needs a Rust toolchain and Foundry 1.10 or later. The OpenCL backend is the cargo feature `opencl`, off by default: without it the crate neither links nor needs an OpenCL runtime (macOS has one built in).

```bash
cd signer && cargo test --release
```

```bash
cd signer && cargo test --release --features opencl
```

```bash
forge test
```

With the feature, the Rust tests fail on a machine with no OpenCL device unless `SLH_DSA_KECCAK_NO_OPENCL` is set. `UPDATE_VECTORS=1 cargo test --release` rewrites `testdata/rust_signer_vector.json`.

## Use

```bash
cd signer && cargo build --release
```

```bash
cd signer && cargo build --release --features opencl
```

The first is the CPU signer. The second adds `--gpu`, `--device` and `devices`, which the first refuses with a message saying how to rebuild.

```
slh-dsa-keccak keygen --out <key file> [--encrypt]
slh-dsa-keccak sign --key <key file> (--hash 0x<32 bytes> | --data 0x<bytes>) [--out <signature file>]
slh-dsa-keccak encrypt --key <key file> --out <encrypted key file>
slh-dsa-keccak decrypt --key <encrypted key file> --out <key file>
slh-dsa-keccak verify --public-seed 0x… --public-root 0x… (--hash … | --data …) --signature <0x… | file>
slh-dsa-keccak bench [--iterations <n>]
slh-dsa-keccak devices
```

`keygen`, `sign` and `bench` hash on the CPU cores. In a build with the `opencl` feature, `--gpu` adds the first OpenCL GPU, and `--device <n>` one picked from `devices`. Either is nearly twice as fast at signing and puts SK.seed on that device while a call runs, which is why it is not the default.

The key file is one JSON object, created with mode 0600 and never written over. `keygen` prints the public key, the contract's two constructor arguments.

- Without `--encrypt` it holds `secretSeed`, `prfKey`, `publicSeed` and `publicRoot`, the two secrets in the clear.
- With `--encrypt` the two secrets are encrypted under a passphrase: Argon2id (256 MiB, 3 passes, 4 lanes, a random 32-byte salt) derives a 256-bit key, and XChaCha20-Poly1305 encrypts with it. The cost, the salt and the public key are authenticated with the ciphertext, so a file with any field changed does not open.
- `sign` opens either form. `encrypt` and `decrypt` convert a file to the other form and leave the original in place.
- The passphrase is asked for on the terminal, or read from the first line of `--passphrase-file <file>`. It is never taken from the command line.

The encryption uses no public-key cryptography, which is the kind a quantum computer breaks outright. Grover's search is the known quantum attack on what it does use: it leaves the 256-bit key with about 128 bits, and it takes the square root of the number of passphrases to try, so a passphrase needs twice the entropy it would otherwise. Argon2id's memory cost applies to each try.

`--hash` signs the 32 bytes themselves, which is what `isValidSignature(bytes32,bytes)` checks. `--data` signs keccak256 of the bytes, which is what `isValidSignature(bytes,bytes)` checks. The signature commits to those 32 bytes and nothing else: not a chain, a contract or a caller.

## Where it leaves FIPS 205

Parameters, address layout, the WOTS+, XMSS, hypertree and FORS structure, the order of every hash input, and the signature and key encodings are those of SLH-DSA-SHAKE-256s. Three things are not:

| | SLH-DSA-SHAKE-256s | Here |
|---|---|---|
| The hash behind F, H, T, PRF and PRF_msg | SHAKE256 with 32 bytes of output | keccak256 of the same input. Same permutation, rate (136 bytes) and capacity (512 bits). Only the padding differs: the suffix byte is 0x01 where SHAKE256's is 0x1f. |
| H_msg, 47 bytes | One SHAKE256 call over R ‖ PK.seed ‖ PK.root ‖ M, 47 bytes of output | keccak256 has 32 bytes of output, so two calls: all 32 bytes of keccak256(R ‖ PK.seed ‖ PK.root ‖ M ‖ 0x00), then the first 15 of keccak256(R ‖ PK.seed ‖ PK.root ‖ M ‖ 0x01). |
| The message M | 0x00 ‖ len(ctx) ‖ ctx ‖ message, or the pre-hash form with a hash OID | The 32 bytes being signed, as they are: no domain byte and no context string. The standard's internal signing function on a bare hash. |

So no FIPS 205 implementation makes or checks these signatures, none of the standard's test vectors apply, and a validation of SLH-DSA-SHAKE-256s does not cover this.

A test checks that the list is complete. Built with `--cfg fips205_check`, the crate puts exactly those three things back, and `signer/tests/fips205.rs` then requires it to make the public keys and signatures of an independent SLH-DSA-SHAKE-256s implementation (the RustCrypto `slh-dsa` crate) byte for byte, and each side's verifier to accept the other's signatures and refuse tampered ones:

```bash
cd signer && RUSTFLAGS='--cfg fips205_check' cargo test --release --test fips205 --target-dir target/fips205
```

That build is a different scheme, so its command line refuses to run and it cannot be combined with the `opencl` feature. The flag is a compiler flag, not a cargo feature, so no dependent crate can switch it on.

Security rests on keccak256 where the standard rests on SHAKE256. The two share a permutation and a capacity, so the generic bounds are the same. The split H_msg is two independent-looking 32-byte outputs of one input only if keccak256 behaves as a random function on inputs that differ in their last byte, which is the assumption the rest of the scheme already makes of it.

## Where the speed comes from

- A signature's digest names all of its work (8 XMSS trees, 22 FORS trees), and none of it waits on another part, so it spreads over every core.
- The CPU hashes two independent inputs at a time with the ARMv8.2 SHA3 instructions, about 2.3 times the speed of one at a time. Without those instructions CPU signing is about 2.5 times slower.
- With `--gpu` the device runs the WOTS+ chains and builds the FORS trees (about 450 million keccak permutations a second on the M5 Pro) while the CPU makes the second computation of what gets signed. The cut between device and CPU adapts to whichever side finishes first, and one core stays free to feed the device. The second computation is a whole pass on the CPU, so a device cannot make signing faster than that pass.
- Verification is 4,400 hash calls and always runs on the CPU.

## Security considerations

- Every value a WOTS+ key signs (the FORS public key and the roots of the 7 trees below the top one) is computed twice, the second time on the CPU alone, and nothing is signed unless the two agree. A hashing fault could otherwise make a one-time WOTS+ key sign two different values, which is enough to forge, and verification does not catch it: a wrong root comes with an authentication path that agrees with it. The second computation about doubles the hashing of a signature.
- Every signature is then verified on the CPU before it is returned, and wiped if it fails.
- `keygen` derives the public root twice, the second time on the CPU alone. `sign` checks a key file's root against its seeds first.
- Work counts, branches and memory accesses do not depend on secrets. Which CPU hash calls are paired depends on tree positions and on digits the signature reveals. The CPU code is written to be constant-time but has not been measured for it.
- Randomness comes from the operating system. Signing is hedged: fresh randomness per signature, and a repeated value only repeats the signature.
- Seeds are wiped when a key is dropped, intermediate secrets after use, and a device's key buffer after every call.
- With `--gpu` or `--device`, SK.seed is on that device while a call runs, and the driver's and device's own copies are outside this program's control. A build without the `opencl` feature has no code that sends it anywhere.
- A key file is in the clear unless made with `--encrypt`. An encrypted one is as strong as its passphrase, and the key is in this process's memory in the clear while it signs.
- The signed value carries no context of its own, and everything rests on keccak256, including the collision resistance of whatever produced the 32 bytes.
- Tested against an independent Go implementation's key and signature, against a FIPS 205 implementation as described above, across backends and ten fixed cuts between them, and against the contract in Foundry.
- None of this has been audited.

## License

MIT, see `LICENSE`.
