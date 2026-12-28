# BIP39 Tools

This project converts 32-byte entropy to a BIP39 mnemonic, validates a
mnemonic by converting it back to entropy, and derives BIP32 extended keys for
the BIP44, BIP49, and BIP84 account paths. It includes both a command-line tool
(`bip39tools`) and a wxWidgets desktop UI (`bip39gui`) that hashes typed
message input with SHA-256 to derive 32-byte entropy.

## Requirements

- CMake 3.16 or newer
- A C++17 compiler
- OpenSSL development files (the Crypto library)
- ICU development files (Unicode NFKD normalization for BIP39 seed generation)
- wxWidgets 3.x development files (optional; required only to build `bip39gui`)
- `libqrencode` development files (required when building `bip39gui`)

## Build

```sh
cmake -S . -B build
cmake --build build
```

The executables are:

- `build/bip39tools` (CLI)
- `build/bip39gui` (wxWidgets UI, built when wxWidgets is found)

## GUI Usage

```sh
./build/bip39gui
```

Type any message into the **Message** box. Its UTF-8 bytes are hashed with
SHA-256 to produce 32 bytes of entropy, and the 24-word mnemonic plus BIP44,
BIP49, and BIP84 account extended keys update automatically.

Additional UI features:

- **Generate** button beside the entropy box generates 32 bytes of cryptographically secure random entropy (OpenSSL `RAND_bytes`) and derives the 24-word mnemonic and BIP44/49/84 keys.
- **File → Open Entropy File (32 bytes)...** (`Ctrl+O`) loads a raw or AES-256-CBC encrypted 32-byte entropy file such as `entropy.bin`.
- **File → Open Mnemonic File...** (`Ctrl+M`) loads and validates a plain or AES-256-CBC encrypted 12- or 24-word mnemonic text file such as `mnemonic.txt`.
- **File → Save Entropy to .bin File...** (`Ctrl+S`) saves the current entropy (32 bytes, or 16 bytes for a 12-word mnemonic) and asks whether to encrypt it with OpenSSL AES-256-CBC.
- **File → Save Mnemonic to .txt File...** (`Ctrl+Shift+S`) saves the current mnemonic and asks whether to encrypt it with OpenSSL AES-256-CBC.
- **QR code icon buttons** beside the mnemonic and each extended key (`xprv`, `xpub`, `yprv`, `ypub`, `zprv`, `zpub`) open a scannable QR code dialog.
- **Help → About...** (`F1`) shows application info and the MIT License.

Encrypted files use the OpenSSL-compatible `Salted__` format with PBKDF2-HMAC-SHA256 (10,000 iterations), so they can also be decrypted or created from the command line. This legacy interoperable format uses unauthenticated CBC and a low iteration count; use it only for test data, not as protection for real wallet backups:

```sh
openssl enc -d -aes-256-cbc -pbkdf2 -in entropy.bin -out entropy_plain.bin
openssl enc -aes-256-cbc -pbkdf2 -salt -in mnemonic.txt -out mnemonic_enc.txt
```

## CLI Usage

Generate a 32-byte entropy file and convert it to a mnemonic:

```sh
openssl rand 32 > entropy.bin
./build/bip39tools -e entropy.bin
```

The program can also read the 32-byte entropy from standard input:

```sh
dd if=/dev/urandom of=entropy.bin bs=32 count=1 status=none
cat entropy.bin | ./build/bip39tools
```

Validate a mnemonic from a text file and recover its entropy:

```sh
./build/bip39tools -m mnemonic.txt
```

With no filename, `-m` reads one mnemonic line from standard input:

```sh
printf '%s\n' 'word1 word2 ... word24' | ./build/bip39tools -m
```

The `-m` mode accepts valid 12- or 24-word mnemonics. The entropy mode expects
exactly 32 bytes, which produces a 24-word mnemonic.

## Security

The tools display extended private keys as part of their output. Use test data
only, and never enter a recovery phrase, message, or entropy associated with
funds you intend to keep secure. Keys derived from typed messages
(brainwallets) are not safe for real funds. Do not share or store the output
publicly.
