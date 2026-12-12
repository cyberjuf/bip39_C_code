# BIP39 Tools

This command-line program converts 32-byte entropy to a BIP39 mnemonic and
validates a mnemonic by converting it back to entropy. It also derives and
prints BIP32 extended keys for the BIP44, BIP49, and BIP84 account paths.

## Requirements

- CMake 3.16 or newer
- A C++17 compiler
- OpenSSL development files (the Crypto library)

## Build

```sh
cmake -S . -B build
cmake --build build
```

The executable is `build/bip39tools`.

## Usage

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

The program prints extended private keys as part of its output. Use test data
only, and never enter a recovery phrase or entropy associated with funds you
intend to keep secure. Do not share or store the program's output publicly.
