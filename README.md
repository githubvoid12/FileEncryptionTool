# Secure File Encryption Tool

A cross-platform command-line tool for encrypting, decrypting, and verifying files using authenticated symmetric and hybrid cryptography.

Lahore Garrison University - Intro to Cyber Security (Lab) - Topic 3: File Encryption Tool

## Features

- Password-based encryption using AES-256-GCM and Scrypt with a random salt and nonce per encryption.
- RSA-2048 key pair generation with a passphrase-encrypted PEM private key.
- Hybrid encryption using a random AES-256 key wrapped with RSA-OAEP.
- SHA-256 file hashing and integrity comparison.
- Symmetric vs asymmetric encryption comparison screen.
- In-app key handling guide screen.
- Friendly error panels with no raw tracebacks on user errors.
- Activity log that records events without storing secrets.

## Requirements

- Python 3.10+ (runs on Fedora, Ubuntu, Kali, and Windows 10/11)
- Python libraries: `cryptography`, `rich`, `questionary`, `pytest`
- No network access required and no external OpenSSL installation needed

## Install and Run

Linux (Fedora, Ubuntu, Kali):

```bash
git clone https://github.com/githubvoid12/FileEncryptionTool.git
cd FileEncryptionTool/Source
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

Windows (PowerShell or CMD):

```bat
git clone https://github.com/githubvoid12/FileEncryptionTool.git
cd FileEncryptionTool\Source
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

## Menu

Number keys select menu options instantly, and an interactive file browser helps choose input files.

| Option | Name | Description |
| --- | --- | --- |
| 1 | Encrypt file (password) | Encrypt a file using a password, Scrypt, and AES-256-GCM |
| 2 | Decrypt file (password) | Decrypt a password-encrypted `.enc` file and verify its tag |
| 3 | Generate RSA key pair | Create an RSA-2048 public key and passphrase-protected private key |
| 4 | Hybrid encrypt (RSA + AES) | Encrypt a file with a random AES-256 key wrapped via RSA-OAEP |
| 5 | Hybrid decrypt (RSA + AES) | Unwrap the AES-256 key with the private key and decrypt the file |
| 6 | SHA-256 hash and integrity check | Compute a file's SHA-256 hash and optionally compare it with an expected hash |
| 7 | Symmetric vs asymmetric comparison | View a side-by-side comparison of both encryption approaches |
| 8 | Key handling guide | View practical rules for managing passwords and keys safely |
| 9 | View activity log | Inspect recorded application events without sensitive data |
| 0 | Exit | Close the application |

## Project Structure

`keys/` and `output/` are git-ignored and created automatically at startup.

```text
FileEncryptionTool/
+-- README.md                 # Project overview and usage documentation
+-- .gitignore                # Git ignore rules for generated files and keys
+-- Evidence/                 # Lab screenshots and evidence
+-- Source/                   # Application working directory (run python main.py here)
    +-- main.py               # Entry point and main menu loop
    +-- ui.py                 # Rich console panels, prompts, and file browser
    +-- crypto_core.py        # AES-256-GCM, Scrypt, and hybrid RSA+AES file operations
    +-- hash_tools.py         # SHA-256 file hashing and integrity comparison
    +-- key_manager.py        # RSA-2048 key generation and PEM loading/saving
    +-- logger.py             # Activity logging without secrets
    +-- requirements.txt      # Python package dependencies
    +-- README.txt            # Quick setup and run instructions
    +-- tests/
    |   +-- test_crypto.py    # Automated pytest suite
    +-- sample_files/         # Dummy sample files for testing
    +-- keys/                 # Generated PEM keys (auto-created, git-ignored)
    +-- output/               # Encrypted/decrypted output files (auto-created, git-ignored)
```

## Encrypted File Formats

All encrypted files begin with a 6-byte common prefix: `MAGIC` = `"FET1"` (4 bytes), `VERSION` = `0x01` (1 byte), and `MODE` (1 byte: `0x01` for password mode, `0x02` for hybrid mode).

Password Mode (`MODE = 0x01`, minimum size 50 bytes, header `[0:22]` authenticated as AAD):

| Byte Offset | Length | Field |
| --- | --- | --- |
| `[0:4]` | 4 B | MAGIC (`FET1`) |
| `[4:5]` | 1 B | VERSION (`0x01`) |
| `[5:6]` | 1 B | MODE (`0x01`) |
| `[6:22]` | 16 B | Scrypt salt |
| `[22:34]` | 12 B | AES-GCM nonce |
| `[34:-16]` | variable | Ciphertext |
| `[-16:]` | 16 B | AES-GCM authentication tag |

Hybrid Mode (`MODE = 0x02`, minimum size 290 bytes, header `[0:262]` authenticated as AAD):

| Byte Offset | Length | Field |
| --- | --- | --- |
| `[0:4]` | 4 B | MAGIC (`FET1`) |
| `[4:5]` | 1 B | VERSION (`0x01`) |
| `[5:6]` | 1 B | MODE (`0x02`) |
| `[6:262]` | 256 B | RSA-OAEP wrapped AES-256 key |
| `[262:274]` | 12 B | AES-GCM nonce |
| `[274:-16]` | variable | Ciphertext |
| `[-16:]` | 16 B | AES-GCM authentication tag |

## Security Design

- AES-256-GCM streaming in 1 MiB chunks.
- Scrypt key derivation with `N=32768`, `r=8`, `p=1`, producing a 32-byte key.
- Fresh `os.urandom` salt or AES-256 key and 12-byte nonce generated for every encryption.
- RSA-2048 (`e=65537`) using OAEP padding with MGF1(SHA-256) and SHA-256.
- Private keys are stored as PKCS8 PEM encrypted with a passphrase; public keys use SubjectPublicKeyInfo PEM.
- Encryption and decryption write output to a ".part" temporary file and rename it only on success; for decryption this happens only after the GCM tag verifies, so unverified plaintext never remains on disk.
- Existing files are never overwritten.
- New passwords and passphrases require at least 8 characters.
- Activity logs record file names and exception class names only, never passwords, keys, or plaintext.

## Tests

Run the automated test suite from inside `Source/`:

```bash
python -m pytest -v
```

| Test ID | Test Name | Expected Result |
| --- | --- | --- |
| T-01 | Password encrypt | Succeeds and ciphertext output is unreadable |
| T-02 | Password decrypt | Succeeds and decrypted SHA-256 matches original |
| T-03 | Wrong password | Rejected with decryption error |
| T-04 | Tampered ciphertext | Flipped byte rejected on tag verification |
| T-05 | RSA key generation | Creates valid public and encrypted private PEM files |
| T-06 | Hybrid round trip | Hybrid encrypt and decrypt restore original file |
| T-07 | Wrong private key | Rejected when decrypting hybrid file |
| T-08 | Missing input file | Handled cleanly with friendly error |
| T-09 | Large file (~50 MB) | Encrypts and decrypts cleanly with progress reporting |
| T-10 | Non-deterministic ciphertext | Encrypting the same file twice yields different ciphertext |

Two additional negative tests verify that an invalid magic header and a mode mismatch are rejected.

## Key Handling Tips

- Use a long, unique password or passphrase.
- Never share your private key or its passphrase.
- Store keys separately from encrypted files.
- Keep an offline backup of your private key.
- A lost password or private key means the encrypted data cannot be recovered.
- Never hardcode keys or commit them to version control.
- Verify the SHA-256 hash after decryption to confirm file integrity.
- A new random salt and nonce are generated automatically on every encryption.

## Limitations

- In password mode, a wrong password and a tampered file produce the same error because AES-GCM cannot distinguish between them.
- Hybrid mode does not prove who encrypted the file because no digital signatures are used.
- A newly created private key file briefly has default permissions before being restricted to `0600` (best effort on Unix; has no effect on Windows).
- Python cannot guarantee that sensitive values are securely wiped from memory.
- This project is a university learning tool and has not been security audited.

## Disclaimer

Use dummy data only. This software is intended strictly for educational use in an authorised lab environment; do not use it to protect real secrets.