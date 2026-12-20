# Secure File Vault

A command-line file encryption utility written in Python. It uses AES-256-GCM for authenticated encryption and Argon2id for password-based key derivation.

## Features

- **AES-256-GCM** authenticated encryption.
- **Argon2id** for deriving encryption keys from passwords.
- Random 16-byte salt for each encryption operation.
- Random 12-byte nonce for each encryption operation.
- Authentication tag verification to detect corrupted or modified data.
- Custom encrypted container format (`SVLT`).
- Container version validation.
- Protection against accidental file overwriting.
- Temporary-file-based atomic file publication.
- Automatic cleanup of temporary files.
- Password input without displaying it in the terminal.

## Requirements

- Python 3
- `cryptography` library

## Installation

Clone the repository:

```bash
git clone https://github.com/hahahalk/secure-file-vault.git
cd secure-file-vault
```

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install the dependency:

```bash
pip install cryptography
```

## Usage

### Encrypt a file

```bash
python vault.py encrypt secret.txt
```

The encrypted file will be saved as:

```text
secret.txt.vault
```

### Decrypt a file

```bash
python vault.py decrypt secret.txt.vault
```

The original filename will be restored:

```text
secret.txt
```

The application prompts for a password during both operations.

## Container Format

The encrypted file uses the following binary structure:

| Field | Size |
|---|---:|
| Magic identifier (`SVLT`) | 4 bytes |
| Version | 1 byte |
| Salt | 16 bytes |
| Nonce | 12 bytes |
| Ciphertext + authentication tag | Variable |

The AES-GCM authentication tag is 16 bytes.

## Cryptographic Parameters

| Parameter | Value |
|---|---|
| Encryption algorithm | AES-256-GCM |
| Key length | 32 bytes |
| Key derivation function | Argon2id |
| Salt length | 16 bytes |
| Nonce length | 12 bytes |
| Argon2id iterations | 3 |
| Argon2id parallelism | 4 lanes |
| Argon2id memory cost | 65536 KiB |

## Security Notes

- Passwords are not stored in the encrypted container.
- Salt and nonce are stored in the container and are not secret.
- AES-GCM provides confidentiality and integrity protection.
- Incorrect passwords and modified ciphertext cause authentication failure.
- Existing output files are not overwritten.
- Temporary files are used before publishing the final output file.

## Limitations

- The application currently reads the entire input file into memory.
- The project is educational and has not undergone an independent security audit.
- Atomic publication uses filesystem hard links, which may not be supported by every filesystem or environment.
- Cryptographic parameters have not been independently benchmarked or tuned for every target system.

## Disclaimer

This project was developed for educational purposes and practical cybersecurity learning. It is not intended to replace professionally audited encryption software.

## Author

**hahahalk**

GitHub: https://github.com/hahahalk
