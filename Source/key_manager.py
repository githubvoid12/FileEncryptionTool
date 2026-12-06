"""RSA-2048 key pair generation, storage, loading, and listing."""

import os
import re
from pathlib import Path
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPrivateKey,
    RSAPublicKey,
)
from crypto_core import (
    generate_rsa_key_pair,
    MIN_PASSWORD_LENGTH,
    RSA_KEY_SIZE,
    InvalidInputError,
    OutputFileExistsError,
    FileAccessError,
    KeyFileError,
    WrongPassphraseError,
)

KEYS_DIR: Path = Path(__file__).resolve().parent / "keys"
PRIVATE_KEY_SUFFIX: str = "_private.pem"
PUBLIC_KEY_SUFFIX: str = "_public.pem"
DEFAULT_KEY_NAME: str = "demo"
_KEY_NAME_PATTERN: str = r"[A-Za-z0-9_-]{1,32}"


def generate_and_save_key_pair(
    passphrase: str,
    key_name: str = DEFAULT_KEY_NAME,
    keys_dir: Path = KEYS_DIR,
) -> tuple[Path, Path]:
    """Generate an RSA-2048 key pair and save both PEM files safely."""
    # Validate key name so filenames stay safe across all platforms.
    if (
        not isinstance(key_name, str)
        or re.fullmatch(_KEY_NAME_PATTERN, key_name) is None
    ):
        raise InvalidInputError(
            "Key name may use only letters, digits, underscore "
            "and hyphen (1-32 characters)."
        )

    # Require a minimum passphrase length to protect the private key.
    if len(passphrase) < MIN_PASSWORD_LENGTH:
        raise InvalidInputError(
            "Passphrase must be at least 8 characters."
        )

    # Build target file paths inside the chosen keys directory.
    private_path = keys_dir / (key_name + PRIVATE_KEY_SUFFIX)
    public_path = keys_dir / (key_name + PUBLIC_KEY_SUFFIX)

    # Refuse to overwrite existing key files before writing anything.
    try:
        private_exists = private_path.exists()
    except OSError as exc:
        raise FileAccessError(
            f"Cannot access file: {private_path.name}"
        ) from exc
    try:
        public_exists = public_path.exists()
    except OSError as exc:
        raise FileAccessError(
            f"Cannot access file: {public_path.name}"
        ) from exc

    if private_exists or public_exists:
        raise OutputFileExistsError(
            f"Key files already exist: {key_name}"
        )

    # Ensure the destination directory exists before saving keys.
    try:
        keys_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise FileAccessError(
            f"Cannot access file: {keys_dir.name}"
        ) from exc

    # Generate keys and clean up any partial files if saving fails.
    created_private = False
    created_public = False
    try:
        private_key, public_key = generate_rsa_key_pair()

        # Mark private file as ours unless another process created it.
        created_private = True
        try:
            save_private_key(private_key, private_path, passphrase)
        except OutputFileExistsError:
            created_private = False
            raise

        # Restrict private key file permissions where supported.
        try:
            os.chmod(private_path, 0o600)
        except OSError:
            pass

        # Mark public file as ours unless another process created it.
        created_public = True
        try:
            save_public_key(public_key, public_path)
        except OutputFileExistsError:
            created_public = False
            raise
    except Exception:
        if created_private:
            try:
                private_path.unlink(missing_ok=True)
            except OSError:
                pass
        if created_public:
            try:
                public_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    return (private_path, public_path)


def save_private_key(
    private_key: RSAPrivateKey,
    path: Path,
    passphrase: str,
) -> None:
    """Serialize and save an encrypted PEM private key without overwriting."""
    # Reject empty passphrases so private keys are never stored unprotected.
    if not passphrase:
        raise InvalidInputError("Passphrase cannot be empty.")

    # Encrypt the PKCS8 PEM private key with the user's passphrase.
    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            passphrase.encode("utf-8")
        ),
    )

    # Use exclusive creation mode to prevent overwriting an existing file.
    try:
        with path.open("xb") as file_handle:
            file_handle.write(pem_bytes)
    except FileExistsError as exc:
        raise OutputFileExistsError(
            f"Output file already exists: {path.name}"
        ) from exc
    except OSError as exc:
        raise FileAccessError(f"Cannot access file: {path.name}") from exc


def save_public_key(public_key: RSAPublicKey, path: Path) -> None:
    """Serialize and save a plain PEM public key without overwriting."""
    # Encode the public key in standard SubjectPublicKeyInfo PEM format.
    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Use exclusive creation mode to prevent overwriting an existing file.
    try:
        with path.open("xb") as file_handle:
            file_handle.write(pem_bytes)
    except FileExistsError as exc:
        raise OutputFileExistsError(
            f"Output file already exists: {path.name}"
        ) from exc
    except OSError as exc:
        raise FileAccessError(f"Cannot access file: {path.name}") from exc


def load_private_key(path: Path, passphrase: str) -> RSAPrivateKey:
    """Load and validate an encrypted RSA-2048 PEM private key."""
    # Read raw PEM bytes from disk and convert OS errors safely.
    try:
        data = path.read_bytes()
    except FileNotFoundError as exc:
        raise KeyFileError(f"Key file not found: {path.name}") from exc
    except OSError as exc:
        raise KeyFileError(f"Cannot read key file: {path.name}") from exc

    # Decrypt the PEM key and distinguish wrong passphrases from bad files.
    try:
        key = serialization.load_pem_private_key(
            data,
            password=passphrase.encode("utf-8"),
        )
    except ValueError as exc:
        try:
            serialization.load_pem_private_key(data, password=None)
        except TypeError as type_exc:
            raise WrongPassphraseError(
                "Wrong passphrase for this private key."
            ) from type_exc
        except (ValueError, UnsupportedAlgorithm) as inner_exc:
            raise KeyFileError(
                "Key file is damaged or not a valid private key: "
                f"{path.name}"
            ) from inner_exc
        raise KeyFileError(
            "Key file is damaged or not a valid private key: "
            f"{path.name}"
        ) from exc
    except (TypeError, UnsupportedAlgorithm) as exc:
        raise KeyFileError(
            "Key file is damaged or not a valid private key: "
            f"{path.name}"
        ) from exc

    # Enforce that the loaded key is an RSA-2048 private key.
    if not isinstance(key, RSAPrivateKey) or key.key_size != RSA_KEY_SIZE:
        raise KeyFileError("Key must be an RSA 2048-bit private key.")

    return key


def load_public_key(path: Path) -> RSAPublicKey:
    """Load and validate an RSA-2048 PEM public key."""
    # Read raw PEM bytes from disk and convert OS errors safely.
    try:
        data = path.read_bytes()
    except FileNotFoundError as exc:
        raise KeyFileError(f"Key file not found: {path.name}") from exc
    except OSError as exc:
        raise KeyFileError(f"Cannot read key file: {path.name}") from exc

    # Parse the PEM public key and report malformed or unsupported files.
    try:
        key = serialization.load_pem_public_key(data)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise KeyFileError(
            "Key file is damaged or not a valid public key: "
            f"{path.name}"
        ) from exc

    # Enforce that the loaded key is an RSA-2048 public key.
    if not isinstance(key, RSAPublicKey) or key.key_size != RSA_KEY_SIZE:
        raise KeyFileError("Key must be an RSA 2048-bit public key.")

    return key


def list_private_keys(keys_dir: Path = KEYS_DIR) -> list[Path]:
    """Return sorted private key file paths, or [] if unreadable."""
    # Return an empty list if the directory is missing or inaccessible.
    try:
        if not keys_dir.is_dir():
            return []
        matches = [
            entry
            for entry in keys_dir.iterdir()
            if entry.name.endswith(PRIVATE_KEY_SUFFIX) and entry.is_file()
        ]
    except OSError:
        return []

    return sorted(matches)


def list_public_keys(keys_dir: Path = KEYS_DIR) -> list[Path]:
    """Return sorted public key file paths, or [] if unreadable."""
    # Return an empty list if the directory is missing or inaccessible.
    try:
        if not keys_dir.is_dir():
            return []
        matches = [
            entry
            for entry in keys_dir.iterdir()
            if entry.name.endswith(PUBLIC_KEY_SUFFIX) and entry.is_file()
        ]
    except OSError:
        return []

    return sorted(matches)