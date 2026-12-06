"""Core cryptographic operations and exceptions for the Secure File Tool."""

import os
from collections.abc import Callable
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPrivateKey,
    RSAPublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# Type alias for reporting streaming progress as (bytes_done, bytes_total).
ProgressCallback = Callable[[int, int], None]

# File format and cryptographic algorithm constants.
MAGIC: bytes = b"FET1"
FORMAT_VERSION: int = 1
MODE_PASSWORD: int = 1
MODE_HYBRID: int = 2
HEADER_PREFIX_SIZE: int = 6
SALT_SIZE: int = 16
NONCE_SIZE: int = 12
TAG_SIZE: int = 16
AES_KEY_SIZE: int = 32
RSA_KEY_SIZE: int = 2048
RSA_WRAPPED_KEY_SIZE: int = 256
SCRYPT_N: int = 32768
SCRYPT_R: int = 8
SCRYPT_P: int = 1
CHUNK_SIZE: int = 1048576
MIN_PASSWORD_LENGTH: int = 8
ENCRYPTED_EXTENSION: str = ".enc"

# Internal constants for temporary output files and minimum valid sizes.
_PART_SUFFIX: str = ".part"
_MIN_FILE_SIZE_PASSWORD: int = (
    HEADER_PREFIX_SIZE + SALT_SIZE + NONCE_SIZE + TAG_SIZE
)
_MIN_FILE_SIZE_HYBRID: int = (
    HEADER_PREFIX_SIZE + RSA_WRAPPED_KEY_SIZE + NONCE_SIZE + TAG_SIZE
)


class FileEncryptionError(Exception):
    """Base exception for all Secure File Encryption Tool errors."""

    def __init__(self, message: str) -> None:
        """Store a user-friendly error message without sensitive data."""
        super().__init__(message)


class InvalidInputError(FileEncryptionError):
    """Raised when caller inputs fail validation checks."""


class InputFileMissingError(FileEncryptionError):
    """Raised when the requested input file does not exist."""


class OutputFileExistsError(FileEncryptionError):
    """Raised when the output file already exists to prevent overwriting."""


class FileAccessError(FileEncryptionError):
    """Raised when reading or writing a file fails due to OS permissions."""


class InvalidFileFormatError(FileEncryptionError):
    """Raised when an encrypted file has an invalid header or structure."""


class WrongPasswordOrTamperedError(FileEncryptionError):
    """Raised when password decryption fails authentication."""


class WrongKeyError(FileEncryptionError):
    """Raised when an RSA private key cannot unwrap the AES session key."""


class TamperedFileError(FileEncryptionError):
    """Raised when hybrid decryption fails GCM tag verification."""


class WrongPassphraseError(FileEncryptionError):
    """Raised when unlocking a protected private key fails."""


class KeyFileError(FileEncryptionError):
    """Raised when a PEM key file cannot be read, parsed, or saved."""


def _oaep_padding() -> padding.OAEP:
    """Return standard RSA-OAEP padding configured with SHA-256."""
    # OAEP with SHA-256 protects wrapped AES keys against padding oracle attacks.
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _prepare_output(input_path: Path, output_path: Path) -> Path:
    """Validate file paths and return the temporary .part output path."""
    # Ensure the input exists as a regular file before touching the disk.
    if not input_path.is_file():
        raise InputFileMissingError(f"File not found: {input_path.name}")

    # Prevent overwriting the source file by reading and writing the same path.
    if input_path.resolve() == output_path.resolve():
        raise InvalidInputError("Input and output must be different files.")

    # Refuse to overwrite an existing output file to avoid accidental data loss.
    if output_path.exists():
        raise OutputFileExistsError(
            f"Output file already exists: {output_path.name}"
        )

    # Create missing parent folders so writing the temp file succeeds.
    output_path.parent.mkdir(parents=True, exist_ok=True)
    return output_path.with_name(output_path.name + _PART_SUFFIX)


def _stream_encrypt(
    input_path: Path,
    part_path: Path,
    header: bytes,
    nonce: bytes,
    key: bytes,
    progress_callback: ProgressCallback | None,
) -> None:
    """Stream-encrypt input_path into part_path using AES-256-GCM."""
    # Read total size upfront so progress callbacks can show percentage done.
    total = input_path.stat().st_size

    # Initialize AES-GCM encryptor and bind the header as authenticated data.
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header)

    in_file = None
    out_file = None
    success = False
    try:
        in_file = input_path.open("rb")
        out_file = part_path.open("wb")

        # Write the authenticated header and random nonce before ciphertext.
        out_file.write(header)
        out_file.write(nonce)

        # Process the file in chunks so large files use constant memory.
        done = 0
        while True:
            chunk = in_file.read(CHUNK_SIZE)
            if not chunk:
                break
            encrypted_chunk = encryptor.update(chunk)
            if encrypted_chunk:
                out_file.write(encrypted_chunk)
            done += len(chunk)
            if progress_callback is not None:
                progress_callback(done, total)

        # Finalize encryption and append the 16-byte GCM authentication tag.
        final_chunk = encryptor.finalize()
        if final_chunk:
            out_file.write(final_chunk)
        out_file.write(encryptor.tag)

        # Emit final progress update (handles empty 0-byte files as (0, 0)).
        if progress_callback is not None:
            progress_callback(total, total)
        success = True
    finally:
        # Always close open handles before deleting failed partial output.
        if in_file is not None:
            in_file.close()
        if out_file is not None:
            out_file.close()
        if not success:
            part_path.unlink(missing_ok=True)


def _stream_decrypt(
    input_path: Path,
    part_path: Path,
    data_start: int,
    nonce: bytes,
    aad: bytes,
    key: bytes,
    progress_callback: ProgressCallback | None,
) -> None:
    """Stream-decrypt ciphertext into part_path and verify the GCM tag."""
    # Compute ciphertext bounds, leaving the final 16 bytes for the GCM tag.
    size = input_path.stat().st_size
    ciphertext_end = size - TAG_SIZE
    total = ciphertext_end - data_start

    in_file = None
    out_file = None
    success = False
    try:
        in_file = input_path.open("rb")

        # Read the authentication tag from the end of the encrypted file.
        in_file.seek(ciphertext_end)
        tag = in_file.read(TAG_SIZE)
        if len(tag) != TAG_SIZE:
            raise InvalidFileFormatError("The file is too small or damaged.")

        # Initialize AES-GCM decryptor and authenticate the header bytes.
        decryptor = Cipher(
            algorithms.AES(key), modes.GCM(nonce, tag)
        ).decryptor()
        decryptor.authenticate_additional_data(aad)

        # Stream only the ciphertext region, stopping before the trailing tag.
        in_file.seek(data_start)
        out_file = part_path.open("wb")
        remaining = total
        done = 0
        while remaining > 0:
            to_read = min(CHUNK_SIZE, remaining)
            chunk = in_file.read(to_read)
            if len(chunk) < to_read:
                raise InvalidFileFormatError(
                    "The file is too small or damaged."
                )
            plaintext_chunk = decryptor.update(chunk)
            if plaintext_chunk:
                out_file.write(plaintext_chunk)
            remaining -= len(chunk)
            done += len(chunk)
            if progress_callback is not None:
                progress_callback(done, total)

        # Verify the GCM tag; InvalidTag propagates so caller maps the error.
        final_chunk = decryptor.finalize()
        if final_chunk:
            out_file.write(final_chunk)

        # Emit final progress update (handles empty ciphertext as (0, 0)).
        if progress_callback is not None:
            progress_callback(total, total)
        success = True
    finally:
        # Close handles first (needed on Windows) and remove unverified output.
        if in_file is not None:
            in_file.close()
        if out_file is not None:
            out_file.close()
        if not success:
            part_path.unlink(missing_ok=True)


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a password and 16-byte salt via Scrypt."""
    # Reject empty passwords so key derivation never runs on blank input.
    if not password:
        raise InvalidInputError("Password cannot be empty.")

    # Enforce exact salt length so Scrypt always receives full entropy.
    if len(salt) != SALT_SIZE:
        raise InvalidInputError("Invalid salt length.")

    # Use Scrypt to resist brute-force and hardware cracking attacks.
    kdf = Scrypt(
        salt=salt,
        length=AES_KEY_SIZE,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    )
    return kdf.derive(password.encode("utf-8"))


def generate_rsa_key_pair() -> tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate a new 2048-bit RSA private and public key pair."""
    # Use public exponent 65537 and 2048 bits for secure hybrid key wrapping.
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=RSA_KEY_SIZE,
    )
    return (private_key, private_key.public_key())


def encrypt_file_password(
    input_path: Path,
    output_path: Path,
    password: str,
    progress_callback: ProgressCallback | None = None,
) -> Path:
    """Encrypt a file using a password-derived AES-256-GCM key."""
    part_path: Path | None = None
    try:
        # Validate paths and prepare a temporary file for atomic output.
        part_path = _prepare_output(input_path, output_path)

        # Enforce minimum password strength before generating key material.
        if len(password) < MIN_PASSWORD_LENGTH:
            raise InvalidInputError(
                "Password must be at least 8 characters."
            )

        # Generate fresh random salt and nonce for every single encryption.
        salt = os.urandom(SALT_SIZE)
        nonce = os.urandom(NONCE_SIZE)
        key = derive_key(password, salt)

        # Build the 22-byte authenticated header for password mode.
        header = (
            MAGIC
            + bytes([FORMAT_VERSION])
            + bytes([MODE_PASSWORD])
            + salt
        )

        # Encrypt to the .part file, then atomically rename on success.
        _stream_encrypt(
            input_path, part_path, header, nonce, key, progress_callback
        )
        part_path.replace(output_path)
        return output_path
    except FileEncryptionError:
        raise
    except FileNotFoundError:
        raise InputFileMissingError(f"File not found: {input_path.name}")
    except OSError as exc:
        if part_path is not None:
            part_path.unlink(missing_ok=True)
        name = Path(str(exc.filename)).name if exc.filename else input_path.name
        raise FileAccessError(f"Cannot access file: {name}")


def decrypt_file_password(
    input_path: Path,
    output_path: Path,
    password: str,
    progress_callback: ProgressCallback | None = None,
) -> Path:
    """Decrypt a password-mode encrypted file and verify its integrity."""
    part_path: Path | None = None
    try:
        # Validate paths and prepare a temporary file for atomic output.
        part_path = _prepare_output(input_path, output_path)
        size = input_path.stat().st_size

        # Reject files too small to contain the 6-byte common prefix.
        if size < HEADER_PREFIX_SIZE:
            raise InvalidFileFormatError(
                "This is not a valid FET encrypted file."
            )

        with input_path.open("rb") as in_file:
            prefix = in_file.read(HEADER_PREFIX_SIZE)
            if len(prefix) < HEADER_PREFIX_SIZE:
                raise InvalidFileFormatError(
                    "This is not a valid FET encrypted file."
                )

            # Validate magic bytes, format version, and encryption mode first.
            if prefix[:4] != MAGIC:
                raise InvalidFileFormatError(
                    "This is not a valid FET encrypted file."
                )
            if prefix[4] != FORMAT_VERSION:
                raise InvalidFileFormatError("Unsupported file version.")
            if prefix[5] == MODE_HYBRID:
                raise InvalidFileFormatError(
                    "This file was encrypted in hybrid mode. "
                    "Use the hybrid decrypt option."
                )
            if prefix[5] != MODE_PASSWORD:
                raise InvalidFileFormatError(
                    "This is not a valid FET encrypted file."
                )

            # Ensure the file can hold salt, nonce, and authentication tag.
            if size < _MIN_FILE_SIZE_PASSWORD:
                raise InvalidFileFormatError(
                    "The file is too small or damaged."
                )

            salt = in_file.read(SALT_SIZE)
            nonce = in_file.read(NONCE_SIZE)
            if len(salt) != SALT_SIZE or len(nonce) != NONCE_SIZE:
                raise InvalidFileFormatError(
                    "The file is too small or damaged."
                )

        # Derive the AES key only after confirming the file header is valid.
        aad = prefix + salt
        key = derive_key(password, salt)

        # Decrypt and verify GCM tag; InvalidTag means wrong password/tampered.
        try:
            _stream_decrypt(
                input_path, part_path, 34, nonce, aad, key, progress_callback
            )
        except InvalidTag:
            raise WrongPasswordOrTamperedError(
                "Wrong password, or the file has been modified."
            )

        # Promote verified plaintext to the final output path.
        part_path.replace(output_path)
        return output_path
    except FileEncryptionError:
        raise
    except FileNotFoundError:
        raise InputFileMissingError(f"File not found: {input_path.name}")
    except OSError as exc:
        if part_path is not None:
            part_path.unlink(missing_ok=True)
        name = Path(str(exc.filename)).name if exc.filename else input_path.name
        raise FileAccessError(f"Cannot access file: {name}")


def encrypt_file_hybrid(
    input_path: Path,
    output_path: Path,
    public_key: RSAPublicKey,
    progress_callback: ProgressCallback | None = None,
) -> Path:
    """Encrypt a file with a random AES key wrapped by an RSA public key."""
    part_path: Path | None = None
    try:
        # Validate paths and prepare a temporary file for atomic output.
        part_path = _prepare_output(input_path, output_path)

        # Require a 2048-bit RSA key so the wrapped key is always 256 bytes.
        if public_key.key_size != RSA_KEY_SIZE:
            raise InvalidInputError("RSA public key must be 2048 bits.")

        # Generate a fresh AES key and nonce for this file encryption.
        aes_key = os.urandom(AES_KEY_SIZE)
        nonce = os.urandom(NONCE_SIZE)

        # Wrap the random AES session key with the recipient's RSA public key.
        try:
            wrapped = public_key.encrypt(aes_key, _oaep_padding())
        except ValueError:
            raise InvalidInputError("RSA public key must be 2048 bits.")

        # Build the 262-byte authenticated header for hybrid mode.
        header = (
            MAGIC
            + bytes([FORMAT_VERSION])
            + bytes([MODE_HYBRID])
            + wrapped
        )

        # Encrypt to the .part file, then atomically rename on success.
        _stream_encrypt(
            input_path, part_path, header, nonce, aes_key, progress_callback
        )
        part_path.replace(output_path)
        return output_path
    except FileEncryptionError:
        raise
    except FileNotFoundError:
        raise InputFileMissingError(f"File not found: {input_path.name}")
    except OSError as exc:
        if part_path is not None:
            part_path.unlink(missing_ok=True)
        name = Path(str(exc.filename)).name if exc.filename else input_path.name
        raise FileAccessError(f"Cannot access file: {name}")


def decrypt_file_hybrid(
    input_path: Path,
    output_path: Path,
    private_key: RSAPrivateKey,
    progress_callback: ProgressCallback | None = None,
) -> Path:
    """Decrypt a hybrid-mode encrypted file using an RSA private key."""
    part_path: Path | None = None
    try:
        # Validate paths and prepare a temporary file for atomic output.
        part_path = _prepare_output(input_path, output_path)
        size = input_path.stat().st_size

        # Reject files too small to contain the 6-byte common prefix.
        if size < HEADER_PREFIX_SIZE:
            raise InvalidFileFormatError(
                "This is not a valid FET encrypted file."
            )

        with input_path.open("rb") as in_file:
            prefix = in_file.read(HEADER_PREFIX_SIZE)
            if len(prefix) < HEADER_PREFIX_SIZE:
                raise InvalidFileFormatError(
                    "This is not a valid FET encrypted file."
                )

            # Validate magic bytes, format version, and encryption mode first.
            if prefix[:4] != MAGIC:
                raise InvalidFileFormatError(
                    "This is not a valid FET encrypted file."
                )
            if prefix[4] != FORMAT_VERSION:
                raise InvalidFileFormatError("Unsupported file version.")
            if prefix[5] == MODE_PASSWORD:
                raise InvalidFileFormatError(
                    "This file was encrypted in password mode. "
                    "Use the password decrypt option."
                )
            if prefix[5] != MODE_HYBRID:
                raise InvalidFileFormatError(
                    "This is not a valid FET encrypted file."
                )

            # Ensure the file can hold wrapped key, nonce, and GCM tag.
            if size < _MIN_FILE_SIZE_HYBRID:
                raise InvalidFileFormatError(
                    "The file is too small or damaged."
                )

            wrapped = in_file.read(RSA_WRAPPED_KEY_SIZE)
            nonce = in_file.read(NONCE_SIZE)
            if (
                len(wrapped) != RSA_WRAPPED_KEY_SIZE
                or len(nonce) != NONCE_SIZE
            ):
                raise InvalidFileFormatError(
                    "The file is too small or damaged."
                )

        # Unwrap the AES session key using the caller's RSA private key.
        aad = prefix + wrapped
        try:
            aes_key = private_key.decrypt(wrapped, _oaep_padding())
        except ValueError:
            raise WrongKeyError("This private key cannot decrypt this file.")

        # Verify unwrapped key size matches AES-256 before decrypting data.
        if len(aes_key) != AES_KEY_SIZE:
            raise WrongKeyError("This private key cannot decrypt this file.")

        # Since key unwrap succeeded, InvalidTag indicates file tampering.
        try:
            _stream_decrypt(
                input_path,
                part_path,
                274,
                nonce,
                aad,
                aes_key,
                progress_callback,
            )
        except InvalidTag:
            raise TamperedFileError(
                "The file has been modified or is corrupted. "
                "Do not trust its contents."
            )

        # Promote verified plaintext to the final output path.
        part_path.replace(output_path)
        return output_path
    except FileEncryptionError:
        raise
    except FileNotFoundError:
        raise InputFileMissingError(f"File not found: {input_path.name}")
    except OSError as exc:
        if part_path is not None:
            part_path.unlink(missing_ok=True)
        name = Path(str(exc.filename)).name if exc.filename else input_path.name
        raise FileAccessError(f"Cannot access file: {name}")