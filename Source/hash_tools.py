"""SHA-256 hashing and integrity verification utilities."""

import hashlib
import hmac
from pathlib import Path
import re

from crypto_core import (
    ProgressCallback,
    CHUNK_SIZE,
    InputFileMissingError,
    FileAccessError,
    InvalidInputError,
)


def sha256_file(
    file_path: Path, progress_callback: ProgressCallback | None = None
) -> str:
    """Compute the lowercase SHA-256 hex digest of a file."""
    try:
        # Verify the path points to an existing regular file before reading.
        if not file_path.exists() or not file_path.is_file():
            raise InputFileMissingError(
                f"File not found: {file_path.name}"
            )

        # Read total size for progress reporting when a callback is provided.
        total_bytes = (
            file_path.stat().st_size if progress_callback is not None else 0
        )
        hasher = hashlib.sha256()
        bytes_done = 0

        # Stream the file in fixed chunks so large files use little memory.
        with file_path.open("rb") as handle:
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
                bytes_done += len(chunk)
                if progress_callback is not None:
                    progress_callback(bytes_done, total_bytes)

        # Report (0, 0) once for empty files since the loop reads no chunks.
        if progress_callback is not None and total_bytes == 0:
            progress_callback(0, 0)

        return hasher.hexdigest().lower()
    except (FileNotFoundError, IsADirectoryError) as exc:
        raise InputFileMissingError(
            f"File not found: {file_path.name}"
        ) from exc
    except OSError as exc:
        raise FileAccessError(
            f"Cannot read file: {file_path.name}"
        ) from exc


def verify_hash(file_path: Path, expected_hash: str) -> bool:
    """Verify that a file's SHA-256 digest matches an expected hex hash."""
    # Normalize whitespace and case before validating the hex format.
    cleaned = expected_hash.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", cleaned):
        raise InvalidInputError(
            "Hash must be 64 hexadecimal characters (SHA-256)."
        )

    # Hash the target file and compare digests in constant time.
    actual_hash = sha256_file(file_path)
    return hmac.compare_digest(actual_hash, cleaned)