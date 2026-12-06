import os
import sys
from pathlib import Path

import pytest

SOURCE_DIR = Path(__file__).resolve().parent.parent
if str(SOURCE_DIR) not in sys.path:
    sys.path.insert(0, str(SOURCE_DIR))

import crypto_core  # noqa: E402
import hash_tools  # noqa: E402
import key_manager  # noqa: E402

_PASSWORD = "Dummy#Pass1"
_WRONG_PASSWORD = "WrongPass99"
_PASSPHRASE = "Dummy#Phrase1"
_PLAINTEXT = b"Dummy file content for testing. Nothing real here.\n" * 20


@pytest.fixture(scope="module")
def rsa_pairs() -> tuple[tuple, tuple]:
    """Create two RSA key pairs once for module tests."""
    # Generate two distinct pairs to test both matching and wrong keys.
    return (
        crypto_core.generate_rsa_key_pair(),
        crypto_core.generate_rsa_key_pair(),
    )


@pytest.fixture
def plain_file(tmp_path: Path) -> Path:
    """Create a temporary plaintext file for each test."""
    # Write dummy bytes to an isolated temp file so tests stay clean.
    file_path = tmp_path / "plain.txt"
    file_path.write_bytes(_PLAINTEXT)
    return file_path


def test_t01_encrypt_ok(plain_file: Path, tmp_path: Path) -> None:
    """T-01: Encrypting with password produces unreadable output."""
    # Encrypt the sample file into the temporary folder.
    enc_path = tmp_path / "t01.enc"
    crypto_core.encrypt_file_password(plain_file, enc_path, _PASSWORD)

    # Verify the output exists, carries the magic header, and hides text.
    assert enc_path.exists()
    data = enc_path.read_bytes()
    assert data.startswith(crypto_core.MAGIC)
    assert b"Dummy file content" not in data


def test_t02_decrypt_ok_hash_match(
    plain_file: Path,
    tmp_path: Path,
) -> None:
    """T-02: Decrypting restores original bytes and SHA-256 hash."""
    # Encrypt and then decrypt the file with the same password.
    enc_path = tmp_path / "t02.enc"
    dec_path = tmp_path / "t02.txt"
    crypto_core.encrypt_file_password(plain_file, enc_path, _PASSWORD)
    crypto_core.decrypt_file_password(enc_path, dec_path, _PASSWORD)

    # Confirm both the SHA-256 digest and raw bytes match the original.
    assert (
        hash_tools.sha256_file(plain_file)
        == hash_tools.sha256_file(dec_path)
    )
    assert dec_path.read_bytes() == plain_file.read_bytes()


def test_t03_wrong_password_rejected(
    plain_file: Path,
    tmp_path: Path,
) -> None:
    """T-03: Wrong password raises error and leaves no partial file."""
    # Encrypt with the real password before attempting wrong decryption.
    enc_path = tmp_path / "t03.enc"
    dec_path = tmp_path / "t03.txt"
    part_path = dec_path.with_name(dec_path.name + ".part")
    crypto_core.encrypt_file_password(plain_file, enc_path, _PASSWORD)

    # Expect authentication failure when decrypting with wrong password.
    with pytest.raises(crypto_core.WrongPasswordOrTamperedError):
        crypto_core.decrypt_file_password(
            enc_path,
            dec_path,
            _WRONG_PASSWORD,
        )

    # Ensure no plaintext or temporary .part file remains on disk.
    assert not dec_path.exists()
    assert not part_path.exists()


def test_t04_flipped_byte_rejected(
    plain_file: Path,
    tmp_path: Path,
) -> None:
    """T-04: Flipping a ciphertext byte fails authentication cleanly."""
    # Encrypt the file and flip one bit inside the ciphertext region.
    enc_path = tmp_path / "t04.enc"
    tampered_path = tmp_path / "t04_tampered.enc"
    dec_path = tmp_path / "t04.txt"
    part_path = dec_path.with_name(dec_path.name + ".part")
    crypto_core.encrypt_file_password(plain_file, enc_path, _PASSWORD)

    tampered = bytearray(enc_path.read_bytes())
    tampered[40] ^= 0x01
    tampered_path.write_bytes(bytes(tampered))

    # Confirm GCM tag verification rejects the modified ciphertext.
    with pytest.raises(crypto_core.WrongPasswordOrTamperedError):
        crypto_core.decrypt_file_password(
            tampered_path,
            dec_path,
            _PASSWORD,
        )

    # Ensure failed decryption deletes output and .part artifacts.
    assert not dec_path.exists()
    assert not part_path.exists()


def test_t05_rsa_keygen_two_pem_files(tmp_path: Path) -> None:
    """T-05: RSA key generation saves and reloads encrypted PEM files."""
    # Generate an RSA key pair inside the temporary folder.
    priv_path, pub_path = key_manager.generate_and_save_key_pair(
        _PASSPHRASE,
        "unit",
        tmp_path,
    )

    # Check filenames and PEM headers so private keys stay encrypted.
    assert priv_path.exists()
    assert pub_path.exists()
    assert priv_path.name.endswith("_private.pem")
    assert pub_path.name.endswith("_public.pem")
    assert b"ENCRYPTED PRIVATE KEY" in priv_path.read_bytes()
    assert b"BEGIN PUBLIC KEY" in pub_path.read_bytes()

    # Verify both saved PEM files load back without errors.
    loaded_priv = key_manager.load_private_key(priv_path, _PASSPHRASE)
    loaded_pub = key_manager.load_public_key(pub_path)
    assert loaded_priv is not None
    assert loaded_pub is not None


def test_t06_hybrid_round_trip(
    plain_file: Path,
    tmp_path: Path,
    rsa_pairs: tuple[tuple, tuple],
) -> None:
    """T-06: Hybrid encryption and decryption recover original bytes."""
    # Encrypt with pair 0 public key and decrypt with matching private key.
    enc_path = tmp_path / "t06.enc"
    dec_path = tmp_path / "t06.txt"
    priv_key, pub_key = rsa_pairs[0]
    crypto_core.encrypt_file_hybrid(plain_file, enc_path, pub_key)
    crypto_core.decrypt_file_hybrid(enc_path, dec_path, priv_key)

    # Confirm the recovered file is identical to the original plaintext.
    assert dec_path.read_bytes() == plain_file.read_bytes()


def test_t07_wrong_private_key_rejected(
    plain_file: Path,
    tmp_path: Path,
    rsa_pairs: tuple[tuple, tuple],
) -> None:
    """T-07: Decrypting hybrid file with wrong private key raises error."""
    # Encrypt with pair 0 public key, then try pair 1 private key.
    enc_path = tmp_path / "t07.enc"
    dec_path = tmp_path / "t07.txt"
    pub_key = rsa_pairs[0][1]
    wrong_priv_key = rsa_pairs[1][0]
    crypto_core.encrypt_file_hybrid(plain_file, enc_path, pub_key)

    # Confirm RSA-OAEP unwrapping rejects the mismatched private key.
    with pytest.raises(crypto_core.WrongKeyError):
        crypto_core.decrypt_file_hybrid(enc_path, dec_path, wrong_priv_key)

    # Ensure no decrypted output file was created on failure.
    assert not dec_path.exists()


def test_t08_missing_file_handled(tmp_path: Path) -> None:
    """T-08: Missing input file raises InputFileMissingError."""
    # Point to a non-existent path inside the temporary directory.
    missing_path = tmp_path / "missing.txt"
    out_path = tmp_path / "t08.enc"

    # Both encryption and hashing must raise InputFileMissingError.
    with pytest.raises(crypto_core.InputFileMissingError):
        crypto_core.encrypt_file_password(
            missing_path,
            out_path,
            _PASSWORD,
        )
    with pytest.raises(crypto_core.InputFileMissingError):
        hash_tools.sha256_file(missing_path)


def test_t09_large_file_with_progress(tmp_path: Path) -> None:
    """T-09: Large 50 MiB file reports progress and matches hash."""
    # Build a 50 MiB random file in 1 MiB chunks to test streaming.
    large_path = tmp_path / "large.bin"
    enc_path = tmp_path / "large.enc"
    dec_path = tmp_path / "large.dec"
    with large_path.open("wb") as handle:
        for _ in range(50):
            handle.write(os.urandom(crypto_core.CHUNK_SIZE))

    # Encrypt while recording progress updates to verify chunk reporting.
    calls: list[tuple[int, int]] = []
    crypto_core.encrypt_file_password(
        large_path,
        enc_path,
        _PASSWORD,
        progress_callback=lambda done, total: calls.append((done, total)),
    )

    # Verify multiple updates occurred and ended with done == total.
    assert len(calls) > 1
    assert calls[-1][0] == calls[-1][1]

    # Decrypt the large file and confirm hashes match end to end.
    crypto_core.decrypt_file_password(enc_path, dec_path, _PASSWORD)
    assert (
        hash_tools.sha256_file(large_path)
        == hash_tools.sha256_file(dec_path)
    )


def test_t10_same_file_twice_different_ciphertext(
    plain_file: Path,
    tmp_path: Path,
) -> None:
    """T-10: Encrypting the same file twice yields distinct outputs."""
    # Encrypt the same input twice using identical password parameters.
    enc_one = tmp_path / "t10_a.enc"
    enc_two = tmp_path / "t10_b.enc"
    crypto_core.encrypt_file_password(plain_file, enc_one, _PASSWORD)
    crypto_core.encrypt_file_password(plain_file, enc_two, _PASSWORD)

    # Verify random salt and nonce produce completely different files.
    bytes_one = enc_one.read_bytes()
    bytes_two = enc_two.read_bytes()
    assert bytes_one != bytes_two
    assert bytes_one[6:22] != bytes_two[6:22]


def test_bad_magic_rejected(tmp_path: Path) -> None:
    """Extra test: File without valid magic header is rejected."""
    # Write arbitrary bytes without the required magic prefix.
    bad_path = tmp_path / "bad_magic.enc"
    dec_path = tmp_path / "bad_magic.txt"
    bad_path.write_bytes(b"X" * 100)

    # Confirm the parser rejects files lacking the expected header.
    with pytest.raises(crypto_core.InvalidFileFormatError):
        crypto_core.decrypt_file_password(bad_path, dec_path, _PASSWORD)


def test_mode_mismatch_rejected(
    plain_file: Path,
    tmp_path: Path,
    rsa_pairs: tuple[tuple, tuple],
) -> None:
    """Extra test: Decrypting with the wrong mode raises format error."""
    # Create one hybrid-encrypted file and one password-encrypted file.
    hybrid_enc = tmp_path / "hybrid.enc"
    pass_enc = tmp_path / "pass.enc"
    priv_key, pub_key = rsa_pairs[0]
    crypto_core.encrypt_file_hybrid(plain_file, hybrid_enc, pub_key)
    crypto_core.encrypt_file_password(plain_file, pass_enc, _PASSWORD)

    # Passing either file to the opposite mode decoder must fail.
    with pytest.raises(crypto_core.InvalidFileFormatError):
        crypto_core.decrypt_file_password(
            hybrid_enc,
            tmp_path / "out_a.txt",
            _PASSWORD,
        )
    with pytest.raises(crypto_core.InvalidFileFormatError):
        crypto_core.decrypt_file_hybrid(
            pass_enc,
            tmp_path / "out_b.txt",
            priv_key,
        )