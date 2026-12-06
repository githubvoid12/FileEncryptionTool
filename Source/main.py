"""Entry point and menu controller for the Secure File Encryption Tool."""

from pathlib import Path

import crypto_core
import hash_tools
import key_manager
import logger
import ui

OUTPUT_DIR: Path = Path(__file__).resolve().parent / "output"
SAMPLE_DIR: Path = Path(__file__).resolve().parent / "sample_files"


def ensure_directories() -> None:
    """Create the required working folders if they do not exist."""
    # Ensure key, output, and sample folders exist before any file work.
    for folder in (key_manager.KEYS_DIR, OUTPUT_DIR, SAMPLE_DIR):
        folder.mkdir(parents=True, exist_ok=True)


def unique_path(path: Path) -> Path:
    """Return a path that does not overwrite an existing file."""
    # Keep the original path when it is already unused.
    if not path.exists():
        return path

    # Append a numeric suffix until an unused filename is found.
    counter = 1
    while True:
        candidate = path.with_name(f"{path.stem}_{counter}{path.suffix}")
        if not candidate.exists():
            return candidate
        counter += 1


def default_encrypted_path(input_path: Path) -> Path:
    """Build a unique output path in output/ with the .enc extension."""
    # Save encrypted files in output/ without overwriting prior files.
    target = OUTPUT_DIR / (
        input_path.name + crypto_core.ENCRYPTED_EXTENSION
    )
    return unique_path(target)


def default_decrypted_path(input_path: Path) -> Path:
    """Build a unique output path in output/ for a decrypted file."""
    # Strip the .enc suffix when present, or add .dec otherwise.
    name = input_path.name
    if name.lower().endswith(".enc") and len(name) > 4:
        base_name = name[:-4]
    else:
        base_name = name + ".dec"

    # Guarantee the chosen destination does not overwrite an existing file.
    return unique_path(OUTPUT_DIR / base_name)


def handle_encrypt_password() -> None:
    """Run the password-based file encryption workflow."""
    ui.clear_screen()
    ui.show_section_title("Encrypt file (password)")

    # Ask the user to pick the source file, cancelling cleanly if aborted.
    path = ui.prompt_browse_file("Choose the file to encrypt:", SAMPLE_DIR)
    if path is None:
        return

    # Prompt for a confirmed password so typos do not lock out the file.
    password = ui.prompt_password("Password", confirm=True)
    if password is None:
        return

    try:
        # Derive a unique output path and encrypt with progress feedback.
        output = default_encrypted_path(path)
        with ui.progress_bar("Encrypting") as callback:
            crypto_core.encrypt_file_password(
                path,
                output,
                password,
                callback,
            )
        ui.show_success(
            "Encryption complete",
            f"Saved: {output.name} (folder: output). "
            "Keep your password safe; it cannot be recovered.",
        )
        logger.log_event(
            logger.ACTION_ENCRYPT_PASSWORD,
            logger.STATUS_OK,
            f"{path.name} -> {output.name}",
        )
    except crypto_core.FileEncryptionError as exc:
        # Show a friendly error panel and log only non-sensitive metadata.
        ui.show_error_for_exception(exc)
        logger.log_event(
            logger.ACTION_ENCRYPT_PASSWORD,
            logger.STATUS_FAIL,
            f"{path.name}: {type(exc).__name__}",
        )

    ui.pause()


def handle_decrypt_password() -> None:
    """Run the password-based file decryption workflow."""
    ui.clear_screen()
    ui.show_section_title("Decrypt file (password)")

    # Ask the user to select an encrypted file from the output folder.
    path = ui.prompt_browse_file(
        "Choose the .enc file to decrypt:",
        OUTPUT_DIR,
    )
    if path is None:
        return

    # Ask for the decryption password without confirmation.
    password = ui.prompt_password("Password")
    if password is None:
        return

    try:
        # Decrypt into a unique output file and show its SHA-256 digest.
        output = default_decrypted_path(path)
        with ui.progress_bar("Decrypting") as callback:
            crypto_core.decrypt_file_password(
                path,
                output,
                password,
                callback,
            )
        ui.show_success(
            "Decryption complete",
            f"Saved: {output.name} (folder: output)",
        )
        digest = hash_tools.sha256_file(output)
        ui.show_hash_result(output, digest)
        logger.log_event(
            logger.ACTION_DECRYPT_PASSWORD,
            logger.STATUS_OK,
            f"{path.name} -> {output.name}",
        )
    except crypto_core.FileEncryptionError as exc:
        # Show a friendly error panel and log the failure without secrets.
        ui.show_error_for_exception(exc)
        logger.log_event(
            logger.ACTION_DECRYPT_PASSWORD,
            logger.STATUS_FAIL,
            f"{path.name}: {type(exc).__name__}",
        )

    ui.pause()


def handle_generate_keys() -> None:
    """Generate and save a passphrase-protected RSA-2048 key pair."""
    ui.clear_screen()
    ui.show_section_title("Generate RSA key pair")

    # Ask for a key label; blank or cancelled input aborts the action.
    name = ui.prompt_text(
        "Key name (letters, digits, _ or -):",
        key_manager.DEFAULT_KEY_NAME,
    )
    if not name:
        return

    # Require a confirmed passphrase to protect the private key PEM file.
    passphrase = ui.prompt_password("Key passphrase", confirm=True)
    if passphrase is None:
        return

    try:
        # Inform the user because 2048-bit RSA generation takes a moment.
        ui.show_hint("Generating a 2048-bit RSA key pair, please wait...")
        private_path, public_path = key_manager.generate_and_save_key_pair(
            passphrase,
            name,
        )
        ui.show_success(
            "Keys created",
            f"Private (passphrase protected): {private_path.name}\n"
            f"Public (safe to share): {public_path.name}\n"
            "Folder: keys",
        )
        logger.log_event(
            logger.ACTION_KEYGEN,
            logger.STATUS_OK,
            f"{private_path.name}, {public_path.name}",
        )
    except crypto_core.FileEncryptionError as exc:
        # Display the error clearly and record only the exception class.
        ui.show_error_for_exception(exc)
        logger.log_event(
            logger.ACTION_KEYGEN,
            logger.STATUS_FAIL,
            type(exc).__name__,
        )

    ui.pause()


def handle_encrypt_hybrid() -> None:
    """Encrypt a file using hybrid RSA-2048 and AES-256-GCM."""
    ui.clear_screen()
    ui.show_section_title("Hybrid encrypt (RSA + AES)")

    # Let the user choose the plaintext file to protect.
    path = ui.prompt_browse_file("Choose the file to encrypt:", SAMPLE_DIR)
    if path is None:
        return

    try:
        # List and select a recipient public key to wrap the session key.
        key_path = ui.prompt_choose_key(
            "Choose the PUBLIC key:",
            key_manager.list_public_keys(),
        )
        if key_path is None:
            return

        # Load the public key and encrypt the file to a unique output path.
        public_key = key_manager.load_public_key(key_path)
        output = default_encrypted_path(path)
        with ui.progress_bar("Encrypting (hybrid)") as callback:
            crypto_core.encrypt_file_hybrid(
                path,
                output,
                public_key,
                callback,
            )
        ui.show_success(
            "Hybrid encryption complete",
            f"Saved: {output.name} (folder: output). "
            "Only the matching private key can decrypt it.",
        )
        logger.log_event(
            logger.ACTION_ENCRYPT_HYBRID,
            logger.STATUS_OK,
            f"{path.name} -> {output.name}, key {key_path.name}",
        )
    except crypto_core.FileEncryptionError as exc:
        # Report errors safely and record the failing input filename.
        ui.show_error_for_exception(exc)
        logger.log_event(
            logger.ACTION_ENCRYPT_HYBRID,
            logger.STATUS_FAIL,
            f"{path.name}: {type(exc).__name__}",
        )

    ui.pause()


def handle_decrypt_hybrid() -> None:
    """Decrypt a hybrid-encrypted file using an RSA private key."""
    ui.clear_screen()
    ui.show_section_title("Hybrid decrypt (RSA + AES)")

    # Let the user pick the encrypted file from the output folder.
    path = ui.prompt_browse_file(
        "Choose the .enc file to decrypt:",
        OUTPUT_DIR,
    )
    if path is None:
        return

    try:
        # Choose the matching private key from the keys directory.
        key_path = ui.prompt_choose_key(
            "Choose the PRIVATE key:",
            key_manager.list_private_keys(),
        )
        if key_path is None:
            return

        # Prompt for the passphrase needed to unlock the private key.
        passphrase = ui.prompt_password("Key passphrase")
        if passphrase is None:
            return

        # Unlock the private key, decrypt the file, and show its SHA-256.
        private_key = key_manager.load_private_key(key_path, passphrase)
        output = default_decrypted_path(path)
        with ui.progress_bar("Decrypting (hybrid)") as callback:
            crypto_core.decrypt_file_hybrid(
                path,
                output,
                private_key,
                callback,
            )
        ui.show_success(
            "Hybrid decryption complete",
            f"Saved: {output.name} (folder: output)",
        )
        digest = hash_tools.sha256_file(output)
        ui.show_hash_result(output, digest)
        logger.log_event(
            logger.ACTION_DECRYPT_HYBRID,
            logger.STATUS_OK,
            f"{path.name} -> {output.name}, key {key_path.name}",
        )
    except crypto_core.FileEncryptionError as exc:
        # Show the error panel and log only non-secret failure details.
        ui.show_error_for_exception(exc)
        logger.log_event(
            logger.ACTION_DECRYPT_HYBRID,
            logger.STATUS_FAIL,
            f"{path.name}: {type(exc).__name__}",
        )

    ui.pause()


def handle_hash() -> None:
    """Compute a file's SHA-256 hash and optionally verify an expected one."""
    ui.clear_screen()
    ui.show_section_title("SHA-256 hash and integrity check")

    # Ask the user which file to inspect.
    path = ui.prompt_browse_file("Choose the file to hash:", SAMPLE_DIR)
    if path is None:
        return

    try:
        # Calculate and display the SHA-256 digest of the chosen file.
        with ui.progress_bar("Hashing") as callback:
            digest = hash_tools.sha256_file(path, callback)
        ui.show_hash_result(path, digest)
        logger.log_event(logger.ACTION_HASH, logger.STATUS_OK, path.name)

        # Offer an optional integrity comparison against an expected hash.
        if ui.prompt_confirm("Compare with an expected hash?"):
            expected = ui.prompt_text("Paste the expected SHA-256 hash:")
            if expected:
                matches = hash_tools.verify_hash(path, expected)
                ui.show_integrity_result(
                    matches,
                    expected.strip().lower(),
                    digest,
                )
                status = (
                    logger.STATUS_OK if matches else logger.STATUS_FAIL
                )
                logger.log_event(
                    logger.ACTION_VERIFY_HASH,
                    status,
                    path.name,
                )
    except crypto_core.FileEncryptionError as exc:
        # Log any hashing or validation error under ACTION_HASH.
        ui.show_error_for_exception(exc)
        logger.log_event(
            logger.ACTION_HASH,
            logger.STATUS_FAIL,
            f"{path.name}: {type(exc).__name__}",
        )

    ui.pause()


def handle_comparison() -> None:
    """Display the symmetric vs asymmetric encryption comparison table."""
    ui.clear_screen()
    ui.show_section_title("Symmetric vs asymmetric comparison")
    ui.show_comparison_table()
    ui.pause()


def handle_key_guide() -> None:
    """Display the key handling and storage best-practices guide."""
    ui.clear_screen()
    ui.show_section_title("Key handling guide")
    ui.show_key_guide()
    ui.pause()


def handle_view_log() -> None:
    """Display recent activity log entries and record the log view."""
    ui.clear_screen()
    ui.show_section_title("Activity log")
    ui.show_log(logger.read_recent_events(20))
    logger.log_event(logger.ACTION_VIEW_LOG, logger.STATUS_OK)
    ui.pause()


def main() -> int:
    """Run the application startup, main menu loop, and clean shutdown."""
    # Create required project folders before entering the interactive UI.
    try:
        ensure_directories()
    except OSError:
        ui.show_error(
            "Cannot start",
            "Cannot create the keys, output or sample_files folders. "
            "Check folder permissions.",
        )
        return 1

    # Show the startup sequence and record that the application started.
    ui.show_startup_animation()
    logger.log_event(logger.ACTION_APP_START, logger.STATUS_OK)

    # Map each menu choice constant to its corresponding handler function.
    handlers = {
        ui.CHOICE_ENCRYPT_PASSWORD: handle_encrypt_password,
        ui.CHOICE_DECRYPT_PASSWORD: handle_decrypt_password,
        ui.CHOICE_GENERATE_KEYS: handle_generate_keys,
        ui.CHOICE_ENCRYPT_HYBRID: handle_encrypt_hybrid,
        ui.CHOICE_DECRYPT_HYBRID: handle_decrypt_hybrid,
        ui.CHOICE_HASH: handle_hash,
        ui.CHOICE_COMPARISON: handle_comparison,
        ui.CHOICE_KEY_GUIDE: handle_key_guide,
        ui.CHOICE_VIEW_LOG: handle_view_log,
    }

    # Loop until the user selects Exit or sends an interrupt/EOF signal.
    while True:
        try:
            ui.clear_screen()
            ui.show_banner()
            choice = ui.show_main_menu()
            if choice == ui.CHOICE_EXIT:
                break
            handler = handlers.get(choice)
            if handler is not None:
                handler()
        except (KeyboardInterrupt, EOFError):
            break
        except Exception as exc:
            # Prevent raw tracebacks from ever reaching the user terminal.
            ui.show_error(
                "Unexpected error",
                "Something went wrong. The action was cancelled.",
            )
            logger.log_event(
                logger.ACTION_UNEXPECTED_ERROR,
                logger.STATUS_FAIL,
                type(exc).__name__,
            )
            ui.pause()

    # Log clean exit and show the farewell panel.
    logger.log_event(logger.ACTION_APP_EXIT, logger.STATUS_OK)
    ui.show_goodbye()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())