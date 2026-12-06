"""Console UI helpers for the Secure File Encryption Tool."""

import time
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path

import questionary
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    TaskProgressColumn,
    TextColumn,
    TimeRemainingColumn,
)
from rich.table import Table
from rich.text import Text

from crypto_core import (
    FileAccessError,
    FileEncryptionError,
    InputFileMissingError,
    InvalidFileFormatError,
    InvalidInputError,
    KeyFileError,
    OutputFileExistsError,
    ProgressCallback,
    TamperedFileError,
    WrongKeyError,
    WrongPassphraseError,
    WrongPasswordOrTamperedError,
)

# Shared Rich console used for all screen output in the application.
console = Console()

CHOICE_ENCRYPT_PASSWORD = "encrypt_password"
CHOICE_DECRYPT_PASSWORD = "decrypt_password"
CHOICE_GENERATE_KEYS = "generate_keys"
CHOICE_ENCRYPT_HYBRID = "encrypt_hybrid"
CHOICE_DECRYPT_HYBRID = "decrypt_hybrid"
CHOICE_HASH = "hash"
CHOICE_COMPARISON = "comparison"
CHOICE_KEY_GUIDE = "key_guide"
CHOICE_VIEW_LOG = "view_log"
CHOICE_EXIT = "exit"

_COLOR_START = (0, 200, 255)
_COLOR_END = (190, 90, 255)
_BROWSER_MAX_ENTRIES = 150
_NAV_UP = "__up__"
_NAV_MANUAL = "__manual__"
_NAV_CANCEL = "__cancel__"


def _strip_quotes(raw_text: str) -> str:
    """Trim whitespace and one pair of outer single or double quotes."""
    # Remove leading and trailing spaces before checking for quotes.
    cleaned = raw_text.strip()
    # Drag-and-drop paths in terminals often include matching outer quotes.
    if len(cleaned) >= 2 and (
        (cleaned[0] == '"' and cleaned[-1] == '"')
        or (cleaned[0] == "'" and cleaned[-1] == "'")
    ):
        cleaned = cleaned[1:-1].strip()
    return cleaned


def _build_panel(title: str, message: str, border_style: str) -> Panel:
    """Create a Rich panel with markup-escaped title and message."""
    # Escape brackets so filenames or log lines are not parsed as markup.
    return Panel(
        escape(message),
        title=escape(title),
        border_style=border_style,
    )


def _gradient_text(
    text: str,
    start: tuple[int, int, int],
    end: tuple[int, int, int],
) -> Text:
    """Create Rich Text with a linear RGB gradient across characters."""
    result = Text()
    length = len(text)
    # Apply an interpolated RGB colour to each non-space character.
    for index, char in enumerate(text):
        if char == " ":
            result.append(char)
            continue
        # Use the start colour directly when text has only one character.
        ratio = 0.0 if length <= 1 else index / (length - 1)
        red = round(start[0] + (end[0] - start[0]) * ratio)
        green = round(start[1] + (end[1] - start[1]) * ratio)
        blue = round(start[2] + (end[2] - start[2]) * ratio)
        result.append(char, style=f"rgb({red},{green},{blue})")
    return result


def _list_directory(folder: Path) -> tuple[list[Path], list[Path]]:
    """Return sorted sub-folders and files, skipping hidden entries."""
    sub_folders: list[Path] = []
    files: list[Path] = []
    # Catch filesystem errors so directory browsing never raises.
    try:
        for entry in folder.iterdir():
            # Skip hidden files and folders starting with a dot.
            if entry.name.startswith("."):
                continue
            if entry.is_dir():
                sub_folders.append(entry)
            elif entry.is_file():
                files.append(entry)
    except OSError:
        return ([], [])
    # Sort folders and files alphabetically without case sensitivity.
    sub_folders.sort(key=lambda item: item.name.lower())
    files.sort(key=lambda item: item.name.lower())
    return (sub_folders, files)


def show_startup_animation() -> None:
    """Play a brief ASCII startup animation on interactive terminals."""
    # Skip animation delays when output is redirected or piped.
    if not console.is_terminal:
        return
    logo_lines = [
        " ______ ______ _______",
        "|  ____|  ____|__   __|",
        "| |__  | |__     | |",
        "|  __| |  __|    | |",
        "| |    | |____   | |",
        "|_|    |______|  |_|",
    ]
    # Allow Ctrl+C to stop the animation early without an error.
    try:
        for line in logo_lines:
            styled_line = _gradient_text(line, _COLOR_START, _COLOR_END)
            styled_line.stylize("bold")
            console.print(styled_line)
            time.sleep(0.07)
        title_line = _gradient_text(
            "Secure File Encryption Tool",
            _COLOR_START,
            _COLOR_END,
        )
        console.print(title_line, justify="center")
        console.print(
            "AES-256-GCM | RSA-2048 | SHA-256",
            style="dim",
            justify="center",
        )
        with console.status("Starting up...", spinner="dots"):
            time.sleep(0.8)
        console.print("Ready.", style="green")
    except KeyboardInterrupt:
        return


def show_hint(message: str) -> None:
    """Display a subtle tip line to guide the user."""
    # Escape message text so brackets are never parsed as Rich markup.
    console.print(f"  Tip: {escape(message)}", style="grey50")


def show_section_title(title: str) -> None:
    """Display a horizontal rule with a gradient section heading."""
    # Pad the escaped title with spaces so rule lines sit cleanly beside it.
    gradient_title = _gradient_text(
        f" {escape(title)} ",
        _COLOR_START,
        _COLOR_END,
    )
    console.rule(gradient_title, style="grey50")


def show_banner() -> None:
    """Display the application title banner."""
    # Show the project title, supported algorithms, and lab attribution.
    body = (
        "Lahore Garrison University - "
        "Intro to Cyber Security (Lab)"
    )
    title = _gradient_text(
        "Secure File Encryption Tool",
        _COLOR_START,
        _COLOR_END,
    )
    title.stylize("bold")
    panel = Panel(
        body,
        title=title,
        subtitle="AES-256-GCM | RSA-2048 | SHA-256",
    )
    console.print(panel)


def show_main_menu() -> str:
    """Display the main menu and return the chosen action constant."""
    # Remind the user that number shortcuts jump directly to an item.
    show_hint("Press a number key to jump straight to an option.")
    # Map menu labels and shortcut keys to stable action constants.
    choices = [
        questionary.Choice(
            "Encrypt file (password)",
            value=CHOICE_ENCRYPT_PASSWORD,
            shortcut_key="1",
        ),
        questionary.Choice(
            "Decrypt file (password)",
            value=CHOICE_DECRYPT_PASSWORD,
            shortcut_key="2",
        ),
        questionary.Choice(
            "Generate RSA key pair",
            value=CHOICE_GENERATE_KEYS,
            shortcut_key="3",
        ),
        questionary.Choice(
            "Hybrid encrypt (RSA + AES)",
            value=CHOICE_ENCRYPT_HYBRID,
            shortcut_key="4",
        ),
        questionary.Choice(
            "Hybrid decrypt (RSA + AES)",
            value=CHOICE_DECRYPT_HYBRID,
            shortcut_key="5",
        ),
        questionary.Choice(
            "SHA-256 hash and integrity check",
            value=CHOICE_HASH,
            shortcut_key="6",
        ),
        questionary.Choice(
            "Symmetric vs asymmetric comparison",
            value=CHOICE_COMPARISON,
            shortcut_key="7",
        ),
        questionary.Choice(
            "Key handling guide",
            value=CHOICE_KEY_GUIDE,
            shortcut_key="8",
        ),
        questionary.Choice(
            "View activity log",
            value=CHOICE_VIEW_LOG,
            shortcut_key="9",
        ),
        questionary.Choice(
            "Exit",
            value=CHOICE_EXIT,
            shortcut_key="0",
        ),
    ]
    instruction = (
        "Press 1-9 or 0 to choose instantly, "
        "or use arrows and Enter."
    )
    # Treat Ctrl+C or EOF in the menu as a clean request to exit.
    try:
        selected = questionary.select(
            "Select an operation:",
            choices=choices,
            use_shortcuts=True,
            use_jk_keys=False,
            instruction=instruction,
        ).ask()
    except (KeyboardInterrupt, EOFError):
        return CHOICE_EXIT
    if selected is None:
        return CHOICE_EXIT
    return str(selected)


def prompt_file_path(message: str, must_exist: bool = True) -> Path | None:
    """Prompt for a file path, clean it, and optionally check existence."""
    # Explain that pasted or dragged paths are supported.
    show_hint(
        "Type or paste a path. "
        "Drag-and-drop from a file manager also works."
    )
    # Catch interrupt signals so cancelled prompts never raise a traceback.
    try:
        answer = questionary.text(message).ask()
    except (KeyboardInterrupt, EOFError):
        return None
    if answer is None:
        return None
    # Clean whitespace and outer quotes so pasted paths work cleanly.
    cleaned = _strip_quotes(answer)
    if not cleaned:
        return None
    # Expand user home shortcuts like "~" in a cross-platform way.
    path = Path(cleaned).expanduser()
    if must_exist:
        # Verify the path points to an existing regular file before use.
        try:
            exists_as_file = path.exists() and path.is_file()
        except (OSError, ValueError):
            exists_as_file = False
        if not exists_as_file:
            show_error("File not found", path.name or cleaned)
            return None
    return path


def prompt_browse_file(
    message: str,
    start_dir: Path | None = None,
) -> Path | None:
    """Let the user browse folders and choose a file or type a path."""
    # Start in start_dir only when it points to an existing directory.
    current = Path.cwd()
    if start_dir is not None:
        try:
            if start_dir.is_dir():
                current = start_dir
        except OSError:
            pass
    # Keep navigating folders until a file is chosen or user cancels.
    while True:
        show_hint(
            "Use arrows and Enter. "
            "Pick a folder to open it, pick a file to choose it."
        )
        console.print(
            f"Folder: {escape(str(current))}",
            style="dim",
        )
        sub_folders, files = _list_directory(current)
        # Cap total listed entries so large directories stay responsive.
        total_entries = len(sub_folders) + len(files)
        shown_folders = sub_folders[:_BROWSER_MAX_ENTRIES]
        remaining = _BROWSER_MAX_ENTRIES - len(shown_folders)
        shown_files = files[:remaining]
        if total_entries > _BROWSER_MAX_ENTRIES:
            show_hint(
                "Folder has more items than shown. "
                "Use 'Type a path' below."
            )
        choices: list[questionary.Choice] = []
        # Include parent navigation unless already at filesystem root.
        if current.parent != current:
            choices.append(
                questionary.Choice(
                    title=".. (go up one folder)",
                    value=_NAV_UP,
                )
            )
        for folder in shown_folders:
            choices.append(
                questionary.Choice(
                    title=f"[DIR]  {folder.name}",
                    value=folder,
                )
            )
        for file_path in shown_files:
            choices.append(
                questionary.Choice(
                    title=f"       {file_path.name}",
                    value=file_path,
                )
            )
        choices.append(
            questionary.Choice(
                title="Type a path manually",
                value=_NAV_MANUAL,
            )
        )
        choices.append(
            questionary.Choice(
                title="Cancel",
                value=_NAV_CANCEL,
            )
        )
        # Catch cancel signals so browsing returns None cleanly.
        try:
            selected = questionary.select(
                message,
                choices=choices,
            ).ask()
        except (KeyboardInterrupt, EOFError):
            return None
        if selected is None or selected == _NAV_CANCEL:
            return None
        if selected == _NAV_UP:
            current = current.parent
            continue
        if selected == _NAV_MANUAL:
            return prompt_file_path(message)
        if selected in shown_folders:
            current = selected
            continue
        return selected


def prompt_password(
    message: str = "Password",
    confirm: bool = False,
) -> str | None:
    """Prompt for a hidden password with optional confirmation."""
    # Reassure the user that hidden input produces no visible characters.
    show_hint(
        "Typing is hidden for your security. "
        "Type it, then press Enter."
    )
    # Use hidden input so secrets are never echoed on screen.
    try:
        first = questionary.password(message).ask()
    except (KeyboardInterrupt, EOFError):
        return None
    if not first:
        return None
    # Ask a second time when creating a new password to catch typos.
    if confirm:
        confirm_prompt = "Confirm " + message.lower()
        try:
            second = questionary.password(confirm_prompt).ask()
        except (KeyboardInterrupt, EOFError):
            return None
        if second is None:
            return None
        if first != second:
            show_error("Passwords do not match", "Please try again.")
            return None
    return first


def prompt_text(message: str, default: str = "") -> str | None:
    """Prompt for a line of text with an optional default value."""
    # Catch user cancellation and return None cleanly.
    try:
        answer = questionary.text(message, default=default).ask()
    except (KeyboardInterrupt, EOFError):
        return None
    if answer is None:
        return None
    return answer.strip()


def prompt_choose_key(
    message: str,
    key_paths: list[Path],
) -> Path | None:
    """Let the user choose a key file from a list of paths."""
    # Inform the user right away if no key files are available to pick.
    if not key_paths:
        show_error(
            "No keys found",
            "Generate an RSA key pair first (menu option 3).",
        )
        return None
    # Show only filenames in the menu while keeping full Path values.
    choices = [
        questionary.Choice(title=path.name, value=path)
        for path in key_paths
    ]
    try:
        selected = questionary.select(message, choices=choices).ask()
    except (KeyboardInterrupt, EOFError):
        return None
    return selected


def prompt_confirm(message: str, default: bool = False) -> bool:
    """Ask a yes/no confirmation question and return a boolean."""
    # Default to False if the user cancels the prompt.
    try:
        answer = questionary.confirm(message, default=default).ask()
    except (KeyboardInterrupt, EOFError):
        return False
    if answer is None:
        return False
    return bool(answer)


def pause() -> None:
    """Wait for the user to press a key before continuing."""
    # Ignore Ctrl+C or EOF so pausing never crashes the interface.
    try:
        questionary.press_any_key_to_continue(
            "Press any key to continue..."
        ).ask()
    except (KeyboardInterrupt, EOFError):
        pass


def clear_screen() -> None:
    """Clear the terminal screen using Rich."""
    # Use Rich instead of os.system for safe cross-platform clearing.
    console.clear()


@contextmanager
def progress_bar(
    description: str,
) -> AbstractContextManager[ProgressCallback]:
    """Context manager that shows progress and yields an update callback."""
    # Configure columns to display byte progress and estimated time left.
    progress = Progress(
        TextColumn("[bold]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        DownloadColumn(),
        TimeRemainingColumn(),
        console=console,
    )
    with progress:
        task_id = progress.add_task(escape(description), total=1)

        def _update(done: int, total: int) -> None:
            """Update the Rich progress task with current byte counts."""
            # Avoid a zero total so empty files still complete cleanly.
            progress.update(
                task_id,
                total=max(total, 1),
                completed=done if total > 0 else 1,
            )

        yield _update


def show_success(title: str, message: str) -> None:
    """Display a green success panel."""
    # Green border signals that the operation finished safely.
    console.print(_build_panel(title, message, "green"))


def show_error(title: str, message: str) -> None:
    """Display a red error panel."""
    # Red border draws attention to problems or failed checks.
    console.print(_build_panel(title, message, "red"))


def show_info(title: str, message: str) -> None:
    """Display a blue information panel."""
    # Blue border is used for neutral results, logs, and guidance.
    console.print(_build_panel(title, message, "blue"))


def show_error_for_exception(exc: FileEncryptionError) -> None:
    """Display a friendly error panel mapped to a custom exception."""
    # Match specific exception classes to clear, user-friendly titles.
    if isinstance(exc, InputFileMissingError):
        title = "File not found"
    elif isinstance(exc, OutputFileExistsError):
        title = "File already exists"
    elif isinstance(exc, FileAccessError):
        title = "Cannot access file"
    elif isinstance(exc, InvalidFileFormatError):
        title = "Not a valid encrypted file"
    elif isinstance(exc, WrongPasswordOrTamperedError):
        title = "Wrong password or modified file"
    elif isinstance(exc, WrongKeyError):
        title = "Wrong key"
    elif isinstance(exc, TamperedFileError):
        title = "File has been tampered with"
    elif isinstance(exc, WrongPassphraseError):
        title = "Wrong key passphrase"
    elif isinstance(exc, KeyFileError):
        title = "Key file problem"
    elif isinstance(exc, InvalidInputError):
        title = "Invalid input"
    else:
        title = "Error"
    show_error(title, str(exc))


def show_hash_result(file_path: Path, digest: str) -> None:
    """Display the SHA-256 hash of a file in an info panel."""
    # Present filename, algorithm, and full digest on separate lines.
    message = (
        f"File: {file_path.name}\n"
        "Algorithm: SHA-256\n"
        f"{digest}"
    )
    show_info("SHA-256 Hash", message)


def show_integrity_result(
    matches: bool,
    expected: str,
    actual: str,
) -> None:
    """Display whether the expected and actual SHA-256 hashes match."""
    # Show both digests so the user can inspect any mismatch directly.
    if matches:
        message = (
            "The SHA-256 hashes match.\n"
            f"Expected: {expected}\n"
            f"Actual: {actual}"
        )
        show_success("Integrity OK", message)
    else:
        message = (
            "The file differs or was modified.\n"
            f"Expected: {expected}\n"
            f"Actual: {actual}"
        )
        show_error("Integrity check FAILED", message)


def show_comparison_table() -> None:
    """Display a comparison table of symmetric vs asymmetric encryption."""
    # Build a structured table comparing AES-256-GCM and RSA-2048.
    table = Table(title="Symmetric vs Asymmetric Encryption")
    table.add_column("Property")
    table.add_column("Symmetric (AES-256-GCM)")
    table.add_column("Asymmetric (RSA-2048)")

    rows = [
        (
            "Keys used",
            "One shared secret key",
            "Public key encrypts, private key decrypts",
        ),
        (
            "Speed",
            "Very fast, good for large files",
            "Slow, only for small data",
        ),
        (
            "Key size here",
            "256 bits",
            "2048 bits",
        ),
        (
            "Main problem",
            "Sharing the key safely",
            "Slow and size limited",
        ),
        (
            "Best use",
            "Encrypting file contents",
            "Protecting the AES key",
        ),
        (
            "Used in this tool for",
            "Password mode and hybrid file data",
            "Wrapping the random AES key (OAEP)",
        ),
        (
            "Key protection",
            "Derived from password with Scrypt",
            "Private key saved as passphrase-encrypted PEM",
        ),
    ]
    for prop, sym_text, asym_text in rows:
        table.add_row(prop, sym_text, asym_text)

    console.print(table)
    # Summarize how hybrid encryption uses the strengths of both methods.
    console.print(
        "Hybrid mode combines both: "
        "fast AES for the file, RSA for the AES key."
    )


def show_key_guide() -> None:
    """Display practical security rules for handling passwords and keys."""
    # List the eight required key-management practices in order.
    lines = [
        (
            "1. Use a long, unique password or passphrase "
            "(at least 12 characters is better)."
        ),
        (
            "2. Never share your private key or passphrase. "
            "Share only the public key."
        ),
        "3. Store keys in a different place from the encrypted files.",
        "4. Keep a backup of your private key in a safe offline place.",
        (
            "5. If you lose the password or private key, "
            "the data cannot be recovered."
        ),
        (
            "6. Never hardcode keys or passwords in code "
            "or commit them to Git."
        ),
        (
            "7. Verify the SHA-256 hash after decryption "
            "to confirm integrity."
        ),
        (
            "8. Use a new random salt and nonce for every encryption "
            "(this tool does it automatically)."
        ),
    ]
    show_info("Key Handling Guide", "\n".join(lines))


def show_log(lines: list[str]) -> None:
    """Display recorded activity log entries in an info panel."""
    # Show a friendly message when no log entries exist yet.
    if not lines:
        show_info("Activity Log", "No activity recorded yet.")
        return
    show_info("Activity Log", "\n".join(lines))


def show_goodbye() -> None:
    """Display the exit message panel."""
    # Confirm a clean exit to the user.
    show_info(
        "Goodbye",
        "Thank you for using the Secure File Encryption Tool.",
    )