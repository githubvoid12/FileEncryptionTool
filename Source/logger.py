"""Activity logging module for the Secure File Encryption Tool."""

from datetime import datetime
from pathlib import Path

# Store the activity log next to the application source files by default.
LOG_FILE: Path = Path(__file__).resolve().parent / "activity.log"

STATUS_OK: str = "OK"
STATUS_FAIL: str = "FAIL"

ACTION_APP_START: str = "APP_START"
ACTION_APP_EXIT: str = "APP_EXIT"
ACTION_ENCRYPT_PASSWORD: str = "ENCRYPT_PASSWORD"
ACTION_DECRYPT_PASSWORD: str = "DECRYPT_PASSWORD"
ACTION_KEYGEN: str = "KEYGEN"
ACTION_ENCRYPT_HYBRID: str = "ENCRYPT_HYBRID"
ACTION_DECRYPT_HYBRID: str = "DECRYPT_HYBRID"
ACTION_HASH: str = "HASH"
ACTION_VERIFY_HASH: str = "VERIFY_HASH"
ACTION_VIEW_LOG: str = "VIEW_LOG"
ACTION_UNEXPECTED_ERROR: str = "UNEXPECTED_ERROR"

# Cap detail length so long paths or messages cannot bloat the log.
_MAX_DETAIL_LENGTH: int = 200


def log_event(
    action: str,
    status: str,
    detail: str = "",
    log_path: Path = LOG_FILE,
) -> None:
    """Append a single formatted activity event line to the log file."""
    # Replace line breaks to keep one line per event, then cap length.
    sanitized_detail = detail.replace("\r", " ").replace("\n", " ")[
        :_MAX_DETAIL_LENGTH
    ]

    # Capture 24-hour local time so events can be traced in order.
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_line = f"{timestamp} | {action} | {status} | {sanitized_detail}\n"

    # Append without creating folders and ignore errors to avoid crashes.
    try:
        with open(log_path, mode="a", encoding="utf-8", newline="\n") as handle:
            handle.write(log_line)
    except (OSError, ValueError):
        return


def read_recent_events(
    limit: int = 20,
    log_path: Path = LOG_FILE,
) -> list[str]:
    """Return up to the most recent non-empty log lines in oldest-first order."""
    # Return early for invalid limits to avoid unintended negative slicing.
    if limit < 1:
        return []

    # Read with replacement chars so missing or bad files return cleanly.
    try:
        with open(
            log_path, mode="r", encoding="utf-8", errors="replace"
        ) as handle:
            lines = [
                stripped
                for line in handle
                if (stripped := line.rstrip("\r\n"))
            ]
    except OSError:
        return []

    # Slice from the end for the newest entries in oldest-first order.
    return lines[-limit:]