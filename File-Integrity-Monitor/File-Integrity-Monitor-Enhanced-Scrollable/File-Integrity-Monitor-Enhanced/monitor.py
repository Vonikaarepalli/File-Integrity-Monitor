"""
monitor.py
----------
Recursive folder scanning and integrity change detection.

Each file is identified by its relative path and SHA-256 digest.
The SHA-256 digest detects content changes even when a file's size
or modification timestamp has been preserved.
"""

import hashlib
from pathlib import Path


class MonitorError(Exception):
    """Raised when the folder cannot be monitored."""


def calculate_sha256(file_path, chunk_size=1024 * 1024):
    """Return the SHA-256 hex digest of a file, reading it in chunks."""
    digest = hashlib.sha256()
    with Path(file_path).open("rb") as file_handle:
        for chunk in iter(lambda: file_handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_folder(folder_path):
    """Return (True, '') when the selected folder is readable."""
    if folder_path is None or str(folder_path).strip() == "":
        return False, "Please select a folder to monitor."

    folder = Path(folder_path)
    if not folder.exists():
        return False, "The selected folder does not exist."
    if not folder.is_dir():
        return False, "The selected path is not a folder."

    try:
        next(folder.iterdir(), None)
    except PermissionError:
        return False, "Permission denied: cannot read this folder."
    except OSError as error:
        return False, f"Cannot access this folder: {error}"

    return True, ""


def count_files_in_folder(folder_path):
    """Count readable regular files recursively, excluding symlinks."""
    folder = Path(folder_path)
    count = 0
    try:
        for item in folder.rglob("*"):
            try:
                if item.is_file() and not item.is_symlink():
                    count += 1
            except (PermissionError, OSError):
                continue
    except (PermissionError, FileNotFoundError, OSError):
        return count
    return count


class FileMonitor:
    """
    Scan a folder recursively and compare it with a baseline.

    Baseline keys are relative paths, so files with identical names in
    different subfolders are tracked independently.
    """

    def __init__(self, folder_path):
        self.folder_path = Path(folder_path).resolve()
        self.baseline = {}

    def scan_folder(self):
        """Return metadata and SHA-256 hashes for files under the folder."""
        current_files = {}

        try:
            entries = self.folder_path.rglob("*")
            for item in entries:
                try:
                    # Do not follow symbolic links: they may point outside
                    # the selected monitoring directory.
                    if item.is_symlink() or not item.is_file():
                        continue

                    info = item.stat()
                    relative_path = item.relative_to(self.folder_path).as_posix()
                    file_hash = calculate_sha256(item)

                    current_files[relative_path] = {
                        "size": info.st_size,
                        "modified_time": info.st_mtime,
                        "sha256": file_hash,
                        "path": str(item.resolve()),
                    }
                except FileNotFoundError:
                    # File disappeared while scanning.
                    continue
                except PermissionError:
                    # Skip unreadable files without stopping the scan.
                    continue
                except OSError:
                    continue

        except FileNotFoundError as error:
            raise MonitorError("The monitored folder no longer exists.") from error
        except PermissionError as error:
            raise MonitorError("Permission denied while reading the folder.") from error
        except OSError as error:
            raise MonitorError(f"Could not scan the folder: {error}") from error

        return current_files

    def create_baseline(self):
        """Record the initial snapshot without generating creation events."""
        self.baseline = self.scan_folder()
        return self.baseline

    def detect_changes(self):
        """
        Compare current files with the baseline.

        Events:
          - FILE_CREATED: path was not in the previous baseline
          - FILE_DELETED: path is no longer present
          - FILE_MODIFIED: SHA-256 content digest changed
        """
        current_files = self.scan_folder()
        events = []

        for relative_path, file_info in current_files.items():
            if relative_path not in self.baseline:
                events.append({
                    "type": "FILE_CREATED",
                    "file_name": relative_path,
                    "file_path": file_info["path"],
                })

        for relative_path, old_info in self.baseline.items():
            if relative_path not in current_files:
                events.append({
                    "type": "FILE_DELETED",
                    "file_name": relative_path,
                    "file_path": old_info["path"],
                })

        for relative_path, file_info in current_files.items():
            if relative_path not in self.baseline:
                continue

            old_info = self.baseline[relative_path]
            if file_info["sha256"] != old_info.get("sha256"):
                events.append({
                    "type": "FILE_MODIFIED",
                    "file_name": relative_path,
                    "file_path": file_info["path"],
                })

        # Advance the baseline after reporting the detected changes.
        self.baseline = current_files
        return events
