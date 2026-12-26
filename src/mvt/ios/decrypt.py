# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import glob
import json
import logging
import os
import os.path
import re
import shutil
import sqlite3
from concurrent.futures import (
    ALL_COMPLETED,
    FIRST_COMPLETED,
    Future,
    ThreadPoolExecutor,
    wait,
)
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from iphone_backup_decrypt import (
    BackupNotEncryptedError,
    EncryptedBackup,
    IncorrectPassphraseError,
    NotABackupFolderError,
)
from iphone_backup_decrypt.utils import BackupKeyBag, FilePlist

from .decrypt_config import DEFAULT_DECRYPT_WORKERS, MAX_DECRYPT_WORKERS

log = logging.getLogger(__name__)

REPORT_FILE_NAME = "decryption_report.json"


@dataclass
class DecryptionReport:
    """Result of the decryption for each regular file of the manifest.

    Each file is in only one category. Files which are not in the decrypted
    backup are listed with the reason.
    """

    decrypted: int = 0
    copied: int = 0
    missing: list[dict] = field(default_factory=list)
    unsafe: list[dict] = field(default_factory=list)
    failed: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        counts = {
            "decrypted": self.decrypted,
            "copied": self.copied,
            "missing": len(self.missing),
            "unsafe": len(self.unsafe),
            "failed": len(self.failed),
        }
        return {
            "total": sum(counts.values()),
            "counts": counts,
            "missing": self.missing,
            "unsafe": self.unsafe,
            "failed": self.failed,
        }


class MVTEncryptedBackup(EncryptedBackup):
    """Extract backup files by ID while MVT processes them concurrently."""

    def _read_and_unlock_keybag(self):
        try:
            return super()._read_and_unlock_keybag()
        except BackupNotEncryptedError:
            # MVT already rejected readable SQLite manifests. Some encrypted
            # backups have missing or stale IsEncrypted metadata. Let the
            # library verify the keys and decrypted database in this case.
            if not self._manifest_plist.get(
                "BackupKeyBag"
            ) or not self._manifest_plist.get("ManifestKey"):
                raise
            log.warning("Inconsistent IsEncrypted flag, trying the backup keybag.")
            self.keybag = BackupKeyBag(self._manifest_plist["BackupKeyBag"])
            if self._passphrase_key is not None:
                self.keybag.unlock_with_key(self._passphrase_key)
            else:
                self.keybag.unlock_with_passphrase(self._passphrase)
            if not self.keybag.unlocked:
                raise IncorrectPassphraseError(
                    "Failed to unlock backup keybag"
                ) from None
            self._passphrase = self._passphrase_key = None
            return True

    def get_decryption_key(self):
        """Return derived key as hex string (64 chars / 32 bytes)."""
        if self.keybag is None or self.keybag.passphrase_key is None:
            raise ValueError("No derived key available")
        return self.keybag.passphrase_key.hex()

    def extract_file_by_id(self, *, file_id, file_bplist, output_filename) -> bool:
        """Extract one manifest entry without loading the whole file into memory.

        :returns: True if the file was decrypted, False if it was not encrypted
                  and was only copied

        """
        self._read_and_unlock_keybag()
        file_plist = FilePlist(file_bplist)

        if file_plist.encryption_key is None:
            source_filename = os.path.join(self._backup_directory, file_id[:2], file_id)
            shutil.copy2(source_filename, output_filename)
            return False

        inner_key = self.keybag.unwrap_key_for_class(
            protection_class=file_plist.protection_class,
            wrapped_file_key=file_plist.encryption_key,
        )
        self._decrypt_file_to_disk(
            file_id=file_id,
            key=inner_key,
            file_plist=file_plist,
            output_filepath=output_filename,
        )
        return True


class DecryptBackup:
    """This class provides functions to decrypt an encrypted iTunes backup
    using either a password or a key file.


    """

    def __init__(
        self,
        backup_path: str,
        dest_path: Optional[str] = None,
        max_workers: int = DEFAULT_DECRYPT_WORKERS,
    ) -> None:
        """Decrypts an encrypted iOS backup.
        :param backup_path: Path to the encrypted backup folder
        :param dest_path: Path to the folder where to store the decrypted backup
        """
        self.backup_path = os.path.abspath(backup_path)
        self.dest_path = dest_path
        if not 1 <= max_workers <= MAX_DECRYPT_WORKERS:
            raise ValueError(f"max_workers must be between 1 and {MAX_DECRYPT_WORKERS}")
        self.max_workers = max_workers
        self._backup: Optional[MVTEncryptedBackup] = None
        self._decryption_key: Optional[str] = None
        self.report = DecryptionReport()

    def can_process(self) -> bool:
        return self._backup is not None

    def _process_file(
        self,
        *,
        file_id: str,
        file_bplist: bytes,
        output_path: Path,
        relative_path: str,
        domain: str,
    ) -> bool:
        assert self._backup is not None
        output_path.parent.mkdir(parents=True, exist_ok=True)
        decrypted = self._backup.extract_file_by_id(
            file_id=file_id,
            file_bplist=file_bplist,
            output_filename=str(output_path),
        )
        log.info(
            "%s file %s [%s] to %s/%s",
            "Decrypted" if decrypted else "Copied unencrypted",
            relative_path,
            domain,
            output_path.parent,
            file_id,
        )
        return decrypted

    def _add_result(self, record: dict, future: Future[bool]) -> None:
        """Add the result of a file to the report."""
        try:
            decrypted = future.result()
        except Exception as exc:
            log.error("Failed to decrypt file %s: %s", record["relative_path"], exc)
            self.report.failed.append(
                {**record, "reason": f"{type(exc).__name__}: {exc}"}
            )
            return

        if decrypted:
            self.report.decrypted += 1
        else:
            self.report.copied += 1

    def _write_report(self) -> None:
        """Log a summary and write the full report to the destination folder."""
        assert self.dest_path is not None
        report = self.report.as_dict()
        counts = report["counts"]
        incomplete = counts["missing"] or counts["unsafe"] or counts["failed"]
        log.log(
            logging.WARNING if incomplete else logging.INFO,
            "Processed %d files of the manifest: %d decrypted, %d copied without "
            "decryption, %d missing from the backup, %d skipped as unsafe, "
            "%d failed",
            report["total"],
            counts["decrypted"],
            counts["copied"],
            counts["missing"],
            counts["unsafe"],
            counts["failed"],
        )

        report_path = os.path.join(self.dest_path, REPORT_FILE_NAME)
        with open(report_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=4)
        log.info("Wrote the decryption report to %s", report_path)

    def _wait_for_files(
        self, pending: dict[Future[bool], dict], *, all_files: bool = False
    ) -> None:
        if not pending:
            return

        done, _ = wait(
            pending,
            return_when=ALL_COMPLETED if all_files else FIRST_COMPLETED,
        )
        for future in done:
            self._add_result(pending.pop(future), future)

    @staticmethod
    def is_encrypted(backup_path: str) -> bool:
        """Query Manifest.db file to see if it's encrypted or not.

        :param backup_path: Path to the backup to decrypt

        """
        manifest = Path(backup_path) / "Manifest.db"
        if not manifest.is_file():
            raise FileNotFoundError(manifest)
        conn = sqlite3.connect(f"{manifest.resolve().as_uri()}?mode=ro", uri=True)
        try:
            cur = conn.cursor()
            cur.execute("SELECT fileID FROM Files LIMIT 1;")
        except sqlite3.DatabaseError:
            return True
        else:
            log.critical("The backup does not seem encrypted!")
            return False
        finally:
            conn.close()

    def process_backup(self) -> None:
        assert self._backup is not None
        assert self.dest_path is not None

        if not os.path.exists(self.dest_path):
            os.makedirs(self.dest_path)

        manifest_path = os.path.join(self.dest_path, "Manifest.db")
        # Extract a decrypted Manifest.db to the destination folder.
        self._backup.save_manifest_file(output_filename=manifest_path)

        self.report = DecryptionReport()

        # Iterate over all files in the backup and decrypt them,
        # preserving the XX/file_id directory structure that downstream
        # modules expect.
        backup_root = Path(self.backup_path).resolve()
        dest_root = Path(self.dest_path).resolve()
        pending: dict[Future[bool], dict] = {}
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            with self._backup.manifest_db_cursor() as cur:
                cur.execute(
                    "SELECT fileID, domain, relativePath, file FROM Files WHERE flags=1"
                )
                for file_id, domain, relative_path, file_bplist in cur:
                    record = {
                        "file_id": file_id,
                        "domain": domain,
                        "relative_path": relative_path,
                    }
                    # This may be a partial backup. Skip files from the manifest
                    # which do not exist locally.
                    source_file_path = backup_root / file_id[:2] / file_id
                    if not source_file_path.resolve().is_relative_to(backup_root):
                        log.warning("Skipping unsafe file_id: %r", file_id)
                        self.report.unsafe.append(
                            {**record, "reason": "Source is outside the backup folder"}
                        )
                        continue
                    if not os.path.exists(source_file_path):
                        log.debug(
                            "Skipping file %s. File not found in encrypted "
                            "backup directory.",
                            source_file_path,
                        )
                        self.report.missing.append(
                            {**record, "reason": "File not found in the backup folder"}
                        )
                        continue

                    output_path = dest_root / file_id[:2] / file_id
                    if not output_path.resolve().is_relative_to(dest_root):
                        log.warning("Skipping unsafe file_id: %r", file_id)
                        self.report.unsafe.append(
                            {
                                **record,
                                "reason": "Output is outside the destination folder",
                            }
                        )
                        continue

                    # With one worker, this waits for each file.
                    future = executor.submit(
                        self._process_file,
                        file_id=file_id,
                        file_bplist=file_bplist,
                        output_path=output_path,
                        relative_path=relative_path,
                        domain=domain,
                    )
                    pending[future] = record
                    if len(pending) >= self.max_workers:
                        self._wait_for_files(pending)

            self._wait_for_files(pending, all_files=True)

        # Copying over the root plist files as well.
        for file_name in os.listdir(self.backup_path):
            if file_name.endswith(".plist"):
                log.info("Copied plist file %s to %s", file_name, self.dest_path)
                shutil.copy(os.path.join(self.backup_path, file_name), self.dest_path)

        self._write_report()

    def decrypt_with_password(self, password: str) -> None:
        """Decrypts an encrypted iOS backup.

        :param password: Password to use to decrypt the original backup

        """
        log.info("Decrypting iOS backup at path %s with password", self.backup_path)

        if not os.path.exists(os.path.join(self.backup_path, "Manifest.plist")):
            possible = glob.glob(os.path.join(self.backup_path, "*", "Manifest.plist"))

            if len(possible) == 1:
                newpath = os.path.dirname(possible[0])
                log.warning(
                    "No Manifest.plist in %s, using %s instead.",
                    self.backup_path,
                    newpath,
                )
                self.backup_path = newpath
            elif len(possible) > 1:
                log.critical(
                    "No Manifest.plist in %s, and %d Manifest.plist files in subdirs. "
                    "Please choose one!",
                    self.backup_path,
                    len(possible),
                )
                return

        try:
            self._backup = MVTEncryptedBackup(
                backup_directory=self.backup_path,
                passphrase=password,
            )
            # Manifest.db is a more reliable indication of encryption than
            # the IsEncrypted field in Manifest.plist.
            if not self.is_encrypted(self.backup_path):
                self._backup = None
                return
            # Eagerly trigger keybag unlock so wrong-password errors
            # surface here rather than later during process_backup().
            self._backup.test_decryption()
        except IncorrectPassphraseError:
            self._backup = None
            log.critical("Failed to decrypt backup. Password is probably wrong.")
        except (NotABackupFolderError, FileNotFoundError):
            self._backup = None
            log.critical(
                "Failed to find a valid backup at %s. "
                "Did you point to the right backup path?",
                self.backup_path,
            )
        except BackupNotEncryptedError:
            self._backup = None
            log.critical("The backup does not seem encrypted!")
        except Exception as exc:
            self._backup = None
            log.exception(exc)
            log.critical("Failed to decrypt backup.")

    def decrypt_with_key_file(self, key_file: str) -> None:
        """Decrypts an encrypted iOS backup using a key file.

        :param key_file: File to read the key bytes to decrypt the backup

        """
        log.info(
            "Decrypting iOS backup at path %s with key file %s",
            self.backup_path,
            key_file,
        )

        with open(key_file, "rb") as handle:
            key_bytes = handle.read()

        # Key should be 64 hex encoded characters (32 raw bytes)
        if not re.fullmatch(rb"[0-9a-fA-F]{64}", key_bytes):
            log.critical(
                "Invalid key from key file. Did you provide the correct key file?"
            )
            return

        try:
            self._backup = MVTEncryptedBackup(
                backup_directory=self.backup_path,
                passphrase_key=key_bytes.decode("ascii"),
            )
            if not self.is_encrypted(self.backup_path):
                self._backup = None
                return
            # Eagerly trigger keybag unlock so wrong-key errors surface here.
            self._backup.test_decryption()
        except IncorrectPassphraseError:
            self._backup = None
            log.critical("Failed to decrypt backup. Key file is probably wrong.")
        except (NotABackupFolderError, FileNotFoundError):
            self._backup = None
            log.critical(
                "Failed to find a valid backup at %s. "
                "Did you point to the right backup path?",
                self.backup_path,
            )
        except BackupNotEncryptedError:
            self._backup = None
            log.critical("The backup does not seem encrypted!")
        except Exception as exc:
            self._backup = None
            log.exception(exc)
            log.critical("Failed to decrypt backup.")

    def get_key(self) -> None:
        """Retrieve and prints the encryption key."""
        if not self._backup:
            return

        self._decryption_key = self._backup.get_decryption_key()
        log.info(
            'Derived decryption key for backup at path %s is: "%s"',
            self.backup_path,
            self._decryption_key,
        )

    def write_key(self, key_path: str) -> None:
        """Save extracted key to file.

        :param key_path: Path to the file where to write the derived decryption
                         key.

        """
        if not self._decryption_key:
            return

        try:
            with open(key_path, "w", encoding="utf-8") as handle:
                handle.write(self._decryption_key)
        except Exception as exc:
            log.exception(exc)
            log.critical("Failed to write key to file: %s", key_path)
            return
        else:
            log.info(
                "Wrote decryption key to file: %s. This file is "
                "equivalent to a plaintext password. Keep it safe!",
                key_path,
            )
