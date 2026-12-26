# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import datetime
import io
import logging
import os
import plistlib
import posixpath
import sqlite3
from typing import Any, Optional

from mvt.common.indicators import IndicatorMatch
from mvt.common.module import DatabaseNotFoundError, EncryptedBackupError
from mvt.common.module_types import (
    ModuleAtomicResult,
    ModuleResults,
    ModuleSerializedResult,
)
from mvt.common.url import URL
from mvt.common.utils import convert_datetime_to_iso, convert_unix_to_iso

from ..base import IOSExtraction


# On iOS these folders are links to the folders with the same name in /private.
PRIVATE_FOLDERS = ("/etc", "/tmp", "/var")


class Manifest(IOSExtraction):
    """This module extracts information from a backup Manifest.db file."""

    def __init__(
        self,
        file_path: Optional[str] = None,
        target_path: Optional[str] = None,
        results_path: Optional[str] = None,
        module_options: Optional[dict] = None,
        log: logging.Logger = logging.getLogger(__name__),
        results: Optional[ModuleResults] = None,
    ) -> None:
        super().__init__(
            file_path=file_path,
            target_path=target_path,
            results_path=results_path,
            module_options=module_options,
            log=log,
            results=results,
        )

    def _get_key(self, dictionary, key):
        """Unserialized plist objects can have keys which are str or byte types
        This is a helper to try fetch a key as both a byte or string type.

        :param dictionary:
        :param key:

        """
        value = dictionary.get(key.encode("utf-8"))
        return dictionary.get(key) if value is None else value

    @staticmethod
    def _get_object(objects: list, reference: Any) -> Any:
        """Resolve a reference to another object of a keyed archive.

        :param objects: Content of the "$objects" key of the archive
        :param reference: UID of an object, or the value itself
        :returns: The object, or None for a reference to "$null"

        """
        if not isinstance(reference, plistlib.UID):
            return reference
        if reference.data == 0:
            return None
        return objects[reference.data]

    def _parse_file_metadata(self, data: bytes, relative_path: str) -> dict:
        """Parse the archived MBFile object of a manifest record.

        A field which is missing or malformed does not affect the others.

        :param data: Content of the "file" column
        :param relative_path: Path of the file, for the log
        :returns: Metadata to add to the record

        """
        archive = plistlib.load(io.BytesIO(data))
        objects = self._get_key(archive, "$objects")
        root = self._get_key(self._get_key(archive, "$top"), "root")
        file_metadata = self._get_object(objects, root)

        mode = self._get_key(file_metadata, "Mode")
        metadata = {
            "created": self._convert_timestamp(self._get_key(file_metadata, "Birth")),
            "modified": self._convert_timestamp(
                self._get_key(file_metadata, "LastModified")
            ),
            "status_changed": self._convert_timestamp(
                self._get_key(file_metadata, "LastStatusChange")
            ),
            "mode": oct(mode) if isinstance(mode, int) else "",
            "owner": self._get_key(file_metadata, "UserID"),
            "group": self._get_key(file_metadata, "GroupID"),
            "size": self._get_key(file_metadata, "Size"),
            "protection_class": self._get_key(file_metadata, "ProtectionClass"),
        }

        # Only the presence of the key is stored, never the key itself.
        key = self._get_key(file_metadata, "EncryptionKey")
        metadata["has_encryption_key"] = key is not None and key != plistlib.UID(0)

        try:
            target = self._get_object(objects, self._get_key(file_metadata, "Target"))
        except IndexError:
            target = None
            self.log.warning(
                "Unable to read the target of the symbolic link %s", relative_path
            )
        if isinstance(target, str):
            metadata["symlink_target"] = target

        return metadata

    def _check_symlink_target(self, record: dict) -> Optional[IndicatorMatch]:
        """Check the target of a symbolic link against the file indicators.

        :param record: Manifest record
        :returns: Indicator details if matched, otherwise None

        """
        target = record.get("symlink_target")
        if not target or not self.indicators:
            return None

        # A relative target starts at the folder of the link.
        folder = posixpath.dirname("/" + record["relative_path"])
        path = posixpath.normpath(posixpath.join(folder, target))

        # Indicators can use either name of a folder in /private.
        paths = [path]
        if path.startswith(tuple(f"{name}/" for name in PRIVATE_FOLDERS)):
            paths.append("/private" + path)
        elif path.startswith(tuple(f"/private{name}/" for name in PRIVATE_FOLDERS)):
            paths.append(path[len("/private") :])

        for candidate in paths:
            ioc_match = self.indicators.check_file_path(candidate)
            if ioc_match:
                return IndicatorMatch(
                    ioc=ioc_match.ioc,
                    message=(
                        f'The symbolic link "{record["relative_path"]}" points to '
                        f'"{target}": {ioc_match.message}'
                    ),
                )

        return None

    @staticmethod
    def _convert_timestamp(timestamp_or_unix_time_int):
        """Older iOS versions stored the manifest times as unix timestamps.

        :param timestamp_or_unix_time_int:

        """
        if isinstance(timestamp_or_unix_time_int, datetime.datetime):
            return convert_datetime_to_iso(timestamp_or_unix_time_int)

        return convert_unix_to_iso(timestamp_or_unix_time_int)

    def serialize(self, record: ModuleAtomicResult) -> ModuleSerializedResult:
        records: list = []
        if "modified" not in record or "status_changed" not in record:
            return records

        data = record["relative_path"]
        if record.get("symlink_target"):
            data += f" -> {record['symlink_target']}"
        data += f" - {record['domain']}"

        for timestamp in {
            record["created"],
            record["modified"],
            record["status_changed"],
        }:
            if not timestamp:
                continue

            macb = ""
            macb += "M" if timestamp == record["modified"] else "-"
            macb += "-"
            macb += "C" if timestamp == record["status_changed"] else "-"
            macb += "B" if timestamp == record["created"] else "-"

            records.append(
                {
                    "timestamp": timestamp,
                    "module": self.__class__.__name__,
                    "event": macb,
                    "data": data,
                }
            )

        return records

    def check_indicators(self) -> None:
        for result in self.results:
            if not result.get("relative_path"):
                continue

            if not self.indicators:
                continue

            # Raise one alert for a link, even if its path and its target match.
            matches = [
                ioc_match
                for ioc_match in (
                    self.indicators.check_file_path("/" + result["relative_path"]),
                    self._check_symlink_target(result),
                )
                if ioc_match
            ]
            if matches:
                self.alertstore.high(
                    ". ".join(ioc_match.message for ioc_match in matches),
                    result.get("modified") or "",
                    result,
                    matched_indicator=matches[0].ioc,
                )
                continue

            rel_path = result["relative_path"].lower()
            parts = rel_path.split("_")
            for part in parts:
                try:
                    URL(part)
                except Exception:
                    continue

                ioc_match = self.indicators.check_url(part)
                if ioc_match:
                    self.alertstore.high(
                        f'Found mention of domain "{ioc_match.ioc.value}" in a backup file with path: {rel_path}',
                        result.get("modified") or "",
                        result,
                        matched_indicator=ioc_match.ioc,
                    )

    def run(self) -> None:
        if not self.target_path:
            raise DatabaseNotFoundError("target_path is not set")
        manifest_db_path = os.path.join(self.target_path, "Manifest.db")
        if not os.path.isfile(manifest_db_path):
            raise DatabaseNotFoundError("unable to find backup's Manifest.db")

        self.log.info("Found Manifest.db database at path: %s", manifest_db_path)

        conn = self._open_sqlite_db(manifest_db_path)
        cur = conn.cursor()

        try:
            cur.execute("SELECT * FROM Files;")
        except sqlite3.DatabaseError:
            conn.close()
            raise EncryptedBackupError(
                "Manifest.db is not a valid SQLite database. "
                "The backup may be encrypted."
            )
        names = [description[0] for description in cur.description]

        # An incomplete backup still lists the files it failed to acquire in
        # its manifest. Only regular files are stored in the backup folder, so
        # directories and symlinks (flags 2 and 4) are not looked up.
        stored_file_ids = self._get_stored_backup_file_ids()
        missing_files = 0

        for file_entry in cur:
            file_data = {}
            for index, value in enumerate(file_entry):
                file_data[names[index]] = value

            cleaned_metadata = {
                "file_id": file_data["fileID"],
                "domain": file_data["domain"],
                "relative_path": file_data["relativePath"],
                "flags": file_data["flags"],
                "created": "",
            }

            if (
                stored_file_ids is not None
                and file_data["flags"] == 1
                and file_data["fileID"] not in stored_file_ids
            ):
                # Without this, a module which found nothing for one of these
                # files would look like a negative result rather than a gap in
                # the acquisition.
                cleaned_metadata["missing"] = True
                missing_files += 1
                self.log.debug(
                    "File %s is listed in the manifest but was not found in the "
                    "backup folder",
                    cleaned_metadata["relative_path"],
                )

            if file_data["file"]:
                try:
                    cleaned_metadata.update(
                        self._parse_file_metadata(
                            file_data["file"], file_data["relativePath"]
                        )
                    )
                except Exception:
                    self.log.exception(
                        "Error reading manifest file metadata for file with ID %s "
                        "and relative path %s",
                        file_data["fileID"],
                        file_data["relativePath"],
                    )

            self.results.append(cleaned_metadata)

        cur.close()
        conn.close()

        self.log.info("Extracted a total of %d file metadata items", len(self.results))

        if missing_files:
            self.log.info(
                "Found %d files listed in the manifest but missing from the backup "
                "folder. The backup might be incomplete.",
                missing_files,
            )
