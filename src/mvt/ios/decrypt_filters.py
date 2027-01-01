# Mobile Verification Toolkit (MVT)
# Copyright (c) 2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

"""Selection of the files `decrypt-backup` decrypts, and the record it leaves."""

import json
import os
from fnmatch import fnmatchcase
from pathlib import PurePosixPath
from typing import Iterable, Optional, Sequence

EXCLUDED_FILES_NAME = "excluded_files.json"

MEDIA_EXTENSIONS = frozenset(
    {
        # Images.
        ".avif",
        ".bmp",
        ".cpbitmap",
        ".dng",
        ".gif",
        ".heic",
        ".heics",
        ".heif",
        ".ithmb",
        ".jpeg",
        ".jpg",
        ".mmsthumb",
        ".png",
        ".thm",
        ".thumb",
        ".tif",
        ".tiff",
        ".webp",
        # Videos.
        ".3gp",
        ".avi",
        ".m4v",
        ".mkv",
        ".mov",
        ".mp4",
        ".mpeg",
        ".mpg",
        ".webm",
        # Audio.
        ".aac",
        ".aif",
        ".aiff",
        ".amr",
        ".caf",
        ".flac",
        ".m4a",
        ".mp3",
        ".ogg",
        ".opus",
        ".wav",
    }
)


class DecryptFilters:
    """Choose which files of a backup to decrypt.

    A file has to match one of the domain patterns, when there are any, and one
    of the path patterns, when there are any.
    """

    def __init__(
        self,
        domains: Sequence[str] = (),
        paths: Sequence[str] = (),
        exclude_media: bool = False,
    ) -> None:
        """
        :param domains: Shell-style patterns for the domain of a file
        :param paths: Shell-style patterns for the path of a file in its domain
        :param exclude_media: Leave out images, videos and audio files
        """
        self.domains = tuple(domains)
        self.paths = tuple(paths)
        self.exclude_media = exclude_media

    def __bool__(self) -> bool:
        return bool(self.domains or self.paths or self.exclude_media)

    def selects(self, domain: Optional[str], relative_path: Optional[str]) -> bool:
        """Tell if a file is to be decrypted."""
        domain = domain or ""
        relative_path = relative_path or ""
        if self.domains and not any(
            fnmatchcase(domain, pattern) for pattern in self.domains
        ):
            return False
        if self.paths and not any(
            fnmatchcase(relative_path, pattern) for pattern in self.paths
        ):
            return False
        if self.exclude_media:
            extension = PurePosixPath(relative_path).suffix.lower()
            return extension not in MEDIA_EXTENSIONS
        return True


def write_excluded_files(
    dest_path: str, filters: DecryptFilters, file_ids: Iterable[str]
) -> None:
    """Record in a decrypted backup the files which were left out of it.

    :param dest_path: Path to the decrypted backup
    :param filters: Filters used for the decryption
    :param file_ids: IDs of the files the filters left out
    """
    record = {
        "domains": list(filters.domains),
        "paths": list(filters.paths),
        "exclude_media": filters.exclude_media,
        "file_ids": sorted(file_ids),
    }
    file_path = os.path.join(dest_path, EXCLUDED_FILES_NAME)
    with open(file_path, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=4)


def read_excluded_files(backup_path: str) -> set[str]:
    """Read the IDs of the files left out of a decrypted backup.

    :param backup_path: Path to the decrypted backup
    :returns: The IDs, or an empty set when the backup has no record.
    :raises ValueError: The record is not valid.
    """
    file_path = os.path.join(backup_path, EXCLUDED_FILES_NAME)
    if not os.path.isfile(file_path):
        return set()

    with open(file_path, encoding="utf-8") as handle:
        record = json.load(handle)

    file_ids = record.get("file_ids") if isinstance(record, dict) else None
    if not isinstance(file_ids, list) or not all(
        isinstance(file_id, str) for file_id in file_ids
    ):
        raise ValueError("the list of file IDs is missing or malformed")
    return set(file_ids)
