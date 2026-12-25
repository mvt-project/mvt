# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import datetime
import fnmatch
import logging
import os
import zipfile
import zoneinfo
from typing import List, Optional

from mvt.common.module import MVTModule
from mvt.common.module_types import ModuleResults


class AndroidQFModule(MVTModule):
    """This class provides a base for all Android Data analysis modules."""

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
        self.parent_path: Optional[str] = None
        self._path: Optional[str] = target_path
        self.files: List[str] = []
        self.archive: Optional[zipfile.ZipFile] = None

    def from_dir(self, parent_path: str, files: List[str]) -> None:
        self.parent_path = parent_path
        self.files = files

    def from_zip(self, archive: zipfile.ZipFile, files: List[str]) -> None:
        self.archive = archive
        self.files = files

    def _get_files_by_pattern(self, pattern: str) -> List[str]:
        pattern = pattern.replace("\\", "/")
        patterns = [pattern]
        # ZIPs may store artifacts at their root, without the acquisition
        # directory prefix present in paths collected by from_dir().
        if pattern.startswith("*/"):
            patterns.append(pattern[2:])

        return [
            file_path
            for file_path in self.files
            if any(
                fnmatch.fnmatch(file_path.replace("\\", "/"), candidate)
                for candidate in patterns
            )
        ]

    def _get_device_timezone(self):
        """
        Get the device timezone from the getprop.txt file.

        This is needed to map local timestamps stored in some
        Android log files to UTC/timezone-aware timestamps.
        """
        get_prop_files = self._get_files_by_pattern("*/getprop.txt")
        if not get_prop_files:
            self.log.warning(
                "Could not find getprop.txt file. "
                "Some timestamps and timeline data may be incorrect."
            )
            return None

        from mvt.android.artifacts.getprop import GetProp

        properties_artifact = GetProp()
        prop_data = self._get_file_content(get_prop_files[0]).decode("utf-8")
        properties_artifact.parse(prop_data)
        timezone = properties_artifact.get_device_timezone()
        if timezone:
            self.log.debug("Identified local phone timezone: %s", timezone)
            return timezone

        self.log.warning(
            "Could not find or determine local device timezone. "
            "Some timestamps and timeline data may be incorrect."
        )
        return None

    def _get_zoneinfo(self) -> datetime.tzinfo:
        """Return the device timezone, or UTC if it is unknown."""
        name = self._get_device_timezone()
        if not name:
            self.log.warning("Unable to determine device timezone, using UTC")
            return datetime.timezone.utc
        try:
            return zoneinfo.ZoneInfo(name)
        except (ValueError, zoneinfo.ZoneInfoNotFoundError):
            self.log.warning("Unknown device timezone %s, using UTC", name)
            return datetime.timezone.utc

    def _get_file_content(self, file_path):
        if self.archive:
            handle = self.archive.open(file_path)
        else:
            handle = open(os.path.join(self.parent_path, file_path), "rb")

        data = handle.read()
        handle.close()

        return data
