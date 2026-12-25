# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import datetime
import logging
import os
import zoneinfo
from typing import Optional

from mvt.android.artifacts.file_timestamps import FileTimestampsArtifact
from mvt.common.module_types import ModuleResults
from mvt.common.utils import convert_datetime_to_iso

from .base import AndroidQFModule


class AQFLogTimestamps(FileTimestampsArtifact, AndroidQFModule):
    """This module creates timeline for log files extracted by AQF."""

    slug = "aqf_log_timestamps"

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

    def _get_zoneinfo(self) -> datetime.tzinfo:
        """Return the device timezone, or UTC if it is unknown."""
        name = self._get_device_timezone()
        if not name:
            return datetime.timezone.utc
        try:
            return zoneinfo.ZoneInfo(name)
        except (ValueError, zoneinfo.ZoneInfoNotFoundError):
            self.log.warning("Unknown device timezone %s, using UTC", name)
            return datetime.timezone.utc

    def _get_file_modification_time(
        self, file_path: str, device_timezone: datetime.tzinfo = datetime.timezone.utc
    ) -> datetime.datetime:
        """Return the modification time as a wall-clock time without a timezone."""
        if self.archive:
            file_timetuple = self.archive.getinfo(file_path).date_time
            return datetime.datetime(*file_timetuple)
        else:
            if not self.parent_path:
                raise ValueError("parent_path is not set")
            file_stat = os.stat(os.path.join(self.parent_path, file_path))
            # Use the device's timezone like AQFFiles does. Without a timezone,
            # the result would depend on the computer running MVT.
            return datetime.datetime.fromtimestamp(
                file_stat.st_mtime, tz=device_timezone
            ).replace(tzinfo=None)

    def run(self) -> None:
        filesystem_files = self._get_files_by_pattern("*/logs/*")

        # Zip entries already contain a wall-clock time.
        device_timezone = (
            datetime.timezone.utc if self.archive else self._get_zoneinfo()
        )

        self.results = []
        for file in filesystem_files:
            # Only the modification time is available in the zip file metadata.
            modification_time = self._get_file_modification_time(file, device_timezone)
            self.results.append(
                {
                    "path": file,
                    "modified_time": convert_datetime_to_iso(modification_time),
                }
            )

        self.log.info(
            "Extracted a total of %d filesystem timestamps from AndroidQF logs directory.",
            len(self.results),
        )
