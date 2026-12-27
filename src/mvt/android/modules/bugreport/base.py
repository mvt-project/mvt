# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# See the file 'LICENSE' for usage and copying permissions, or find a copy at
#   https://github.com/mvt-project/mvt/blob/main/LICENSE
import datetime
import fnmatch
import logging
import os
import re
from pathlib import Path
from typing import List, Optional, Union
from zipfile import ZipFile
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from mvt.common.module import ModuleResults, MVTModule

# `------ 0.101s was the duration of 'SOME SECTION' ------`, printed when that
# section finishes and not necessarily between two sections.
SECTION_DURATION = re.compile(r"^-{3,}\s*[0-9.]+s was the duration of", re.IGNORECASE)

# `*** SERVICE 'package' DUMP TIMEOUT (10000ms) EXPIRED ***`, printed inside the
# section of a service that did not finish its dump in time.
SERVICE_DUMP_TIMEOUT = re.compile(
    r"^\*\*\* SERVICE '([^'\n]+)' DUMP TIMEOUT \((\d+)ms\) EXPIRED \*\*\*",
    re.MULTILINE,
)

# The members a bug report archive can be entered through, in the order
# _get_dumpstate_file() tries them. An archive carrying none of them is not a
# bug report at this level (see CmdAndroidCheckBugreport._has_dumpstate).
DUMPSTATE_ENTRY_POINTS = ("main_entry.txt", "dumpState_*.log", "*/dumpsys.txt")


class BugReportModule(MVTModule):
    """This class provides a base for all Android Bug Report modules."""

    _timezone_warned = False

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

        self.zip_archive: Optional[ZipFile] = None
        self.extract_path: Optional[str] = None
        self.extract_files: List[str] = []
        self.zip_files: List[str] = []

    def from_dir(self, extract_path: str, extract_files: List[str]) -> None:
        self.extract_path = extract_path
        self.extract_files = extract_files

    def from_zip(self, zip_archive: Optional[ZipFile], zip_files: List[str]) -> None:
        self.zip_archive = zip_archive
        self.zip_files = zip_files

    def _get_files_by_pattern(self, pattern: str) -> list:
        file_names = []
        if self.zip_archive:
            for zip_file in self.zip_files:
                file_names.append(zip_file)
        else:
            file_names = self.extract_files

        return fnmatch.filter(file_names, pattern)

    def _get_files_by_patterns(self, patterns: list) -> list:
        for pattern in patterns:
            matches = self._get_files_by_pattern(pattern)
            if matches:
                return matches

        return []

    def _get_file_content(self, file_path: str) -> bytes:
        if self.zip_archive:
            handle = self.zip_archive.open(file_path)
        else:
            if not self.extract_path:
                raise ValueError("extract_path is not set")
            joined = os.path.join(self.extract_path, file_path)
            if (
                not Path(joined)
                .resolve()
                .is_relative_to(Path(self.extract_path).resolve())
            ):
                raise ValueError("unsafe file_path")
            handle = open(joined, "rb")

        data = handle.read()
        handle.close()

        return data

    def _get_dumpstate_file(self) -> Optional[bytes]:
        main_entry, dumpstate_log, dumpsys_txt = DUMPSTATE_ENTRY_POINTS

        main = self._get_files_by_pattern(main_entry)
        if main:
            main_content = self._get_file_content(main[0])
            try:
                return self._get_file_content(main_content.decode().strip())
            except KeyError:
                return None

        dumpstate_logs = self._get_files_by_pattern(dumpstate_log)
        if dumpstate_logs:
            return self._get_file_content(dumpstate_logs[0])

        dumpsys_files = self._get_files_by_pattern(dumpsys_txt)
        if dumpsys_files:
            return self._get_file_content(dumpsys_files[0])

        return None

    def _warn_if_dump_timed_out(self, section: Union[str, bytes]) -> None:
        """Warn when the device gave up on dumping the service of this section.

        The section is then empty or cut short, and without this the module
        would report that as if the device had nothing more to show.
        """
        if isinstance(section, bytes):
            section = section.decode("utf-8", errors="replace")

        timeout = SERVICE_DUMP_TIMEOUT.search(section)
        if timeout:
            self.log.warning(
                'The dump of the service "%s" timed out on the device after %s ms, '
                "so the results of this module are missing or incomplete. Consider "
                "collecting a new bug report.",
                timeout.group(1),
                timeout.group(2),
            )

    @staticmethod
    def extract_command_section(content: str, heading: str) -> str:
        """Return a bugreport command section without consuming the next one.

        Bugreport separators include timing text, so looking for a line equal to
        ``------`` is not sufficient and can accidentally feed the remainder of
        dumpstate to a parser.
        """
        lines: list[str] = []
        in_section = False
        for line in content.splitlines():
            stripped = line.strip()
            if not in_section:
                if stripped.startswith(heading):
                    in_section = True
                continue
            if stripped.startswith("------"):
                # dumpstate prints a section's timing line when that section
                # finishes, which can land in the middle of the one being
                # written. Treating it as a boundary truncates the section at
                # an arbitrary point, silently.
                if SECTION_DURATION.match(stripped):
                    continue
                break
            lines.append(line)
        return "\n".join(lines)

    def _device_timezone(self) -> Optional[datetime.tzinfo]:
        """The device's timezone named in module_options, or None when unknown."""
        name = self.module_options.get("device_timezone")
        if not name:
            return None
        try:
            return ZoneInfo(name)
        except (ValueError, ZoneInfoNotFoundError):
            # Callers look this up per record; say it once.
            if not self._timezone_warned:
                self.log.warning("Unknown device timezone %s", name)
                self._timezone_warned = True
            return None

    def _get_file_modification_time(self, file_path: str) -> datetime.datetime:
        """When the file was last modified.

        A zip entry carries the device's wall clock, so it is returned in the
        device's timezone when the bugreport names one and naive otherwise.
        An unpacked bugreport's mtime is whatever the extraction left, an
        instant returned in the device's timezone, or in UTC if it is unknown.
        """
        if self.zip_archive:
            file_timetuple = self.zip_archive.getinfo(file_path).date_time
            return datetime.datetime(*file_timetuple, tzinfo=self._device_timezone())
        if not self.extract_path:
            raise ValueError("extract_path is not set")
        file_stat = os.stat(os.path.join(self.extract_path, file_path))
        return datetime.datetime.fromtimestamp(
            file_stat.st_mtime,
            tz=self._device_timezone() or datetime.timezone.utc,
        )
