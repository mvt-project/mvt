# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
from typing import Optional

from mvt.android.artifacts.dumpsys_accessibility import DumpsysAccessibilityArtifact
from mvt.common.module_types import ModuleResults

from .base import BugReportModule


class DumpsysAccessibility(DumpsysAccessibilityArtifact, BugReportModule):
    """This module extracts stats on accessibility."""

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

    def run(self) -> None:
        full_dumpsys = self._get_dumpstate_file()
        if not full_dumpsys:
            self.log.error(
                "Unable to find dumpstate file. "
                "Did you provide a valid bug report archive?"
            )
            return

        content = self.extract_dumpsys_section(
            full_dumpsys.decode("utf-8", errors="ignore"),
            "DUMP OF SERVICE accessibility:",
        )
        self._warn_if_dump_timed_out(content)
        self.parse(content)

        listed = unnamed = enabled_count = 0
        for result in self.results:
            if result.get("component"):
                listed += 1
                enabled = result.get("enabled")
                if enabled is True:
                    enabled_count += 1
                self.log.info(
                    'Found accessibility service "%s" (enabled: %s)',
                    result.get("component"),
                    "not stated" if enabled is None else enabled,
                )
                continue
            # The operator gets this per user as a LOW alert from
            # check_indicators(); here it only has to survive into the summary,
            # so that a stated count never reads as "a total of 0".
            unnamed += result.get("unnamed_service_count") or 0

        self.log.info(
            "Identified a total of %d accessibility services, %d reported enabled "
            "(%d more stated by the dump without a component name)",
            listed,
            enabled_count,
            unnamed,
        )
