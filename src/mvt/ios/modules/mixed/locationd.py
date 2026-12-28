# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import base64
import logging
import plistlib
from typing import Optional

from mvt.common.module_types import (
    ModuleAtomicResult,
    ModuleResults,
    ModuleSerializedResult,
)
from mvt.common.utils import convert_mactime_to_iso

from ..base import IOSExtraction

LOCATIOND_BACKUP_IDS = [
    "a690d7769cce8904ca2b67320b107c8fe5f79412",
]
LOCATIOND_ROOT_PATHS = [
    "private/var/mobile/Library/Caches/locationd/clients.plist",
    "private/var/root/Library/Caches/locationd/clients.plist",
]


class LocationdClients(IOSExtraction):
    """Extract information from apps who used geolocation."""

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

        self.timestamps = [
            "ConsumptionPeriodBegin",
            "ReceivingLocationInformationTimeStopped",
            "VisitTimeStopped",
            "LocationTimeStopped",
            "BackgroundLocationTimeStopped",
            "SignificantTimeStopped",
            "NonPersistentSignificantTimeStopped",
            "FenceTimeStopped",
            "BeaconRegionTimeStopped",
        ]

    def serialize(self, record: ModuleAtomicResult) -> ModuleSerializedResult:
        records = []
        for timestamp in self.timestamps:
            if timestamp in record.keys():
                records.append(
                    {
                        "timestamp": record[timestamp],
                        "module": self.__class__.__name__,
                        "event": timestamp,
                        "data": f"{timestamp} from {record['package']}",
                    }
                )

        return records

    def check_indicators(self) -> None:
        if not self.indicators:
            return

        for result in self.results:
            # An IOC match applies to the client, not to one of its dates, and the
            # order of self.timestamps is not chronological. Use the latest date
            # to place the alert at the last recorded location activity.
            event_time = max(
                (
                    result[timestamp]
                    for timestamp in self.timestamps
                    if result.get(timestamp)
                ),
                default="",
            )
            parts = result["package"].split("/")
            proc_name = parts[len(parts) - 1]

            ioc_match = self.indicators.check_process(proc_name)
            if ioc_match:
                self.alertstore.high(
                    f"Found a suspicious process name in LocationD entry {result['package']}",
                    event_time,
                    result,
                    matched_indicator=ioc_match.ioc,
                )
                continue

            if "BundleId" in result:
                ioc_match = self.indicators.check_process(
                    result["BundleId"]
                ) or self.indicators.check_app_id(result["BundleId"])
                if ioc_match:
                    self.alertstore.high(
                        f"Found a suspicious process name in LocationD entry {result['package']}",
                        event_time,
                        result,
                        matched_indicator=ioc_match.ioc,
                    )

            if "BundlePath" in result:
                ioc_match = self.indicators.check_file_path(result["BundlePath"])
                if ioc_match:
                    self.alertstore.high(
                        f"Found a known malicious domain in LocationD entry {result['package']}",
                        event_time,
                        result,
                        matched_indicator=ioc_match.ioc,
                    )
                    continue

            if "Executable" in result:
                ioc_match = self.indicators.check_file_path(result["Executable"])
                if ioc_match:
                    self.alertstore.high(
                        f"Found a suspicious file path in LocationD entry {result['Executable']}",
                        event_time,
                        result,
                        matched_indicator=ioc_match.ioc,
                    )
                    continue

            if "Registered" in result:
                # Sometimes registered is a bool
                if isinstance(result["Registered"], bool):
                    continue

                ioc_match = self.indicators.check_file_path(result["Registered"])
                if ioc_match:
                    self.alertstore.high(
                        f"Found a suspicious file path in LocationD entry {result['Registered']}",
                        event_time,
                        result,
                        matched_indicator=ioc_match.ioc,
                    )
                    continue

    def _extract_locationd_entries(self, file_path):
        with open(file_path, "rb") as handle:
            file_plist = plistlib.load(handle)

        for key, _ in file_plist.items():
            # Some migration information are int and not dicts
            if not isinstance(file_plist[key], dict):
                continue
            result = file_plist[key]
            result["package"] = key.rstrip(":")
            for timestamp in self.timestamps:
                if timestamp in result.keys():
                    result[timestamp] = convert_mactime_to_iso(result[timestamp])

            if "ClientStorageToken" in result:
                result["ClientStorageToken"] = base64.b64encode(
                    result["ClientStorageToken"]
                )

            self.results.append(result)

    def run(self) -> None:
        if self.is_backup:
            self._find_ios_database(backup_ids=LOCATIOND_BACKUP_IDS)
            self.log.info("Found Locationd Clients plist at path: %s", self.file_path)
            self._extract_locationd_entries(self.file_path)
        elif self.is_fs_dump:
            for locationd_path in self._get_fs_files_from_patterns(
                LOCATIOND_ROOT_PATHS
            ):
                self.file_path = locationd_path
                self.log.info(
                    "Found Locationd Clients plist at path: %s", self.file_path
                )
                self._extract_locationd_entries(self.file_path)

        self.log.info(
            "Extracted a total of %d Locationd Clients entries", len(self.results)
        )
