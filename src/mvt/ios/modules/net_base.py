# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
import sqlite3
from pathlib import Path
from typing import Optional

from mvt.common.utils import convert_mactime_to_iso

from .base import IOSExtraction
from mvt.common.module_types import (
    ModuleAtomicResult,
    ModuleSerializedResult,
    ModuleResults,
)


def _time_or_unknown(timestamp: Optional[str]) -> str:
    """Return the timestamp for a message, or "unknown time" if there is none."""
    return timestamp or "unknown time"


class NetBase(IOSExtraction):
    """This class provides a base for DataUsage and NetUsage extraction
    modules."""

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

    def _extract_net_data(self):
        assert self.file_path is not None
        conn = self._open_sqlite_db(self.file_path)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        try:
            cur.execute(
                """
                SELECT
                    ZPROCESS.ZFIRSTTIMESTAMP,
                    ZPROCESS.ZTIMESTAMP,
                    ZPROCESS.ZPROCNAME,
                    ZPROCESS.ZBUNDLENAME,
                    ZPROCESS.Z_PK AS ZPROCESS_PK,
                    ZLIVEUSAGE.ZWIFIIN,
                    ZLIVEUSAGE.ZWIFIOUT,
                    ZLIVEUSAGE.ZWWANIN,
                    ZLIVEUSAGE.ZWWANOUT,
                    ZLIVEUSAGE.Z_PK AS ZLIVEUSAGE_PK,
                    ZLIVEUSAGE.ZHASPROCESS,
                    ZLIVEUSAGE.ZTIMESTAMP AS ZL_TIMESTAMP
                FROM ZLIVEUSAGE
                LEFT JOIN ZPROCESS ON ZLIVEUSAGE.ZHASPROCESS = ZPROCESS.Z_PK
                UNION
                SELECT ZFIRSTTIMESTAMP, ZTIMESTAMP, ZPROCNAME, ZBUNDLENAME, Z_PK,
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL
                FROM ZPROCESS WHERE Z_PK NOT IN
                    (SELECT ZHASPROCESS FROM ZLIVEUSAGE
                     WHERE ZHASPROCESS IS NOT NULL);
            """
            )
        except sqlite3.OperationalError:
            # Recent phones don't have ZWIFIIN and ZWIFIOUT columns
            cur.execute(
                """
                SELECT
                    ZPROCESS.ZFIRSTTIMESTAMP,
                    ZPROCESS.ZTIMESTAMP,
                    ZPROCESS.ZPROCNAME,
                    ZPROCESS.ZBUNDLENAME,
                    ZPROCESS.Z_PK AS ZPROCESS_PK,
                    ZLIVEUSAGE.ZWWANIN,
                    ZLIVEUSAGE.ZWWANOUT,
                    ZLIVEUSAGE.Z_PK AS ZLIVEUSAGE_PK,
                    ZLIVEUSAGE.ZHASPROCESS,
                    ZLIVEUSAGE.ZTIMESTAMP AS ZL_TIMESTAMP
                FROM ZLIVEUSAGE
                LEFT JOIN ZPROCESS ON ZLIVEUSAGE.ZHASPROCESS = ZPROCESS.Z_PK
                UNION
                SELECT ZFIRSTTIMESTAMP, ZTIMESTAMP, ZPROCNAME, ZBUNDLENAME, Z_PK,
                    NULL, NULL, NULL, NULL, NULL
                FROM ZPROCESS WHERE Z_PK NOT IN
                    (SELECT ZHASPROCESS FROM ZLIVEUSAGE
                     WHERE ZHASPROCESS IS NOT NULL);
            """
            )

        for row in cur:
            # ZPROCESS records can be missing after the JOIN.
            # Handle NULL timestamps.
            first_isodate = (
                convert_mactime_to_iso(row["ZFIRSTTIMESTAMP"])
                if row["ZFIRSTTIMESTAMP"]
                else None
            )
            isodate = (
                convert_mactime_to_iso(row["ZTIMESTAMP"]) if row["ZTIMESTAMP"] else None
            )
            # Keep a time for a process that has only one of its timestamps.
            first_isodate = first_isodate or isodate
            isodate = isodate or first_isodate

            if row["ZL_TIMESTAMP"]:
                live_timestamp = convert_mactime_to_iso(row["ZL_TIMESTAMP"])
            else:
                live_timestamp = ""

            self.results.append(
                {
                    "first_isodate": first_isodate,
                    "isodate": isodate,
                    "proc_name": row["ZPROCNAME"],
                    "bundle_id": row["ZBUNDLENAME"],
                    "proc_id": row["ZPROCESS_PK"],
                    "wifi_in": row["ZWIFIIN"] if "ZWIFIIN" in row.keys() else None,
                    "wifi_out": row["ZWIFIOUT"] if "ZWIFIOUT" in row.keys() else None,
                    "wwan_in": row["ZWWANIN"],
                    "wwan_out": row["ZWWANOUT"],
                    "live_id": row["ZLIVEUSAGE_PK"],
                    "live_proc_id": row["ZHASPROCESS"],
                    "live_isodate": live_timestamp
                    if row["ZL_TIMESTAMP"]
                    else first_isodate,
                }
            )

        cur.close()
        conn.close()

        self.log.info("Extracted information on %d processes", len(self.results))

    def serialize(self, record: ModuleAtomicResult) -> ModuleSerializedResult:
        record_data = (
            f"{record['proc_name']} (Bundle ID: {record['bundle_id']},"
            f" ID: {record['proc_id']})"
        )
        record_data_usage = (
            record_data + " "
            f"WWAN IN: {record['wwan_in']}, "
            f"WWAN OUT: {record['wwan_out']}"
        )

        records = [
            {
                "timestamp": record["live_isodate"],
                "module": self.__class__.__name__,
                "event": "live_usage",
                "data": record_data_usage,
            }
        ]

        # Only included first_usage and current_usage records when a
        # ZPROCESS entry exists.
        proc_name = record["proc_name"] or ""
        if (
            "MANIPULATED" not in proc_name
            and "MISSING" not in proc_name
            and record["live_proc_id"] is not None
        ):
            records.extend(
                [
                    {
                        "timestamp": record["first_isodate"],
                        "module": self.__class__.__name__,
                        "event": "first_usage",
                        "data": record_data,
                    },
                    {
                        "timestamp": record["isodate"],
                        "module": self.__class__.__name__,
                        "event": "current_usage",
                        "data": record_data,
                    },
                ]
            )

        return records

    def _find_suspicious_processes(self):
        if not self.is_fs_dump:
            return

        if not self.results:
            return

        # If we are instructed to run fast, we skip this.
        if self.module_options.get("fast_mode", None):
            self.log.info(
                "Option 'fast_mode' was enabled: skipping extended "
                "search for suspicious processes"
            )
            return

        self.log.info("Extended search for suspicious processes ...")

        files = []
        for posix_path in Path(self.target_path).rglob("*"):
            try:
                if not posix_path.is_file():
                    continue
            except PermissionError:
                continue

            files.append([posix_path.name, str(posix_path)])

        for proc in self.results:
            if not proc["bundle_id"]:
                self.log.debug(
                    "Found process with no Bundle ID with name: %s", proc["proc_name"]
                )

                binary_path = None
                for file in files:
                    if proc["proc_name"] == file[0]:
                        binary_path = file[1]
                        break

                if binary_path:
                    self.log.debug("Located at %s", binary_path)
                else:
                    msg = (
                        "Could not find the binary associated with the "
                        f"process with name {proc['proc_name']}"
                    )
                    if not proc["proc_name"]:
                        msg = (
                            "Found process entry with empty 'proc_name': "
                            f"{proc['live_proc_id']} at {_time_or_unknown(proc['live_isodate'])}"
                        )
                    elif len(proc["proc_name"]) == 16:
                        msg += (
                            " (However, the process name might have "
                            "been truncated in the database)"
                        )

                    self.alertstore.medium(msg, proc["live_isodate"], proc)

            if not proc["live_proc_id"]:
                self.log.info(
                    "Found process entry in ZPROCESS but not in ZLIVEUSAGE: %s at %s",
                    proc["proc_name"],
                    proc["live_isodate"],
                )

    def check_manipulated(self):
        """Check for missing or manipulate DB entries"""
        # Don't show duplicates for each missing process.
        missing_process_cache = set()
        # Records can have no timestamp, which can't be compared with strings.
        for result in sorted(self.results, key=lambda r: r["live_isodate"] or ""):
            if result["proc_id"]:
                continue

            # Avoid duplicate warnings for same process.
            if result["live_proc_id"] not in missing_process_cache:
                missing_process_cache.add(result["live_proc_id"])
                self.alertstore.high(
                    f"Found manipulated process entry {result['live_proc_id']}. Entry on {_time_or_unknown(result['live_isodate'])}",
                    result["live_isodate"],
                    result,
                )

            # Set manipulated proc timestamp so it appears in timeline.
            result["first_isodate"] = result["isodate"] = result["live_isodate"]
            result["proc_name"] = "MANIPULATED [process record deleted]"
            self.alertstore.high(
                f"Found manipulated process entry {result['live_proc_id']}/",
                result["first_isodate"],
                result,
            )

    def find_deleted(self):
        """Identify process which may have been deleted from the DataUsage
        database."""
        results_by_proc = {
            proc["proc_id"]: proc for proc in self.results if proc["proc_id"]
        }
        all_proc_id = sorted(results_by_proc.keys())

        # Fix issue #108
        if not all_proc_id:
            return

        missing_procs, last_proc_id = {}, None
        for proc_id in range(min(all_proc_id), max(all_proc_id)):
            if proc_id not in all_proc_id:
                previous_proc = results_by_proc[last_proc_id]
                self.alertstore.low(
                    f'Missing process {proc_id}. Previous process at "{_time_or_unknown(previous_proc["first_isodate"])}" ({previous_proc["proc_name"]})',
                    previous_proc["first_isodate"],
                    previous_proc,
                )

                missing_procs[proc_id] = {
                    "proc_id": proc_id,
                    "prev_proc_id": last_proc_id,
                    "prev_proc_name": previous_proc["proc_name"],
                    "prev_proc_bundle": previous_proc["bundle_id"],
                    "prev_proc_first": previous_proc["first_isodate"],
                }
            else:
                last_proc_id = proc_id

        # Add a placeholder entry for the missing processes.
        for proc_id, proc in missing_procs.items():
            # Set default DataUsage keys.
            result = {key: None for key in self.results[0].keys()}
            result["first_isodate"] = result["isodate"] = result["live_isodate"] = proc[
                "prev_proc_first"
            ]
            result["proc_name"] = f"MISSING [follows {proc['prev_proc_name']}]"
            result["proc_id"] = result["live_proc_id"] = proc["proc_id"]
            result["bundle_id"] = None

            self.results.append(result)

        self.results = sorted(self.results, key=lambda r: r["first_isodate"] or "")

    def check_indicators(self) -> None:
        # check_manipulated/find_deleted require "live_isodate" and
        # "live_proc_id" keys which may be absent in older result formats.
        if self.results and "live_isodate" in self.results[0]:
            self.check_manipulated()
            self.find_deleted()

        if not self.indicators:
            return

        for result in self.results:
            try:
                proc_name = result["proc_name"]
            except KeyError:
                continue

            # Process ID may be empty if process records have been manipulated.
            if not result["proc_id"]:
                continue

            ioc_match = self.indicators.check_process(proc_name)
            if ioc_match:
                self.alertstore.critical(
                    ioc_match.message,
                    result["first_isodate"],
                    result,
                    matched_indicator=ioc_match.ioc,
                )
