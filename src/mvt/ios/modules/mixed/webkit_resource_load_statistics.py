# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
import os
import sqlite3
from typing import Optional

from mvt.common.module_types import (
    ModuleAtomicResult,
    ModuleResults,
    ModuleSerializedResult,
)
from mvt.common.utils import convert_unix_to_iso

from ..base import IOSExtraction

WEBKIT_RESOURCELOADSTATICS_BACKUP_RELPATH = (
    "Library/WebKit/WebsiteData/ResourceLoadStatistics/observations.db"  # pylint: disable=line-too-long
)
WEBKIT_RESOURCELOADSTATICS_ROOT_PATHS = [
    "private/var/mobile/Containers/Data/Application/*/Library/WebKit/WebsiteData/ResourceLoadStatistics/observations.db",  # pylint: disable=line-too-long
    "private/var/mobile/Containers/Data/Application/*/SystemData/com.apple.SafariViewService/Library/WebKit/WebsiteData/observations.db",  # pylint: disable=line-too-long
]


class WebkitResourceLoadStatistics(IOSExtraction):
    """This module extracts records from WebKit ResourceLoadStatistics
    observations.db."""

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

        self.results = [] if not results else results

    def serialize(self, record: ModuleAtomicResult) -> ModuleSerializedResult:
        msg = f"Webkit resource loaded from {record['registrable_domain']}"
        if record["domain"] != "":
            msg += f" by app in domain {record['domain']}"
        return {
            "timestamp": record["last_seen_isodate"],
            "module": self.__class__.__name__,
            "event": "visit",
            "data": msg,
        }

    def check_indicators(self) -> None:
        if not self.indicators:
            return

        for result in self.results:
            ioc_match = self.indicators.check_url(result["registrable_domain"])
            if ioc_match:
                self.alertstore.critical(
                    ioc_match.message,
                    result.get("last_seen_isodate") or "",
                    result,
                    matched_indicator=ioc_match.ioc,
                )

    def _process_observations_db(self, db_path: str, domain: str, path: str) -> None:
        self.log.info(
            "Found WebKit ResourceLoadStatistics observations.db file at path %s",
            db_path,
        )

        previous_count = len(self.results)
        conn: Optional[sqlite3.Connection] = None

        try:
            conn = self._open_sqlite_db(db_path)
            cur = conn.cursor()
            cur.execute("PRAGMA table_info(ObservedDomains);")
            available_columns = {row[1] for row in cur}
            required_columns = [
                "domainID",
                "registrableDomain",
                "lastSeen",
                "hadUserInteraction",
            ]
            if not set(required_columns).issubset(available_columns):
                return

            optional_columns = [
                column
                for column in [
                    "mostRecentUserInteractionTime",
                    "mostRecentWebPushInteractionTime",
                ]
                if column in available_columns
            ]
            selected_columns = required_columns + optional_columns
            cur.execute(f"SELECT {', '.join(selected_columns)} FROM ObservedDomains;")

            for row in cur:
                result = {
                    "domain_id": row[0],
                    "registrable_domain": row[1],
                    "last_seen": row[2],
                    "had_user_interaction": bool(row[3]),
                    "last_seen_isodate": convert_unix_to_iso(row[2]),
                    "domain": domain,
                    "path": path,
                }
                for index, column in enumerate(optional_columns, start=4):
                    field = {
                        "mostRecentUserInteractionTime": (
                            "most_recent_user_interaction_time"
                        ),
                        "mostRecentWebPushInteractionTime": (
                            "most_recent_web_push_interaction_time"
                        ),
                    }[column]
                    timestamp = row[index]
                    result[field] = timestamp
                    if timestamp is not None and timestamp >= 0:
                        result[f"{field}_isodate"] = convert_unix_to_iso(timestamp)
                self.results.append(result)
        except (sqlite3.DatabaseError, OSError) as exc:
            # A damaged database must not hide those of the other apps.
            self.log.warning(
                "Unable to read all records of WebKit observations.db at path %s "
                "(%d records extracted): %s",
                db_path,
                len(self.results) - previous_count,
                exc,
            )
            return
        finally:
            if conn:
                conn.close()

        if len(self.results) > previous_count:
            self.log.info(
                "Extracted %d records from %s",
                len(self.results) - previous_count,
                db_path,
            )

    def run(self) -> None:
        if self.is_backup:
            try:
                for backup_file in self._get_backup_files_from_manifest(
                    relative_path=WEBKIT_RESOURCELOADSTATICS_BACKUP_RELPATH
                ):
                    db_path = self._get_backup_file_from_id(backup_file["file_id"])

                    if db_path:
                        self._process_observations_db(
                            db_path=db_path,
                            domain=backup_file["domain"],
                            path=WEBKIT_RESOURCELOADSTATICS_BACKUP_RELPATH,
                        )
            except Exception as exc:
                self.log.info("Unable to find WebKit observations.db: %s", exc)
        elif self.is_fs_dump:
            for db_path in self._get_fs_files_from_patterns(
                WEBKIT_RESOURCELOADSTATICS_ROOT_PATHS
            ):
                db_rel_path = os.path.relpath(db_path, self.target_path)
                self._process_observations_db(
                    db_path=db_path, domain="", path=db_rel_path
                )
