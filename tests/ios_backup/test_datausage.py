# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
import os
import shutil
import sqlite3

import pytest

from mvt.common.indicators import Indicators
from mvt.common.module import run_module
from mvt.common.alerts import AlertLevel
from mvt.common.utils import convert_mactime_to_iso
from mvt.ios.modules.mixed.net_datausage import DATAUSAGE_BACKUP_IDS, Datausage

from ..utils import get_ios_backup_folder


class TestDatausageModule:
    def test_datausage(self):
        m = Datausage(target_path=get_ios_backup_folder())
        run_module(m)
        assert m.results[0]["isodate"][0:19] == "2019-08-27 15:08:09"
        assert len(m.results) == 42
        assert len(m.timeline) == 60
        assert (
            len(m.alertstore.alerts) == 1
        )  # We now have a detection for missing processes.

    def test_detection(self, indicator_file):
        m = Datausage(target_path=get_ios_backup_folder())
        ind = Indicators(log=logging.getLogger())
        ind.parse_stix2(indicator_file)
        # Adds a file that exists in the manifest.
        ind.ioc_collections[0]["processes"].append("CumulativeUsageTracker")
        m.indicators = ind
        run_module(m)
        critical_alerts = [
            alert for alert in m.alertstore.alerts if alert.level == AlertLevel.CRITICAL
        ]
        assert len(critical_alerts) == 2
        assert all(
            "matched_indicator" not in alert.event for alert in critical_alerts
        )
        serialized_alerts = [
            alert
            for alert in m.alertstore.as_json()
            if alert["matched_indicator"] is not None
        ]
        assert len(serialized_alerts) == 2
        assert all(
            "matched_indicator" not in alert["event"] for alert in serialized_alerts
        )

    @pytest.mark.parametrize("has_wifi_columns", [True, False])
    def test_live_usage_without_process(
        self, tmp_path, indicator_file, has_wifi_columns
    ):
        """A usage record without a process must not hide the processes which
        have no usage record, nor keep them from being checked for
        indicators."""
        backup_path = tmp_path / "backup"
        shutil.copytree(get_ios_backup_folder(), backup_path)
        file_id = DATAUSAGE_BACKUP_IDS[0]
        conn = sqlite3.connect(backup_path / file_id[:2] / file_id)
        conn.execute(
            "INSERT INTO ZLIVEUSAGE (ZHASPROCESS, ZTIMESTAMP) VALUES (NULL, 588700000)"
        )
        if not has_wifi_columns:
            conn.execute("ALTER TABLE ZLIVEUSAGE DROP COLUMN ZWIFIIN")
            conn.execute("ALTER TABLE ZLIVEUSAGE DROP COLUMN ZWIFIOUT")
        process_ids = {row[0] for row in conn.execute("SELECT Z_PK FROM ZPROCESS")}
        # Pick a process which has no usage record.
        proc_id, proc_name = conn.execute(
            """
            SELECT Z_PK, ZPROCNAME FROM ZPROCESS WHERE NOT EXISTS
                (SELECT 1 FROM ZLIVEUSAGE WHERE ZHASPROCESS = ZPROCESS.Z_PK)
            ORDER BY Z_PK LIMIT 1
            """
        ).fetchone()
        conn.commit()
        conn.close()

        m = Datausage(target_path=str(backup_path))
        ind = Indicators(log=logging.getLogger())
        ind.parse_stix2(indicator_file)
        ind.ioc_collections[0]["processes"].append(os.path.basename(proc_name))
        m.indicators = ind
        run_module(m)

        # Entries added for missing process IDs are not in the database.
        extracted_ids = {
            r["proc_id"]
            for r in m.results
            if r["proc_id"] and not r["proc_name"].startswith("MISSING")
        }
        assert extracted_ids == process_ids
        assert proc_id in {
            alert.event["proc_id"]
            for alert in m.alertstore.alerts
            if alert.level == AlertLevel.CRITICAL
        }

    @pytest.mark.parametrize(
        "statement, mactime",
        [
            # A process without timestamps and without a usage record.
            (
                "INSERT INTO ZPROCESS (Z_PK, ZPROCNAME) "
                "SELECT max(Z_PK) + 1, 'x' FROM ZPROCESS",
                None,
            ),
            # Processes with only one of their two timestamps.
            (
                "INSERT INTO ZPROCESS (Z_PK, ZPROCNAME, ZFIRSTTIMESTAMP) "
                "SELECT max(Z_PK) + 1, 'x', 588700000 FROM ZPROCESS",
                588700000,
            ),
            (
                "INSERT INTO ZPROCESS (Z_PK, ZPROCNAME, ZTIMESTAMP) "
                "SELECT max(Z_PK) + 1, 'x', 588700000 FROM ZPROCESS",
                588700000,
            ),
            # A usage record without a process and without a timestamp.
            ("INSERT INTO ZLIVEUSAGE (ZHASPROCESS) VALUES (NULL)", None),
        ],
        ids=["process", "process_first_seen", "process_last_seen", "live_usage"],
    )
    def test_missing_timestamps(self, tmp_path, indicator_file, statement, mactime):
        """A record without a timestamp must not keep the other records from
        being checked for indicators, nor from being added to the timeline."""
        backup_path = tmp_path / "backup"
        shutil.copytree(get_ios_backup_folder(), backup_path)
        file_id = DATAUSAGE_BACKUP_IDS[0]
        conn = sqlite3.connect(backup_path / file_id[:2] / file_id)
        conn.execute(statement)
        conn.commit()
        conn.close()

        m = Datausage(target_path=str(backup_path))
        ind = Indicators(log=logging.getLogger())
        ind.parse_stix2(indicator_file)
        ind.ioc_collections[0]["processes"].append("CumulativeUsageTracker")
        m.indicators = ind
        run_module(m)

        critical_alerts = [
            alert for alert in m.alertstore.alerts if alert.level == AlertLevel.CRITICAL
        ]
        assert len(critical_alerts) == 2
        assert len(m.timeline) == 61
        added = [
            entry
            for entry in m.timeline
            if entry["data"].startswith(("x (", "MANIPULATED"))
        ]
        expected = convert_mactime_to_iso(mactime) if mactime else None
        assert [entry["timestamp"] or None for entry in added] == [expected]
        for result in m.results:
            assert isinstance(result["first_isodate"], (str, type(None)))

    def test_serialize_without_process_name(self):
        m = Datausage()
        record = dict.fromkeys(
            [
                "first_isodate",
                "isodate",
                "proc_name",
                "bundle_id",
                "proc_id",
                "wwan_in",
                "wwan_out",
                "live_proc_id",
                "live_isodate",
            ]
        )
        assert [r["event"] for r in m.serialize(record)] == ["live_usage"]
