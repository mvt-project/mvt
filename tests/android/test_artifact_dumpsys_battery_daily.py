# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/
import logging

from mvt.android.artifacts.dumpsys_battery_daily import DumpsysBatteryDailyArtifact
from mvt.common.alerts import AlertLevel
from mvt.common.indicators import Indicators

from ..utils import get_artifact


class TestDumpsysBatteryDailyArtifact:
    def test_parsing(self):
        dba = DumpsysBatteryDailyArtifact()
        file = get_artifact("android_data/dumpsys_battery.txt")
        with open(file) as f:
            data = f.read()

        assert len(dba.results) == 0
        dba.parse(data)
        assert len(dba.results) == 3

    def test_ioc_check(self, indicator_file):
        dba = DumpsysBatteryDailyArtifact()
        file = get_artifact("android_data/dumpsys_battery.txt")
        with open(file) as f:
            data = f.read()
        dba.parse(data)

        ind = Indicators(log=logging.getLogger())
        ind.parse_stix2(indicator_file)
        ind.ioc_collections[0]["app_ids"].append("com.facebook.system")
        dba.indicators = ind
        assert len(dba.alertstore.alerts) == 0
        dba.check_indicators()
        assert len(dba.alertstore.alerts) == 1

    def test_uninstall_and_downgrade_create_medium_alerts(self):
        dba = DumpsysBatteryDailyArtifact()
        dba.parse(
            """
  Daily from 2022-08-16-15-56-39 to 2022-08-17-01-15-45:
      Update com.example.app vers=10
      Update com.example.removed vers=0
  Daily from 2022-08-17-15-56-39 to 2022-08-18-01-15-45:
      Update com.example.app vers=9
"""
        )

        assert len(dba.results) == 3
        assert len(dba.alertstore.alerts) == 2

        uninstall_alert, downgrade_alert = dba.alertstore.alerts
        assert uninstall_alert.level == AlertLevel.MEDIUM
        assert uninstall_alert.message == (
            "Detected uninstall of package com.example.removed (vers 0)"
        )
        assert uninstall_alert.event_time == "2022-08-16 15:56:39"
        assert uninstall_alert.event["package_name"] == "com.example.removed"
        assert uninstall_alert.event["version_code"] == 0
        assert uninstall_alert.event["action"] == "uninstall"

        assert downgrade_alert.level == AlertLevel.MEDIUM
        assert downgrade_alert.message == (
            "Detected downgrade of package com.example.app from vers 10 to vers 9"
        )
        assert downgrade_alert.event_time == "2022-08-17 15:56:39"
        assert downgrade_alert.event["package_name"] == "com.example.app"
        assert downgrade_alert.event["action"] == "downgrade"
        assert downgrade_alert.event["previous_version_code"] == 10

    def test_newest_first_update_is_not_reported_as_downgrade(self):
        dba = DumpsysBatteryDailyArtifact()
        dba.parse(
            """
  Daily from 2026-01-10 to 2026-01-11:
      Update com.example.app vers=102
  Daily from 2026-01-05 to 2026-01-06:
      Update com.example.app vers=101
"""
        )

        assert len(dba.results) == 2
        assert len(dba.alertstore.alerts) == 0
        assert all(result["action"] == "update" for result in dba.results)

    def test_newest_first_downgrade_creates_medium_alert(self):
        dba = DumpsysBatteryDailyArtifact()
        dba.parse(
            """
  Daily from 2026-01-10 to 2026-01-11:
      Update com.example.app vers=101
  Daily from 2026-01-05 to 2026-01-06:
      Update com.example.app vers=102
"""
        )

        assert len(dba.results) == 2
        assert len(dba.alertstore.alerts) == 1

        downgrade_alert = dba.alertstore.alerts[0]
        assert downgrade_alert.level == AlertLevel.MEDIUM
        assert downgrade_alert.message == (
            "Detected downgrade of package com.example.app from vers 102 to vers 101"
        )
        assert downgrade_alert.event_time == "2026-01-10"
        assert downgrade_alert.event["package_name"] == "com.example.app"
        assert downgrade_alert.event["action"] == "downgrade"
        assert downgrade_alert.event["previous_version_code"] == 102

    def test_duplicate_updates_retain_occurrence_count(self):
        dba = DumpsysBatteryDailyArtifact()
        dba.parse(
            """  Daily from 2026-01-10-01-02-03 to 2026-01-11-04-05-06:
      Update com.example.app vers=12
      Update com.example.app vers=12
"""
        )

        assert dba.results[0]["occurrences"] == 2
        assert dba.results[0]["period_start"] == "2026-01-10 01:02:03"

    def test_current_period_package_changes_are_parsed(self):
        # dumpsys prints the changes recorded since the last daily rollover
        # under "Current start time", before the first "Daily from" block.
        dba = DumpsysBatteryDailyArtifact()
        dba.parse(
            "Daily stats:\n"
            "  Current start time: 2026-01-12-03-00-11\n"
            "  Next min deadline: 2026-01-13-01-00-00\n"
            "  Next max deadline: 2026-01-13-03-00-00\n"
            "  Current daily discharge step durations:\n"
            "    #0: +3h32m16s12ms to 96 (power-save-off)\n"
            "      Discharge total time: 14d 17h 46m 41s 200ms  (from 1 steps)\n"
            "    Package changes:\n"
            "      Update com.example.app vers=12\n"
            "      Update com.example.removed vers=0\n"
            "  Daily from 2026-01-11-03-00-05 to 2026-01-12-03-00-11:\n"
            "    Package changes:\n"
            "      Update com.example.app vers=11\n"
        )

        assert [
            (r["package_name"], r["version_code"], r["period_start"], r["period_end"])
            for r in dba.results
        ] == [
            ("com.example.app", 12, "2026-01-12 03:00:11", None),
            ("com.example.removed", 0, "2026-01-12 03:00:11", None),
            ("com.example.app", 11, "2026-01-11 03:00:05", "2026-01-12 03:00:11"),
        ]

        assert len(dba.alertstore.alerts) == 1
        uninstall_alert = dba.alertstore.alerts[0]
        assert uninstall_alert.message == (
            "Detected uninstall of package com.example.removed (vers 0)"
        )
        assert uninstall_alert.event_time == "2026-01-12 03:00:11"

    def test_reinstall_after_uninstall_is_not_reported_as_downgrade(self):
        dba = DumpsysBatteryDailyArtifact()
        dba.parse(
            """
  Daily from 2026-01-15 to 2026-01-16:
      Update com.example.app vers=10
  Daily from 2026-01-10 to 2026-01-11:
      Update com.example.app vers=0
  Daily from 2026-01-05 to 2026-01-06:
      Update com.example.app vers=102
"""
        )

        assert len(dba.results) == 3
        assert len(dba.alertstore.alerts) == 1

        uninstall_alert = dba.alertstore.alerts[0]
        assert uninstall_alert.level == AlertLevel.MEDIUM
        assert uninstall_alert.message == (
            "Detected uninstall of package com.example.app (vers 0)"
        )
        assert uninstall_alert.event_time == "2026-01-10"

    def test_malformed_update_line_does_not_lose_later_records(self):
        # A truncated "Update" line, or one from a vendor that omits "vers=",
        # used to raise out of parse() and lose every record after it.
        dba = DumpsysBatteryDailyArtifact()
        dba.parse(
            "  Daily from 2021-05-10-08-00-00 to 2021-05-11-08-00-00:\n"
            "    Update com.first vers=1\n"
            "    Update com.truncated\n"
            "    Update com.no.equals vers 2\n"
            "    Update com.last vers=3\n"
        )

        assert [r["package_name"] for r in dba.results] == ["com.first", "com.last"]
        assert [r["version_code"] for r in dba.results] == [1, 3]
