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
from mvt.ios.modules.mixed.calendar import Calendar

from ..utils import get_ios_backup_folder


class TestCalendarModule:
    def test_calendar(self):
        m = Calendar(target_path=get_ios_backup_folder())
        run_module(m)
        assert len(m.results) == 1
        assert len(m.timeline) == 4
        assert len(m.alertstore.alerts) == 0
        assert m.results[0]["summary"] == "Super interesting meeting"

    def test_calendar_with_explicit_file_path(self):
        backup_path = get_ios_backup_folder()
        database_path = os.path.join(
            backup_path, "20", "2041457d5fe04d39d0ab481178355df6781e6858"
        )
        m = Calendar(file_path=database_path)

        run_module(m)

        assert len(m.results) == 1
        assert m.results[0]["summary"] == "Super interesting meeting"

    def test_calendar_detection(self, indicator_file):
        m = Calendar(target_path=get_ios_backup_folder())
        ind = Indicators(log=logging.getLogger())
        ind.parse_stix2(indicator_file)
        ind.ioc_collections[0]["emails"].append("user@example.org")
        m.indicators = ind
        run_module(m)
        assert len(m.results) == 1
        assert len(m.timeline) == 4
        assert len(m.alertstore.alerts) == 1
        assert m.alertstore.alerts[0].event_time == m.results[0]["creation_date"]

    @pytest.mark.parametrize(
        "field, value",
        [
            ("url", "https://badbadbad.example.org/a"),
            ("summary", "Win a prize: https://badbadbad.example.org/a"),
            ("description", "Join (https://badbadbad.example.org/a)."),
        ],
    )
    def test_calendar_link_detection(self, indicator_file, tmp_path, field, value):
        db_path = tmp_path / "Calendar.sqlitedb"
        shutil.copy(
            os.path.join(
                get_ios_backup_folder(),
                "20",
                "2041457d5fe04d39d0ab481178355df6781e6858",
            ),
            db_path,
        )
        conn = sqlite3.connect(db_path)
        conn.execute(f"UPDATE CalendarItem SET {field} = ?", (value,))
        conn.commit()
        conn.close()

        m = Calendar(file_path=str(db_path))
        m.indicators = Indicators(log=logging.getLogger())
        m.indicators.parse_stix2(indicator_file)
        m.indicators.ioc_collections[0]["domains"].append("badbadbad.example.org")
        run_module(m)

        assert m.results[0]["links"] == ["https://badbadbad.example.org/a"]
        assert len(m.alertstore.alerts) == 1
        assert m.alertstore.alerts[0].event_time == m.results[0]["creation_date"]

    @pytest.mark.parametrize(
        "dates, expected",
        [
            (
                {
                    "creation_date": "2021-03-05 12:00:00.000000",
                    "last_modified": "2021-03-06 12:00:00.000000",
                },
                "2021-03-05 12:00:00.000000",
            ),
            (
                {
                    "creation_date": None,
                    "last_modified": "2021-03-06 12:00:00.000000",
                },
                "2021-03-06 12:00:00.000000",
            ),
            (
                {"creation_date": None, "last_modified": None},
                "2019-01-01 09:00:00.000000",
            ),
        ],
    )
    def test_quadream_alert_time_of_backdated_event(self, dates, expected):
        m = Calendar()
        m.results = [
            {
                "summary": "Meeting",
                "description": "Notes",
                "uuid": "test-event",
                "participant_email": None,
                "start_date": "2019-01-01 09:00:00.000000",
                **dates,
            }
        ]

        m.check_indicators()

        assert [alert.event_time for alert in m.alertstore.alerts] == [expected]
