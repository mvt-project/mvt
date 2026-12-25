# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
import sqlite3

import pytest

from mvt.common.module import run_module
from mvt.ios.modules.mixed.webkit_resource_load_statistics import (
    WEBKIT_RESOURCELOADSTATICS_BACKUP_RELPATH,
    WebkitResourceLoadStatistics,
)

from ..utils import get_ios_backup_folder


class TestWebkitResourceLoadStatisticsModule:
    def test_webkit(self):
        m = WebkitResourceLoadStatistics(target_path=get_ios_backup_folder())
        m.is_backup = True
        run_module(m)
        assert len(m.results) == 2
        assert len(m.timeline) == 2
        assert len(m.alertstore.alerts) == 0

        results = {result["registrable_domain"]: result for result in m.results}
        assert results["google.com"]["most_recent_user_interaction_time"] > 0
        assert "most_recent_user_interaction_time_isodate" in results["google.com"]
        assert results["gstatic.com"]["most_recent_user_interaction_time"] == -1.0
        assert (
            "most_recent_user_interaction_time_isodate"
            not in results["gstatic.com"]
        )
        assert all(
            "most_recent_web_push_interaction_time" not in result
            for result in m.results
        )

    def test_webkit_full_timestamp_schema(self, tmp_path):
        db_path = tmp_path / "observations.db"
        conn = sqlite3.connect(db_path)
        conn.execute(
            """
            CREATE TABLE ObservedDomains (
                domainID INTEGER PRIMARY KEY,
                registrableDomain TEXT NOT NULL,
                lastSeen REAL NOT NULL,
                hadUserInteraction INTEGER NOT NULL,
                mostRecentUserInteractionTime REAL NOT NULL,
                mostRecentWebPushInteractionTime REAL NOT NULL
            );
            """
        )
        conn.execute(
            """
            INSERT INTO ObservedDomains VALUES (?, ?, ?, ?, ?, ?);
            """,
            (1, "example.com", 1634560250.0, 1, 1634560030.0, -1.0),
        )
        conn.commit()
        conn.close()

        m = WebkitResourceLoadStatistics(target_path=str(tmp_path))
        m._process_observations_db(str(db_path), "", "observations.db")

        assert len(m.results) == 1
        result = m.results[0]
        assert result["most_recent_user_interaction_time"] == 1634560030.0
        assert "most_recent_user_interaction_time_isodate" in result
        assert result["most_recent_web_push_interaction_time"] == -1.0
        assert "most_recent_web_push_interaction_time_isodate" not in result

    @pytest.mark.parametrize("damage", ["not_a_database", "damaged_page"])
    def test_damaged_database_does_not_hide_other_apps(self, tmp_path, caplog, damage):
        apps = {
            "AppDomain-first": "aa01",
            "AppDomain-damaged": "bb02",
            "AppDomain-last": "cc03",
        }
        manifest = sqlite3.connect(tmp_path / "Manifest.db")
        manifest.execute("CREATE TABLE Files (fileID, domain, relativePath);")
        for domain, file_id in apps.items():
            manifest.execute(
                "INSERT INTO Files VALUES (?, ?, ?);",
                (file_id, domain, WEBKIT_RESOURCELOADSTATICS_BACKUP_RELPATH),
            )
            path = tmp_path / file_id[:2] / file_id
            path.parent.mkdir()
            conn = sqlite3.connect(path)
            conn.execute(
                "CREATE TABLE ObservedDomains ("
                "domainID INTEGER PRIMARY KEY, registrableDomain TEXT, "
                "lastSeen REAL, hadUserInteraction INTEGER);"
            )
            conn.execute(
                "INSERT INTO ObservedDomains VALUES (1, ?, 1634560250.0, 1);",
                (f"{domain}.example",),
            )
            conn.commit()
            page_size = conn.execute("PRAGMA page_size;").fetchone()[0]
            conn.close()
            if domain == "AppDomain-damaged":
                if damage == "not_a_database":
                    path.write_bytes(b"x" * 4096)
                else:
                    # Keep the schema, but damage the page of the table.
                    path.write_bytes(path.read_bytes()[:page_size] + b"x" * page_size)
        manifest.commit()
        manifest.close()

        m = WebkitResourceLoadStatistics(target_path=str(tmp_path))
        m.is_backup = True
        with caplog.at_level(logging.WARNING):
            run_module(m)

        assert [result["domain"] for result in m.results] == [
            "AppDomain-first",
            "AppDomain-last",
        ]
        assert "Unable to read all records" in caplog.text
        assert "bb02" in caplog.text
