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


# Enough rows for a table of many pages.
ROWS = 1000


def _create_app_databases(root, source):
    """Create a backup or a filesystem dump with the databases of three apps."""
    paths = {}
    if source == "backup":
        manifest = sqlite3.connect(root / "Manifest.db")
        manifest.execute("CREATE TABLE Files (fileID, domain, relativePath);")
    for file_id, app in (("aa01", "first"), ("bb02", "damaged"), ("cc03", "last")):
        if source == "backup":
            path = root / file_id[:2] / file_id
            manifest.execute(
                "INSERT INTO Files VALUES (?, ?, ?);",
                (
                    file_id,
                    f"AppDomain-{app}",
                    WEBKIT_RESOURCELOADSTATICS_BACKUP_RELPATH,
                ),
            )
        else:
            path = (
                root
                / "private/var/mobile/Containers/Data/Application"
                / file_id
                / WEBKIT_RESOURCELOADSTATICS_BACKUP_RELPATH
            )
        path.parent.mkdir(parents=True)
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE ObservedDomains ("
            "domainID INTEGER PRIMARY KEY, registrableDomain TEXT, "
            "lastSeen REAL, hadUserInteraction INTEGER);"
        )
        conn.executemany(
            "INSERT INTO ObservedDomains VALUES (?, ?, 1634560250.0, 1);",
            [(row, f"{app}.example") for row in range(ROWS)],
        )
        conn.commit()
        conn.close()
        paths[app] = path
    if source == "backup":
        manifest.commit()
        manifest.close()
    return paths


def _damage_database(path, damage):
    data = bytearray(path.read_bytes())
    if damage == "cannot_open":
        path.unlink()
        path.mkdir()
        return
    if damage == "not_a_database":
        data = b"x" * 4096
    elif damage == "unsupported_format":
        # The schema format number in the header.
        data[44:48] = b"\xff" * 4
    elif damage == "damaged_last_page":
        page_size = int.from_bytes(data[16:18], "big")
        data[-page_size:] = b"x" * page_size
    path.write_bytes(data)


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

    @pytest.mark.parametrize("source", ["backup", "fs_dump"])
    @pytest.mark.parametrize(
        "damage, kept",
        [
            ("cannot_open", 0),
            ("not_a_database", 0),
            ("unsupported_format", 0),
            ("damaged_last_page", 1),
        ],
    )
    def test_damaged_database_does_not_hide_other_apps(
        self, tmp_path, caplog, source, damage, kept
    ):
        paths = _create_app_databases(tmp_path, source)
        _damage_database(paths["damaged"], damage)

        m = WebkitResourceLoadStatistics(target_path=str(tmp_path))
        m.is_backup = source == "backup"
        m.is_fs_dump = source == "fs_dump"
        with caplog.at_level(logging.INFO):
            run_module(m)

        found = [result["registrable_domain"] for result in m.results]
        assert found.count("first.example") == ROWS
        assert found.count("last.example") == ROWS
        damaged_count = found.count("damaged.example")
        assert (0 < damaged_count < ROWS) if kept else damaged_count == 0

        warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
        assert len(warnings) == 1
        assert paths["damaged"].as_posix() in warnings[0].replace("\\", "/")
        assert f"({damaged_count} records extracted)" in warnings[0]
        assert caplog.text.count(f"Extracted {ROWS} records from") == 2
