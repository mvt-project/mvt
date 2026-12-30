# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import hashlib
import logging
import os
import plistlib
import shutil
import sqlite3

import pytest

from mvt.ios.modules.base import IOSExtraction
from mvt.ios.modules.fs.analytics import Analytics
from mvt.ios.modules.mixed.safari_history import SafariHistory


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_open_sqlite_reads_wal_without_modifying_evidence(tmp_path):
    live_path = tmp_path / "live.db"
    evidence_path = tmp_path / "evidence.db"
    conn = sqlite3.connect(live_path)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA wal_autocheckpoint=0;")
    conn.execute("CREATE TABLE records (value TEXT);")
    conn.commit()
    conn.execute("INSERT INTO records VALUES ('from wal');")
    conn.commit()

    shutil.copy2(live_path, evidence_path)
    shutil.copy2(str(live_path) + "-wal", str(evidence_path) + "-wal")
    conn.close()

    evidence_hash = _sha256(evidence_path)
    wal_hash = _sha256(tmp_path / "evidence.db-wal")
    module = IOSExtraction(file_path=str(evidence_path))
    read_conn = module._open_sqlite_db(str(evidence_path))
    rows = read_conn.execute("SELECT value FROM records;").fetchall()
    read_conn.close()

    assert rows == [("from wal",)]
    assert _sha256(evidence_path) == evidence_hash
    assert _sha256(tmp_path / "evidence.db-wal") == wal_hash
    assert not os.path.exists(str(evidence_path) + "-shm")


def test_analytics_skips_empty_rows_and_continues(tmp_path):
    database_path = tmp_path / "analytics.db"
    conn = sqlite3.connect(database_path)
    for table in ("hard_failures", "soft_failures", "all_events"):
        conn.execute(f"CREATE TABLE {table} (timestamp REAL, data BLOB);")
    conn.execute("INSERT INTO hard_failures VALUES (NULL, NULL);")
    conn.execute(
        "INSERT INTO soft_failures VALUES (?, ?);",
        (1.0, plistlib.dumps({"event": "valid"})),
    )
    conn.commit()
    conn.close()

    module = Analytics(file_path=str(database_path))
    module._extract_analytics_data()

    assert len(module.results) == 1
    assert module.results[0]["event"] == "valid"


HISTORY = ("HomeDomain", "Library/Safari/History.db")


def _file_id(domain, relative_path):
    return hashlib.sha1(f"{domain}-{relative_path}".encode()).hexdigest()


@pytest.fixture
def wal_backup(tmp_path):
    """A backup of a Safari history with a visit which is only in the -wal file."""
    live_path = tmp_path / "live.db"
    conn = sqlite3.connect(live_path)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA wal_autocheckpoint=0;")
    conn.executescript(
        """
        CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT);
        CREATE TABLE history_visits (
            id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL,
            redirect_source INTEGER, redirect_destination INTEGER
        );
        INSERT INTO history_items VALUES (1, 'https://old.example/');
        INSERT INTO history_visits VALUES (1, 1, 700000000, NULL, NULL);
        """
    )
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    conn.execute("INSERT INTO history_items VALUES (2, 'https://new.example/');")
    conn.execute("INSERT INTO history_visits VALUES (2, 2, 700000100, NULL, NULL);")
    conn.commit()

    backup = tmp_path / "backup"
    backup.mkdir()
    manifest = sqlite3.connect(backup / "Manifest.db")
    manifest.execute(
        "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, "
        "relativePath TEXT, flags INTEGER, file BLOB);"
    )
    domain, relative_path = HISTORY
    for suffix in ("", "-wal", "-shm"):
        file_id = _file_id(domain, relative_path + suffix)
        manifest.execute(
            "INSERT INTO Files VALUES (?, ?, ?, 1, NULL);",
            (file_id, domain, relative_path + suffix),
        )
        (backup / file_id[:2]).mkdir(exist_ok=True)
        shutil.copy2(f"{live_path}{suffix}", backup / file_id[:2] / file_id)
    manifest.commit()
    manifest.close()
    conn.close()
    return backup


def _safari_urls(backup):
    module = SafariHistory(target_path=str(backup))
    module.is_backup = True
    module.run()
    return [result["url"] for result in module.results]


def test_backup_wal_is_read_without_modifying_evidence(wal_backup):
    before = {p: _sha256(p) for p in wal_backup.rglob("*") if p.is_file()}

    assert _safari_urls(wal_backup) == ["https://old.example/", "https://new.example/"]

    assert {p: _sha256(p) for p in wal_backup.rglob("*") if p.is_file()} == before


def test_missing_backup_wal_is_reported(wal_backup, caplog):
    wal_id = _file_id(HISTORY[0], HISTORY[1] + "-wal")
    (wal_backup / wal_id[:2] / wal_id).unlink()

    with caplog.at_level(logging.WARNING):
        assert _safari_urls(wal_backup) == ["https://old.example/"]

    assert wal_id in caplog.text
