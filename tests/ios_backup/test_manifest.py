# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import gc
import logging
import os
import plistlib
import shutil
import sqlite3
import warnings
from pathlib import Path

import pytest

from mvt.common.indicators import Indicators
from mvt.common.module import run_module
from mvt.ios.modules.base import IOSExtraction
from mvt.ios.modules.backup.manifest import Manifest

from ..utils import get_ios_backup_folder

# fileID of HomeDomain::Library/SMS/sms.db in the test backup. It is one of the
# few files the test backup actually stores.
SMS_FILE_ID = "3d0d7e5fb2ce288813306e4d4636395e047a3d28"


@pytest.fixture
def backup_without_stored_files(tmp_path):
    """A copy of the test backup with every stored file removed.

    The test backup only ships a handful of the files its manifest lists, so
    dropping what it does store leaves a backup where every regular file the
    manifest mentions is missing from the folder.
    """
    backup_path = tmp_path / "backup"
    shutil.copytree(get_ios_backup_folder(), backup_path)

    for file_id_folder in backup_path.iterdir():
        if not file_id_folder.is_dir():
            continue
        for backup_file in file_id_folder.iterdir():
            backup_file.unlink()

    return str(backup_path)


def _mbfile(root=1, **fields):
    """Create the archived metadata of a file, as in the "file" column."""
    archived = {
        "Birth": 1610674669,
        "LastModified": 1610674670,
        "LastStatusChange": 1610674671,
        "Mode": 0o100644,
        "UserID": 0,
        "GroupID": 0,
        "Size": 0,
        "ProtectionClass": 3,
        **fields,
    }
    for key in [key for key, value in archived.items() if value is None]:
        del archived[key]
    objects = ["$null", *["unused"] * (root - 1), archived]
    for key in ("Target", "EncryptionKey"):
        if isinstance(archived.get(key), (str, dict)):
            objects.append(archived[key])
            archived[key] = plistlib.UID(len(objects) - 1)
    return plistlib.dumps(
        {"$top": {"root": plistlib.UID(root)}, "$objects": objects},
        fmt=plistlib.FMT_BINARY,
    )


def _run_manifest(tmp_path, *files, indicators=None):
    """Run the module on a backup with only these (path, flags, metadata) files."""
    conn = sqlite3.connect(tmp_path / "Manifest.db")
    conn.execute("CREATE TABLE Files (fileID, domain, relativePath, flags, file);")
    conn.executemany(
        "INSERT INTO Files VALUES (?, 'HomeDomain', ?, ?, ?);",
        [(f"{i:040x}", *file) for i, file in enumerate(files)],
    )
    conn.commit()
    conn.close()

    m = Manifest(target_path=str(tmp_path))
    if indicators:
        m.indicators = Indicators(log=logging.getLogger())
        collection = m.indicators._new_collection("1", "test", "", "test.stix2", "")
        m.indicators.ioc_collections = [{**collection, **indicators}]
    run_module(m)
    return m


class TestIOSExtraction:
    @pytest.mark.parametrize("link_directory", [False, True], ids=["file", "directory"])
    @pytest.mark.parametrize("inside_backup", [False, True], ids=["outside", "inside"])
    def test_stored_file_inventory_matches_symlink_resolution(
        self, tmp_path, link_directory, inside_backup
    ):
        backup_path = tmp_path / "backup"
        backup_path.mkdir()
        destination = (backup_path if inside_backup else tmp_path) / "contents"
        destination.mkdir()
        (destination / SMS_FILE_ID).write_bytes(b"backup file")
        bucket = backup_path / SMS_FILE_ID[:2]
        try:
            if link_directory:
                bucket.symlink_to(destination, target_is_directory=True)
            else:
                bucket.mkdir()
                (bucket / SMS_FILE_ID).symlink_to(destination / SMS_FILE_ID)
        except OSError:
            pytest.skip("creating symbolic links is not permitted on this system")

        m = IOSExtraction(target_path=str(backup_path))
        assert bool(m._get_backup_file_from_id(SMS_FILE_ID)) is inside_backup
        assert m._get_stored_backup_file_ids() == (
            {SMS_FILE_ID} if inside_backup else set()
        )

    def test_get_backup_files_from_manifest_closes_connection(self):
        m = IOSExtraction(target_path=get_ios_backup_folder())

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            files = list(m._get_backup_files_from_manifest(domain="CameraRollDomain"))
            gc.collect()

        assert files
        assert not [
            warning
            for warning in caught
            if issubclass(warning.category, ResourceWarning)
            and "unclosed database" in str(warning.message)
        ]


class TestManifestModule:
    def test_manifest(self):
        m = Manifest(target_path=get_ios_backup_folder())
        run_module(m)
        assert len(m.results) == 3721
        assert len(m.timeline) == 5881
        assert len(m.alertstore.alerts) == 0

    def test_manifest_flags_the_files_missing_from_an_incomplete_backup(self):
        m = Manifest(target_path=get_ios_backup_folder())
        run_module(m)

        missing = [result for result in m.results if result.get("missing")]
        # The test backup only stores a handful of the files its manifest
        # lists, and every one of the rest is a regular file (flags 1).
        assert len(missing) == 1079
        assert all(result["flags"] == 1 for result in missing)

        stored = [result for result in m.results if result["file_id"] == SMS_FILE_ID]
        assert len(stored) == 1
        assert "missing" not in stored[0]

    def test_manifest_flags_every_stored_file_removed_from_the_backup_folder(
        self, backup_without_stored_files
    ):
        m = Manifest(target_path=backup_without_stored_files)
        run_module(m)

        missing = [result for result in m.results if result.get("missing")]
        assert len(missing) == 1089

    def test_manifest_flags_a_file_removed_from_the_backup_folder(self, tmp_path):
        backup_path = tmp_path / "backup"
        shutil.copytree(get_ios_backup_folder(), backup_path)
        (backup_path / SMS_FILE_ID[:2] / SMS_FILE_ID).unlink()

        m = Manifest(target_path=str(backup_path))
        run_module(m)

        removed = [result for result in m.results if result["file_id"] == SMS_FILE_ID]
        assert len(removed) == 1
        assert removed[0]["missing"] is True

    @pytest.mark.parametrize("failed_folder", ["", "3d"], ids=["root", "bucket"])
    def test_manifest_skips_missing_check_when_inventory_fails(
        self, monkeypatch, caplog, failed_folder
    ):
        backup_path = Path(get_ios_backup_folder())
        failed_path = backup_path / failed_folder
        scandir = os.scandir

        def fail_listing(path):
            if Path(path) == failed_path:
                raise PermissionError("cannot list backup folder")
            return scandir(path)

        monkeypatch.setattr(os, "scandir", fail_listing)
        m = Manifest(target_path=str(backup_path))
        with caplog.at_level(logging.INFO):
            m.run()

        assert len(m.results) == 3721
        assert m._get_backup_file_from_id(SMS_FILE_ID) is not None
        assert all("missing" not in result for result in m.results)
        assert "Skipping the missing-file check" in caplog.text
        assert "The backup might be incomplete" not in caplog.text

    def test_manifest_ignores_unreadable_unrelated_folders(self, tmp_path, monkeypatch):
        backup_path = tmp_path / "backup"
        shutil.copytree(get_ios_backup_folder(), backup_path)
        unrelated = backup_path / "notes"
        unrelated.mkdir()
        scandir = os.scandir

        def fail_listing(path):
            if Path(path) == unrelated:
                raise PermissionError("cannot list unrelated folder")
            return scandir(path)

        monkeypatch.setattr(os, "scandir", fail_listing)
        m = Manifest(target_path=str(backup_path))
        m.run()

        assert sum(bool(result.get("missing")) for result in m.results) == 1079
        stored = next(
            result for result in m.results if result["file_id"] == SMS_FILE_ID
        )
        assert "missing" not in stored

    @pytest.mark.parametrize("wrong_folder", ["ab", "notes"])
    def test_manifest_flags_files_in_the_wrong_folder(self, tmp_path, wrong_folder):
        backup_path = tmp_path / "backup"
        shutil.copytree(get_ios_backup_folder(), backup_path)
        destination = backup_path / wrong_folder
        destination.mkdir(exist_ok=True)
        (backup_path / SMS_FILE_ID[:2] / SMS_FILE_ID).rename(destination / SMS_FILE_ID)

        m = Manifest(target_path=str(backup_path))
        m.run()

        assert m._get_backup_file_from_id(SMS_FILE_ID) is None
        moved = next(result for result in m.results if result["file_id"] == SMS_FILE_ID)
        assert moved["missing"] is True
        assert sum(bool(result.get("missing")) for result in m.results) == 1080

    def test_detection(self, indicator_file):
        m = Manifest(target_path=get_ios_backup_folder())
        ind = Indicators(log=logging.getLogger())
        ind.parse_stix2(indicator_file)
        ind.ioc_collections[0]["file_names"].append("com.apple.CoreBrightness.plist")
        m.indicators = ind
        run_module(m)
        assert len(m.alertstore.alerts) == 1

    def test_symlink_targets_of_a_real_backup(self):
        m = Manifest(target_path=get_ios_backup_folder())
        run_module(m)

        links = [result for result in m.results if result["flags"] == 4]
        assert len(links) == 14
        assert all(link["symlink_target"] for link in links)
        assert all("symlink_target" not in r for r in m.results if r["flags"] != 4)

        target = "/var/db/timezone/zoneinfo/Europe/London"
        assert target in [link["symlink_target"] for link in links]
        assert any(
            f"timezone/localtime -> {target} - " in entry["data"]
            for entry in m.timeline
        )

    def test_encryption_key_is_not_in_the_results(self):
        m = Manifest(target_path=get_ios_backup_folder())
        run_module(m)

        # The test backup was encrypted, so each regular file has a key.
        for result in m.results:
            assert result["has_encryption_key"] is (result["flags"] == 1)
            assert isinstance(result["protection_class"], int)
            assert isinstance(result["group"], int)
            assert not any(
                isinstance(value, (bytes, dict)) for value in result.values()
            )

    def test_metadata_of_an_unencrypted_backup(self, tmp_path):
        m = _run_manifest(tmp_path, ("a", 1, _mbfile()))
        result = m.results[0]
        assert result["has_encryption_key"] is False
        assert result["protection_class"] == 3
        assert result["owner"] == result["group"] == result["size"] == 0
        assert result["mode"] == "0o100644"

    def test_metadata_root_can_be_at_any_position(self, tmp_path):
        data = _mbfile(root=2, Target="/var/a", EncryptionKey={"NS.data": b"secret"})
        result = _run_manifest(tmp_path, ("a", 4, data)).results[0]
        assert result["modified"].startswith("2021-01-15 01:37:50")
        assert result["symlink_target"] == "/var/a"
        assert result["has_encryption_key"] is True

    def test_missing_and_malformed_metadata(self, tmp_path):
        m = _run_manifest(
            tmp_path,
            ("no_mode", 1, _mbfile(Mode=None)),
            ("no_birth", 1, _mbfile(Birth=None)),
            ("bad_target", 4, _mbfile(Target=plistlib.UID(99))),
            ("null_target", 4, _mbfile(Target=plistlib.UID(0))),
            ("not_a_plist", 1, b"damaged"),
            ("intact", 1, _mbfile()),
        )
        results = {result["relative_path"]: result for result in m.results}
        assert len(results) == 6
        for name in ("no_mode", "no_birth", "bad_target", "null_target", "intact"):
            assert results[name]["modified"].startswith("2021-01-15 01:37:50")
            assert "symlink_target" not in results[name]
        assert results["no_mode"]["mode"] == ""
        assert results["no_birth"]["created"] == ""
        assert "modified" not in results["not_a_plist"]
        assert all(entry["timestamp"] for entry in m.timeline)

    @pytest.mark.parametrize(
        "target, indicator",
        [
            ("/private/var/db/implant/bin", "/private/var/db/implant/"),
            ("/var/db/implant", "/private/var/db/implant/"),
            ("/private/var/db/implant/bin", "/var/db/implant"),
            ("../../implant/bin", "/implant"),
        ],
    )
    def test_symlink_target_matches_file_path_indicator(
        self, tmp_path, target, indicator
    ):
        # The target does not exist in the backup.
        m = _run_manifest(
            tmp_path,
            ("Library/Caches/link", 4, _mbfile(Target=target)),
            ("Library/Caches/other", 4, _mbfile(Target="/var/db/other")),
            indicators={"file_paths": [indicator]},
        )
        assert len(m.alertstore.alerts) == 1
        alert = m.alertstore.alerts[0]
        assert f'"Library/Caches/link" points to "{target}"' in alert.message
        assert alert.matched_indicator.value == indicator
        assert alert.event["symlink_target"] == target

    @pytest.mark.parametrize(
        "path, target, link_matches, target_matches",
        [
            ("Library/implant", "/var/db/other", True, False),
            ("Library/other", "/var/db/implant", False, True),
            ("Library/implant", "/var/db/implant", True, True),
        ],
    )
    def test_symlink_raises_one_alert_that_tells_what_matched(
        self, tmp_path, path, target, link_matches, target_matches
    ):
        m = _run_manifest(
            tmp_path,
            (path, 4, _mbfile(Target=target)),
            indicators={"file_names": ["implant"]},
        )
        assert len(m.alertstore.alerts) == 1
        message = m.alertstore.alerts[0].message
        assert message.startswith("Found a known suspicious file name") is link_matches
        assert ("points to" in message) is target_matches
