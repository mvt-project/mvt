# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import json
import logging
from pathlib import Path

import pytest

from mvt.android.modules.androidqf.aqf_files import AQFFiles
from mvt.common.module import run_module

from ..utils import get_android_androidqf, list_files


class TestAndroidqfFilesAnalysis:
    def test_androidqf_files(self):
        data_path = get_android_androidqf()
        m = AQFFiles(target_path=data_path, log=logging)
        files = list_files(data_path)
        parent_path = Path(data_path).absolute().parent.as_posix()
        m.from_dir(parent_path, files)
        run_module(m)
        assert len(m.results) == 3
        assert len(m.timeline) == 6
        assert len(m.alertstore.alerts) == 0

    @pytest.mark.parametrize("content", ["null", "[]", ""])
    def test_empty_files_list(self, content, tmp_path, caplog):
        (tmp_path / "files.json").write_text(content)
        m = AQFFiles(target_path=str(tmp_path))
        m.from_dir(tmp_path.parent.as_posix(), [f"{tmp_path.name}/files.json"])
        with caplog.at_level(logging.INFO):
            run_module(m)

        assert m.results == []
        assert "Found a total of 0 files" in caplog.messages
        assert any(
            record.levelno == logging.WARNING
            and "list of files in this acquisition is empty" in record.getMessage()
            for record in caplog.records
        )
        # run_module() logs a crash of the module as an error.
        assert not [r for r in caplog.records if r.levelno >= logging.ERROR]

    @pytest.mark.parametrize(
        "timezone, expected",
        [
            ("Europe/Paris", "2021-07-18 02:00:00.000000"),
            ("Mars/Olympus_Mons", "2021-07-18 00:00:00.000000"),
            ("../Paris", "2021-07-18 00:00:00.000000"),
        ],
        ids=["known", "unknown", "invalid"],
    )
    def test_file_times_with_device_timezone(self, tmp_path, timezone, expected):
        acquisition = tmp_path / "acquisition"
        acquisition.mkdir()
        (acquisition / "getprop.txt").write_text(
            f"[persist.sys.timezone]: [{timezone}]\n"
        )
        times = dict.fromkeys(
            ["access_time", "changed_time", "modified_time"], 1626566400
        )
        (acquisition / "files.json").write_text(
            json.dumps([{"path": "/sdcard/file", "context": "", **times}])
        )
        m = AQFFiles(target_path=str(acquisition))
        m.from_dir(str(tmp_path), ["acquisition/getprop.txt", "acquisition/files.json"])
        run_module(m)

        assert [result["modified_time"] for result in m.results] == [expected]

    def test_frida_files(self, tmp_path, indicators_factory):
        times = dict.fromkeys(["access_time", "changed_time", "modified_time"], 0)
        paths = {
            "/data/local/tmp/frida-server-17.32.3-android-x86_64": "-rwxr-xr-x",
            "/data/local/tmp/frida-helper-c26e9efd73f54eac.dex": "-rw-r--r--",
            "/data/local/tmp/other-tool": "-rwxr-xr-x",
            "/sdcard/Download/libfrida-gadget.so": "-rw-rw----",
            "/sdcard/frida-notes/readme.txt": "-rw-rw----",
        }
        files = [
            {"path": path, "mode": mode, "context": "", **times}
            for path, mode in paths.items()
        ]
        (tmp_path / "files.json").write_text(json.dumps(files))
        m = AQFFiles(target_path=str(tmp_path))
        m.from_dir(tmp_path.parent.as_posix(), [f"{tmp_path.name}/files.json"])
        m.indicators = indicators_factory()
        run_module(m)

        alerts = {
            alert.event["path"]: alert.level.name for alert in m.alertstore.alerts
        }
        assert alerts == {
            "/data/local/tmp/frida-server-17.32.3-android-x86_64": "MEDIUM",
            "/data/local/tmp/frida-helper-c26e9efd73f54eac.dex": "MEDIUM",
            "/data/local/tmp/other-tool": "HIGH",
            "/sdcard/Download/libfrida-gadget.so": "MEDIUM",
        }
