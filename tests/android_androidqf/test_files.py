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
