# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import json
import logging
import zipfile
from pathlib import Path
from unittest.mock import Mock

import pytest

from mvt.android.modules.androidqf.aqf_processes import AQFProcesses
from mvt.common.module import run_module

from ..utils import get_android_androidqf, list_files


class TestAndroidqfProcessesAnalysis:
    def test_androidqf_processes(self):
        data_path = get_android_androidqf()
        m = AQFProcesses(target_path=data_path, log=logging)
        files = list_files(data_path)
        parent_path = Path(data_path).absolute().parent.as_posix()
        m.from_dir(parent_path, files)
        run_module(m)
        assert len(m.results) == 15
        assert len(m.timeline) == 0
        assert len(m.alertstore.alerts) == 0

    @pytest.mark.parametrize("name", ["processes.json", "processes.txt"])
    def test_collector_process_command(self, tmp_path, name):
        process = {
            "pid": 42,
            "uid": 10001,
            "ppid": 1,
            "state": "S",
            "filename": "org.example.not",
            "command_line": ["org.example.notes:sync", "extra argument"],
            "env": ["EXAMPLE=unused"],
        }
        (tmp_path / name).write_text(json.dumps([process]), encoding="utf-8")
        module = AQFProcesses()
        module.from_dir(str(tmp_path.parent), list_files(tmp_path))
        module.indicators = Mock()
        module.indicators.check_app_id.return_value = Mock(message="test", ioc=None)
        run_module(module)

        assert module.results == [
            {
                "pid": 42,
                "uid": 10001,
                "ppid": 1,
                "state": "S",
                "command": "org.example.notes:sync",
            }
        ]
        module.indicators.check_app_id.assert_called_once_with("org.example.notes")
        assert len(module.alertstore.alerts) == 1

    @pytest.mark.parametrize("prefix", ["", "acquisition/"])
    def test_collector_filename_in_zip(self, tmp_path, prefix):
        processes = [
            None,
            {"pid": 7, "command_line": None, "filename": "(worker)"},
            {"pid": 8, "command_line": [], "filename": "worker) name"},
        ]
        module = AQFProcesses()
        with zipfile.ZipFile(tmp_path / "acquisition.zip", "w") as archive:
            archive.writestr(prefix + "processes.txt", "PID NAME\n1 init\n")
            archive.writestr(prefix + "processes.json", json.dumps(processes))
            module.from_zip(archive, archive.namelist())
            module.run()
        assert module.results == [
            {"pid": 7, "command": "worker"},
            {"pid": 8, "command": "worker) name"},
        ]

    @pytest.mark.parametrize("data", [b"[", b"null", b"[]", b"{}", b"[{}]"])
    def test_unusable_collector_list_keeps_text_fallback(self, tmp_path, data):
        (tmp_path / "processes.json").write_bytes(data)
        (tmp_path / "ps.txt").write_bytes(b"PID NAME\n1 init\n")
        module = AQFProcesses()
        module.from_dir(str(tmp_path.parent), list_files(tmp_path))
        module.run()
        assert module.results == [{"pid": 1, "command": "init"}]
