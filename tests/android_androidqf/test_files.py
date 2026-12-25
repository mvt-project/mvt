# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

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
