# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import os
from datetime import datetime, timezone

import pytest

from mvt.android.modules.androidqf.aqf_log_timestamps import AQFLogTimestamps


@pytest.mark.parametrize("local_timezone", ["UTC0", "CET-1", "EST5"])
@pytest.mark.parametrize(
    "device_timezone, expected",
    [
        ("Asia/Tokyo", "2026-08-01 19:00:00.000000"),
        ("Not/AZone", "2026-08-01 10:00:00.000000"),
        (None, "2026-08-01 10:00:00.000000"),
    ],
)
def test_directory_times_use_device_timezone(
    tmp_path, set_timezone, local_timezone, device_timezone, expected
):
    set_timezone(local_timezone)
    log_path = tmp_path / "acquisition" / "logs" / "example.log"
    log_path.parent.mkdir(parents=True)
    log_path.touch()
    modified = datetime(2026, 8, 1, 10, tzinfo=timezone.utc).timestamp()
    os.utime(log_path, (modified, modified))
    files = ["acquisition/logs/example.log"]
    if device_timezone:
        (tmp_path / "acquisition" / "getprop.txt").write_text(
            f"[persist.sys.timezone]: [{device_timezone}]\n", encoding="utf-8"
        )
        files.append("acquisition/getprop.txt")
    m = AQFLogTimestamps()
    m.from_dir(str(tmp_path), files)

    m.run()

    assert m.results == [
        {"path": "acquisition/logs/example.log", "modified_time": expected}
    ]
