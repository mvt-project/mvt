# Mobile Verification Toolkit (MVT)
# Copyright (c) 2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import csv

from mvt.common.module import save_timeline


def test_timeline_has_no_blank_rows_on_windows(tmp_path, windows_newlines):
    timeline_path = tmp_path / "timeline.csv"
    data = "first line\nsecond line"

    save_timeline(
        [
            {
                "timestamp": "2026-01-01 00:00:00",
                "module": "sms",
                "event": "received",
                "data": data,
            }
        ],
        str(timeline_path),
    )

    with open(timeline_path, encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))

    assert rows == [
        ["UTC Timestamp", "Plugin", "Event", "Description"],
        ["2026-01-01 00:00:00", "sms", "received", data],
    ]
