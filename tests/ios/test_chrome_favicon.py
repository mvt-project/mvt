# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import sqlite3
from contextlib import closing
from unittest.mock import Mock, call

import pytest

from mvt.ios.modules.mixed.chrome_favicon import ChromeFavicon


@pytest.mark.parametrize(
    "updated, requested, expected",
    [
        (float("inf"), 0, None),
        (0, float("-inf"), None),
        ("invalid", 0, None),
        (0, None, None),
        (2**62, 0, 2**62),
    ],
)
def test_favicon_ioc_checks_with_invalid_time(tmp_path, updated, requested, expected):
    path = tmp_path / "Favicons"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(
            """
            CREATE TABLE icon_mapping (id INTEGER, icon_id INTEGER, page_url TEXT);
            CREATE TABLE favicons (id INTEGER, url TEXT);
            CREATE TABLE favicon_bitmaps (
                icon_id INTEGER, last_updated INTEGER, last_requested INTEGER
            );
            INSERT INTO icon_mapping VALUES (1, 1, 'https://a.test'), (2, 2, 'https://b.test');
            INSERT INTO favicons VALUES (1, 'https://a.test/icon'), (2, 'https://b.test/icon');
            INSERT INTO favicon_bitmaps VALUES (2, 0, 11644473600000000);
            """
        )
        db.execute("INSERT INTO favicon_bitmaps VALUES (1, ?, ?)", (updated, requested))
        db.commit()

    module = ChromeFavicon(file_path=str(path))
    module.indicators = Mock()
    module.indicators.check_url.return_value = None
    module.run()
    module.check_indicators()

    undated, valid = module.results
    assert undated["timestamp"] == expected
    assert undated["isodate"] == ""
    assert valid["isodate"] == "1970-01-01 00:00:00.000000"
    assert module.indicators.check_url.call_args_list == [
        call("https://a.test"),
        call("https://a.test/icon"),
        call("https://b.test"),
        call("https://b.test/icon"),
    ]
