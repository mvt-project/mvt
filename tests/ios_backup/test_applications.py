# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import plistlib
import time

import pytest

from mvt.ios.modules.mixed.applications import Applications


@pytest.fixture()
def set_timezone(monkeypatch):
    if not hasattr(time, "tzset"):
        pytest.skip("The local timezone can't be changed on this platform")

    def f(name):
        monkeypatch.setenv("TZ", name)
        time.tzset()

    yield f
    monkeypatch.undo()
    time.tzset()


class TestApplicationsModule:
    # POSIX timezone names, which don't depend on the system's timezone database.
    @pytest.mark.parametrize("timezone", ["UTC0", "CET-1", "EST5"])
    def test_purchase_date_is_utc(self, tmp_path, set_timezone, timezone):
        set_timezone(timezone)
        metadata_path = tmp_path / "iTunesMetadata.plist"
        metadata_path.write_bytes(
            plistlib.dumps(
                {
                    "com.apple.iTunesStore.downloadInfo": {
                        "purchaseDate": "2026-08-01T10:00:00Z"
                    }
                }
            )
        )
        m = Applications()

        m._parse_itunes_metadata(str(metadata_path))

        assert m.results[0]["isodate"] == "2026-08-01 10:00:00.000000"
