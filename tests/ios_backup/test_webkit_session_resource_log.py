# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import datetime
import plistlib

import pytest

from mvt.ios.modules.mixed.webkit_session_resource_log import WebkitSessionResourceLog

LAST_SEEN = datetime.datetime(2021, 3, 6, 12, 0, 0)
LAST_INTERACTION = datetime.datetime(2021, 3, 5, 12, 0, 0)


class TestWebkitSessionResourceLogModule:
    @pytest.mark.parametrize(
        "dates, expected",
        [
            (
                {"lastSeen": LAST_SEEN, "mostRecentUserInteraction": LAST_INTERACTION},
                "2021-03-06 12:00:00.000000",
            ),
            (
                {"mostRecentUserInteraction": LAST_INTERACTION},
                "2021-03-05 12:00:00.000000",
            ),
            ({}, ""),
        ],
    )
    def test_alert_time(self, tmp_path, indicators_factory, dates, expected):
        log_path = tmp_path / "full_browsing_session_resourceLog.plist"
        log_path.write_bytes(
            plistlib.dumps(
                {
                    "browsingStatistics": [
                        {"PrevalentResourceOrigin": "implant.example", **dates}
                    ]
                }
            )
        )
        m = WebkitSessionResourceLog()
        m.indicators = indicators_factory(domains=["implant.example"])
        m.results = {"resourceLog": m._extract_browsing_stats(log_path)}

        m.check_indicators()

        # One alert for the matching domain and one for the redirect path.
        assert [alert.event_time for alert in m.alertstore.alerts] == [
            expected,
            expected,
        ]
