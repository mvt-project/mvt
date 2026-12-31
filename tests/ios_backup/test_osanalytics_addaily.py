# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import pytest

from mvt.ios.modules.mixed.osanalytics_addaily import OSAnalyticsADDaily


class TestOSAnalyticsADDailyModule:
    @pytest.mark.parametrize("ioc_type", ["processes", "app_ids"])
    def test_detection(self, indicators_factory, ioc_type):
        m = OSAnalyticsADDaily()
        m.indicators = indicators_factory(**{ioc_type: ["com.example.implant"]})
        m.results = [
            {"package": "com.example.app", "ts": "2021-03-05 12:00:00.000000"},
            {"package": "com.example.implant", "ts": "2021-03-06 12:00:00.000000"},
        ]

        m.check_indicators()

        assert [alert.event["package"] for alert in m.alertstore.alerts] == [
            "com.example.implant"
        ]
