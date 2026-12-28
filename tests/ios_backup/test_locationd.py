# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import pytest

from mvt.ios.modules.mixed.locationd import LocationdClients

EVENT_TIME = "2021-03-05 12:00:00.000000"


class TestLocationdClientsModule:
    @pytest.mark.parametrize(
        "ioc_type, ioc, fields",
        [
            ("processes", "implant", {"package": "/private/var/tmp/implant"}),
            (
                "processes",
                "com.example.implant",
                {"package": "client", "BundleId": "com.example.implant"},
            ),
            (
                "app_ids",
                "com.example.implant",
                {"package": "client", "BundleId": "com.example.implant"},
            ),
            (
                "file_paths",
                "/private/var/tmp/implant",
                {"package": "client", "BundlePath": "/private/var/tmp/implant"},
            ),
            (
                "file_paths",
                "/private/var/tmp/implant",
                {"package": "client", "Executable": "/private/var/tmp/implant"},
            ),
            (
                "file_paths",
                "/private/var/tmp/implant",
                {"package": "client", "Registered": "/private/var/tmp/implant"},
            ),
        ],
    )
    def test_alert_time(self, indicators_factory, ioc_type, ioc, fields):
        m = LocationdClients()
        m.indicators = indicators_factory(**{ioc_type: [ioc]})
        # Dates which failed to convert are stored as empty strings.
        m.results = [
            {**fields, "ConsumptionPeriodBegin": "", "LocationTimeStopped": EVENT_TIME}
        ]

        m.check_indicators()

        assert [alert.event_time for alert in m.alertstore.alerts] == [EVENT_TIME]

    def test_alert_uses_latest_date(self, indicators_factory):
        m = LocationdClients()
        m.indicators = indicators_factory(processes=["implant"])
        m.results = [
            {
                "package": "/private/var/tmp/implant",
                "ConsumptionPeriodBegin": "2020-01-01 00:00:00.000000",
                "LocationTimeStopped": EVENT_TIME,
                "BeaconRegionTimeStopped": "2020-06-01 00:00:00.000000",
            }
        ]

        m.check_indicators()

        assert [alert.event_time for alert in m.alertstore.alerts] == [EVENT_TIME]

    def test_alert_without_any_date(self, indicators_factory):
        m = LocationdClients()
        m.indicators = indicators_factory(processes=["implant"])
        m.results = [{"package": "/private/var/tmp/implant"}]

        m.check_indicators()

        assert [alert.event_time for alert in m.alertstore.alerts] == [""]
