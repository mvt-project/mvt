# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging

import pytest

from mvt.common.alerts import AlertLevel
from mvt.common.indicators import Indicators
from mvt.common.module import run_module
from mvt.ios.modules.mixed.sms import SMS

from ..utils import get_ios_backup_folder


class TestSMSModule:
    def test_sms(self):
        m = SMS(target_path=get_ios_backup_folder())
        run_module(m)
        assert len(m.results) == 1
        assert len(m.timeline) == 2
        assert m.url_results == [
            {
                "url": "https://badbadbad.example.org/",
                "expanded_url": None,
                "timestamp": "2019-08-29 23:13:30.000000",
                "source": "sms",
            }
        ]
        assert len(m.alertstore.alerts) == 0

    def test_detection(self, indicator_file):
        m = SMS(target_path=get_ios_backup_folder())
        ind = Indicators(log=logging.getLogger())
        ind.parse_stix2(indicator_file)
        # Adds a file that exists in the manifest.
        ind.ioc_collections[0]["domains"].append("badbadbad.example.org")
        m.indicators = ind
        run_module(m)
        assert len(m.alertstore.alerts) == 1

    def test_detection_batches_urls_and_preserves_event(self, indicator_file, mocker):
        results = [
            {
                "text": "first",
                "links": ["http://example.com/thisisbad"],
            },
            {
                "text": "second",
                "links": ["https://github.com"],
            },
        ]
        m = SMS(results=results)
        ind = Indicators(log=logging.getLogger())
        ind.parse_stix2(indicator_file)
        batch_check = mocker.spy(ind, "check_url_batches")
        m.indicators = ind

        m.check_indicators()

        batch_check.assert_called_once_with(
            [
                ["http://example.com/thisisbad"],
                ["https://github.com"],
            ]
        )
        assert len(m.alertstore.alerts) == 1
        assert m.alertstore.alerts[0].event is results[0]

    def test_timeline_direction(self):
        record = {
            "text": "hello",
            "service": "SMS",
            "guid": "guid",
            "phone_number": "123",
            "account": "account",
            "isodate": "2026-01-01 10:00:00",
            "isodate_read": "2026-01-01 10:01:00",
        }
        m = SMS(
            results=[
                {**record, "direction": "sent"},
                {**record, "direction": "received"},
            ]
        )
        m.to_timeline()

        sent = 'SMS: guid "hello" to 123 (account)'
        received = 'SMS: guid "hello" from 123 (account)'
        assert {(e["event"], e["data"]) for e in m.timeline} == {
            ("sms_sent", sent),
            ("sms_received", received),
            ("sms_read", sent),
            ("sms_read", received),
        }

    @pytest.mark.parametrize(
        "text",
        [
            "ALERT: State-sponsored attackers may be targeting your iPhone",
            "ALERT: Apple detected a targeted mercenary spyware attack against your iPhone",
        ],
    )
    def test_apple_warning_direction(self, text):
        timestamp = "2026-01-01 10:00:00"
        record = {"text": text, "isodate": timestamp}
        sent = {**record, "direction": "sent"}
        received = {**record, "direction": "received"}
        m = SMS(results=[sent, received])

        m.check_indicators()

        outgoing, incoming = m.alertstore.alerts
        assert outgoing.level == incoming.level == AlertLevel.HIGH
        assert outgoing.event is sent
        assert incoming.event is received
        assert outgoing.message == (
            f"Sent message containing Apple spyware warning text on {timestamp}"
        )
        assert incoming.message == (
            f"Apple warning about state-sponsored attack received on {timestamp}"
        )

    def test_sent_warning_still_matches_url(self, indicator_file):
        record = {
            "text": "ALERT: State-sponsored attackers may be targeting your iPhone "
            "http://example.com/thisisbad",
            "links": ["http://example.com/thisisbad"],
            "direction": "sent",
            "isodate": "2026-01-01 10:00:00",
        }
        m = SMS(results=[record])
        ind = Indicators(log=logging.getLogger())
        ind.parse_stix2(indicator_file)
        m.indicators = ind

        m.check_indicators()

        warning, match = m.alertstore.alerts
        assert warning.level == AlertLevel.HIGH
        assert match.level == AlertLevel.CRITICAL
        assert match.event is record
