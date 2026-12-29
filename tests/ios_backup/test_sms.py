# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
import plistlib
import shutil
import sqlite3
from base64 import b64decode

import pytest

from mvt.common.alerts import AlertLevel
from mvt.common.indicators import Indicators
from mvt.common.module import run_module
from mvt.ios.modules.mixed import sms
from mvt.ios.modules.mixed.sms import SMS, SMS_BACKUP_IDS

from ..utils import get_ios_backup_folder

# Written by NSArchiver on macOS, with the attribute that Messages sets.
ATTRIBUTED_BODY = b64decode(
    (
        "BAtzdHJlYW10eXBlZIHoA4QBQISEhBJOU0F0dHJpYnV0ZWRTdHJpbmcAhIQITlNPYmpl"
        "Y3QAhZKEhIQITlNTdHJpbmcBlIQBKzBQbGVhc2UgY2xpY2sgaGVyZSBodHRwczovL2Jh"
        "ZGJhZGJhZC5leGFtcGxlLm9yZy+GhAJpSQEwkoSEhAxOU0RpY3Rpb25hcnkAlIQBaQGS"
        "hJaWHV9fa0lNTWVzc2FnZVBhcnRBdHRyaWJ1dGVOYW1lhpKEhIQITlNOdW1iZXIAhIQH"
        "TlNWYWx1ZQCUhAEqhJmZAIaGhg=="
    )
)
MUTABLE_ATTRIBUTED_BODY = b64decode(
    (
        "BAtzdHJlYW10eXBlZIHoA4QBQISEhBlOU011dGFibGVBdHRyaWJ1dGVkU3RyaW5nAISE"
        "Ek5TQXR0cmlidXRlZFN0cmluZwCEhAhOU09iamVjdACFkoSEhA9OU011dGFibGVTdHJp"
        "bmcBhIQITlNTdHJpbmcBlYQBKypEw7ZuZXIg8J+lmSBodHRwczovL2JhZGJhZGJhZC5l"
        "eGFtcGxlLm9yZy+GhAJpSQEnkoSEhAxOU0RpY3Rpb25hcnkAlYQBaQGShJiYHV9fa0lN"
        "TWVzc2FnZVBhcnRBdHRyaWJ1dGVOYW1lhpKEhIQITlNOdW1iZXIAhIQHTlNWYWx1ZQCV"
        "hAEqhJubAIaGhg=="
    )
)
# The start of a typedstream, up to the length of its first string.
HEADER = ATTRIBUTED_BODY[: ATTRIBUTED_BODY.index(b"\x84\x01+") + 3]


def _copy_of_sms_db(tmp_path):
    db_path = tmp_path / "sms.db"
    backup_id = SMS_BACKUP_IDS[0]
    shutil.copy(f"{get_ios_backup_folder()}/{backup_id[:2]}/{backup_id}", db_path)
    return db_path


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

    @pytest.mark.parametrize(
        "blob, text",
        [
            (ATTRIBUTED_BODY, "Please click here https://badbadbad.example.org/"),
            (
                MUTABLE_ATTRIBUTED_BODY,
                "D\u00f6ner \U0001f959 https://badbadbad.example.org/",
            ),
            (HEADER + b"\x81\xe6\x00" + b"x" * 230 + b"\x86", "x" * 230),
            (HEADER + b"\x82\x40\x9c\x00\x00" + b"x" * 40000 + b"\x86", "x" * 40000),
            (HEADER + b"\x00\x86", ""),
            (HEADER, ""),
            (HEADER + b"\x81\x01", ""),
            (HEADER + b"\x82\x01\x00\x00", ""),
            (HEADER + b"\x81\xe6\x00" + b"x" * 229, ""),
            (ATTRIBUTED_BODY.split(b".org/")[0], ""),
            (b"\x84\x01+\x04text\x86", ""),
            (b"unknown", ""),
        ],
        ids=[
            "short",
            "mutable",
            "two-bytes",
            "four-bytes",
            "empty",
            "no-length",
            "cut-two-byte-length",
            "cut-four-byte-length",
            "cut-long-text",
            "cut-url",
            "no-typedstream-header",
            "unknown",
        ],
    )
    def test_attributed_body_text(self, blob, text):
        assert sms._attributed_body_text(blob) == text

    @pytest.mark.parametrize("text", [None, ""])
    def test_detection_in_attributed_body(self, indicator_file, tmp_path, text):
        db_path = _copy_of_sms_db(tmp_path)
        conn = sqlite3.connect(db_path)
        conn.execute(
            "UPDATE message SET text = ?, attributedBody = ?", (text, ATTRIBUTED_BODY)
        )
        conn.commit()
        conn.close()

        m = SMS(file_path=str(db_path))
        ind = Indicators(log=logging.getLogger())
        ind.parse_stix2(indicator_file)
        ind.ioc_collections[0]["domains"].append("badbadbad.example.org")
        m.indicators = ind
        run_module(m)

        assert m.results[0]["text"] == (
            "Please click here https://badbadbad.example.org/"
        )
        assert m.results[0]["links"] == ["https://badbadbad.example.org/"]
        assert len(m.alertstore.alerts) == 1

    def test_detection_of_a_link_removed_by_an_edit(self, indicator_file, tmp_path):
        versions = ["Hello", "See https://badbadbad.example.org/", "Hello again"]
        summary_info = plistlib.dumps(
            {
                "ec": {
                    "0": [
                        {
                            "d": 700000000.5 + index,
                            "t": HEADER + bytes([len(text)]) + text.encode() + b"\x86",
                        }
                        for index, text in enumerate(versions)
                    ]
                },
                "ep": [0],
                "otr": {"0": {"lo": 0, "le": 5}},
            },
            fmt=plistlib.FMT_BINARY,
        )
        db_path = _copy_of_sms_db(tmp_path)
        conn = sqlite3.connect(db_path)
        conn.execute(
            "UPDATE message SET text = ?, message_summary_info = ?",
            (versions[-1], summary_info),
        )
        conn.commit()
        conn.close()

        m = SMS(file_path=str(db_path))
        m.indicators = Indicators(log=logging.getLogger())
        m.indicators.parse_stix2(indicator_file)
        m.indicators.ioc_collections[0]["domains"].append("badbadbad.example.org")
        run_module(m)

        (message,) = m.results
        assert message["text"] == "Hello again"
        assert [version["text"] for version in message["edit_history"]] == versions
        assert message["edit_history"][0]["isodate"] == "2023-03-08 20:26:40.500000"
        assert message["links"] == ["https://badbadbad.example.org/"]
        assert len(m.alertstore.alerts) == 1

    @pytest.mark.parametrize(
        "summary_info",
        [b"unknown", plistlib.dumps({"ust": True}), plistlib.dumps({"ec": {"0": [1]}})],
        ids=["no-plist", "not-edited", "unknown-format"],
    )
    def test_message_without_edit_history(self, summary_info):
        assert sms._edit_history(summary_info) == []

    def test_exact_url_indicator(self, indicators_factory, tmp_path):
        db_path = _copy_of_sms_db(tmp_path)
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE message SET text = 'See (https://evil.example.net/a).'")
        conn.commit()
        conn.close()
        m = SMS(file_path=str(db_path))
        m.indicators = indicators_factory()
        m.indicators.ioc_collections[0]["urls"].append("https://evil.example.net/a")

        run_module(m)

        assert m.results[0]["links"] == ["https://evil.example.net/a"]
        (alert,) = m.alertstore.alerts
        assert "suspicious URL" in alert.message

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
