# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import hashlib
import json
import zlib

import pytest

from mvt.android.parsers.backup import (
    AndroidBackupParsingError,
    parse_ab_header,
    parse_backup_file,
    parse_sms_file,
    parse_tar_for_sms,
)

from ..utils import get_artifact


class TestBackupParsing:
    def test_parse_incomplete_header(self):
        assert parse_ab_header(b"ANDROID BACKUP\n") == {
            "backup": False,
            "compression": None,
            "version": None,
            "encryption": None,
        }

    def test_parse_truncated_encrypted_header(self):
        with pytest.raises(
            AndroidBackupParsingError, match="Invalid encrypted backup header"
        ):
            parse_backup_file(
                b"ANDROID BACKUP\n5\n0\nAES-256\ntruncated", password="password"
            )

    @pytest.mark.parametrize("fields", [{}, {"date_sent": None}])
    def test_parse_sms_without_date_sent(self, fields):
        messages = [
            {"body": "first", "date": "1735689600000", "date_sent": "0"},
            {"body": "https://example.org/a", "date": "1735689601000", **fields},
            {
                "body": "https://example.org/b",
                "date": "1735689602000",
                "date_sent": "1735689601000",
            },
        ]

        sms = parse_sms_file(zlib.compress(json.dumps(messages).encode()))

        assert [message["direction"] for message in sms] == [
            "received",
            "unknown",
            "sent",
        ]
        assert sms[1]["links"] == ["https://example.org/a"]
        assert sms[2]["links"] == ["https://example.org/b"]

    def test_parsing_noencryption(self):
        file = get_artifact("android_backup/backup.ab")
        with open(file, "rb") as f:
            data = f.read()
        ddata = parse_backup_file(data)

        m = hashlib.sha256()
        m.update(ddata)
        assert (
            m.hexdigest()
            == "ce1ac5009fea5187a9f546b51e1446ba450243ae91d31dc779233ec0937b5d18"
        )
        sms = parse_tar_for_sms(ddata)
        assert isinstance(sms, list)
        assert len(sms) == 2
        assert len(sms[0]["links"]) == 1
        assert sms[0]["links"][0] == "http://google.com"

    def test_parsing_encryption(self):
        file = get_artifact("android_backup/backup2.ab")
        with open(file, "rb") as f:
            data = f.read()
        ddata = parse_backup_file(data, password="123456")

        m = hashlib.sha256()
        m.update(ddata)
        assert (
            m.hexdigest()
            == "f365ace1effbc4902c6aeba241ca61544f8a96ad456c1861808ea87b7dd03896"
        )
        sms = parse_tar_for_sms(ddata)
        assert isinstance(sms, list)
        assert len(sms) == 1
        assert len(sms[0]["links"]) == 1
        assert sms[0]["links"][0] == "https://google.com/"

    def test_parsing_compression(self):
        file = get_artifact("android_backup/backup3.ab")
        with open(file, "rb") as f:
            data = f.read()
        ddata = parse_backup_file(data)

        m = hashlib.sha256()
        m.update(ddata)
        assert (
            m.hexdigest()
            == "33e73df2ede9798dcb3a85c06200ee41c8f52dd2f2e50ffafcceb0407bc13e3a"
        )
        sms = parse_tar_for_sms(ddata)
        assert isinstance(sms, list)
        assert len(sms) == 1
        assert len(sms[0]["links"]) == 1
        assert sms[0]["links"][0] == "https://google.com/"

    def test_parse_sms_without_body(self):
        # The telephony backup agent skips NULL columns, so an SMS with a
        # NULL body has no "body" key at all.
        messages = [
            {"body": "see https://example.org/a", "date": "1735689600000"},
            {"date": "1735689601000"},
            {"body": "see https://example.org/b", "date": "1735689602000"},
        ]
        for message in messages:
            message["date_sent"] = "0"

        sms = parse_sms_file(zlib.compress(json.dumps(messages).encode()))

        assert len(sms) == 3
        assert sms[0]["links"] == ["https://example.org/a"]
        assert sms[1]["links"] is None
        assert sms[2]["links"] == ["https://example.org/b"]
