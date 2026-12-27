# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2022 Claudio Guarnieri.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import json
import logging
import os
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from mvt.common.log import MVTLogHandler
from mvt.common.utils import (
    CustomJSONEncoder,
    check_for_links,
    convert_chrometime_to_datetime,
    convert_datetime_to_iso,
    convert_datetime_to_local_iso,
    convert_mactime_to_iso,
    convert_unix_to_iso,
    convert_unix_to_utc_datetime,
    generate_hashes_from_path,
    get_sha256_from_file_path,
    get_zoneinfo_or_utc,
    init_logging,
    set_verbose_logging,
)

from ..utils import get_artifact_folder

TEST_DATE_EPOCH = 1626566400
TEST_DATE_ISO = "2021-07-18 00:00:00.000000"
TEST_DATE_MAC = TEST_DATE_EPOCH - 978307200


class TestDateConversions:
    def test_convert_unix_to_iso(self):
        assert convert_unix_to_iso(TEST_DATE_EPOCH) == TEST_DATE_ISO

    def test_convert_mactime_to_iso(self):
        assert convert_mactime_to_iso(TEST_DATE_MAC) == TEST_DATE_ISO

    def test_convert_chrometime_to_datetime(self):
        chrome_epoch_offset = 11644473600
        converted = convert_chrometime_to_datetime(
            (TEST_DATE_EPOCH + chrome_epoch_offset) * 1000000
        )
        assert converted == datetime(2021, 7, 18, 0, 0, 0)

    def test_convert_chrometime_out_of_range(self):
        # A corrupt history database can hold any integer. The conversion
        # must not raise, so one bad row does not abort the whole module.
        assert convert_chrometime_to_datetime(10**20) is None
        assert convert_chrometime_to_datetime(2**62) is None
        assert convert_chrometime_to_datetime(-(2**62)) is None
        assert convert_datetime_to_iso(convert_chrometime_to_datetime(2**62)) == ""

    def test_convert_unix_to_utc_datetime(self):
        converted = convert_unix_to_utc_datetime(TEST_DATE_EPOCH)
        assert converted.year == 2021
        assert converted.month == 7
        assert converted.day == 18

    def test_convert_datetime_to_local_iso(self):
        converted = convert_unix_to_utc_datetime(TEST_DATE_EPOCH)
        assert (
            convert_datetime_to_local_iso(converted, ZoneInfo("Europe/Paris"))
            == "2021-07-18 02:00:00.000000"
        )

    def test_convert_datetime_at_the_limit_to_local_iso(self):
        latest = datetime.max.replace(tzinfo=timezone.utc)
        assert (
            convert_datetime_to_local_iso(latest, ZoneInfo("Asia/Tokyo"))
            == "9999-12-31 23:59:59.999999"
        )

    @pytest.mark.parametrize(
        "name, expected, warnings",
        [
            ("Europe/Paris", ZoneInfo("Europe/Paris"), 0),
            (None, timezone.utc, 0),
            ("", timezone.utc, 0),
            ("Mars/Olympus_Mons", timezone.utc, 1),
            ("../Paris", timezone.utc, 1),
            ("Europe", timezone.utc, 1),
        ],
        ids=["known", "missing", "empty", "unknown", "malformed", "directory"],
    )
    def test_get_zoneinfo_or_utc(self, caplog, name, expected, warnings):
        assert get_zoneinfo_or_utc(name, logging.getLogger("test")) == expected
        assert caplog.text.count("Unknown device timezone") == warnings

    def test_convert_datetime_to_iso(self):
        converted = convert_unix_to_utc_datetime(TEST_DATE_EPOCH)
        assert convert_datetime_to_iso(converted) == TEST_DATE_ISO

    def test_convert_timezone_aware_to_iso(self):
        assert (
            convert_datetime_to_iso(
                datetime.strptime("2024-09-30 11:21:20+0200", "%Y-%m-%d %H:%M:%S%z")
            )
            == "2024-09-30 09:21:20.000000"
        )


URL = "https://evil.com/a"


class TestCheckForLinks:
    @pytest.mark.parametrize(
        "text",
        [
            URL,
            f"See ({URL}).",
            f"Go to {URL}.",
            f"Go to {URL}, now",
            f"Look at {URL}!!!",
            f"Is it {URL}?",
            f"This is {URL}: open it",
            f"Wait for {URL}\u2026",
            f"\u201c{URL}\u201d",
            f"\u201e{URL}\u201c.",
            f"\u2018{URL}\u2019",
            f"\u00ab{URL}\u00bb",
            f"'{URL}', see you there",
            f"<{URL}>",
            f"[Click here]({URL}).",
            f'<a href="{URL}">Click here</a>',
            f'{{"url":"{URL}"}}',
            f'{{"url":"{URL}","method":"GET"}}',
            f'{{\\"url\\":\\"{URL}\\"}}',
            f"{{'url': ['{URL}']}}",
        ],
    )
    def test_text_around_url(self, text):
        assert check_for_links(text) == [URL]

    @pytest.mark.parametrize(
        "url",
        [
            f"{URL}_(1)",
            "http://[2001:db8::1]",
            f"{URL}?a=1&b[]=2#c",
            f"{URL}/?q=what?&t=1:2!3",
            f"{URL}/",
            "HTTPS://EVIL.COM/A",
        ],
    )
    def test_url_is_unchanged(self, url):
        assert check_for_links(url) == [url]
        assert check_for_links(f"({url}).") == [url]

    @pytest.mark.parametrize(
        "text", [f'["{URL}/1","{URL}/2"]', f"{URL}/1\n{URL}/2.", f"<{URL}/1><{URL}/2>"]
    )
    def test_multiple_urls(self, text):
        assert check_for_links(text) == [f"{URL}/1", f"{URL}/2"]

    @pytest.mark.parametrize("text", ["", "evil.com/a", "https://", "https://..."])
    def test_no_url(self, text):
        assert check_for_links(text) == []


class TestHashes:
    def test_hash_from_file(self):
        path = os.path.join(get_artifact_folder(), "androidqf", "backup.ab")
        sha256 = get_sha256_from_file_path(path)
        assert (
            sha256 == "f0e32fe8a7fd5ac0e2de19636d123c0072e979396986139ba2bc49ec385dc325"
        )

    def test_hash_from_folder(self):
        path = os.path.join(get_artifact_folder(), "androidqf")
        hashes = list(generate_hashes_from_path(path, logging))
        assert len(hashes) == 8
        # Sort the files to have reliable order for tests.
        hashes = sorted(hashes, key=lambda x: x["file_path"])
        assert hashes[0]["file_path"] == os.path.join(path, "backup.ab")
        assert (
            hashes[0]["sha256"]
            == "f0e32fe8a7fd5ac0e2de19636d123c0072e979396986139ba2bc49ec385dc325"
        )
        assert hashes[1]["file_path"] == os.path.join(path, "dumpsys.txt")

        # This needs to be updated when we add or edit files in AndroidQF folder
        assert (
            hashes[1]["sha256"]
            == "9fb6396b64cfff30e2a459a64496d3c1386926d09edd68be2d878de45fa7b3a9"
        )


class TestCustomJSONEncoder:
    def test__normal_input(self):
        assert json.dumps({"a": "b"}, cls=CustomJSONEncoder) == '{"a": "b"}'

    def test__datetime_object(self):
        assert (
            json.dumps(
                {"timestamp": datetime(2023, 11, 13, 12, 21, 49, 727467)},
                cls=CustomJSONEncoder,
            )
            == '{"timestamp": "2023-11-13 12:21:49.727467"}'
        )

    def test__bytes_non_utf_8(self):
        assert (
            json.dumps({"identifier": b"\xa8\xa9"}, cls=CustomJSONEncoder)
            == """{"identifier": "\\\\xa8\\\\xa9"}"""
        )

    def test__bytes_valid_utf_8(self):
        assert (
            json.dumps({"name": "家".encode()}, cls=CustomJSONEncoder)
            == '{"name": "\\u5bb6"}'
        )


class TestInitLogging:
    def test__init_logging_is_idempotent(self):
        # Loaded module packages may import an MVT CLI module, which calls
        # init_logging() again at import time. A second call must not add
        # a duplicate console handler.
        log = logging.getLogger("mvt")
        init_logging()
        handler_count = sum(
            isinstance(handler, MVTLogHandler) for handler in log.handlers
        )
        init_logging()
        assert (
            sum(isinstance(handler, MVTLogHandler) for handler in log.handlers)
            == handler_count
        )

    def test_verbose_logging_finds_the_console_handler_among_others(self):
        # Something else may have attached a handler to the "mvt" logger
        # before MVT did, so the console handler is not always the first.
        log = logging.getLogger("mvt")
        init_logging()
        foreign_handler = logging.NullHandler()
        foreign_handler.setLevel(logging.CRITICAL)
        log.handlers.insert(0, foreign_handler)

        try:
            set_verbose_logging(True)
            console_handlers = [
                handler
                for handler in log.handlers
                if isinstance(handler, MVTLogHandler)
            ]
            assert console_handlers
            assert all(handler.level == logging.DEBUG for handler in console_handlers)
            assert foreign_handler.level == logging.CRITICAL

            set_verbose_logging(False)
            assert all(handler.level == logging.INFO for handler in console_handlers)
            assert foreign_handler.level == logging.CRITICAL
        finally:
            log.handlers.remove(foreign_handler)
