# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import json
import logging
import os
import shutil
import threading

import pytest
import requests

from mvt.common.config import settings
from mvt.common.indicators import Indicators
from ..utils import get_artifact_folder


class TestIndicators:
    def test_parse_stix2(self, indicator_file):
        ind = Indicators(log=logging)
        ind.load_indicators_files([indicator_file], load_default=False)
        assert len(ind.ioc_collections) == 1
        assert ind.ioc_collections[0]["count"] == 9
        assert len(ind.ioc_collections[0]["domains"]) == 2
        assert len(ind.ioc_collections[0]["emails"]) == 1
        assert len(ind.ioc_collections[0]["file_names"]) == 1
        assert len(ind.ioc_collections[0]["processes"]) == 1
        assert len(ind.ioc_collections[0]["android_property_names"]) == 1
        assert len(ind.ioc_collections[0]["files_sha256"]) == 1
        assert len(ind.ioc_collections[0]["files_sha1"]) == 1
        assert len(ind.ioc_collections[0]["urls"]) == 1

    def test_parse_stix2_amnesty(self):
        """
        STIX2 file from
        https://github.com/AmnestyTech/investigations/blob/master/2021-12-16_cytrox/cytrox.stix2
        """
        ind = Indicators(log=logging)
        file = os.path.join(get_artifact_folder(), "stix2", "cytrox.stix2")
        ind.load_indicators_files([file], load_default=False)
        assert len(ind.ioc_collections) == 1
        assert ind.ioc_collections[0]["count"] == 343
        assert len(ind.ioc_collections[0]["domains"]) == 336
        assert len(ind.ioc_collections[0]["emails"]) == 0
        assert len(ind.ioc_collections[0]["file_names"]) == 0
        assert len(ind.ioc_collections[0]["file_paths"]) == 6
        assert len(ind.ioc_collections[0]["ios_profile_ids"]) == 1
        assert len(ind.ioc_collections[0]["processes"]) == 0
        assert len(ind.ioc_collections[0]["android_property_names"]) == 0
        assert len(ind.ioc_collections[0]["urls"]) == 0

    def test_parse_stix2_otx(self):
        """
        STIX2 file from OTX Pulse
        https://otx.alienvault.com/pulse/638cd3ee5e5f019f84f9e0ea
        """
        ind = Indicators(log=logging)
        file = os.path.join(
            get_artifact_folder(), "stix2", "638cd3ee5e5f019f84f9e0ea.json"
        )
        ind.load_indicators_files([file], load_default=False)
        assert len(ind.ioc_collections) == 1
        assert ind.ioc_collections[0]["count"] == 69
        assert len(ind.ioc_collections[0]["domains"]) == 15
        assert len(ind.ioc_collections[0]["emails"]) == 0
        assert len(ind.ioc_collections[0]["file_names"]) == 0
        assert len(ind.ioc_collections[0]["processes"]) == 0
        assert len(ind.ioc_collections[0]["android_property_names"]) == 0
        assert len(ind.ioc_collections[0]["urls"]) == 54

    def test_check_url(self, indicator_file):
        ind = Indicators(log=logging)
        ind.load_indicators_files([indicator_file], load_default=False)
        assert ind.check_url(42) is None
        assert ind.check_url("http://example.com/thisisbad")
        assert ind.check_url("http://example.com/thisisgood") is None
        assert ind.check_url("https://www.example.org/foobar")
        assert ind.check_url("http://example.org:8080/toto")
        assert ind.check_url("https://github.com") is None
        assert ind.check_url("https://example.com/") is None

        # Test detecting IP address indicators from STIX.
        assert ind.check_url("https://198.51.100.1:8080/")
        assert ind.check_url("https://1.1.1.1/") is None

    def test_google_maps_short_url_is_not_resolved(self, indicator_file, mocker):
        head_request = mocker.patch("mvt.common.url.requests.head")
        ind = Indicators(log=logging)
        ind.load_indicators_files([indicator_file], load_default=False)

        assert ind.check_url("https://goo.gl/maps/example") is None
        head_request.assert_not_called()

    @pytest.mark.parametrize(
        "pattern",
        [
            "[url:value='https://example.com/payload']",
            "[file:hashes.sha256='" + "a" * 64 + "']",
            None,
        ],
    )
    def test_check_url_without_domain_indicators(self, tmp_path, pattern):
        stix_file = tmp_path / "no-domains.stix2"
        stix_file.write_text(
            json.dumps(
                {
                    "objects": [
                        {
                            "type": "indicator",
                            "id": "indicator--review",
                            "pattern": pattern,
                        }
                    ]
                    if pattern
                    else []
                }
            )
        )
        ind = Indicators()
        ind.load_indicators_files([str(stix_file)], load_default=False)

        # Cover both successful host parsing and the parsing-error fallback.
        assert ind.check_url("https://example.com/benign") is None
        assert ind.check_url("not-a-valid-domain") is None
        if pattern and pattern.startswith("[url:"):
            assert ind.check_url("https://example.com/payload")
            matches = ind.check_url_batches(
                [["https://example.com/benign"], ["https://example.com/payload"]]
            )
            assert matches[0] is None
            assert matches[1]

    @pytest.mark.parametrize(
        "url",
        [
            "https://payload.example.org:443/path",
            "https://user:password@payload.example.org/path",
            "https://user:password@payload.example.org:8443/path",
        ],
    )
    def test_check_subdomain_indicator_with_port_and_credentials(self, url):
        ind = Indicators()
        collection = ind._new_collection(name="review", file_name="review.stix2")
        ind._process_indicator(
            {"pattern": "[domain-name:value='payload.example.org']"}, collection
        )
        ind.ioc_collections.append(collection)

        match = ind.check_url(url)
        assert match
        assert match.ioc.value == "payload.example.org"

    @pytest.mark.parametrize("nested", [False, True])
    @pytest.mark.parametrize("has_domains", [False, True])
    @pytest.mark.parametrize(
        "destination",
        ["https://example.com/payload", "https://198.51.100.1/payload"],
    )
    def test_shortened_exact_url_indicator(
        self, mocker, nested, has_domains, destination
    ):
        ind = Indicators()
        collection = ind._new_collection(name="review", file_name="review.stix2")
        ind._process_indicator(
            {"pattern": f"[url:value='{destination}']"}, collection
        )
        if has_domains:
            ind._process_indicator(
                {"pattern": "[domain-name:value='unrelated.example.org']"},
                collection,
            )
        ind.ioc_collections.append(collection)
        original = "https://bit.ly/example"
        intermediate = "https://t.co/example"

        def head_request(url, timeout):
            if nested and url == original:
                location = intermediate
            else:
                assert url == (intermediate if nested else original)
                location = destination
            return mocker.Mock(status_code=302, headers={"Location": location})

        head = mocker.patch(
            "mvt.common.url.requests.head", side_effect=head_request
        )
        match = ind.check_url(original)

        assert match
        assert match.ioc.value == destination
        assert ind.get_expanded_url(original) == destination
        assert (intermediate if nested else original) in match.message
        assert destination in match.message
        assert head.call_count == (2 if nested else 1)
        if nested:
            assert ind.get_expanded_url(intermediate) == destination

    @pytest.mark.parametrize("nested", [False, True])
    @pytest.mark.parametrize(
        ("pattern", "matches"),
        [
            ("[ipv4-addr:value='198.51.100.1']", True),
            ("[ipv4-addr:value='203.0.113.1']", False),
            ("[url:value='https://example.com/payload']", False),
        ],
    )
    def test_shortened_url_to_ip_address(self, mocker, nested, pattern, matches):
        ind = Indicators()
        collection = ind._new_collection(name="review", file_name="review.stix2")
        ind._process_indicator({"pattern": pattern}, collection)
        ind.ioc_collections.append(collection)
        original = "https://bit.ly/example"
        intermediate = "https://t.co/example"
        destination = "http://198.51.100.1/payload"
        redirects = (
            {original: intermediate, intermediate: destination}
            if nested
            else {original: destination}
        )
        mocker.patch(
            "mvt.common.url.requests.head",
            side_effect=lambda url, timeout: mocker.Mock(
                status_code=302, headers={"Location": redirects[url]}
            ),
        )

        match = ind.check_url(original)

        # The destination is recorded whether or not it is a known one.
        assert ind.get_expanded_url(original) == destination
        assert bool(match) is matches
        # Both forms of the link have to give the same verdict.
        assert bool(ind.check_url(destination)) is matches
        if match:
            assert match.ioc.value == "198.51.100.1"
            assert destination in match.message
            assert (intermediate if nested else original) in match.message

    def test_shortened_url_with_relative_redirect_is_not_expanded(self, mocker):
        ind = Indicators()
        mocker.patch(
            "mvt.common.url.requests.head",
            return_value=mocker.Mock(status_code=302, headers={"Location": "/login"}),
        )

        assert ind.check_url("https://bit.ly/example") is None
        assert ind.get_expanded_url("https://bit.ly/example") is None

    def test_check_url_batches_preserves_order(self, indicator_file):
        ind = Indicators(log=logging)
        ind.load_indicators_files([indicator_file], load_default=False)

        matches = ind.check_url_batches(
            [
                [
                    "https://github.com",
                    "http://example.com/thisisbad",
                    "https://www.example.org/foobar",
                ],
                ["https://github.com", "https://www.example.org/foobar"],
                [],
                None,
            ]
        )

        assert matches[0]
        assert matches[0].ioc.value == "http://example.com/thisisbad"
        assert matches[1]
        assert matches[1].ioc.value == "example.org"
        assert matches[2] is None
        assert matches[3] is None

    def test_check_url_batches_deduplicates_and_limits_workers(
        self, indicator_file, mocker
    ):
        ind = Indicators(log=logging)
        ind.load_indicators_files([indicator_file], load_default=False)
        mocker.patch("mvt.common.indicators.URL_CHECK_MAX_WORKERS", 2)

        barrier = threading.Barrier(2)
        lock = threading.Lock()
        calls = []
        active = 0
        max_active = 0

        def head_request(url, timeout):
            nonlocal active, max_active
            with lock:
                calls.append(url)
                active += 1
                max_active = max(max_active, active)
                call_number = len(calls)

            try:
                if call_number <= 2:
                    barrier.wait(timeout=5)
                return mocker.Mock(status_code=200, headers={})
            finally:
                with lock:
                    active -= 1

        mocker.patch("mvt.common.url.requests.head", side_effect=head_request)
        urls = [
            "https://bit.ly/one",
            "https://tinyurl.com/two",
            "https://t.co/three",
        ]

        assert ind.check_url_batches([urls, [urls[0]]]) == [None, None]
        assert sorted(calls) == sorted(urls)
        assert max_active == 2

    def test_check_url_batches_respects_disabled_network(
        self, indicator_file, mocker
    ):
        ind = Indicators(log=logging)
        ind.load_indicators_files([indicator_file], load_default=False)
        mocker.patch("mvt.common.indicators.settings.NETWORK_ACCESS_ALLOWED", False)
        head_request = mocker.patch("mvt.common.url.requests.head")

        assert ind.check_url_batches([["https://bit.ly/example"]]) == [None]
        head_request.assert_not_called()

    def test_check_url_batches_handles_nested_redirects_and_request_failures(
        self, indicator_file, mocker
    ):
        ind = Indicators(log=logging)
        ind.load_indicators_files([indicator_file], load_default=False)

        def head_request(url, timeout):
            if url == "https://bit.ly/failure":
                raise requests.Timeout()
            if url == "https://tinyurl.com/nested":
                return mocker.Mock(
                    status_code=301,
                    headers={"Location": "https://t.co/nested"},
                )
            if url == "https://t.co/nested":
                return mocker.Mock(
                    status_code=302,
                    headers={"Location": "https://www.example.org/landing"},
                )
            raise AssertionError(f"Unexpected URL: {url}")

        head = mocker.patch(
            "mvt.common.url.requests.head", side_effect=head_request
        )

        matches = ind.check_url_batches(
            [["https://bit.ly/failure"], ["https://tinyurl.com/nested"]]
        )

        assert matches[0] is None
        assert matches[1]
        assert matches[1].ioc.value == "example.org"
        assert (
            ind.get_expanded_url("https://tinyurl.com/nested")
            == "https://www.example.org/landing"
        )
        assert (
            ind.get_expanded_url("https://t.co/nested")
            == "https://www.example.org/landing"
        )
        assert ind.get_expanded_url("https://bit.ly/failure") is None
        assert {call.args[0] for call in head.call_args_list} == {
            "https://bit.ly/failure",
            "https://tinyurl.com/nested",
            "https://t.co/nested",
        }

    def test_check_file_hash(self, indicator_file):
        ind = Indicators(log=logging)
        ind.load_indicators_files([indicator_file], load_default=False)
        assert (
            ind.check_file_hash(
                "003764fd74bf13cff9bf1ddd870cbf593b23e2b584ba4465114023870ea6fbef"
            )
            is None
        )
        assert ind.check_file_hash(
            "570cd76bf49cf52e0cb347a68bdcf0590b2eaece134e1b1eba7e8d66261bdbe6"
        )
        assert ind.check_file_hash("da0611a300a9ce9aa7a09d1212f203fca5856794")

    def test_parse_stix2_hash_key_variants(self, tmp_path):
        """STIX2 spec requires single-quoted algorithm names that contain hyphens,
        e.g. file:hashes.'SHA-256'. Verify MVT accepts both spec-compliant and
        non-standard lowercase spellings for MD5, SHA-1 and SHA-256."""
        import json

        sha256_hash = "570cd76bf49cf52e0cb347a68bdcf0590b2eaece134e1b1eba7e8d66261bdbe6"
        sha1_hash = "da0611a300a9ce9aa7a09d1212f203fca5856794"
        md5_hash = "d41d8cd98f00b204e9800998ecf8427e"

        variants = [
            # (pattern_key, expected_bucket)
            ("file:hashes.'SHA-256'", "files_sha256"),
            ("file:hashes.SHA-256", "files_sha256"),
            ("file:hashes.SHA256", "files_sha256"),
            ("file:hashes.sha256", "files_sha256"),
            ("file:hashes.'SHA-1'", "files_sha1"),
            ("file:hashes.SHA-1", "files_sha1"),
            ("file:hashes.SHA1", "files_sha1"),
            ("file:hashes.sha1", "files_sha1"),
            ("file:hashes.MD5", "files_md5"),
            ("file:hashes.'MD5'", "files_md5"),
            ("file:hashes.md5", "files_md5"),
        ]

        hash_for = {
            "files_sha256": sha256_hash,
            "files_sha1": sha1_hash,
            "files_md5": md5_hash,
        }

        for pattern_key, bucket in variants:
            h = hash_for[bucket]
            stix = {
                "type": "bundle",
                "id": "bundle--test",
                "objects": [
                    {
                        "type": "malware",
                        "id": "malware--test",
                        "name": "TestMalware",
                        "is_family": False,
                    },
                    {
                        "type": "indicator",
                        "id": "indicator--test",
                        "indicator_types": ["malicious-activity"],
                        "pattern": f"[{pattern_key}='{h}']",
                        "pattern_type": "stix",
                        "valid_from": "2024-01-01T00:00:00Z",
                    },
                    {
                        "type": "relationship",
                        "id": "relationship--test",
                        "relationship_type": "indicates",
                        "source_ref": "indicator--test",
                        "target_ref": "malware--test",
                    },
                ],
            }
            stix_file = tmp_path / "test.stix2"
            stix_file.write_text(json.dumps(stix))

            ind = Indicators(log=logging)
            ind.load_indicators_files([str(stix_file)], load_default=False)
            assert len(ind.ioc_collections[0][bucket]) == 1, (
                f"Pattern key '{pattern_key}' was not parsed into '{bucket}'"
            )
            assert ind.check_file_hash(h) is not None, (
                f"check_file_hash failed for pattern key '{pattern_key}'"
            )

    def test_parse_stix2_url_value_containing_equals(self, tmp_path):
        """A url:value query string contains '='. That must not abort the file."""
        import json

        url = "https://example.com/track?id=1"
        domain = "good-domain.example"
        stix = {
            "type": "bundle",
            "id": "bundle--00000000-0000-4000-8000-000000000000",
            "objects": [
                {
                    "type": "malware",
                    "spec_version": "2.1",
                    "id": "malware--00000000-0000-4000-8000-000000000001",
                    "created": "2026-01-01T00:00:00Z",
                    "modified": "2026-01-01T00:00:00Z",
                    "name": "Demo",
                    "is_family": False,
                },
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--00000000-0000-4000-8000-000000000002",
                    "created": "2026-01-01T00:00:00Z",
                    "modified": "2026-01-01T00:00:00Z",
                    "indicator_types": ["malicious-activity"],
                    "pattern": f"[domain-name:value='{domain}']",
                    "pattern_type": "stix",
                    "valid_from": "2026-01-01T00:00:00Z",
                },
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--00000000-0000-4000-8000-000000000003",
                    "created": "2026-01-01T00:00:00Z",
                    "modified": "2026-01-01T00:00:00Z",
                    "indicator_types": ["malicious-activity"],
                    "pattern": f"[url:value='{url}']",
                    "pattern_type": "stix",
                    "valid_from": "2026-01-01T00:00:00Z",
                },
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--00000000-0000-4000-8000-000000000006",
                    "pattern": "not a pattern",
                    "pattern_type": "stix",
                },
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": "relationship--00000000-0000-4000-8000-000000000004",
                    "relationship_type": "indicates",
                    "source_ref": "indicator--00000000-0000-4000-8000-000000000002",
                    "target_ref": "malware--00000000-0000-4000-8000-000000000001",
                },
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": "relationship--00000000-0000-4000-8000-000000000005",
                    "relationship_type": "indicates",
                    "source_ref": "indicator--00000000-0000-4000-8000-000000000003",
                    "target_ref": "malware--00000000-0000-4000-8000-000000000001",
                },
            ],
        }
        stix_file = tmp_path / "equals.stix2"
        stix_file.write_text(json.dumps(stix), encoding="utf-8")

        ind = Indicators(log=logging)
        ind.load_indicators_files([str(stix_file)], load_default=False)
        collection = ind.ioc_collections[0]
        assert domain in collection["domains"]
        assert url in collection["urls"]
        assert "not a pattern" not in collection["urls"]

    def test_check_android_property(self, indicator_file):
        ind = Indicators(log=logging)
        ind.load_indicators_files([indicator_file], load_default=False)
        assert ind.check_android_property_name("sys.foobar")
        assert ind.check_android_property_name("sys.soundsokay") is None

    def test_env_stix(self, indicator_file):
        os.environ["MVT_STIX2"] = indicator_file
        settings.__init__()  # Reset settings

        ind = Indicators(log=logging)
        ind.load_indicators_files([], load_default=False)
        assert ind.total_ioc_count == 9

    def test_env_stix_multiple_paths(self, indicator_file, tmp_path, mocker, caplog):
        mocker.patch.object(os, "pathsep", ";")
        second_file = shutil.copy(indicator_file, tmp_path / "second.stix2")
        mocker.patch.object(
            settings, "STIX2", os.pathsep.join([indicator_file, str(second_file)])
        )

        ind = Indicators(log=logging)
        ind.load_indicators_files([], load_default=False)
        assert ind.total_ioc_count == 18
        assert "is not a valid path" not in caplog.text

    def test_check_url_matches_w_prefixed_subdomain(self, tmp_path):
        import json

        stix_file = tmp_path / "w-domain.stix2"
        stix_file.write_text(
            json.dumps(
                {
                    "objects": [
                        {
                            "type": "indicator",
                            "pattern": "[domain-name:value = 'web.evil.com']",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        ind = Indicators(log=logging)
        ind.load_indicators_files([str(stix_file)], load_default=False)

        for url in (
            "https://web.evil.com/path",
            "https://www.web.evil.com/path",
        ):
            match = ind.check_url(url)
            assert match is not None
            assert match.ioc.value == "web.evil.com"
