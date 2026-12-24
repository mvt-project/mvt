# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
from pathlib import Path

import pytest
from click.testing import CliRunner

from mvt.android.cli import check_androidqf
from mvt.android.modules.androidqf.aqf_packages import AQFPackages
from mvt.android.modules.androidqf import aqf_packages as aqf_packages_module
from mvt.common.alerts import AlertLevel
from mvt.common.module import run_module

from ..utils import get_android_androidqf, list_files


@pytest.fixture()
def data_path():
    return get_android_androidqf()


@pytest.fixture()
def parent_data_path(data_path):
    return Path(data_path).absolute().parent.as_posix()


@pytest.fixture()
def file_list(data_path):
    return list_files(data_path)


@pytest.fixture()
def module(parent_data_path, file_list):
    m = AQFPackages(target_path=parent_data_path, log=logging)
    m.from_dir(parent_data_path, file_list)
    return m


class TestAndroidqfPackages:
    def test_packages_list(self, module):
        run_module(module)

        # There should just be 7 packages listed, no detections
        assert len(module.results) == 7
        assert len(module.timeline) == 0

    def test_non_appstore_warnings(self, caplog, module):
        run_module(module)

        assert len(module.alertstore.alerts) == 5

        # Not a super test to be searching logs for this but heuristic detections not yet formalised
        adb_message = "with no recorded installer (possible adb or another method):"
        whatsapp_detected = [
            alert
            for alert in module.alertstore.alerts
            if alert.event["name"] == "com.whatsapp"
        ]
        assert len(whatsapp_detected) == 1
        assert adb_message in whatsapp_detected[0].message

        package_installer_message = 'with the Android package installer (installer="com.google.android.packageinstaller"): '
        revanced_detected = [
            alert
            for alert in module.alertstore.alerts
            if alert.event["name"] == "app.revanced.manager.flutter"
        ]
        assert len(revanced_detected) == 1
        assert package_installer_message in revanced_detected[0].message

        third_party_message = (
            'with a third-party store installer (installer="org.fdroid.fdroid")'
        )
        appollo_detected = [
            alert
            for alert in module.alertstore.alerts
            if alert.event["name"] == "org.nuclearfog.apollo"
        ]
        assert len(appollo_detected) == 1
        assert third_party_message in appollo_detected[0].message

    def test_packages_ioc_package_names(self, module, indicators_factory):
        module.indicators = indicators_factory(app_ids=["com.malware.blah"])

        run_module(module)

        possible_detected_app = [
            alert
            for alert in module.alertstore.alerts
            if alert.event["name"] == "com.malware.blah"
        ]
        assert len(possible_detected_app) == 1
        assert possible_detected_app[0].event["name"] == "com.malware.blah"
        assert possible_detected_app[0].matched_indicator.value == "com.malware.blah"

    def test_packages_ioc_sha256(self, module, indicators_factory):
        module.indicators = indicators_factory(
            files_sha256=[
                "31037a27af59d4914906c01ad14a318eee2f3e31d48da8954dca62a99174e3fa"
            ]
        )

        run_module(module)

        possible_detected_app = [
            alert
            for alert in module.alertstore.alerts
            if alert.event["name"] == "com.malware.muahaha"
        ]
        assert len(possible_detected_app) == 1
        assert possible_detected_app[0].event["name"] == "com.malware.muahaha"
        assert (
            possible_detected_app[0].matched_indicator.value
            == "31037a27af59d4914906c01ad14a318eee2f3e31d48da8954dca62a99174e3fa"
        )

    @pytest.mark.parametrize(
        "collection, invalid_hash",
        [
            ("files_md5", "a" * 32),
            ("files_sha1", "a" * 40),
            ("files_sha256", "g" * 64),
        ],
    )
    def test_invalid_apk_sha256_preserves_other_matches(
        self, indicators_factory, collection, invalid_hash
    ):
        cert_hash = "b" * 64
        valid_hash = "abcd" * 16
        module = AQFPackages(
            results=[
                {
                    "name": "com.example.app",
                    "installer": "com.android.vending",
                    "files": [
                        {"sha256": invalid_hash, "certificate": {"Sha256": cert_hash}},
                        {"sha256": valid_hash.upper()},
                    ],
                }
            ]
        )
        module.indicators = indicators_factory(
            files_sha256=[valid_hash], app_cert_hashes=[cert_hash]
        )
        module.indicators.ioc_collections[0][collection].append(invalid_hash)

        module.check_indicators()

        assert [a.matched_indicator.value for a in module.alertstore.alerts] == [
            cert_hash,
            valid_hash,
        ]

    def test_packages_certificate_hash_ioc(self, module, indicators_factory):
        module.indicators = indicators_factory(
            app_cert_hashes=[
                "c7e56178748be1441370416d4c10e34817ea0c961eb636c8e9d98e0fd79bf730"
            ]
        )

        run_module(module)

        possible_detected_app = [
            alert
            for alert in module.alertstore.alerts
            if alert.event["name"] == "com.malware.muahaha"
        ]
        assert len(possible_detected_app) == 1
        assert possible_detected_app[0].event["name"] == "com.malware.muahaha"
        assert (
            possible_detected_app[0].matched_indicator.value
            == "c7e56178748be1441370416d4c10e34817ea0c961eb636c8e9d98e0fd79bf730"
        )

    def test_virustotal_delays_after_missing_result(self, monkeypatch):
        lookups = []
        sleeps = []
        missing_hash = "a" * 64
        found_hash = "b" * 64

        def fake_virustotal_lookup(file_hash):
            lookups.append(file_hash)
            if file_hash == missing_hash:
                return None
            return {
                "attributes": {
                    "last_analysis_stats": {"malicious": 1},
                    "last_analysis_results": {"engine": {}},
                }
            }

        monkeypatch.setattr(
            aqf_packages_module, "virustotal_lookup", fake_virustotal_lookup
        )
        monkeypatch.setattr(aqf_packages_module.time, "sleep", sleeps.append)

        module = AQFPackages(
            module_options={"virustotal": True, "virustotal_delay": 16},
            results=[
                {
                    "name": "org.example",
                    "installer": "com.android.vending",
                    "disabled": False,
                    "system": False,
                    "files": [
                        {"path": "/data/app/missing.apk", "sha256": missing_hash},
                        {"path": "/data/app/found.apk", "sha256": found_hash},
                        {"path": "/data/app/invalid.apk", "sha256": "c" * 32},
                    ],
                }
            ],
        )

        module.check_indicators()

        assert lookups == [missing_hash, found_hash]
        assert sleeps == [16]
        assert module.results[0]["files"][1]["virustotal"] == "1/1"
        assert len(module.alertstore.alerts) == 1


def test_check_androidqf_rejects_negative_virustotal_delay(data_path):
    runner = CliRunner()

    result = runner.invoke(check_androidqf, ["--delay", "-1", data_path])

    assert result.exit_code == 2
    assert "Invalid value for '--delay'" in result.output


@pytest.mark.parametrize(
    "installer, expected_route, expected_level",
    [
        ("org.fdroid.fdroid", "third-party store installer", AlertLevel.INFORMATIONAL),
        (
            "com.google.android.packageinstaller",
            "Android package installer",
            AlertLevel.MEDIUM,
        ),
        ("com.android.packageinstaller", "Android package installer", AlertLevel.MEDIUM),
        (
            "null",
            "no recorded installer (possible adb or another method)",
            AlertLevel.MEDIUM,
        ),
    ],
)
@pytest.mark.parametrize(
    "state_fields, expected_wording",
    [
        ({"installed": True}, "an installed package"),
        ({"installed": False}, "a package record (not installed)"),
        ({"installed": None}, "installation state unknown"),
        ({}, "installation state unknown"),
    ],
)
def test_installer_alert_qualifies_installation_state(
    installer, expected_route, expected_level, state_fields, expected_wording
):
    result = {
        "name": "example.app",
        "installer": installer,
        "system": False,
        **state_fields,
    }
    module = AQFPackages(results=[result])

    module.check_indicators()

    [alert] = module.alertstore.alerts
    assert expected_wording in alert.message
    assert expected_route in alert.message
    assert alert.level == expected_level
    assert alert.event == result


@pytest.mark.parametrize(
    "indicator_kwargs, expected_value",
    [
        ({"app_ids": ["com.topjohnwu.magisk"]}, "com.topjohnwu.magisk"),
        ({"files_sha256": ["a" * 64]}, "a" * 64),
        ({"app_cert_hashes": ["b" * 64]}, "b" * 64),
    ],
)
@pytest.mark.parametrize(
    "state_fields, expected_wording",
    [
        ({"installed": True}, "Found an installed package"),
        ({"installed": False}, "a package record (not installed)"),
        ({"installed": None}, "installation state unknown"),
        ({}, "installation state unknown"),
    ],
)
def test_root_package_heuristic_preserves_exact_ioc_checks(
    indicators_factory, indicator_kwargs, expected_value, state_fields, expected_wording
):
    module = AQFPackages(
        results=[
            {
                "name": "com.topjohnwu.magisk",
                "user_id": 10,
                **state_fields,
                "installer": "com.android.vending",
                "system": False,
                "files": [
                    {
                        "sha256": "a" * 64,
                        "certificate": {
                            "Md5": "c" * 32,
                            "Sha1": "d" * 40,
                            "Sha256": "b" * 64,
                        },
                    }
                ],
            }
        ]
    )
    module.indicators = indicators_factory(**indicator_kwargs)

    module.check_indicators()

    matches = [a for a in module.alertstore.alerts if a.matched_indicator]
    assert len(matches) == 1
    assert matches[0].matched_indicator.value == expected_value
    heuristic = next(
        a for a in module.alertstore.alerts if "rooting/jailbreaking" in a.message
    )
    assert expected_wording in heuristic.message
    expected_level = (
        AlertLevel.LOW if state_fields.get("installed") is False else AlertLevel.MEDIUM
    )
    assert heuristic.level == expected_level
    assert matches[0].level == AlertLevel.CRITICAL


@pytest.mark.parametrize("with_indicators", [False, True])
def test_root_package_keeps_existing_heuristic_short_circuit(
    indicators_factory, with_indicators
):
    module = AQFPackages(
        results=[
            {
                "name": "com.topjohnwu.magisk",
                "installer": "null",
                "system": False,
                "files": [],
            }
        ]
    )
    if with_indicators:
        module.indicators = indicators_factory(app_ids=["example.unrelated"])
    module.check_indicators()
    assert len(module.alertstore.alerts) == 1
    assert "rooting/jailbreaking" in module.alertstore.alerts[0].message


@pytest.mark.parametrize(
    "files",
    [
        None,
        {},
        [None],
        [{"sha256": None, "certificate": None}],
        [{"sha256": 123, "certificate": {}}],
        [{"certificate": {"Md5": None, "Sha1": [], "Sha256": "b" * 64}}],
        [None, {"sha256": "a" * 64, "certificate": {"Sha256": "b" * 64}}],
    ],
)
def test_root_package_incomplete_metadata_preserves_later_matches(
    indicators_factory, files, caplog
):
    root_name = "com.topjohnwu.magisk"
    module = AQFPackages(
        results=[
            {"name": root_name, "files": files},
            {
                "name": "example.later",
                "installer": "com.android.vending",
                "system": False,
                "files": [
                    {
                        "sha256": "a" * 64,
                        "certificate": {"Sha256": "b" * 64},
                    }
                ],
            },
        ]
    )
    module.indicators = indicators_factory(
        app_ids=[root_name, "example.later"],
        files_sha256=["a" * 64],
        app_cert_hashes=["b" * 64],
    )

    module.check_indicators()

    matches = [alert for alert in module.alertstore.alerts if alert.matched_indicator]
    assert {alert.matched_indicator.value for alert in matches} == {
        root_name,
        "example.later",
        "a" * 64,
        "b" * 64,
    }
    assert any(
        "rooting/jailbreaking" in alert.message for alert in module.alertstore.alerts
    )
    assert "metadata" in caplog.text
    if isinstance(files, list) and any(
        isinstance(item, dict)
        and isinstance(item.get("certificate"), dict)
        and item["certificate"].get("Sha256") == "b" * 64
        for item in files
    ):
        assert any(
            alert.event["name"] == root_name
            and alert.matched_indicator.value == "b" * 64
            for alert in matches
        )
