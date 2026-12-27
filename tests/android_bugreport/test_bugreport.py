# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
import os
import shutil
import zipfile
from pathlib import Path

import pytest

from mvt.android.modules.bugreport.dumpsys_appops import DumpsysAppops
from mvt.android.modules.bugreport.dumpsys_getprop import DumpsysGetProp
from mvt.android.modules.bugreport.dumpsys_packages import DumpsysPackages
from mvt.android.modules.bugreport.dumpsys_receivers import DumpsysReceivers
from mvt.android.modules.bugreport.settings import Settings
from mvt.android.modules.bugreport.tombstones import Tombstones
from mvt.common.module import run_module

from ..utils import get_artifact_folder


class TestBugreportAnalysis:
    def launch_bug_report_module(self, module):
        fpath = os.path.join(get_artifact_folder(), "android_data/bugreport/")
        m = module(target_path=fpath)
        folder_files = []
        parent_path = Path(fpath).absolute().as_posix()
        for root, subdirs, subfiles in os.walk(os.path.abspath(fpath)):
            for file_name in subfiles:
                folder_files.append(
                    os.path.relpath(os.path.join(root, file_name), parent_path)
                )
        m.from_dir(fpath, folder_files)
        run_module(m)
        return m

    def test_appops_module(self):
        m = self.launch_bug_report_module(DumpsysAppops)
        assert len(m.results) == 12
        assert len(m.timeline) == 16

        detected_by_ioc = [
            detected
            for detected in m.alertstore.alerts
            if detected.event.get("matched_indicator")
        ]
        assert (
            len(m.alertstore.alerts) == 1
        )  # Hueristic detection for suspicious permissions
        assert len(detected_by_ioc) == 0

    def test_packages_module(self):
        m = self.launch_bug_report_module(DumpsysPackages)
        assert len(m.results) == 2
        assert (
            m.results[0]["package_name"]
            == "com.samsung.android.provider.filterprovider"
        )
        assert m.results[1]["package_name"] == "com.instagram.android"
        assert m.results[0]["installer"] is None
        assert m.results[1]["installer"] == "com.android.vending"
        assert len(m.results[0]["permissions"]) == 4
        assert len(m.results[1]["permissions"]) == 20
        assert len(m.results[1]["users"][0]["permissions"]) == 19

    def test_getprop_module(self):
        m = self.launch_bug_report_module(DumpsysGetProp)
        assert len(m.results) == 0

    def test_receivers_match_exact_package_name(self, indicators_factory):
        intent = "android.intent.action.PHONE_STATE"
        false_positive = {
            "resolver_type": "non_data_action",
            "key": intent,
            "package_name": "com.android.phone",
            "component": (
                "com.android.phone/"
                "com.android.services.telephony.sip.SipIncomingCallReceiver"
            ),
            "filter_count": 1,
        }
        malicious_receiver = {
            "resolver_type": "non_data_action",
            "key": intent,
            "package_name": "com.android.services",
            "component": "com.android.services/com.example.SomeReceiver",
            "filter_count": 1,
        }
        module = DumpsysReceivers(results=[false_positive, malicious_receiver])
        module.indicators = indicators_factory(app_ids=["com.android.services"])

        module.check_indicators()

        assert len(module.alertstore.alerts) == 1
        alert = module.alertstore.alerts[0]
        assert alert.event == malicious_receiver
        assert alert.matched_indicator.value == "com.android.services"

    def test_settings_module(self):
        m = self.launch_bug_report_module(Settings)
        assert len(m.results) == 12

        assert len(m.alertstore.alerts) == 1
        assert "accessibility_enabled = 1" in m.alertstore.alerts[0].message

        assert len(m.timeline) == 3
        change = [
            entry
            for entry in m.timeline
            if entry["timestamp"] == "2022-03-28 22:41:07.980000"
        ][0]
        assert change["event"] == "settings_change"
        assert change["data"] == (
            'secure setting "accessibility_enabled" changed from "0" to "1" '
            "by com.example.helper"
        )

    def test_tombstones_modules(self):
        m = self.launch_bug_report_module(Tombstones)
        assert len(m.results) == 2
        assert m.results[1]["pid"] == 3559
        assert m.results[0]["sources"]["text"]["parsed"] is True

    def _run_tombstones(self, tmp_path, files):
        folder = tmp_path / "FS/data/tombstones"
        folder.mkdir(parents=True)
        for name, artifact in files.items():
            shutil.copy(os.path.join(get_artifact_folder(), artifact), folder / name)
        module = Tombstones(target_path=str(tmp_path))
        module.from_dir(
            str(tmp_path), [f"FS/data/tombstones/{name}" for name in sorted(files)]
        )
        run_module(module)
        return module

    def test_empty_protobuf_tombstones_are_skipped(self, tmp_path, caplog):
        samples = "android_data/bugreport_tombstones"
        with caplog.at_level(logging.ERROR):
            module = self._run_tombstones(
                tmp_path,
                {
                    "tombstone_00": "android_data/bugreport/FS/data/tombstones/tombstone_00",
                    "tombstone_00.pb": f"{samples}/tombstone_empty_file.pb",
                    "tombstone_01.pb": f"{samples}/tombstone_empty_file.pb",
                },
            )

        assert "Error parsing tombstone file" not in caplog.text
        assert len(module.results) == 1
        assert module.results[0]["crash_id"] == "tombstone_00"
        assert module.results[0]["sources"]["protobuf"]["error"] == "empty tombstone"

    def test_text_tombstone_time_is_preferred_over_the_file_time(self, tmp_path):
        text = "android_data/bugreport/FS/data/tombstones/tombstone_00"
        expected = self._run_tombstones(tmp_path / "text", {"tombstone_00": text})
        module = self._run_tombstones(
            tmp_path / "both",
            {
                "tombstone_00": text,
                "tombstone_00.pb": (
                    "android_data/bugreport_tombstones/tombstone_empty_timestamp.pb"
                ),
            },
        )

        assert len(module.results) == 1
        assert module.results[0]["sources"]["protobuf"]["parsed"] is True
        assert module.results[0]["timestamp"] == expected.results[0]["timestamp"]
        assert module.results[0]["timestamp_source"] == "tombstone"
        # The time of the protobuf file says nothing about the crash.
        differences = module.results[0]["differences"]
        assert not {"timestamp", "timestamp_utc", "timestamp_source"} & set(differences)

    def test_different_tombstone_times_are_reported(self, tmp_path):
        module = self._run_tombstones(
            tmp_path,
            {
                "tombstone_00": "android_data/bugreport/FS/data/tombstones/tombstone_00",
                "tombstone_00.pb": "android_data/tombstone_process.pb",
            },
        )

        differences = module.results[0]["differences"]
        assert differences["timestamp"] == {
            "text": "2021-09-29 17:43:49.000000",
            "protobuf": "2023-04-12 12:32:40.518290",
        }
        assert "timestamp_utc" in differences

    @pytest.mark.parametrize("unpacked", [True, False])
    def test_tombstone_time_taken_from_the_file_is_logged(
        self, tmp_path, caplog, unpacked
    ):
        samples = "android_data/bugreport_tombstones"
        files = {
            "tombstone_00": "android_data/bugreport/FS/data/tombstones/tombstone_00",
            "tombstone_01.pb": f"{samples}/tombstone_empty_timestamp.pb",
        }
        if unpacked:
            module = self._run_tombstones(tmp_path, files)
        else:
            module = Tombstones()
            with zipfile.ZipFile(tmp_path / "bugreport.zip", "w") as archive:
                for name, artifact in files.items():
                    archive.write(
                        os.path.join(get_artifact_folder(), artifact),
                        f"FS/data/tombstones/{name}",
                    )
            with zipfile.ZipFile(tmp_path / "bugreport.zip") as archive:
                module.from_zip(archive, archive.namelist())
                run_module(module)

        assert [result["timestamp_source"] for result in module.results] == [
            "tombstone",
            "file",
        ]
        (message,) = [
            record.getMessage()
            for record in caplog.records
            if "time of the crash" in record.getMessage()
        ]
        assert "tombstone_01" in message
        assert "tombstone_00" not in message
        # Only the files of an unpacked bugreport can carry another time.
        assert ("unpacked" in message) is unpacked

    def test_tombstone_time_is_not_logged_when_stated(self, tmp_path, caplog):
        text = "android_data/bugreport/FS/data/tombstones/tombstone_00"
        module = self._run_tombstones(tmp_path, {"tombstone_00": text})

        assert module.results[0]["timestamp_source"] == "tombstone"
        assert "time of the crash" not in caplog.text
