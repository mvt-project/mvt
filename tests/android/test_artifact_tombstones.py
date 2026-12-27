# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/
import datetime
import logging
import os

import pytest

from mvt.android.artifacts.tombstone_crashes import TombstoneCrashArtifact
from mvt.android.parsers.proto.tombstone import Tombstone
from mvt.common.indicators import Indicators

from ..utils import get_artifact


class TestTombstoneCrashArtifact:
    def test_tombtone_process_parsing(self):
        tombstone_artifact = TombstoneCrashArtifact()
        artifact_path = "android_data/tombstone_process.txt"
        file = get_artifact(artifact_path)
        with open(file, "rb") as f:
            data = f.read()

        # Pass the file name and timestamp to the parse method
        file_name = os.path.basename(artifact_path)
        file_timestamp = datetime.datetime(2023, 4, 12, 12, 32, 40, 518290)
        tombstone_artifact.parse(file_name, file_timestamp, data)

        assert len(tombstone_artifact.results) == 1
        self.validate_tombstone_result(tombstone_artifact.results[0])

    def test_tombstone_pb_process_parsing(self):
        tombstone_artifact = TombstoneCrashArtifact()
        artifact_path = "android_data/tombstone_process.pb"
        file = get_artifact(artifact_path)
        with open(file, "rb") as f:
            data = f.read()

        file_name = os.path.basename(artifact_path)
        file_timestamp = datetime.datetime(2023, 4, 12, 12, 32, 40, 518290)
        tombstone_artifact.parse_protobuf(file_name, file_timestamp, data)

        assert len(tombstone_artifact.results) == 1
        self.validate_tombstone_result(tombstone_artifact.results[0])

    def test_text_tombstone_preserves_abort_message(self):
        tombstone_artifact = TombstoneCrashArtifact()
        artifact_path = "android_data/bugreport/FS/data/tombstones/tombstone_00"
        file = get_artifact(artifact_path)
        with open(file, "rb") as f:
            data = f.read()

        tombstone_artifact.parse(
            os.path.basename(artifact_path),
            datetime.datetime(2021, 9, 29, 17, 43, 49),
            data,
        )

        assert tombstone_artifact.results[0]["abort_message"] == (
            "Check failed: payload.size() <= bytes_left "
            "(payload.size()=99, bytes_left=51) "
        )

    def test_protobuf_tombstone_preserves_abort_message_and_causes(self):
        tombstone_artifact = TombstoneCrashArtifact()
        artifact_path = "android_data/tombstone_process.pb"
        file = get_artifact(artifact_path)
        with open(file, "rb") as f:
            tombstone = Tombstone().parse(f.read())

        tombstone.abort_message = "synthetic abort reason"
        tombstone_artifact.parse_protobuf(
            os.path.basename(artifact_path),
            datetime.datetime(2023, 4, 12, 12, 32, 40, 518290),
            bytes(tombstone),
        )

        result = tombstone_artifact.results[0]
        assert result["abort_message"] == "synthetic abort reason"
        assert result["causes"] == [
            {
                "human_readable": "null pointer dereference",
                "memory_error": None,
            }
        ]

    def test_text_tombstone_keeps_crashing_thread(self):
        tombstone_artifact = TombstoneCrashArtifact()
        artifact_path = "android_data/tombstone_process.txt"
        file = get_artifact(artifact_path)
        with open(file, "rb") as f:
            data = f.read()

        data += (
            b"\npid: 25541, tid: 31896, name: worker-thread"
            b"  >>> /vendor/bin/other <<<\n"
        )
        tombstone_artifact.parse(
            os.path.basename(artifact_path),
            datetime.datetime(2023, 4, 12, 12, 32, 40, 518290),
            data,
        )

        result = tombstone_artifact.results[0]
        assert result["pid"] == 25541
        assert result["tid"] == 21307
        assert result["process_name"] == "mtk.ape.decoder"
        assert (
            result["binary_path"]
            == "/vendor/bin/hw/android.hardware.media.c2@1.2-mediatek"
        )

    @pytest.mark.parametrize(
        ("process", "ioc_type", "ioc"),
        [
            ("/system/bin/adbd", "processes", "adbd"),
            ("/data/local/tmp/implant", "processes", "implant"),
            ("com.example.implant", "app_ids", "com.example.implant"),
            ("com.example.implant:remote", "app_ids", "com.example.implant"),
        ],
    )
    @pytest.mark.parametrize(
        "cmdline",
        [
            # Android 11 and older do not write a Cmdline line.
            "",
            "Cmdline: {process}\n",
            "Cmdline: {process} --config /data/local/tmp/config\n",
        ],
    )
    def test_check_process_of_text_tombstone(
        self, indicator_file, cmdline, process, ioc_type, ioc
    ):
        tombstone_artifact = TombstoneCrashArtifact()
        content = (
            "Build fingerprint: 'test'\n"
            "Revision: '0'\n"
            "ABI: 'arm64'\n"
            "Timestamp: 2021-09-29 17:43:49+0200\n"
            + cmdline.format(process=process)
            + f"pid: 9850, tid: 9893, name: worker  >>> {process} <<<\n"
            "uid: 10123\n"
            "signal 6 (SIGABRT), code -1 (SI_QUEUE), fault addr --------\n"
        )
        tombstone_artifact.parse(
            "tombstone_00", datetime.datetime(2021, 9, 29), content.encode()
        )
        indicators = Indicators(log=logging.getLogger())
        indicators.parse_stix2(indicator_file)
        tombstone_artifact.indicators = indicators

        tombstone_artifact.check_indicators()
        assert tombstone_artifact.alertstore.alerts == []

        indicators.ioc_collections[0][ioc_type].append(ioc)
        tombstone_artifact.check_indicators()
        alerts = tombstone_artifact.alertstore.alerts
        assert [alert.matched_indicator.value for alert in alerts] == [ioc]

    @pytest.mark.parametrize(
        ("ioc", "matches"), [("implant", ["implant"]), ("config", [])]
    )
    def test_check_process_of_text_tombstone_without_binary_path(
        self, indicator_file, ioc, matches
    ):
        tombstone_artifact = TombstoneCrashArtifact()
        content = (
            "Build fingerprint: 'test'\n"
            "Revision: '0'\n"
            "ABI: 'arm64'\n"
            "Timestamp: 2021-09-29 17:43:49+0200\n"
            "Cmdline: /bin/implant --config /tmp/config\n"
            "pid: 9850, tid: 9893, name: worker\n"
            "uid: 10123\n"
            "signal 6 (SIGABRT), code -1 (SI_QUEUE), fault addr --------\n"
        )
        tombstone_artifact.parse(
            "tombstone_00", datetime.datetime(2021, 9, 29), content.encode()
        )
        result = tombstone_artifact.results[0]
        assert result["binary_path"] is None

        indicators = Indicators(log=logging.getLogger())
        indicators.parse_stix2(indicator_file)
        indicators.ioc_collections[0]["processes"].append(ioc)
        tombstone_artifact.indicators = indicators

        tombstone_artifact.check_indicators()
        alerts = tombstone_artifact.alertstore.alerts
        assert [alert.matched_indicator.value for alert in alerts] == matches
        assert result["command_line"] == ["/bin/implant", "--config", "/tmp/config"]

    # Android 9 and older print neither a Timestamp nor a uid line.
    ANDROID_9_TOMBSTONE = (
        "Build fingerprint: 'test/test/test:9/TEST/1:user/release-keys'\n"
        "Revision: '0'\n"
        "ABI: 'arm64'\n"
        "pid: 9850, tid: 9893, name: worker  >>> com.example.implant <<<\n"
        "signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x4\n"
    )

    @pytest.mark.parametrize(
        ("offset", "timestamp_utc"),
        [
            (None, None),
            (datetime.timedelta(hours=2), "2019-08-01 07:15:30.000000"),
        ],
    )
    def test_text_tombstone_without_timestamp_and_uid(self, offset, timestamp_utc):
        tombstone_artifact = TombstoneCrashArtifact()
        timezone = None if offset is None else datetime.timezone(offset)
        tombstone_artifact.parse(
            "tombstone_00",
            datetime.datetime(2019, 8, 1, 9, 15, 30, tzinfo=timezone),
            self.ANDROID_9_TOMBSTONE.encode(),
        )

        result = tombstone_artifact.results[0]
        assert result["timestamp"] == "2019-08-01 09:15:30.000000"
        assert result["timestamp_utc"] == timestamp_utc
        assert result["timestamp_source"] == "file"
        assert result["uid"] is None
        assert result["pid"] == 9850
        assert result["signal_info"]["name"] == "SIGSEGV"

        event = tombstone_artifact.serialize(result)
        assert event["timestamp"] == "2019-08-01 09:15:30.000000"
        assert "running as UID 'unknown'" in event["data"]
        assert event["data"].endswith("(time taken from file)")

    @pytest.mark.parametrize("line", ["Timestamp:", "Timestamp: "])
    def test_text_tombstone_with_empty_timestamp(self, line):
        tombstone_artifact = TombstoneCrashArtifact()
        tombstone_artifact.parse(
            "tombstone_00",
            datetime.datetime(2019, 8, 1, 9, 15, 30),
            f"{line}\n{self.ANDROID_9_TOMBSTONE}".encode(),
        )

        result = tombstone_artifact.results[0]
        assert result["timestamp"] == "2019-08-01 09:15:30.000000"
        assert result["timestamp_source"] == "file"
        assert result["pid"] == 9850

    @pytest.mark.parametrize(
        ("line", "time"),
        [
            ("Timestamp: 2021-09-29 17:43:49+0200", "2021-09-29 17:43:49.000000"),
            ("Timestamp:", "2019-08-01 09:15:30.000000 (time taken from file)"),
        ],
    )
    def test_alert_says_when_the_time_is_taken_from_the_file(
        self, indicators_factory, line, time
    ):
        tombstone_artifact = TombstoneCrashArtifact()
        tombstone_artifact.parse(
            "tombstone_00",
            datetime.datetime(2019, 8, 1, 9, 15, 30),
            f"{line}\nuid: 0\n{self.ANDROID_9_TOMBSTONE}".encode(),
        )
        tombstone_artifact.indicators = indicators_factory()

        tombstone_artifact.check_indicators()

        (alert,) = tombstone_artifact.alertstore.alerts
        assert alert.message.endswith(f"in tombstone 'tombstone_00' at {time}")
        event = tombstone_artifact.serialize(tombstone_artifact.results[0])
        assert ("time taken from file" in event["data"]) is ("file" in time)

    def test_check_text_tombstone_without_timestamp_and_uid(self, indicator_file):
        tombstone_artifact = TombstoneCrashArtifact()
        tombstone_artifact.parse(
            "tombstone_00",
            datetime.datetime(2019, 8, 1, 9, 15, 30),
            self.ANDROID_9_TOMBSTONE.encode(),
        )
        indicators = Indicators(log=logging.getLogger())
        indicators.parse_stix2(indicator_file)
        tombstone_artifact.indicators = indicators

        tombstone_artifact.check_indicators()
        assert tombstone_artifact.alertstore.alerts == []

        indicators.ioc_collections[0]["app_ids"].append("com.example.implant")
        tombstone_artifact.check_indicators()
        alerts = tombstone_artifact.alertstore.alerts
        assert [alert.matched_indicator.value for alert in alerts] == [
            "com.example.implant"
        ]
        assert alerts[0].event_time == "2019-08-01 09:15:30.000000"

    def test_check_process_of_protobuf_tombstone(self, indicator_file):
        with open(get_artifact("android_data/tombstone_process.pb"), "rb") as f:
            tombstone = Tombstone().parse(f.read())
        tombstone.command_line = ["com.example.implant"]

        tombstone_artifact = TombstoneCrashArtifact()
        tombstone_artifact.parse_protobuf(
            "tombstone_00.pb", datetime.datetime(2023, 4, 12), bytes(tombstone)
        )
        indicators = Indicators(log=logging.getLogger())
        indicators.parse_stix2(indicator_file)
        indicators.ioc_collections[0]["app_ids"].append("com.example.implant")
        tombstone_artifact.indicators = indicators

        tombstone_artifact.check_indicators()
        assert len(tombstone_artifact.alertstore.alerts) == 1
        assert (
            tombstone_artifact.alertstore.alerts[0].event_time
            == tombstone_artifact.results[0]["timestamp"]
            != ""
        )

    @pytest.mark.skip(reason="Not implemented yet")
    def test_tombtone_kernel_parsing(self):
        tombstone_artifact = TombstoneCrashArtifact()
        file = get_artifact("android_data/tombstone_kernel.txt")
        with open(file, "rb") as f:
            data = f.read()

        tombstone_artifact.parse_text(data)
        assert len(tombstone_artifact.results) == 1

    def validate_tombstone_result(self, tombstone_result: dict):
        assert tombstone_result.get("command_line") == [
            "/vendor/bin/hw/android.hardware.media.c2@1.2-mediatek"
        ]
        assert tombstone_result.get("uid") == 1046
        assert tombstone_result.get("pid") == 25541
        assert tombstone_result.get("process_name") == "mtk.ape.decoder"

        # Timelines use the device's wall clock; the offset gives the UTC time.
        assert tombstone_result.get("timestamp") == "2023-04-12 12:32:40.518290"
        assert tombstone_result.get("timestamp_utc") == "2023-04-12 10:32:40.518290"
        assert tombstone_result.get("timestamp_source") == "tombstone"

    def test_tombstone_pb_empty_timestamp(self):
        """Test parsing a protobuf tombstone with an empty timestamp."""
        tombstone_artifact = TombstoneCrashArtifact()
        artifact_path = "android_data/bugreport_tombstones/tombstone_empty_timestamp.pb"
        file = get_artifact(artifact_path)
        with open(file, "rb") as f:
            data = f.read()

        file_name = os.path.basename(artifact_path)
        file_timestamp = datetime.datetime(2024, 1, 15, 10, 30, 45, 123456)
        tombstone_artifact.parse_protobuf(file_name, file_timestamp, data)

        assert len(tombstone_artifact.results) == 1
        result = tombstone_artifact.results[0]

        # When tombstone has empty timestamp, should use file modification time
        assert result.get("timestamp") == "2024-01-15 10:30:45.123456"
        assert result.get("timestamp_utc") is None
        assert result.get("timestamp_source") == "file"
        assert result.get("pid") == 12345
        assert result.get("uid") == 1000
        assert result.get("signal_info", {}).get("name") == "SIGSEGV"

    def test_tombstone_pb_empty_timestamp_with_threads(self):
        """Test parsing a protobuf tombstone with empty timestamp and thread info."""
        tombstone_artifact = TombstoneCrashArtifact()
        artifact_path = "android_data/bugreport_tombstones/tombstone_empty_timestamp_with_threads.pb"
        file = get_artifact(artifact_path)
        with open(file, "rb") as f:
            data = f.read()

        file_name = os.path.basename(artifact_path)
        file_timestamp = datetime.datetime(2024, 2, 20, 14, 15, 30, 0)
        tombstone_artifact.parse_protobuf(file_name, file_timestamp, data)

        assert len(tombstone_artifact.results) == 1
        result = tombstone_artifact.results[0]

        # Verify timestamp fallback
        assert result.get("timestamp") == "2024-02-20 14:15:30.000000"
        assert result.get("pid") == 9876
        assert result.get("uid") == 10001
        assert result.get("signal_info", {}).get("name") == "SIGABRT"
        assert result.get("process_name") == "ExampleThread"

    def test_tombstone_pb_whitespace_timestamp(self):
        """Test parsing a protobuf tombstone with whitespace-only timestamp."""
        tombstone_artifact = TombstoneCrashArtifact()
        artifact_path = (
            "android_data/bugreport_tombstones/tombstone_whitespace_timestamp.pb"
        )
        file = get_artifact(artifact_path)
        with open(file, "rb") as f:
            data = f.read()

        file_name = os.path.basename(artifact_path)
        file_timestamp = datetime.datetime(2024, 3, 10, 8, 0, 0, 0)
        tombstone_artifact.parse_protobuf(file_name, file_timestamp, data)

        assert len(tombstone_artifact.results) == 1
        result = tombstone_artifact.results[0]

        # Verify whitespace timestamp is treated as empty
        assert result.get("timestamp") == "2024-03-10 08:00:00.000000"
        assert result.get("timestamp_source") == "file"
        assert result.get("pid") == 11111
        assert result.get("uid") == 2000
        assert result.get("signal_info", {}).get("name") == "SIGILL"
