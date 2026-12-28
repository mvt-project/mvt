# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import csv
import json
import logging
import os
import shutil
import tempfile
import zipfile
import zlib

import pytest
from click.testing import CliRunner

from mvt.android.cli import check_androidqf
from mvt.android.cmd_check_androidqf import CmdAndroidCheckAndroidQF
from mvt.android.modules.androidqf import ANDROIDQF_MODULES
from mvt.android.modules.androidqf.aqf_log_timestamps import AQFLogTimestamps
from mvt.common.config import settings

from .utils import get_artifact_folder

TEST_BACKUP_PASSWORD = "123456"


@pytest.mark.parametrize(
    "layout", ["directory", "", "./", "acquisition/", "outer/acquisition/"]
)
def test_androidqf_property_detection_across_layouts(
    tmp_path, indicators_factory, monkeypatch, layout
):
    monkeypatch.setattr(settings, "NETWORK_ACCESS_ALLOWED", False)
    content = (
        "[persist.sys.timezone]: [Europe/Berlin]\n"
        "[test.suspicious.property]: [enabled]\n"
    )
    if layout == "directory":
        target = tmp_path / "acquisition"
        target.mkdir()
        (target / "getprop.txt").write_text(content)
    else:
        target = tmp_path / "acquisition.zip"
        with zipfile.ZipFile(target, "w") as archive:
            archive.writestr(layout + "getprop.txt", content)

    command = CmdAndroidCheckAndroidQF(
        target_path=str(target),
        module_name="AQFGetProp",
        iocs=indicators_factory(android_property_names=["test.suspicious.property"]),
    )
    command.run()

    assert len(command.executed) == 1
    module = command.executed[0]
    assert module.results == [
        {"name": "persist.sys.timezone", "value": "Europe/Berlin"},
        {"name": "test.suspicious.property", "value": "enabled"},
    ]
    assert module._get_device_timezone() == "Europe/Berlin"
    assert len(command.alertstore.alerts) == 1
    assert command.alertstore.alerts[0].event == module.results[1]


@pytest.mark.parametrize(
    "properties",
    ["", "[persist.sys.timezone]: [Africa/Nairobi]\n"],
    ids=["bugreport-without-timezone", "bugreport-with-another-timezone"],
)
def test_androidqf_timezone_is_passed_to_the_bugreport(tmp_path, properties):
    acquisition = tmp_path / "acquisition"
    acquisition.mkdir()
    (acquisition / "getprop.txt").write_text("[persist.sys.timezone]: [Europe/Paris]\n")
    tombstone = os.path.join(
        get_artifact_folder(), "android_data/bugreport/FS/data/tombstones/tombstone_00"
    )
    with zipfile.ZipFile(acquisition / "bugreport.zip", "w") as archive:
        archive.writestr("main_entry.txt", "dumpstate.txt")
        archive.writestr(
            "dumpstate.txt",
            "------ SYSTEM PROPERTIES (getprop) ------\n" + properties,
        )
        entry = zipfile.ZipInfo(
            "FS/data/tombstones/tombstone_00", date_time=(2023, 3, 10, 11, 38, 10)
        )
        with open(tombstone, "rb") as handle:
            archive.writestr(entry, handle.read())

    results_path = tmp_path / "results"
    command = CmdAndroidCheckAndroidQF(
        target_path=str(acquisition),
        results_path=str(results_path),
        disable_version_check=True,
        disable_indicator_check=True,
    )
    command.run()

    (record,) = json.loads((results_path / "tombstones.json").read_text())
    # 11:38:10 in Paris is 10:38:10 UTC.
    assert record["file_timestamp"] == "2023-03-10 11:38:10.000000"
    assert record["file_timestamp_utc"] == "2023-03-10 10:38:10.000000"


@pytest.mark.parametrize(
    "properties, expected",
    [
        ("[persist.sys.timezone]: [Europe/Paris]\n", "2022-02-22 16:29:41.956000"),
        ("[persist.sys.timezone]: [../Paris]\n", "2022-02-22 15:29:41.956000"),
        ("", "2022-02-22 15:29:41.956000"),
    ],
    ids=["known", "malformed", "missing"],
)
def test_androidqf_timezone_is_passed_to_the_backup(
    tmp_path, monkeypatch, indicators_factory, properties, expected
):
    monkeypatch.setattr(settings, "NETWORK_ACCESS_ALLOWED", False)
    acquisition = tmp_path / "acquisition"
    acquisition.mkdir()
    (acquisition / "getprop.txt").write_text(properties)
    shutil.copy(
        os.path.join(get_artifact_folder(), "android_backup/backup3.ab"),
        acquisition / "backup.ab",
    )
    results_path = tmp_path / "results"

    CmdAndroidCheckAndroidQF(
        target_path=str(acquisition),
        results_path=str(results_path),
        iocs=indicators_factory(domains=["google.com"]),
        disable_version_check=True,
        disable_indicator_check=True,
    ).run()

    (message,) = json.loads((results_path / "sms.json").read_text())
    assert message["isodate_utc"] == "2022-02-22 15:29:41.956000"
    with open(results_path / "alerts_timeline.csv", newline="") as handle:
        (alert,) = [row for row in csv.DictReader(handle) if row["Module"] == "sms"]
    assert alert["Event Time"] == expected
    (url,) = json.loads((results_path / "urls.json").read_text())
    assert url["timestamp"] == expected


class TestCheckAndroidqfCommand:
    @pytest.mark.parametrize("use_zip", [False, True], ids=["folder", "zip"])
    def test_androidqf_process_list_and_log_files(self, tmp_path, use_zip):
        archive_path = tmp_path / "acquisition.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("processes.txt", "USER PID NAME\nroot 1 init\n")
            archive.writestr("logs/proc/kmsg", "")
            archive.writestr("logs/data/anr/", "")
            target = archive_path if use_zip else tmp_path / "acquisition"
            if not use_zip:
                archive.extractall(target)

        command = CmdAndroidCheckAndroidQF(
            target_path=str(target),
            disable_version_check=True,
            disable_indicator_check=True,
        )
        command.run()

        records = {type(module).__name__: module.results for module in command.executed}
        assert records["AQFProcesses"] == [
            {"user": "root", "pid": 1, "command": "init"}
        ]
        timestamps = records["AQFLogTimestamps"]
        assert len(timestamps) == 1
        assert timestamps[0]["path"].replace("\\", "/").endswith("logs/proc/kmsg")

    def test_log_timestamps_module_is_registered(self):
        assert AQFLogTimestamps in ANDROIDQF_MODULES

    def test_check_without_bugreport(self, caplog):
        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf")
        result = runner.invoke(check_androidqf, [path])
        assert result.exit_code == 0
        assert "no bugreport.zip found in AndroidQF data" in caplog.text

    def test_check_stores_nested_sms_urls(self, tmp_path):
        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf")

        result = runner.invoke(check_androidqf, ["--output", str(tmp_path), path])

        assert result.exit_code == 0
        urls = json.loads((tmp_path / "urls.json").read_text())
        assert {entry["url"] for entry in urls} == {
            "http://google.com",
            "https://google.com/",
        }
        assert all(
            set(entry) == {"url", "expanded_url", "timestamp", "source"}
            for entry in urls
        )
        assert all(entry["source"] == "sms" for entry in urls)

    def test_acquisition_context_is_passed_to_bugreport(self, tmp_path, mocker):
        data_path = tmp_path / "androidqf"
        data_path.mkdir()
        (data_path / "acquisition.json").write_text(
            json.dumps(
                {
                    "started": "2025-06-20T18:00:00Z",
                    "adb_host_public_key": "QUJDRA== acquisition@host",
                }
            )
        )
        with zipfile.ZipFile(data_path / "bugreport.zip", "w"):
            pass

        nested_command = mocker.patch(
            "mvt.android.cmd_check_androidqf.CmdAndroidCheckBugreport"
        )
        nested_command.return_value.timeline = []
        nested_command.return_value.alertstore.alerts = []
        command = CmdAndroidCheckAndroidQF(target_path=str(data_path))
        command.init()

        assert command.run_bugreport_cmd() is True

        assert nested_command.call_args.kwargs["module_options"][
            "androidqf_acquisition"
        ] == {
            "started": "2025-06-20T18:00:00Z",
            "adb_host_public_key": "QUJDRA== acquisition@host",
        }

    def test_acquisition_context_falls_back_to_public_key_file(self, tmp_path):
        data_path = tmp_path / "androidqf"
        data_path.mkdir()
        (data_path / "adb_host_key.pub").write_bytes(b"QUJDRA== acquisition@host\n")
        command = CmdAndroidCheckAndroidQF(target_path=str(data_path))

        command.init()

        assert command.module_options["androidqf_acquisition"] == {
            "adb_host_public_key": "QUJDRA== acquisition@host\n"
        }

    @pytest.mark.parametrize("member", ["acquisition.json", "adb_host_key.pub"])
    @pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
    def test_corrupt_context_member(self, tmp_path, caplog, member, compression):
        path = tmp_path / "acquisition.zip"
        with zipfile.ZipFile(path, "w", compression=compression) as archive:
            archive.writestr("acquisition.json", b'{"started":"2026-01-01T00:00:00Z"}')
            archive.writestr("adb_host_key.pub", b"host key")
            info = archive.getinfo(member)

        # These ASCII names have no extra fields after the local ZIP header.
        offset = info.header_offset + 30 + len(member)
        data = bytearray(path.read_bytes())
        if compression == zipfile.ZIP_DEFLATED:
            data[offset] |= 0x06  # Reserved DEFLATE block type.
        else:
            data[offset] ^= 0x01  # Break the CRC.
        path.write_bytes(data)

        command = CmdAndroidCheckAndroidQF(target_path=str(path))
        command.init()

        assert member in caplog.text
        context = command.module_options["androidqf_acquisition"]
        if member == "acquisition.json":
            assert context == {"adb_host_public_key": "host key"}
        else:
            assert context["started"] == "2026-01-01T00:00:00Z"
            assert context["adb_host_public_key"] is None

    def test_check_encrypted_backup_prompt_valid(self, mocker):
        """Prompt for password on CLI"""
        prompt_mock = mocker.patch(
            "mvt.android.modules.backup.helpers.prompt_password",
            return_value=TEST_BACKUP_PASSWORD,
        )

        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted")
        result = runner.invoke(check_androidqf, [path])

        # The password entered for the AndroidQF SMS module is reused by the
        # nested backup command.
        assert prompt_mock.call_count == 1
        assert result.exit_code == 0

    def test_check_encrypted_backup_cli(self, mocker):
        """Provide password as CLI argument"""
        prompt_mock = mocker.patch(
            "mvt.android.modules.backup.helpers.prompt_password",
            return_value=TEST_BACKUP_PASSWORD,
        )

        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted")
        result = runner.invoke(
            check_androidqf, ["--backup-password", TEST_BACKUP_PASSWORD, path]
        )

        assert prompt_mock.call_count == 0
        assert result.exit_code == 0

    def test_check_encrypted_backup_env(self, mocker):
        """Provide password as environment variable"""
        prompt_mock = mocker.patch(
            "mvt.android.modules.backup.helpers.prompt_password",
            return_value=TEST_BACKUP_PASSWORD,
        )

        os.environ["MVT_ANDROID_BACKUP_PASSWORD"] = TEST_BACKUP_PASSWORD
        settings.__init__()  # Reset settings

        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted")
        result = runner.invoke(check_androidqf, [path])

        assert prompt_mock.call_count == 0
        assert result.exit_code == 0
        del os.environ["MVT_ANDROID_BACKUP_PASSWORD"]
        settings.__init__()  # Reset settings

    @pytest.mark.parametrize("use_zip", [False, True], ids=["folder", "zip"])
    @pytest.mark.parametrize("empty", [True, False], ids=["empty", "truncated"])
    def test_invalid_bugreport_keeps_other_results(
        self, tmp_path, caplog, use_zip, empty
    ):
        path = tmp_path / "androidqf"
        (path / "logs").mkdir(parents=True)
        (path / "logs" / "example.txt").touch()
        report = path / "bugreport.zip"
        with zipfile.ZipFile(report, "w") as archive:
            archive.writestr("dumpstate.txt", "example")
        data = report.read_bytes()
        (path / "hashes.csv").write_text(f"bugreport.zip,{'0' * 64}\n")
        report.write_bytes(b"" if empty else data[: len(data) // 2])
        if use_zip:
            path = shutil.make_archive(str(path), "zip", path)

        output = tmp_path / "results"
        result = CliRunner().invoke(
            check_androidqf, ["--output", str(output), str(path)]
        )

        assert result.exit_code == 0, result.output
        warning = "Skipping bugreport modules: invalid bugreport.zip"
        assert any(
            level == logging.WARNING and warning in message
            for _, level, message in caplog.record_tuples
        )
        assert 'SHA-256 mismatch for "bugreport.zip"' in caplog.text
        assert "example.txt" in (output / "timeline.csv").read_text()
        assert (output / "info.json").is_file()

    @pytest.mark.parametrize("use_zip", [False, True], ids=["folder", "zip"])
    @pytest.mark.parametrize(
        "error",
        [
            PermissionError("permission denied"),
            zlib.error("invalid block type"),
        ],
        ids=["permission", "deflate"],
    )
    def test_unreadable_bugreport_keeps_other_results(
        self, tmp_path, caplog, mocker, use_zip, error
    ):
        path = tmp_path / "androidqf"
        shutil.copytree(os.path.join(get_artifact_folder(), "androidqf"), path)
        (path / "logs").mkdir()
        (path / "logs" / "example.txt").touch()
        with zipfile.ZipFile(path / "bugreport.zip", "w"):
            pass
        if use_zip:
            path = shutil.make_archive(str(path), "zip", path)
        mocker.patch.object(
            CmdAndroidCheckAndroidQF, "load_bugreport", side_effect=error
        )

        output = tmp_path / "results"
        result = CliRunner().invoke(
            check_androidqf, ["--output", str(output), str(path)]
        )

        assert result.exit_code == 0, result.exception
        (warning,) = [
            message
            for _, level, message in caplog.record_tuples
            if level == logging.WARNING
            and message.startswith("Skipping bugreport modules")
        ]
        assert "could not read bugreport.zip" in warning
        assert str(error) in warning
        assert "example.txt" in (output / "timeline.csv").read_text()
        assert (output / "info.json").is_file()
        assert json.loads((output / "sms.json").read_text())

    def test_check_malformed_backup_skips_backup_modules(self, tmp_path, caplog):
        path = tmp_path / "androidqf"
        shutil.copytree(os.path.join(get_artifact_folder(), "androidqf"), path)
        (path / "backup.ab").write_bytes(b"")

        runner = CliRunner()
        with caplog.at_level(logging.WARNING):
            result = runner.invoke(check_androidqf, [str(path)])

        assert result.exit_code == 0
        assert "Skipping backup modules: Invalid backup format" in caplog.text
        assert not any(
            record.levelname in {"CRITICAL", "FATAL"} for record in caplog.records
        )

    def test_intrusion_log_zip_rejects_path_traversal(self, tmp_path, mocker, caplog):
        escaped_name = f"mvt-escaped-{tmp_path.name}.txt"
        escaped_path = os.path.join(tempfile.gettempdir(), escaped_name)
        archive_path = tmp_path / "androidqf.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr(f"intrusion_logs/../{escaped_name}", "unsafe")
            archive.writestr("intrusion_logs/safe.txt", "safe")

        nested_command = mocker.patch(
            "mvt.android.cmd_check_androidqf.CmdAndroidCheckIntrusionLogs"
        )
        nested_command.return_value.timeline = []
        nested_command.return_value.alertstore.alerts = []
        command = CmdAndroidCheckAndroidQF(target_path=str(archive_path))
        command.init()

        with caplog.at_level(logging.WARNING):
            assert command.run_intrusion_logs_cmd() is True

        assert not os.path.exists(escaped_path)
        assert "Skipping unsafe intrusion log archive entry" in caplog.text


class TestAndroidQFHashesVerification:
    @staticmethod
    def _sha256(data: bytes) -> str:
        import hashlib

        return hashlib.sha256(data).hexdigest()

    def test_missing_hashes_csv_logs_info_and_continues(self, tmp_path, caplog):
        data_path = tmp_path / "androidqf"
        data_path.mkdir()
        (data_path / "acquisition.json").write_text(
            json.dumps({"started": "2026-01-01T00:00:00Z"})
        )

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(data_path))
            command.init()

        assert any(
            "No hashes.csv integrity file found" in rec.getMessage()
            and rec.levelno == logging.INFO
            for rec in caplog.records
        )

    def test_valid_hashes_csv_in_directory_logs_info(self, tmp_path, caplog):
        data_path = tmp_path / "androidqf"
        (data_path / "apks").mkdir(parents=True)
        acq_bytes = b'{"started": "2026-01-01T00:00:00Z"}'
        apk_bytes = b"sample-apk-content"
        (data_path / "acquisition.json").write_bytes(acq_bytes)
        (data_path / "apks" / "app.apk").write_bytes(apk_bytes)
        (data_path / "hashes.csv").write_text(
            f"acquisition.json,{self._sha256(acq_bytes)}\n"
            f"apks/app.apk,{self._sha256(apk_bytes)}\n"
        )

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(data_path))
            command.init()

        assert any(
            "all 2 entries in hashes.csv verified" in rec.getMessage()
            and rec.levelno == logging.INFO
            for rec in caplog.records
        )
        assert not any(
            "AndroidQF integrity check:" in rec.getMessage()
            and rec.levelno == logging.WARNING
            for rec in caplog.records
        )

    def test_valid_hashes_csv_in_zip_logs_info(self, tmp_path, caplog):
        zip_path = tmp_path / "acq.zip"
        acq_bytes = b'{"started": "2026-01-01T00:00:00Z"}'
        log_bytes = b"command output"
        hashes_csv = (
            f"acquisition.json,{self._sha256(acq_bytes)}\n"
            f"command.log,{self._sha256(log_bytes)}\n"
        )
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("acquisition.json", acq_bytes)
            zf.writestr("command.log", log_bytes)
            zf.writestr("hashes.csv", hashes_csv)

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(zip_path))
            command.init()

        assert any(
            "all 2 entries in hashes.csv verified" in rec.getMessage()
            and rec.levelno == logging.INFO
            for rec in caplog.records
        )

    def test_hashes_csv_reports_mismatch_missing_and_unlisted(self, tmp_path, caplog):
        zip_path = tmp_path / "tampered.zip"
        acq_bytes = b'{"started": "2026-01-01T00:00:00Z"}'
        tampered_bytes = b"modified-data"
        extra_bytes = b"unlisted-file"
        hashes_csv = (
            f"acquisition.json,{self._sha256(acq_bytes)}\n"
            f"command.log,{self._sha256(b'original-data')}\n"
            f"missing.txt,{self._sha256(b'missing')}\n"
        )
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("acquisition.json", acq_bytes)
            zf.writestr("command.log", tampered_bytes)
            zf.writestr("extra.txt", extra_bytes)
            zf.writestr("hashes.csv", hashes_csv)

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(zip_path))
            command.init()

        warnings = [
            rec.getMessage() for rec in caplog.records if rec.levelno == logging.WARNING
        ]
        assert any('SHA-256 mismatch for "command.log"' in msg for msg in warnings)
        assert any('listed entry "missing.txt" is missing' in msg for msg in warnings)
        assert any('unlisted entry "extra.txt" found' in msg for msg in warnings)
        assert not any(
            "integrity check passed" in rec.getMessage() for rec in caplog.records
        )

    def _warnings(self, caplog):
        return [
            rec.getMessage() for rec in caplog.records if rec.levelno == logging.WARNING
        ]

    def _passed(self, caplog):
        return any(
            "integrity check passed" in rec.getMessage() for rec in caplog.records
        )

    def test_bad_zip_member_does_not_interrupt_verification(self, tmp_path, caplog):
        zip_path = tmp_path / "corrupt-member.zip"
        acq_bytes = b'{"started": "2026-01-01T00:00:00Z"}'
        log_bytes = b"command output stored without compression"
        hashes_csv = (
            f"acquisition.json,{self._sha256(acq_bytes)}\n"
            f"command.log,{self._sha256(log_bytes)}\n"
        )
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("acquisition.json", acq_bytes)
            zf.writestr(
                zipfile.ZipInfo("command.log"),
                log_bytes,
                compress_type=zipfile.ZIP_STORED,
            )
            zf.writestr("hashes.csv", hashes_csv)

        # Corrupt the stored bytes of command.log so its CRC check fails on read.
        data = bytearray(zip_path.read_bytes())
        offset = data.index(log_bytes)
        data[offset] ^= 0xFF
        zip_path.write_bytes(bytes(data))

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(zip_path))
            command.init()

        assert any(
            'unable to hash "command.log"' in msg and "Bad CRC-32" in msg
            for msg in self._warnings(caplog)
        )
        assert not self._passed(caplog)

    def test_bad_zip_hashes_csv_does_not_interrupt_verification(self, tmp_path, caplog):
        zip_path = tmp_path / "corrupt-hashes.zip"
        acq_bytes = b'{"started": "2026-01-01T00:00:00Z"}'
        hashes_csv = f"acquisition.json,{self._sha256(acq_bytes)}\n".encode()
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("acquisition.json", acq_bytes)
            zf.writestr(
                zipfile.ZipInfo("hashes.csv"),
                hashes_csv,
                compress_type=zipfile.ZIP_STORED,
            )

        data = bytearray(zip_path.read_bytes())
        offset = data.index(hashes_csv)
        data[offset] ^= 0xFF
        zip_path.write_bytes(bytes(data))

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(zip_path))
            command.init()

        assert any(
            "Unable to read AndroidQF hashes.csv" in msg
            and "Integrity could not be verified" in msg
            for msg in self._warnings(caplog)
        )
        assert not self._passed(caplog)

    def test_csv_error_does_not_interrupt_verification(
        self, tmp_path, caplog, monkeypatch
    ):
        zip_path = tmp_path / "csv-error.zip"
        acq_bytes = b'{"started": "2026-01-01T00:00:00Z"}'
        hashes_csv = f"acquisition.json,{self._sha256(acq_bytes)}\n"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("acquisition.json", acq_bytes)
            zf.writestr("hashes.csv", hashes_csv)

        def broken_reader(*args, **kwargs):
            raise csv.Error("field larger than field limit")

        monkeypatch.setattr("mvt.android.cmd_check_androidqf.csv.reader", broken_reader)

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(zip_path))
            command.init()

        assert any(
            "unable to parse hashes.csv" in msg
            and "Integrity could not be verified" in msg
            for msg in self._warnings(caplog)
        )
        assert not self._passed(caplog)

    def test_duplicate_manifest_entry_is_reported(self, tmp_path, caplog):
        zip_path = tmp_path / "dup-manifest.zip"
        acq_bytes = b'{"started": "2026-01-01T00:00:00Z"}'
        hashes_csv = (
            f"acquisition.json,{self._sha256(acq_bytes)}\n"
            f"acquisition.json,{self._sha256(b'other')}\n"
        )
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("acquisition.json", acq_bytes)
            zf.writestr("hashes.csv", hashes_csv)

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(zip_path))
            command.init()

        assert any(
            'duplicate manifest entry "acquisition.json"' in msg
            for msg in self._warnings(caplog)
        )
        assert not self._passed(caplog)

    def test_duplicate_zip_filename_is_reported(self, tmp_path, caplog):
        zip_path = tmp_path / "dup-zip.zip"
        acq_bytes = b'{"started": "2026-01-01T00:00:00Z"}'
        hashes_csv = f"acquisition.json,{self._sha256(acq_bytes)}\n"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("acquisition.json", acq_bytes)
            zf.writestr("acquisition.json", b"second copy with different content")
            zf.writestr("hashes.csv", hashes_csv)

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(zip_path))
            command.init()

        assert any(
            'duplicate archive filename "acquisition.json"' in msg
            for msg in self._warnings(caplog)
        )
        assert not self._passed(caplog)

    def test_nested_hashes_csv_with_full_coverage_passes(self, tmp_path, caplog):
        zip_path = tmp_path / "nested-full.zip"
        acq_bytes = b'{"started": "2026-01-01T00:00:00Z"}'
        log_bytes = b"command output"
        meta_bytes = b"nested metadata"
        hashes_csv = (
            f"acquisition.json,{self._sha256(acq_bytes)}\n"
            f"command.log,{self._sha256(log_bytes)}\n"
            f"meta/info.txt,{self._sha256(meta_bytes)}\n"
        )
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("acquisition.json", acq_bytes)
            zf.writestr("command.log", log_bytes)
            zf.writestr("meta/info.txt", meta_bytes)
            zf.writestr("meta/hashes.csv", hashes_csv)

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(zip_path))
            command.init()

        assert any(
            "all 3 entries in hashes.csv verified" in rec.getMessage()
            for rec in caplog.records
        )
        assert self._passed(caplog)

    def test_nested_hashes_csv_reports_files_outside_its_directory(
        self, tmp_path, caplog
    ):
        zip_path = tmp_path / "nested-partial.zip"
        meta_bytes = b"nested metadata"
        outside_bytes = b"stored outside the manifest directory"
        hashes_csv = f"info.txt,{self._sha256(meta_bytes)}\n"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("outside.txt", outside_bytes)
            zf.writestr("meta/info.txt", meta_bytes)
            zf.writestr("meta/hashes.csv", hashes_csv)

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(zip_path))
            command.init()

        assert any(
            'unlisted entry "outside.txt" found' in msg
            for msg in self._warnings(caplog)
        )
        assert not self._passed(caplog)

    def test_nested_hashes_csv_in_directory_reports_uncovered_file(
        self, tmp_path, caplog
    ):
        data_path = tmp_path / "androidqf"
        (data_path / "meta").mkdir(parents=True)
        meta_bytes = b"nested metadata"
        outside_bytes = b"stored outside the manifest directory"
        (data_path / "outside.txt").write_bytes(outside_bytes)
        (data_path / "meta" / "info.txt").write_bytes(meta_bytes)
        (data_path / "meta" / "hashes.csv").write_text(
            f"meta/info.txt,{self._sha256(meta_bytes)}\n"
        )

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(data_path))
            command.init()

        assert any(
            'unlisted entry "outside.txt" found' in msg
            for msg in self._warnings(caplog)
        )
        assert not self._passed(caplog)

    def test_wrapped_acquisition_folder_still_passes(self, tmp_path, caplog):
        zip_path = tmp_path / "wrapped.zip"
        acq_bytes = b'{"started": "2026-01-01T00:00:00Z"}'
        log_bytes = b"command output"
        hashes_csv = (
            f"acquisition.json,{self._sha256(acq_bytes)}\n"
            f"command.log,{self._sha256(log_bytes)}\n"
        )
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("acquisition/acquisition.json", acq_bytes)
            zf.writestr("acquisition/command.log", log_bytes)
            zf.writestr("acquisition/hashes.csv", hashes_csv)

        with caplog.at_level(logging.INFO, logger="mvt.android.cmd_check_androidqf"):
            command = CmdAndroidCheckAndroidQF(target_path=str(zip_path))
            command.init()

        assert self._passed(caplog)

    @pytest.mark.parametrize("member", ["hashes.csv", "command.log"])
    def test_corrupt_deflate_stream(self, tmp_path, caplog, member):
        path = tmp_path / "acquisition.zip"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("command.log", b"output")
            archive.writestr("hashes.csv", f"command.log,{self._sha256(b'output')}\n")
            info = archive.getinfo(member)

        # Set the reserved DEFLATE block type after the local header and ASCII name.
        data = bytearray(path.read_bytes())
        data[info.header_offset + 30 + len(member)] |= 0x06
        path.write_bytes(data)

        with caplog.at_level(logging.INFO):
            CmdAndroidCheckAndroidQF(target_path=str(path)).init()

        assert any(member in msg for msg in self._warnings(caplog))
        assert not self._passed(caplog)

    @pytest.mark.parametrize("manifest", ["", "file,sha256\n"])
    def test_empty_manifest_cannot_pass(self, tmp_path, caplog, manifest):
        (tmp_path / "hashes.csv").write_text(manifest)
        with caplog.at_level(logging.INFO):
            CmdAndroidCheckAndroidQF(target_path=str(tmp_path)).init()

        assert any("no entries" in msg for msg in self._warnings(caplog))
        assert not self._passed(caplog)
