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

import pytest
from click.testing import CliRunner

from mvt.android.cli import check_androidqf
from mvt.android.cmd_check_androidqf import CmdAndroidCheckAndroidQF
from mvt.android.modules.androidqf import ANDROIDQF_MODULES
from mvt.android.modules.androidqf.aqf_log_timestamps import AQFLogTimestamps
from mvt.android.modules.backup import BACKUP_MODULES
from mvt.android.modules.bugreport import BUGREPORT_MODULES
from mvt.android.modules.bugreport.mounts import Mounts as BugReportMounts
from mvt.android.modules.intrusion_logs import INTRUSION_LOGS_MODULES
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

    def test_check(self):
        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf")
        result = runner.invoke(check_androidqf, [path])
        assert result.exit_code == 0

    @pytest.mark.parametrize(
        "module_name, filename",
        [("RootBinaries", "root_binaries.json"), ("Mounts", "mounts.json")],
    )
    def test_output_cannot_delete_acquisition_inputs(
        self, tmp_path, module_name, filename, caplog
    ):
        source = tmp_path / filename
        source.write_text('["/system/xbin/su"]')

        result = CliRunner().invoke(
            check_androidqf,
            ["--module", module_name, "--output", str(tmp_path), str(tmp_path)],
        )

        assert result.exit_code == 1
        assert "choose a separate output directory" in caplog.text
        assert source.read_text() == '["/system/xbin/su"]'
        assert list(tmp_path.iterdir()) == [source]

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


@pytest.fixture()
def acquisition_with_mounts(tmp_path):
    """An acquisition whose bugreport contains no mount information."""
    acquisition = tmp_path / "acquisition"
    acquisition.mkdir()
    (acquisition / "mounts.json").write_text(
        json.dumps(["/dev/block/dm-1 on /system type ext4 (rw,seclabel)"]),
        encoding="utf-8",
    )
    with zipfile.ZipFile(acquisition / "bugreport.zip", "w") as bugreport:
        bugreport.writestr("dumpstate.txt", "")
    return acquisition


def test_empty_bugreport_mounts_keep_androidqf_mounts(
    acquisition_with_mounts, tmp_path
):
    output = tmp_path / "output"

    CmdAndroidCheckAndroidQF(
        target_path=str(acquisition_with_mounts), results_path=str(output)
    ).run()

    mounts = json.loads((output / "mounts.json").read_text(encoding="utf-8"))
    assert [mount["mount_point"] for mount in mounts] == ["/system"]
    assert (output / "mounts_detected.json").is_file()


def test_sub_command_module_keeps_files_of_androidqf_module(
    acquisition_with_mounts, tmp_path, monkeypatch
):
    # Custom modules can still share a slug with a module of another command.
    monkeypatch.setattr(BugReportMounts, "slug", "mounts")
    output = tmp_path / "output"
    output.mkdir()
    (output / "mounts.json").write_text('["previous run"]', encoding="utf-8")

    CmdAndroidCheckAndroidQF(
        target_path=str(acquisition_with_mounts), results_path=str(output)
    ).run()

    mounts = json.loads((output / "mounts.json").read_text(encoding="utf-8"))
    assert [mount["mount_point"] for mount in mounts] == ["/system"]


def test_modules_run_by_check_androidqf_have_unique_slugs():
    modules = {
        *ANDROIDQF_MODULES,
        *BACKUP_MODULES,
        *BUGREPORT_MODULES,
        *INTRUSION_LOGS_MODULES,
    }

    slugs = [module.get_slug() for module in modules]

    assert len(slugs) == len(set(slugs))


@pytest.fixture()
def output_of_previous_run(tmp_path):
    """An output folder with a result of every sub-command."""
    output = tmp_path / "output"
    output.mkdir()
    for name in (
        "bugreport_mounts.json",
        "sms.json",
        "sms_detected.json",
        "security_event.json",
        "unrelated.json",
    ):
        (output / name).write_text('["previous run"]', encoding="utf-8")
    return output


@pytest.mark.parametrize("use_zip", [False, True])
@pytest.mark.parametrize("backup", [None, b"", b"ANDROID BACKUP\n5\n0\nnone\ncorrupt"])
def test_skipped_sub_commands_drop_results_of_previous_run(
    tmp_path, output_of_previous_run, use_zip, backup
):
    acquisition = tmp_path / "acquisition"
    acquisition.mkdir()
    (acquisition / "getprop.txt").write_text("", encoding="utf-8")
    if backup is not None:
        (acquisition / "backup.ab").write_bytes(backup)
    target = str(acquisition)
    if use_zip:
        target = shutil.make_archive(target, "zip", acquisition)

    CmdAndroidCheckAndroidQF(
        target_path=target, results_path=str(output_of_previous_run)
    ).run()

    leftovers = {
        path.name
        for path in output_of_previous_run.iterdir()
        if "previous run" in path.read_text(encoding="utf-8")
    }
    assert leftovers == {"unrelated.json"}


def test_skipped_sub_commands_keep_results_of_modules_not_selected(
    acquisition_with_mounts, output_of_previous_run
):
    (acquisition_with_mounts / "bugreport.zip").unlink()
    previous = {path.name for path in output_of_previous_run.iterdir()}

    CmdAndroidCheckAndroidQF(
        target_path=str(acquisition_with_mounts),
        results_path=str(output_of_previous_run),
        module_name="RootBinaries",
    ).run()

    assert previous <= {path.name for path in output_of_previous_run.iterdir()}


def test_rerun_logs_replaced_files_of_sub_commands_once(
    acquisition_with_mounts, output_of_previous_run, caplog
):
    (output_of_previous_run / "mounts.json").write_text("[]", encoding="utf-8")
    (output_of_previous_run / "command.log").write_text("", encoding="utf-8")

    with caplog.at_level(logging.INFO, logger="mvt"):
        CmdAndroidCheckAndroidQF(
            target_path=str(acquisition_with_mounts),
            results_path=str(output_of_previous_run),
        ).run()

    messages = [
        message for message in caplog.messages if "of an earlier run" in message
    ]
    assert sorted(messages) == [
        'Deleted "bugreport_mounts.json" of an earlier run',
        'Deleted "security_event.json" of an earlier run',
        'Deleted "sms.json" of an earlier run',
        'Deleted "sms_detected.json" of an earlier run',
        'Overwrote "mounts.json" of an earlier run',
        f"The output folder {output_of_previous_run} already contains the output "
        "of an earlier run. Every file of it which this run overwrites or deletes "
        "will be logged.",
    ]
