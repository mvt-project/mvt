# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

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
