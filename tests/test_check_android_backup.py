# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import json
import logging
import os

import pytest
from click.testing import CliRunner

from mvt.android.cli import check_backup
from mvt.common.config import settings

from .utils import get_artifact_folder

TEST_BACKUP_PASSWORD = "123456"


class TestCheckAndroidBackupCommand:
    def test_alerts_timeline_header_does_not_claim_a_timezone(self, tmp_path):
        # Backup SMS dates are in UTC unless --timezone is given.
        path = os.path.join(get_artifact_folder(), "android_backup/backup.ab")
        result = CliRunner().invoke(check_backup, ["-o", str(tmp_path), path])
        assert result.exit_code == 0

        header = (tmp_path / "alerts_timeline.csv").read_text().splitlines()[0]
        assert header.startswith('"Event Time"')

    @pytest.mark.parametrize(
        "arguments, expected, warning",
        [
            (["--timezone", "Europe/Paris"], "2022-02-22 16:29:41.956000", None),
            (
                ["--timezone", "Mars/Olympus_Mons"],
                "2022-02-22 15:29:41.956000",
                "Unknown device timezone",
            ),
            ([], "2022-02-22 15:29:41.956000", "Pass --timezone"),
        ],
        ids=["known", "unknown", "missing"],
    )
    def test_timezone_option(self, tmp_path, caplog, arguments, expected, warning):
        path = os.path.join(get_artifact_folder(), "android_backup/backup.ab")

        result = CliRunner().invoke(
            check_backup, [*arguments, "-o", str(tmp_path), path]
        )

        assert result.exit_code == 0
        messages = json.loads((tmp_path / "sms.json").read_text())
        assert messages[0]["isodate"] == expected
        assert messages[0]["isodate_utc"] == "2022-02-22 15:29:41.956000"
        if warning:
            assert warning in caplog.text
        else:
            assert "device timezone" not in caplog.text

    def test_check_encrypted_backup_prompt_valid(self, mocker):
        """Prompt for password on CLI"""
        prompt_mock = mocker.patch(
            "mvt.android.modules.backup.helpers.prompt_password",
            return_value=TEST_BACKUP_PASSWORD,
        )
        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted/backup.ab")
        result = runner.invoke(check_backup, [path])

        assert prompt_mock.call_count == 1
        assert result.exit_code == 0

    def test_check_encrypted_backup_cli(self, mocker):
        """Provide password as CLI argument"""
        prompt_mock = mocker.patch(
            "mvt.android.modules.backup.helpers.prompt_password",
            return_value=TEST_BACKUP_PASSWORD,
        )

        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted/backup.ab")
        result = runner.invoke(
            check_backup, ["--backup-password", TEST_BACKUP_PASSWORD, path]
        )

        assert prompt_mock.call_count == 0
        assert result.exit_code == 0

    def test_check_encrypted_backup_cli_invalid(self, mocker, caplog):
        """Provide password as CLI argument"""
        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted/backup.ab")

        with caplog.at_level(logging.CRITICAL):
            result = runner.invoke(
                check_backup, ["--backup-password", "invalid_password", path]
            )

        assert result.exit_code == 1
        assert "Invalid backup password" in caplog.text

    def test_check_encrypted_backup_prompt_retry(self, mocker):
        """A wrong password at the prompt is asked for again"""
        prompt_mock = mocker.patch(
            "mvt.android.modules.backup.helpers.prompt_password",
            side_effect=["wrong_password", TEST_BACKUP_PASSWORD],
        )
        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted/backup.ab")
        result = runner.invoke(check_backup, [path])

        assert prompt_mock.call_count == 2
        assert result.exit_code == 0

    def test_check_encrypted_backup_prompt_gives_up(self, mocker, caplog):
        """The prompt gives up after three wrong passwords"""
        prompt_mock = mocker.patch(
            "mvt.android.modules.backup.helpers.prompt_password",
            return_value="wrong_password",
        )
        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted/backup.ab")

        with caplog.at_level(logging.CRITICAL):
            result = runner.invoke(check_backup, [path])

        assert prompt_mock.call_count == 3
        assert result.exit_code == 1
        assert "Invalid backup password" in caplog.text

    def test_check_encrypted_backup_prompt_retry_empty(self, mocker, caplog):
        """An empty answer on a retry ends the check"""
        prompt_mock = mocker.patch(
            "mvt.android.modules.backup.helpers.prompt_password",
            side_effect=["wrong_password", ""],
        )
        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted/backup.ab")

        with caplog.at_level(logging.CRITICAL):
            result = runner.invoke(check_backup, [path])

        assert prompt_mock.call_count == 2
        assert result.exit_code == 1
        assert "No backup password provided" in caplog.text

    def test_check_encrypted_backup_cli_invalid_no_prompt(self, mocker):
        """A password given on the command line is not asked for again"""
        prompt_mock = mocker.patch(
            "mvt.android.modules.backup.helpers.prompt_password",
            return_value=TEST_BACKUP_PASSWORD,
        )
        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted/backup.ab")
        result = runner.invoke(
            check_backup, ["--backup-password", "invalid_password", path]
        )

        assert prompt_mock.call_count == 0
        assert result.exit_code == 1

    def test_check_encrypted_backup_env(self, mocker):
        """Provide password as environment variable"""
        prompt_mock = mocker.patch(
            "mvt.android.modules.backup.helpers.prompt_password",
            return_value=TEST_BACKUP_PASSWORD,
        )

        os.environ["MVT_ANDROID_BACKUP_PASSWORD"] = TEST_BACKUP_PASSWORD
        settings.__init__()  # Reset settings

        runner = CliRunner()
        path = os.path.join(get_artifact_folder(), "androidqf_encrypted/backup.ab")
        result = runner.invoke(check_backup, [path])

        assert prompt_mock.call_count == 0
        assert result.exit_code == 0
        del os.environ["MVT_ANDROID_BACKUP_PASSWORD"]
        settings.__init__()  # Reset settings
