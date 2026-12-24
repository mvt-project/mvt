# Mobile Verification Toolkit (MVT)
# Copyright (c) 2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import os

import pytest
from click.testing import CliRunner

from mvt.android.cli import cli as android_cli
from mvt.ios.cli import cli as ios_cli

from .utils import get_artifact_folder, get_ios_backup_folder

ANDROIDQF = os.path.join(get_artifact_folder(), "androidqf")
QUESTION = "Overwrite it? [y/N]"

# Every command which stores results, with a target it accepts.
COMMANDS = [
    (android_cli, "check-androidqf", ANDROIDQF),
    (android_cli, "check-backup", os.path.join(ANDROIDQF, "backup.ab")),
    (android_cli, "check-bugreport", ANDROIDQF),
    (android_cli, "check-intrusion-logs", ANDROIDQF),
    (ios_cli, "check-backup", get_ios_backup_folder()),
    (ios_cli, "check-fs", get_ios_backup_folder()),
    (ios_cli, "check-sysdiagnose", get_ios_backup_folder()),
]


@pytest.fixture()
def used_output(tmp_path):
    """An output folder which an earlier run wrote to."""
    output = tmp_path / "output"
    output.mkdir()
    for name in ("command.log", "info.json", "sms.json"):
        (output / name).write_text("earlier run")
    return output


@pytest.fixture()
def run(mocker):
    return mocker.patch("mvt.common.command.Command.run", autospec=True)


def _content(output):
    return {path.name: path.read_text() for path in output.iterdir()}


def _invoke(cli, command, output, target, *options, answer=None):
    return CliRunner().invoke(
        cli.commands[command], [*options, "--output", str(output), target], input=answer
    )


def test_every_command_with_an_output_folder_is_covered():
    commands = {
        (cli, name)
        for cli in (android_cli, ios_cli)
        for name, command in cli.commands.items()
        if any("--output" in parameter.opts for parameter in command.params)
    }

    assert commands == {(cli, name) for cli, name, _ in COMMANDS}


@pytest.mark.parametrize(("cli", "command", "target"), COMMANDS)
class TestConfirmOverwrite:
    # No answer at all is what a script without a terminal gives.
    @pytest.mark.parametrize("answer", ["n\n", "\n", None])
    def test_refusing_leaves_the_folder_alone(
        self, cli, command, target, used_output, run, caplog, answer
    ):
        before = _content(used_output)

        result = _invoke(cli, command, used_output, target, answer=answer)

        assert result.exit_code == 1
        assert QUESTION in result.output
        assert "pass --overwrite" in caplog.text
        assert _content(used_output) == before
        run.assert_not_called()

    def test_agreeing_runs_the_command(
        self, cli, command, target, used_output, run, caplog
    ):
        result = _invoke(cli, command, used_output, target, answer="y\n")

        assert result.exit_code == 0
        assert QUESTION in result.output
        assert "pass --overwrite" not in caplog.text
        run.assert_called_once()

    def test_option_replaces_the_question(self, cli, command, target, used_output, run):
        result = _invoke(cli, command, used_output, target, "--overwrite")

        assert result.exit_code == 0
        assert QUESTION not in result.output
        run.assert_called_once()

    @pytest.mark.parametrize("exists", [False, True])
    def test_unused_folder_needs_no_confirmation(
        self, cli, command, target, tmp_path, run, exists
    ):
        output = tmp_path / "new"
        if exists:
            output.mkdir()
            (output / "notes.txt").write_text("not from MVT")

        result = _invoke(cli, command, output, target)

        assert result.exit_code == 0
        assert QUESTION not in result.output
        run.assert_called_once()


@pytest.mark.parametrize("command", ["check-androidqf", "check-backup"])
def test_non_interactive_refuses_without_asking(command, used_output, run, caplog):
    target = os.path.join(ANDROIDQF, "backup.ab")
    before = _content(used_output)

    result = _invoke(
        android_cli, command, used_output, target, "--non-interactive", answer="y\n"
    )

    assert result.exit_code == 1
    assert QUESTION not in result.output
    assert "pass --overwrite" in caplog.text
    assert _content(used_output) == before
    run.assert_not_called()


def test_non_interactive_can_be_combined_with_overwrite(used_output, run):
    result = _invoke(
        android_cli,
        "check-androidqf",
        used_output,
        ANDROIDQF,
        "--non-interactive",
        "--overwrite",
    )

    assert result.exit_code == 0
    run.assert_called_once()


def test_acquisition_used_as_output_is_rejected_without_asking(tmp_path, run, caplog):
    (tmp_path / "command.log").write_text("evidence")

    result = _invoke(
        android_cli, "check-androidqf", tmp_path, str(tmp_path), answer="y\n"
    )

    assert result.exit_code == 1
    assert QUESTION not in result.output
    assert "choose a separate output directory" in caplog.text
    run.assert_not_called()


def test_confirmed_run_replaces_the_earlier_output(used_output):
    result = _invoke(
        android_cli, "check-androidqf", used_output, ANDROIDQF, answer="y\n"
    )

    assert result.exit_code == 0
    content = _content(used_output)
    # The log is continued, everything else is new.
    assert content.pop("command.log").startswith("earlier run")
    assert "sms.json" in content
    assert "earlier run" not in content.values()
