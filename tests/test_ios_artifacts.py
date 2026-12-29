# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import io
import itertools
import json
import plistlib
import shutil
import tarfile
from importlib.metadata import EntryPoint
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from mvt.common.indicators import Indicators
from mvt.ios.artifact_detection import (
    artifact_providers,
    detect_artifact,
    detect_artifacts,
)
from mvt.ios.cli import check_artifacts
from mvt.ios.cmd_check_artifacts import CmdIOSCheckArtifacts
from mvt.ios.modules.base import IOSExtraction
from mvt.plugin import CorrelationModule, SysdiagnoseExtraction

from .utils import get_ios_backup_folder


class BackupProbe(IOSExtraction):
    supported_commands = (("ios", "check-backup"),)
    slug = "probe"

    def run(self):
        assert self.is_backup
        self.results = [{"source": "backup"}]


class ReplacementProbe(BackupProbe):
    replaces = BackupProbe


class SysdiagnoseProbe(SysdiagnoseExtraction):
    supported_commands = (("ios", "check-sysdiagnose"),)
    slug = "probe"

    def run(self):
        self.results = [{"source": "sysdiagnose"}]


class Combine(CorrelationModule):
    required_artifacts = ("backup", "sysdiagnose")

    def run(self):
        backup = list(self.artifacts["backup"].iter_results(BackupProbe))
        files = list(self.artifacts["sysdiagnose"].iter_results(SysdiagnoseProbe))
        assert backup == [{"source": "backup"}]
        assert files
        self.results = [{"files": len(files), "sources": sorted(self.artifacts)}]
        self.alertstore.high("Synthetic correlation finding", "", self.results[0])


class Dependent(CorrelationModule):
    required_artifacts = ("backup", "sysdiagnose")
    dependencies = (Combine,)

    def run(self):
        self.results = self.get_dependency_results(Combine)


@pytest.fixture(autouse=True)
def no_default_iocs(monkeypatch):
    monkeypatch.setattr(
        Indicators, "load_indicators_files", lambda *args, **kwargs: None
    )


@pytest.fixture
def acquisitions(tmp_path):
    backup = tmp_path / "phone"
    shutil.copytree(get_ios_backup_folder(), backup)
    sysdiagnose = tmp_path / "diagnostics"
    sysdiagnose.mkdir()
    (sysdiagnose / "ps.txt").write_text("processes")
    (sysdiagnose / "taskinfo.txt").write_text("tasks")
    return {"backup": backup, "sysdiagnose": sysdiagnose}


@pytest.fixture
def small_commands(monkeypatch):
    # Keep the real command lifecycle, adapters, persistence and module runner.
    # Restrict extractors to isolate orchestration from unrelated parsers.
    families = {
        "backup": [BackupProbe],
        "sysdiagnose": [SysdiagnoseProbe],
    }
    providers = artifact_providers()
    for kind, modules in families.items():
        command = providers[kind].command

        def init(self, _init=command.__init__, _modules=modules, **kwargs):
            _init(self, **kwargs)
            self.modules = _modules

        monkeypatch.setattr(command, "__init__", init)

    return providers


COMBINATIONS = [
    combination
    for size in (1, 2)
    for combination in itertools.combinations(("backup", "sysdiagnose"), size)
]


@pytest.mark.parametrize("kinds", COMBINATIONS)
def test_all_combinations(acquisitions, small_commands, tmp_path, kinds):
    output = tmp_path / "results"
    cmd = CmdIOSCheckArtifacts(
        paths=tuple(str(acquisitions[kind]) for kind in reversed(kinds)),
        results_path=str(output),
        custom_modules=[ReplacementProbe, Combine, Dependent],
        hashes=True,
    )
    cmd.run()
    assert set(cmd.children) == set(kinds)
    assert set(cmd.artifacts) == set(kinds)
    expected = [Combine, Dependent] if len(kinds) == 2 else []
    assert [type(module) for module in cmd.executed] == expected
    assert any(alert for alert in cmd.alertstore.alerts) == bool(expected)
    for kind in kinds:
        info = json.loads((output / kind / "info.json").read_text())
        assert info["hashes"]
    manifest = json.loads((output / "artifacts.json").read_text())
    assert {entry["type"] for entry in manifest} == set(kinds)
    for kind in ("backup", "sysdiagnose"):
        if kind in kinds:
            assert json.loads((output / kind / "probe.json").read_text()) == [
                {"source": kind}
            ]


def make_archive(path, files):
    with tarfile.open(path, "w:gz") as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))


def test_renamed_archive(tmp_path, small_commands):
    kind = "sysdiagnose"
    path = tmp_path / "capture.bin"
    files = {
        "capture/ps.txt": b"processes",
        "capture/taskinfo.txt": b"tasks",
        "._capture": b"",
    }
    make_archive(path, files)
    assert detect_artifact(str(path)).kind == kind
    cmd = CmdIOSCheckArtifacts(paths=(str(path),))
    cmd.run()
    assert cmd.artifacts[kind].modules[0].results
    child = cmd.children[kind]
    assert child.sysdiagnose_archive is None
    assert child.temp_sysdiagnose_dir is None


def test_rejects_unknown_duplicate_and_ambiguous_inputs(tmp_path, acquisitions):
    wrong = tmp_path / "sysdiagnose.tar.gz"
    wrong.write_text("not an acquisition")
    with pytest.raises(ValueError, match="Cannot uniquely identify"):
        detect_artifact(str(wrong))
    with pytest.raises(ValueError, match="More than one"):
        detect_artifacts(
            (str(acquisitions["sysdiagnose"]), str(acquisitions["sysdiagnose"]))
        )
    with pytest.raises(ValueError, match="at least one"):
        detect_artifacts(())
    (acquisitions["backup"] / "ps.txt").touch()
    (acquisitions["backup"] / "taskinfo.txt").touch()
    with pytest.raises(ValueError, match="Cannot uniquely identify"):
        detect_artifact(str(acquisitions["backup"]))


def test_archive_unsafe_members_do_not_determine_type(tmp_path):
    archive = tmp_path / "unsafe.tar.gz"
    make_archive(archive, {"../capture/ps.txt": b"", "../capture/taskinfo.txt": b""})
    with pytest.raises(ValueError, match="Cannot uniquely identify"):
        detect_artifact(str(archive))


def test_rejects_encrypted_backup_before_output(acquisitions, tmp_path):
    (acquisitions["backup"] / "Manifest.plist").write_bytes(
        plistlib.dumps({"IsEncrypted": True})
    )
    output = tmp_path / "output"
    with pytest.raises(ValueError, match="Decrypt the backup"):
        CmdIOSCheckArtifacts(
            paths=(str(acquisitions["backup"]),), results_path=str(output)
        )
    assert not output.exists()


def test_output_cannot_pollute_evidence_or_reuse_stale_results(acquisitions, tmp_path):
    with pytest.raises(ValueError, match="outside the acquisitions"):
        CmdIOSCheckArtifacts(
            paths=(str(acquisitions["backup"]),),
            results_path=str(acquisitions["backup"] / "results"),
        )
    with pytest.raises(ValueError, match="new or empty"):
        CmdIOSCheckArtifacts(
            paths=(str(acquisitions["backup"]),), results_path=str(tmp_path)
        )


def test_missing_inputs_skip_correlation_but_still_extract(
    acquisitions, small_commands
):
    cmd = CmdIOSCheckArtifacts(
        paths=(str(acquisitions["backup"]),), custom_modules=[Combine]
    )
    with patch.object(cmd.log, "info") as info:
        cmd.run()
    info.assert_any_call("Skipping %s: missing %s", "Combine", "sysdiagnose")
    assert cmd.artifacts["backup"].modules
    assert cmd.executed == []


def test_disabled_correlation_and_dependency_selection(acquisitions, small_commands):
    paths = tuple(str(path) for path in acquisitions.values())
    cmd = CmdIOSCheckArtifacts(
        paths=paths, custom_modules=[Combine, Dependent], correlate=False
    )
    cmd.run()
    assert len(cmd.artifacts) == 2
    assert cmd.executed == []
    cmd = CmdIOSCheckArtifacts(
        paths=paths,
        custom_modules=[Dependent, Combine],
        module_name="Dependent",
    )
    cmd.run()
    assert [type(module) for module in cmd.executed] == [Combine, Dependent]


def test_cli_custom_correlation_module(acquisitions, small_commands, tmp_path):
    module = tmp_path / "custom.py"
    module.write_text(
        "from mvt.plugin import CorrelationModule\n"
        "class CustomCorrelation(CorrelationModule):\n"
        "    required_artifacts = ('backup', 'sysdiagnose')\n"
        "    def run(self):\n"
        "        self.results = [{'sources': sorted(self.artifacts)}]\n"
    )
    output = tmp_path / "output"
    result = CliRunner().invoke(
        check_artifacts,
        [
            "--load-module",
            str(module),
            "--output",
            str(output),
            "--correlation-module",
            "CustomCorrelation",
            str(acquisitions["sysdiagnose"]),
            str(acquisitions["backup"]),
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads((output / "custom_correlation.json").read_text()) == [
        {"sources": ["backup", "sysdiagnose"]}
    ]


def test_cli_invalid_input_fails_before_analysis(tmp_path):
    unknown = tmp_path / "unknown"
    unknown.touch()
    output = tmp_path / "results"
    result = CliRunner().invoke(check_artifacts, ["-o", str(output), str(unknown)])
    assert result.exit_code != 0
    assert "Cannot uniquely identify" in result.output
    assert not output.exists()


def test_cleanup_after_archive_module_init_failure(
    tmp_path, small_commands, monkeypatch
):
    path = tmp_path / "capture.tar.gz"
    make_archive(path, {"capture/ps.txt": b"", "capture/taskinfo.txt": b""})

    def fail(self, module):
        raise RuntimeError("initialization failed")

    monkeypatch.setattr(small_commands["sysdiagnose"].command, "module_init", fail)
    cmd = CmdIOSCheckArtifacts(paths=(str(path),))
    with pytest.raises(RuntimeError, match="initialization failed"):
        cmd.run()
    child = cmd.children["sysdiagnose"]
    assert child.sysdiagnose_archive is None
    assert child.temp_sysdiagnose_dir is None


@pytest.mark.parametrize("cyclic", [False, True])
def test_unrunnable_correlation_does_not_skip_extraction(
    acquisitions, small_commands, cyclic
):
    class Unrunnable(CorrelationModule):
        required_artifacts = ("backup", "sysdiagnose")
        dependencies = (Dependent,)

    if cyclic:
        Unrunnable.dependencies = (Unrunnable,)
    cmd = CmdIOSCheckArtifacts(
        paths=tuple(str(acquisitions[kind]) for kind in ("backup", "sysdiagnose")),
        custom_modules=[Unrunnable],
        module_name="Unrunnable",
    )
    cmd.run()
    assert set(cmd.artifacts) == {"backup", "sysdiagnose"}
    assert all(context.modules for context in cmd.artifacts.values())
    assert cmd.executed == []


def test_backup_parent_rejects_ambiguous_child(acquisitions, tmp_path):
    backup = acquisitions["backup"]
    (backup / "ps.txt").touch()
    (backup / "taskinfo.txt").touch()
    parent = tmp_path / "backups"
    parent.mkdir()
    backup.rename(parent / "phone")
    with pytest.raises(ValueError, match="Cannot uniquely identify"):
        detect_artifact(str(parent))


def test_symlinked_backup_child_cannot_bypass_output_check(acquisitions, tmp_path):
    parent = tmp_path / "backups"
    parent.mkdir()
    (parent / "phone").symlink_to(acquisitions["backup"], target_is_directory=True)
    output = acquisitions["backup"] / "results"
    with pytest.raises(ValueError, match="outside the acquisitions"):
        CmdIOSCheckArtifacts(paths=(str(parent),), results_path=str(output))
    assert not output.exists()


@pytest.mark.parametrize("extra_member", ["other/readme.txt", "readme.txt"])
def test_sysdiagnose_with_extra_archive_root_is_rejected(tmp_path, extra_member):
    archive = tmp_path / "capture.tar.gz"
    make_archive(
        archive,
        {
            "capture/ps.txt": b"",
            "capture/taskinfo.txt": b"",
            extra_member: b"notes",
        },
    )
    output = tmp_path / "results"
    with pytest.raises(ValueError, match="top-level directory"):
        CmdIOSCheckArtifacts(paths=(str(archive),), results_path=str(output))
    assert not output.exists()


def test_list_modules_does_not_make_output_unusable(
    acquisitions, small_commands, tmp_path
):
    output = tmp_path / "results"
    args = ["-o", str(output), str(acquisitions["sysdiagnose"])]
    result = CliRunner().invoke(check_artifacts, ["--list-modules", *args])
    assert result.exit_code == 0, result.output
    assert not output.exists()
    result = CliRunner().invoke(check_artifacts, args)
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize("name", ["backup", "../escape", "bad.name"])
def test_invalid_provider_names(monkeypatch, name):
    entry = EntryPoint(name=name, value="unused", group="mvt.ios.artifacts")
    monkeypatch.setattr(
        "mvt.ios.artifact_detection.entry_points", lambda group: [entry]
    )
    with pytest.raises(ValueError, match="Invalid or duplicate"):
        artifact_providers()


def test_additional_providers_and_ambiguity(monkeypatch, acquisitions, tmp_path):
    from unittest.mock import Mock

    from mvt.plugin import ArtifactProvider, Command

    entries = []
    monkeypatch.setattr(
        "mvt.ios.artifact_detection.entry_points", lambda group: entries
    )
    for index in range(3):
        entry = Mock()
        entry.name = f"extra{index}"
        entry.load.return_value = ArtifactProvider(
            lambda path, name=entry.name: path if path.name == name else None, Command
        )
        entries.append(entry)
        path = tmp_path / entry.name
        path.touch()
        acquisitions[entry.name] = path
    assert set(detect_artifacts(tuple(map(str, acquisitions.values())))) == set(
        acquisitions
    )
    entries[0].load.return_value = ArtifactProvider(lambda path: path, Command)
    assert detect_artifact(str(acquisitions["backup"])).kind == "backup"
    with pytest.raises(ValueError, match="Cannot uniquely identify"):
        detect_artifact(str(acquisitions["extra1"]))


@pytest.mark.parametrize("fail", [False, True])
def test_child_finalizes_once(acquisitions, small_commands, monkeypatch, fail):
    command = small_commands["sysdiagnose"].command
    recorded = []

    def finish(self):
        recorded.append(self)

    def abort(self):
        raise RuntimeError("interrupted")

    monkeypatch.setattr(command, "finish", finish)
    cmd = CmdIOSCheckArtifacts(paths=(str(acquisitions["sysdiagnose"]),))
    if fail:
        monkeypatch.setattr(command, "init", abort)
        with pytest.raises(RuntimeError, match="interrupted"):
            cmd.run()
    else:
        cmd.run()
    assert recorded == [cmd.children["sysdiagnose"]]


def test_invalid_manifest_is_a_cli_error(acquisitions, tmp_path):
    backup = acquisitions["backup"]
    (backup / "Manifest.plist").write_bytes(b"broken")
    output = tmp_path / "output"
    result = CliRunner().invoke(check_artifacts, ["-o", str(output), str(backup)])
    assert result.exit_code == 1
    assert "Invalid backup manifest" in result.output
    assert not output.exists()


def test_select_correlation_by_original_name(acquisitions, small_commands):
    class Alternative(Combine):
        replaces = Combine

    cmd = CmdIOSCheckArtifacts(
        paths=tuple(map(str, acquisitions.values())),
        custom_modules=[Combine, Alternative],
        module_name="Combine",
    )
    cmd.run()
    assert [type(module) for module in cmd.executed] == [Alternative]
