# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import json
import logging
import plistlib
from pathlib import Path
from xml.parsers.expat import ExpatError

from mvt.common.command import Command
from mvt.ios.cmd_check_sysdiagnose import CmdIOSCheckSysdiagnose

from .artifact_detection import artifact_providers, detect_artifacts
from .modules.correlation import ArtifactContext, CorrelationModule

log = logging.getLogger(__name__)


class CmdIOSCheckArtifacts(Command):
    def __init__(
        self,
        paths: tuple[str, ...],
        results_path=None,
        ioc_files=None,
        module_name=None,
        module_options=None,
        hashes=False,
        custom_modules=None,
        correlate=True,
        disable_version_check=False,
        disable_indicator_check=False,
    ):
        # Validate every input before producing any results.
        self.providers = artifact_providers()
        self.inputs = detect_artifacts(paths, self.providers)
        if results_path:
            output = Path(results_path).resolve()
            for artifact in self.inputs.values():
                source = Path(artifact.path)
                if output == source or (
                    source.is_dir() and output.is_relative_to(source)
                ):
                    raise ValueError(
                        "The output directory must be outside the acquisitions"
                    )
            if output.exists() and (not output.is_dir() or any(output.iterdir())):
                raise ValueError(
                    "Use a new or empty output directory to avoid mixing analysis results"
                )
            results_path = str(output)
        backup = self.inputs.get("backup")
        if backup:
            manifest = Path(backup.path) / "Manifest.plist"
            if manifest.is_file():
                try:
                    with manifest.open("rb") as handle:
                        metadata = plistlib.load(handle)
                except (plistlib.InvalidFileException, ExpatError, ValueError) as exc:
                    raise ValueError(f"Invalid backup manifest: {manifest}") from exc
                if not isinstance(metadata, dict):
                    raise ValueError(f"Invalid backup manifest: {manifest}")
                if metadata.get("IsEncrypted"):
                    raise ValueError(
                        "Decrypt the backup first with mvt-ios decrypt-backup"
                    )
            with (Path(backup.path) / "Manifest.db").open("rb") as handle:
                if handle.read(16) != b"SQLite format 3\x00":
                    raise ValueError(
                        "Manifest.db is encrypted or invalid; use a decrypted iOS backup"
                    )
        super().__init__(
            results_path=results_path,
            ioc_files=ioc_files,
            module_name=module_name,
            module_options=module_options,
            hashes=hashes,
            custom_modules=custom_modules,
            log=log,
            disable_version_check=disable_version_check,
            disable_indicator_check=disable_indicator_check,
        )
        self.name = "check-artifacts"
        self.platform = "ios"
        self.correlate = correlate
        self.artifacts: dict[str, ArtifactContext] = {}
        self.children: dict[str, Command] = {}

    def _apply_replacements(self, modules):
        # An ineligible replacement must not suppress an eligible original.
        available = []
        for module in modules:
            if not issubclass(module, CorrelationModule):
                raise ValueError(f"{module.__name__} must extend CorrelationModule")
            required = set(module.required_artifacts)
            if len(required) < 2 or not required.issubset(self.providers):
                raise ValueError(
                    f"{module.__name__} must require at least two valid artifact types"
                )
            missing = required - self.inputs.keys()
            if missing:
                self.log.info(
                    "Skipping %s: missing %s",
                    module.__name__,
                    ", ".join(sorted(missing)),
                )
                if self.module_name == module.__name__:
                    raise ValueError(
                        f"{module.__name__} requires missing artifacts: {', '.join(sorted(missing))}"
                    )
                continue
            available.append(module)
        return super()._apply_replacements(available)

    def _available_modules(self):
        if not self.correlate:
            return []
        available = super()._available_modules()
        if self.module_name and not any(
            module.__name__ == self.module_name
            for module in [*available, *self.module_replacements]
        ):
            raise ValueError(
                f"No correlation module named {self.module_name} is available"
            )
        return available

    def _ordered_modules(self):
        # The base command returns None for an unsatisfied dependency or cycle,
        # which would abort run() before init() extracts any acquisitions.
        # A skipped correlation phase must not cancel the independent extraction.
        return super()._ordered_modules() or []

    def _make_child(self, kind, artifact, store=True):
        output = (
            str(Path(self.results_path) / kind) if self.results_path and store else None
        )
        return self.providers[kind].command(
            target_path=artifact.path,
            results_path=output,
            iocs=self.iocs if store else None,
            ioc_files=self.ioc_files,
            module_options=self.module_options,
            hashes=self.hashes,
            custom_modules=self.custom_modules,
        )

    def list_modules(self):
        for kind, artifact in self.inputs.items():
            self._make_child(kind, artifact, store=False).list_modules()
        super().list_modules()

    def init(self):
        # Fixed order makes execution independent of the order of CLI paths.
        for kind in self.providers:
            if kind not in self.inputs:
                continue
            artifact = self.inputs[kind]
            self.log.info("Detected %s acquisition: %s", kind, artifact.path)
            child = self._make_child(kind, artifact)
            self.children[kind] = child
            if isinstance(child, CmdIOSCheckSysdiagnose):
                child.warn_if_no_checks()
            try:
                child.run()
            finally:
                self._setup_logging()
            self.artifacts[kind] = ArtifactContext(
                kind=kind,
                path=artifact.path,
                results_path=child.results_path,
                modules=tuple(child.executed),
                replacements=dict(child.module_replacements),
            )
            self.timeline.extend(child.timeline)
            self.url_results.extend(child.url_results)
            self.alertstore.extend(child.alertstore.alerts)

    def module_init(self, module):
        module.artifacts = dict(self.artifacts)

    def _store_info(self):
        super()._store_info()
        if self.results_path:
            with (Path(self.results_path) / "artifacts.json").open(
                "w", encoding="utf-8"
            ) as handle:
                json.dump(
                    [
                        {"type": kind, "path": artifact.path, "results_directory": kind}
                        for kind, artifact in self.inputs.items()
                    ],
                    handle,
                    indent=4,
                )
