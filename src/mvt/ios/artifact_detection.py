# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

"""Identify iOS acquisitions by content, independent of input filenames."""

import re
import tarfile
import zlib
from dataclasses import dataclass
from importlib.metadata import entry_points
from pathlib import Path, PurePosixPath

from .artifact_provider import ArtifactProvider
from .cmd_check_backup import CmdIOSCheckBackup, is_ios_backup_folder
from .cmd_check_sysdiagnose import CmdIOSCheckSysdiagnose


@dataclass(frozen=True)
class ArtifactInput:
    kind: str
    path: str


def _is_sysdiagnose(names: set[str]) -> bool:
    # Match the layout, not the capture's name (which users often rename).
    return (
        "system_logs.logarchive" in names
        or len(
            names
            & {"sysdiagnose.log", "ps.txt", "taskinfo.txt", "spindump-nosymbols.txt"}
        )
        >= 2
    )


def _backup(path: Path) -> Path | None:
    if not path.is_dir():
        return None
    if is_ios_backup_folder(str(path)):
        return path
    if _is_sysdiagnose({item.name for item in path.iterdir()}):
        return None
    backups = [
        item
        for item in path.iterdir()
        if item.is_dir() and is_ios_backup_folder(str(item))
    ]
    if len(backups) > 1:
        raise ValueError(f"Multiple backups in {path}. Specify one device folder.")
    if backups:
        return backups[0].resolve(strict=True)
    return None


def _sysdiagnose(path: Path) -> Path | None:
    if path.is_dir():
        return path if _is_sysdiagnose({item.name for item in path.iterdir()}) else None
    if not path.is_file():
        return None
    with path.open("rb") as handle:
        if handle.read(2) != b"\x1f\x8b":
            return None
    roots: dict[str, set[str]] = {}
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            name = PurePosixPath(member.name.replace("\\", "/"))
            if (
                name.is_absolute()
                or ".." in name.parts
                or not name.parts
                or name.name.startswith("._")
            ):
                continue
            names = roots.setdefault(name.parts[0], set())
            if len(name.parts) >= 2 and (member.isfile() or member.isdir()):
                names.add(name.parts[1])
    if not any(_is_sysdiagnose(names) for names in roots.values()):
        return None
    if len(roots) != 1:
        raise ValueError("Sysdiagnose archive must contain one top-level directory")
    return path


def artifact_providers() -> dict[str, ArtifactProvider]:
    providers = {
        "backup": ArtifactProvider(_backup, CmdIOSCheckBackup),
        "sysdiagnose": ArtifactProvider(_sysdiagnose, CmdIOSCheckSysdiagnose),
    }
    for entry in sorted(
        entry_points(group="mvt.ios.artifacts"), key=lambda ep: ep.name
    ):
        if not re.fullmatch(r"[a-z][a-z0-9_-]*", entry.name) or entry.name in providers:
            raise ValueError(f"Invalid or duplicate artifact type: {entry.name}")
        try:
            provider = entry.load()
        except Exception as exc:
            raise ValueError(
                f"Cannot load artifact provider {entry.name}: {exc}"
            ) from exc
        if not isinstance(provider, ArtifactProvider):
            raise ValueError(f"{entry.name} must export an ArtifactProvider")
        providers[entry.name] = provider
    return providers


def detect_artifact(
    value: str, providers: dict[str, ArtifactProvider] | None = None
) -> ArtifactInput:
    providers = providers or artifact_providers()
    path = Path(value).resolve(strict=True)
    # A recognized acquisition can contain files matching a plugin. Check
    # built-ins first, including the resolved root of a single-device backup.
    backup = providers["backup"].detect(path)
    try:
        diagnostic = providers["sysdiagnose"].detect(backup or path)
        matches = {"backup": backup, "sysdiagnose": diagnostic}
        if not any(matches.values()):
            matches = {
                kind: provider.detect(path)
                for kind, provider in providers.items()
                if kind not in matches
            }
    except (tarfile.TarError, EOFError, zlib.error) as exc:
        raise ValueError(f"Invalid acquisition archive {path}: {exc}") from exc
    found = [(kind, root) for kind, root in matches.items() if root is not None]
    if len(found) != 1:
        raise ValueError(
            f"Cannot uniquely identify {path}. Supported types: {', '.join(providers)}"
        )
    kind, root = found[0]
    return ArtifactInput(kind, str(root.resolve(strict=True)))


def detect_artifacts(
    paths: tuple[str, ...], providers: dict[str, ArtifactProvider] | None = None
) -> dict[str, ArtifactInput]:
    providers = providers or artifact_providers()
    if not paths:
        raise ValueError("Supply at least one acquisition")
    artifacts = {}
    for path in paths:
        artifact = detect_artifact(path, providers)
        if artifact.kind in artifacts:
            raise ValueError(
                f"More than one {artifact.kind} input. Specify one acquisition of each type."
            )
        artifacts[artifact.kind] = artifact
    return artifacts
