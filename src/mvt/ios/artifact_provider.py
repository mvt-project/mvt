# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from mvt.common.command import Command


@dataclass(frozen=True)
class ArtifactProvider:
    """An acquisition detector and its corresponding extraction command.

    detect returns the acquisition root or None if the input does not match.
    The entry point name is used as the artifact key and output directory.
    """

    detect: Callable[[Path], Path | None]
    command: type[Command]
