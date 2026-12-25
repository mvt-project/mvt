# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

"""Access to the results of several acquisitions in one analysis."""

import gzip
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from mvt.common.module import MVTModule


@dataclass(frozen=True)
class ArtifactContext:
    kind: str
    path: str
    results_path: str | None
    modules: tuple[MVTModule, ...]
    replacements: dict[type[MVTModule], type[MVTModule]] = field(default_factory=dict)

    def get_module(self, module_class: type[MVTModule]) -> MVTModule:
        resolved = self.replacements.get(module_class, module_class)
        for module in self.modules:
            if type(module) is resolved:
                return module
        raise KeyError(f"{module_class.__name__} did not run for {self.kind}")

    def iter_results(self, module_class: type[MVTModule]) -> Iterator:
        """Read records, including streamed JSONL output.

        MVT records attempted modules even when extraction fails. Presence here
        is not a success signal; callers must validate the data they require.
        A dictionary result is yielded as one record, a list record by record.
        """
        module = self.get_module(module_class)
        if self.results_path:
            for suffix in (".jsonl", ".jsonl.gz"):
                path = Path(self.results_path) / f"{module.get_slug()}{suffix}"
                if path.is_file():
                    opener = gzip.open if suffix.endswith(".gz") else open
                    with opener(path, "rt", encoding="utf-8") as handle:
                        for line in handle:
                            if line.strip():
                                yield json.loads(line)
                    return
        if isinstance(module.results, dict):
            yield module.results
        else:
            yield from module.results


class CorrelationModule(MVTModule):
    """Base for modules that combine two or more artifact types.

    Declare required_artifacts, e.g. ("backup", "sysdiagnose"). All extraction
    commands complete before these modules run. Optional inputs are available
    in artifacts too. Normal dependencies can refer to other correlation
    modules; access extraction modules through their ArtifactContext instead.
    """

    supported_commands = (("ios", "check-artifacts"),)
    required_artifacts: tuple[str, ...] = ()

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.artifacts: dict[str, ArtifactContext] = {}
