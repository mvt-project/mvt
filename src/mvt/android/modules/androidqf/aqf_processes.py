# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import json
import logging
from typing import Optional

from mvt.android.artifacts.processes import Processes as ProcessesArtifact

from .base import AndroidQFModule
from mvt.common.module_types import ModuleResults


class AQFProcesses(ProcessesArtifact, AndroidQFModule):
    """This module analyse running processes"""

    def __init__(
        self,
        file_path: Optional[str] = None,
        target_path: Optional[str] = None,
        results_path: Optional[str] = None,
        module_options: Optional[dict] = None,
        log: logging.Logger = logging.getLogger(__name__),
        results: Optional[ModuleResults] = None,
    ) -> None:
        super().__init__(
            file_path=file_path,
            target_path=target_path,
            results_path=results_path,
            module_options=module_options,
            log=log,
            results=results,
        )

    @staticmethod
    def _process_command(process: dict) -> str:
        # The filename can be truncated. Prefer argv[0] for full app names.
        args = process.get("command_line")
        if isinstance(args, list) and args and isinstance(args[0], str) and args[0]:
            return args[0]

        # Older collectors kept the parentheses from /proc/<pid>/stat.
        name = process.get("filename")
        if not isinstance(name, str):
            return ""
        if name.startswith("(") and name.endswith(")"):
            return name[1:-1]
        return name

    def _parse_json(self, data: bytes) -> None:
        self.results = []
        try:
            processes = json.loads(data)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.log.warning("Unable to parse AndroidQF process list as JSON")
            return
        if not isinstance(processes, list):
            return

        for process in processes:
            if not isinstance(process, dict):
                continue
            command = self._process_command(process)
            if not command:
                continue

            # Don't include the environment or the remaining arguments in reports.
            result = {"command": command}
            for key in ("pid", "uid", "ppid", "priority"):
                if type(process.get(key)) is int:
                    result[key] = process[key]
            if isinstance(process.get("state"), str):
                result["state"] = process["state"]
            self.results.append(result)

    def run(self) -> None:
        for name in ("processes.json", "processes.txt", "ps.txt"):
            files = self._get_files_by_pattern(f"*/{name}")
            if not files:
                continue

            data = self._get_file_content(files[0])
            # AndroidQF 1.7 also stored collector JSON in processes.txt.
            if name == "processes.json" or (
                name == "processes.txt" and data.lstrip().startswith(b"[")
            ):
                self._parse_json(data)
                if not self.results:
                    continue
            else:
                self.parse(data.decode("utf-8"))
            self.log.info("Identified %d running processes", len(self.results))
            return
