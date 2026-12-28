# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
import os
from typing import Optional

from mvt.common.utils import convert_unix_to_iso, get_sha256_from_file_path
from mvt.ios.coruna import (
    alert_coruna_record,
    contained_regular_file,
    correlate_coruna_records,
    coruna_path_artifact,
    enrich_coruna_record,
)
from mvt.ios.paths import check_ios_path, normalize_ios_path
from mvt.common.module_types import (
    ModuleAtomicResult,
    ModuleSerializedResult,
    ModuleResults,
)

from ..base import IOSExtraction


class Filesystem(IOSExtraction):
    """This module extracts creation and modification date of files from a
    full file-system dump.
    """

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

    def serialize(self, record: ModuleAtomicResult) -> ModuleSerializedResult:
        return {
            "timestamp": record["modified"],
            "module": self.__class__.__name__,
            "event": "entry_modified",
            "data": record["path"],
        }

    def check_indicators(self) -> None:
        correlate_coruna_records(self.results, self.alertstore)
        for result in self.results:
            if "path" not in result:
                continue

            alert_coruna_record(result, self.alertstore)
            if not self.indicators:
                continue
            hash_match = self.indicators.check_file_hash(result.get("sha256", ""))
            if hash_match:
                self.alertstore.critical(
                    hash_match.message,
                    result.get("modified", ""),
                    result,
                    matched_indicator=hash_match.ioc,
                )
            ioc_match = check_ios_path(self.indicators, result["path"])
            if ioc_match:
                self.alertstore.high(
                    ioc_match.message,
                    result.get("modified") or "",
                    result,
                    matched_indicator=ioc_match.ioc,
                )

            # If we are instructed to run fast, we skip the rest.
            if self.module_options.get("fast_mode", None):
                continue

            ioc_match = self.indicators.check_file_path_process(
                normalize_ios_path(result["path"])
            )
            if ioc_match:
                self.alertstore.high(
                    ioc_match.message,
                    result.get("modified") or "",
                    result,
                    matched_indicator=ioc_match.ioc,
                )

    def run(self) -> None:
        if not self.target_path:
            self.log.error("No filesystem dump path provided")
            return

        for root, dirs, files in os.walk(self.target_path):
            for dir_name in dirs:
                try:
                    dir_path = os.path.join(root, dir_name)
                    result: ModuleAtomicResult = {
                        "path": os.path.relpath(dir_path, self.target_path).replace(
                            os.sep, "/"
                        ),
                        "modified": convert_unix_to_iso(os.stat(dir_path).st_mtime),
                        "is_directory": True,
                    }
                except Exception:
                    continue
                else:
                    self.results.append(result)

            for file_name in files:
                try:
                    file_path = os.path.join(root, file_name)
                    result = {
                        "path": os.path.relpath(file_path, self.target_path).replace(
                            os.sep, "/"
                        ),
                        "modified": convert_unix_to_iso(os.stat(file_path).st_mtime),
                    }
                    inspect_content = coruna_path_artifact(result["path"])
                    hash_content = self.module_options.get("check_file_hashes", False)
                    if (inspect_content or hash_content) and contained_regular_file(
                        self.target_path, file_path
                    ):
                        enrich_coruna_record(result, file_path)
                        if hash_content:
                            result["sha256"] = get_sha256_from_file_path(file_path)
                except Exception:
                    continue
                else:
                    self.results.append(result)
