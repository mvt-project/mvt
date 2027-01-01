# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
import os
from typing import Optional

from mvt.common.command import Command
from mvt.common.indicators import Indicators
from mvt.common.module import MVTModule

from .decrypt_filters import read_excluded_files
from .modules.backup import BACKUP_MODULES
from .modules.mixed import MIXED_MODULES

log = logging.getLogger(__name__)


def is_ios_backup_folder(path: str) -> bool:
    return os.path.isfile(os.path.join(path, "Manifest.db")) and os.path.isfile(
        os.path.join(path, "Info.plist")
    )


class CmdIOSCheckBackup(Command):
    def __init__(
        self,
        target_path: Optional[str] = None,
        results_path: Optional[str] = None,
        ioc_files: Optional[list] = None,
        iocs: Optional[Indicators] = None,
        module_name: Optional[str] = None,
        serial: Optional[str] = None,
        module_options: Optional[dict] = None,
        hashes: bool = False,
        sub_command: bool = False,
        disable_version_check: bool = False,
        disable_indicator_check: bool = False,
        custom_modules: Optional[list[type[MVTModule]]] = None,
    ) -> None:
        super().__init__(
            target_path=target_path,
            results_path=results_path,
            ioc_files=ioc_files,
            iocs=iocs,
            module_name=module_name,
            serial=serial,
            module_options=module_options,
            hashes=hashes,
            sub_command=sub_command,
            log=log,
            disable_version_check=disable_version_check,
            disable_indicator_check=disable_indicator_check,
            custom_modules=custom_modules,
        )

        self.platform = "ios"
        self.name = "check-backup"
        self.modules = BACKUP_MODULES + MIXED_MODULES

    def init(self) -> None:
        self.log.info("Checking iTunes backup located at: %s", self.target_path)
        self._warn_about_excluded_files()

    def _warn_about_excluded_files(self) -> None:
        """Warn when `decrypt-backup` was asked to leave files out of the backup."""
        if not self.target_path:
            return
        try:
            excluded_files = len(read_excluded_files(self.target_path))
        except (OSError, ValueError) as exc:
            self.log.warning(
                "Unable to read the list of files left out of the decrypted "
                "backup: %s. The results might be partial.",
                exc,
            )
            return
        if excluded_files:
            self.log.warning(
                "%d files were left out when this backup was decrypted. Modules "
                "cannot check them, so the results are partial.",
                excluded_files,
            )

    def resolve_backup_path(self) -> bool:
        target_path = getattr(self, "target_path", None)
        if not isinstance(target_path, str) or not target_path:
            return False

        if is_ios_backup_folder(target_path):
            return True

        if not os.path.isdir(target_path):
            self.log.critical(
                "%s does not appear to be an iTunes backup folder. "
                "Expected Manifest.db and Info.plist.",
                target_path,
            )
            return False

        candidates = []
        for entry_name in sorted(os.listdir(target_path)):
            entry_path = os.path.join(target_path, entry_name)
            if os.path.isdir(entry_path) and is_ios_backup_folder(entry_path):
                candidates.append(entry_path)

        if len(candidates) == 1:
            self.log.info("Found iTunes backup in subfolder: %s", candidates[0])
            self.target_path = candidates[0]
            return True

        if candidates:
            self.log.critical(
                "Found multiple iTunes backups in %s. Please specify one backup folder.",
                target_path,
            )
            return False

        self.log.critical(
            "%s does not appear to be an iTunes backup folder. "
            "Expected Manifest.db and Info.plist.",
            target_path,
        )
        return False

    def module_init(self, module):
        module.is_backup = True
