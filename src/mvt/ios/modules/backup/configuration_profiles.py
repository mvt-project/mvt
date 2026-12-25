# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
import os
import plistlib
from base64 import b64encode
from typing import Optional

from mvt.common.module_types import (
    ModuleAtomicResult,
    ModuleResults,
    ModuleSerializedResult,
)
from mvt.common.utils import convert_datetime_to_iso

from ..base import IOSExtraction

CONF_PROFILES_DOMAIN = (
    "SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles"
)


class ConfigurationProfiles(IOSExtraction):
    """This module extracts the full plist data from configuration profiles."""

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
        if not record["install_date"]:
            return {}

        payload_name = record["plist"].get("PayloadDisplayName")
        payload_description = record["plist"].get("PayloadDescription")
        return {
            "timestamp": record["install_date"],
            "module": self.__class__.__name__,
            "event": "configuration_profile_install",
            "data": f"{record['plist']['PayloadType']} installed: {record['plist']['PayloadUUID']} "
            f"- {payload_name}: {payload_description}",
        }

    def check_indicators(self) -> None:
        if not self.indicators:
            return

        for result in self.results:
            if result["plist"].get("PayloadUUID"):
                # The display name is optional in a configuration profile.
                profile_name = (
                    result["plist"].get("PayloadDisplayName")
                    or result["plist"].get("PayloadIdentifier")
                    or "unnamed"
                )

                # Alert on any known malicious configuration profiles in the
                # indicator list.
                ioc_match = self.indicators.check_profile(
                    result["plist"]["PayloadUUID"]
                )
                if ioc_match:
                    warning_message = f'Found a known malicious configuration profile "{profile_name}" with UUID "{result["plist"]["PayloadUUID"]}"'
                    self.alertstore.critical(
                        warning_message,
                        result.get("install_date") or "",
                        result,
                        matched_indicator=ioc_match.ioc,
                    )
                    continue

                # Highlight suspicious configuration profiles which may be used
                # to hide notifications.
                for payload_content in result["plist"].get("PayloadContent") or []:
                    if not isinstance(payload_content, dict):
                        continue
                    if (
                        payload_content.get("PayloadType")
                        == "com.apple.notificationsettings"
                    ):
                        warning_message = f'Found a potentially suspicious configuration profile "{profile_name}" with payload type {payload_content["PayloadType"]}'
                        self.alertstore.medium(
                            warning_message, result.get("install_date") or "", result
                        )
                        break

    @staticmethod
    def _b64encode_key(d: dict, key: str) -> None:
        if key in d:
            d[key] = b64encode(d[key])

    @staticmethod
    def _b64encode_keys(d: dict, keys: list) -> None:
        for key in keys:
            if key in d:
                d[key] = b64encode(d[key])

    def _b64encode_plist_bytes(self, plist: dict) -> None:
        """Encode binary plist values to base64 for JSON serialization."""
        if "SignerCerts" in plist:
            plist["SignerCerts"] = [b64encode(x) for x in plist["SignerCerts"]]

        self._b64encode_keys(plist, ["PushTokenDataSentToServerKey", "LastPushTokenHash"])

        if "OTAProfileStub" in plist:
            stub = plist["OTAProfileStub"]
            if "SignerCerts" in stub:
                stub["SignerCerts"] = [b64encode(x) for x in stub["SignerCerts"]]
            if "PayloadContent" in stub:
                self._b64encode_key(stub["PayloadContent"], "EnrollmentIdentityPersistentID")

        if "PayloadContent" in plist:
            for entry in plist["PayloadContent"]:
                self._b64encode_keys(entry, ["PERSISTENT_REF", "IdentityPersistentRef"])

    def run(self) -> None:
        for conf_file in self._get_backup_files_from_manifest(
            domain=CONF_PROFILES_DOMAIN
        ):
            conf_rel_path = conf_file["relative_path"]

            # Filter out all configuration files that are not configuration
            # profiles.
            if not conf_rel_path or not os.path.basename(conf_rel_path).startswith(
                "profile-"
            ):
                continue

            conf_file_path = self._get_backup_file_from_id(conf_file["file_id"])
            if not conf_file_path:
                self.log.debug(
                    "Missing file %s in backup (%s)",
                    conf_file["file_id"],
                    conf_file["relative_path"],
                )
                continue

            with open(conf_file_path, "rb") as handle:
                try:
                    conf_plist = plistlib.load(handle)
                except Exception:
                    conf_plist = {}

            self._b64encode_plist_bytes(conf_plist)

            self.results.append(
                {
                    "file_id": conf_file["file_id"],
                    "relative_path": conf_file["relative_path"],
                    "domain": conf_file["domain"],
                    "plist": conf_plist,
                    "install_date": convert_datetime_to_iso(
                        conf_plist.get("InstallDate")
                    ),
                }
            )

        self.log.info(
            "Extracted details about %d configuration profiles", len(self.results)
        )
