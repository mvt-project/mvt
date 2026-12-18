# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import re
from typing import Dict, List

from mvt.android.utils import warn_android_patch_level

from .artifact import AndroidArtifact

INTERESTING_PROPERTIES = [
    "gsm.sim.operator.alpha",
    "gsm.sim.operator.iso-country",
    "persist.sys.timezone",
    "ro.boot.serialno",
    "ro.build.characteristics",
    "ro.build.version.sdk",
    "ro.build.version.security_patch",
    "ro.product.cpu.abi",
    "ro.product.locale",
    "ro.product.vendor.manufacturer",
    "ro.product.vendor.model",
    "ro.product.vendor.name",
]


class GetProp(AndroidArtifact):
    def parse(self, entry: str) -> None:
        self.results: List[Dict[str, str]] = []
        # A property value may span several lines: persist.sys.boot.reason.history
        # prints one boot per line. Matching the whole section instead of line by
        # line lets a value run to the first closing bracket that ends a line.
        rxp = re.compile(
            r"^[ \t]*\[([^]]+)\]: \[(.*?)\][ \t\r]*$",
            re.MULTILINE | re.DOTALL,
        )

        for name, value in rxp.findall(entry):
            self.results.append({"name": name, "value": value})

    def get_property(self, name: str) -> str | None:
        """Get the value of a property from the getprop results."""
        for entry in self.results:
            if entry["name"] == name:
                return entry["value"]
        return None

    def get_device_timezone(self) -> str | None:
        """
        Get the device timezone from the getprop results

        Used in other moduels to calculate the timezone offset
        """
        return self.get_property("persist.sys.timezone")

    def get_device_characteristics(self) -> List[str]:
        """Get the form factors declared in ro.build.characteristics.

        Android stores them as a comma-separated list, for example
        "nosdcard,watch" on a Wear OS watch and "default" on most phones.
        """
        value = self.get_property("ro.build.characteristics")
        if not value:
            return []
        return [item.strip() for item in value.split(",") if item.strip()]

    def is_wear_os(self) -> bool:
        """Check whether the device is a Wear OS watch.

        Wear OS devices declare the "watch" form factor in
        ro.build.characteristics, the same property Android uses for other
        form factors such as "tv" or "automotive".
        """
        return "watch" in self.get_device_characteristics()

    def check_indicators(self) -> None:
        for entry in self.results:
            if entry["name"] in INTERESTING_PROPERTIES:
                self.log.info("%s: %s", entry["name"], entry["value"])

            if entry["name"] == "ro.build.version.security_patch":
                warning_message = warn_android_patch_level(entry["value"], self.log)
                if isinstance(warning_message, str):
                    self.alertstore.medium(warning_message, "", entry)

        if not self.indicators:
            return

        for result in self.results:
            ioc_match = self.indicators.check_android_property_name(
                result.get("name", "")
            )
            if ioc_match:
                self.alertstore.critical(
                    ioc_match.message, "", result, matched_indicator=ioc_match.ioc
                )
