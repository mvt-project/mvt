# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import io
import itertools
import logging
import plistlib
import re
import sqlite3
from typing import Any, Iterator, Optional

from mvt.common.module_types import (
    ModuleAtomicResult,
    ModuleResults,
    ModuleSerializedResult,
)
from mvt.common.utils import convert_mactime_to_iso

from ..base import IOSExtraction

SHORTCUT_BACKUP_IDS = [
    "5b4d0b44b5990f62b9f4d34ad8dc382bf0b01094",
]
SHORTCUT_ROOT_PATHS = [
    "private/var/mobile/Library/Shortcuts/Shortcuts.sqlite",
]


# Quotes and angle brackets are not valid in a URL, but they surround URLs in
# JSON, HTML and Markdown text.
URL_REGEX = re.compile(r"https?://[^\s\"<>]+", re.IGNORECASE)
URL_BRACKETS = {")": "(", "]": "[", "}": "{"}


def _extract_urls(text: str) -> list[str]:
    """Return the URLs in a text without the punctuation that follows them."""
    urls = []
    for url in URL_REGEX.findall(text):
        unopened = {
            closing: url.count(closing) - url.count(opening)
            for closing, opening in URL_BRACKETS.items()
        }
        end = len(url)
        while end:
            last = url[end - 1]
            if unopened.get(last, 0) > 0:
                # Keep brackets that the URL itself opens, as in "/a_(b)".
                unopened[last] -= 1
            elif last not in "',.;\\":
                break
            end -= 1
        urls.append(url[:end])
    return urls


def _iter_strings(value: Any) -> Iterator[str]:
    """Yield every string in the parameters of an action, however nested."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _iter_strings(key)
            yield from _iter_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)
    elif isinstance(value, bytes):
        yield value.decode("utf-8", errors="replace")
    else:
        yield str(value)


class Shortcuts(IOSExtraction):
    """This module extracts all info about SMS/iMessage attachments."""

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
        found_urls = ""
        if record["action_urls"]:
            found_urls = f"- URLs in actions: {', '.join(record['action_urls'])}"

        desc = ""
        if record["description"]:
            desc = record["description"].decode("utf-8", errors="ignore")

        return [
            {
                "timestamp": record["isodate"],
                "module": self.__class__.__name__,
                "event": "shortcut_created",
                "data": f"iOS Shortcut '{record['shortcut_name'].decode('utf-8')}': {desc} {found_urls}",
            },
            {
                "timestamp": record["modified_date"],
                "module": self.__class__.__name__,
                "event": "shortcut_modified",
                "data": f"iOS Shortcut '{record['shortcut_name'].decode('utf-8')}': {desc} {found_urls}",
            },
        ]

    def check_indicators(self) -> None:
        if not self.indicators:
            return

        url_batches = [result["action_urls"] for result in self.results]
        for result, ioc_match in zip(
            self.results, self.indicators.check_url_batches(url_batches)
        ):
            if ioc_match:
                self.alertstore.critical(
                    ioc_match.message,
                    result.get("isodate") or "",
                    result,
                    matched_indicator=ioc_match.ioc,
                )

    def run(self) -> None:
        self._find_ios_database(
            backup_ids=SHORTCUT_BACKUP_IDS, root_paths=SHORTCUT_ROOT_PATHS
        )
        self.log.info("Found Shortcuts database at path: %s", self.file_path)

        if not self.file_path:
            return
        conn = self._open_sqlite_db(self.file_path)
        conn.text_factory = bytes
        cur = conn.cursor()
        try:
            cur.execute(
                """
                SELECT
                    ZSHORTCUT.Z_PK as "shortcut_id",
                    ZSHORTCUT.ZNAME as "shortcut_name",
                    ZSHORTCUT.ZCREATIONDATE as "created_date",
                    ZSHORTCUT.ZMODIFICATIONDATE as "modified_date",
                    ZSHORTCUT.ZACTIONSDESCRIPTION as "description",
                    ZSHORTCUTACTIONS.ZDATA as "action_data"
                FROM ZSHORTCUT
                LEFT JOIN ZSHORTCUTACTIONS ON ZSHORTCUTACTIONS.ZSHORTCUT == ZSHORTCUT.Z_PK;
            """
            )
        except sqlite3.OperationalError:
            # Table ZSHORTCUT does not exist
            self.log.info("Invalid shortcut database format, skipping...")
            cur.close()
            conn.close()
            return

        names = [description[0] for description in cur.description]

        for item in cur:
            shortcut = {}
            # We store the value of each column under the proper key.
            for index, value in enumerate(item):
                shortcut[names[index]] = value

            try:
                action_data = plistlib.load(io.BytesIO(shortcut.pop("action_data", [])))
                actions = []
                for action_entry in action_data:
                    action = {
                        "identifier": action_entry["WFWorkflowActionIdentifier"],
                        "parameters": action_entry.get(
                            "WFWorkflowActionParameters", {}
                        ),
                    }

                    # URLs might be in multiple fields, search each string of the
                    # parameters. Searching the printed parameters would add
                    # closing brackets to the URLs.
                    action["urls"] = [
                        url
                        for text in _iter_strings(action["parameters"])
                        for url in _extract_urls(text)
                    ]
                    actions.append(action)
                shortcut["parsed_actions"] = len(actions)
                shortcut["action_urls"] = list(
                    itertools.chain(*[action["urls"] for action in actions])
                )
            except plistlib.InvalidFileException:
                self.log.debug("Shortcut without action data")
                shortcut["action_urls"] = None
                shortcut["parsed_actions"] = 0

            shortcut["isodate"] = convert_mactime_to_iso(shortcut.pop("created_date"))
            shortcut["modified_date"] = convert_mactime_to_iso(
                shortcut["modified_date"]
            )
            self.results.append(shortcut)

        cur.close()
        conn.close()

        self.log.info("Extracted a total of %d Shortcuts", len(self.results))
