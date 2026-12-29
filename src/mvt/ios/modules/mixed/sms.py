# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import logging
import plistlib
import sqlite3
from base64 import b64encode
from typing import Optional

from mvt.common.module import DatabaseCorruptedError
from mvt.common.module_types import (
    ModuleAtomicResult,
    ModuleResults,
    ModuleSerializedResult,
)
from mvt.common.utils import check_for_links, convert_mactime_to_iso

from ..base import IOSExtraction

SMS_BACKUP_IDS = [
    "3d0d7e5fb2ce288813306e4d4636395e047a3d28",
]
SMS_ROOT_PATHS = [
    "private/var/mobile/Library/SMS/sms.db",
]


def _attributed_body_text(blob: bytes) -> str:
    """Get the text of an attributedBody value.

    The value is an NSAttributedString in the "typedstream" format of
    NSArchiver. The text is its first string: UTF-8 bytes, after a length in one
    byte, or in two or four bytes that follow the marker 0x81 or 0x82. The result
    is empty if the value has no such string, or if the value is incomplete.
    """
    if not blob.startswith(b"\x04\x0bstreamtyped"):
        return ""

    marker = b"\x84\x01+"
    start = blob.find(marker)
    if start < 0:
        return ""

    start += len(marker)
    prefix = blob[start : start + 1]
    start += 1
    if prefix in (b"\x81", b"\x82"):
        size = 2 if prefix == b"\x81" else 4
        prefix = blob[start : start + size]
        if len(prefix) < size:
            return ""
        start += size

    # A part of the text can hold a part of a URL, so return no text at all.
    text = blob[start : start + int.from_bytes(prefix, "little")]
    if not prefix or len(text) < int.from_bytes(prefix, "little"):
        return ""

    return text.decode("utf-8", errors="replace")


def _edit_history(blob: bytes) -> list[dict]:
    """Get the versions of an edited message from message_summary_info.

    The value is a property list. For each edited part of the message, "ec" has
    all versions of the text, from the original one to the current one.
    """
    try:
        parts = plistlib.loads(blob).get("ec", {}).values()
        return [
            {
                "isodate": convert_mactime_to_iso(version.get("d")),
                "text": _attributed_body_text(version.get("t", b"")),
            }
            for versions in parts
            for version in versions
        ]
    except Exception:
        return []


class SMS(IOSExtraction):
    """This module extracts all SMS messages containing links."""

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
        text = record["text"].replace("\n", "\\n")
        sent = record.get("direction") == "sent"
        preposition = "to" if sent else "from"
        handle = record["phone_number"] or "unknown handle"
        sms_data = (
            f'{record["service"]}: {record["guid"]} "{text}" '
            f'{preposition} {handle} ({record["account"]})'
        )
        records = [
            {
                "timestamp": record["isodate"],
                "module": self.__class__.__name__,
                "event": "sms_sent" if sent else "sms_received",
                "data": sms_data,
            },
        ]
        # If the message was read, we add an extra event.
        if record["isodate_read"]:
            records.append(
                {
                    "timestamp": record["isodate_read"],
                    "module": self.__class__.__name__,
                    "event": "sms_read",
                    "data": sms_data,
                }
            )
        return records

    def check_indicators(self) -> None:
        for message in self.results:
            alert_old = "ALERT: State-sponsored attackers may be targeting your iPhone"
            alert_new = "ALERT: Apple detected a targeted mercenary spyware attack against your iPhone"
            if message.get("text", "").startswith(alert_old) or message.get(
                "text", ""
            ).startswith(alert_new):
                timestamp = message["isodate"]
                if message.get("direction") == "sent":
                    description = (
                        f"Sent message containing Apple spyware warning text on {timestamp}"
                    )
                else:
                    description = (
                        f"Apple warning about state-sponsored attack received on {timestamp}"
                    )
                self.alertstore.high(description, timestamp, message)

        if not self.indicators:
            return

        url_batches = []
        for result in self.results:
            message_links = result.get("links", [])
            # Making sure not link was ignored
            if message_links == []:
                message_links = check_for_links(result.get("text", ""))
            url_batches.append(message_links)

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

    def collect_url_results(self) -> None:
        for message in self.results:
            for url in message.get("links", []):
                self.add_url_result(url, message.get("isodate"), "sms")

    def run(self) -> None:
        self._find_ios_database(backup_ids=SMS_BACKUP_IDS, root_paths=SMS_ROOT_PATHS)
        self.log.info("Found SMS database at path: %s", self.file_path)

        if not self.file_path:
            return

        try:
            conn = self._open_sqlite_db(self.file_path)
            cur = conn.cursor()
            cur.execute(
                """
                SELECT
                    message.*,
                    handle.id as "phone_number"
                FROM message
                LEFT JOIN handle ON handle.rowid = message.handle_id;
            """
            )
            # Force the query early to catch database issues
            items = list(cur)
        except sqlite3.DatabaseError as exc:
            conn.close()
            if "database disk image is malformed" in str(exc):
                raise DatabaseCorruptedError(
                    f"SMS database is malformed: {exc}"
                ) from exc
            elif "no such table" in str(exc):
                self.log.info(
                    "No SMS tables found in the database, skipping: %s", exc
                )
                return
            else:
                raise exc
        names = [description[0] for description in cur.description]

        for item in items:
            message = {}
            attributed_body = None
            summary_info = None
            for index, value in enumerate(item):
                if names[index] == "attributedBody":
                    attributed_body = value
                elif names[index] == "message_summary_info":
                    summary_info = value

                # We base64 escape some of the attributes that could contain
                # binary data.
                if (
                    names[index] == "attributedBody"
                    or names[index] == "payload_data"
                    or names[index] == "message_summary_info"
                ) and value:
                    value = b64encode(value).decode()

                # We store the value of each column under the proper key.
                message[names[index]] = value

            # We convert Mac's ridiculous timestamp format.
            message["isodate"] = convert_mactime_to_iso(message["date"])
            message["isodate_read"] = convert_mactime_to_iso(message["date_read"])
            message["direction"] = (
                "sent" if message.get("is_from_me", 0) == 1 else "received"
            )

            # Sometimes "text" is None instead of empty string.
            if not message.get("text", None):
                # Recent versions of iOS leave the text column of some messages
                # empty, for example of edited ones.
                message["text"] = (
                    _attributed_body_text(attributed_body) if attributed_body else ""
                )

            # Extract links from the SMS message.
            message_links = check_for_links(message.get("text", ""))

            # The sender can edit a link out of a message, but the previous
            # versions stay in the database.
            history = _edit_history(summary_info) if summary_info else []
            if history:
                message["edit_history"] = history
                for version in history:
                    for link in check_for_links(version["text"]):
                        if link not in message_links:
                            message_links.append(link)

            message["links"] = message_links
            self.results.append(message)

        cur.close()
        conn.close()

        self.log.info("Extracted a total of %d SMS messages", len(self.results))
