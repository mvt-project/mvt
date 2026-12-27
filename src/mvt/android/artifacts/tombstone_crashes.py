# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import datetime
from typing import List, Literal, Optional

import pydantic
import betterproto2
from dateutil import parser

from mvt.android.parsers.proto.tombstone import Tombstone
from mvt.common.module_types import ModuleAtomicResult, ModuleSerializedResult
from mvt.common.utils import convert_datetime_to_iso

from .artifact import AndroidArtifact

TOMBSTONE_DELIMITER = "*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***"

# Map the legacy crash file keys to the new format.
TOMBSTONE_TEXT_KEY_MAPPINGS = {
    "Build fingerprint": "build_fingerprint",
    "Revision": "revision",
    "ABI": "arch",
    "Timestamp": "timestamp",
    "Process uptime": "process_uptime",
    "Cmdline": "command_line",
    "pid": "pid",
    "tid": "tid",
    "name": "process_name",
    "binary_path": "binary_path",
    "uid": "uid",
    "signal": "signal_info",
    "code": "code",
    "Cause": "cause",
    "Abort message": "abort_message",
}


class SignalInfo(pydantic.BaseModel):
    code: int
    code_name: str
    name: str
    number: Optional[int] = None


class TombstoneCrashResult(pydantic.BaseModel):
    """
    MVT Result model for a tombstone crash result.

    Needed for validation and serialization, and consistency between text and protobuf tombstones.
    """

    file_name: str
    file_timestamp: str  # We store the timestamp as a string to avoid timezone issues
    file_timestamp_utc: Optional[str] = None  # Only set when the offset is known
    build_fingerprint: str
    revision: str
    arch: Optional[str] = None
    timestamp: str  # We store the timestamp as a string to avoid timezone issues
    timestamp_utc: Optional[str] = None  # Only set when the offset is known
    # "file" if the tombstone does not state when the crash happened
    timestamp_source: Literal["tombstone", "file"]
    process_uptime: Optional[int] = None
    command_line: Optional[List[str]] = None
    pid: int
    tid: int
    process_name: Optional[str] = None
    binary_path: Optional[str] = None
    selinux_label: Optional[str] = None
    uid: Optional[int] = None  # Not printed before Android 10
    signal_info: SignalInfo
    cause: Optional[str] = None
    causes: Optional[List[dict]] = None
    abort_message: Optional[str] = None
    extra: Optional[str] = None


class TombstoneCrashArtifact(AndroidArtifact):
    """
    Parser for Android tombstone crash files.

    This parser can parse both text and protobuf tombstone crash files.
    """

    @staticmethod
    def _time_note(record: ModuleAtomicResult) -> str:
        # The time of a file can be the time the bugreport was unpacked.
        if record.get("timestamp_source") == "file":
            return " (time taken from file)"
        return ""

    def serialize(self, record: ModuleAtomicResult) -> ModuleSerializedResult:
        uid = "unknown" if record["uid"] is None else record["uid"]
        return {
            "timestamp": record["timestamp"],
            "module": self.__class__.__name__,
            "event": "Tombstone",
            "data": (
                f"Crash in '{record['process_name']}' process running as UID '{uid}' in file '{record['file_name']}' "
                f"Crash type '{record['signal_info']['name']}' with code '{record['signal_info']['code_name']}'"
                f"{self._time_note(record)}"
            ),
        }

    def check_indicators(self) -> None:
        if not self.indicators:
            return

        for result in self.results:
            # process_name is the name of the crashed thread. The process itself
            # is in binary_path (text) or the first argument of command_line. The
            # process of an app is named "package" or "package:process".
            process = result.get("binary_path") or next(
                iter(result.get("command_line") or []), ""
            )
            ioc_match = self.indicators.check_processes(
                [result["process_name"], process]
            ) or self.indicators.check_app_id(process.split(":", 1)[0])
            if ioc_match:
                self.alertstore.critical(
                    ioc_match.message,
                    result.get("timestamp") or "",
                    result,
                    matched_indicator=ioc_match.ioc,
                )
                continue

            SUSPICIOUS_UIDS = [
                0,  # root
                1000,  # system
                2000,  # shell
            ]
            if result["uid"] in SUSPICIOUS_UIDS:
                self.alertstore.medium(
                    (
                        f"Potentially suspicious crash in process '{result['process_name']}' "
                        f"running as UID '{result['uid']}' in tombstone '{result['file_name']}' at {result['timestamp']}"
                        f"{self._time_note(result)}"
                    ),
                    result.get("timestamp") or "",
                    result,
                )

    def parse_protobuf(
        self, file_name: str, file_timestamp: datetime.datetime, data: bytes
    ) -> None:
        """Parse Android tombstone crash files from a protobuf object."""
        self.results.append(self.parse_protobuf_record(file_name, file_timestamp, data))

    def parse_protobuf_record(
        self, file_name: str, file_timestamp: datetime.datetime, data: bytes
    ) -> dict:
        if not data:
            raise ValueError("empty protobuf tombstone")
        tombstone_pb = Tombstone().parse(data)
        tombstone_dict = tombstone_pb.to_dict(
            casing=betterproto2.Casing.SNAKE, include_default_values=True
        )

        # Add some extra metadata
        tombstone_dict["timestamp"], tombstone_dict["timestamp_utc"] = (
            self._parse_timestamp_string(tombstone_pb.timestamp, file_timestamp)
        )
        tombstone_dict["timestamp_source"] = (
            "tombstone" if tombstone_pb.timestamp.strip() else "file"
        )
        tombstone_dict["file_name"] = file_name
        tombstone_dict["file_timestamp"], tombstone_dict["file_timestamp_utc"] = (
            self._parse_timestamp_string("", file_timestamp)
        )
        tombstone_dict["process_name"] = self._proccess_name_from_thread(tombstone_dict)
        if isinstance(tombstone_dict.get("selinux_label"), str):
            tombstone_dict["selinux_label"] = tombstone_dict["selinux_label"].rstrip(
                "\x00"
            )

        # Confirm the tombstone is valid, and matches the output model
        tombstone = TombstoneCrashResult.model_validate(tombstone_dict)
        return tombstone.model_dump()

    def parse(
        self, file_name: str, file_timestamp: datetime.datetime, content: bytes
    ) -> None:
        """Parse text Android tombstone crash files."""
        self.results.append(self.parse_text_record(file_name, file_timestamp, content))

    def parse_text_record(
        self, file_name: str, file_timestamp: datetime.datetime, content: bytes
    ) -> dict:
        if not content:
            raise ValueError("empty plaintext tombstone")
        local_time, utc_time = self._parse_timestamp_string("", file_timestamp)
        tombstone_dict = {
            "file_name": file_name,
            "file_timestamp": local_time,
            "file_timestamp_utc": utc_time,
        }
        lines = content.decode("utf-8", errors="replace").splitlines()
        for line_num, line in enumerate(lines, 1):
            if not line.strip() or TOMBSTONE_DELIMITER in line:
                continue
            try:
                for key, destination_key in TOMBSTONE_TEXT_KEY_MAPPINGS.items():
                    if self._parse_tombstone_line(
                        line, key, destination_key, tombstone_dict
                    ):
                        break
            except Exception as e:
                raise ValueError(f"Error parsing line {line_num}: {str(e)}")

        # Android 9 and older do not print the time of the crash. The file is
        # written when the process crashes, so use its time instead.
        tombstone_dict["timestamp_source"] = (
            "tombstone" if "timestamp" in tombstone_dict else "file"
        )
        tombstone_dict.setdefault("timestamp", local_time)
        tombstone_dict.setdefault("timestamp_utc", utc_time)

        # Validate the tombstone and add it to the results
        tombstone = TombstoneCrashResult.model_validate(tombstone_dict)
        return tombstone.model_dump()

    def _parse_tombstone_line(
        self, line: str, key: str, destination_key: str, tombstone: dict
    ) -> bool:
        if not line.startswith(f"{key}"):
            return False

        if key == "pid":
            return self._load_pid_line(line, tombstone)
        elif key == "signal":
            return self._load_signal_line(line, tombstone)
        elif key == "Timestamp":
            return self._load_timestamp_line(line, tombstone)
        else:
            return self._load_key_value_line(line, key, destination_key, tombstone)

    def _load_key_value_line(
        self, line: str, key: str, destination_key: str, tombstone: dict
    ) -> bool:
        # The caller matched the key as a bare prefix, so a longer word starting
        # with it arrives here: `Caused by: …` inside an abort message reaches
        # the `Cause` key. That is a different line, not a broken file — say so
        # by declining it, and let the remaining keys have their turn. Raising
        # here discarded the whole tombstone, crash and stack trace included.
        line_key, separator, value = line.partition(":")
        if not separator or line_key != key:
            return False

        value_clean = value.strip()
        if len(value_clean) >= 2 and value_clean[0] == value_clean[-1] == "'":
            value_clean = value_clean[1:-1]
        if destination_key == "uid":
            tombstone[destination_key] = int(value_clean)
        elif destination_key == "process_uptime":
            # eg. "Process uptime: 40s"
            tombstone[destination_key] = int(value_clean.rstrip("s"))
        elif destination_key == "command_line":
            # Split into a list for consistency with protobuf format (repeated
            # string). debuggerd joins the arguments with spaces, so an argument
            # that itself contains a space cannot be recovered.
            tombstone[destination_key] = value_clean.split()
        else:
            tombstone[destination_key] = value_clean
        return True

    def _load_pid_line(self, line: str, tombstone: dict) -> bool:
        # The first pid line identifies the crashing thread. Full text tombstones
        # contain additional pid lines for the other threads in the process.
        if "pid" in tombstone:
            return True

        try:
            parts = line.split(" >>> ") if " >>> " in line else line.split(">>>")
            process_info = parts[0]

            # Parse pid, tid, name from process info
            info_parts = [p.strip() for p in process_info.split(",")]
            for info in info_parts:
                key, value = info.split(":", 1)
                key = key.strip()
                value = value.strip()

                if key == "pid":
                    tombstone["pid"] = int(value)
                elif key == "tid":
                    tombstone["tid"] = int(value)
                elif key == "name":
                    tombstone["process_name"] = value

            # Extract binary path if it exists
            if len(parts) > 1:
                tombstone["binary_path"] = parts[1].strip().rstrip(" <")

            return True

        except Exception as e:
            raise ValueError(f"Failed to parse PID line: {str(e)}")

    def _load_signal_line(self, line: str, tombstone: dict) -> bool:
        signal_part, code_part = map(str.strip, line.split(",")[:2])

        def parse_part(part: str, prefix: str) -> tuple[int, str]:
            match = part.split(prefix)[1]
            number = int(match.split()[0])
            name = match.split("(")[1].split(")")[0] if "(" in match else "UNKNOWN"
            return number, name

        signal_number, signal_name = parse_part(signal_part, "signal ")
        code_number, code_name = parse_part(code_part, "code ")

        tombstone["signal_info"] = {
            "code": code_number,
            "code_name": code_name,
            "name": signal_name,
            "number": signal_number,
        }
        return True

    def _load_timestamp_line(self, line: str, tombstone: dict) -> bool:
        timestamp = line.split(":", 1)[1].strip()
        if not timestamp:
            # Android prints the line even if it could not get the time.
            return True
        tombstone["timestamp"], tombstone["timestamp_utc"] = (
            self._parse_timestamp_string(timestamp, None)
        )
        return True

    @staticmethod
    def _parse_timestamp_string(
        timestamp: str, fallback_timestamp: Optional[datetime.datetime]
    ) -> tuple[str, Optional[str]]:
        """Parse timestamp string, using fallback if timestamp is empty.

        Returns the wall clock time, as used in Android timelines, and the UTC
        time if the offset is known.
        """
        # Handle empty or whitespace-only timestamps
        if not timestamp or not timestamp.strip():
            if not fallback_timestamp:
                raise ValueError("Empty timestamp with no fallback provided")
            timestamp_parsed = fallback_timestamp
        else:
            timestamp_parsed = parser.parse(timestamp)

        return (
            convert_datetime_to_iso(timestamp_parsed.replace(tzinfo=None)),
            convert_datetime_to_iso(timestamp_parsed)
            if timestamp_parsed.tzinfo
            else None,
        )

    @staticmethod
    def _proccess_name_from_thread(tombstone_dict: dict) -> str:
        if tombstone_dict.get("threads"):
            for thread in tombstone_dict["threads"].values():
                if thread.get("id") == tombstone_dict["tid"] and thread.get("name"):
                    return thread["name"]
        return "Unknown"
