# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import cProfile
import datetime
import hashlib
import json
import logging
import os
import re
import zoneinfo
from dataclasses import asdict, is_dataclass
from typing import Any, Iterator, Optional, Union

from .log import MVTLogHandler


class CustomJSONEncoder(json.JSONEncoder):
    """
    Custom JSON encoder to handle non-standard types.

    Some modules are storing non-UTF-8 bytes in their results dictionaries.
    This causes exceptions when the results are being encoded as JSON.

    Of course this means that when MVT is run via `check-iocs` with existing
    results, the encoded version will be loaded back into the dictionary.
    Modules should ensure they encode anything that needs to be compared
    against an indicator in a JSON-friendly type.
    """

    def default(self, o):
        # Unwrap dataclass instances (such as Indicator) to dict. Skip class itself.
        if is_dataclass(o) and not isinstance(o, type):
            return asdict(o)
        if isinstance(o, bytes):
            # Decode as utf-8, replace any invalid UTF-8 bytes with escaped hex
            return o.decode("utf-8", errors="backslashreplace")

        # For all other types try to use the string representation.
        return str(o)


def convert_chrometime_to_datetime(
    timestamp: int,
) -> Optional[datetime.datetime]:
    """Converts Chrome timestamp to a datetime.

    :param timestamp: Chrome timestamp as int.
    :type timestamp: int
    :returns: datetime, or None if the timestamp is outside the range of
        dates Python can represent.

    """
    epoch_start = datetime.datetime(1601, 1, 1)
    try:
        delta = datetime.timedelta(microseconds=timestamp)
        return epoch_start + delta
    except OverflowError:
        return None


def convert_datetime_to_iso(date_time: Optional[datetime.datetime]) -> str:
    """Converts datetime to ISO string.

    :param date_time: A naive or timezone-aware datetime, or None.
    :type date_time: Optional[datetime.datetime]
    :returns: ISO datetime string in YYYY-mm-dd HH:MM:SS.ms format, or an
        empty string if date_time is None.
    :rtype: str

    """
    if not date_time:
        return ""

    if date_time.tzinfo:
        # Timezone aware object - convert to UTC
        date_time = date_time.astimezone(tz=datetime.timezone.utc)
    return date_time.strftime("%Y-%m-%d %H:%M:%S.%f")


def convert_datetime_to_local_iso(
    date_time: datetime.datetime, timezone: datetime.tzinfo
) -> str:
    """Converts a datetime to an ISO string on the clock of another timezone.

    :param date_time: Timezone-aware datetime.
    :type date_time: datetime.datetime
    :param timezone: Timezone to convert to, such as the one of the device.
    :type timezone: datetime.tzinfo
    :returns: ISO datetime string in YYYY-mm-dd HH:MM:SS.ms format, in the given
        timezone and without an offset.
    :rtype: str

    """
    try:
        local_time = date_time.astimezone(timezone)
    except OverflowError:
        # Dates at the limits of what Python can represent have no local time.
        return convert_datetime_to_iso(date_time)
    # Without tzinfo, convert_datetime_to_iso() does not convert back to UTC.
    return convert_datetime_to_iso(local_time.replace(tzinfo=None))


def get_zoneinfo_or_utc(name: Optional[str], log: logging.Logger) -> datetime.tzinfo:
    """Loads a timezone by name, or UTC if the name is missing or unusable.

    :param name: IANA timezone name, such as "Europe/Paris".
    :type name: Optional[str]
    :param log: Logger to warn about an unusable name.
    :type log: logging.Logger
    :returns: The timezone, or UTC.
    :rtype: datetime.tzinfo

    """
    if not name:
        return datetime.timezone.utc
    try:
        return zoneinfo.ZoneInfo(name)
    except (OSError, ValueError, zoneinfo.ZoneInfoNotFoundError):
        # Names of directories, such as "Europe", raise an OSError.
        log.warning("Unknown device timezone %s, using UTC", name)
        return datetime.timezone.utc


def convert_unix_to_utc_datetime(
    timestamp: Union[int, float, str],
) -> datetime.datetime:
    """Converts a unix epoch timestamp to UTC datetime.

    :param timestamp: Epoc timestamp to convert.
    :type timestamp: int
    :returns: datetime.

    """
    return datetime.datetime.fromtimestamp(float(timestamp), tz=datetime.timezone.utc)


def convert_unix_to_iso(timestamp: Union[int, float, str]) -> str:
    """Converts a unix epoch to ISO string.

    :param timestamp: Epoc timestamp to convert.
    :type timestamp: int
    :returns: ISO datetime string in YYYY-mm-dd HH:MM:SS.ms format.
    :rtype: str

    """
    try:
        return convert_datetime_to_iso(convert_unix_to_utc_datetime(timestamp))
    except Exception:
        return ""


def convert_mactime_to_datetime(timestamp: Union[int, float], from_2001: bool = True):
    """Converts Mac Standard Time to a datetime.

    :param timestamp: MacTime timestamp (either int or float).
    :type timestamp: int
    :param from_2001: bool: Whether to (Default value = True)
    :param from_2001: Default value = True)
    :returns: datetime.

    """
    if not timestamp:
        return None

    # This is to fix formats in case of, for example, SMS messages database
    # timestamp format.
    if isinstance(timestamp, int) and len(str(timestamp)) == 18:
        timestamp = int(str(timestamp)[:9])

    # MacTime counts from 2001-01-01.
    if from_2001:
        timestamp = timestamp + 978307200

    try:
        return convert_unix_to_utc_datetime(timestamp)
    except (OSError, OverflowError, ValueError):
        return None


def convert_mactime_to_iso(timestamp: int, from_2001: bool = True):
    """Wraps two conversions from mactime to iso date.

    :param timestamp: MacTime timestamp (either int or float).
    :type timestamp: int
    :param from_2001: bool: Whether to (Default value = True)
    :param from_2001: Default value = True)
    :returns: ISO timestamp string in YYYY-mm-dd HH:MM:SS.ms format.
    :rtype: str

    """

    return convert_datetime_to_iso(convert_mactime_to_datetime(timestamp, from_2001))


# Quotes and angle brackets are not valid in a URL, but they surround URLs in
# JSON, HTML and Markdown text.
URL_REGEX = re.compile(r"https?://[^\s\"<>]+", re.IGNORECASE)
URL_BRACKETS = {")": "(", "]": "[", "}": "{"}
# Punctuation that follows a URL in a sentence or in structured text. All of it
# but the typographic characters can also end a URL, which is much rarer.
URL_TRAILING_PUNCTUATION = "',.;:!?\\\u2026\u2018\u2019\u201c\u201d\u201e\u00ab\u00bb"


def check_for_links(text: str) -> list[str]:
    """Finds the HTTP links in a text, without the punctuation that follows them.

    :param text: Any provided text.
    :type text: str
    :returns: The links, in the order of the text.
    :rtype: list[str]

    """
    links = []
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
            elif last not in URL_TRAILING_PUNCTUATION:
                break
            end -= 1
        # Skip a scheme that only punctuation follows, as in "https://...".
        if not url[:end].endswith("://"):
            links.append(url[:end])
    return links


# Note: taken from here:
# https://stackoverflow.com/questions/57014259/json-dumps-on-dictionary-with-bytes-for-keys
def keys_bytes_to_string(obj: Any) -> Any:
    """Convert object keys from bytes to string.

    :param obj: Object to convert from bytes to string.
    :returns: Object converted to string.
    :rtype: str

    """
    new_obj = {}
    if not isinstance(obj, dict):
        if isinstance(obj, (tuple, list, set)):
            value = [keys_bytes_to_string(x) for x in obj]
            return value

        return obj

    for key, value in obj.items():
        if isinstance(key, bytes):
            key = key.decode()
        if isinstance(value, dict):
            value = keys_bytes_to_string(value)
        elif isinstance(value, (tuple, list, set)):
            value = [keys_bytes_to_string(x) for x in value]
        new_obj[key] = value

    return new_obj


def get_sha256_from_file_path(file_path: str) -> str:
    """Calculate the SHA256 hash of a file from a file path.

    :param file_path: Path to the file to hash
    :returns: The SHA256 hash string

    """
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as handle:
            for byte_block in iter(lambda: handle.read(4096), b""):
                sha256_hash.update(byte_block)
    except OSError:
        return ""

    return sha256_hash.hexdigest()


def generate_hashes_from_path(path: str, log) -> Iterator[dict]:
    """
    Generates hashes of all files at the given path.

    :params path: Path of the given folder or file
    :returns: generator of dict {"file_path", "hash"}
    """
    if os.path.isfile(path):
        hash_value = get_sha256_from_file_path(path)
        yield {"file_path": path, "sha256": hash_value}
    elif os.path.isdir(path):
        for root, _, files in os.walk(path):
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    sha256 = get_sha256_from_file_path(file_path)
                except FileNotFoundError:
                    log.error(
                        "Failed to hash the file %s: might be a symlink", file_path
                    )
                    continue
                except PermissionError:
                    log.error(
                        "Failed to hash the file %s: permission denied", file_path
                    )
                    continue

                yield {"file_path": file_path, "sha256": sha256}


def init_logging(verbose: bool = False):
    """
    Initialise logging for the MVT module
    """
    log = logging.getLogger("mvt")
    log.setLevel(logging.DEBUG)

    # Importing an MVT CLI module calls init_logging() at import time, and
    # loaded module packages may import one indirectly. Keep this idempotent
    # so console log lines are not duplicated by a second handler.
    if any(isinstance(handler, MVTLogHandler) for handler in log.handlers):
        return

    consoleHandler = MVTLogHandler()
    consoleHandler.setFormatter(logging.Formatter("%(message)s"))
    if verbose:
        consoleHandler.setLevel(logging.DEBUG)
    else:
        consoleHandler.setLevel(logging.INFO)
    log.addHandler(consoleHandler)


def set_verbose_logging(verbose: bool = False):
    """Raise or lower the verbosity of MVT's console output.

    Only MVT's own console handler is adjusted, wherever it sits in the list.
    The file handler a command attaches to its output folder keeps recording
    everything, so the command.log of a run does not depend on how the run was
    invoked, and a handler attached to the "mvt" logger by anything else is
    left alone.
    """
    log = logging.getLogger("mvt")
    for handler in log.handlers:
        if isinstance(handler, MVTLogHandler):
            handler.setLevel(logging.DEBUG if verbose else logging.INFO)


def exec_or_profile(module, globals, locals):
    """Hook for profiling MVT modules"""
    # Imported here so that the CLI modules, which import this one at start-up,
    # do not load the settings (and pydantic) before a command runs.
    from .config import settings

    if settings.PROFILE:
        cProfile.runctx(module, globals, locals)
    else:
        exec(module, globals, locals)
