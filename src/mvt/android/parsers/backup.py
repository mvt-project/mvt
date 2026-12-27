# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import datetime
import io
import json
import tarfile
import zlib

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from mvt.common.utils import (
    check_for_links,
    convert_datetime_to_local_iso,
    convert_unix_to_iso,
    convert_unix_to_utc_datetime,
)

PBKDF2_KEY_SIZE = 32

# Telephony.Sms.TYPE and Telephony.Mms.MESSAGE_BOX use the same values for
# inbox, sent, outbox and failed messages. Only SMS has a queued state (6).
# "sent" describes the outgoing direction, not successful delivery. Drafts
# and unknown message types do not establish a sent/received direction.
MMS_MESSAGE_DIRECTIONS = {"1": "received", "2": "sent", "4": "sent", "5": "sent"}
SMS_MESSAGE_DIRECTIONS = {**MMS_MESSAGE_DIRECTIONS, "6": "sent"}


class AndroidBackupParsingError(Exception):
    """Exception raised file parsing an android backup file"""


class AndroidBackupNotImplemented(AndroidBackupParsingError):
    pass


class InvalidBackupPassword(AndroidBackupParsingError):
    pass


def to_utf8_bytes(input_bytes):
    output = []
    for byte in input_bytes:
        if byte < ord(b"\x80"):
            output.append(byte)
        else:
            output.append(ord("\xef") | (byte >> 12))
            output.append(ord("\xbc") | ((byte >> 6) & ord("\x3f")))
            output.append(ord("\x80") | (byte & ord("\x3f")))
    return bytes(output)


def parse_ab_header(data):
    """
    Parse the header of an Android Backup file
    Returns a dict {'backup': True, 'compression': False,
        'encryption': "none", 'version': 4}
    """
    if data.startswith(b"ANDROID BACKUP"):
        try:
            [_, version, is_compressed, encryption, _] = data.split(b"\n", 4)
            return {
                "backup": True,
                "compression": (is_compressed == b"1"),
                "version": int(version),
                "encryption": encryption.decode("utf-8"),
            }
        except (UnicodeDecodeError, ValueError):
            pass

    return {"backup": False, "compression": None, "version": None, "encryption": None}


def decrypt_master_key(
    password,
    user_salt,
    user_iv,
    pbkdf2_rounds,
    master_key_blob,
    format_version,
    checksum_salt,
):
    """Generate AES key from user password uisng PBKDF2

    The backup master key is extracted from the master key blog after decryption.
    """
    # Derive key from password using PBKDF2.
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA1(), length=32, salt=user_salt, iterations=pbkdf2_rounds
    )
    key = kdf.derive(password.encode("utf-8"))

    # Decrypt master key blob.
    cipher = Cipher(algorithms.AES(key), modes.CBC(user_iv))
    decryptor = cipher.decryptor()
    try:
        decryted_master_key_blob = (
            decryptor.update(master_key_blob) + decryptor.finalize()
        )

        # Extract key and IV from decrypted blob.
        key_blob = io.BytesIO(decryted_master_key_blob)
        master_iv_length = ord(key_blob.read(1))
        master_iv = key_blob.read(master_iv_length)

        master_key_length = ord(key_blob.read(1))
        master_key = key_blob.read(master_key_length)

        master_key_checksum_length = ord(key_blob.read(1))
        master_key_checksum = key_blob.read(master_key_checksum_length)
    except TypeError as exc:
        raise InvalidBackupPassword() from exc

    # Handle quirky encoding of master key bytes in Android original Java crypto code.
    if format_version > 1:
        hmac_mk = to_utf8_bytes(master_key)
    else:
        hmac_mk = master_key

    # Derive checksum to confirm successful backup decryption.
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA1(), length=32, salt=checksum_salt, iterations=pbkdf2_rounds
    )
    calculated_checksum = kdf.derive(hmac_mk)

    if master_key_checksum != calculated_checksum:
        raise InvalidBackupPassword()

    return master_key, master_iv


def decrypt_backup_data(encrypted_backup, password, encryption_algo, format_version):
    """
    Generate encryption keyffrom password and do decryption

    """
    if encryption_algo != b"AES-256":
        raise AndroidBackupNotImplemented("Encryption Algorithm not implemented")

    if password is None:
        raise InvalidBackupPassword()

    try:
        [
            user_salt,
            checksum_salt,
            pbkdf2_rounds,
            user_iv,
            master_key_blob,
            encrypted_data,
        ] = encrypted_backup.split(b"\n", 5)

        user_salt = bytes.fromhex(user_salt.decode("utf-8"))
        checksum_salt = bytes.fromhex(checksum_salt.decode("utf-8"))
        pbkdf2_rounds = int(pbkdf2_rounds)
        user_iv = bytes.fromhex(user_iv.decode("utf-8"))
        master_key_blob = bytes.fromhex(master_key_blob.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AndroidBackupParsingError("Invalid encrypted backup header") from exc

    # Derive decryption master key from password.
    master_key, master_iv = decrypt_master_key(
        password=password,
        user_salt=user_salt,
        user_iv=user_iv,
        pbkdf2_rounds=pbkdf2_rounds,
        master_key_blob=master_key_blob,
        format_version=format_version,
        checksum_salt=checksum_salt,
    )

    # Decrypt and unpad backup data using derived key.
    cipher = Cipher(algorithms.AES(master_key), modes.CBC(master_iv))
    decryptor = cipher.decryptor()
    decrypted_tar = decryptor.update(encrypted_data) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(decrypted_tar) + unpadder.finalize()


def parse_backup_file(data, password=None):
    """
    Parse an ab file, returns a tar file

    """
    if not data.startswith(b"ANDROID BACKUP"):
        raise AndroidBackupParsingError("Invalid file header")

    try:
        [_, version, is_compressed, encryption_algo, tar_data] = data.split(b"\n", 4)
        version = int(version)
        is_compressed = int(is_compressed)
    except ValueError as exc:
        raise AndroidBackupParsingError("Invalid file header") from exc

    if encryption_algo != b"none":
        tar_data = decrypt_backup_data(
            tar_data, password, encryption_algo, format_version=version
        )

    if is_compressed:
        try:
            tar_data = zlib.decompress(tar_data)
        except zlib.error as exc:
            raise AndroidBackupParsingError(
                "Impossible to decompress the backup file"
            ) from exc

    return tar_data


def parse_tar_for_sms(data):
    """
    Extract SMS from a tar backup archive
    Returns an array of SMS
    """
    dbytes = io.BytesIO(data)

    res = []
    with tarfile.open(fileobj=dbytes) as tar:
        for member in tar.getmembers():
            if member.name.startswith("apps/com.android.providers.telephony/d_f/") and (
                member.name.endswith("_sms_backup")
                or member.name.endswith("_mms_backup")
            ):
                dhandler = tar.extractfile(member)
                if not dhandler:
                    continue
                res.extend(parse_sms_file(dhandler.read()))

    return res


def parse_sms_file(data, device_timezone=datetime.timezone.utc):
    """
    Parse an SMS or MMS file extracted from a backup
    "isodate" is in the given timezone, "isodate_utc" in UTC
    Returns a list of SMS or MMS entries
    """
    res = []
    data = zlib.decompress(data)
    json_data = json.loads(data)

    for entry in json_data:
        is_mms = "mms_body" in entry
        # Adapt MMS format to SMS format.
        if is_mms:
            entry["body"] = entry["mms_body"]
            entry.pop("mms_body")

        body = entry.get("body", None)
        message_links = None
        if body:
            message_links = check_for_links(entry["body"])

        # The backup writer preserves provider dates: seconds for MMS,
        # milliseconds for SMS. date_sent is a timestamp, not a direction flag.
        timestamp = int(entry["date"])
        seconds = timestamp if is_mms else timestamp / 1000
        # Empty if the date is out of range.
        entry["isodate_utc"] = convert_unix_to_iso(seconds)
        entry["isodate"] = (
            convert_datetime_to_local_iso(
                convert_unix_to_utc_datetime(seconds), device_timezone
            )
            if entry["isodate_utc"]
            else ""
        )
        directions = MMS_MESSAGE_DIRECTIONS if is_mms else SMS_MESSAGE_DIRECTIONS
        message_type = entry.get("msg_box" if is_mms else "type")
        entry["direction"] = directions.get(str(message_type), "unknown")

        # Extract links from the body
        if message_links or (body or "").strip() == "":
            entry["links"] = message_links
        res.append(entry)

    return res
