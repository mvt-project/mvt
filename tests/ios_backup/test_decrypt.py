# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import hashlib
import json
import logging
import plistlib
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest
from click.testing import CliRunner
from Crypto.Cipher import AES

from mvt.common.module import run_module
from mvt.ios.cli import decrypt_backup
from mvt.ios.cmd_check_backup import CmdIOSCheckBackup
from mvt.ios.decrypt import DecryptBackup, MVTEncryptedBackup
from mvt.ios.decrypt_filters import DecryptFilters, write_excluded_files
from mvt.ios.modules.backup.manifest import Manifest


def _encrypted_file(backup_path, file_id, key, plaintext):
    padding_length = AES.block_size - (len(plaintext) % AES.block_size)
    padded = plaintext + bytes([padding_length]) * padding_length
    encrypted = AES.new(key, AES.MODE_CBC, iv=b"\x00" * AES.block_size).encrypt(padded)
    source_path = backup_path / file_id[:2] / file_id
    source_path.parent.mkdir(parents=True)
    source_path.write_bytes(encrypted)


def _keybag_tlv(tag, value):
    return tag + len(value).to_bytes(4, "big") + value


@pytest.mark.parametrize("encrypted_flag", [True, False, None])
def test_derived_key_can_unlock_keybag(tmp_path, caplog, encrypted_flag):
    password = b"backup password"
    salt = b"salt" * 4
    dpsl = b"dpsl" * 4
    round1 = hashlib.pbkdf2_hmac("sha256", password, dpsl, 1, 32)
    derived_key = hashlib.pbkdf2_hmac("sha1", round1, salt, 1, 32)
    wrapped_class_key = AES.new(derived_key, AES.MODE_KW).seal(b"k" * 32)
    keybag_data = b"".join(
        [
            _keybag_tlv(b"TYPE", (1).to_bytes(4, "big")),
            _keybag_tlv(b"DPSL", dpsl),
            _keybag_tlv(b"DPIC", (1).to_bytes(4, "big")),
            _keybag_tlv(b"SALT", salt),
            _keybag_tlv(b"ITER", (1).to_bytes(4, "big")),
            _keybag_tlv(b"UUID", b"g" * 16),
            _keybag_tlv(b"WRAP", (2).to_bytes(4, "big")),
            _keybag_tlv(b"UUID", b"c" * 16),
            _keybag_tlv(b"CLAS", (1).to_bytes(4, "big")),
            _keybag_tlv(b"WRAP", (2).to_bytes(4, "big")),
            _keybag_tlv(b"WPKY", wrapped_class_key),
        ]
    )
    manifest_key = b"m" * 32
    manifest = {
        "BackupKeyBag": keybag_data,
        "ManifestKey": (1).to_bytes(4, "little")
        + AES.new(b"k" * 32, AES.MODE_KW).seal(manifest_key),
    }
    if encrypted_flag is not None:
        manifest["IsEncrypted"] = encrypted_flag
    plist_path = tmp_path / "Manifest.plist"
    plist_path.write_bytes(plistlib.dumps(manifest))
    db = tmp_path / "Manifest.db"
    conn = sqlite3.connect(db)
    conn.executescript(
        "CREATE TABLE Files(fileID, domain, relativePath, file, flags);"
        "INSERT INTO Files VALUES ('ab', 'test', 'dir', x'01', 2),"
        " ('cd', 'test', 'link', x'02', 4);"
    )
    conn.close()
    cipher = AES.new(manifest_key, AES.MODE_CBC, iv=bytes(16))
    db.write_bytes(cipher.encrypt(db.read_bytes() + bytes([16]) * 16))

    password_decryptor = DecryptBackup(str(tmp_path))
    password_decryptor.decrypt_with_password(password.decode())
    password_decryptor.get_key()
    assert password_decryptor._decryption_key == derived_key.hex()

    key_file = tmp_path / "key.txt"
    key_file.write_text(derived_key.hex())
    key_decryptor = DecryptBackup(str(tmp_path), str(tmp_path / "out"))
    key_decryptor.decrypt_with_key_file(str(key_file))
    assert key_decryptor.can_process()
    assert key_decryptor._backup.get_decryption_key() == derived_key.hex()

    key_decryptor.process_backup()
    conn = sqlite3.connect(tmp_path / "out" / "Manifest.db")
    assert conn.execute("SELECT flags FROM Files ORDER BY flags").fetchall() == [
        (2,),
        (4,),
    ]
    conn.close()
    assert plistlib.loads(plist_path.read_bytes()) == manifest

    with caplog.at_level(logging.CRITICAL, logger="mvt.ios.decrypt"):
        key_file.write_text("00" * 32)
        wrong_key = DecryptBackup(str(tmp_path))
        wrong_key.decrypt_with_key_file(str(key_file))
        assert not wrong_key.can_process()
        assert "Key file is probably wrong" in caplog.text

        wrong_password = DecryptBackup(str(tmp_path))
        wrong_password.decrypt_with_password("wrong")
    assert not wrong_password.can_process()
    assert "Password is probably wrong" in caplog.text


def test_invalid_backup_folder_uses_specific_error(tmp_path, caplog):
    decryptor = DecryptBackup(str(tmp_path))
    with caplog.at_level(logging.CRITICAL, logger="mvt.ios.decrypt"):
        decryptor.decrypt_with_password("password")

    assert not decryptor.can_process()
    assert "Failed to find a valid backup" in caplog.text


def test_extract_file_by_id_preserves_bytes_with_wrong_manifest_size(mocker, tmp_path):
    file_id = "ab" + "1" * 38
    plaintext = b"complete decrypted content"
    inner_key = b"k" * 32
    _encrypted_file(tmp_path, file_id, inner_key, plaintext)

    file_plist = mocker.Mock(
        encryption_key=b"wrapped-key",
        protection_class=1,
        filesize=1,
        mtime=None,
    )
    mocker.patch("mvt.ios.decrypt.FilePlist", return_value=file_plist)
    (tmp_path / "Manifest.plist").touch()
    (tmp_path / "Manifest.db").touch()

    backup = MVTEncryptedBackup(
        backup_directory=str(tmp_path), passphrase_key=b"d" * 32
    )
    mocker.patch.object(backup, "_read_and_unlock_keybag", return_value=True)
    backup.keybag = mocker.Mock()
    backup.keybag.unwrap_key_for_class.return_value = inner_key
    streaming_decrypt = mocker.spy(backup, "_decrypt_file_to_disk")
    output_path = tmp_path / "output"

    backup.extract_file_by_id(
        file_id=file_id,
        file_bplist=b"plist",
        output_filename=str(output_path),
    )

    assert output_path.read_bytes() == plaintext
    streaming_decrypt.assert_called_once()
    backup.keybag.unwrap_key_for_class.assert_called_once_with(
        protection_class=1, wrapped_file_key=b"wrapped-key"
    )


def test_extract_file_by_id_copies_unencrypted_files(mocker, tmp_path):
    file_id = "cd" + "2" * 38
    source_path = tmp_path / file_id[:2] / file_id
    source_path.parent.mkdir(parents=True)
    source_path.write_bytes(b"plain content")

    file_plist = mocker.Mock(encryption_key=None)
    mocker.patch("mvt.ios.decrypt.FilePlist", return_value=file_plist)
    (tmp_path / "Manifest.plist").touch()
    (tmp_path / "Manifest.db").touch()
    backup = MVTEncryptedBackup(
        backup_directory=str(tmp_path), passphrase_key=b"d" * 32
    )
    mocker.patch.object(backup, "_read_and_unlock_keybag", return_value=True)
    output_path = tmp_path / "output"

    backup.extract_file_by_id(
        file_id=file_id,
        file_bplist=b"plist",
        output_filename=str(output_path),
    )

    assert output_path.read_bytes() == b"plain content"


def test_get_decryption_key_uses_unlocked_keybag(tmp_path):
    (tmp_path / "Manifest.plist").touch()
    (tmp_path / "Manifest.db").touch()
    backup = MVTEncryptedBackup(
        backup_directory=str(tmp_path), passphrase_key=b"d" * 32
    )
    with pytest.raises(ValueError, match="No derived key available"):
        backup.get_decryption_key()

    backup.keybag = type("Keybag", (), {"passphrase_key": b"d" * 32})()
    assert backup.get_decryption_key() == "64" * 32


@pytest.mark.parametrize("with_symlink", [False, True], ids=["file-id", "symlink"])
def test_process_backup_rejects_unsafe_file_ids_and_destinations(
    mocker, tmp_path, with_symlink
):
    backup_path = tmp_path / "backup"
    destination = tmp_path / "destination"
    outside = tmp_path / "outside"
    backup_path.mkdir()
    destination.mkdir()
    outside.mkdir()

    safe_file_id = "ef" + "3" * 38
    unsafe_file_id = "../../outside-file"
    symlink_file_id = "ab" + "4" * 38
    file_ids = [safe_file_id]
    if with_symlink:
        file_ids.append(symlink_file_id)
    for file_id in file_ids:
        source_path = backup_path / file_id[:2] / file_id
        source_path.parent.mkdir(parents=True, exist_ok=True)
        source_path.write_bytes(b"encrypted")
    if with_symlink:
        try:
            (destination / "ab").symlink_to(outside, target_is_directory=True)
        except OSError:
            pytest.skip("creating symbolic links is not permitted on this system")

    cursor = mocker.MagicMock()
    records = [
        (safe_file_id, "Domain", "safe", b"plist"),
        (unsafe_file_id, "Domain", "unsafe", b"plist"),
    ]
    if with_symlink:
        records.append((symlink_file_id, "Domain", "symlink", b"plist"))
    cursor.__iter__.return_value = iter(records)
    cursor_context = mocker.MagicMock()
    cursor_context.__enter__.return_value = cursor

    backup = mocker.MagicMock()
    backup.manifest_db_cursor.return_value = cursor_context

    def extract_file_by_id(*, output_filename, **kwargs):
        Path(output_filename).write_bytes(b"decrypted")

    backup.extract_file_by_id.side_effect = extract_file_by_id
    decryptor = DecryptBackup(str(backup_path), str(destination), max_workers=1)
    decryptor._backup = backup

    decryptor.process_backup()

    assert (destination / safe_file_id[:2] / safe_file_id).read_bytes() == b"decrypted"
    if with_symlink:
        assert not (outside / symlink_file_id).exists()
    backup.extract_file_by_id.assert_called_once()
    assert backup.extract_file_by_id.call_args.kwargs["file_id"] == safe_file_id


def test_process_backup_decrypts_files_concurrently(mocker, tmp_path):
    backup_path = tmp_path / "backup"
    destination = tmp_path / "destination"
    backup_path.mkdir()

    file_ids = ["ab" + "1" * 38, "cd" + "2" * 38]
    for file_id in file_ids:
        source_path = backup_path / file_id[:2] / file_id
        source_path.parent.mkdir()
        source_path.write_bytes(b"encrypted")

    cursor = mocker.MagicMock()
    cursor.__iter__.return_value = iter(
        (file_id, "Domain", file_id, b"plist") for file_id in file_ids
    )
    cursor_context = mocker.MagicMock()
    cursor_context.__enter__.return_value = cursor

    barrier = threading.Barrier(2)
    backup = mocker.MagicMock()
    backup.manifest_db_cursor.return_value = cursor_context

    def extract_file_by_id(*, file_id, output_filename, **kwargs):
        barrier.wait(timeout=5)
        Path(output_filename).write_bytes(file_id.encode())

    backup.extract_file_by_id.side_effect = extract_file_by_id
    decryptor = DecryptBackup(str(backup_path), str(destination), max_workers=2)
    decryptor._backup = backup

    decryptor.process_backup()

    for file_id in file_ids:
        assert (destination / file_id[:2] / file_id).read_bytes() == file_id.encode()


def test_process_backup_logs_worker_errors(mocker, tmp_path, caplog):
    backup_path = tmp_path / "backup"
    destination = tmp_path / "destination"
    backup_path.mkdir()
    file_id = "ef" + "3" * 38
    source_path = backup_path / file_id[:2] / file_id
    source_path.parent.mkdir()
    source_path.write_bytes(b"encrypted")

    cursor = mocker.MagicMock()
    cursor.__iter__.return_value = iter([(file_id, "Domain", "failing-file", b"plist")])
    cursor_context = mocker.MagicMock()
    cursor_context.__enter__.return_value = cursor

    backup = mocker.MagicMock()
    backup.manifest_db_cursor.return_value = cursor_context
    backup.extract_file_by_id.side_effect = ValueError("broken file")
    decryptor = DecryptBackup(str(backup_path), str(destination))
    decryptor._backup = backup

    with caplog.at_level(logging.ERROR, logger="mvt.ios.decrypt"):
        decryptor.process_backup()

    assert "Failed to decrypt file failing-file: broken file" in caplog.text


# File ID, domain and path of the files in the manifest of the test backup.
FILTERED_FILES = [
    ("aa" + "1" * 38, "HomeDomain", "Library/SMS/sms.db"),
    ("bb" + "2" * 38, "MediaDomain", "Library/SMS/Attachments/01/IMG_1.HEIC"),
    ("cc" + "3" * 38, "CameraRollDomain", "Media/DCIM/100APPLE/IMG_2.MOV"),
    ("dd" + "4" * 38, "AppDomain-com.example.app", "Documents/notes.txt"),
]
# Listed in the manifest, but absent from the source backup.
ABSENT_FILE = ("ee" + "5" * 38, "CameraRollDomain", "Media/DCIM/100APPLE/IMG_3.JPG")


@pytest.fixture
def unlocked_backup(mocker, tmp_path):
    """A source backup on disk, and a stand-in for its unlocked reader."""
    backup_path = tmp_path / "backup"
    backup_path.mkdir()
    for file_id, _, _ in FILTERED_FILES:
        source_path = backup_path / file_id[:2] / file_id
        source_path.parent.mkdir()
        source_path.write_bytes(b"encrypted")

    manifest = tmp_path / "Manifest.db"
    conn = sqlite3.connect(manifest)
    conn.execute("CREATE TABLE Files(fileID, domain, relativePath, file, flags)")
    conn.executemany(
        "INSERT INTO Files VALUES (?, ?, ?, NULL, 1)", [*FILTERED_FILES, ABSENT_FILE]
    )
    conn.commit()
    conn.close()

    @contextmanager
    def manifest_db_cursor():
        conn = sqlite3.connect(manifest)
        try:
            yield conn.cursor()
        finally:
            conn.close()

    backup = mocker.MagicMock()
    backup.save_manifest_file.side_effect = lambda *, output_filename: Path(
        output_filename
    ).write_bytes(manifest.read_bytes())
    backup.manifest_db_cursor.side_effect = manifest_db_cursor
    backup.extract_file_by_id.side_effect = lambda *, output_filename, **kwargs: Path(
        output_filename
    ).write_bytes(b"decrypted")
    return backup_path, backup


def _decrypted_paths(destination):
    return {
        relative_path
        for file_id, _, relative_path in FILTERED_FILES
        if (destination / file_id[:2] / file_id).is_file()
    }


SMS_DB, ATTACHMENT, VIDEO, NOTES = (path for _, _, path in FILTERED_FILES)


@pytest.mark.parametrize("max_workers", [1, 4])
@pytest.mark.parametrize(
    "filters, expected",
    [
        ({}, {SMS_DB, ATTACHMENT, VIDEO, NOTES}),
        ({"domains": ["HomeDomain"]}, {SMS_DB}),
        ({"domains": ["HomeDomain", "AppDomain*"]}, {SMS_DB, NOTES}),
        ({"domains": ["homedomain"]}, set()),
        ({"paths": ["Library/SMS/*"]}, {SMS_DB, ATTACHMENT}),
        ({"paths": ["Library/SMS/sms.db", "*.txt"]}, {SMS_DB, NOTES}),
        ({"domains": ["MediaDomain"], "paths": ["Library/SMS/*"]}, {ATTACHMENT}),
        ({"exclude_media": True}, {SMS_DB, NOTES}),
        ({"paths": ["Library/SMS/*"], "exclude_media": True}, {SMS_DB}),
    ],
)
def test_process_backup_decrypts_only_selected_files(
    tmp_path, unlocked_backup, max_workers, filters, expected
):
    backup_path, backup = unlocked_backup
    destination = tmp_path / "destination"
    decryptor = DecryptBackup(
        str(backup_path),
        str(destination),
        max_workers=max_workers,
        filters=DecryptFilters(**filters),
    )
    decryptor._backup = backup

    decryptor.process_backup()

    assert _decrypted_paths(destination) == expected
    assert (destination / "excluded_files.json").exists() is bool(filters)


def test_manifest_tells_excluded_files_from_missing_ones(tmp_path, unlocked_backup):
    backup_path, backup = unlocked_backup
    destination = tmp_path / "destination"
    decryptor = DecryptBackup(
        str(backup_path), str(destination), filters=DecryptFilters(exclude_media=True)
    )
    decryptor._backup = backup
    decryptor.process_backup()

    record = json.loads((destination / "excluded_files.json").read_text())
    assert record == {
        "domains": [],
        "paths": [],
        "exclude_media": True,
        "file_ids": [FILTERED_FILES[1][0], FILTERED_FILES[2][0]],
    }

    m = Manifest(target_path=str(destination))
    run_module(m)
    results = {result["relative_path"]: result for result in m.results}
    # The manifest still lists every file.
    assert len(results) == 5
    for path in (ATTACHMENT, VIDEO):
        assert results[path]["excluded"] is True
        assert "missing" not in results[path]
    # This one matches the filter too, but was never acquired.
    assert results[ABSENT_FILE[2]]["missing"] is True
    assert "excluded" not in results[ABSENT_FILE[2]]
    for path in (SMS_DB, NOTES):
        assert not {"excluded", "missing"} & results[path].keys()


def test_unfiltered_decryption_removes_an_earlier_record(tmp_path, unlocked_backup):
    backup_path, backup = unlocked_backup
    destination = tmp_path / "destination"
    for filters in (DecryptFilters(domains=["HomeDomain"]), None):
        decryptor = DecryptBackup(str(backup_path), str(destination), filters=filters)
        decryptor._backup = backup
        decryptor.process_backup()

    assert not (destination / "excluded_files.json").exists()
    assert len(_decrypted_paths(destination)) == len(FILTERED_FILES)


def test_process_backup_warns_when_the_filters_match_nothing(
    tmp_path, unlocked_backup, caplog
):
    backup_path, backup = unlocked_backup
    decryptor = DecryptBackup(
        str(backup_path),
        str(tmp_path / "destination"),
        filters=DecryptFilters(paths=["sms.db"]),
    )
    decryptor._backup = backup
    with caplog.at_level(logging.WARNING, logger="mvt.ios.decrypt"):
        decryptor.process_backup()

    assert "The filters do not match any file" in caplog.text


def test_decrypt_backup_command_passes_the_filters(mocker, tmp_path, unlocked_backup):
    backup_path, backup = unlocked_backup
    destination = tmp_path / "destination"

    def unlock(self, password):
        self._backup = backup

    mocker.patch.object(DecryptBackup, "decrypt_with_password", unlock)
    result = CliRunner().invoke(
        decrypt_backup,
        ["-d", str(destination), "-p", "password", "--domain", "HomeDomain"]
        + ["--domain", "MediaDomain", "--path", "Library/*", "--exclude-media"]
        + [str(backup_path)],
    )

    assert result.exit_code == 0, result.output
    assert _decrypted_paths(destination) == {SMS_DB}


def test_exclude_media_keeps_files_without_a_path():
    filters = DecryptFilters(exclude_media=True)
    assert filters.selects("HomeDomain", None)
    assert filters.selects(None, "Library/SMS/sms.db")
    assert not filters.selects(None, "Media/DCIM/100APPLE/IMG_1.HEIC")


def _check_backup_warnings(caplog, target_path):
    with caplog.at_level(logging.WARNING):
        CmdIOSCheckBackup(target_path=str(target_path), module_name="SMS").init()
    return caplog.text


def test_check_backup_warns_about_excluded_files(tmp_path, caplog):
    write_excluded_files(str(tmp_path), DecryptFilters(exclude_media=True), ["a", "b"])
    assert "2 files were left out" in _check_backup_warnings(caplog, tmp_path)


def test_check_backup_warns_about_an_invalid_record(tmp_path, caplog):
    (tmp_path / "excluded_files.json").write_text("[]", encoding="utf-8")
    assert "Unable to read the list" in _check_backup_warnings(caplog, tmp_path)


def test_check_backup_does_not_warn_without_a_record(tmp_path, caplog):
    assert "left out" not in _check_backup_warnings(caplog, tmp_path)
