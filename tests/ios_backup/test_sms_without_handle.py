# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2023 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import shutil
import sqlite3

from mvt.common.module import run_module
from mvt.ios.modules.mixed.sms import SMS, SMS_BACKUP_IDS

from ..utils import get_ios_backup_folder


def test_message_without_handle(tmp_path):
    db_path = tmp_path / "sms.db"
    backup_id = SMS_BACKUP_IDS[0]
    shutil.copy(f"{get_ios_backup_folder()}/{backup_id[:2]}/{backup_id}", db_path)
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE message SET handle_id = 0, is_from_me = 0")
    conn.commit()
    conn.close()

    m = SMS(file_path=str(db_path))
    run_module(m)

    assert len(m.results) == 1
    assert m.results[0]["phone_number"] is None
    assert m.results[0]["links"] == ["https://badbadbad.example.org/"]
    assert len(m.timeline) == 2
    assert all("from unknown handle" in event["data"] for event in m.timeline)
