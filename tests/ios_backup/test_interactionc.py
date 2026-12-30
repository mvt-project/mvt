# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import shutil
import sqlite3

import pytest

from mvt.common.alerts import AlertLevel
from mvt.common.module import run_module
from mvt.ios.modules.mixed.interactionc import INTERACTIONC_BACKUP_IDS, InteractionC
from mvt.ios.modules.mixed.whatsapp_contacts import WhatsappContacts

from ..utils import get_ios_backup_folder


class TestInteractionCModule:
    def test_extraction_with_whatsapp_contacts(self):
        contacts = WhatsappContacts(target_path=get_ios_backup_folder())
        run_module(contacts)

        m = InteractionC(target_path=get_ios_backup_folder())
        m.dependency_modules = {WhatsappContacts: contacts}
        run_module(m)

        assert len(m.results) == 3

        incoming = next(
            r for r in m.results if r["sender_identifier"] == "100000000000001@lid"
        )
        assert incoming["direction"] == "INCOMING"
        assert incoming["sender_resolved_phone_number"] == "+14155550100"
        assert incoming["sender_resolved_name"] == "Alice Example"

        outgoing = next(
            r for r in m.results if r["direction"] == "OUTGOING"
        )
        assert outgoing["recipient_identifier"] == "+14155550100"
        assert outgoing["recipient_resolved_name"] == "Alice Example"
        assert outgoing["domain_resolved_phone_number"] == "+14155550100"
        assert outgoing["domain_resolved_name"] == "Alice Example"

        sms = next(
            r for r in m.results if r["bundle_id"] == "com.apple.MobileSMS"
        )
        assert sms.get("sender_resolved_name") is None
        assert sms["sender_display_name"] == "Bob Example"

        events = [entry["data"] for entry in m.timeline]
        assert (
            "[net.whatsapp.WhatsApp] INCOMING from "
            "Alice Example (+14155550100) to local user" in events
        )
        assert (
            "[net.whatsapp.WhatsApp] OUTGOING from local user to "
            "Alice Example (+14155550100)" in events
        )
        assert (
            "[com.apple.MobileSMS] INCOMING from "
            "Bob Example (+14155550101) to local user" in events
        )

        # The creation date is only serialized when it diverges from the
        # start date; the SMS record was created 90 days after the event.
        creation_events = [
            entry
            for entry in m.timeline
            if entry["event"] == "interactions_creation_date"
        ]
        assert len(creation_events) == 1
        assert creation_events[0]["timestamp"] == "2025-12-09 12:26:40.000000"
        assert creation_events[0]["data"] == (
            "Interaction record created 90 days after the event: "
            "[com.apple.MobileSMS] INCOMING from "
            "Bob Example (+14155550101) to local user"
        )

        # Per-contact aggregate dates use contact-centric data strings.
        first_seen = [
            entry
            for entry in m.timeline
            if entry["event"] == "first_incoming_sender_date"
        ]
        assert len(first_seen) == 1
        assert first_seen[0]["timestamp"] == "2025-09-03 13:46:40.000000"
        assert first_seen[0]["data"] == (
            "First incoming interaction from Bob Example (+14155550101)"
        )
        assert (
            "Last incoming interaction from Bob Example (+14155550101)"
            in events
        )

    def test_extraction_without_whatsapp_contacts(self):
        # Without the WhatsappContacts dependency the module still runs, and
        # unresolvable LIDs are shown as-is.
        m = InteractionC(target_path=get_ios_backup_folder())
        run_module(m)

        assert len(m.results) == 3
        events = [entry["data"] for entry in m.timeline]
        assert (
            "[net.whatsapp.WhatsApp] INCOMING from "
            "100000000000001@lid to local user" in events
        )
        assert (
            "[net.whatsapp.WhatsApp] OUTGOING from local user to "
            "+14155550100" in events
        )

    @staticmethod
    def _run_on_changed_db(tmp_path, indicators, statements):
        db_path = tmp_path / "interactionC.db"
        backup_id = INTERACTIONC_BACKUP_IDS[0]
        shutil.copy(f"{get_ios_backup_folder()}/{backup_id[:2]}/{backup_id}", db_path)
        conn = sqlite3.connect(db_path)
        for statement in statements:
            conn.execute(statement)
        conn.commit()
        conn.close()

        m = InteractionC(file_path=str(db_path))
        m.indicators = indicators
        run_module(m)
        return m

    @pytest.mark.parametrize(
        "statements, event_time, direction",
        [
            (
                [
                    "UPDATE ZCONTACTS SET ZIDENTIFIER = 'attacker@example.com' "
                    "WHERE ZIDENTIFIER = '+14155550101'"
                ],
                "2025-09-10 12:26:40.000000",
                "incoming",
            ),
            (
                [
                    "UPDATE ZCONTACTS SET ZIDENTIFIER = 'attacker@example.com' "
                    "WHERE ZIDENTIFIER = '+14155550100'"
                ],
                "2025-09-09 08:40:00.000000",
                "outgoing",
            ),
            (
                [
                    "DELETE FROM Z_2INTERACTIONRECIPIENT",
                    "UPDATE ZINTERACTIONS SET ZDOMAINIDENTIFIER = "
                    "'attacker@example.com' WHERE ZDIRECTION = 1",
                ],
                "2025-09-09 08:40:00.000000",
                "outgoing",
            ),
            (
                # Messages prefixes the address, and can leave out the sender.
                [
                    "UPDATE ZINTERACTIONS SET ZSENDER = NULL, ZDOMAINIDENTIFIER = "
                    "'iMessage;-;attacker@example.com' "
                    "WHERE ZBUNDLEID = 'com.apple.MobileSMS'"
                ],
                "2025-09-10 12:26:40.000000",
                "incoming",
            ),
        ],
        ids=["sender", "recipient", "chat-peer", "imessage-chat-peer"],
    )
    def test_detection_of_contact(
        self, tmp_path, indicators_factory, statements, event_time, direction
    ):
        indicators = indicators_factory(emails=["attacker@example.com"])
        m = self._run_on_changed_db(tmp_path, indicators, statements)

        (alert,) = m.alertstore.alerts
        assert alert.message.endswith(f"({direction} interaction)")
        assert alert.level == AlertLevel.CRITICAL
        assert alert.matched_indicator.value == "attacker@example.com"
        assert alert.event_time == event_time

    def test_one_alert_for_each_interaction_and_address(
        self, tmp_path, indicators_factory
    ):
        # The query returns a row for each recipient and attachment.
        statements = [
            "UPDATE ZCONTACTS SET ZIDENTIFIER = 'attacker@example.com' "
            "WHERE ZIDENTIFIER = '+14155550101'",
            "INSERT INTO ZCONTACTS (Z_PK, ZIDENTIFIER) VALUES "
            "(901, 'a@example.com'), (902, 'b@example.com'), (903, 'other@example.com')",
            "INSERT INTO ZATTACHMENT (Z_PK, ZUTI) VALUES (901, 'x'), (902, 'y')",
            # A second message from the same sender.
            "INSERT INTO ZINTERACTIONS (Z_PK, ZSENDER, ZSTARTDATE, ZBUNDLEID, ZDIRECTION) "
            "SELECT 900, ZSENDER, ZSTARTDATE + 60, ZBUNDLEID, ZDIRECTION "
            "FROM ZINTERACTIONS WHERE ZBUNDLEID = 'com.apple.MobileSMS'",
            "INSERT INTO Z_1INTERACTIONS (Z_1ATTACHMENTS, Z_3INTERACTIONS) "
            "VALUES (901, 900), (902, 900)",
            "INSERT INTO Z_2INTERACTIONRECIPIENT (Z_2RECIPIENTS, Z_3INTERACTIONRECIPIENT) "
            "VALUES (901, 900), (902, 900), (903, 900)",
        ]
        indicators = indicators_factory(
            emails=["attacker@example.com", "other@example.com"]
        )
        m = self._run_on_changed_db(tmp_path, indicators, statements)

        assert sum(result["table_id"] == 900 for result in m.results) == 6
        alerts = sorted(
            (alert.event["table_id"] == 900, alert.matched_indicator.value)
            for alert in m.alertstore.alerts
        )
        assert alerts == [
            (False, "attacker@example.com"),
            (True, "attacker@example.com"),
            (True, "other@example.com"),
        ]

    def test_no_detection(self, indicators_factory):
        m = InteractionC(target_path=get_ios_backup_folder())
        m.indicators = indicators_factory(emails=["attacker@example.com"])
        run_module(m)

        assert len(m.results) == 3
        assert m.alertstore.alerts == []
