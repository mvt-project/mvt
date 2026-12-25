# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import plistlib
import sqlite3

import pytest

from mvt.common.module import run_module
from mvt.ios.modules.mixed.shortcuts import SHORTCUT_ROOT_PATHS, Shortcuts

URL = "https://malicious.example.org/path"


@pytest.fixture
def run_shortcuts(tmp_path):
    """Run the module on a database with one shortcut with the given actions."""

    def f(actions, indicators=None):
        db_path = tmp_path / SHORTCUT_ROOT_PATHS[0]
        db_path.parent.mkdir(parents=True)
        conn = sqlite3.connect(db_path)
        conn.execute(
            "CREATE TABLE ZSHORTCUT (Z_PK, ZNAME, ZCREATIONDATE, "
            "ZMODIFICATIONDATE, ZACTIONSDESCRIPTION)"
        )
        conn.execute("CREATE TABLE ZSHORTCUTACTIONS (ZSHORTCUT, ZDATA)")
        conn.execute("INSERT INTO ZSHORTCUT VALUES (1, 'Test', 7e8, 7e8, NULL)")
        conn.execute(
            "INSERT INTO ZSHORTCUTACTIONS VALUES (1, ?)", (plistlib.dumps(actions),)
        )
        conn.commit()
        conn.close()

        m = Shortcuts(target_path=str(tmp_path))
        m.is_fs_dump = True
        m.indicators = indicators
        run_module(m)
        return m

    return f


class TestShortcutsModule:
    @pytest.mark.parametrize(
        "parameters",
        [
            {"WFURLActionURL": URL},
            {"WFURLActionURL": [URL]},
            {"WFInput": {"Value": {"string": URL}}},
            {"WFTextActionText": f"{URL}\nSee you there"},
            {"WFTextActionText": f"'{URL}', see you there"},
            {"WFData": f"{URL}\nSee you there".encode()},
            {"WFTextActionText": f'{{"url":"{URL}"}}'},
            {"WFTextActionText": f'{{"url":"{URL}","method":"GET"}}'},
            {"WFTextActionText": f'{{\\"url\\":\\"{URL}\\"}}'},
            {"WFTextActionText": f"{{'url': ['{URL}']}}"},
            {"WFTextActionText": f"[Click here]({URL})."},
            {"WFTextActionText": f"<{URL}>"},
            {"WFTextActionText": f'<a href="{URL}">Click here</a>'},
        ],
    )
    def test_url_of_action(self, run_shortcuts, indicators_factory, parameters):
        indicators = indicators_factory()
        indicators.ioc_collections[0]["urls"].append(URL)

        m = run_shortcuts(
            [
                {
                    "WFWorkflowActionIdentifier": "is.workflow.actions.openurl",
                    "WFWorkflowActionParameters": parameters,
                }
            ],
            indicators,
        )

        assert m.results[0]["action_urls"] == [URL]
        assert len(m.alertstore.alerts) == 1

    @pytest.mark.parametrize(
        "text, urls",
        [
            (f'["{URL}/1","{URL}/2"]', [f"{URL}/1", f"{URL}/2"]),
            (f"({URL}_(1))", [f"{URL}_(1)"]),
            ("http://[2001:db8::1]", ["http://[2001:db8::1]"]),
            (f"{URL}?a=1&b[]=2#c", [f"{URL}?a=1&b[]=2#c"]),
        ],
        ids=["json_list", "brackets_in_path", "ipv6", "query"],
    )
    def test_urls_in_text(self, run_shortcuts, text, urls):
        m = run_shortcuts(
            [
                {
                    "WFWorkflowActionIdentifier": "is.workflow.actions.gettext",
                    "WFWorkflowActionParameters": {"WFTextActionText": text},
                }
            ]
        )

        assert m.results[0]["action_urls"] == urls

    def test_action_without_parameters(self, run_shortcuts):
        m = run_shortcuts(
            [
                {"WFWorkflowActionIdentifier": "is.workflow.actions.exit"},
                {
                    "WFWorkflowActionIdentifier": "is.workflow.actions.openurl",
                    "WFWorkflowActionParameters": {"WFURLActionURL": URL},
                },
            ]
        )

        assert len(m.results) == 1
        assert m.results[0]["parsed_actions"] == 2
        assert m.results[0]["action_urls"] == [URL]
