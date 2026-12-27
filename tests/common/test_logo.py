import logging

import pytest

from mvt.common import logo, updates

NOT_DOWNLOADED = "You have not yet downloaded any indicators"
INCOMPLETE = "You have indicators, but no complete download of the public ones"


@pytest.fixture
def cache(tmp_path, monkeypatch):
    folder = tmp_path / "indicators"
    monkeypatch.setattr(updates, "MVT_DATA_FOLDER", str(tmp_path))
    monkeypatch.setattr(updates, "MVT_INDICATORS_FOLDER", str(folder))
    return folder


def _run_check(monkeypatch, capsys):
    checks = []

    def check(self):
        checks.append(self)
        return True

    monkeypatch.setattr(updates.IndicatorsUpdates, "check", check)
    logo._check_indicator_updates(logging.getLogger(__name__))
    # Rich wraps long lines to the width of the terminal.
    return " ".join(capsys.readouterr().out.split()), len(checks)


@pytest.mark.parametrize("files", [None, [], ["notes.txt"]])
def test_missing_indicators_are_reported(cache, monkeypatch, capsys, files):
    if files is not None:
        cache.mkdir()
        for name in files:
            (cache / name).touch()

    output, checks = _run_check(monkeypatch, capsys)

    assert NOT_DOWNLOADED in output
    assert checks == 0


@pytest.mark.parametrize("recently_checked", [False, True])
def test_interrupted_first_download_is_reported(
    cache, monkeypatch, capsys, recently_checked
):
    cache.mkdir()
    (cache / "tools.example_iocs.stix2").touch()
    if recently_checked:
        # A download records the check before it retrieves any file.
        updates.IndicatorsUpdates().set_latest_check()

    output, checks = _run_check(monkeypatch, capsys)

    assert INCOMPLETE in output
    assert "`download-iocs`" in output
    assert NOT_DOWNLOADED not in output
    assert checks == 0


def test_completed_download_checks_for_updates(cache, monkeypatch, capsys):
    cache.mkdir()
    (cache / "tools.example_iocs.stix2").touch()
    updates.IndicatorsUpdates().set_latest_update()

    output, checks = _run_check(monkeypatch, capsys)

    assert INCOMPLETE not in output
    assert "There are updates to your indicators files!" in output
    assert checks == 1
