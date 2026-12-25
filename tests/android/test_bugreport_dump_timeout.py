# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/
"""A service that timed out while being dumped is not a service with no data."""

import logging

import pytest

from mvt.android.modules.bugreport.dumpsys_accessibility import DumpsysAccessibility
from mvt.android.modules.bugreport.dumpsys_activities import DumpsysActivities
from mvt.android.modules.bugreport.dumpsys_adb_state import DumpsysADBState
from mvt.android.modules.bugreport.dumpsys_appops import DumpsysAppops
from mvt.android.modules.bugreport.dumpsys_battery_daily import DumpsysBatteryDaily
from mvt.android.modules.bugreport.dumpsys_battery_history import DumpsysBatteryHistory
from mvt.android.modules.bugreport.dumpsys_dbinfo import DumpsysDBInfo
from mvt.android.modules.bugreport.dumpsys_packages import DumpsysPackages
from mvt.android.modules.bugreport.dumpsys_platform_compat import DumpsysPlatformCompat
from mvt.android.modules.bugreport.dumpsys_receivers import DumpsysReceivers
from mvt.android.modules.bugreport.settings import Settings

SEPARATOR = "-" * 78

MODULES = [
    (DumpsysAccessibility, "accessibility"),
    (DumpsysActivities, "package"),
    (DumpsysADBState, "adb"),
    (DumpsysAppops, "appops"),
    (DumpsysBatteryDaily, "batterystats"),
    (DumpsysBatteryHistory, "batterystats"),
    (DumpsysDBInfo, "dbinfo"),
    (DumpsysPackages, "package"),
    (DumpsysPlatformCompat, "platform_compat"),
    (DumpsysReceivers, "package"),
    (Settings, "settings"),
]


def _section(service, body=""):
    return f"{SEPARATOR}\nDUMP OF SERVICE {service}:\n{body}"


def _timed_out(service, body=""):
    return _section(
        service,
        f"{body}\n*** SERVICE '{service}' DUMP TIMEOUT (10000ms) EXPIRED ***\n\n"
        f"--------- 10.011s was the duration of dumpsys {service}, "
        "ending at: 2026-12-25 12:49:00\n",
    )


def _run(module_class, dumpstate, monkeypatch, caplog):
    module = module_class()
    monkeypatch.setattr(module, "_get_dumpstate_file", lambda: dumpstate.encode())
    with caplog.at_level(logging.INFO):
        module.run()
    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.levelno == logging.WARNING and "timed out" in record.getMessage()
    ]
    return module, warnings


@pytest.mark.parametrize("module_class,service", MODULES)
def test_a_timed_out_dump_is_reported(module_class, service, monkeypatch, caplog):
    _, warnings = _run(module_class, _timed_out(service), monkeypatch, caplog)

    assert len(warnings) == 1
    assert f'"{service}" timed out on the device after 10000 ms' in warnings[0]


@pytest.mark.parametrize("module_class,service", MODULES)
def test_the_timeout_of_another_service_is_not_reported(
    module_class, service, monkeypatch, caplog
):
    dumpstate = _timed_out("activity") + _section(service) + _timed_out("window")
    _, warnings = _run(module_class, dumpstate, monkeypatch, caplog)

    assert not warnings


def test_what_was_dumped_before_the_timeout_is_kept(monkeypatch, caplog):
    body = (
        "User state[attributes:{id=0, installedServiceCount=1}\n"
        "  Enabled services:{{com.example/.Service}}\n"
    )
    module, warnings = _run(
        DumpsysAccessibility, _timed_out("accessibility", body), monkeypatch, caplog
    )

    assert [result["component"] for result in module.results] == [
        "com.example/.Service"
    ]
    assert len(warnings) == 1
