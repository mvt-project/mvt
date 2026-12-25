# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import sys

import platformdirs
import pytest
from platformdirs.macos import MacOS
from platformdirs.unix import Unix

from mvt.common.folders import user_config_dir, user_data_dir
from mvt.common.plugin_config import plugin_config_folder, plugin_data_folder

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="simulates macOS and Linux with POSIX paths"
)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    return tmp_path


@pytest.fixture
def macos(home, monkeypatch):
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr(platformdirs, "PlatformDirs", MacOS)
    return home / "Library" / "Application Support" / "mvt"


@pytest.fixture
def linux(home, monkeypatch):
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(platformdirs, "PlatformDirs", Unix)
    return home


@pytest.fixture
def xdg(home, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "xdg-config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / "xdg-data"))
    return home / "xdg-config" / "mvt", home / "xdg-data" / "mvt"


def test_macos_default_folders(macos):
    assert user_config_dir("mvt") == str(macos)
    assert user_data_dir("mvt") == str(macos)


def test_macos_keeps_using_the_old_folder(macos, xdg):
    macos.mkdir(parents=True)

    assert user_config_dir("mvt") == str(macos)
    assert user_data_dir("mvt") == str(macos)
    assert plugin_config_folder() == str(macos / "plugins")
    assert plugin_data_folder("example") == str(macos / "plugin-data" / "example")


def test_macos_uses_xdg_folders_without_an_old_folder(macos, xdg):
    config_folder, data_folder = xdg

    assert user_config_dir("mvt") == str(config_folder)
    assert user_data_dir("mvt") == str(data_folder)


def test_macos_prefers_existing_xdg_folders(macos, xdg):
    config_folder, data_folder = xdg
    for folder in (macos, config_folder, data_folder):
        folder.mkdir(parents=True)

    assert user_config_dir("mvt") == str(config_folder)
    assert user_data_dir("mvt") == str(data_folder)


def test_linux_default_folders(linux):
    assert user_config_dir("mvt") == str(linux / ".config" / "mvt")
    assert user_data_dir("mvt") == str(linux / ".local" / "share" / "mvt")


def test_linux_never_uses_the_macos_folder(linux, xdg):
    config_folder, data_folder = xdg
    (linux / "Library" / "Application Support" / "mvt").mkdir(parents=True)

    assert user_config_dir("mvt") == str(config_folder)
    assert user_data_dir("mvt") == str(data_folder)
