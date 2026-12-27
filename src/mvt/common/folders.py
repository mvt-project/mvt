# Mobile Verification Toolkit (MVT)
# Copyright (c) 2021-2026 The MVT Authors.
# Use of this software is governed by the MVT License 1.1 that can be found at
#   https://license.mvt.re/1.1/

import os
import sys

import platformdirs


def _existing_macos_folder(folder: str, app_name: str) -> str:
    """
    Keep using the folder of earlier MVT versions on macOS if there is one.

    MVT used to locate its folders with appdirs, which ignores XDG_CONFIG_HOME
    and XDG_DATA_HOME on macOS, while platformdirs follows them. Without this,
    MVT would stop finding the settings and indicators stored before.
    """
    if sys.platform != "darwin" or os.path.isdir(folder):
        return folder

    old_folder = os.path.join(
        os.path.expanduser("~/Library/Application Support"), app_name
    )
    return old_folder if os.path.isdir(old_folder) else folder


def user_config_dir(app_name: str) -> str:
    """Return the folder where an application stores its configuration."""
    return _existing_macos_folder(platformdirs.user_config_dir(app_name), app_name)


def user_data_dir(app_name: str) -> str:
    """Return the folder where an application stores its data."""
    return _existing_macos_folder(platformdirs.user_data_dir(app_name), app_name)
