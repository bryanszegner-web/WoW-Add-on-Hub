"""Shared version and release repository metadata for WoW Add-on Hub."""

import os

APP_NAME = "WoW Add-on Hub"
APP_VERSION = "1.3.2"
APP_REPO = os.getenv("WOW_HUB_RELEASE_REPO", "bryanszegner-web/WoW-Add-on-Hub")
