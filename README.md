# WoW Add-on Hub

Native desktop World of Warcraft add-on manager built with FastAPI and pywebview.

## Download & Install (Windows)

From the [GitHub Releases](../../releases) page, download either:
- **`WoWAddonHub-Setup-1.3.0.exe`** *(Recommended)* — Windows Setup Wizard that installs to `%LOCALAPPDATA%\Programs\WoW Add-on Hub`, creates Start Menu & Desktop shortcuts, and registers a standard Windows uninstaller.
- **`WoWAddonHub.exe`** — Standalone portable executable with no installation required.

Verify your download against `SHA256SUMS.txt` in PowerShell:

```powershell
Get-FileHash .\WoWAddonHub-Setup-1.3.0.exe -Algorithm SHA256
```

## Features

- **Auto-Detection & Multi-Flavor Support:** Detects Retail (`_retail_`), Classic (`_classic_`), and WoW Forever (`_forever_`) `Interface/AddOns` folders.
- **Multi-Source Open Add-on Directory:** Searches the community GitHub catalog (`addons.csv`), **WoWInterface** (7,400+ add-ons via `api.mmoui.com`), **Tukui / ElvUI** (`api.tukui.org`), and GitHub topics (`world-of-warcraft-addon`, `wow-addon`, `world-of-warcraft`) with local SQLite FTS5 indexing and TTL caching.
- **Pre-Download & Archive Security/Privacy Screening:**
  - Inspects GitHub repository metadata, trust signals, release download URLs, asset sizes, and repository file trees **before** downloading any `.zip` archive.
  - Inspects downloaded `.zip` archives in memory **before** extracting to `Interface/AddOns` (blocking zip-slip path traversal, zip bombs, executables/OS scripts, credential files, Discord webhook / raw IP URLs, obfuscated Lua payloads, and missing `.toc` manifests, while flagging privacy-sensitive APIs for review).
- **Pre-Install Preview Gallery:** View repository screenshots/GIFs, release notes, `.toc` manifests, and metadata in a gallery modal before installing.
- **Manual Add-on Management:** Install directly from any GitHub URL/`owner/repo`, import and screen local `.zip` archives before extraction, or link existing local add-on folders to a GitHub repository for update tracking.
- **Safe Add-on Removal:** Remove individual add-on folders or all sibling folders belonging to the same repository, with confirmation prompts and `Blizzard_*` / path-traversal protection.
- **Built-in App Self-Updater:** Checks GitHub Releases on launch (`GET /api/app-update`), verifies downloaded updates against `SHA256SUMS.txt`, and updates installed or portable builds cleanly.
- **Standalone Windows Executable & Installer:** Packaged with a custom blue Warcraft-style "W" emblem icon (`assets/icon.ico` / `assets/icon.png`).

## Building Locally

```powershell
pip install -r requirements.txt
python build_exe.py
```

This outputs:
- `dist/WoWAddonHub.exe` (portable binary)
- `dist/WoWAddonHub-Setup-1.3.0.exe` (Windows installer — uses Inno Setup 6 if installed, otherwise builds the native Setup Wizard)
- `dist/SHA256SUMS.txt`

To publish a public GitHub Release automatically:

```powershell
git tag v1.3.0
git push origin v1.3.0
```

## Running Tests

```powershell
pytest -v tests/test_app.py
```
