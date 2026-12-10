# WoW Add-on Hub

Native desktop World of Warcraft add-on manager built with FastAPI and pywebview.

## Features

- **Auto-Detection & Multi-Flavor Support:** Detects Retail (`_retail_`), Classic (`_classic_`), and Classic Era (`_classic_era_`) `Interface/AddOns` folders.
- **Pre-Download & Archive Security/Privacy Screening:**
  - Inspects GitHub repository metadata, trust signals, release download URLs, asset sizes, and repository file trees **before** downloading any `.zip` archive.
  - Inspects downloaded `.zip` archives in memory **before** extracting to `Interface/AddOns` (blocking zip-slip path traversal, zip bombs, executables/OS scripts, credential files, un-sandboxed OS calls, raw IP/webhook exfiltration URLs, and obfuscated Lua payloads, while flagging privacy-sensitive APIs for review).
- **Safe Add-on Removal:** Remove individual add-on folders or all sibling folders belonging to the same repository, with confirmation prompts and `Blizzard_*` / path-traversal protection.
- **Standalone Windows Executable:** Packageable into a single-file Windows app (`WoWAddonHub.exe`) with a custom blue Warcraft-style "W" emblem icon (`assets/icon.ico` / `assets/icon.png`).

## Building the Windows Executable

```powershell
pip install -r requirements.txt
python build_exe.py
```

The standalone executable is output to `dist/WoWAddonHub.exe`. Pushing a `v*` tag (or running the **Build Windows Executable** workflow manually) also builds `WoWAddonHub.exe` via GitHub Actions.

## Running Tests

```powershell
pytest -v tests/test_app.py
```
