"""Self-update support via GitHub Releases with SHA-256 verification."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple

from src.screener import is_trusted_download_url
from src.version import APP_REPO, APP_VERSION

MAX_APP_BINARY_BYTES = 200 * 1024 * 1024  # 200 MB
SEMVER_RE = re.compile(r"(\d+)")


def parse_version_tuple(version_str: str) -> Tuple[int, ...]:
    parts = [int(p) for p in SEMVER_RE.findall(version_str or "")]
    return tuple(parts) if parts else (0,)


def is_newer_version(latest: str, current: str) -> bool:
    a = list(parse_version_tuple(latest))
    b = list(parse_version_tuple(current))
    max_len = max(len(a), len(b))
    a.extend([0] * (max_len - len(a)))
    b.extend([0] * (max_len - len(b)))
    return tuple(a) > tuple(b)


def parse_sha256sums(text: str) -> Dict[str, str]:
    checksums: Dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            filename = parts[-1].lstrip("*").strip()
            checksums[filename] = parts[0].lower()
    return checksums


def detect_install_mode(exe_path: Optional[Path] = None, frozen: Optional[bool] = None) -> str:
    is_frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    if not is_frozen:
        return "source"
    current = (exe_path or Path(sys.executable)).resolve()
    if (current.parent / "Uninstall.exe").is_file() or (current.parent / "unins000.exe").is_file():
        return "installer"
    return "portable"


def is_inno_setup_installer(exe_path: Path) -> bool:
    try:
        data = exe_path.read_bytes()
    except OSError:
        return False
    return b"Inno Setup" in data


class AppSelfUpdater:
    """Checks and applies application updates from GitHub Releases."""

    def __init__(
        self,
        repo: str = APP_REPO,
        current_version: str = APP_VERSION,
        token: Optional[str] = None,
        http_get_bytes: Optional[Callable[[str], bytes]] = None,
        web_redirect_resolver: Optional[Callable[[str], str]] = None,
    ):
        self.repo = repo
        self.current_version = current_version
        self.headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "WoW-Addon-Hub/1.0",
        }
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self._http_get_bytes = http_get_bytes or self._default_get_bytes
        self._web_redirect_resolver = web_redirect_resolver or self._default_resolve_redirect

    def _default_get_bytes(self, url: str) -> bytes:
        req = urllib.request.Request(url, headers=self.headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read(MAX_APP_BINARY_BYTES + 1)

    def _default_resolve_redirect(self, url: str) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": self.headers["User-Agent"]})
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.geturl()

    def _check_via_web_fallback(self, install_mode: str) -> Optional[Dict]:
        latest_web_url = f"https://github.com/{self.repo}/releases/latest"
        final_url = self._web_redirect_resolver(latest_web_url)
        match = re.search(r"/releases/tag/([^/?#]+)", final_url or "")
        if not match:
            return None
        latest_tag = match.group(1).strip()
        clean_ver = latest_tag.lstrip("vV")

        checksum_url = f"https://github.com/{self.repo}/releases/download/{latest_tag}/SHA256SUMS.txt"
        sums_ok = False
        exe_names = []
        try:
            sums_text = self._http_get_bytes(checksum_url).decode("utf-8", errors="replace")
            checksums = parse_sha256sums(sums_text)
            exe_names = [name for name in checksums.keys() if name.lower().endswith(".exe")]
            sums_ok = bool(checksums)
        except Exception:
            sums_ok = False

        if not exe_names:
            exe_names = [f"WoWAddonHub-Setup-{clean_ver}.exe", "WoWAddonHub.exe"]

        assets = [
            {
                "name": name,
                "size": 0,
                "browser_download_url": f"https://github.com/{self.repo}/releases/download/{latest_tag}/{name}",
            }
            for name in exe_names
        ]
        chosen = self._select_release_asset(assets, install_mode)
        update_available = bool(chosen) and is_newer_version(latest_tag, self.current_version)

        return {
            "checked": True,
            "fallback": "web",
            "current_version": self.current_version,
            "latest_version": clean_ver,
            "latest_tag": latest_tag,
            "update_available": update_available,
            "mode": install_mode,
            "release_url": f"https://github.com/{self.repo}/releases/tag/{latest_tag}",
            "asset_name": chosen["name"] if chosen else None,
            "asset_size": 0,
            "download_url": chosen["browser_download_url"] if chosen else None,
            "checksum_url": checksum_url if sums_ok else None,
        }

    def _select_release_asset(self, assets: list, mode: str) -> Optional[Dict]:
        exes = [a for a in assets if a.get("name", "").lower().endswith(".exe")]
        if mode == "installer":
            for asset in exes:
                if "setup" in asset["name"].lower():
                    return asset
        for asset in exes:
            if "setup" not in asset["name"].lower():
                return asset
        return exes[0] if exes else None

    def check_for_update(self, mode: Optional[str] = None) -> Dict:
        install_mode = mode or detect_install_mode()
        url = f"https://api.github.com/repos/{self.repo}/releases/latest"
        try:
            release = json.loads(self._http_get_bytes(url).decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                fallback = self._check_via_web_fallback(install_mode)
                if fallback is not None:
                    return fallback
            except Exception:
                pass
            return {
                "checked": False,
                "current_version": self.current_version,
                "latest_version": self.current_version,
                "update_available": False,
                "mode": install_mode,
                "error": f"HTTP {err.code}: {err.reason}",
            }
        except Exception as exc:
            try:
                fallback = self._check_via_web_fallback(install_mode)
                if fallback is not None:
                    return fallback
            except Exception:
                pass
            return {
                "checked": False,
                "current_version": self.current_version,
                "latest_version": self.current_version,
                "update_available": False,
                "mode": install_mode,
                "error": str(exc),
            }

        latest_tag = release.get("tag_name") or release.get("name") or "0.0.0"
        assets = release.get("assets", [])
        chosen = self._select_release_asset(assets, install_mode)
        checksum_asset = next((a for a in assets if a.get("name") == "SHA256SUMS.txt"), None)
        update_available = bool(chosen) and is_newer_version(latest_tag, self.current_version)

        return {
            "checked": True,
            "current_version": self.current_version,
            "latest_version": latest_tag.lstrip("vV"),
            "latest_tag": latest_tag,
            "update_available": update_available,
            "mode": install_mode,
            "release_url": release.get("html_url") or f"https://github.com/{self.repo}/releases",
            "asset_name": chosen["name"] if chosen else None,
            "asset_size": chosen.get("size", 0) if chosen else 0,
            "download_url": chosen["browser_download_url"] if chosen else None,
            "checksum_url": checksum_asset["browser_download_url"] if checksum_asset else None,
        }

    def download_and_verify(self, info: Dict, dest_dir: Optional[Path] = None) -> Path:
        download_url = info.get("download_url") or ""
        asset_name = info.get("asset_name") or "WoWAddonHubUpdate.exe"
        if not is_trusted_download_url(download_url):
            raise ValueError(f"Untrusted release download URL: {download_url}")
        if int(info.get("asset_size") or 0) > MAX_APP_BINARY_BYTES:
            raise ValueError("Release asset exceeds maximum size limit.")

        binary_bytes = self._http_get_bytes(download_url)
        if len(binary_bytes) > MAX_APP_BINARY_BYTES:
            raise ValueError("Downloaded release asset exceeds maximum size limit.")

        checksum_url = info.get("checksum_url")
        if checksum_url:
            if not is_trusted_download_url(checksum_url):
                raise ValueError(f"Untrusted checksum URL: {checksum_url}")
            sums_text = self._http_get_bytes(checksum_url).decode("utf-8", errors="replace")
            checksums = parse_sha256sums(sums_text)
            expected = checksums.get(asset_name)
            if not expected:
                raise ValueError(f"Missing SHA-256 entry for {asset_name} in SHA256SUMS.txt")
            actual = hashlib.sha256(binary_bytes).hexdigest().lower()
            if actual != expected:
                raise ValueError(f"SHA-256 verification failed for {asset_name}: expected {expected}, got {actual}")

        target_dir = dest_dir or Path(tempfile.gettempdir())
        target_dir.mkdir(parents=True, exist_ok=True)
        out_path = target_dir / f"wowhub_update_{asset_name}"
        out_path.write_bytes(binary_bytes)
        return out_path

    def launch_update(self, downloaded_path: Path, mode: str, current_exe: Optional[Path] = None) -> None:
        if sys.platform != "win32":
            return
        exe_path = (current_exe or Path(sys.executable)).resolve()
        creation_flags = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
        if mode == "installer":
            if is_inno_setup_installer(downloaded_path):
                cmd = [
                    str(downloaded_path),
                    "/VERYSILENT",
                    "/SUPPRESSMSGBOXES",
                    "/NORESTART",
                    "/CLOSEAPPLICATIONS",
                    f"/DIR={exe_path.parent}",
                ]
            else:
                cmd = [
                    str(downloaded_path),
                    "--silent",
                    "--install-dir",
                    str(exe_path.parent),
                    "--launch",
                ]
            subprocess.Popen(
                cmd,
                cwd=str(downloaded_path.parent),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                creationflags=creation_flags,
            )
        elif mode == "portable":
            bat_fd, bat_path = tempfile.mkstemp(suffix=".bat", prefix="wowhub_selfupd_")
            with os.fdopen(bat_fd, "w", encoding="utf-8") as fh:
                fh.write(
                    "@echo off\r\n"
                    "for /L %%i in (1,1,20) do (\r\n"
                    "  ping 127.0.0.1 -n 2 >nul\r\n"
                    f'  move /y "{downloaded_path}" "{exe_path}" >nul 2>&1\r\n'
                    f'  if not exist "{downloaded_path}" goto relaunch\r\n'
                    ")\r\n"
                    ":relaunch\r\n"
                    f'start "" "{exe_path}"\r\n'
                    'del /f /q "%~f0" >nul 2>&1\r\n'
                )
            subprocess.Popen(
                ["cmd.exe", "/c", bat_path],
                cwd=str(exe_path.parent),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                creationflags=creation_flags,
            )
