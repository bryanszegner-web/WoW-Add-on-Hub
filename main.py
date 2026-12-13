import base64
import concurrent.futures
import csv
import ctypes
import hashlib
import inspect
import io
import json
import os
import platform
import re
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from abc import ABC, abstractmethod
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import uvicorn
import webview
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

from src.app_updater import AppSelfUpdater
from src.github_client import GitHubAPIClient, GitHubRateLimitError
from src.preview import AddonPreviewService, normalize_repo_input
from src.providers import TukuiProvider, WoWInterfaceProvider
from src.screener import AddonSecurityScreener, ScreeningReport, validate_repo_slug
from src.version import APP_REPO, APP_VERSION


def get_resource_path(relative_path: str) -> Path:
    base_dir = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base_dir / relative_path


ICON_PNG_PATH = get_resource_path("assets/icon.png")
ICON_ICO_PATH = get_resource_path("assets/icon.ico")


def get_app_data_dir() -> Path:
    system = platform.system()
    if system == "Windows":
        base = Path(os.getenv("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif system == "Darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.getenv("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    app_dir = base / "WoWAddonHub"
    app_dir.mkdir(parents=True, exist_ok=True)
    return app_dir


APP_DATA_DIR = get_app_data_dir()
DB_PATH = str(APP_DATA_DIR / "wow_hub_registry.db")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
COMMUNITY_CATALOG_CSV = "https://raw.githubusercontent.com/layday/github-wow-addon-catalogue/main/addons.csv"

WOW_COLOR_CODE_RE = re.compile(r"\|c[0-9a-fA-F]{8}|\|r")

FLAVOR_DIRS = {
    "retail": "_retail_",
    "classic": "_classic_",
    "forever": "_forever_",
}

FLAVOR_SUFFIXES = {
    "retail": ["_Mainline.toc", "_Standard.toc", ".toc"],
    "classic": ["_Classic.toc", "_Cata.toc", "_Mists.toc", ".toc"],
    "forever": ["_Forever.toc", "_Vanilla.toc", "_Classic.toc", ".toc"],
}

FLAVOR_ASSET_EXCLUDES = {
    "retail": ("classic", "cata", "vanilla", "wrath", "bcc", "tbc", "mists", "forever"),
    "classic": ("retail", "mainline", "vanilla", "forever"),
    "forever": ("retail", "mainline", "cata", "wrath", "mists"),
}

FLAVOR_CATALOG_TAGS = {
    "retail": {"mainline"},
    "classic": {"classic", "cata", "mists", "wrath", "bcc", "titan"},
    "forever": {"forever"},
}

FLAVOR_LABELS = {
    "retail": "Retail",
    "classic": "Classic",
    "forever": "WoW Forever",
}


def detect_wow_installations() -> Dict[str, str]:
    candidate_roots: List[Path] = []
    system = platform.system()

    if system == "Windows":
        try:
            import winreg
            reg_paths = [
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\World of Warcraft",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\World of Warcraft",
            ]
            for reg_path in reg_paths:
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
                        install_loc, _ = winreg.QueryValueEx(key, "InstallLocation")
                        if install_loc:
                            candidate_roots.append(Path(install_loc))
                except OSError:
                    continue
        except ImportError:
            pass

        bnet_config = Path(os.getenv("APPDATA", "")) / "Battle.net" / "Battle.net.config"
        try:
            if bnet_config.is_file():
                cfg = json.loads(bnet_config.read_text(encoding="utf-8", errors="ignore"))
                default_install = cfg.get("Client", {}).get("Install", {}).get("DefaultInstallPath")
                if default_install:
                    candidate_roots.append(Path(default_install) / "World of Warcraft")
        except Exception:
            pass

        for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = Path(f"{letter}:/")
            try:
                if drive.exists():
                    candidate_roots.extend([
                        drive / "Program Files (x86)" / "World of Warcraft",
                        drive / "Program Files" / "World of Warcraft",
                        drive / "Games" / "World of Warcraft",
                        drive / "World of Warcraft",
                    ])
            except OSError:
                continue
    elif system == "Darwin":
        candidate_roots.extend([
            Path("/Applications/World of Warcraft"),
            Path.home() / "Applications" / "World of Warcraft",
            Path("/Users/Shared/Battle.net/World of Warcraft"),
        ])

    detected: Dict[str, str] = {}
    for root in candidate_roots:
        try:
            if not root.is_dir():
                continue
            base_wow = root.parent if root.name in FLAVOR_DIRS.values() else root
            for flavor_key, folder_name in FLAVOR_DIRS.items():
                if flavor_key in detected:
                    continue
                addons_dir = base_wow / folder_name / "Interface" / "AddOns"
                if addons_dir.is_dir():
                    detected[flavor_key] = str(addons_dir)
        except OSError:
            continue

    return detected


def clean_wow_string(text: str) -> str:
    return WOW_COLOR_CODE_RE.sub("", text).strip()


def normalize_version(version_str: str) -> str:
    return version_str.strip().lstrip("vV")


def resolve_toc_file(addon_dir: Path, flavor: str = "retail") -> Optional[Path]:
    folder_name = addon_dir.name
    for suffix in FLAVOR_SUFFIXES.get(flavor, [".toc"]):
        candidate = addon_dir / f"{folder_name}{suffix}"
        if candidate.is_file():
            return candidate
    return None


def parse_toc_file(toc_path: Path) -> Dict[str, str]:
    metadata: Dict[str, str] = {}
    try:
        content = toc_path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        content = toc_path.read_text(encoding="latin-1")

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if line.startswith("## ") and ":" in line:
            key, value = line[3:].split(":", 1)
            metadata[key.strip()] = value.strip()
    return metadata


def scan_addons_folder(addons_path: str, flavor: str = "retail") -> List[Dict]:
    root = Path(addons_path)
    if not root.is_dir():
        return []

    installed = []
    for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_dir() or entry.name.startswith("Blizzard_"):
            continue
        toc_file = resolve_toc_file(entry, flavor=flavor)
        if not toc_file:
            continue

        tags = parse_toc_file(toc_file)
        installed.append({
            "folder_name": entry.name,
            "title": clean_wow_string(tags.get("Title", entry.name)),
            "version": tags.get("Version", "Unknown"),
            "author": tags.get("Author", "Unknown"),
        })
    return installed


@dataclass
class AddonListing:
    provider: str
    provider_id: str
    name: str
    author: str
    summary: str
    stars: int
    install_target: str
    flavors: List[str] = field(default_factory=list)


class AddonSearchProvider(ABC):
    @property
    @abstractmethod
    def provider_name(self) -> str:
        pass

    @abstractmethod
    def search(self, query: str, flavor: str = "retail", limit: int = 15, strict: bool = True) -> List[AddonListing]:
        pass


class LocalCatalogProvider(AddonSearchProvider):
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    @property
    def provider_name(self) -> str:
        return "catalog"

    def sync_from_csv_url(self, csv_url: str) -> int:
        req = urllib.request.Request(csv_url, headers={"User-Agent": "WoW-Addon-Hub/1.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw_text = resp.read().decode("utf-8", errors="replace")

        reader = csv.DictReader(io.StringIO(raw_text))
        rows = []
        for row in reader:
            repo = (row.get("full_name") or row.get("repo") or row.get("slug") or row.get("url") or "").strip()
            if "github.com/" in repo:
                repo = repo.split("github.com/")[-1].strip("/")
            if "/" not in repo:
                continue
            author, name = repo.split("/", 1)
            flavors_str = ",".join(
                sorted({f.strip().lower() for f in (row.get("flavors") or "").split(",") if f.strip()})
            )
            rows.append((repo, name, author, row.get("description") or "Community catalog add-on", flavors_str))

        if rows:
            with self.conn:
                self.conn.execute("DELETE FROM addons_fts")
                self.conn.executemany(
                    "INSERT INTO addons_fts (provider_id, name, author, summary, flavors) VALUES (?, ?, ?, ?, ?)",
                    rows,
                )
        return len(rows)

    def search(self, query: str, flavor: str = "retail", limit: int = 15, strict: bool = True) -> List[AddonListing]:
        tokens = re.findall(r"[A-Za-z0-9_]+", query)
        if not tokens:
            return []
        fts_query = " ".join(f'"{tok}"*' for tok in tokens)
        allowed_tags = FLAVOR_CATALOG_TAGS.get(flavor) if strict else None
        fetch_limit = max(limit * 15, 250) if allowed_tags else limit
        cursor = self.conn.execute(
            "SELECT provider_id, name, author, summary, flavors FROM addons_fts WHERE addons_fts MATCH ? LIMIT ?",
            (fts_query, fetch_limit),
        )
        results: List[AddonListing] = []
        for r in cursor.fetchall():
            row_flavors = [f.strip().lower() for f in (r[4] or "").split(",") if f.strip()]
            if allowed_tags and not (set(row_flavors) & allowed_tags):
                continue
            results.append(
                AddonListing(
                    provider=self.provider_name,
                    provider_id=r[0],
                    name=r[1],
                    author=r[2],
                    summary=r[3],
                    stars=0,
                    install_target=r[0],
                    flavors=row_flavors,
                )
            )
            if len(results) >= limit:
                break
        return results


class GitHubSearchProvider(AddonSearchProvider):
    def __init__(self, token: Optional[str] = None, http_get_json=None):
        self.headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "WoW-Addon-Hub/1.0",
        }
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self._http_get_json = http_get_json

    @property
    def provider_name(self) -> str:
        return "github"

    @staticmethod
    def _infer_github_flavors(item: Dict) -> List[str]:
        topics = [t.lower() for t in (item.get("topics") or [])]
        text = f"{item.get('full_name', '')} {item.get('description') or ''} {' '.join(topics)}".lower()
        detected = []
        if any(k in text for k in ("retail", "mainline", "war-within", "dragonflight", "midnight")):
            detected.append("mainline")
        if any(k in text for k in ("classic", "vanilla", "tbc", "bcc", "wotlk", "wrath", "cata", "mists")):
            detected.append("classic")
        if "forever" in text:
            detected.append("forever")
        return detected

    def search(self, query: str, flavor: str = "retail", limit: int = 15, strict: bool = True) -> List[AddonListing]:
        topic_filters = ["topic:world-of-warcraft-addon", "topic:wow-addon", "topic:world-of-warcraft"]
        results: List[AddonListing] = []
        seen_ids = set()

        for topic_expr in topic_filters:
            q_str = f"{query} {topic_expr}"
            if strict and flavor == "forever":
                q_str = f"{query} forever {topic_expr}"
            params = urllib.parse.urlencode({
                "q": q_str,
                "sort": "stars",
                "order": "desc",
                "per_page": min(25, max(limit * 2, limit)) if strict else limit,
            })
            url = f"https://api.github.com/search/repositories?{params}"
            if self._http_get_json is not None:
                data = self._http_get_json(url)
            else:
                req = urllib.request.Request(url, headers=self.headers)
                with urllib.request.urlopen(req, timeout=15) as resp:
                    data = json.loads(resp.read().decode("utf-8"))

            for item in data.get("items", []):
                full_name = item["full_name"]
                if full_name.lower() in seen_ids:
                    continue
                inferred = self._infer_github_flavors(item)
                if strict and inferred:
                    if flavor == "retail" and "mainline" not in inferred:
                        continue
                    if flavor == "classic" and "classic" not in inferred:
                        continue
                    if flavor == "forever" and "forever" not in inferred:
                        continue
                elif strict and flavor == "forever":
                    continue

                seen_ids.add(full_name.lower())
                results.append(
                    AddonListing(
                        provider=self.provider_name,
                        provider_id=full_name,
                        name=item["name"],
                        author=item["owner"]["login"],
                        summary=item.get("description") or "GitHub WoW Add-on",
                        stars=item.get("stargazers_count", 0),
                        install_target=full_name,
                        flavors=inferred,
                    )
                )
                if len(results) >= limit:
                    return results
        return results


class AddonDirectoryEngine:
    def __init__(self):
        self.providers: List[AddonSearchProvider] = []
        self.last_warning: Optional[str] = None

    def register_provider(self, provider: AddonSearchProvider) -> None:
        self.providers.append(provider)

    def search_all(
        self,
        query: str,
        flavor: str = "retail",
        limit_per_provider: int = 10,
        strict: bool = True,
    ) -> List[AddonListing]:
        results: List[AddonListing] = []
        seen = set()
        self.last_warning = None
        for provider in self.providers:
            try:
                for raw_hit in provider.search(query=query, flavor=flavor, limit=limit_per_provider, strict=strict):
                    hit = AddonListing(**raw_hit) if isinstance(raw_hit, dict) else raw_hit
                    key = hit.install_target.lower()
                    if key not in seen:
                        seen.add(key)
                        results.append(hit)
            except GitHubRateLimitError as exc:
                self.last_warning = str(exc)
            except Exception as exc:
                print(f"[Directory Warning] {provider.provider_name}: {exc}")
        return results


class SecurityScreeningError(Exception):
    def __init__(self, report: ScreeningReport):
        self.report = report
        super().__init__(report.summary)


class ScreeningConfirmationRequired(Exception):
    def __init__(self, report: ScreeningReport):
        self.report = report
        super().__init__(report.summary)


class GitHubAddonUpdater:
    def __init__(
        self,
        conn: sqlite3.Connection,
        token: Optional[str] = None,
        http_get_json=None,
        wowi_provider: Optional[WoWInterfaceProvider] = None,
        tukui_provider: Optional[TukuiProvider] = None,
    ):
        self.conn = conn
        self.headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "WoW-Addon-Hub/1.0",
        }
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self._custom_get_json = http_get_json
        self.wowi_provider = wowi_provider
        self.tukui_provider = tukui_provider
        self.screener = AddonSecurityScreener(headers=self.headers, http_get_json=self._get_json)

    def _get_json(self, url: str) -> Dict:
        if self._custom_get_json is not None:
            return self._custom_get_json(url)
        req = urllib.request.Request(url, headers=self.headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _select_asset(self, assets: List[Dict], flavor: str) -> Optional[Dict]:
        zips = [
            a for a in assets
            if a.get("name", "").lower().endswith(".zip")
            and "nolib" not in a.get("name", "").lower()
        ]
        if not zips:
            return None
        excludes = FLAVOR_ASSET_EXCLUDES.get(flavor, ())
        for asset in zips:
            if not any(tag in asset["name"].lower() for tag in excludes):
                return asset
        return zips[0]

    def get_latest_release(self, repo: str, flavor: str = "retail") -> Dict:
        repo = normalize_repo_input(repo)
        if repo.startswith("wowi:"):
            if not self.wowi_provider:
                raise ValueError("WoWInterface provider is not configured.")
            addon_id = repo.split(":", 1)[1]
            details = self.wowi_provider.get_file_details(addon_id)
            return {
                "repo": repo,
                "provider": "wowi",
                "version": details["version"],
                "asset_name": details["file_name"],
                "asset_size": 0,
                "download_url": details["download_url"],
                "checksum": details.get("checksum") or "",
                "details": details,
            }
        if repo.startswith("tukui:"):
            if not self.tukui_provider:
                raise ValueError("Tukui provider is not configured.")
            slug = repo.split(":", 1)[1]
            details = self.tukui_provider.get_addon_details(slug)
            return {
                "repo": repo,
                "provider": "tukui",
                "version": details["version"],
                "asset_name": f"{slug}-{details['version']}.zip",
                "asset_size": 0,
                "download_url": details["download_url"],
                "details": details,
            }

        url = f"https://api.github.com/repos/{repo}/releases/latest"
        release = self._get_json(url)
        asset = self._select_asset(release.get("assets", []), flavor)
        if not asset:
            raise ValueError(f"No packaged .zip release asset found for {repo}")
        return {
            "repo": repo,
            "provider": "github",
            "version": release.get("tag_name", "0.0.0"),
            "asset_name": asset["name"],
            "asset_size": asset.get("size", 0),
            "download_url": asset["browser_download_url"],
        }

    def screen_repo(self, repo: str, flavor: str = "retail") -> ScreeningReport:
        release = self.get_latest_release(repo, flavor=flavor)
        provider = release.get("provider", "github")
        if provider == "wowi":
            return self.screener.screen_wowi_addon(release["repo"], release["details"])
        if provider == "tukui":
            return self.screener.screen_tukui_addon(release["repo"], release["details"])
        report = self.screener.screen_github_repo(release["repo"], release_info=release)
        report.trust_signals["latest_version"] = release["version"]
        return report

    def check_all_updates(self, addons_path: str, flavor: str = "retail") -> List[Dict]:
        cursor = self.conn.execute(
            "SELECT DISTINCT repo, installed_version FROM installed_registry WHERE addons_path = ?",
            (addons_path,),
        )
        tracked_repos = cursor.fetchall()
        if not tracked_repos:
            return []

        updates_available: List[Dict] = []

        def check_single(repo_row):
            repo, installed_ver = repo_row
            try:
                latest = self.get_latest_release(repo, flavor=flavor)
                if normalize_version(latest["version"]) != normalize_version(installed_ver or ""):
                    return {
                        "repo": repo,
                        "installed_version": installed_ver,
                        "latest_version": latest["version"],
                        "asset_name": latest["asset_name"],
                    }
            except Exception:
                return None
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for result in pool.map(check_single, tracked_repos):
                if result:
                    updates_available.append(result)

        return updates_available

    def install_zip_bytes(
        self,
        zip_bytes: bytes,
        addons_path: str,
        screen_repo_id: str,
        repo: Optional[str] = None,
        version: str = "Manual",
        force: bool = False,
    ) -> Dict:
        target_root = Path(addons_path)
        if not target_root.is_dir():
            raise FileNotFoundError(f"WoW AddOns directory does not exist: {addons_path}")

        archive_report = self.screener.screen_zip_bytes(screen_repo_id, zip_bytes)
        if archive_report.verdict == "BLOCKED":
            raise SecurityScreeningError(archive_report)
        if archive_report.requires_confirmation and not force:
            raise ScreeningConfirmationRequired(archive_report)

        resolved_root = target_root.resolve()
        installed_folders: List[str] = []
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                zf.extractall(tmp_path)

            extracted_dirs = [
                d for d in tmp_path.iterdir()
                if d.is_dir() and not d.name.startswith("Blizzard_") and d.name != "__MACOSX"
            ]
            # Unwrap GitHub branch zip wrapper (e.g. MyAddon-main/MyAddon/MyAddon.toc) if wrapper has no .toc
            if len(extracted_dirs) == 1:
                only_dir = extracted_dirs[0]
                has_root_toc = any(only_dir.glob("*.toc"))
                sub_addon_dirs = [
                    d for d in only_dir.iterdir()
                    if d.is_dir() and not d.name.startswith("Blizzard_") and any(d.glob("*.toc"))
                ]
                if not has_root_toc and sub_addon_dirs:
                    extracted_dirs = sub_addon_dirs

            if not extracted_dirs:
                raise ValueError("Zip archive contained no top-level add-on folders.")

            for src_dir in extracted_dirs:
                dest_dir = (target_root / src_dir.name).resolve()
                if dest_dir.parent != resolved_root:
                    raise ValueError(f"Unsafe extraction destination rejected: {src_dir.name}")
                if dest_dir.exists():
                    shutil.rmtree(dest_dir)
                shutil.move(str(src_dir), str(dest_dir))
                installed_folders.append(src_dir.name)

        if repo:
            with self.conn:
                for folder in installed_folders:
                    self.conn.execute(
                        """
                        INSERT INTO installed_registry (addons_path, folder_name, repo, installed_version)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(addons_path, folder_name) DO UPDATE SET
                            repo=excluded.repo,
                            installed_version=excluded.installed_version
                        """,
                        (addons_path, folder, repo, version),
                    )

        return {
            "repo": repo or screen_repo_id,
            "version": version,
            "installed_folders": installed_folders,
            "screening": archive_report.to_dict(),
        }

    def link_installed_folder(
        self,
        folder_name: str,
        addons_path: str,
        repo: str,
        flavor: str = "retail",
    ) -> Dict:
        if (
            not folder_name
            or folder_name in {".", ".."}
            or "/" in folder_name
            or "\\" in folder_name
            or "\x00" in folder_name
            or folder_name.startswith("Blizzard_")
        ):
            raise ValueError("Invalid add-on folder name.")

        addons_root = Path(addons_path)
        if not addons_root.is_dir():
            raise FileNotFoundError("AddOns directory not found.")
        target = (addons_root / folder_name).resolve()
        if target.parent != addons_root.resolve() or not target.is_dir():
            raise FileNotFoundError("Add-on folder not found.")

        cleaned_repo = repo.strip()
        if not cleaned_repo:
            with self.conn:
                self.conn.execute(
                    "DELETE FROM installed_registry WHERE addons_path = ? AND folder_name = ?",
                    (addons_path, folder_name),
                )
            return {"folder_name": folder_name, "repo": None, "installed_version": None}

        normalized_repo = normalize_repo_input(cleaned_repo)
        toc = resolve_toc_file(target, flavor=flavor)
        version = parse_toc_file(toc).get("Version", "Unknown") if toc else "Unknown"
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO installed_registry (addons_path, folder_name, repo, installed_version)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(addons_path, folder_name) DO UPDATE SET
                    repo=excluded.repo,
                    installed_version=excluded.installed_version
                """,
                (addons_path, folder_name, normalized_repo, version),
            )
        return {"folder_name": folder_name, "repo": normalized_repo, "installed_version": version}

    def install_repo(self, repo: str, addons_path: str, flavor: str = "retail", force: bool = False) -> Dict:
        repo = normalize_repo_input(repo)
        target_root = Path(addons_path)
        if not target_root.is_dir():
            raise FileNotFoundError(f"WoW AddOns directory does not exist: {addons_path}")

        release = self.get_latest_release(repo, flavor=flavor)
        provider = release.get("provider", "github")

        # Stage 1: Screen repository & release metadata BEFORE downloading archive bytes
        if provider == "wowi":
            pre_report = self.screener.screen_wowi_addon(repo, release["details"])
        elif provider == "tukui":
            pre_report = self.screener.screen_tukui_addon(repo, release["details"])
        else:
            pre_report = self.screener.screen_github_repo(repo, release_info=release)

        if pre_report.verdict == "BLOCKED":
            raise SecurityScreeningError(pre_report)
        if pre_report.requires_confirmation and not force:
            raise ScreeningConfirmationRequired(pre_report)

        req = urllib.request.Request(release["download_url"], headers={"User-Agent": self.headers["User-Agent"]})
        with urllib.request.urlopen(req, timeout=30) as resp:
            zip_bytes = resp.read(100 * 1024 * 1024 + 1)

        expected_md5 = release.get("checksum") or ""
        if provider == "wowi" and expected_md5:
            actual_md5 = hashlib.md5(zip_bytes).hexdigest().lower()
            if actual_md5 != expected_md5:
                raise ValueError(f"WoWInterface MD5 checksum mismatch for {repo}")

        return self.install_zip_bytes(
            zip_bytes=zip_bytes,
            addons_path=addons_path,
            screen_repo_id=repo,
            repo=repo,
            version=release["version"],
            force=force,
        )


db_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
with db_conn:
    fts_cols = [r[1] for r in db_conn.execute("PRAGMA table_info(addons_fts)").fetchall()]
    if fts_cols and "flavors" not in fts_cols:
        db_conn.execute("DROP TABLE addons_fts")
    db_conn.execute("""
        CREATE VIRTUAL TABLE IF NOT EXISTS addons_fts USING fts5(
            provider_id, name, author, summary, flavors
        )
    """)
    db_conn.execute("""
        CREATE TABLE IF NOT EXISTS installed_registry (
            addons_path TEXT NOT NULL,
            folder_name TEXT NOT NULL,
            repo TEXT NOT NULL,
            installed_version TEXT,
            PRIMARY KEY (addons_path, folder_name)
        )
    """)
    db_conn.execute("""
        CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    """)

saved_token_row = db_conn.execute("SELECT value FROM app_settings WHERE key = 'github_token'").fetchone()
active_token = (saved_token_row[0] if saved_token_row and saved_token_row[0] else GITHUB_TOKEN) or None

github_client = GitHubAPIClient(db_conn, token=active_token)
catalog_provider = LocalCatalogProvider(db_conn)
wowi_provider = WoWInterfaceProvider(
    db_conn,
    http_get_text=lambda u, ttl=1800: github_client.get_text(u, timeout=20, ttl_seconds=ttl, is_github_api=False),
)
tukui_provider = TukuiProvider(
    http_get_text=lambda u, ttl=1800: github_client.get_text(u, timeout=15, ttl_seconds=ttl, is_github_api=False),
)
directory_engine = AddonDirectoryEngine()
directory_engine.register_provider(catalog_provider)
directory_engine.register_provider(wowi_provider)
directory_engine.register_provider(tukui_provider)
directory_engine.register_provider(
    GitHubSearchProvider(
        token=active_token,
        http_get_json=lambda u: github_client.get_json(u, ttl_seconds=600),
    )
)
updater_service = GitHubAddonUpdater(
    db_conn,
    token=active_token,
    http_get_json=lambda u: github_client.get_json(u, ttl_seconds=900),
    wowi_provider=wowi_provider,
    tukui_provider=tukui_provider,
)
preview_service = AddonPreviewService(
    headers=github_client.get_headers(),
    http_get_json=lambda u: github_client.get_json(u, ttl_seconds=1800),
)
app_updater = AppSelfUpdater(repo=APP_REPO, current_version=APP_VERSION, token=active_token)
DETECTED_PATHS = detect_wow_installations()


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        catalog_provider.sync_from_csv_url(COMMUNITY_CATALOG_CSV)
    except Exception:
        pass
    try:
        wowi_provider.sync_catalog()
    except Exception:
        pass
    yield
    db_conn.close()


app = FastAPI(title="WoW Add-on Hub", version=APP_VERSION, lifespan=lifespan)


class ScreenRequest(BaseModel):
    repo: str
    flavor: str = "retail"


class InstallRequest(BaseModel):
    repo: str
    addons_path: str
    flavor: str = "retail"
    force: bool = False


class BatchUpdateRequest(BaseModel):
    addons_path: str
    flavor: str = "retail"


class LocalZipInstallRequest(BaseModel):
    filename: str
    content_base64: str
    addons_path: str
    flavor: str = "retail"
    repo: str = ""
    force: bool = False


class LinkRepoRequest(BaseModel):
    folder_name: str
    addons_path: str
    repo: str = ""
    flavor: str = "retail"


class SettingsRequest(BaseModel):
    github_token: Optional[str] = None


@app.get("/assets/icon.png")
def get_app_icon():
    if not ICON_PNG_PATH.is_file():
        raise HTTPException(status_code=404, detail="App icon not found.")
    return FileResponse(str(ICON_PNG_PATH), media_type="image/png")


@app.get("/api/settings")
def get_settings():
    return {
        "rate_limit": github_client.get_rate_limit_status(),
    }


@app.post("/api/settings")
def save_settings(payload: SettingsRequest):
    token_val = (payload.github_token or "").strip()
    with db_conn:
        if token_val:
            db_conn.execute(
                """
                INSERT INTO app_settings (key, value) VALUES ('github_token', ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value
                """,
                (token_val,),
            )
        else:
            db_conn.execute("DELETE FROM app_settings WHERE key = 'github_token'")

    github_client.set_token(token_val or None)
    app_updater.headers = github_client.get_headers()
    preview_service.headers = github_client.get_headers()
    if token_val:
        try:
            github_client.get_json("https://api.github.com/rate_limit", ttl_seconds=0)
        except Exception:
            pass
    return {
        "status": "saved",
        "rate_limit": github_client.get_rate_limit_status(),
    }


@app.post("/api/cache/clear")
def clear_api_cache():
    github_client.clear_cache()
    return {"status": "cleared"}


@app.get("/api/app-update")
def check_app_update():
    return app_updater.check_for_update()


@app.post("/api/app-update/apply")
def apply_app_update():
    info = app_updater.check_for_update()
    if not info.get("update_available"):
        raise HTTPException(status_code=400, detail="No newer application release is available.")
    if info.get("mode") == "source":
        return {
            "status": "manual",
            "message": "Running from Python source. Pull the latest changes or download the release manually.",
            "release_url": info.get("release_url"),
        }
    try:
        downloaded = app_updater.download_and_verify(info)
        app_updater.launch_update(downloaded, info["mode"])
        threading.Timer(0.6, os._exit, args=(0,)).start()
        return {
            "status": "updating",
            "latest_version": info.get("latest_version"),
            "asset_name": info.get("asset_name"),
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/detect-paths")
def get_detected_paths():
    return {"paths": DETECTED_PATHS}


@app.get("/api/installed")
def list_installed_addons(addons_path: str = Query(...), flavor: str = Query("retail")):
    scanned = scan_addons_folder(addons_path, flavor=flavor)
    cursor = db_conn.execute(
        "SELECT folder_name, repo, installed_version FROM installed_registry WHERE addons_path = ?",
        (addons_path,),
    )
    tracked = {row[0]: {"repo": row[1], "tracked_version": row[2]} for row in cursor.fetchall()}
    repo_counts: Dict[str, int] = {}
    for meta in tracked.values():
        repo_counts[meta["repo"]] = repo_counts.get(meta["repo"], 0) + 1
    for addon in scanned:
        meta = tracked.get(addon["folder_name"])
        addon["github_repo"] = meta["repo"] if meta else None
        addon["repo_folder_count"] = repo_counts.get(meta["repo"], 1) if meta else 0
    return {"addons_path": addons_path, "count": len(scanned), "addons": scanned}


@app.get("/api/check-updates")
def check_updates(addons_path: str = Query(...), flavor: str = Query("retail")):
    updates = updater_service.check_all_updates(addons_path=addons_path, flavor=flavor)
    return {"count": len(updates), "updates": updates}


@app.post("/api/update-all")
def update_all_addons(payload: BatchUpdateRequest):
    updates = updater_service.check_all_updates(addons_path=payload.addons_path, flavor=payload.flavor)
    updated, errors = [], []
    for item in updates:
        try:
            res = updater_service.install_repo(item["repo"], payload.addons_path, payload.flavor)
            updated.append(res)
        except Exception as exc:
            errors.append({"repo": item["repo"], "error": str(exc)})
    return {"updated_count": len(updated), "updated": updated, "errors": errors}


@app.get("/api/search")
def search_addons(
    q: str = Query(..., min_length=2),
    flavor: str = Query("retail"),
    strict: bool = Query(True),
):
    listings = directory_engine.search_all(query=q, flavor=flavor, strict=strict)
    return {
        "query": q,
        "flavor": flavor,
        "strict": strict,
        "results": [asdict(item) for item in listings],
        "warning": directory_engine.last_warning,
        "rate_limit": github_client.get_rate_limit_status(),
    }


@app.get("/api/preview")
def preview_addon(repo: str = Query(...)):
    try:
        target = normalize_repo_input(repo)
        if target.startswith("wowi:"):
            details = wowi_provider.get_file_details(target.split(":", 1)[1])
            return preview_service.get_wowi_preview(details)
        if target.startswith("tukui:"):
            details = tukui_provider.get_addon_details(target.split(":", 1)[1])
            return preview_service.get_tukui_preview(details)
        return preview_service.get_preview(target)
    except GitHubRateLimitError as err:
        raise HTTPException(status_code=429, detail=str(err))
    except urllib.error.HTTPError as err:
        raise HTTPException(status_code=err.code, detail=f"GitHub API error: {err.reason}")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/screen")
def screen_addon(payload: ScreenRequest):
    try:
        report = updater_service.screen_repo(payload.repo, flavor=payload.flavor)
        return report.to_dict()
    except GitHubRateLimitError as err:
        raise HTTPException(status_code=429, detail=str(err))
    except urllib.error.HTTPError as err:
        raise HTTPException(status_code=err.code, detail=f"GitHub API error: {err.reason}")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/install")
def install_addon(payload: InstallRequest):
    try:
        result = updater_service.install_repo(
            payload.repo,
            payload.addons_path,
            payload.flavor,
            force=payload.force,
        )
        return {"status": "installed", **result}
    except SecurityScreeningError as err:
        return JSONResponse(
            status_code=403,
            content={"detail": err.report.summary, "report": err.report.to_dict()},
        )
    except ScreeningConfirmationRequired as err:
        return JSONResponse(
            status_code=409,
            content={"detail": err.report.summary, "report": err.report.to_dict()},
        )
    except GitHubRateLimitError as err:
        raise HTTPException(status_code=429, detail=str(err))
    except urllib.error.HTTPError as err:
        raise HTTPException(status_code=err.code, detail=f"GitHub API error: {err.reason}")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/install-zip")
def install_local_zip(payload: LocalZipInstallRequest):
    try:
        zip_bytes = base64.b64decode(payload.content_base64, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 zip payload.")

    if len(zip_bytes) > 100 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Zip file exceeds 100 MB safety limit.")

    linked_repo: Optional[str] = None
    if payload.repo.strip():
        try:
            linked_repo = normalize_repo_input(payload.repo)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(payload.filename).stem or "addon")
    screen_id = linked_repo or f"local/{safe_label}"

    try:
        result = updater_service.install_zip_bytes(
            zip_bytes=zip_bytes,
            addons_path=payload.addons_path,
            screen_repo_id=screen_id,
            repo=linked_repo,
            version="Local Zip",
            force=payload.force,
        )
        return {"status": "installed", **result}
    except SecurityScreeningError as err:
        return JSONResponse(
            status_code=403,
            content={"detail": err.report.summary, "report": err.report.to_dict()},
        )
    except ScreeningConfirmationRequired as err:
        return JSONResponse(
            status_code=409,
            content={"detail": err.report.summary, "report": err.report.to_dict()},
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/link-repo")
def link_addon_repo(payload: LinkRepoRequest):
    try:
        res = updater_service.link_installed_folder(
            folder_name=payload.folder_name,
            addons_path=payload.addons_path,
            repo=payload.repo,
            flavor=payload.flavor,
        )
        return {"status": "updated", **res}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/uninstall/{folder_name}")
def uninstall_addon(
    folder_name: str,
    addons_path: str = Query(...),
    remove_siblings: bool = Query(False),
):
    if (
        not folder_name
        or folder_name in {".", ".."}
        or "/" in folder_name
        or "\\" in folder_name
        or "\x00" in folder_name
        or folder_name.startswith("Blizzard_")
    ):
        raise HTTPException(status_code=400, detail="Invalid add-on folder name.")

    addons_root = Path(addons_path)
    if not addons_root.is_dir():
        raise HTTPException(status_code=404, detail="AddOns directory not found.")
    resolved_root = addons_root.resolve()

    folders_to_remove = [folder_name]
    if remove_siblings:
        row = db_conn.execute(
            "SELECT repo FROM installed_registry WHERE addons_path = ? AND folder_name = ?",
            (addons_path, folder_name),
        ).fetchone()
        if row:
            sibling_rows = db_conn.execute(
                "SELECT folder_name FROM installed_registry WHERE addons_path = ? AND repo = ?",
                (addons_path, row[0]),
            ).fetchall()
            for (sib_name,) in sibling_rows:
                if (
                    sib_name not in folders_to_remove
                    and not sib_name.startswith("Blizzard_")
                    and "/" not in sib_name
                    and "\\" not in sib_name
                ):
                    folders_to_remove.append(sib_name)

    primary_target = (addons_root / folder_name).resolve()
    if primary_target.parent != resolved_root or not primary_target.is_dir():
        raise HTTPException(status_code=404, detail="Add-on folder not found.")

    removed_folders: List[str] = []
    for fname in folders_to_remove:
        target = (addons_root / fname).resolve()
        if target.parent != resolved_root:
            continue
        if target.is_dir():
            shutil.rmtree(target)
            removed_folders.append(fname)

    with db_conn:
        for fname in folders_to_remove:
            db_conn.execute(
                "DELETE FROM installed_registry WHERE addons_path = ? AND folder_name = ?",
                (addons_path, fname),
            )
    return {
        "status": "removed",
        "folder_name": folder_name,
        "removed_folders": removed_folders,
    }


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>WoW Add-on Hub</title>
  <link rel="icon" type="image/png" href="/assets/icon.png" />
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 20px; user-select: none; }
    .container { max-width: 1020px; margin: 0 auto; }
    .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; border-bottom: 1px solid #1e293b; padding-bottom: 12px; }
    .brand { display: flex; align-items: center; gap: 10px; }
    .brand img { width: 32px; height: 32px; border-radius: 50%; }
    h1 { color: #38bdf8; margin: 0; font-size: 22px; }
    .bar { display: flex; gap: 8px; margin-bottom: 12px; align-items: center; }
    .toggle { display: flex; align-items: center; gap: 6px; font-size: 12px; color: #cbd5e1; white-space: nowrap; cursor: pointer; }
    .toggle input { width: auto; margin: 0; }
    input, select, button { padding: 9px 14px; border-radius: 6px; border: 1px solid #334155; background: #1e293b; color: #f8fafc; font-size: 13px; }
    input.path { flex: 1; }
    button { background: #0284c7; border: none; cursor: pointer; font-weight: 600; }
    button:hover { background: #0369a1; }
    button.success { background: #16a34a; }
    button.warning { background: #d97706; }
    button.danger { background: #dc2626; }
    button.secondary { background: #334155; }
    .actions { display: flex; gap: 6px; flex-shrink: 0; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 12px 16px; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; gap: 12px; }
    .meta { font-size: 12px; color: #94a3b8; margin-top: 4px; user-select: text; }
    .badge { background: #334155; padding: 2px 8px; border-radius: 4px; font-size: 11px; margin-left: 6px; }
    .badge.update { background: #16a34a; color: #fff; }
    .badge.safe { background: #16a34a; color: #fff; }
    .badge.caution { background: #d97706; color: #fff; }
    .badge.blocked { background: #dc2626; color: #fff; }
    #status { margin-bottom: 12px; color: #38bdf8; font-size: 13px; min-height: 18px; }
    .modal-backdrop { position: fixed; inset: 0; background: rgba(2, 6, 23, 0.78); display: none; align-items: center; justify-content: center; padding: 20px; z-index: 50; }
    .modal-backdrop.open { display: flex; }
    .modal { background: #1e293b; border: 1px solid #334155; border-radius: 10px; max-width: 740px; width: 100%; padding: 20px; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5); }
    .modal h2 { margin: 0 0 8px 0; font-size: 18px; color: #f8fafc; display: flex; align-items: center; gap: 8px; }
    .modal-body { font-size: 13px; color: #cbd5e1; max-height: 65vh; overflow-y: auto; user-select: text; }
    .finding { background: #0f172a; border-left: 3px solid #64748b; padding: 8px 10px; border-radius: 4px; margin: 6px 0; }
    .finding.critical { border-left-color: #dc2626; }
    .finding.warning { border-left-color: #d97706; }
    .modal-footer { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; }
    .gallery-stage { background: #020617; border: 1px solid #334155; border-radius: 8px; padding: 10px; text-align: center; margin: 10px 0; }
    .gallery-stage img { max-width: 100%; max-height: 320px; object-fit: contain; border-radius: 4px; display: block; margin: 0 auto; }
    .gallery-nav { display: flex; justify-content: space-between; align-items: center; margin-top: 8px; font-size: 12px; color: #94a3b8; }
    .gallery-thumbs { display: flex; gap: 6px; overflow-x: auto; padding: 6px 0; }
    .gallery-thumbs img { width: 64px; height: 42px; object-fit: cover; border-radius: 4px; border: 2px solid transparent; cursor: pointer; opacity: 0.7; }
    .gallery-thumbs img.active { border-color: #38bdf8; opacity: 1; }
    .section-box { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px; margin-bottom: 12px; }
    .section-box h3 { margin: 0 0 8px 0; font-size: 14px; color: #38bdf8; }
    .pre-text { white-space: pre-wrap; background: #0f172a; border: 1px solid #334155; border-radius: 6px; padding: 10px; font-size: 12px; color: #cbd5e1; max-height: 160px; overflow-y: auto; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="brand">
        <img src="/assets/icon.png" alt="WoW Add-on Hub Logo" />
        <h1>WoW Add-on Hub</h1>
        <span id="appVersionBadge" class="badge"></span>
      </div>
      <div class="actions">
        <button id="appUpdateBtn" class="warning" style="display:none;" onclick="promptAppUpdate()"></button>
        <button onclick="loadInstalled()">My Add-ons</button>
        <button class="secondary" onclick="openManualModal()">Manual Add-on</button>
        <button class="secondary" onclick="checkAllUpdates()">Check Updates</button>
        <button class="secondary" onclick="openSettingsModal()">Settings</button>
        <button id="updateAllBtn" class="success" style="display:none;" onclick="updateAll()">Update All</button>
      </div>
    </div>
    <div class="bar">
      <select id="flavor" onchange="onFlavorChange()">
        <option value="retail">Retail</option>
        <option value="classic">Classic</option>
        <option value="forever">WoW Forever</option>
      </select>
      <input id="wowPath" class="path" placeholder="Auto-detecting World of Warcraft AddOns folder..." />
      <button class="secondary" onclick="pickFolder()">Browse...</button>
    </div>
    <div class="bar">
      <input id="searchBox" class="path" placeholder="Search new add-ons (e.g., Details, WeakAuras, DeadlyBossMods)..." onkeydown="if(event.key==='Enter') searchAddons()" />
      <label class="toggle" title="Only show add-ons verified for the selected WoW version">
        <input type="checkbox" id="strictFlavor" checked onchange="if (activeView === 'search') searchAddons()" />
        Strict flavor filter
      </label>
      <button onclick="searchAddons()">Search Directory</button>
    </div>
    <div id="status"></div>
    <div id="list"></div>
  </div>

  <div id="modalBackdrop" class="modal-backdrop">
    <div class="modal">
      <h2 id="modalTitle"></h2>
      <div id="modalBody" class="modal-body"></div>
      <div id="modalFooter" class="modal-footer"></div>
    </div>
  </div>

  <script>
    let detectedPaths = {};
    let pendingUpdates = {};
    let activeView = 'installed';
    let appUpdateInfo = null;
    const statusEl = document.getElementById('status');
    const listEl = document.getElementById('list');
    const updateAllBtn = document.getElementById('updateAllBtn');
    const appUpdateBtn = document.getElementById('appUpdateBtn');
    const appVersionBadge = document.getElementById('appVersionBadge');
    const modalBackdrop = document.getElementById('modalBackdrop');
    const modalTitle = document.getElementById('modalTitle');
    const modalBody = document.getElementById('modalBody');
    const modalFooter = document.getElementById('modalFooter');

    function escapeHtml(str) {
      return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    }

    function closeModal() {
      modalBackdrop.classList.remove('open');
      modalBody.innerHTML = '';
      modalFooter.innerHTML = '';
    }

    async function checkAppUpdate() {
      try {
        const res = await fetch('/api/app-update');
        if (!res.ok) return;
        const data = await res.json();
        appUpdateInfo = data;
        if (data.current_version) {
          appVersionBadge.textContent = `v${data.current_version}`;
        }
        if (data.update_available) {
          appUpdateBtn.style.display = 'inline-block';
          appUpdateBtn.textContent = `Update App (v${data.latest_version})`;
        } else {
          appUpdateBtn.style.display = 'none';
        }
      } catch (e) {
        // Ignore network/offline errors during startup app-update poll
      }
    }

    function promptAppUpdate() {
      if (!appUpdateInfo || !appUpdateInfo.update_available) return;
      modalTitle.innerHTML = `Application Update Available <span class="badge update">v${escapeHtml(appUpdateInfo.latest_version)}</span>`;
      const checksumNote = appUpdateInfo.checksum_url
        ? 'SHA-256 checksum verification will be enforced using SHA256SUMS.txt before launching the update.'
        : 'Downloaded directly over HTTPS from GitHub Releases.';
      modalBody.innerHTML = `
        <p>A new version of <strong>WoW Add-on Hub</strong> is available.</p>
        <div class="meta">Current: v${escapeHtml(appUpdateInfo.current_version)} | New: v${escapeHtml(appUpdateInfo.latest_version)} | Asset: ${escapeHtml(appUpdateInfo.asset_name || 'Release')}</div>
        <p style="margin-top:10px;">${escapeHtml(checksumNote)}</p>
      `;
      modalFooter.innerHTML = '';

      const cancelBtn = document.createElement('button');
      cancelBtn.className = 'secondary';
      cancelBtn.textContent = 'Later';
      cancelBtn.onclick = closeModal;
      modalFooter.appendChild(cancelBtn);

      const updateBtn = document.createElement('button');
      updateBtn.className = 'success';
      updateBtn.textContent = appUpdateInfo.mode === 'source' ? 'View Release Details' : 'Download & Restart';
      updateBtn.onclick = () => {
        closeModal();
        applyAppUpdate();
      };
      modalFooter.appendChild(updateBtn);
      modalBackdrop.classList.add('open');
    }

    async function applyAppUpdate() {
      statusEl.textContent = `Downloading & verifying v${appUpdateInfo.latest_version}...`;
      const res = await fetch('/api/app-update/apply', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        statusEl.textContent = `App update error: ${data.detail}`;
        return;
      }
      if (data.status === 'manual') {
        statusEl.textContent = `${data.message} (${data.release_url})`;
        return;
      }
      statusEl.textContent = `Verified v${data.latest_version}. Restarting to apply update...`;
    }

    async function init() {
      checkAppUpdate();
      const res = await fetch('/api/detect-paths');
      const data = await res.json();
      detectedPaths = data.paths || {};
      const flavorSelect = document.getElementById('flavor');
      const firstAvailable = Object.keys(detectedPaths)[0] || 'retail';
      flavorSelect.value = firstAvailable;
      document.getElementById('wowPath').value = detectedPaths[firstAvailable] || '';
      if (document.getElementById('wowPath').value) {
        await loadInstalled();
        await checkAllUpdates();
      } else {
        statusEl.textContent = 'Click "Browse..." to select your World of Warcraft Interface/AddOns folder.';
      }
    }

    async function pickFolder() {
      if (window.pywebview && window.pywebview.api) {
        const chosen = await window.pywebview.api.browse_folder();
        if (chosen) {
          document.getElementById('wowPath').value = chosen;
          loadInstalled();
        }
      }
    }

    function onFlavorChange() {
      const flavor = document.getElementById('flavor').value;
      if (detectedPaths[flavor]) {
        document.getElementById('wowPath').value = detectedPaths[flavor];
      }
      if (activeView === 'search' && document.getElementById('searchBox').value.trim().length >= 2) {
        searchAddons();
      } else if (detectedPaths[flavor]) {
        loadInstalled();
      }
    }

    async function loadInstalled() {
      activeView = 'installed';
      const path = encodeURIComponent(document.getElementById('wowPath').value);
      const flavor = document.getElementById('flavor').value;
      if (!path) return;
      statusEl.textContent = 'Scanning local AddOns folder...';
      const res = await fetch(`/api/installed?addons_path=${path}&flavor=${flavor}`);
      const data = await res.json();
      statusEl.textContent = `Installed Add-ons (${data.count})`;
      renderInstalled(data.addons);
    }

    function renderInstalled(addons) {
      listEl.innerHTML = addons.map(a => {
        const upd = a.github_repo ? pendingUpdates[a.github_repo] : null;
        return `
          <div class="card">
            <div>
              <strong>${escapeHtml(a.title)}</strong>
              <span class="badge">v${escapeHtml(a.version)}</span>
              ${upd ? `<span class="badge update">New: ${escapeHtml(upd.latest_version)}</span>` : ''}
              <div class="meta">Folder: ${escapeHtml(a.folder_name)} | Author: ${escapeHtml(a.author)} ${a.github_repo ? '| Source: ' + escapeHtml(a.github_repo) : ''}</div>
            </div>
            <div class="actions">
              ${upd ? `<button class="success" onclick="screenAndInstall(${escapeHtml(JSON.stringify(a.github_repo))})">Update</button>` : ''}
              <button class="secondary" onclick="promptLinkRepo(${escapeHtml(JSON.stringify(a.folder_name))}, ${escapeHtml(JSON.stringify(a.github_repo || ''))})">${a.github_repo ? 'Edit Repo' : 'Link Repo'}</button>
              <button class="danger" onclick="promptRemoveAddon(${escapeHtml(JSON.stringify(a.folder_name))}, ${Number(a.repo_folder_count || 0)}, ${escapeHtml(JSON.stringify(a.github_repo || ''))})">Remove</button>
            </div>
          </div>
        `;
      }).join('') || '<p>No add-ons found in this folder.</p>';
    }

    async function checkAllUpdates() {
      const path = encodeURIComponent(document.getElementById('wowPath').value);
      const flavor = document.getElementById('flavor').value;
      if (!path) return;
      statusEl.textContent = 'Checking GitHub for updates...';
      const res = await fetch(`/api/check-updates?addons_path=${path}&flavor=${flavor}`);
      const data = await res.json();
      pendingUpdates = {};
      data.updates.forEach(u => pendingUpdates[u.repo] = u);
      if (data.count > 0) {
        updateAllBtn.style.display = 'inline-block';
        updateAllBtn.textContent = `Update All (${data.count})`;
        statusEl.textContent = `${data.count} update(s) available!`;
      } else {
        updateAllBtn.style.display = 'none';
        statusEl.textContent = 'All tracked add-ons are up to date.';
      }
      const instRes = await fetch(`/api/installed?addons_path=${path}&flavor=${flavor}`);
      const instData = await instRes.json();
      renderInstalled(instData.addons);
    }

    async function updateAll() {
      statusEl.textContent = 'Screening & updating add-ons...';
      updateAllBtn.style.display = 'none';
      const res = await fetch('/api/update-all', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          addons_path: document.getElementById('wowPath').value,
          flavor: document.getElementById('flavor').value
        })
      });
      const data = await res.json();
      pendingUpdates = {};
      const errMsg = data.errors && data.errors.length ? ` (${data.errors.length} skipped/blocked)` : '';
      statusEl.textContent = `Updated ${data.updated_count} add-on(s)${errMsg}.`;
      loadInstalled();
    }

    async function searchAddons() {
      const rawQ = document.getElementById('searchBox').value.trim();
      const q = encodeURIComponent(rawQ);
      const flavorSelect = document.getElementById('flavor');
      const flavor = flavorSelect.value;
      const flavorLabel = flavorSelect.options[flavorSelect.selectedIndex].text;
      const strict = document.getElementById('strictFlavor').checked;
      if (rawQ.length < 2) return;
      activeView = 'search';
      statusEl.textContent = `Searching directory for ${flavorLabel}...`;
      const res = await fetch(`/api/search?q=${q}&flavor=${flavor}&strict=${strict}`);
      const data = await res.json();
      const modeNote = strict ? `${flavorLabel} only` : 'All flavors';
      const warnNote = data.warning ? ` | ${data.warning}` : '';
      statusEl.textContent = `Search Results (${data.results.length} — ${modeNote})${warnNote}`;
      listEl.innerHTML = data.results.map(item => {
        const flavorBadges = (item.flavors && item.flavors.length)
          ? item.flavors.map(f => `<span class="badge">${escapeHtml(f)}</span>`).join('')
          : '<span class="badge">unverified</span>';
        return `
        <div class="card">
          <div>
            <strong>${escapeHtml(item.name)}</strong> <span class="badge">${escapeHtml(item.provider)}</span>${flavorBadges}
            <div class="meta">${escapeHtml(item.install_target)} — ${escapeHtml(item.summary)}</div>
          </div>
          <div class="actions">
            <button class="secondary" onclick="previewRepo(${escapeHtml(JSON.stringify(item.install_target))})">Preview</button>
            <button class="secondary" onclick="screenRepoOnly(${escapeHtml(JSON.stringify(item.install_target))})">Screen</button>
            <button onclick="screenAndInstall(${escapeHtml(JSON.stringify(item.install_target))})">Install</button>
          </div>
        </div>
      `;
      }).join('') || `<p>No matching add-ons found for ${escapeHtml(flavorLabel)}.${strict ? ' Uncheck "Strict flavor filter" to search other WoW versions.' : ''}</p>`;
    }

    let previewGalleryState = { images: [], index: 0 };

    function renderGalleryImage(idx) {
      const imgs = previewGalleryState.images || [];
      if (!imgs.length) return;
      previewGalleryState.index = (idx + imgs.length) % imgs.length;
      const cur = imgs[previewGalleryState.index];
      const imgEl = document.getElementById('galleryMainImg');
      const capEl = document.getElementById('galleryCaption');
      const cntEl = document.getElementById('galleryCounter');
      if (imgEl) {
        imgEl.src = cur.url;
        imgEl.alt = cur.alt || 'Preview';
      }
      if (capEl) capEl.textContent = cur.alt || '';
      if (cntEl) cntEl.textContent = `${previewGalleryState.index + 1} / ${imgs.length}`;
      document.querySelectorAll('.gallery-thumbs img').forEach((el, i) => {
        el.classList.toggle('active', i === previewGalleryState.index);
      });
    }

    async function previewRepo(repo) {
      statusEl.textContent = `Loading preview gallery for ${repo}...`;
      const res = await fetch(`/api/preview?repo=${encodeURIComponent(repo)}`);
      const data = await res.json();
      if (!res.ok) {
        statusEl.textContent = `Preview error: ${data.detail}`;
        return;
      }
      statusEl.textContent = `Previewing ${data.repo}`;
      previewGalleryState = { images: data.images || [], index: 0 };

      modalTitle.innerHTML = `${escapeHtml(data.name)} <span class="badge">${escapeHtml(data.latest_version || 'Source')}</span>`;

      const metaLine = [
        `Repo: ${data.repo}`,
        `Author: ${data.author}`,
        `Stars: ${data.stars}`,
        data.license ? `License: ${data.license}` : null,
        data.has_zip_release ? 'Release .zip available' : 'No release .zip found',
      ].filter(Boolean).join(' | ');

      let galleryHtml = '';
      if (previewGalleryState.images.length) {
        const thumbs = previewGalleryState.images.map((im, i) => `
          <img src="${escapeHtml(im.url)}" alt="${escapeHtml(im.alt)}" class="${i === 0 ? 'active' : ''}" onclick="renderGalleryImage(${i})" onerror="this.style.display='none'" />
        `).join('');
        galleryHtml = `
          <div class="gallery-stage">
            <img id="galleryMainImg" src="${escapeHtml(previewGalleryState.images[0].url)}" alt="${escapeHtml(previewGalleryState.images[0].alt)}" />
            <div class="gallery-nav">
              <button class="secondary" onclick="renderGalleryImage(previewGalleryState.index - 1)">&#8592; Prev</button>
              <span id="galleryCaption">${escapeHtml(previewGalleryState.images[0].alt)}</span>
              <span id="galleryCounter">1 / ${previewGalleryState.images.length}</span>
              <button class="secondary" onclick="renderGalleryImage(previewGalleryState.index + 1)">Next &#8594;</button>
            </div>
          </div>
          <div class="gallery-thumbs">${thumbs}</div>
        `;
      } else {
        galleryHtml = `<div class="finding">No preview screenshots were published in this repository's README or release notes.</div>`;
      }

      const tocHtml = (data.toc_manifests && data.toc_manifests.length)
        ? `<div style="margin:8px 0;"><strong>Included .toc manifests:</strong> ${data.toc_manifests.map(t => `<span class="badge">${escapeHtml(t)}</span>`).join('')}</div>`
        : '';

      const notesText = data.release_notes || data.readme_excerpt || '';
      const notesHtml = notesText
        ? `<div style="margin-top:10px;"><strong>Overview & Release Notes:</strong><div class="pre-text">${escapeHtml(notesText)}</div></div>`
        : '';
      const rateNoticeHtml = data.rate_limited
        ? `<div class="finding warning"><strong>GitHub API Rate-Limit Fallback:</strong> ${escapeHtml(data.rate_limit_notice || '')}</div>`
        : '';

      modalBody.innerHTML = `
        ${rateNoticeHtml}
        <p>${escapeHtml(data.description)}</p>
        <div class="meta">${escapeHtml(metaLine)}</div>
        ${galleryHtml}
        ${tocHtml}
        ${notesHtml}
      `;

      modalFooter.innerHTML = '';
      const closeBtn = document.createElement('button');
      closeBtn.className = 'secondary';
      closeBtn.textContent = 'Close';
      closeBtn.onclick = closeModal;
      modalFooter.appendChild(closeBtn);

      const screenBtn = document.createElement('button');
      screenBtn.className = 'secondary';
      screenBtn.textContent = 'Screen';
      screenBtn.onclick = () => {
        closeModal();
        screenRepoOnly(data.repo);
      };
      modalFooter.appendChild(screenBtn);

      if (data.has_zip_release) {
        const installBtn = document.createElement('button');
        installBtn.className = 'success';
        installBtn.textContent = 'Install';
        installBtn.onclick = () => {
          closeModal();
          screenAndInstall(data.repo);
        };
        modalFooter.appendChild(installBtn);
      }

      modalBackdrop.classList.add('open');
    }

    function openManualModal() {
      modalTitle.innerHTML = 'Manual Add-on Install &amp; Import';
      modalBody.innerHTML = `
        <div class="section-box">
          <h3>Option 1: Install from GitHub, WoWInterface, or Tukui URL / ID</h3>
          <div class="meta" style="margin-bottom:8px;">Supports GitHub (owner/repo or URL), WoWInterface (wowi:ID or URL), or Tukui (tukui:slug or URL).</div>
          <div class="bar" style="margin-bottom:0;">
            <input id="manualRepoInput" class="path" placeholder="https://github.com/owner/repo, wowi:3826, or tukui:elvui" />
            <button class="secondary" onclick="manualPreview()">Preview</button>
            <button class="secondary" onclick="manualScreen()">Screen</button>
            <button onclick="manualInstallRepo()">Install</button>
          </div>
        </div>
        <div class="section-box">
          <h3>Option 2: Install from Local .zip File</h3>
          <div class="meta" style="margin-bottom:8px;">Screens the archive in memory before extracting to your AddOns folder.</div>
          <input type="file" id="manualZipFile" accept=".zip" style="width:100%; margin-bottom:8px;" />
          <input id="manualZipRepo" class="path" style="width:100%; margin-bottom:8px;" placeholder="Optional GitHub repo (owner/repo) for future update tracking" />
          <button class="success" onclick="installLocalZip(false)">Screen &amp; Install Zip</button>
        </div>
      `;
      modalFooter.innerHTML = '';
      const closeBtn = document.createElement('button');
      closeBtn.className = 'secondary';
      closeBtn.textContent = 'Close';
      closeBtn.onclick = closeModal;
      modalFooter.appendChild(closeBtn);
      modalBackdrop.classList.add('open');
    }

    function manualPreview() {
      const val = document.getElementById('manualRepoInput').value.trim();
      if (!val) return;
      closeModal();
      previewRepo(val);
    }

    function manualScreen() {
      const val = document.getElementById('manualRepoInput').value.trim();
      if (!val) return;
      closeModal();
      screenRepoOnly(val);
    }

    function manualInstallRepo() {
      const val = document.getElementById('manualRepoInput').value.trim();
      if (!val) return;
      closeModal();
      screenAndInstall(val);
    }

    let pendingZipPayload = null;

    async function installLocalZip(force = false) {
      let payload = pendingZipPayload;
      if (!force) {
        const fileInput = document.getElementById('manualZipFile');
        const file = fileInput && fileInput.files ? fileInput.files[0] : null;
        if (!file) {
          statusEl.textContent = 'Select a .zip file to install.';
          return;
        }
        const repoVal = document.getElementById('manualZipRepo').value.trim();
        const arrayBuf = await file.arrayBuffer();
        const bytes = new Uint8Array(arrayBuf);
        let binary = '';
        const chunkSize = 0x8000;
        for (let i = 0; i < bytes.length; i += chunkSize) {
          binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
        }
        payload = {
          filename: file.name,
          content_base64: btoa(binary),
          addons_path: document.getElementById('wowPath').value,
          flavor: document.getElementById('flavor').value,
          repo: repoVal,
          force: false,
        };
        pendingZipPayload = payload;
        closeModal();
      } else if (payload) {
        payload = { ...payload, force: true };
      }

      if (!payload) return;
      statusEl.textContent = `Screening and installing ${payload.filename}...`;
      const res = await fetch('/api/install-zip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if ((res.status === 403 || res.status === 409) && data.report) {
        statusEl.textContent = data.detail;
        showScreeningModal(data.report, (confirmedForce) => {
          if (confirmedForce) installLocalZip(true);
        });
        return;
      }
      pendingZipPayload = null;
      if (!res.ok) {
        statusEl.textContent = `Error: ${data.detail}`;
        return;
      }
      statusEl.textContent = `Installed from zip: ${(data.installed_folders || []).join(', ')}`;
      loadInstalled();
    }

    function promptLinkRepo(folder, currentRepo) {
      modalTitle.innerHTML = 'Link Add-on to Update Source';
      modalBody.innerHTML = `
        <p>Manage updates for <strong>${escapeHtml(folder)}</strong> by linking it to GitHub, WoWInterface, or Tukui (leave blank to unlink).</p>
        <input id="linkRepoInput" class="path" style="width:100%;" value="${escapeHtml(currentRepo || '')}" placeholder="owner/repo, wowi:3826, tukui:elvui, or full URL" />
      `;
      modalFooter.innerHTML = '';

      const cancelBtn = document.createElement('button');
      cancelBtn.className = 'secondary';
      cancelBtn.textContent = 'Cancel';
      cancelBtn.onclick = closeModal;
      modalFooter.appendChild(cancelBtn);

      const saveBtn = document.createElement('button');
      saveBtn.className = 'success';
      saveBtn.textContent = 'Save Link';
      saveBtn.onclick = async () => {
        const repoVal = document.getElementById('linkRepoInput').value.trim();
        closeModal();
        const res = await fetch('/api/link-repo', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            folder_name: folder,
            addons_path: document.getElementById('wowPath').value,
            repo: repoVal,
            flavor: document.getElementById('flavor').value,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          statusEl.textContent = `Link error: ${data.detail}`;
          return;
        }
        statusEl.textContent = data.repo ? `Linked ${folder} to ${data.repo}` : `Unlinked ${folder}`;
        loadInstalled();
      };
      modalFooter.appendChild(saveBtn);
      modalBackdrop.classList.add('open');
    }

    async function openSettingsModal() {
      const res = await fetch('/api/settings');
      const data = await res.json();
      const rl = data.rate_limit || {};
      const limitInfo = rl.has_token
        ? `Authenticated (${rl.limit || 5000} req/hr${rl.remaining !== null && rl.remaining !== undefined ? ', ' + rl.remaining + ' remaining' : ''})`
        : `Unauthenticated (${rl.limit || 60} req/hr${rl.remaining !== null && rl.remaining !== undefined ? ', ' + rl.remaining + ' remaining' : ''}${rl.reset_time_local ? ', resets at ' + rl.reset_time_local : ''})`;

      modalTitle.innerHTML = 'Settings &amp; GitHub API Quota';
      modalBody.innerHTML = `
        <div class="section-box">
          <h3>GitHub API Rate Limit</h3>
          <div class="meta" style="margin-bottom:8px;">Current status: <strong>${escapeHtml(limitInfo)}</strong></div>
          <div class="meta" style="margin-bottom:8px;">Optional: paste a GitHub Personal Access Token (no repo scopes needed for public read access) to raise your limit from 60 to 5,000 requests/hour.</div>
          <input id="settingsTokenInput" type="password" class="path" style="width:100%;" placeholder="${rl.has_token ? 'Token saved (enter new token to replace, or leave blank & click Clear)' : 'ghp_... or github_pat_...'}" />
        </div>
        <div class="section-box">
          <h3>Local API Cache</h3>
          <div class="meta" style="margin-bottom:8px;">Preview, release, and repo tree metadata are cached locally to avoid hitting GitHub rate limits.</div>
          <button class="secondary" onclick="clearApiCache()">Clear Cached Metadata</button>
        </div>
      `;
      modalFooter.innerHTML = '';

      const cancelBtn = document.createElement('button');
      cancelBtn.className = 'secondary';
      cancelBtn.textContent = 'Close';
      cancelBtn.onclick = closeModal;
      modalFooter.appendChild(cancelBtn);

      if (rl.has_token) {
        const clearBtn = document.createElement('button');
        clearBtn.className = 'danger';
        clearBtn.textContent = 'Clear Token';
        clearBtn.onclick = () => saveTokenSetting('');
        modalFooter.appendChild(clearBtn);
      }

      const saveBtn = document.createElement('button');
      saveBtn.className = 'success';
      saveBtn.textContent = 'Save Token';
      saveBtn.onclick = () => {
        const val = document.getElementById('settingsTokenInput').value.trim();
        if (!val) {
          statusEl.textContent = 'Enter a GitHub token or click Clear Token.';
          return;
        }
        saveTokenSetting(val);
      };
      modalFooter.appendChild(saveBtn);
      modalBackdrop.classList.add('open');
    }

    async function saveTokenSetting(token) {
      closeModal();
      const res = await fetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ github_token: token }),
      });
      const data = await res.json();
      const rl = data.rate_limit || {};
      statusEl.textContent = rl.has_token
        ? `GitHub token saved (${rl.remaining ?? rl.limit}/${rl.limit} req/hr).`
        : 'GitHub token cleared (60 req/hr unauthenticated).';
    }

    async function clearApiCache() {
      await fetch('/api/cache/clear', { method: 'POST' });
      statusEl.textContent = 'Local GitHub API cache cleared.';
    }

    function showScreeningModal(report, onConfirmInstall) {
      const verdictClass = report.verdict === 'SAFE' ? 'safe' : (report.verdict === 'CAUTION' ? 'caution' : 'blocked');
      modalTitle.innerHTML = `Security & Privacy Screen <span class="badge ${verdictClass}">${escapeHtml(report.verdict)}</span>`;

      const ts = report.trust_signals || {};
      const metaItems = [
        `Repository: ${report.repo}`,
        ts.latest_version ? `Version: ${ts.latest_version}` : null,
        ts.stars !== undefined ? `Stars: ${ts.stars}` : null,
        ts.age_days !== undefined ? `Repo Age: ${ts.age_days} days` : null,
        ts.license ? `License: ${ts.license}` : null,
        ts.tree_files_checked ? `Pre-download Tree Files Checked: ${ts.tree_files_checked}` : null,
        ts.file_count ? `Archive Files Inspected: ${ts.file_count}` : null,
      ].filter(Boolean);

      const findingsHtml = (report.findings && report.findings.length)
        ? report.findings.map(f => `
            <div class="finding ${escapeHtml(f.severity)}">
              <strong>[${escapeHtml(f.severity.toUpperCase())}] ${escapeHtml(f.category)}</strong><br/>
              ${escapeHtml(f.message)}
              ${f.detail ? `<div class="meta">${escapeHtml(f.detail)}</div>` : ''}
            </div>
          `).join('')
        : '<div class="finding">No security or privacy issues detected.</div>';

      modalBody.innerHTML = `
        <p>${escapeHtml(report.summary)}</p>
        <div class="meta" style="margin-bottom: 10px;">${escapeHtml(metaItems.join(' | '))}</div>
        ${findingsHtml}
      `;

      modalFooter.innerHTML = '';
      const closeBtn = document.createElement('button');
      closeBtn.className = 'secondary';
      closeBtn.textContent = report.verdict === 'BLOCKED' ? 'Close' : 'Cancel';
      closeBtn.onclick = closeModal;
      modalFooter.appendChild(closeBtn);

      if (report.verdict !== 'BLOCKED' && onConfirmInstall) {
        const confirmBtn = document.createElement('button');
        confirmBtn.className = report.verdict === 'CAUTION' ? 'warning' : 'success';
        confirmBtn.textContent = report.verdict === 'CAUTION' ? 'Proceed & Install Anyway' : 'Download & Install';
        confirmBtn.onclick = () => {
          closeModal();
          onConfirmInstall(report.verdict === 'CAUTION');
        };
        modalFooter.appendChild(confirmBtn);
      }

      modalBackdrop.classList.add('open');
    }

    async function screenRepoOnly(repo) {
      statusEl.textContent = `Running pre-download privacy & security screen for ${repo}...`;
      const res = await fetch('/api/screen', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repo, flavor: document.getElementById('flavor').value })
      });
      const data = await res.json();
      if (!res.ok) {
        statusEl.textContent = `Screening error: ${data.detail}`;
        return;
      }
      statusEl.textContent = `Screen complete for ${repo}: ${data.verdict}`;
      showScreeningModal(data, (force) => installRepo(repo, force));
    }

    async function screenAndInstall(repo) {
      statusEl.textContent = `Screening ${repo} before download...`;
      const screenRes = await fetch('/api/screen', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repo, flavor: document.getElementById('flavor').value })
      });
      const report = await screenRes.json();
      if (!screenRes.ok) {
        statusEl.textContent = `Screening error: ${report.detail}`;
        return;
      }
      if (report.verdict === 'BLOCKED' || report.requires_confirmation) {
        statusEl.textContent = `${repo}: ${report.verdict}`;
        showScreeningModal(report, (force) => installRepo(repo, force));
        return;
      }
      await installRepo(repo, false);
    }

    async function installRepo(repo, force = false) {
      statusEl.textContent = `Downloading, screening archive, and installing ${repo}...`;
      const res = await fetch('/api/install', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          repo,
          addons_path: document.getElementById('wowPath').value,
          flavor: document.getElementById('flavor').value,
          force
        })
      });
      const data = await res.json();
      if ((res.status === 403 || res.status === 409) && data.report) {
        statusEl.textContent = data.detail;
        showScreeningModal(data.report, (confirmedForce) => installRepo(repo, confirmedForce));
        return;
      }
      if (!res.ok) {
        statusEl.textContent = `Error: ${data.detail}`;
        return;
      }
      delete pendingUpdates[repo];
      statusEl.textContent = `Installed ${data.repo} (${data.version})`;
      loadInstalled();
    }

    function promptRemoveAddon(folder, repoFolderCount, githubRepo) {
      modalTitle.innerHTML = 'Remove Add-on';
      const multiNote = repoFolderCount > 1
        ? `<p>This add-on is part of <strong>${escapeHtml(githubRepo)}</strong> (${repoFolderCount} installed folders).</p>`
        : '';
      modalBody.innerHTML = `
        <p>Remove <strong>${escapeHtml(folder)}</strong> from your World of Warcraft AddOns directory?</p>
        ${multiNote}
      `;
      modalFooter.innerHTML = '';

      const cancelBtn = document.createElement('button');
      cancelBtn.className = 'secondary';
      cancelBtn.textContent = 'Cancel';
      cancelBtn.onclick = closeModal;
      modalFooter.appendChild(cancelBtn);

      if (repoFolderCount > 1) {
        const removeAllBtn = document.createElement('button');
        removeAllBtn.className = 'danger';
        removeAllBtn.textContent = `Remove All (${repoFolderCount} Folders)`;
        removeAllBtn.onclick = () => {
          closeModal();
          removeAddon(folder, true);
        };
        modalFooter.appendChild(removeAllBtn);
      }

      const removeOneBtn = document.createElement('button');
      removeOneBtn.className = 'danger';
      removeOneBtn.textContent = repoFolderCount > 1 ? 'Remove This Folder Only' : 'Remove Add-on';
      removeOneBtn.onclick = () => {
        closeModal();
        removeAddon(folder, false);
      };
      modalFooter.appendChild(removeOneBtn);

      modalBackdrop.classList.add('open');
    }

    async function removeAddon(folder, removeSiblings = false) {
      const path = encodeURIComponent(document.getElementById('wowPath').value);
      statusEl.textContent = `Removing ${folder}...`;
      const res = await fetch(
        `/api/uninstall/${encodeURIComponent(folder)}?addons_path=${path}&remove_siblings=${removeSiblings}`,
        { method: 'DELETE' }
      );
      const data = await res.json();
      if (!res.ok) {
        statusEl.textContent = `Error removing add-on: ${data.detail}`;
        return;
      }
      const removedList = (data.removed_folders || [folder]).join(', ');
      statusEl.textContent = `Removed: ${removedList}`;
      loadInstalled();
    }

    init();
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    return DASHBOARD_HTML


class NativeDesktopBridge:
    def __init__(self):
        self._window: Optional[webview.Window] = None

    def browse_folder(self) -> Optional[str]:
        if not self._window:
            return None
        folder_dialog = webview.FileDialog.FOLDER if hasattr(webview, "FileDialog") else webview.FOLDER_DIALOG
        selection = self._window.create_file_dialog(folder_dialog)
        if selection and len(selection) > 0:
            return selection[0]
        return None


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_server(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)


def apply_windows_app_icon(window_title: str) -> None:
    if platform.system() != "Windows" or not ICON_ICO_PATH.is_file():
        return
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.FindWindowW(None, window_title)
        if not hwnd:
            return
        IMAGE_ICON = 1
        LR_LOADFROMFILE = 0x00000010
        WM_SETICON = 0x0080
        ICON_SMALL = 0
        ICON_BIG = 1
        hicon_small = user32.LoadImageW(None, str(ICON_ICO_PATH), IMAGE_ICON, 16, 16, LR_LOADFROMFILE)
        hicon_big = user32.LoadImageW(None, str(ICON_ICO_PATH), IMAGE_ICON, 48, 48, LR_LOADFROMFILE)
        if hicon_small:
            user32.SendMessageW(hwnd, WM_SETICON, ICON_SMALL, hicon_small)
        if hicon_big:
            user32.SendMessageW(hwnd, WM_SETICON, ICON_BIG, hicon_big)
    except Exception:
        pass


if __name__ == "__main__":
    if "--verify" in sys.argv:
        if not ICON_PNG_PATH.is_file() or not ICON_ICO_PATH.is_file():
            raise SystemExit("Bundled icon assets missing.")
        port = find_free_port()
        server_thread = threading.Thread(
            target=uvicorn.run,
            args=(app,),
            kwargs={"host": "127.0.0.1", "port": port, "log_level": "warning"},
            daemon=True,
        )
        server_thread.start()
        wait_for_server(port)
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/detect-paths", timeout=5) as resp:
            assert resp.status == 200
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/assets/icon.png", timeout=5) as resp:
            assert resp.status == 200
        os._exit(0)

    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")

    if platform.system() == "Windows":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("WoWAddonHub.Desktop.1.2")
        except Exception:
            pass

    port = find_free_port()
    server_thread = threading.Thread(
        target=uvicorn.run,
        args=(app,),
        kwargs={"host": "127.0.0.1", "port": port, "log_level": "warning"},
        daemon=True,
    )
    server_thread.start()
    wait_for_server(port)

    bridge = NativeDesktopBridge()
    window = webview.create_window(
        title="WoW Add-on Hub",
        url=f"http://127.0.0.1:{port}",
        js_api=bridge,
        width=1080,
        height=740,
        min_size=(820, 560),
        background_color="#0f172a",
    )
    bridge._window = window
    window.events.shown += lambda: apply_windows_app_icon("WoW Add-on Hub")
    window.events.closed += lambda: os._exit(0)

    start_kwargs = {}
    if "icon" in inspect.signature(webview.start).parameters:
        if platform.system() == "Windows" and ICON_ICO_PATH.is_file():
            start_kwargs["icon"] = str(ICON_ICO_PATH)
        elif platform.system() != "Windows" and ICON_PNG_PATH.is_file():
            start_kwargs["icon"] = str(ICON_PNG_PATH)
    webview.start(**start_kwargs)