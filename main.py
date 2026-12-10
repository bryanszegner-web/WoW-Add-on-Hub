import concurrent.futures
import csv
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
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional

import uvicorn
import webview
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel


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
    "classic_era": "_classic_era_",
}

FLAVOR_SUFFIXES = {
    "retail": ["_Mainline.toc", "_Standard.toc", ".toc"],
    "classic": ["_Classic.toc", "_Cata.toc", "_Mists.toc", ".toc"],
    "classic_era": ["_Vanilla.toc", "_Classic.toc", ".toc"],
}

FLAVOR_ASSET_EXCLUDES = {
    "retail": ("classic", "cata", "vanilla", "wrath", "bcc", "tbc", "mists"),
    "classic": ("retail", "mainline", "vanilla"),
    "classic_era": ("retail", "mainline", "cata", "wrath", "mists"),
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
        if bnet_config.is_file():
            try:
                cfg = json.loads(bnet_config.read_text(encoding="utf-8", errors="ignore"))
                default_install = cfg.get("Client", {}).get("Install", {}).get("DefaultInstallPath")
                if default_install:
                    candidate_roots.append(Path(default_install) / "World of Warcraft")
            except Exception:
                pass

        for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = Path(f"{letter}:/")
            if drive.exists():
                candidate_roots.extend([
                    drive / "Program Files (x86)" / "World of Warcraft",
                    drive / "Program Files" / "World of Warcraft",
                    drive / "Games" / "World of Warcraft",
                    drive / "World of Warcraft",
                ])
    elif system == "Darwin":
        candidate_roots.extend([
            Path("/Applications/World of Warcraft"),
            Path.home() / "Applications" / "World of Warcraft",
            Path("/Users/Shared/Battle.net/World of Warcraft"),
        ])

    detected: Dict[str, str] = {}
    for root in candidate_roots:
        if not root.is_dir():
            continue
        base_wow = root.parent if root.name in FLAVOR_DIRS.values() else root
        for flavor_key, folder_name in FLAVOR_DIRS.items():
            if flavor_key in detected:
                continue
            addons_dir = base_wow / folder_name / "Interface" / "AddOns"
            if addons_dir.is_dir():
                detected[flavor_key] = str(addons_dir)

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


class AddonSearchProvider(ABC):
    @property
    @abstractmethod
    def provider_name(self) -> str:
        pass

    @abstractmethod
    def search(self, query: str, flavor: str = "retail", limit: int = 15) -> List[AddonListing]:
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
            repo = (row.get("repo") or row.get("slug") or row.get("url") or "").strip()
            if "github.com/" in repo:
                repo = repo.split("github.com/")[-1].strip("/")
            if "/" not in repo:
                continue
            author, name = repo.split("/", 1)
            rows.append((repo, name, author, row.get("description", "Community catalog add-on")))

        if rows:
            with self.conn:
                self.conn.execute("DELETE FROM addons_fts")
                self.conn.executemany(
                    "INSERT INTO addons_fts (provider_id, name, author, summary) VALUES (?, ?, ?, ?)",
                    rows,
                )
        return len(rows)

    def search(self, query: str, flavor: str = "retail", limit: int = 15) -> List[AddonListing]:
        clean_q = re.sub(r"[^\w\s-]", "", query).strip()
        if not clean_q:
            return []
        cursor = self.conn.execute(
            "SELECT provider_id, name, author, summary FROM addons_fts WHERE addons_fts MATCH ? LIMIT ?",
            (f"{clean_q}*", limit),
        )
        return [
            AddonListing(
                provider=self.provider_name,
                provider_id=r[0],
                name=r[1],
                author=r[2],
                summary=r[3],
                stars=0,
                install_target=r[0],
            )
            for r in cursor.fetchall()
        ]


class GitHubSearchProvider(AddonSearchProvider):
    def __init__(self, token: Optional[str] = None):
        self.headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "WoW-Addon-Hub/1.0",
        }
        if token:
            self.headers["Authorization"] = f"Bearer {token}"

    @property
    def provider_name(self) -> str:
        return "github"

    def search(self, query: str, flavor: str = "retail", limit: int = 15) -> List[AddonListing]:
        params = urllib.parse.urlencode({
            "q": f"{query} topic:world-of-warcraft-addon",
            "sort": "stars",
            "order": "desc",
            "per_page": limit,
        })
        url = f"https://api.github.com/search/repositories?{params}"
        req = urllib.request.Request(url, headers=self.headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        return [
            AddonListing(
                provider=self.provider_name,
                provider_id=item["full_name"],
                name=item["name"],
                author=item["owner"]["login"],
                summary=item.get("description") or "GitHub WoW Add-on",
                stars=item.get("stargazers_count", 0),
                install_target=item["full_name"],
            )
            for item in data.get("items", [])
        ]


class AddonDirectoryEngine:
    def __init__(self):
        self.providers: List[AddonSearchProvider] = []

    def register_provider(self, provider: AddonSearchProvider) -> None:
        self.providers.append(provider)

    def search_all(self, query: str, flavor: str = "retail", limit_per_provider: int = 10) -> List[AddonListing]:
        results: List[AddonListing] = []
        seen = set()
        for provider in self.providers:
            try:
                for hit in provider.search(query=query, flavor=flavor, limit=limit_per_provider):
                    key = hit.install_target.lower()
                    if key not in seen:
                        seen.add(key)
                        results.append(hit)
            except Exception as exc:
                print(f"[Directory Warning] {provider.provider_name}: {exc}")
        return results


class GitHubAddonUpdater:
    def __init__(self, conn: sqlite3.Connection, token: Optional[str] = None):
        self.conn = conn
        self.headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "WoW-Addon-Hub/1.0",
        }
        if token:
            self.headers["Authorization"] = f"Bearer {token}"

    def _get_json(self, url: str) -> Dict:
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
        url = f"https://api.github.com/repos/{repo}/releases/latest"
        release = self._get_json(url)
        asset = self._select_asset(release.get("assets", []), flavor)
        if not asset:
            raise ValueError(f"No packaged .zip release asset found for {repo}")
        return {
            "repo": repo,
            "version": release.get("tag_name", "0.0.0"),
            "asset_name": asset["name"],
            "download_url": asset["browser_download_url"],
        }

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

    def install_repo(self, repo: str, addons_path: str, flavor: str = "retail") -> Dict:
        target_root = Path(addons_path)
        if not target_root.is_dir():
            raise FileNotFoundError(f"WoW AddOns directory does not exist: {addons_path}")

        release = self.get_latest_release(repo, flavor=flavor)
        req = urllib.request.Request(release["download_url"], headers={"User-Agent": self.headers["User-Agent"]})
        with urllib.request.urlopen(req, timeout=30) as resp:
            zip_bytes = resp.read()

        installed_folders: List[str] = []
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                zf.extractall(tmp_path)

            extracted_dirs = [d for d in tmp_path.iterdir() if d.is_dir()]
            if not extracted_dirs:
                raise ValueError("Zip archive contained no top-level add-on folders.")

            for src_dir in extracted_dirs:
                dest_dir = target_root / src_dir.name
                if dest_dir.exists():
                    shutil.rmtree(dest_dir)
                shutil.move(str(src_dir), str(dest_dir))
                installed_folders.append(src_dir.name)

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
                    (addons_path, folder, repo, release["version"]),
                )

        return {
            "repo": repo,
            "version": release["version"],
            "installed_folders": installed_folders,
        }


db_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
with db_conn:
    db_conn.execute("""
        CREATE VIRTUAL TABLE IF NOT EXISTS addons_fts USING fts5(
            provider_id, name, author, summary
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

catalog_provider = LocalCatalogProvider(db_conn)
directory_engine = AddonDirectoryEngine()
directory_engine.register_provider(catalog_provider)
directory_engine.register_provider(GitHubSearchProvider(token=GITHUB_TOKEN))
updater_service = GitHubAddonUpdater(db_conn, token=GITHUB_TOKEN)
DETECTED_PATHS = detect_wow_installations()


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        catalog_provider.sync_from_csv_url(COMMUNITY_CATALOG_CSV)
    except Exception:
        pass
    yield
    db_conn.close()


app = FastAPI(title="WoW Add-on Hub", version="1.2.0", lifespan=lifespan)


class InstallRequest(BaseModel):
    repo: str
    addons_path: str
    flavor: str = "retail"


class BatchUpdateRequest(BaseModel):
    addons_path: str
    flavor: str = "retail"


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
    for addon in scanned:
        meta = tracked.get(addon["folder_name"])
        addon["github_repo"] = meta["repo"] if meta else None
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
def search_addons(q: str = Query(..., min_length=2), flavor: str = Query("retail")):
    listings = directory_engine.search_all(query=q, flavor=flavor)
    return {"query": q, "results": [asdict(item) for item in listings]}


@app.post("/api/install")
def install_addon(payload: InstallRequest):
    try:
        result = updater_service.install_repo(payload.repo, payload.addons_path, payload.flavor)
        return {"status": "installed", **result}
    except urllib.error.HTTPError as err:
        raise HTTPException(status_code=err.code, detail=f"GitHub API error: {err.reason}")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/uninstall/{folder_name}")
def uninstall_addon(folder_name: str, addons_path: str = Query(...)):
    target = Path(addons_path) / folder_name
    if not target.is_dir():
        raise HTTPException(status_code=404, detail="Add-on folder not found.")
    shutil.rmtree(target)
    with db_conn:
        db_conn.execute(
            "DELETE FROM installed_registry WHERE addons_path = ? AND folder_name = ?",
            (addons_path, folder_name),
        )
    return {"status": "removed", "folder_name": folder_name}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>WoW Add-on Hub</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 20px; user-select: none; }
    .container { max-width: 1020px; margin: 0 auto; }
    .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; border-bottom: 1px solid #1e293b; padding-bottom: 12px; }
    h1 { color: #38bdf8; margin: 0; font-size: 22px; }
    .bar { display: flex; gap: 8px; margin-bottom: 12px; }
    input, select, button { padding: 9px 14px; border-radius: 6px; border: 1px solid #334155; background: #1e293b; color: #f8fafc; font-size: 13px; }
    input.path { flex: 1; }
    button { background: #0284c7; border: none; cursor: pointer; font-weight: 600; }
    button:hover { background: #0369a1; }
    button.success { background: #16a34a; }
    button.danger { background: #dc2626; }
    button.secondary { background: #334155; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 12px 16px; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; gap: 12px; }
    .meta { font-size: 12px; color: #94a3b8; margin-top: 4px; user-select: text; }
    .badge { background: #334155; padding: 2px 8px; border-radius: 4px; font-size: 11px; margin-left: 6px; }
    .badge.update { background: #16a34a; color: #fff; }
    #status { margin-bottom: 12px; color: #38bdf8; font-size: 13px; min-height: 18px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>WoW Add-on Hub</h1>
      <div>
        <button onclick="loadInstalled()">My Add-ons</button>
        <button class="secondary" onclick="checkAllUpdates()">Check Updates</button>
        <button id="updateAllBtn" class="success" style="display:none;" onclick="updateAll()">Update All</button>
      </div>
    </div>
    <div class="bar">
      <select id="flavor" onchange="onFlavorChange()">
        <option value="retail">Retail</option>
        <option value="classic">Classic</option>
        <option value="classic_era">Classic Era</option>
      </select>
      <input id="wowPath" class="path" placeholder="Auto-detecting World of Warcraft AddOns folder..." />
      <button class="secondary" onclick="pickFolder()">Browse...</button>
    </div>
    <div class="bar">
      <input id="searchBox" class="path" placeholder="Search new add-ons (e.g., Details, WeakAuras, DeadlyBossMods)..." onkeydown="if(event.key==='Enter') searchAddons()" />
      <button onclick="searchAddons()">Search Directory</button>
    </div>
    <div id="status"></div>
    <div id="list"></div>
  </div>
  <script>
    let detectedPaths = {};
    let pendingUpdates = {};
    const statusEl = document.getElementById('status');
    const listEl = document.getElementById('list');
    const updateAllBtn = document.getElementById('updateAllBtn');

    async function init() {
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
        loadInstalled();
      }
    }

    async function loadInstalled() {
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
              <strong>${a.title}</strong>
              <span class="badge">v${a.version}</span>
              ${upd ? `<span class="badge update">New: ${upd.latest_version}</span>` : ''}
              <div class="meta">Folder: ${a.folder_name} | Author: ${a.author} ${a.github_repo ? '| Source: ' + a.github_repo : ''}</div>
            </div>
            <div>
              ${upd ? `<button class="success" onclick="installRepo('${a.github_repo}')">Update</button>` : ''}
              <button class="danger" onclick="removeAddon('${a.folder_name}')">Remove</button>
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
      statusEl.textContent = 'Updating all add-ons...';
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
      statusEl.textContent = `Updated ${data.updated_count} add-on(s).`;
      loadInstalled();
    }

    async function searchAddons() {
      const q = encodeURIComponent(document.getElementById('searchBox').value);
      const flavor = document.getElementById('flavor').value;
      if (!q) return;
      statusEl.textContent = 'Searching directory...';
      const res = await fetch(`/api/search?q=${q}&flavor=${flavor}`);
      const data = await res.json();
      statusEl.textContent = `Search Results (${data.results.length})`;
      listEl.innerHTML = data.results.map(item => `
        <div class="card">
          <div>
            <strong>${item.name}</strong> <span class="badge">${item.provider}</span>
            <div class="meta">${item.install_target} — ${item.summary}</div>
          </div>
          <button onclick="installRepo('${item.install_target}')">Install</button>
        </div>
      `).join('') || '<p>No matching add-ons found.</p>';
    }

    async function installRepo(repo) {
      statusEl.textContent = `Installing ${repo}...`;
      const res = await fetch('/api/install', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          repo,
          addons_path: document.getElementById('wowPath').value,
          flavor: document.getElementById('flavor').value
        })
      });
      const data = await res.json();
      if (!res.ok) {
        statusEl.textContent = `Error: ${data.detail}`;
        return;
      }
      delete pendingUpdates[repo];
      statusEl.textContent = `Installed ${data.repo} (${data.version})`;
      loadInstalled();
    }

    async function removeAddon(folder) {
      const path = encodeURIComponent(document.getElementById('wowPath').value);
      await fetch(`/api/uninstall/${encodeURIComponent(folder)}?addons_path=${path}`, { method: 'DELETE' });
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
        self.window: Optional[webview.Window] = None

    def browse_folder(self) -> Optional[str]:
        if not self.window:
            return None
        selection = self.window.create_file_dialog(webview.FOLDER_DIALOG)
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


if __name__ == "__main__":
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")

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
    bridge.window = window
    window.events.closed += lambda: os._exit(0)
    webview.start()