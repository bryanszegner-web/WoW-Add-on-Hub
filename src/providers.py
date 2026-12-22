"""Open WoW add-on directory providers: WoWInterface (MMOUI) and Tukui/ElvUI."""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
import threading
import time
import urllib.request
from typing import Callable, Dict, List, Optional, Set

WOWI_FILELIST_URL = "https://api.mmoui.com/v4/game/WOW/filelist.json"
WOWI_FILEDETAILS_URL = "https://api.mmoui.com/v4/game/WOW/filedetails/{addon_id}.json"
TUKUI_ADDONS_URL = "https://api.tukui.org/v1/addons"

WOWI_TARGET_RE = re.compile(r"^wowi:(\d+)$", re.IGNORECASE)
TUKUI_TARGET_RE = re.compile(r"^tukui:([a-z0-9_-]+)$", re.IGNORECASE)

FLAVOR_CATALOG_TAGS: Dict[str, Set[str]] = {
    "retail": {"mainline"},
    "classic": {"classic", "cata", "mists", "wrath", "bcc", "titan"},
    "forever": {"forever"},
}


def _format_epoch_ms_date(value) -> str:
    """Convert epoch milliseconds (int/str) to YYYY-MM-DD (UTC), or '' if invalid."""
    if value is None or value == "":
        return ""
    try:
        ms = int(float(value))
        if ms <= 0:
            return ""
        return dt.datetime.fromtimestamp(ms / 1000.0, tz=dt.timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return ""


def _is_recent_date(date_str: str, max_age_days: int = 540) -> bool:
    """Return True if YYYY-MM-DD date string is within max_age_days of today (UTC)."""
    if not date_str:
        return False
    try:
        parsed = dt.datetime.strptime(date_str[:10], "%Y-%m-%d").date()
        today = dt.datetime.now(dt.timezone.utc).date()
        return (today - parsed).days <= max_age_days
    except Exception:
        return False


def map_patch_version_to_flavors(versions: Optional[List[str]]) -> List[str]:
    """Map WoW client patch strings (e.g. '11.0.2', '1.60.1', '4.4.0') to flavor tags."""
    tags: Set[str] = set()
    for raw in versions or []:
        ver = str(raw or "").strip()
        if not ver:
            continue
        parts = ver.split(".")
        try:
            major = int(re.match(r"\d+", parts[0]).group(0))
            minor = int(re.match(r"\d+", parts[1]).group(0)) if len(parts) > 1 and re.match(r"\d+", parts[1]) else 0
        except Exception:
            continue

        if major == 1 and minor >= 60:
            tags.add("forever")
        elif major in (1, 2, 3, 4, 5):
            tags.add("classic")
        elif major >= 10:
            tags.add("mainline")
    return sorted(tags)


class WoWInterfaceProvider:
    """Indexes and queries the open WoWInterface (api.mmoui.com) add-on catalog."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        http_get_text: Optional[Callable[[str, int], str]] = None,
    ):
        self.conn = conn
        self._lock = threading.Lock()
        self._http_get_text = http_get_text or self._default_get_text
        self._ensure_tables()

    @property
    def provider_name(self) -> str:
        return "wowi"

    @staticmethod
    def _default_get_text(url: str, ttl_seconds: int = 1800) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "WoW-Addon-Hub/1.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.read().decode("utf-8", errors="replace")

    def _ensure_tables(self) -> None:
        with self._lock, self.conn:
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS provider_sync_meta (
                    source TEXT PRIMARY KEY,
                    synced_at REAL NOT NULL
                )
            """)
            wowi_cols = [r[1] for r in self.conn.execute("PRAGMA table_info(wowi_fts)").fetchall()]
            if wowi_cols and "last_updated" not in wowi_cols:
                self.conn.execute("DROP TABLE wowi_fts")
                self.conn.execute("DELETE FROM provider_sync_meta WHERE source = 'wowi'")
            self.conn.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS wowi_fts USING fts5(
                    provider_id, addon_id, name, author, summary, flavors, version, downloads, favorites, toc_paths, last_updated
                )
            """)

    def sync_catalog(self, force: bool = False, max_age_seconds: int = 21600) -> int:
        with self._lock:
            row_count = self.conn.execute("SELECT COUNT(*) FROM wowi_fts").fetchone()[0]
            meta_row = self.conn.execute(
                "SELECT synced_at FROM provider_sync_meta WHERE source = 'wowi'"
            ).fetchone()

        if not force and row_count > 0 and meta_row:
            if (time.time() - float(meta_row[0])) < max_age_seconds:
                return int(row_count)

        raw = self._http_get_text(WOWI_FILELIST_URL, 0)
        items = json.loads(raw)
        if not isinstance(items, list):
            return 0

        rows = []
        for item in items:
            addon_id = str(item.get("id") or "").strip()
            title = (item.get("title") or "").strip()
            if not addon_id or not title:
                continue
            if str(item.get("addonStatus") or "Live").lower() not in ("live", ""):
                continue

            author = (item.get("author") or "Unknown").strip()
            version = str(item.get("version") or "Unknown").strip()
            downloads = int(item.get("downloads") or 0)
            favorites = int(item.get("favorites") or 0)
            flavors = ",".join(map_patch_version_to_flavors(item.get("gameVersions") or []))
            toc_paths = ",".join(
                a.get("path", "") for a in (item.get("addons") or []) if isinstance(a, dict) and a.get("path")
            )
            last_updated = _format_epoch_ms_date(item.get("lastUpdate"))
            summary = f"WoWInterface Add-on ({downloads:,} downloads)"
            rows.append((
                f"wowi:{addon_id}",
                addon_id,
                title,
                author,
                summary,
                flavors,
                version,
                str(downloads),
                str(favorites),
                toc_paths,
                last_updated,
            ))

        if rows:
            with self._lock, self.conn:
                self.conn.execute("DELETE FROM wowi_fts")
                self.conn.executemany(
                    """
                    INSERT INTO wowi_fts (
                        provider_id, addon_id, name, author, summary, flavors, version, downloads, favorites, toc_paths, last_updated
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                self.conn.execute(
                    """
                    INSERT INTO provider_sync_meta (source, synced_at) VALUES ('wowi', ?)
                    ON CONFLICT(source) DO UPDATE SET synced_at=excluded.synced_at
                    """,
                    (time.time(),),
                )
        return len(rows)

    def search(
        self,
        query: str,
        flavor: str = "retail",
        limit: int = 15,
        strict: bool = True,
    ) -> List[Dict]:
        tokens = re.findall(r"[A-Za-z0-9_]+", query)
        if not tokens:
            return []
        fts_query = " ".join(f'"{tok}"*' for tok in tokens)
        allowed_tags = FLAVOR_CATALOG_TAGS.get(flavor) if strict else None
        fetch_limit = max(limit * 15, 250) if allowed_tags else max(limit * 3, 45)
        with self._lock:
            cursor = self.conn.execute(
                """
                SELECT provider_id, name, author, summary, flavors, favorites, downloads, version, last_updated, addon_id
                FROM wowi_fts
                WHERE wowi_fts MATCH ?
                ORDER BY CAST(downloads AS INTEGER) DESC
                LIMIT ?
                """,
                (fts_query, fetch_limit),
            )
            rows = cursor.fetchall()

        filtered = []
        for r in rows:
            row_flavors = [f.strip().lower() for f in (r[4] or "").split(",") if f.strip()]
            if allowed_tags and not (set(row_flavors) & allowed_tags):
                continue
            filtered.append((r, row_flavors))

        filtered.sort(
            key=lambda item: (
                1 if _is_recent_date(item[0][8] or "") else 0,
                int(item[0][6] or 0),
                item[0][8] or "",
            ),
            reverse=True,
        )

        results = []
        for r, row_flavors in filtered[:limit]:
            results.append({
                "provider": self.provider_name,
                "provider_id": r[0],
                "name": r[1],
                "author": r[2],
                "summary": r[3],
                "stars": int(r[5] or 0),
                "install_target": r[0],
                "flavors": row_flavors,
                "version": r[7] or "",
                "last_updated": r[8] or "",
                "wowi_id": r[9] or "",
            })
        return results

    def get_indexed_toc_paths(self, addon_id: str) -> List[str]:
        with self._lock:
            row = self.conn.execute(
                "SELECT toc_paths FROM wowi_fts WHERE addon_id = ?",
                (str(addon_id),),
            ).fetchone()
        if not row or not row[0]:
            return []
        return [p for p in row[0].split(",") if p]

    def get_file_details(self, addon_id: str, bypass_cache: bool = False) -> Dict:
        m_id = str(addon_id).strip()
        if not m_id.isdigit():
            raise ValueError(f"Invalid WoWInterface add-on ID: {addon_id!r}")
        url = WOWI_FILEDETAILS_URL.format(addon_id=m_id)
        ttl = 0 if bypass_cache else 900
        data = json.loads(self._http_get_text(url, ttl))
        detail = data[0] if isinstance(data, list) and data else data
        if not isinstance(detail, dict) or not detail.get("downloadUri"):
            raise ValueError(f"WoWInterface details not found for ID {m_id}")
        return {
            "id": m_id,
            "target": f"wowi:{m_id}",
            "title": detail.get("title") or f"WoWInterface #{m_id}",
            "author": detail.get("author") or "Unknown",
            "version": str(detail.get("version") or "0.0.0"),
            "download_url": detail.get("downloadUri"),
            "checksum": (detail.get("checksum") or "").strip().lower(),
            "description": detail.get("description") or "",
            "changelog": detail.get("changeLog") or "",
            "downloads": int(detail.get("downloads") or 0),
            "favorites": int(detail.get("favorites") or 0),
            "images": detail.get("images") or [],
            "file_name": detail.get("fileName") or f"wowi-{m_id}.zip",
            "toc_paths": self.get_indexed_toc_paths(m_id),
            "last_updated": _format_epoch_ms_date(detail.get("lastUpdate")),
        }


class TukuiProvider:
    """Queries the open Tukui API (ElvUI, Tukui, and official suites)."""

    def __init__(self, http_get_text: Optional[Callable[[str, int], str]] = None):
        self._http_get_text = http_get_text or self._default_get_text

    @property
    def provider_name(self) -> str:
        return "tukui"

    @staticmethod
    def _default_get_text(url: str, ttl_seconds: int = 1800) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "WoW-Addon-Hub/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.read().decode("utf-8", errors="replace")

    def list_addons(self, bypass_cache: bool = False) -> List[Dict]:
        ttl = 0 if bypass_cache else 1800
        raw = self._http_get_text(TUKUI_ADDONS_URL, ttl)
        items = json.loads(raw)
        return items if isinstance(items, list) else []

    def find_by_directory(self, folder_name: str) -> Optional[Dict]:
        target_name = (folder_name or "").strip().lower()
        if not target_name:
            return None
        for item in self.list_addons():
            dirs = [str(d).strip().lower() for d in (item.get("directories") or []) if d]
            if target_name in dirs:
                slug = str(item.get("slug") or "").strip().lower()
                if slug:
                    return {
                        "target": f"tukui:{slug}",
                        "slug": slug,
                        "name": item.get("name") or slug,
                        "version": str(item.get("version") or ""),
                    }
        return None

    def search(
        self,
        query: str,
        flavor: str = "retail",
        limit: int = 15,
        strict: bool = True,
    ) -> List[Dict]:
        tokens = [t.lower() for t in re.findall(r"[A-Za-z0-9_]+", query)]
        if not tokens:
            return []
        allowed_tags = FLAVOR_CATALOG_TAGS.get(flavor) if strict else None

        results = []
        for item in self.list_addons():
            slug = str(item.get("slug") or "").strip().lower()
            name = str(item.get("name") or slug).strip()
            author = str(item.get("author") or "Tukui").strip()
            small_desc = str(item.get("small_desc") or "").strip()
            desc = str(item.get("desc") or "")
            haystack = f"{slug} {name} {author} {small_desc} {desc}".lower()
            if not all(tok in haystack for tok in tokens):
                continue

            flavors = map_patch_version_to_flavors(item.get("patch") or [])
            if allowed_tags and not (set(flavors) & allowed_tags):
                continue

            target = f"tukui:{slug}"
            results.append({
                "provider": self.provider_name,
                "provider_id": target,
                "name": name,
                "author": author,
                "summary": small_desc or "Tukui / ElvUI Suite",
                "stars": 0,
                "install_target": target,
                "flavors": flavors,
                "version": str(item.get("version") or ""),
                "last_updated": str(item.get("last_update") or "")[:10],
            })
            if len(results) >= limit:
                break
        return results

    def get_addon_details(self, slug: str, bypass_cache: bool = False) -> Dict:
        cleaned = str(slug).strip().lower()
        if not re.fullmatch(r"[a-z0-9_-]+", cleaned):
            raise ValueError(f"Invalid Tukui add-on slug: {slug!r}")
        for item in self.list_addons(bypass_cache=bypass_cache):
            if str(item.get("slug") or "").strip().lower() == cleaned:
                return {
                    "slug": cleaned,
                    "target": f"tukui:{cleaned}",
                    "name": item.get("name") or cleaned,
                    "author": item.get("author") or "Tukui",
                    "version": str(item.get("version") or "0.0.0"),
                    "download_url": item.get("url") or "",
                    "web_url": item.get("web_url") or f"https://tukui.org/{cleaned}",
                    "git_url": item.get("git_url") or "",
                    "small_desc": item.get("small_desc") or "",
                    "desc": item.get("desc") or "",
                    "screenshot_url": item.get("screenshot_url") or "",
                    "gallery_url": item.get("gallery_url") or [],
                    "directories": item.get("directories") or [],
                    "flavors": map_patch_version_to_flavors(item.get("patch") or []),
                }
        raise ValueError(f"Tukui add-on not found: {slug}")
