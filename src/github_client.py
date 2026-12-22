"""Shared GitHub HTTP client with SQLite TTL caching, dynamic token auth, and rate-limit handling."""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from typing import Dict, Optional, Tuple


class GitHubRateLimitError(RuntimeError):
    """Raised when GitHub API rate limits are exhausted."""

    def __init__(self, message: str, reset_epoch: Optional[int] = None):
        self.reset_epoch = reset_epoch
        super().__init__(message)


class GitHubAPIClient:
    """Thread-safe GitHub REST API helper with SQLite TTL caching."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        token: Optional[str] = None,
        user_agent: str = "WoW-Addon-Hub/1.0",
    ):
        self.conn = conn
        self.user_agent = user_agent
        self._token = (token or "").strip() or None
        self._lock = threading.Lock()
        self.rate_limit: Dict = {
            "limit": 5000 if self._token else 60,
            "remaining": None,
            "reset_epoch": None,
        }
        self._ensure_cache_table()

    def _ensure_cache_table(self) -> None:
        with self._lock, self.conn:
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS github_cache (
                    url TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    etag TEXT
                )
            """)
            cols = [r[1] for r in self.conn.execute("PRAGMA table_info(github_cache)").fetchall()]
            if cols and "etag" not in cols:
                self.conn.execute("ALTER TABLE github_cache ADD COLUMN etag TEXT")

    @property
    def has_token(self) -> bool:
        return bool(self._token)

    def get_headers(self, accept: str = "application/vnd.github+json") -> Dict[str, str]:
        headers = {
            "Accept": accept,
            "User-Agent": self.user_agent,
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def set_token(self, token: Optional[str]) -> None:
        cleaned = (token or "").strip() or None
        self._token = cleaned
        self.rate_limit["limit"] = 5000 if cleaned else 60
        self.rate_limit["remaining"] = None
        self.rate_limit["reset_epoch"] = None

    def clear_cache(self) -> None:
        with self._lock, self.conn:
            self.conn.execute("DELETE FROM github_cache")

    def _read_cache_entry(self, url: str) -> Optional[Tuple[str, float, Optional[str]]]:
        with self._lock:
            row = self.conn.execute(
                "SELECT payload, fetched_at, etag FROM github_cache WHERE url = ?",
                (url,),
            ).fetchone()
        if not row:
            return None
        return str(row[0]), float(row[1]), (str(row[2]) if row[2] else None)

    def _read_cache(self, url: str, ttl_seconds: int) -> Optional[str]:
        if ttl_seconds <= 0:
            return None
        entry = self._read_cache_entry(url)
        if not entry:
            return None
        payload, fetched_at, _ = entry
        if (time.time() - fetched_at) <= ttl_seconds:
            return payload
        return None

    def _write_cache(self, url: str, payload: str, etag: Optional[str] = None) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO github_cache (url, payload, fetched_at, etag)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    payload=excluded.payload,
                    fetched_at=excluded.fetched_at,
                    etag=excluded.etag
                """,
                (url, payload, time.time(), etag),
            )

    def _update_rate_limit(self, headers) -> None:
        if not headers:
            return
        try:
            lim = headers.get("X-RateLimit-Limit")
            rem = headers.get("X-RateLimit-Remaining")
            rst = headers.get("X-RateLimit-Reset")
            if lim is not None:
                self.rate_limit["limit"] = int(lim)
            if rem is not None:
                self.rate_limit["remaining"] = int(rem)
            if rst is not None:
                self.rate_limit["reset_epoch"] = int(rst)
        except Exception:
            pass

    @staticmethod
    def _format_reset_time(reset_epoch: Optional[int]) -> str:
        if not reset_epoch:
            return "soon"
        try:
            local_dt = dt.datetime.fromtimestamp(int(reset_epoch))
            return local_dt.strftime("%I:%M %p").lstrip("0")
        except Exception:
            return "soon"

    def get_text(
        self,
        url: str,
        timeout: int = 15,
        ttl_seconds: int = 900,
        is_github_api: bool = True,
        use_etag: bool = True,
    ) -> str:
        entry = self._read_cache_entry(url)
        if ttl_seconds > 0 and entry is not None:
            if (time.time() - entry[1]) <= ttl_seconds:
                return entry[0]

        headers = self.get_headers() if is_github_api else {"User-Agent": self.user_agent}
        if is_github_api and use_etag and entry is not None and entry[2]:
            headers["If-None-Match"] = entry[2]
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                resp_headers = getattr(resp, "headers", None)
                if is_github_api:
                    self._update_rate_limit(resp_headers)
                resp_etag = resp_headers.get("ETag") if resp_headers else None
                text = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as err:
            if err.code == 304 and entry is not None:
                if is_github_api:
                    self._update_rate_limit(getattr(err, "headers", None))
                self._write_cache(url, entry[0], etag=entry[2])
                return entry[0]
            if is_github_api:
                self._update_rate_limit(getattr(err, "headers", None))
            if err.code in (403, 429):
                rem = err.headers.get("X-RateLimit-Remaining") if err.headers else None
                rst = err.headers.get("X-RateLimit-Reset") if err.headers else None
                reason_low = (err.reason or "").lower()
                if rem == "0" or "rate limit" in reason_low or err.code == 429:
                    reset_epoch = int(rst) if rst and rst.isdigit() else self.rate_limit.get("reset_epoch")
                    reset_str = self._format_reset_time(reset_epoch)
                    raise GitHubRateLimitError(
                        f"GitHub API rate limit exceeded (resets at {reset_str}). Add a GitHub token in Settings for 5,000 req/hr.",
                        reset_epoch=reset_epoch,
                    ) from err
            raise

        if ttl_seconds > 0 or resp_etag:
            self._write_cache(url, text, etag=resp_etag)
        return text

    def get_json(self, url: str, timeout: int = 15, ttl_seconds: int = 900) -> Dict:
        text = self.get_text(url, timeout=timeout, ttl_seconds=ttl_seconds, is_github_api=True)
        return json.loads(text)

    def get_rate_limit_status(self) -> Dict:
        res = dict(self.rate_limit)
        res["has_token"] = self.has_token
        if res.get("reset_epoch"):
            res["reset_time_local"] = self._format_reset_time(res["reset_epoch"])
        return res
