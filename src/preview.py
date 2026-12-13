"""Pre-install add-on preview and screenshot gallery extraction from GitHub."""

from __future__ import annotations

import base64
import json
import posixpath
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, List, Optional

from src.github_client import GitHubRateLimitError
from src.screener import validate_install_target, validate_repo_slug

MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_IMG_RE = re.compile(r"<img\b[^>]*\bsrc=[\"']([^\"']+)[\"'][^>]*>", re.IGNORECASE)
HTML_ALT_RE = re.compile(r"\balt=[\"']([^\"']*)[\"']", re.IGNORECASE)
HTML_TAG_RE = re.compile(r"<[^>]+>")

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
BADGE_SUBSTRINGS = (
    "shields.io",
    "badgen.net",
    "badge.svg",
    "/actions/workflows/",
    "codecov.io",
    "coveralls.io",
    "travis-ci.",
    "circleci.com",
    "buymeacoffee.com",
    "ko-fi.com",
    "patreon.com",
    "paypal.com",
    "discord.com/api/guilds/",
    "discordapp.com/api/guilds/",
    "wago.io/assets",
    "curseforge.com/images",
)


BBCODE_TAG_RE = re.compile(r"\[/?[A-Za-z*]+(?:=[^\]]*)?\]")


def strip_bbcode(text: str, max_chars: int = 900) -> str:
    cleaned = BBCODE_TAG_RE.sub("", text or "").replace("\r\n", "\n").strip()
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    out = "\n".join(lines)
    if len(out) > max_chars:
        out = out[: max_chars - 3].rstrip() + "..."
    return out


def normalize_repo_input(raw_input: str) -> str:
    """Normalize a GitHub/WoWInterface/Tukui URL or slug into a validated install target."""
    text = (raw_input or "").strip()
    if not text:
        raise ValueError("Repository URL or add-on identifier is required.")

    low = text.lower()
    if low.startswith(("wowi:", "tukui:")):
        return validate_install_target(text)

    if "://" in text or low.startswith(("github.com/", "www.github.com/", "wowinterface.com/", "www.wowinterface.com/", "tukui.org/", "www.tukui.org/")):
        if not low.startswith(("http://", "https://")):
            text = "https://" + text
        parsed = urllib.parse.urlparse(text)
        host = (parsed.hostname or "").lower()
        if host in {"wowinterface.com", "www.wowinterface.com"}:
            m = re.search(r"info(\d+)", parsed.path, re.IGNORECASE)
            if not m:
                raise ValueError(f"Could not extract WoWInterface add-on ID from URL: {raw_input}")
            return validate_install_target(f"wowi:{m.group(1)}")
        if host in {"tukui.org", "www.tukui.org"}:
            parts = [p for p in parsed.path.strip("/").split("/") if p]
            if not parts:
                raise ValueError(f"Could not extract Tukui add-on slug from URL: {raw_input}")
            return validate_install_target(f"tukui:{parts[-1].lower()}")
        if host not in {"github.com", "www.github.com"}:
            raise ValueError("Only GitHub, WoWInterface, and Tukui URLs or slugs are supported.")
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if len(parts) < 2:
            raise ValueError(f"Could not extract owner/repo from URL: {raw_input}")
        owner, repo_name = parts[0], parts[1]
        if repo_name.endswith(".git"):
            repo_name = repo_name[:-4]
        text = f"{owner}/{repo_name}"
    else:
        text = text.strip("/")
        if text.endswith(".git"):
            text = text[:-4]

    return validate_repo_slug(text)


def _is_badge_url(url: str) -> bool:
    low = url.lower()
    return any(token in low for token in BADGE_SUBSTRINGS)


def _resolve_image_url(raw_url: str, repo: str, branch: str) -> Optional[str]:
    url = (raw_url or "").strip().strip("<>")
    if not url or url.startswith("data:") or _is_badge_url(url):
        return None

    if url.startswith("//"):
        url = "https:" + url

    if url.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme == "http":
            url = "https://" + url[len("http://"):]
        if host in {"github.com", "www.github.com"}:
            parts = [p for p in parsed.path.strip("/").split("/") if p]
            # Convert github.com/owner/repo/blob/branch/path -> raw.githubusercontent.com/...
            if len(parts) >= 5 and parts[2] in {"blob", "raw"}:
                owner, name, _, ref = parts[0], parts[1], parts[2], parts[3]
                rel = "/".join(parts[4:])
                return f"https://raw.githubusercontent.com/{owner}/{name}/{ref}/{rel}"
        return url

    # Relative path inside the repository
    clean_rel = url.lstrip("./").lstrip("/")
    if not clean_rel:
        return None
    return f"https://raw.githubusercontent.com/{repo}/{urllib.parse.quote(branch)}/{clean_rel}"


def _extract_images_from_markdown(md_text: str, repo: str, branch: str, source: str) -> List[Dict[str, str]]:
    found: List[Dict[str, str]] = []
    if not md_text:
        return found

    for alt, raw_url in MD_IMAGE_RE.findall(md_text):
        resolved = _resolve_image_url(raw_url, repo, branch)
        if resolved:
            found.append({
                "url": resolved,
                "alt": (alt or "").strip() or posixpath.basename(urllib.parse.urlparse(resolved).path) or "Preview",
                "source": source,
            })

    for match in HTML_IMG_RE.finditer(md_text):
        tag_html = match.group(0)
        raw_url = match.group(1)
        resolved = _resolve_image_url(raw_url, repo, branch)
        if resolved:
            alt_m = HTML_ALT_RE.search(tag_html)
            alt = alt_m.group(1).strip() if alt_m else ""
            found.append({
                "url": resolved,
                "alt": alt or posixpath.basename(urllib.parse.urlparse(resolved).path) or "Preview",
                "source": source,
            })

    return found


def _summarize_markdown(md_text: str, max_chars: int = 900) -> str:
    if not md_text:
        return ""
    # Remove markdown images and HTML tags for a clean text summary
    cleaned = MD_IMAGE_RE.sub("", md_text)
    cleaned = HTML_TAG_RE.sub(" ", cleaned)
    lines = []
    for line in cleaned.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("[!["):
            continue
        lines.append(s)
    text = "\n".join(lines).strip()
    if len(text) > max_chars:
        text = text[: max_chars - 3].rstrip() + "..."
    return text


class AddonPreviewService:
    """Fetches pre-install preview metadata, README screenshots, and release notes."""

    def __init__(
        self,
        headers: Optional[Dict[str, str]] = None,
        http_get_bytes: Optional[Callable[[str], bytes]] = None,
        http_get_json: Optional[Callable[[str], Dict]] = None,
    ):
        self.headers = headers or {
            "Accept": "application/vnd.github+json",
            "User-Agent": "WoW-Addon-Hub/1.0",
        }
        self._http_get_bytes = http_get_bytes or self._default_get_bytes
        self._custom_get_json = http_get_json

    def _default_get_bytes(self, url: str) -> bytes:
        req = urllib.request.Request(url, headers=self.headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.read(2 * 1024 * 1024)

    def _get_json(self, url: str) -> Dict:
        if self._custom_get_json is not None:
            return self._custom_get_json(url)
        return json.loads(self._http_get_bytes(url).decode("utf-8", errors="replace"))

    def _fetch_raw_readme(self, repo: str, branches: tuple) -> tuple:
        for branch in branches:
            for filename in ("README.md", "readme.md", "Readme.md"):
                raw_url = f"https://raw.githubusercontent.com/{repo}/{urllib.parse.quote(branch)}/{filename}"
                try:
                    text = self._http_get_bytes(raw_url).decode("utf-8", errors="replace")
                    if text.strip():
                        return text, ("main" if branch == "HEAD" else branch)
                except Exception:
                    continue
        return "", "main"

    def get_preview(self, repo_input: str) -> Dict:
        repo = normalize_repo_input(repo_input)
        rate_limit_notice = ""
        meta: Dict = {}
        try:
            meta = self._get_json(f"https://api.github.com/repos/{repo}")
        except GitHubRateLimitError as err:
            rate_limit_notice = str(err)
        except urllib.error.HTTPError as err:
            if err.code in (403, 429):
                rate_limit_notice = f"GitHub API rate limit reached (HTTP {err.code}). Showing README fallback preview."
            else:
                raise ValueError(f"Unable to load repository {repo}: HTTP {err.code} {err.reason}") from err

        if rate_limit_notice:
            readme_text, branch_guess = self._fetch_raw_readme(repo, ("HEAD", "main", "master"))
            images = _extract_images_from_markdown(readme_text, repo, branch_guess, "readme")
            if not readme_text and not images:
                raise ValueError(rate_limit_notice)
            owner, repo_name = repo.split("/", 1)
            return {
                "repo": repo,
                "name": repo_name,
                "author": owner,
                "description": rate_limit_notice,
                "html_url": f"https://github.com/{repo}",
                "homepage": "",
                "stars": 0,
                "forks": 0,
                "license": "",
                "topics": [],
                "latest_version": "",
                "has_zip_release": True,
                "release_notes": "",
                "readme_excerpt": _summarize_markdown(readme_text, max_chars=800),
                "toc_manifests": [],
                "images": images[:12],
                "rate_limited": True,
                "rate_limit_notice": rate_limit_notice,
            }

        default_branch = meta.get("default_branch") or "main"
        release_info: Dict = {}
        try:
            release_info = self._get_json(f"https://api.github.com/repos/{repo}/releases/latest")
        except Exception:
            release_info = {}

        # Prefer raw.githubusercontent.com for README (does not consume 60/hr api.github.com quota)
        readme_text, _ = self._fetch_raw_readme(repo, (default_branch,))
        if not readme_text:
            try:
                readme_meta = self._get_json(f"https://api.github.com/repos/{repo}/readme")
                if readme_meta.get("encoding") == "base64" and readme_meta.get("content"):
                    readme_text = base64.b64decode(readme_meta["content"]).decode("utf-8", errors="replace")
                elif readme_meta.get("download_url"):
                    readme_text = self._http_get_bytes(readme_meta["download_url"]).decode("utf-8", errors="replace")
            except Exception:
                readme_text = ""

        images: List[Dict[str, str]] = []
        seen_urls = set()

        def add_images(items: List[Dict[str, str]]) -> None:
            for item in items:
                u = item["url"]
                if u not in seen_urls:
                    seen_urls.add(u)
                    images.append(item)

        add_images(_extract_images_from_markdown(release_info.get("body") or "", repo, default_branch, "release"))
        add_images(_extract_images_from_markdown(readme_text, repo, default_branch, "readme"))

        toc_manifests: List[str] = []
        try:
            tree_data = self._get_json(
                f"https://api.github.com/repos/{repo}/git/trees/{urllib.parse.quote(default_branch)}?recursive=1"
            )
            blobs = [e.get("path", "") for e in tree_data.get("tree", []) if e.get("type") == "blob"]
            toc_manifests = sorted(p for p in blobs if p.lower().endswith(".toc"))[:20]

            if len(images) < 4:
                media_candidates = []
                for path in blobs:
                    low = path.lower()
                    _, ext = posixpath.splitext(low)
                    if ext not in IMAGE_EXTENSIONS:
                        continue
                    if any(
                        kw in low
                        for kw in ("screenshot", "preview", "demo", "showcase", "images/", "media/", "docs/")
                    ):
                        media_candidates.append(path)
                for path in media_candidates[:8]:
                    resolved = _resolve_image_url(path, repo, default_branch)
                    if resolved:
                        add_images([{
                            "url": resolved,
                            "alt": posixpath.basename(path),
                            "source": "repo_media",
                        }])
        except Exception:
            pass

        assets = release_info.get("assets", []) if release_info else []
        zip_assets = [a.get("name") for a in assets if a.get("name", "").lower().endswith(".zip")]

        return {
            "repo": repo,
            "name": meta.get("name") or repo.split("/")[-1],
            "author": (meta.get("owner") or {}).get("login") or repo.split("/")[0],
            "description": meta.get("description") or "GitHub World of Warcraft add-on",
            "html_url": meta.get("html_url") or f"https://github.com/{repo}",
            "homepage": meta.get("homepage") or "",
            "stars": int(meta.get("stargazers_count") or 0),
            "forks": int(meta.get("forks_count") or 0),
            "license": (meta.get("license") or {}).get("spdx_id") or "",
            "topics": meta.get("topics") or [],
            "latest_version": release_info.get("tag_name") or "",
            "has_zip_release": bool(zip_assets),
            "release_notes": _summarize_markdown(release_info.get("body") or "", max_chars=700),
            "readme_excerpt": _summarize_markdown(readme_text, max_chars=800),
            "toc_manifests": toc_manifests,
            "images": images[:12],
        }

    def get_wowi_preview(self, details: Dict) -> Dict:
        images = []
        for im in details.get("images") or []:
            if not isinstance(im, dict):
                continue
            url = im.get("imageUrl") or im.get("thumbUrl")
            if url:
                images.append({
                    "url": url,
                    "alt": (im.get("description") or "WoWInterface Screenshot").strip(),
                    "source": "wowi",
                })
        overview = strip_bbcode(details.get("description") or "", max_chars=800)
        changelog = strip_bbcode(details.get("changelog") or "", max_chars=500)
        return {
            "repo": details["target"],
            "name": details["title"],
            "author": details["author"],
            "description": f"WoWInterface Add-on ({details.get('downloads', 0):,} downloads)",
            "html_url": f"https://www.wowinterface.com/downloads/info{details['id']}.html",
            "homepage": "",
            "stars": int(details.get("favorites") or 0),
            "forks": 0,
            "license": "",
            "topics": [],
            "latest_version": details.get("version") or "",
            "has_zip_release": bool(details.get("download_url")),
            "release_notes": changelog or overview,
            "readme_excerpt": overview,
            "toc_manifests": details.get("toc_paths") or [],
            "images": images[:12],
        }

    def get_tukui_preview(self, details: Dict) -> Dict:
        images = []
        seen = set()
        for url in [details.get("screenshot_url")] + list(details.get("gallery_url") or []):
            if url and url not in seen:
                seen.add(url)
                images.append({
                    "url": url,
                    "alt": f"{details['name']} Screenshot",
                    "source": "tukui",
                })
        desc_text = _summarize_markdown(details.get("desc") or details.get("small_desc") or "", max_chars=900)
        return {
            "repo": details["target"],
            "name": details["name"],
            "author": details["author"],
            "description": details.get("small_desc") or "Tukui / ElvUI Suite",
            "html_url": details.get("web_url") or "",
            "homepage": details.get("web_url") or "",
            "stars": 0,
            "forks": 0,
            "license": "",
            "topics": details.get("flavors") or [],
            "latest_version": details.get("version") or "",
            "has_zip_release": bool(details.get("download_url")),
            "release_notes": desc_text,
            "readme_excerpt": desc_text,
            "toc_manifests": details.get("directories") or [],
            "images": images[:12],
        }
