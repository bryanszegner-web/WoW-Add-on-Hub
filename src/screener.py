"""Security and privacy screening for World of Warcraft add-ons.

Performs two-stage screening:
1. Pre-download screening of GitHub repository metadata, release asset URLs,
   and repository file tree BEFORE downloading any release archive bytes.
2. Pre-extraction in-memory screening of downloaded .zip archives for zip-slip,
   zip bombs, executable/binary payloads, credential files, and suspicious
   Lua/XML/TOC privacy or security patterns BEFORE touching Interface/AddOns.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import posixpath
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
WOWI_SLUG_RE = re.compile(r"^wowi:\d+$", re.IGNORECASE)
TUKUI_SLUG_RE = re.compile(r"^tukui:[a-z0-9_-]+$", re.IGNORECASE)

TRUSTED_DOWNLOAD_HOSTS = {
    "github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}

TRUSTED_WOWI_HOSTS = {
    "cdn.wowinterface.com",
    "www.wowinterface.com",
    "wowinterface.com",
}

TRUSTED_TUKUI_HOSTS = {
    "api.tukui.org",
    "tukui.org",
    "www.tukui.org",
}

MAX_ARCHIVE_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_UNCOMPRESSED_BYTES = 250 * 1024 * 1024  # 250 MB
MAX_ARCHIVE_FILES = 5000
MAX_COMPRESSION_RATIO = 100.0

BLOCKED_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".psm1", ".psd1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".msi", ".msp",
    ".scr", ".com", ".pif", ".hta", ".cpl", ".jar", ".py", ".pyc",
    ".pyo", ".sh", ".bash", ".zsh", ".so", ".dylib", ".app", ".dmg",
    ".pkg", ".lnk", ".reg", ".inf", ".sys", ".drv", ".ocx", ".bin",
}

ALLOWED_ADDON_EXTENSIONS = {
    ".lua", ".toc", ".xml", ".txt", ".md", ".rst",
    ".tga", ".blp", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ogg", ".mp3", ".wav", ".flac",
    ".ttf", ".otf",
    ".json", ".yml", ".yaml", ".csv",
    ".pkgmeta", ".luacheckrc", ".gitignore", ".gitattributes", ".editorconfig",
}

ALLOWED_EXTENSIONLESS_NAMES = {
    "license", "licence", "readme", "changelog", "changes",
    "authors", "credits", "copying", "notice", "makefile",
}

SENSITIVE_FILENAMES = {
    ".env", ".env.local", ".env.production", "id_rsa", "id_ed25519",
    "id_dsa", "credentials.json", "secrets.json", ".netrc", ".npmrc", ".pypirc",
}

SENSITIVE_EXTENSIONS = {".pem", ".key", ".pfx", ".p12", ".kdbx", ".keystore"}

CRITICAL_LUA_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    (
        "webhook_exfil",
        re.compile(r"https?://(?:ptb\.|canary\.)?(?:discord(?:app)?\.com)/api/webhooks/", re.IGNORECASE),
        "Embedded Discord webhook URL detected (common data/credential exfiltration vector).",
    ),
    (
        "raw_ip_url",
        re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|\b)"),
        "Embedded raw IP address URL detected.",
    ),
    (
        "char_obfuscation",
        re.compile(r"string\.char\s*\((?:\s*(?:0x[0-9a-fA-F]+|\d+)\s*,){19,}", re.IGNORECASE),
        "Heavily obfuscated string.char(...) byte payload detected.",
    ),
    (
        "hex_obfuscation",
        re.compile(r"(?:\\x[0-9a-fA-F]{2}){24,}|(?:\\\d{2,3}){24,}"),
        "Heavily obfuscated escaped byte string detected.",
    ),
]

CAUTION_LUA_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    (
        "os_escape",
        re.compile(r"\b(?:os\.execute|io\.popen|io\.open|package\.loadlib|ffi\.cdef|ffi\.load)\s*\(", re.IGNORECASE),
        "Non-WoW Lua OS/file call detected (blocked by WoW sandbox; common in shared CLI libraries like LibDeflate).",
    ),
    (
        "dynamic_exec",
        re.compile(r"\b(?:loadstring|RunScript|setfenv|getfenv)\s*\("),
        "Dynamic Lua code execution/environment call detected.",
    ),
    (
        "outbound_comms",
        re.compile(r"\b(?:SendMail|BNSendWhisper|SendChatMessage|C_ChatInfo\.SendAddonMessage)\s*\("),
        "In-game messaging/mail API usage detected (review if unexpected for this add-on).",
    ),
    (
        "social_data_read",
        re.compile(r"\b(?:BNGetInfo|GetGuildRosterInfo|C_BattleNet\.GetAccountInfoByID)\s*\("),
        "Reads Battle.net or guild social/roster metadata.",
    ),
]

EXTERNAL_URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)(?:/[^\s\"'<>]*)?", re.IGNORECASE)
SAFE_DOC_DOMAINS = {
    "github.com",
    "raw.githubusercontent.com",
    "curseforge.com",
    "www.curseforge.com",
    "wago.io",
    "wowace.com",
    "www.wowace.com",
    "wowinterface.com",
    "www.wowinterface.com",
    "wowpedia.fandom.com",
    "warcraft.wiki.gg",
}


@dataclass
class ScreeningFinding:
    severity: str  # "critical" | "warning" | "info"
    category: str
    message: str
    detail: str = ""


@dataclass
class ScreeningReport:
    repo: str
    stage: str  # "pre_download" | "archive"
    verdict: str  # "SAFE" | "CAUTION" | "BLOCKED"
    passed: bool
    requires_confirmation: bool
    summary: str
    trust_signals: Dict = field(default_factory=dict)
    findings: List[ScreeningFinding] = field(default_factory=list)

    def to_dict(self) -> Dict:
        data = asdict(self)
        return data


def validate_repo_slug(repo: str) -> str:
    cleaned = repo.strip().strip("/")
    if not REPO_SLUG_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid GitHub repository identifier: {repo!r}")
    return cleaned


def validate_install_target(target: str) -> str:
    cleaned = (target or "").strip().strip("/")
    if ".." in cleaned:
        raise ValueError(f"Invalid add-on identifier: {target!r}")
    if WOWI_SLUG_RE.match(cleaned) or TUKUI_SLUG_RE.match(cleaned):
        return cleaned.lower()
    if REPO_SLUG_RE.match(cleaned):
        return cleaned
    raise ValueError(f"Invalid add-on identifier: {target!r}")


def is_trusted_download_url(url: str, provider: str = "github") -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https":
        return False
    if provider == "wowi":
        return host in TRUSTED_WOWI_HOSTS
    if provider == "tukui":
        return host in TRUSTED_TUKUI_HOSTS
    return host in TRUSTED_DOWNLOAD_HOSTS


def _classify_filename(rel_path: str) -> Tuple[Optional[str], str, str]:
    """Return (severity, category, message) if a file path is blocked or unusual."""
    norm = rel_path.replace("\\", "/").strip("/")
    base = posixpath.basename(norm).lower()
    _, ext = posixpath.splitext(base)

    if base in SENSITIVE_FILENAMES or ext in SENSITIVE_EXTENSIONS:
        return (
            "critical",
            "sensitive_file",
            f"Sensitive credential or key file detected: {norm}",
        )
    if ext in BLOCKED_EXTENSIONS:
        return (
            "critical",
            "executable_payload",
            f"Executable or OS script file is not permitted in a WoW add-on: {norm}",
        )
    if ext:
        if ext not in ALLOWED_ADDON_EXTENSIONS:
            return (
                "warning",
                "unusual_file_type",
                f"Unusual file extension ({ext}) in add-on package: {norm}",
            )
    else:
        if base not in ALLOWED_EXTENSIONLESS_NAMES and not base.startswith("."):
            return (
                "warning",
                "unusual_file_type",
                f"Unrecognized extensionless file in add-on package: {norm}",
            )
    return (None, "", "")


def _compute_verdict(findings: List[ScreeningFinding], repo: str, stage: str, trust_signals: Dict) -> ScreeningReport:
    has_critical = any(f.severity == "critical" for f in findings)
    has_warning = any(f.severity == "warning" for f in findings)

    if has_critical:
        verdict = "BLOCKED"
        passed = False
        requires_confirmation = False
        crit_count = sum(1 for f in findings if f.severity == "critical")
        summary = f"Blocked: {crit_count} critical security/privacy issue(s) found."
    elif has_warning:
        verdict = "CAUTION"
        passed = True
        requires_confirmation = True
        warn_count = sum(1 for f in findings if f.severity == "warning")
        summary = f"Caution: {warn_count} privacy/hygiene warning(s) detected. Review before installing."
    else:
        verdict = "SAFE"
        passed = True
        requires_confirmation = False
        summary = "Passed all pre-download and privacy/security checks."

    return ScreeningReport(
        repo=repo,
        stage=stage,
        verdict=verdict,
        passed=passed,
        requires_confirmation=requires_confirmation,
        summary=summary,
        trust_signals=trust_signals,
        findings=findings,
    )


class AddonSecurityScreener:
    """Screens WoW add-on repositories and downloaded zip archives."""

    def __init__(self, headers: Optional[Dict[str, str]] = None, http_get_json: Optional[Callable[[str], Dict]] = None):
        self.headers = headers or {
            "Accept": "application/vnd.github+json",
            "User-Agent": "WoW-Addon-Hub/1.0",
        }
        self._http_get_json = http_get_json or self._default_get_json

    def _default_get_json(self, url: str) -> Dict:
        req = urllib.request.Request(url, headers=self.headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def screen_github_repo(self, repo: str, release_info: Optional[Dict] = None) -> ScreeningReport:
        """Screen repository metadata, release asset, and remote tree BEFORE downloading the zip."""
        repo = validate_repo_slug(repo)
        findings: List[ScreeningFinding] = []
        trust_signals: Dict = {"repo": repo}

        try:
            meta = self._http_get_json(f"https://api.github.com/repos/{repo}")
        except urllib.error.HTTPError as err:
            raise ValueError(f"Unable to inspect repository {repo}: HTTP {err.code} {err.reason}") from err

        if meta.get("disabled"):
            findings.append(ScreeningFinding("critical", "repo_disabled", "Repository is disabled by GitHub."))
        if meta.get("archived"):
            findings.append(ScreeningFinding("warning", "repo_archived", "Repository is archived and may be unmaintained."))

        stars = int(meta.get("stargazers_count") or 0)
        forks = int(meta.get("forks_count") or 0)
        created_at = meta.get("created_at") or ""
        topics = [t.lower() for t in (meta.get("topics") or [])]
        default_branch = meta.get("default_branch") or "main"

        trust_signals.update({
            "stars": stars,
            "forks": forks,
            "archived": bool(meta.get("archived")),
            "created_at": created_at,
            "topics": topics,
            "license": (meta.get("license") or {}).get("spdx_id"),
        })

        if created_at:
            try:
                created_dt = dt.datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                age_days = (dt.datetime.now(dt.timezone.utc) - created_dt).days
                trust_signals["age_days"] = age_days
                if age_days < 14:
                    findings.append(
                        ScreeningFinding(
                            "warning",
                            "new_repository",
                            f"Repository is very new ({age_days} day(s) old).",
                        )
                    )
            except ValueError:
                pass

        if stars == 0 and forks < 2:
            findings.append(
                ScreeningFinding(
                    "warning",
                    "low_community_vetting",
                    "Repository has 0 stars and minimal community vetting.",
                )
            )

        if release_info:
            download_url = release_info.get("download_url", "")
            asset_size = int(release_info.get("asset_size") or 0)
            trust_signals["asset_name"] = release_info.get("asset_name")
            trust_signals["asset_size_bytes"] = asset_size

            if not is_trusted_download_url(download_url):
                findings.append(
                    ScreeningFinding(
                        "critical",
                        "untrusted_download_url",
                        "Release download URL does not point to a trusted GitHub HTTPS host.",
                        detail=download_url,
                    )
                )
            if asset_size > MAX_ARCHIVE_BYTES:
                findings.append(
                    ScreeningFinding(
                        "critical",
                        "oversized_asset",
                        f"Release archive exceeds {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB safety limit.",
                        detail=f"{asset_size} bytes",
                    )
                )

        # Inspect repository file tree via GitHub API before downloading the zip
        try:
            tree_ref = (release_info or {}).get("version") or default_branch
            tree_data = self._http_get_json(f"https://api.github.com/repos/{repo}/git/trees/{urllib.parse.quote(tree_ref)}?recursive=1")
            tree_entries = [e.get("path", "") for e in tree_data.get("tree", []) if e.get("type") == "blob"]
            trust_signals["tree_files_checked"] = len(tree_entries)

            has_toc = any(p.lower().endswith(".toc") for p in tree_entries)
            trust_signals["repo_has_toc"] = has_toc
            if tree_entries and not has_toc:
                findings.append(
                    ScreeningFinding(
                        "warning",
                        "no_toc_in_repo",
                        "No .toc manifest found in repository tree (archive will still be inspected).",
                    )
                )

            tree_exec_paths: List[str] = []
            tree_sensitive_paths: List[str] = []
            for path in tree_entries:
                sev, cat, _ = _classify_filename(path)
                if sev == "critical":
                    if cat == "sensitive_file":
                        tree_sensitive_paths.append(path)
                    else:
                        tree_exec_paths.append(path)

            if tree_sensitive_paths:
                sample = ", ".join(tree_sensitive_paths[:5])
                findings.append(
                    ScreeningFinding(
                        "warning",
                        "repo_tree_sensitive_files",
                        f"Source repository contains {len(tree_sensitive_paths)} sensitive/key file(s) (release .zip will still be strictly screened).",
                        detail=sample,
                    )
                )
            if tree_exec_paths:
                sample = ", ".join(tree_exec_paths[:5])
                findings.append(
                    ScreeningFinding(
                        "warning",
                        "repo_tree_executables",
                        f"Source repository contains {len(tree_exec_paths)} executable/script file(s) (often CI/build tooling excluded from releases; release .zip will still be strictly screened).",
                        detail=sample,
                    )
                )
        except Exception:
            trust_signals["tree_files_checked"] = 0

        return _compute_verdict(findings, repo=repo, stage="pre_download", trust_signals=trust_signals)

    def screen_wowi_addon(self, target: str, details: Dict) -> ScreeningReport:
        """Screen WoWInterface metadata and download URL BEFORE downloading the zip."""
        target = validate_install_target(target)
        findings: List[ScreeningFinding] = []
        download_url = details.get("download_url") or ""
        downloads = int(details.get("downloads") or 0)
        favorites = int(details.get("favorites") or 0)

        trust_signals: Dict = {
            "repo": target,
            "latest_version": details.get("version"),
            "downloads": downloads,
            "stars": favorites,
            "checksum_md5": bool(details.get("checksum")),
        }

        if not is_trusted_download_url(download_url, provider="wowi"):
            findings.append(
                ScreeningFinding(
                    "critical",
                    "untrusted_download_url",
                    "WoWInterface download URL does not point to a trusted WoWInterface HTTPS host.",
                    detail=download_url,
                )
            )
        if downloads < 50:
            findings.append(
                ScreeningFinding(
                    "warning",
                    "low_community_vetting",
                    f"WoWInterface add-on has low download count ({downloads}).",
                )
            )
        return _compute_verdict(findings, repo=target, stage="pre_download", trust_signals=trust_signals)

    def screen_tukui_addon(self, target: str, details: Dict) -> ScreeningReport:
        """Screen Tukui metadata and download URL BEFORE downloading the zip."""
        target = validate_install_target(target)
        findings: List[ScreeningFinding] = []
        download_url = details.get("download_url") or ""
        trust_signals: Dict = {
            "repo": target,
            "latest_version": details.get("version"),
        }
        if not is_trusted_download_url(download_url, provider="tukui"):
            findings.append(
                ScreeningFinding(
                    "critical",
                    "untrusted_download_url",
                    "Tukui download URL does not point to a trusted Tukui HTTPS host.",
                    detail=download_url,
                )
            )
        return _compute_verdict(findings, repo=target, stage="pre_download", trust_signals=trust_signals)

    def screen_zip_bytes(self, repo: str, zip_bytes: bytes) -> ScreeningReport:
        """Screen downloaded zip bytes in memory BEFORE extracting to disk."""
        repo = validate_install_target(repo)
        findings: List[ScreeningFinding] = []
        trust_signals: Dict = {"repo": repo, "archive_bytes": len(zip_bytes)}

        if len(zip_bytes) > MAX_ARCHIVE_BYTES:
            findings.append(
                ScreeningFinding(
                    "critical",
                    "oversized_archive",
                    f"Downloaded archive exceeds {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB limit.",
                )
            )
            return _compute_verdict(findings, repo=repo, stage="archive", trust_signals=trust_signals)

        try:
            zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
        except zipfile.BadZipFile as err:
            findings.append(ScreeningFinding("critical", "invalid_zip", f"Corrupt or invalid zip archive: {err}"))
            return _compute_verdict(findings, repo=repo, stage="archive", trust_signals=trust_signals)

        with zf:
            infos = zf.infolist()
            trust_signals["file_count"] = len(infos)
            if len(infos) > MAX_ARCHIVE_FILES:
                findings.append(
                    ScreeningFinding(
                        "critical",
                        "zip_bomb_file_count",
                        f"Archive contains {len(infos)} entries, exceeding limit of {MAX_ARCHIVE_FILES}.",
                    )
                )
                return _compute_verdict(findings, repo=repo, stage="archive", trust_signals=trust_signals)

            total_uncompressed = sum(max(0, info.file_size) for info in infos)
            total_compressed = max(1, sum(max(0, info.compress_size) for info in infos))
            ratio = total_uncompressed / total_compressed
            trust_signals["uncompressed_bytes"] = total_uncompressed
            trust_signals["compression_ratio"] = round(ratio, 2)

            if total_uncompressed > MAX_UNCOMPRESSED_BYTES or (
                total_uncompressed > 10 * 1024 * 1024 and ratio > MAX_COMPRESSION_RATIO
            ):
                findings.append(
                    ScreeningFinding(
                        "critical",
                        "zip_bomb",
                        "Archive failed zip-bomb safety limits (excessive uncompressed size or ratio).",
                        detail=f"uncompressed={total_uncompressed}, ratio={ratio:.1f}",
                    )
                )
                return _compute_verdict(findings, repo=repo, stage="archive", trust_signals=trust_signals)

            toc_count = 0
            seen_warning_keys = set()

            for info in infos:
                name = info.filename
                # Symlink detection (Unix mode bits in external_attr upper 16 bits)
                unix_mode = info.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    findings.append(
                        ScreeningFinding("critical", "symlink_entry", f"Symlinks are not allowed in add-on archives: {name}")
                    )
                    continue

                # Zip-slip / path traversal check
                normalized = name.replace("\\", "/")
                if (
                    normalized.startswith("/")
                    or ":" in normalized.split("/")[0]
                    or ".." in normalized.split("/")
                ):
                    findings.append(
                        ScreeningFinding("critical", "path_traversal", f"Unsafe path traversal entry in zip: {name}")
                    )
                    continue

                if info.is_dir():
                    continue

                if normalized.lower().endswith(".toc"):
                    toc_count += 1

                sev, cat, msg = _classify_filename(normalized)
                if sev == "critical":
                    findings.append(ScreeningFinding(sev, cat, msg, detail=normalized))
                    continue
                if sev == "warning":
                    wkey = (cat, posixpath.splitext(normalized.lower())[1])
                    if wkey not in seen_warning_keys:
                        seen_warning_keys.add(wkey)
                        findings.append(ScreeningFinding(sev, cat, msg, detail=normalized))

                # Scan text/code files (.lua, .toc, .xml) up to 2 MB each
                ext = posixpath.splitext(normalized.lower())[1]
                if ext in {".lua", ".toc", ".xml"} and info.file_size <= 2 * 1024 * 1024:
                    raw = zf.read(info)
                    text = raw.decode("utf-8", errors="ignore")
                    self._scan_source_text(normalized, ext, text, findings, seen_warning_keys)

            trust_signals["toc_count"] = toc_count
            if toc_count == 0:
                findings.append(
                    ScreeningFinding(
                        "critical",
                        "missing_toc",
                        "Archive contains no .toc manifest files and does not appear to be a valid WoW add-on.",
                    )
                )

        return _compute_verdict(findings, repo=repo, stage="archive", trust_signals=trust_signals)

    def _scan_source_text(
        self,
        filepath: str,
        ext: str,
        text: str,
        findings: List[ScreeningFinding],
        seen_warning_keys: set,
    ) -> None:
        for cat, pattern, msg in CRITICAL_LUA_PATTERNS:
            match = pattern.search(text)
            if match:
                findings.append(
                    ScreeningFinding(
                        "critical",
                        cat,
                        f"{msg} ({filepath})",
                        detail=match.group(0)[:120],
                    )
                )

        if ext == ".lua":
            for cat, pattern, msg in CAUTION_LUA_PATTERNS:
                match = pattern.search(text)
                if match:
                    wkey = (cat, filepath)
                    if wkey not in seen_warning_keys:
                        seen_warning_keys.add(wkey)
                        findings.append(
                            ScreeningFinding(
                                "warning",
                                cat,
                                f"{msg} ({filepath})",
                                detail=match.group(0)[:120],
                            )
                        )

            for match in EXTERNAL_URL_RE.finditer(text):
                domain = match.group(1).lower()
                if domain not in SAFE_DOC_DOMAINS and not domain.endswith(".github.io"):
                    wkey = ("external_url", domain)
                    if wkey not in seen_warning_keys:
                        seen_warning_keys.add(wkey)
                        findings.append(
                            ScreeningFinding(
                                "warning",
                                "external_url",
                                f"External URL domain referenced in Lua source: {domain} ({filepath})",
                                detail=match.group(0)[:120],
                            )
                        )
