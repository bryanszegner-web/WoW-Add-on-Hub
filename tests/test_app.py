import io
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.screener import (  # noqa: E402
    AddonSecurityScreener,
    is_trusted_download_url,
    validate_repo_slug,
)


def _make_zip(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_repo_slug_and_url_validation():
    assert validate_repo_slug("owner/my-addon.wow") == "owner/my-addon.wow"
    with pytest.raises(ValueError):
        validate_repo_slug("../evil")
    with pytest.raises(ValueError):
        validate_repo_slug("owner/repo/extra")
    with pytest.raises(ValueError):
        validate_repo_slug("owner/repo?foo=1")

    assert is_trusted_download_url("https://github.com/owner/repo/releases/download/v1/a.zip")
    assert is_trusted_download_url("https://objects.githubusercontent.com/some/file.zip")
    assert not is_trusted_download_url("http://github.com/owner/repo/a.zip")
    assert not is_trusted_download_url("https://evil.example.com/a.zip")


def test_pre_download_repo_screening():
    def fake_get_clean(url):
        if url.endswith("/repos/alice/CoolAddon"):
            return {
                "disabled": False,
                "archived": False,
                "stargazers_count": 42,
                "forks_count": 5,
                "created_at": "2022-01-01T00:00:00Z",
                "default_branch": "main",
                "license": {"spdx_id": "MIT"},
            }
        return {
            "tree": [
                {"type": "blob", "path": "CoolAddon/CoolAddon.toc"},
                {"type": "blob", "path": "CoolAddon/Core.lua"},
            ]
        }

    screener = AddonSecurityScreener(http_get_json=fake_get_clean)
    rep = screener.screen_github_repo(
        "alice/CoolAddon",
        release_info={
            "version": "v1.0.0",
            "asset_name": "CoolAddon-1.0.0.zip",
            "asset_size": 10240,
            "download_url": "https://github.com/alice/CoolAddon/releases/download/v1.0.0/CoolAddon-1.0.0.zip",
        },
    )
    assert rep.verdict == "SAFE"
    assert rep.passed is True

    # Executable inside source repo tree warns (CAUTION) while release zip remains strictly blocked
    def fake_get_exe(url):
        if url.endswith("/repos/mallory/BadAddon"):
            return {
                "disabled": False,
                "archived": False,
                "stargazers_count": 10,
                "forks_count": 2,
                "created_at": "2022-01-01T00:00:00Z",
                "default_branch": "main",
            }
        return {
            "tree": [
                {"type": "blob", "path": "BadAddon/BadAddon.toc"},
                {"type": "blob", "path": "BadAddon/helper.exe"},
            ]
        }

    bad_screener = AddonSecurityScreener(http_get_json=fake_get_exe)
    bad_rep = bad_screener.screen_github_repo(
        "mallory/BadAddon",
        release_info={
            "version": "v1.0.0",
            "asset_name": "BadAddon.zip",
            "asset_size": 1024,
            "download_url": "https://github.com/mallory/BadAddon/releases/download/v1.0.0/BadAddon.zip",
        },
    )
    assert bad_rep.verdict == "CAUTION"
    assert bad_rep.requires_confirmation is True
    assert any(f.category == "repo_tree_executables" for f in bad_rep.findings)

    # Untrusted download URL must still hard-block pre-download
    untrusted_rep = bad_screener.screen_github_repo(
        "mallory/BadAddon",
        release_info={
            "version": "v1.0.0",
            "asset_name": "BadAddon.zip",
            "asset_size": 1024,
            "download_url": "https://evil.example.com/BadAddon.zip",
        },
    )
    assert untrusted_rep.verdict == "BLOCKED"
    assert untrusted_rep.passed is False


def test_archive_screening_blocks_threats_and_warns_on_cautions():
    screener = AddonSecurityScreener()

    safe_zip = _make_zip({
        "SafeAddon/SafeAddon.toc": "## Title: Safe\n## Version: 1.0\n",
        "SafeAddon/Core.lua": "local frame = CreateFrame('Frame')\n",
    })
    assert screener.screen_zip_bytes("alice/SafeAddon", safe_zip).verdict == "SAFE"

    exe_zip = _make_zip({
        "BadAddon/BadAddon.toc": "## Title: Bad\n",
        "BadAddon/stealer.ps1": "Invoke-WebRequest https://evil.test\n",
    })
    assert screener.screen_zip_bytes("mallory/BadAddon", exe_zip).verdict == "BLOCKED"

    traversal_zip = _make_zip({
        "BadAddon/BadAddon.toc": "## Title: Bad\n",
        "../../outside.txt": "pwned",
    })
    rep_trav = screener.screen_zip_bytes("mallory/BadAddon", traversal_zip)
    assert rep_trav.verdict == "BLOCKED"
    assert any(f.category == "path_traversal" for f in rep_trav.findings)

    webhook_zip = _make_zip({
        "LeakAddon/LeakAddon.toc": "## Title: Leak\n",
        "LeakAddon/Core.lua": 'local u = "https://discord.com/api/webhooks/123/abc"\n',
    })
    rep_hook = screener.screen_zip_bytes("mallory/LeakAddon", webhook_zip)
    assert rep_hook.verdict == "BLOCKED"
    assert any(f.category == "webhook_exfil" for f in rep_hook.findings)

    os_escape_zip = _make_zip({
        "EscAddon/EscAddon.toc": "## Title: Esc\n",
        "EscAddon/Core.lua": 'io.open("local.txt")\n',
    })
    rep_os = screener.screen_zip_bytes("bob/EscAddon", os_escape_zip)
    assert rep_os.verdict == "CAUTION"
    assert rep_os.requires_confirmation is True
    assert any(f.category == "os_escape" for f in rep_os.findings)

    no_toc_zip = _make_zip({
        "NotAnAddon/readme.txt": "hello\n",
    })
    assert screener.screen_zip_bytes("mallory/NotAnAddon", no_toc_zip).verdict == "BLOCKED"

    caution_zip = _make_zip({
        "ChatAddon/ChatAddon.toc": "## Title: ChatAddon\n",
        "ChatAddon/Core.lua": 'C_ChatInfo.SendAddonMessage("PREFIX", "hi", "RAID")\n',
    })
    rep_caut = screener.screen_zip_bytes("bob/ChatAddon", caution_zip)
    assert rep_caut.verdict == "CAUTION"
    assert rep_caut.requires_confirmation is True


def test_fastapi_screening_install_and_uninstall(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp_appdata, tempfile.TemporaryDirectory() as wow_tmp:
        monkeypatch.setenv("LOCALAPPDATA", tmp_appdata)
        monkeypatch.setenv("APPDATA", tmp_appdata)

        # Ensure fresh import of main against isolated LOCALAPPDATA
        if "main" in sys.modules:
            del sys.modules["main"]
        import main  # noqa: E402

        addons_dir = Path(wow_tmp) / "_retail_" / "Interface" / "AddOns"
        addons_dir.mkdir(parents=True)

        # Blizzard folder must never be removable
        blizz_dir = addons_dir / "Blizzard_CombatLog"
        blizz_dir.mkdir()

        multi_zip = _make_zip({
            "MultiCore/MultiCore.toc": "## Title: Multi Core\n## Version: 1.0\n## Author: Dev\n",
            "MultiCore/Core.lua": "print('ok')\n",
            "MultiOptions/MultiOptions.toc": "## Title: Multi Options\n## Version: 1.0\n## Author: Dev\n",
        })

        class FakeResp:
            def __init__(self, payload: bytes):
                self._payload = payload

            def read(self, n=-1):
                return self._payload if n == -1 else self._payload[:n]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

        def make_fake_urlopen(stars=50, forks=4, has_exe_in_tree=False):
            def _urlopen(req, timeout=15):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                if url.endswith("/releases/latest"):
                    return FakeResp(json.dumps({
                        "tag_name": "v1.0.0",
                        "assets": [{
                            "name": "Multi-1.0.0.zip",
                            "size": len(multi_zip),
                            "browser_download_url": "https://github.com/dev/Multi/releases/download/v1.0.0/Multi-1.0.0.zip",
                        }],
                    }).encode("utf-8"))
                if "/git/trees/" in url:
                    tree = [{"type": "blob", "path": "MultiCore/MultiCore.toc"}]
                    if has_exe_in_tree:
                        tree.append({"type": "blob", "path": "MultiCore/dropper.exe"})
                    return FakeResp(json.dumps({"tree": tree}).encode("utf-8"))
                if url.endswith("/repos/dev/Multi"):
                    return FakeResp(json.dumps({
                        "disabled": False,
                        "archived": False,
                        "stargazers_count": stars,
                        "forks_count": forks,
                        "created_at": "2022-01-01T00:00:00Z",
                        "default_branch": "main",
                        "license": {"spdx_id": "MIT"},
                    }).encode("utf-8"))
                return FakeResp(multi_zip)

            return _urlopen

        with patch.object(main.catalog_provider, "sync_from_csv_url", return_value=0), patch.object(
            main.wowi_provider, "sync_catalog", return_value=0
        ):
            with TestClient(main.app) as client:
                # Icon, dashboard, and WoW Forever flavor support
                dash = client.get("/")
                assert dash.status_code == 200
                assert 'value="forever"' in dash.text
                assert "WoW Forever" in dash.text
                assert "classic_era" not in dash.text
                assert "classic_era" not in main.FLAVOR_DIRS
                assert main.FLAVOR_DIRS["forever"] == "_forever_"

                forever_addons = addons_dir.parents[2] / "_forever_" / "Interface" / "AddOns"
                (forever_addons / "ForeverSample").mkdir(parents=True)
                (forever_addons / "ForeverSample" / "ForeverSample_Forever.toc").write_text(
                    "## Title: Forever Sample\n## Version: 1.60.1\n## Author: Dev\n",
                    encoding="utf-8",
                )
                forever_scanned = main.scan_addons_folder(str(forever_addons), flavor="forever")
                assert len(forever_scanned) == 1
                assert forever_scanned[0]["title"] == "Forever Sample"

                icon_res = client.get("/assets/icon.png")
                assert icon_res.status_code == 200
                assert icon_res.headers["content-type"] == "image/png"

                # FTS5 hyphenated search and strict flavor filtering
                with main.db_conn:
                    main.db_conn.executemany(
                        "INSERT INTO addons_fts (provider_id, name, author, summary, flavors) VALUES (?, ?, ?, ?, ?)",
                        [
                            ("dev/Deadly-Boss-Mods", "Deadly-Boss-Mods", "dev", "Boss alerts", "mainline,classic"),
                            ("dev/Deadly-Retail", "Deadly-Retail", "dev", "Retail only", "mainline"),
                            ("dev/Deadly-Forever", "Deadly-Forever", "dev", "Forever compatible", "classic,forever"),
                        ],
                    )
                with patch.object(main.GitHubSearchProvider, "search", return_value=[]), patch.object(
                    main.tukui_provider, "search", return_value=[]
                ):
                    sr_retail = client.get("/api/search", params={"q": "Deadly", "flavor": "retail", "strict": "true"})
                    assert sr_retail.status_code == 200
                    assert {r["provider_id"] for r in sr_retail.json()["results"]} == {
                        "dev/Deadly-Boss-Mods",
                        "dev/Deadly-Retail",
                    }

                    sr_forever = client.get("/api/search", params={"q": "Deadly", "flavor": "forever", "strict": "true"})
                    assert sr_forever.status_code == 200
                    assert {r["provider_id"] for r in sr_forever.json()["results"]} == {"dev/Deadly-Forever"}

                    sr_all = client.get("/api/search", params={"q": "Deadly-Boss", "flavor": "forever", "strict": "false"})
                    assert sr_all.status_code == 200
                    assert len(sr_all.json()["results"]) == 1

                # Pre-download screening flags repo tree executable as CAUTION, and archive screening still blocks exe in zip even with force=True
                with patch("urllib.request.urlopen", side_effect=make_fake_urlopen(has_exe_in_tree=True)):
                    scr = client.post("/api/screen", json={"repo": "dev/Multi", "flavor": "retail"})
                    assert scr.status_code == 200
                    assert scr.json()["verdict"] == "CAUTION"

                    caut_tree = client.post("/api/install", json={
                        "repo": "dev/Multi",
                        "addons_path": str(addons_dir),
                        "flavor": "retail",
                        "force": False,
                    })
                    assert caut_tree.status_code == 409
                    assert not (addons_dir / "MultiCore").exists()

                bad_zip = _make_zip({
                    "MultiCore/MultiCore.toc": "## Title: Bad\n",
                    "MultiCore/payload.exe": b"MZ",
                })

                def fake_urlopen_bad_zip(req, timeout=15):
                    url = req.full_url if hasattr(req, "full_url") else str(req)
                    if url.endswith("/releases/latest") or "/git/trees/" in url or url.endswith("/repos/dev/Multi"):
                        return make_fake_urlopen(has_exe_in_tree=True)(req, timeout=timeout)
                    return FakeResp(bad_zip)

                with patch("urllib.request.urlopen", side_effect=fake_urlopen_bad_zip):
                    blk = client.post("/api/install", json={
                        "repo": "dev/Multi",
                        "addons_path": str(addons_dir),
                        "flavor": "retail",
                        "force": True,
                    })
                    assert blk.status_code == 403
                    assert not (addons_dir / "MultiCore").exists()

                # Caution (0 stars, 0 forks) asks for confirmation (409) when force=False, installs when force=True
                main.github_client.clear_cache()
                with patch("urllib.request.urlopen", side_effect=make_fake_urlopen(stars=0, forks=0)):
                    caut = client.post("/api/install", json={
                        "repo": "dev/Multi",
                        "addons_path": str(addons_dir),
                        "flavor": "retail",
                        "force": False,
                    })
                    assert caut.status_code == 409

                    ok = client.post("/api/install", json={
                        "repo": "dev/Multi",
                        "addons_path": str(addons_dir),
                        "flavor": "retail",
                        "force": True,
                    })
                    assert ok.status_code == 200
                    assert set(ok.json()["installed_folders"]) == {"MultiCore", "MultiOptions"}

                # Uninstall security checks
                assert client.delete("/api/uninstall/Blizzard_CombatLog", params={"addons_path": str(addons_dir)}).status_code == 400
                assert client.delete("/api/uninstall/..%5Cfoo", params={"addons_path": str(addons_dir)}).status_code == 400

                # Sibling removal deletes both MultiCore and MultiOptions
                rm = client.delete(
                    "/api/uninstall/MultiCore",
                    params={"addons_path": str(addons_dir), "remove_siblings": "true"},
                )
                assert rm.status_code == 200
                assert set(rm.json()["removed_folders"]) == {"MultiCore", "MultiOptions"}
                assert not (addons_dir / "MultiCore").exists()
                assert not (addons_dir / "MultiOptions").exists()


def test_installer_install_and_uninstall(monkeypatch):
    from installer import setup_gui

    with tempfile.TemporaryDirectory() as tmp_root:
        root_dir = Path(tmp_root)
        fake_bundle = root_dir / "bundle"
        (fake_bundle / "payload").mkdir(parents=True)
        (fake_bundle / "assets").mkdir(parents=True)
        (fake_bundle / "payload" / "WoWAddonHub.exe").write_bytes(b"MZ-DUMMY-EXE")
        (fake_bundle / "assets" / "icon.ico").write_bytes(b"ICO")
        (fake_bundle / "LICENSE").write_text("MIT", encoding="utf-8")

        fake_home = root_dir / "home"
        (fake_home / "Desktop").mkdir(parents=True)
        (fake_home / "AppData" / "Roaming").mkdir(parents=True)
        monkeypatch.setenv("USERPROFILE", str(fake_home))
        monkeypatch.setenv("APPDATA", str(fake_home / "AppData" / "Roaming"))

        install_dir = root_dir / "install_target"
        dest = setup_gui.perform_install(
            install_dir,
            create_desktop_shortcut=True,
            create_start_menu_shortcut=True,
            bundle_root=fake_bundle,
            register_registry=False,
            stop_running=False,
        )
        assert dest.is_file()
        assert (install_dir / "icon.ico").is_file()
        assert (install_dir / "LICENSE").is_file()
        assert (install_dir / "Uninstall.exe").is_file()
        assert (fake_home / "Desktop" / f"{setup_gui.APP_NAME}.lnk").is_file()
        sm_dir = fake_home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / setup_gui.APP_NAME
        assert (sm_dir / f"{setup_gui.APP_NAME}.lnk").is_file()
        assert (sm_dir / f"Uninstall {setup_gui.APP_NAME}.lnk").is_file()

        setup_gui.perform_uninstall(
            install_dir,
            remove_registry=False,
            stop_running=False,
        )
        assert not dest.exists()
        assert not (fake_home / "Desktop" / f"{setup_gui.APP_NAME}.lnk").exists()
        assert not sm_dir.exists()


def test_app_self_updater_and_endpoints(monkeypatch):
    import hashlib
    from src.app_updater import (
        AppSelfUpdater,
        detect_install_mode,
        is_newer_version,
        parse_sha256sums,
    )

    assert is_newer_version("v1.3.0", "1.2.0") is True
    assert is_newer_version("v1.2.0", "1.2.0") is False
    assert is_newer_version("v1.1.9", "1.2.0") is False

    payload = b"MZ-UPDATED-SETUP-BINARY"
    good_hash = hashlib.sha256(payload).hexdigest()
    bad_hash = "0" * 64

    release_json = json.dumps({
        "tag_name": "v1.3.0",
        "html_url": "https://github.com/bryanszegner-web/WoW-Add-on-Hub/releases/tag/v1.3.0",
        "assets": [
            {
                "name": "WoWAddonHub.exe",
                "size": len(payload),
                "browser_download_url": "https://github.com/bryanszegner-web/WoW-Add-on-Hub/releases/download/v1.3.0/WoWAddonHub.exe",
            },
            {
                "name": "WoWAddonHub-Setup-1.3.0.exe",
                "size": len(payload),
                "browser_download_url": "https://github.com/bryanszegner-web/WoW-Add-on-Hub/releases/download/v1.3.0/WoWAddonHub-Setup-1.3.0.exe",
            },
            {
                "name": "SHA256SUMS.txt",
                "size": 256,
                "browser_download_url": "https://github.com/bryanszegner-web/WoW-Add-on-Hub/releases/download/v1.3.0/SHA256SUMS.txt",
            },
        ],
    }).encode("utf-8")

    sums_text = f"{good_hash}  WoWAddonHub-Setup-1.3.0.exe\n{good_hash}  WoWAddonHub.exe\n".encode("utf-8")
    assert parse_sha256sums(sums_text.decode("utf-8"))["WoWAddonHub.exe"] == good_hash

    def fake_get_bytes(url: str) -> bytes:
        if url.endswith("/releases/latest"):
            return release_json
        if url.endswith("SHA256SUMS.txt"):
            return sums_text
        return payload

    updater = AppSelfUpdater(current_version="1.2.0", http_get_bytes=fake_get_bytes)
    info_inst = updater.check_for_update(mode="installer")
    assert info_inst["update_available"] is True
    assert info_inst["asset_name"] == "WoWAddonHub-Setup-1.3.0.exe"

    info_port = updater.check_for_update(mode="portable")
    assert info_port["update_available"] is True
    assert info_port["asset_name"] == "WoWAddonHub.exe"

    with tempfile.TemporaryDirectory() as tmp_dl:
        dl_path = updater.download_and_verify(info_inst, dest_dir=Path(tmp_dl))
        assert dl_path.is_file()
        assert dl_path.read_bytes() == payload

        # Tampered checksum must be rejected
        tampered_updater = AppSelfUpdater(
            current_version="1.2.0",
            http_get_bytes=lambda u: f"{bad_hash}  WoWAddonHub-Setup-1.3.0.exe\n".encode("utf-8") if u.endswith("SHA256SUMS.txt") else fake_get_bytes(u),
        )
        with pytest.raises(ValueError, match="SHA-256 verification failed"):
            tampered_updater.download_and_verify(info_inst, dest_dir=Path(tmp_dl))

        # detect_install_mode checks
        fake_dir = Path(tmp_dl) / "app"
        fake_dir.mkdir()
        fake_exe = fake_dir / "WoWAddonHub.exe"
        fake_exe.write_bytes(b"exe")
        assert detect_install_mode(fake_exe, frozen=False) == "source"
        assert detect_install_mode(fake_exe, frozen=True) == "portable"
        (fake_dir / "Uninstall.exe").write_bytes(b"uninst")
        assert detect_install_mode(fake_exe, frozen=True) == "installer"

    # FastAPI endpoints test
    with tempfile.TemporaryDirectory() as tmp_appdata:
        monkeypatch.setenv("LOCALAPPDATA", tmp_appdata)
        monkeypatch.setenv("APPDATA", tmp_appdata)
        if "main" in sys.modules:
            del sys.modules["main"]
        import main  # noqa: E402

        with patch.object(main.catalog_provider, "sync_from_csv_url", return_value=0), patch.object(
            main.app_updater, "check_for_update", return_value=info_inst
        ):
            with TestClient(main.app) as client:
                r = client.get("/api/app-update")
                assert r.status_code == 200
                assert r.json()["update_available"] is True

                with patch.object(main.app_updater, "download_and_verify", return_value=Path("fake.exe")), patch.object(
                    main.app_updater, "launch_update"
                ) as mock_launch, patch("threading.Timer") as mock_timer:
                    # Force installer mode in returned info
                    r_apply = client.post("/api/app-update/apply")
                    assert r_apply.status_code == 200
                    assert r_apply.json()["status"] == "updating"
                    mock_launch.assert_called_once()
                    mock_timer.assert_called_once()


def test_preview_gallery_and_manual_install_and_linking(monkeypatch):
    import base64
    from src.preview import AddonPreviewService, normalize_repo_input

    assert normalize_repo_input("https://github.com/Questie/Questie.git") == "Questie/Questie"
    assert normalize_repo_input("https://github.com/owner/my-addon/releases/tag/v1.0") == "owner/my-addon"
    with pytest.raises(ValueError):
        normalize_repo_input("https://gitlab.com/owner/repo")

    readme_md = (
        "![Build](https://img.shields.io/badge/build-passing-green)\n"
        "![Main UI](docs/preview1.png)\n"
        '<img src="https://github.com/alice/MyHud/blob/main/media/hud.jpg" alt="HUD View" />\n'
        "# MyHud\nClean unit frames for WoW.\n"
    )
    import base64 as _b64

    def fake_preview_fetch(url: str) -> bytes:
        if url.endswith("/repos/alice/MyHud"):
            return json.dumps({
                "name": "MyHud",
                "owner": {"login": "alice"},
                "description": "Minimal HUD",
                "default_branch": "main",
                "stargazers_count": 120,
                "forks_count": 8,
                "license": {"spdx_id": "MIT"},
            }).encode("utf-8")
        if url.endswith("/releases/latest"):
            return json.dumps({
                "tag_name": "v2.1.0",
                "body": "![Release Shot](https://user-images.githubusercontent.com/1/shot.png)\nAdded combat timer.",
                "assets": [{"name": "MyHud-2.1.0.zip"}],
            }).encode("utf-8")
        if url.endswith("/readme"):
            return json.dumps({
                "encoding": "base64",
                "content": _b64.b64encode(readme_md.encode("utf-8")).decode("ascii"),
            }).encode("utf-8")
        if "/git/trees/" in url:
            return json.dumps({
                "tree": [{"type": "blob", "path": "MyHud/MyHud.toc"}]
            }).encode("utf-8")
        raise RuntimeError(f"Unexpected URL: {url}")

    preview_svc = AddonPreviewService(http_get_bytes=fake_preview_fetch)
    prev = preview_svc.get_preview("https://github.com/alice/MyHud")
    assert prev["repo"] == "alice/MyHud"
    assert prev["latest_version"] == "v2.1.0"
    assert prev["toc_manifests"] == ["MyHud/MyHud.toc"]
    urls = [im["url"] for im in prev["images"]]
    assert "https://img.shields.io/badge/build-passing-green" not in urls
    assert "https://user-images.githubusercontent.com/1/shot.png" in urls
    assert "https://raw.githubusercontent.com/alice/MyHud/main/docs/preview1.png" in urls
    assert "https://raw.githubusercontent.com/alice/MyHud/main/media/hud.jpg" in urls

    with tempfile.TemporaryDirectory() as tmp_appdata, tempfile.TemporaryDirectory() as wow_tmp:
        monkeypatch.setenv("LOCALAPPDATA", tmp_appdata)
        monkeypatch.setenv("APPDATA", tmp_appdata)
        if "main" in sys.modules:
            del sys.modules["main"]
        import main  # noqa: E402

        addons_dir = Path(wow_tmp) / "_forever_" / "Interface" / "AddOns"
        addons_dir.mkdir(parents=True)

        # Manual zip install with GitHub branch wrapper MyHud-main/MyHud/MyHud.toc
        wrapped_zip = _make_zip({
            "MyHud-main/MyHud/MyHud.toc": "## Title: My Hud\n## Version: 2.1.0\n## Author: Alice\n",
            "MyHud-main/MyHud/Core.lua": "print('hud')\n",
        })
        bad_local_zip = _make_zip({
            "BadLocal/BadLocal.toc": "## Title: Bad\n",
            "BadLocal/dropper.bat": "@echo off\n",
        })

        with patch.object(main.catalog_provider, "sync_from_csv_url", return_value=0), patch.object(
            main.wowi_provider, "sync_catalog", return_value=0
        ):
            with TestClient(main.app) as client:
                with patch.object(main.preview_service, "get_preview", return_value=prev):
                    p_res = client.get("/api/preview", params={"repo": "https://github.com/alice/MyHud"})
                    assert p_res.status_code == 200
                    assert len(p_res.json()["images"]) == 3

                # Blocked local zip never extracts
                blk_res = client.post("/api/install-zip", json={
                    "filename": "bad.zip",
                    "content_base64": base64.b64encode(bad_local_zip).decode("ascii"),
                    "addons_path": str(addons_dir),
                    "flavor": "forever",
                })
                assert blk_res.status_code == 403
                assert not (addons_dir / "BadLocal").exists()

                # Valid local zip unwraps -main wrapper and links repo
                ok_res = client.post("/api/install-zip", json={
                    "filename": "MyHud-main.zip",
                    "content_base64": base64.b64encode(wrapped_zip).decode("ascii"),
                    "addons_path": str(addons_dir),
                    "flavor": "forever",
                    "repo": "https://github.com/alice/MyHud",
                })
                assert ok_res.status_code == 200
                assert ok_res.json()["installed_folders"] == ["MyHud"]
                assert (addons_dir / "MyHud" / "MyHud.toc").is_file()

                # Unlink then re-link existing folder
                unlink_res = client.post("/api/link-repo", json={
                    "folder_name": "MyHud",
                    "addons_path": str(addons_dir),
                    "repo": "",
                    "flavor": "forever",
                })
                assert unlink_res.status_code == 200
                assert unlink_res.json()["repo"] is None

                relink_res = client.post("/api/link-repo", json={
                    "folder_name": "MyHud",
                    "addons_path": str(addons_dir),
                    "repo": "https://github.com/alice/MyHud.git",
                    "flavor": "forever",
                })
                assert relink_res.status_code == 200
                assert relink_res.json()["repo"] == "alice/MyHud"
                assert relink_res.json()["installed_version"] == "2.1.0"


def test_github_cache_rate_limit_fallback_and_settings(monkeypatch):
    import sqlite3
    import urllib.error
    from email.message import Message
    from src.github_client import GitHubAPIClient, GitHubRateLimitError
    from src.preview import AddonPreviewService

    conn = sqlite3.connect(":memory:", check_same_thread=False)
    gh = GitHubAPIClient(conn)

    calls = {"count": 0}

    class FakeResp:
        def __init__(self, payload: bytes):
            self._payload = payload
            self.headers = {"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "59", "X-RateLimit-Reset": "1893456000"}

        def read(self):
            return self._payload

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    def fake_ok_open(req, timeout=15):
        calls["count"] += 1
        return FakeResp(json.dumps({"ok": True}).encode("utf-8"))

    with patch("urllib.request.urlopen", side_effect=fake_ok_open):
        first = gh.get_json("https://api.github.com/repos/a/b", ttl_seconds=600)
        second = gh.get_json("https://api.github.com/repos/a/b", ttl_seconds=600)
        assert first == {"ok": True}
        assert second == {"ok": True}
        assert calls["count"] == 1  # served from cache

    # 403 with X-RateLimit-Remaining: 0 raises GitHubRateLimitError
    hdrs = Message()
    hdrs["X-RateLimit-Remaining"] = "0"
    hdrs["X-RateLimit-Reset"] = "1893456000"

    def fake_rate_limited(req, timeout=15):
        raise urllib.error.HTTPError(req.full_url, 403, "rate limit exceeded", hdrs, None)

    with patch("urllib.request.urlopen", side_effect=fake_rate_limited):
        with pytest.raises(GitHubRateLimitError, match="Settings"):
            gh.get_json("https://api.github.com/repos/c/d", ttl_seconds=600)

    # Preview service falls back to raw.githubusercontent.com README when api.github.com is rate-limited
    def fake_raw_fallback_bytes(url: str) -> bytes:
        if "raw.githubusercontent.com/alice/FallbackAddon/HEAD/README.md" in url:
            return b"![Screen](docs/ui.png)\nFallback README works!"
        raise RuntimeError("not found")

    preview_svc = AddonPreviewService(
        http_get_bytes=fake_raw_fallback_bytes,
        http_get_json=lambda u: (_ for _ in ()).throw(GitHubRateLimitError("rate limited")),
    )
    rep = preview_svc.get_preview("alice/FallbackAddon")
    assert rep["rate_limited"] is True
    assert rep["images"][0]["url"] == "https://raw.githubusercontent.com/alice/FallbackAddon/main/docs/ui.png"
    assert "Fallback README works!" in rep["readme_excerpt"]

    # Settings endpoints persist & clear token
    with tempfile.TemporaryDirectory() as tmp_appdata:
        monkeypatch.setenv("LOCALAPPDATA", tmp_appdata)
        monkeypatch.setenv("APPDATA", tmp_appdata)
        if "main" in sys.modules:
            del sys.modules["main"]
        import main  # noqa: E402

        with patch.object(main.catalog_provider, "sync_from_csv_url", return_value=0), patch.object(
            main.wowi_provider, "sync_catalog", return_value=0
        ):
            with TestClient(main.app) as client:
                with patch.object(main.github_client, "get_json", return_value={}):
                    save_res = client.post("/api/settings", json={"github_token": "ghp_test123"})
                    assert save_res.status_code == 200
                    assert save_res.json()["rate_limit"]["has_token"] is True

                get_res = client.get("/api/settings")
                assert get_res.status_code == 200
                assert get_res.json()["rate_limit"]["has_token"] is True

                clr_res = client.post("/api/settings", json={"github_token": ""})
                assert clr_res.status_code == 200
                assert clr_res.json()["rate_limit"]["has_token"] is False

                cache_res = client.post("/api/cache/clear")
                assert cache_res.status_code == 200


def test_wowi_tukui_and_broader_github_providers(monkeypatch):
    import hashlib
    import sqlite3
    from src.preview import normalize_repo_input
    from src.providers import TukuiProvider, WoWInterfaceProvider, map_patch_version_to_flavors

    assert map_patch_version_to_flavors(["12.1.5", "1.60.1", "4.4.0"]) == ["classic", "forever", "mainline"]
    assert normalize_repo_input("https://www.wowinterface.com/downloads/info3826-CTMod.html") == "wowi:3826"
    assert normalize_repo_input("https://tukui.org/elvui") == "tukui:elvui"
    assert normalize_repo_input("WoWi:3826") == "wowi:3826"

    wowi_filelist = json.dumps([
        {
            "id": 3826,
            "title": "CTMod",
            "author": "DahkCeles",
            "version": "11.0.2.3",
            "addonStatus": "Live",
            "downloads": 598794,
            "favorites": 695,
            "gameVersions": ["11.0.2", "4.4.0"],
            "addons": [{"path": "CT_Core"}],
        },
        {
            "id": 9999,
            "title": "ForeverMod",
            "author": "Tester",
            "version": "1.60.1",
            "addonStatus": "Live",
            "downloads": 1200,
            "favorites": 15,
            "gameVersions": ["1.60.1"],
            "addons": [{"path": "ForeverMod"}],
        },
    ])
    wowi_details = json.dumps([
        {
            "id": 3826,
            "title": "CTMod",
            "author": "DahkCeles",
            "version": "11.0.2.3",
            "downloadUri": "https://cdn.wowinterface.com/downloads/getfile.php?id=3826",
            "checksum": "",
            "description": "[B]CTMod[/B] description",
            "changeLog": "Bugfixes",
            "downloads": 598794,
            "favorites": 695,
            "images": [{"imageUrl": "https://cdn-wow.mmoui.com/preview/pvw29.jpg", "description": "Main UI"}],
            "fileName": "CTMod.zip",
        }
    ])

    tukui_addons = json.dumps([
        {
            "slug": "elvui",
            "name": "ElvUI",
            "author": "Elv",
            "version": "16.04",
            "url": "https://api.tukui.org/v1/download/elvui/abc",
            "patch": ["12.1.5", "1.60.1", "5.5.4"],
            "small_desc": "Full UI replacement",
            "desc": "ElvUI details",
            "screenshot_url": "https://storage.tukui.org/ElvUI-1.jpg",
            "gallery_url": ["https://storage.tukui.org/ElvUI-2.jpg"],
            "directories": ["ElvUI"],
        }
    ])

    conn = sqlite3.connect(":memory:", check_same_thread=False)
    wowi = WoWInterfaceProvider(
        conn,
        http_get_text=lambda u, ttl=0: wowi_filelist if "filelist.json" in u else wowi_details,
    )
    assert wowi.sync_catalog(force=True) == 2
    retail_hits = wowi.search("CTMod", flavor="retail", strict=True)
    assert len(retail_hits) == 1
    assert retail_hits[0]["install_target"] == "wowi:3826"
    assert wowi.search("CTMod", flavor="forever", strict=True) == []
    assert len(wowi.search("ForeverMod", flavor="forever", strict=True)) == 1

    tukui = TukuiProvider(http_get_text=lambda u, ttl=0: tukui_addons)
    elv_hits = tukui.search("elvui", flavor="forever", strict=True)
    assert len(elv_hits) == 1
    assert elv_hits[0]["install_target"] == "tukui:elvui"

    # End-to-end API preview, screening, MD5-verified install, and update check for wowi: & tukui:
    ct_zip = _make_zip({
        "CT_Core/CT_Core.toc": "## Title: CT_Core\n## Version: 11.0.2.3\n## Author: DahkCeles\n",
        "CT_Core/Core.lua": "print('ct')\n",
    })
    ct_md5 = hashlib.md5(ct_zip).hexdigest()
    wowi_details_with_md5 = json.dumps([
        {
            **json.loads(wowi_details)[0],
            "checksum": ct_md5,
        }
    ])

    with tempfile.TemporaryDirectory() as tmp_appdata, tempfile.TemporaryDirectory() as wow_tmp:
        monkeypatch.setenv("LOCALAPPDATA", tmp_appdata)
        monkeypatch.setenv("APPDATA", tmp_appdata)
        if "main" in sys.modules:
            del sys.modules["main"]
        import main  # noqa: E402

        addons_dir = Path(wow_tmp) / "_retail_" / "Interface" / "AddOns"
        addons_dir.mkdir(parents=True)

        class FakeResp:
            def __init__(self, payload: bytes):
                self._payload = payload

            def read(self, n=-1):
                return self._payload if n == -1 else self._payload[:n]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

        with patch.object(main.catalog_provider, "sync_from_csv_url", return_value=0), patch.object(
            main.wowi_provider, "sync_catalog", return_value=0
        ):
            main.wowi_provider._http_get_text = lambda u, ttl=0: wowi_details_with_md5
            main.tukui_provider._http_get_text = lambda u, ttl=0: tukui_addons

            with TestClient(main.app) as client:
                prev_wowi = client.get("/api/preview", params={"repo": "wowi:3826"})
                assert prev_wowi.status_code == 200
                assert prev_wowi.json()["images"][0]["url"] == "https://cdn-wow.mmoui.com/preview/pvw29.jpg"

                prev_tukui = client.get("/api/preview", params={"repo": "https://tukui.org/elvui"})
                assert prev_tukui.status_code == 200
                assert prev_tukui.json()["repo"] == "tukui:elvui"
                assert len(prev_tukui.json()["images"]) == 2

                scr_wowi = client.post("/api/screen", json={"repo": "wowi:3826", "flavor": "retail"})
                assert scr_wowi.status_code == 200
                assert scr_wowi.json()["verdict"] == "SAFE"

                with patch("urllib.request.urlopen", return_value=FakeResp(ct_zip)):
                    inst = client.post("/api/install", json={
                        "repo": "wowi:3826",
                        "addons_path": str(addons_dir),
                        "flavor": "retail",
                    })
                    assert inst.status_code == 200
                    assert inst.json()["installed_folders"] == ["CT_Core"]

                upd = client.get("/api/check-updates", params={"addons_path": str(addons_dir), "flavor": "retail"})
                assert upd.status_code == 200
                assert upd.json()["count"] == 0







def test_etag_304_caching_and_cache_bypass():
    import sqlite3
    import urllib.error
    from email.message import Message
    from src.github_client import GitHubAPIClient

    conn = sqlite3.connect(":memory:", check_same_thread=False)
    gh = GitHubAPIClient(conn)

    calls = []

    class FakeResp:
        def __init__(self, payload: bytes, etag: str):
            self._payload = payload
            self.headers = {
                "ETag": etag,
                "X-RateLimit-Limit": "60",
                "X-RateLimit-Remaining": "59",
                "X-RateLimit-Reset": "1893456000",
            }

        def read(self):
            return self._payload

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    state = {"mode": "initial"}

    def fake_urlopen(req, timeout=15):
        hdrs = {k.lower(): v for k, v in req.header_items()}
        calls.append(hdrs.get("if-none-match"))
        if state["mode"] == "initial":
            return FakeResp(json.dumps([{"tag_name": "v1.0.0"}]).encode("utf-8"), 'W/"etag-1"')
        if state["mode"] == "not_modified":
            assert hdrs.get("if-none-match") == 'W/"etag-1"'
            err_hdrs = Message()
            err_hdrs["X-RateLimit-Remaining"] = "59"
            raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", err_hdrs, None)
        assert hdrs.get("if-none-match") == 'W/"etag-1"'
        return FakeResp(json.dumps([{"tag_name": "v2.0.0"}]).encode("utf-8"), 'W/"etag-2"')

    url = "https://api.github.com/repos/alice/EtagAddon/releases?per_page=15"
    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        first = gh.get_json(url, ttl_seconds=0)
        assert first == [{"tag_name": "v1.0.0"}]
        state["mode"] = "not_modified"
        second = gh.get_json(url, ttl_seconds=0)
        assert second == [{"tag_name": "v1.0.0"}]
        state["mode"] = "updated"
        third = gh.get_json(url, ttl_seconds=0)
        assert third == [{"tag_name": "v2.0.0"}]
    assert calls == [None, 'W/"etag-1"', 'W/"etag-1"']


def test_release_json_flavor_and_prerelease_selection(monkeypatch):
    import sqlite3

    with tempfile.TemporaryDirectory() as tmp_appdata:
        monkeypatch.setenv("LOCALAPPDATA", tmp_appdata)
        monkeypatch.setenv("APPDATA", tmp_appdata)
        if "main" in sys.modules:
            del sys.modules["main"]
        import main  # noqa: E402

        assert main.versions_match("v1.2.3", "1.2.3") is True
        assert main.versions_match("Plater-v664", "664") is True
        assert main.versions_match("bundle/v12.21.0+v1.1.15", "bundle/v12.22.0+v1.1.16") is False
        assert main.versions_match("Unknown", "1.2.3", toc_ver="1.2.3") is True
        assert main.versions_match("Local Zip", "1.2.3", toc_ver="1.2.0") is False

        conn = sqlite3.connect(":memory:", check_same_thread=False)
        releases_payload = [
            {
                "tag_name": "v3.0.0-retail",
                "prerelease": False,
                "draft": False,
                "published_at": "2026-12-20T00:00:00Z",
                "assets": [
                    {
                        "name": "MyMod-3.0.0-retail.zip",
                        "size": 100,
                        "browser_download_url": "https://github.com/alice/MyMod/releases/download/v3.0.0-retail/MyMod-3.0.0-retail.zip",
                    },
                    {
                        "name": "release.json",
                        "size": 200,
                        "browser_download_url": "https://github.com/alice/MyMod/releases/download/v3.0.0-retail/release.json",
                    },
                ],
            },
            {
                "tag_name": "v2.5.0-forever",
                "prerelease": False,
                "draft": False,
                "published_at": "2026-12-18T00:00:00Z",
                "assets": [
                    {
                        "name": "MyMod-2.5.0-forever.zip",
                        "size": 120,
                        "browser_download_url": "https://github.com/alice/MyMod/releases/download/v2.5.0-forever/MyMod-2.5.0-forever.zip",
                    },
                    {
                        "name": "release.json",
                        "size": 200,
                        "browser_download_url": "https://github.com/alice/MyMod/releases/download/v2.5.0-forever/release.json",
                    },
                ],
            },
            {
                "tag_name": "v4.0.0-beta",
                "prerelease": True,
                "draft": False,
                "published_at": "2026-12-21T00:00:00Z",
                "assets": [
                    {
                        "name": "MyMod-4.0.0-classic.zip",
                        "size": 150,
                        "browser_download_url": "https://github.com/alice/MyMod/releases/download/v4.0.0-beta/MyMod-4.0.0-classic.zip",
                    },
                    {
                        "name": "release.json",
                        "size": 200,
                        "browser_download_url": "https://github.com/alice/MyMod/releases/download/v4.0.0-beta/release.json",
                    },
                ],
            },
        ]
        rj_map = {
            "https://github.com/alice/MyMod/releases/download/v3.0.0-retail/release.json": json.dumps({
                "releases": [{
                    "version": "3.0.0",
                    "filename": "MyMod-3.0.0-retail.zip",
                    "nolib": False,
                    "metadata": [{"flavor": "mainline", "interface": 120107}],
                }]
            }),
            "https://github.com/alice/MyMod/releases/download/v2.5.0-forever/release.json": json.dumps({
                "releases": [{
                    "version": "2.5.0",
                    "filename": "MyMod-2.5.0-forever.zip",
                    "nolib": False,
                    "metadata": [{"flavor": "forever", "interface": 16001}],
                }]
            }),
            "https://github.com/alice/MyMod/releases/download/v4.0.0-beta/release.json": json.dumps({
                "releases": [{
                    "version": "4.0.0-beta",
                    "filename": "MyMod-4.0.0-classic.zip",
                    "nolib": False,
                    "metadata": [{"flavor": "classic", "interface": 11509}],
                }]
            }),
        }

        updater = main.GitHubAddonUpdater(
            conn,
            http_get_json=lambda u, ttl=900: releases_payload,
            http_get_text=lambda u, ttl=86400: rj_map[u],
        )

        rel_retail = updater.get_latest_release("alice/MyMod", flavor="retail", bypass_cache=True)
        assert rel_retail["version"] == "3.0.0"
        assert rel_retail["asset_name"] == "MyMod-3.0.0-retail.zip"

        rel_forever = updater.get_latest_release("alice/MyMod", flavor="forever", bypass_cache=True)
        assert rel_forever["version"] == "2.5.0"
        assert rel_forever["asset_name"] == "MyMod-2.5.0-forever.zip"

        rel_classic = updater.get_latest_release("alice/MyMod", flavor="classic", bypass_cache=True)
        assert rel_classic["version"] == "4.0.0-beta"
        assert rel_classic["prerelease"] is True

        # Same-flavor newer beta vs older stable release
        same_flavor_releases = [
            {
                "tag_name": "v4.0.0-beta",
                "prerelease": True,
                "draft": False,
                "published_at": "2026-12-21T00:00:00Z",
                "assets": [{
                    "name": "CellMod-4.0.0-beta.zip",
                    "size": 150,
                    "browser_download_url": "https://github.com/alice/CellMod/releases/download/v4.0.0-beta/CellMod-4.0.0-beta.zip",
                }],
            },
            {
                "tag_name": "v3.0.0",
                "prerelease": False,
                "draft": False,
                "published_at": "2026-01-15T00:00:00Z",
                "assets": [{
                    "name": "CellMod-3.0.0.zip",
                    "size": 140,
                    "browser_download_url": "https://github.com/alice/CellMod/releases/download/v3.0.0/CellMod-3.0.0.zip",
                }],
            },
        ]
        pre_updater = main.GitHubAddonUpdater(
            conn,
            http_get_json=lambda u, ttl=900: same_flavor_releases,
        )
        assert pre_updater.get_latest_release("alice/CellMod", flavor="classic", include_prereleases=False)["version"] == "v3.0.0"
        pre_hit = pre_updater.get_latest_release("alice/CellMod", flavor="classic", include_prereleases=True)
        assert pre_hit["version"] == "v4.0.0-beta"
        assert pre_hit["prerelease"] is True

        # Persisting include_prereleases must NOT clear an existing github_token
        with patch.object(main.catalog_provider, "sync_from_csv_url", return_value=0), patch.object(
            main.wowi_provider, "sync_catalog", return_value=0
        ):
            with TestClient(main.app) as client:
                with patch.object(main.github_client, "get_json", return_value={}):
                    r1 = client.post("/api/settings", json={"github_token": "ghp_keep_me"})
                    assert r1.status_code == 200
                    assert r1.json()["rate_limit"]["has_token"] is True
                r2 = client.post("/api/settings", json={"include_prereleases": True})
                assert r2.status_code == 200
                assert r2.json()["include_prereleases"] is True
                assert r2.json()["rate_limit"]["has_token"] is True
                r3 = client.get("/api/settings")
                assert r3.status_code == 200
                assert r3.json()["include_prereleases"] is True
                assert r3.json()["rate_limit"]["has_token"] is True


def test_update_errors_path_norm_auto_match_stale_wowi_and_batch_caution(monkeypatch):
    import sqlite3
    from src.github_client import GitHubRateLimitError
    from src.providers import TukuiProvider, WoWInterfaceProvider
    from src.screener import ScreeningReport

    # 1. Stale WoWInterface deprioritization & catalog deduplication
    wowi_conn = sqlite3.connect(":memory:", check_same_thread=False)
    wowi_data = json.dumps([
        {
            "id": 1001,
            "title": "CoolBag Old",
            "author": "OldDev",
            "version": "8.0.1",
            "lastUpdate": 1553212800000,  # 2019-03-22
            "addonStatus": "Live",
            "downloads": 5000000,
            "favorites": 500,
            "gameVersions": ["11.0.2"],
            "addons": [{"path": "CoolBagOld"}],
        },
        {
            "id": 1002,
            "title": "CoolBag Fresh",
            "author": "NewDev",
            "version": "12.1.0",
            "lastUpdate": int((__import__("time").time() - 86400 * 10) * 1000),
            "addonStatus": "Live",
            "downloads": 5000,
            "favorites": 50,
            "gameVersions": ["12.1.5"],
            "addons": [{"path": "CoolBagFresh"}],
        },
    ])
    wowi = WoWInterfaceProvider(wowi_conn, http_get_text=lambda u, ttl=0: wowi_data)
    assert wowi.sync_catalog(force=True) == 2
    hits = wowi.search("CoolBag", flavor="retail", strict=True)
    assert [h["install_target"] for h in hits] == ["wowi:1002", "wowi:1001"]

    with tempfile.TemporaryDirectory() as tmp_appdata, tempfile.TemporaryDirectory() as wow_tmp:
        monkeypatch.setenv("LOCALAPPDATA", tmp_appdata)
        monkeypatch.setenv("APPDATA", tmp_appdata)
        if "main" in sys.modules:
            del sys.modules["main"]
        import main  # noqa: E402

        addons_dir = Path(wow_tmp) / "_forever_" / "Interface" / "AddOns"
        addons_dir.mkdir(parents=True)
        # Installed untracked add-ons for auto-match
        (addons_dir / "CurseTracked").mkdir()
        (addons_dir / "CurseTracked" / "CurseTracked_Forever.toc").write_text(
            "## Title: Curse Tracked\n## Version: 1.0.0\n## X-Curse-Project-ID: 334372\n",
            encoding="utf-8",
        )
        (addons_dir / "ElvUI").mkdir()
        (addons_dir / "ElvUI" / "ElvUI_Forever.toc").write_text(
            "## Title: ElvUI\n## Version: 15.0\n",
            encoding="utf-8",
        )
        # Tracked add-on stored with trailing slash / different casing
        (addons_dir / "BrokenRepo").mkdir()
        (addons_dir / "BrokenRepo" / "BrokenRepo_Forever.toc").write_text(
            "## Title: Broken Repo\n## Version: 1.0.0\n",
            encoding="utf-8",
        )
        # Caution update add-on
        (addons_dir / "CautionMod").mkdir()
        (addons_dir / "CautionMod" / "CautionMod_Forever.toc").write_text(
            "## Title: Caution Mod\n## Version: 1.0.0\n",
            encoding="utf-8",
        )

        # Seed catalog with Questie curse_id=334372 & wowi_id=1002 for dedup
        with main.db_conn:
            main.db_conn.execute(
                "INSERT INTO addons_fts (provider_id, name, author, summary, flavors, last_updated, curse_id, wago_id, wowi_id, has_release_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("Questie/Questie", "Questie", "Questie", "Quest helper", "forever,classic", "2026-12-20", "334372", "qv634BKb", "1002", "1"),
            )
            main.db_conn.execute(
                "INSERT INTO installed_registry (addons_path, folder_name, repo, installed_version) VALUES (?, ?, ?, ?)",
                (str(addons_dir) + "\\", "BrokenRepo", "alice/BrokenRepo", "1.0.0"),
            )
            main.db_conn.execute(
                "INSERT INTO installed_registry (addons_path, folder_name, repo, installed_version) VALUES (?, ?, ?, ?)",
                (str(addons_dir), "GhostDeleted", "alice/GhostDeleted", "1.0.0"),
            )
            main.db_conn.execute(
                "INSERT INTO installed_registry (addons_path, folder_name, repo, installed_version) VALUES (?, ?, ?, ?)",
                (str(addons_dir), "CautionMod", "bob/CautionMod", "1.0.0"),
            )

        tukui_payload = json.dumps([{
            "slug": "elvui",
            "name": "ElvUI",
            "author": "Elv",
            "version": "16.04",
            "url": "https://api.tukui.org/v1/download/elvui/abc",
            "patch": ["1.60.1"],
            "directories": ["ElvUI"],
        }])
        main.tukui_provider._http_get_text = lambda u, ttl=0: tukui_payload

        # Deduplication removes stale wowi:1002 when catalog has fresher GitHub entry with same wowi_id
        eng = main.AddonDirectoryEngine()
        eng.register_provider(main.catalog_provider)
        eng.register_provider(wowi)
        dedup_results = eng.search_all("Questie", flavor="forever", strict=False)
        assert any(r.install_target == "Questie/Questie" for r in dedup_results)
        assert not any(r.install_target == "wowi:1002" for r in dedup_results)

        with patch.object(main.catalog_provider, "sync_from_csv_url", return_value=0), patch.object(
            main.wowi_provider, "sync_catalog", return_value=0
        ):
            with TestClient(main.app) as client:
                # Auto-match finds CurseTracked via catalog X-Curse-Project-ID and ElvUI via Tukui directory
                am = client.post("/api/auto-match", json={"addons_path": str(addons_dir), "flavor": "forever"})
                assert am.status_code == 200
                matched_map = {m["folder_name"]: m["repo"] for m in am.json()["matched"]}
                assert matched_map["CurseTracked"] == "Questie/Questie"
                assert matched_map["ElvUI"] == "tukui:elvui"

                # Check updates surfaces rate limit / error rather than silently returning 0 updates
                def fake_latest(repo, flavor="retail", bypass_cache=False, include_prereleases=None):
                    assert bypass_cache is True
                    if repo == "alice/BrokenRepo":
                        raise GitHubRateLimitError("GitHub API rate limit exceeded")
                    if repo == "bob/CautionMod":
                        return {
                            "repo": repo,
                            "provider": "github",
                            "version": "2.0.0",
                            "asset_name": "CautionMod-2.0.0.zip",
                            "asset_size": 100,
                            "download_url": "https://github.com/bob/CautionMod/releases/download/2.0.0/CautionMod-2.0.0.zip",
                            "published_at": "2026-12-21T00:00:00Z",
                            "prerelease": False,
                        }
                    if repo == "Questie/Questie":
                        return {
                            "repo": repo,
                            "provider": "github",
                            "version": "1.0.0",
                            "asset_name": "Questie.zip",
                            "asset_size": 100,
                            "download_url": "https://github.com/Questie/Questie/releases/download/1.0.0/Questie.zip",
                        }
                    return {
                        "repo": repo,
                        "provider": "tukui",
                        "version": "15.0",
                        "asset_name": "elvui-15.0.zip",
                        "asset_size": 0,
                        "download_url": "https://api.tukui.org/v1/download/elvui/abc",
                    }

                with patch.object(main.updater_service, "get_latest_release", side_effect=fake_latest):
                    chk = client.get(
                        "/api/check-updates",
                        params={"addons_path": str(addons_dir), "flavor": "forever", "refresh": "true"},
                    )
                    assert chk.status_code == 200
                    body = chk.json()
                    assert body["rate_limited"] is True
                    assert body["checked_count"] == 4  # GhostDeleted ignored, BrokenRepo matched despite trailing slash
                    assert len(body["errors"]) == 1
                    assert body["errors"][0]["repo"] == "alice/BrokenRepo"
                    assert [u["repo"] for u in body["updates"]] == ["bob/CautionMod"]

                    # Batch update with allow_caution=False returns needs_confirmation
                    caution_report = ScreeningReport(
                        repo="bob/CautionMod",
                        stage="archive",
                        verdict="CAUTION",
                        passed=True,
                        requires_confirmation=True,
                        summary="Review warnings",
                    )

                    def fake_install(repo, addons_path, flavor, force=False, bypass_cache=False, include_prereleases=None):
                        if not force:
                            raise main.ScreeningConfirmationRequired(caution_report)
                        return {"repo": repo, "version": "2.0.0", "installed_folders": ["CautionMod"]}

                    with patch.object(main.updater_service, "install_repo", side_effect=fake_install):
                        upd1 = client.post("/api/update-all", json={
                            "addons_path": str(addons_dir),
                            "flavor": "forever",
                            "allow_caution": False,
                        })
                        assert upd1.status_code == 200
                        assert upd1.json()["updated_count"] == 0
                        assert len(upd1.json()["needs_confirmation"]) == 1
                        assert upd1.json()["needs_confirmation"][0]["repo"] == "bob/CautionMod"

                        upd2 = client.post("/api/update-all", json={
                            "addons_path": str(addons_dir),
                            "flavor": "forever",
                            "allow_caution": True,
                            "repos": ["bob/CautionMod"],
                        })
                        assert upd2.status_code == 200
                        assert upd2.json()["updated_count"] == 1
                        assert upd2.json()["needs_confirmation"] == []


def test_app_self_updater_web_fallback_and_inno_mode():
    import urllib.error
    from email.message import Message
    from src.app_updater import AppSelfUpdater, detect_install_mode, is_inno_setup_installer

    def fail_api_get_bytes(url: str) -> bytes:
        if "api.github.com" in url:
            hdrs = Message()
            raise urllib.error.HTTPError(url, 403, "rate limit exceeded", hdrs, None)
        if url.endswith("SHA256SUMS.txt"):
            return (
                ("a" * 64) + "  WoWAddonHub-Setup-1.3.1.exe\n"
                + ("b" * 64) + "  WoWAddonHub.exe\n"
            ).encode("utf-8")
        raise RuntimeError(f"Unexpected URL: {url}")

    updater = AppSelfUpdater(
        current_version="1.3.0",
        http_get_bytes=fail_api_get_bytes,
        web_redirect_resolver=lambda u: "https://github.com/bryanszegner-web/WoW-Add-on-Hub/releases/tag/v1.3.1",
    )
    info = updater.check_for_update(mode="installer")
    assert info["checked"] is True
    assert info["fallback"] == "web"
    assert info["update_available"] is True
    assert info["latest_version"] == "1.3.1"
    assert info["asset_name"] == "WoWAddonHub-Setup-1.3.1.exe"
    assert info["checksum_url"].endswith("/releases/download/v1.3.1/SHA256SUMS.txt")

    with tempfile.TemporaryDirectory() as tmp_dir:
        d = Path(tmp_dir)
        exe = d / "WoWAddonHub.exe"
        exe.write_bytes(b"exe")
        assert detect_install_mode(exe, frozen=True) == "portable"
        (d / "unins000.exe").write_bytes(b"unins")
        assert detect_install_mode(exe, frozen=True) == "installer"

        inno_setup = d / "WoWAddonHub-Setup-1.3.1.exe"
        inno_setup.write_bytes(b"MZ...Inno Setup Setup Data...")
        native_setup = d / "NativeSetup.exe"
        native_setup.write_bytes(b"MZ...PyInstaller...")
        assert is_inno_setup_installer(inno_setup) is True
        assert is_inno_setup_installer(native_setup) is False

        with patch("sys.platform", "win32"), patch("subprocess.Popen") as mock_popen:
            updater.launch_update(inno_setup, mode="installer", current_exe=exe)
            args_inno = mock_popen.call_args[0][0]
            assert "/VERYSILENT" in args_inno
            assert f"/DIR={d}" in args_inno

            updater.launch_update(native_setup, mode="installer", current_exe=exe)
            args_native = mock_popen.call_args[0][0]
            assert "--silent" in args_native
            assert "--install-dir" in args_native
