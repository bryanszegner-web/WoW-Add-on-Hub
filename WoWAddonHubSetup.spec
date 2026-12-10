# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path

block_cipher = None
project_root = Path(SPECPATH)

a = Analysis(
    [str(project_root / "installer" / "setup_gui.py")],
    pathex=[str(project_root)],
    binaries=[],
    datas=[
        (str(project_root / "dist" / "WoWAddonHub.exe"), "payload"),
        (str(project_root / "assets" / "icon.png"), "assets"),
        (str(project_root / "assets" / "icon.ico"), "assets"),
        (str(project_root / "LICENSE"), "."),
    ],
    hiddenimports=[
        "win32com.client",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "fastapi",
        "uvicorn",
        "webview",
        "matplotlib",
        "numpy",
        "pandas",
        "scipy",
        "sklearn",
        "geopandas",
        "shapely",
        "folium",
        "playwright",
        "IPython",
        "ipykernel",
        "pytest",
    ],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="WoWAddonHub-Setup-1.2.0",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(project_root / "assets" / "icon.ico"),
)
