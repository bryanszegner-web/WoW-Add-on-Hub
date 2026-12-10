"""Windows Setup & Uninstaller Wizard for WoW Add-on Hub.

Can be packaged into a standalone installer executable (WoWAddonHub-Setup-1.2.0.exe)
with PyInstaller. Supports both interactive GUI mode and silent CLI flags.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.version import APP_NAME, APP_REPO, APP_VERSION  # noqa: E402

APP_PUBLISHER = "WoW Add-on Hub"
APP_URL = f"https://github.com/{APP_REPO}"
EXE_NAME = "WoWAddonHub.exe"
UNINSTALL_EXE_NAME = "Uninstall.exe"
UNINSTALL_REG_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\WoWAddonHub"


def get_bundle_root() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return Path(__file__).resolve().parents[1]


def get_payload_exe(bundle_root: Optional[Path] = None) -> Path:
    root = bundle_root or get_bundle_root()
    bundled = root / "payload" / EXE_NAME
    if bundled.is_file():
        return bundled
    return root / "dist" / EXE_NAME


def get_default_install_dir() -> Path:
    local_app_data = os.getenv("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local_app_data) / "Programs" / APP_NAME


def get_start_menu_dir() -> Path:
    app_data = os.getenv("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(app_data) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / APP_NAME


def get_desktop_dir() -> Path:
    user_profile = os.getenv("USERPROFILE") or str(Path.home())
    return Path(user_profile) / "Desktop"


def create_windows_shortcut(
    shortcut_path: Path,
    target_path: Path,
    working_dir: Path,
    icon_path: Optional[Path] = None,
    arguments: str = "",
    description: str = "",
) -> None:
    shortcut_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        import win32com.client  # type: ignore

        shell = win32com.client.Dispatch("WScript.Shell")
        shortcut = shell.CreateShortCut(str(shortcut_path))
        shortcut.Targetpath = str(target_path)
        shortcut.WorkingDirectory = str(working_dir)
        if arguments:
            shortcut.Arguments = arguments
        if description:
            shortcut.Description = description
        if icon_path and icon_path.is_file():
            shortcut.IconLocation = f"{icon_path},0"
        shortcut.save()
        return
    except Exception:
        pass

    # Fallback via PowerShell WScript.Shell COM if pywin32 is unavailable
    def _ps_quote(val: str) -> str:
        return "'" + val.replace("'", "''") + "'"

    lines = [
        "$ws = New-Object -ComObject WScript.Shell",
        f"$s = $ws.CreateShortcut({_ps_quote(str(shortcut_path))})",
        f"$s.TargetPath = {_ps_quote(str(target_path))}",
        f"$s.WorkingDirectory = {_ps_quote(str(working_dir))}",
    ]
    if arguments:
        lines.append(f"$s.Arguments = {_ps_quote(arguments)}")
    if description:
        lines.append(f"$s.Description = {_ps_quote(description)}")
    if icon_path and icon_path.is_file():
        lines.append(f"$s.IconLocation = {_ps_quote(f'{icon_path},0')}")
    lines.append("$s.Save()")
    subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "; ".join(lines)],
        check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def register_uninstall_entry(install_dir: Path, uninstall_exe: Path, size_kb: int) -> None:
    if sys.platform != "win32":
        return
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_REG_SUBKEY) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
        winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, APP_VERSION)
        winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, APP_PUBLISHER)
        winreg.SetValueEx(key, "URLInfoAbout", 0, winreg.REG_SZ, APP_URL)
        winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, str(install_dir / EXE_NAME))
        winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, str(install_dir))
        winreg.SetValueEx(
            key,
            "UninstallString",
            0,
            winreg.REG_SZ,
            f'"{uninstall_exe}" --uninstall --install-dir "{install_dir}"',
        )
        winreg.SetValueEx(key, "EstimatedSize", 0, winreg.REG_DWORD, max(1, int(size_kb)))
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)


def unregister_uninstall_entry() -> None:
    if sys.platform != "win32":
        return
    import winreg

    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_REG_SUBKEY)
    except FileNotFoundError:
        pass


def perform_install(
    install_dir: Path,
    create_desktop_shortcut: bool = True,
    create_start_menu_shortcut: bool = True,
    bundle_root: Optional[Path] = None,
    register_registry: bool = True,
    stop_running: bool = True,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Path:
    def report(msg: str) -> None:
        if progress_cb:
            progress_cb(msg)

    root = bundle_root or get_bundle_root()
    payload_exe = get_payload_exe(root)
    if not payload_exe.is_file():
        raise FileNotFoundError(f"Bundled application payload not found: {payload_exe}")

    install_dir = install_dir.resolve()
    install_dir.mkdir(parents=True, exist_ok=True)

    # Stop any running instance inside target directory before overwriting
    if stop_running and sys.platform == "win32":
        time.sleep(0.6)
        subprocess.run(
            ["taskkill", "/F", "/IM", EXE_NAME],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

    report("Copying WoWAddonHub.exe...")
    dest_exe = install_dir / EXE_NAME
    for attempt in range(12):
        try:
            shutil.copy2(payload_exe, dest_exe)
            break
        except PermissionError:
            if attempt == 11:
                raise
            time.sleep(0.4)

    icon_src = root / "assets" / "icon.ico"
    dest_icon = install_dir / "icon.ico"
    if icon_src.is_file():
        shutil.copy2(icon_src, dest_icon)

    license_src = root / "LICENSE"
    if license_src.is_file():
        shutil.copy2(license_src, install_dir / "LICENSE")

    report("Installing uninstaller...")
    uninstall_exe = install_dir / UNINSTALL_EXE_NAME
    if getattr(sys, "frozen", False):
        current_exe = Path(sys.executable).resolve()
        if current_exe != uninstall_exe:
            shutil.copy2(current_exe, uninstall_exe)
    else:
        # Non-frozen dev fallback marker
        uninstall_exe.write_text(f"python {Path(__file__).resolve()} --uninstall --install-dir \"{install_dir}\"\n", encoding="utf-8")

    icon_target = dest_icon if dest_icon.is_file() else dest_exe

    if create_start_menu_shortcut and sys.platform == "win32":
        report("Creating Start Menu shortcuts...")
        sm_dir = get_start_menu_dir()
        create_windows_shortcut(
            sm_dir / f"{APP_NAME}.lnk",
            dest_exe,
            install_dir,
            icon_path=icon_target,
            description="Native World of Warcraft add-on manager",
        )
        create_windows_shortcut(
            sm_dir / f"Uninstall {APP_NAME}.lnk",
            uninstall_exe,
            install_dir,
            icon_path=icon_target,
            arguments=f'--uninstall --install-dir "{install_dir}"',
            description=f"Uninstall {APP_NAME}",
        )

    if create_desktop_shortcut and sys.platform == "win32":
        report("Creating Desktop shortcut...")
        desktop_lnk = get_desktop_dir() / f"{APP_NAME}.lnk"
        create_windows_shortcut(
            desktop_lnk,
            dest_exe,
            install_dir,
            icon_path=icon_target,
            description="Native World of Warcraft add-on manager",
        )

    if register_registry:
        report("Registering application in Windows Apps...")
        size_kb = dest_exe.stat().st_size // 1024
        register_uninstall_entry(install_dir, uninstall_exe, size_kb)

    report("Installation complete!")
    return dest_exe


def perform_uninstall(
    install_dir: Path,
    remove_registry: bool = True,
    stop_running: bool = True,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> None:
    def report(msg: str) -> None:
        if progress_cb:
            progress_cb(msg)

    install_dir = install_dir.resolve()
    if stop_running and sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/IM", EXE_NAME],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

    report("Removing shortcuts...")
    if sys.platform == "win32":
        desktop_lnk = get_desktop_dir() / f"{APP_NAME}.lnk"
        if desktop_lnk.is_file():
            desktop_lnk.unlink()
        sm_dir = get_start_menu_dir()
        if sm_dir.is_dir():
            shutil.rmtree(sm_dir, ignore_errors=True)

    if remove_registry:
        report("Removing Windows registry entries...")
        unregister_uninstall_entry()

    report("Removing installed files...")
    for fname in (EXE_NAME, "icon.ico", "LICENSE"):
        target = install_dir / fname
        if target.is_file():
            target.unlink()

    uninstall_exe = install_dir / UNINSTALL_EXE_NAME
    running_self = getattr(sys, "frozen", False) and Path(sys.executable).resolve() == uninstall_exe
    if uninstall_exe.is_file() and not running_self:
        uninstall_exe.unlink()

    if install_dir.is_dir():
        try:
            if not any(install_dir.iterdir()):
                install_dir.rmdir()
        except OSError:
            pass

    if running_self and sys.platform == "win32":
        # Schedule delayed self-cleanup of Uninstall.exe and empty install directory after exit
        import tempfile

        bat_fd, bat_path = tempfile.mkstemp(suffix=".bat", prefix="wowhub_uninst_")
        with os.fdopen(bat_fd, "w", encoding="utf-8") as fh:
            fh.write(
                "@echo off\r\n"
                "for /L %%i in (1,1,15) do (\r\n"
                "  ping 127.0.0.1 -n 2 >nul\r\n"
                f'  del /f /q "{uninstall_exe}" >nul 2>&1\r\n'
                f'  rmdir "{install_dir}" >nul 2>&1\r\n'
                f'  if not exist "{install_dir}" goto done\r\n'
                ")\r\n"
                ":done\r\n"
                'del /f /q "%~f0" >nul 2>&1\r\n'
            )
        creation_flags = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
        subprocess.Popen(
            ["cmd.exe", "/c", bat_path],
            cwd=str(install_dir.parent),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=creation_flags,
        )

    report("Uninstallation complete!")


def run_gui(uninstall_mode: bool = False, initial_dir: Optional[Path] = None) -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox

    bundle_root = get_bundle_root()
    root = tk.Tk()
    root.title(f"{APP_NAME} Setup v{APP_VERSION}" if not uninstall_mode else f"Uninstall {APP_NAME}")
    root.geometry("540x360")
    root.resizable(False, False)
    root.configure(bg="#0f172a")

    ico_path = bundle_root / "assets" / "icon.ico"
    if ico_path.is_file():
        try:
            root.iconbitmap(str(ico_path))
        except Exception:
            pass

    header = tk.Frame(root, bg="#1e293b", height=72)
    header.pack(fill="x")
    header.pack_propagate(False)

    png_path = bundle_root / "assets" / "icon.png"
    logo_img = None
    if png_path.is_file():
        try:
            logo_img = tk.PhotoImage(file=str(png_path)).subsample(5, 5)
            logo_lbl = tk.Label(header, image=logo_img, bg="#1e293b")
            logo_lbl.image = logo_img
            logo_lbl.pack(side="left", padx=(16, 10), pady=10)
        except Exception:
            pass

    title_frame = tk.Frame(header, bg="#1e293b")
    title_frame.pack(side="left", fill="y", pady=12)
    tk.Label(
        title_frame,
        text=f"{APP_NAME} v{APP_VERSION}",
        font=("Segoe UI", 14, "bold"),
        fg="#38bdf8",
        bg="#1e293b",
    ).pack(anchor="w")
    tk.Label(
        title_frame,
        text="Uninstall Wizard" if uninstall_mode else "Windows Setup Wizard",
        font=("Segoe UI", 9),
        fg="#94a3b8",
        bg="#1e293b",
    ).pack(anchor="w")

    body = tk.Frame(root, bg="#0f172a", padx=22, pady=18)
    body.pack(fill="both", expand=True)

    target_dir = initial_dir or get_default_install_dir()
    path_var = tk.StringVar(value=str(target_dir))
    desktop_var = tk.BooleanVar(value=True)
    start_menu_var = tk.BooleanVar(value=True)
    launch_var = tk.BooleanVar(value=True)
    status_var = tk.StringVar(
        value="Click Uninstall to remove WoW Add-on Hub from your computer."
        if uninstall_mode
        else "Choose an installation location and click Install."
    )

    if uninstall_mode:
        tk.Label(
            body,
            text=f"Remove {APP_NAME} from:\n{target_dir}",
            font=("Segoe UI", 10),
            fg="#e2e8f0",
            bg="#0f172a",
            justify="left",
        ).pack(anchor="w", pady=(8, 16))
    else:
        tk.Label(
            body,
            text="Destination Folder:",
            font=("Segoe UI", 10, "bold"),
            fg="#e2e8f0",
            bg="#0f172a",
        ).pack(anchor="w")

        path_row = tk.Frame(body, bg="#0f172a")
        path_row.pack(fill="x", pady=(6, 14))
        entry = tk.Entry(
            path_row,
            textvariable=path_var,
            font=("Segoe UI", 9),
            bg="#1e293b",
            fg="#f8fafc",
            insertbackground="#f8fafc",
            relief="flat",
            highlightthickness=1,
            highlightbackground="#334155",
        )
        entry.pack(side="left", fill="x", expand=True, ipady=6)

        def browse() -> None:
            chosen = filedialog.askdirectory(initialdir=path_var.get() or str(Path.home()))
            if chosen:
                chosen_path = Path(chosen)
                if chosen_path.name != APP_NAME:
                    chosen_path = chosen_path / APP_NAME
                path_var.set(str(chosen_path))

        tk.Button(
            path_row,
            text="Browse...",
            command=browse,
            bg="#334155",
            fg="#f8fafc",
            relief="flat",
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side="left", padx=(8, 0))

        for text, var in (
            ("Create Desktop shortcut", desktop_var),
            ("Create Start Menu shortcut", start_menu_var),
            ("Launch WoW Add-on Hub after setup", launch_var),
        ):
            tk.Checkbutton(
                body,
                text=text,
                variable=var,
                font=("Segoe UI", 9),
                fg="#e2e8f0",
                bg="#0f172a",
                selectcolor="#1e293b",
                activebackground="#0f172a",
                activeforeground="#e2e8f0",
            ).pack(anchor="w", pady=2)

    tk.Label(
        body,
        textvariable=status_var,
        font=("Segoe UI", 9),
        fg="#38bdf8",
        bg="#0f172a",
        wraplength=490,
        justify="left",
    ).pack(anchor="w", pady=(14, 0))

    footer = tk.Frame(root, bg="#0f172a", padx=22, pady=14)
    footer.pack(fill="x", side="bottom")

    action_btn = tk.Button(
        footer,
        text="Uninstall" if uninstall_mode else "Install",
        font=("Segoe UI", 10, "bold"),
        bg="#dc2626" if uninstall_mode else "#0284c7",
        fg="#ffffff",
        relief="flat",
        padx=18,
        pady=6,
        cursor="hand2",
    )
    cancel_btn = tk.Button(
        footer,
        text="Close",
        command=root.destroy,
        font=("Segoe UI", 10),
        bg="#334155",
        fg="#f8fafc",
        relief="flat",
        padx=14,
        pady=6,
        cursor="hand2",
    )
    action_btn.pack(side="right")
    cancel_btn.pack(side="right", padx=(0, 8))

    def on_action() -> None:
        action_btn.config(state="disabled")
        cancel_btn.config(state="disabled")

        def worker() -> None:
            try:
                if uninstall_mode:
                    perform_uninstall(
                        Path(path_var.get()),
                        progress_cb=lambda m: root.after(0, status_var.set, m),
                    )
                    root.after(0, lambda: messagebox.showinfo(APP_NAME, f"{APP_NAME} has been uninstalled."))
                    root.after(0, root.destroy)
                else:
                    dest_exe = perform_install(
                        Path(path_var.get()),
                        create_desktop_shortcut=desktop_var.get(),
                        create_start_menu_shortcut=start_menu_var.get(),
                        bundle_root=bundle_root,
                        progress_cb=lambda m: root.after(0, status_var.set, m),
                    )
                    if launch_var.get():
                        subprocess.Popen([str(dest_exe)], cwd=str(dest_exe.parent))
                    else:
                        root.after(0, lambda: messagebox.showinfo(APP_NAME, f"{APP_NAME} installed to:\n{dest_exe.parent}"))
                    root.after(0, root.destroy)
            except Exception as exc:
                root.after(0, lambda: status_var.set(f"Error: {exc}"))
                root.after(0, lambda: messagebox.showerror("Setup Error", str(exc)))
                root.after(0, lambda: action_btn.config(state="normal"))
                root.after(0, lambda: cancel_btn.config(state="normal"))

        threading.Thread(target=worker, daemon=True).start()

    action_btn.config(command=on_action)
    root.mainloop()


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} Setup")
    parser.add_argument("--verify", action="store_true", help="Verify bundled installer assets and exit")
    parser.add_argument("--silent", action="store_true", help="Run without GUI prompts")
    parser.add_argument("--uninstall", action="store_true", help="Uninstall WoW Add-on Hub")
    parser.add_argument("--install-dir", type=str, default=None, help="Target installation directory")
    parser.add_argument("--no-desktop", action="store_true", help="Skip desktop shortcut")
    parser.add_argument("--no-start-menu", action="store_true", help="Skip start menu shortcut")
    parser.add_argument("--launch", action="store_true", help="Launch app after silent installation")
    args = parser.parse_args(argv)

    bundle_root = get_bundle_root()
    if args.verify:
        payload_exe = get_payload_exe(bundle_root)
        ico = bundle_root / "assets" / "icon.ico"
        if not payload_exe.is_file() or not ico.is_file():
            raise SystemExit(f"Missing installer payload or icon: {payload_exe}, {ico}")
        return 0

    target_dir = Path(args.install_dir) if args.install_dir else get_default_install_dir()
    if args.silent:
        if args.uninstall:
            perform_uninstall(target_dir)
        else:
            dest_exe = perform_install(
                target_dir,
                create_desktop_shortcut=not args.no_desktop,
                create_start_menu_shortcut=not args.no_start_menu,
                bundle_root=bundle_root,
            )
            if args.launch:
                subprocess.Popen([str(dest_exe)], cwd=str(dest_exe.parent))
        return 0

    run_gui(uninstall_mode=args.uninstall, initial_dir=target_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
