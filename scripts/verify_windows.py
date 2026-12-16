"""Verify the local candidate or re-download the same public release on a fresh Windows runner."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen
from zipfile import ZipFile

from create_release import ASSETS, EXE, ROOT, VERSION, digest, signature


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def download(folder, checksum, preview=False):
    base = f"https://github.com/superFRANK666/CodeSentinel/releases/download/v{VERSION}/"
    for name in ("checksums.txt", "manifest.json", EXE, f"CodeSentinel-Windows-v{VERSION}.zip",
                 f"CodeSentinel-Setup-x64-v{VERSION}.exe"):
        for attempt in range(3):
            try:
                with urlopen(base + name, timeout=90) as source, (folder / name).open("wb") as target:
                    shutil.copyfileobj(source, target)
                break
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(3)
        if name == "checksums.txt":
            require(digest(folder / name) == checksum, "Public checksums differ from CI")
        if preview:
            verify_provenance(folder / name)
        print("Downloaded", name, flush=True)


def verify_provenance(path):
    repo = "superFRANK666/CodeSentinel"
    subprocess.run([
        "gh", "attestation", "verify", str(path), "--repo", repo,
        "--signer-workflow", f"{repo}/.github/workflows/ci.yml",
        "--source-digest", os.environ["GITHUB_SHA"], "--source-ref", "refs/heads/master",
        "--deny-self-hosted-runners",
    ], check=True)


def verify_files(directory):
    found = set()
    for line in (directory / "checksums.txt").read_text(encoding="utf-8").splitlines():
        expected, name = line.split("  ", 1)
        path = (directory / name).resolve()
        require(path.is_relative_to(directory.resolve()) and name not in found, "Invalid checksum path")
        require(digest(path) == expected, f"Checksum mismatch for {name}")
        found.add(name)
    require(EXE in found, "Missing binary checksum")
    return found


def smoke(app, cwd):
    def command(*args, code=0):
        run = subprocess.run(args, cwd=cwd, timeout=90, capture_output=True, encoding="utf-8", errors="replace")
        require(run.returncode == code, f"{args}: {run.returncode} {run.stderr} {run.stdout[:300]}")
        return run.stdout.strip()

    require(command(app / EXE, "--version").endswith(VERSION), "CLI version mismatch")
    require(command(app / "quick_start.bat", "spec-version") == "2.0.0", "Launcher failed")
    wrapper = app / "codesentinel.cmd"
    require(json.loads(command(wrapper, "config-validate", "-ConfigFile", app / "codesentinel.config.json"))["valid"],
            "Config failed")
    command(wrapper, "rules-list")
    sample = app / "examples/review"
    output = cwd / "对比.html"
    command(wrapper, "compare", sample / "after.json", "-DiffFrom", sample / "before.json",
            "-FailOn", "high", "-Format", "html", "-Output", output, code=11)
    require("触发门槛" in output.read_text(encoding="utf-8"), "Offline report failed")
    print("Verified packaged CLI, launcher, configuration, rules and comparison", app, flush=True)


def smoke_desktop(binary, cwd):
    """Start the installed bundle, find its actual Tk window and close it normally."""
    import ctypes
    from ctypes import wintypes

    import psutil

    user = ctypes.WinDLL("user32", use_last_error=True)
    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    user.GetWindowTextW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
    user.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
    user.IsWindowVisible.argtypes = (wintypes.HWND,)
    windows = []
    owners = set()

    @callback
    def visit(hwnd, _):
        pid = wintypes.DWORD()
        user.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value in owners and user.IsWindowVisible(hwnd):
            title = ctypes.create_unicode_buffer(128)
            user.GetWindowTextW(hwnd, title, len(title))
            if title.value == "CodeSentinel":
                windows.append(hwnd)
        return True

    proc = subprocess.Popen([binary, "--gui"], cwd=cwd, creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        parent = psutil.Process(proc.pid)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and not windows:
            require(proc.poll() is None, "Desktop exited during startup")
            owners = {proc.pid, *(p.pid for p in parent.children(recursive=True))}
            user.EnumWindows(visit, 0)
            time.sleep(.25)
        require(windows, "No visible CodeSentinel window")
        require(user.PostMessageW(windows[0], 0x0010, 0, 0), "WM_CLOSE failed")
        require(proc.wait(timeout=30) == 0, "Desktop failed to exit normally")
        print("Installed desktop opened and closed normally", flush=True)
    finally:
        if proc.poll() is None:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], check=False)
            proc.wait(timeout=15)


def check_desktop(expected, product_type, build):
    require(product_type == 1, "A Windows client OS is required, not a server")
    compatible = 19045 <= build < 22000 if expected == "10" else build >= 22000
    require(compatible, f"Expected Windows {expected}, found build {build}")


def desktop(expected):
    raw = subprocess.check_output([
        "pwsh", "-NoProfile", "-Command",
        "Get-CimInstance Win32_OperatingSystem | Select-Object Caption,ProductType,BuildNumber | ConvertTo-Json"
    ], encoding="utf-8")
    info = json.loads(raw)
    check_desktop(expected, info["ProductType"], int(info["BuildNumber"]))
    print("Desktop OS:", info, flush=True)


def verify(folder, temp, signed=False):
    files = verify_files(folder)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    expected = os.environ.get("GITHUB_SHA") or subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    require(manifest["commit"] == expected and manifest["version"] == VERSION, "Unexpected build")
    require(files == set(manifest["assets"]) | {"manifest.json"}, "Asset list mismatch")
    for name, meta in manifest["assets"].items():
        require(digest(folder / name) == meta["sha256"] and (folder / name).stat().st_size == meta["size_bytes"],
                f"Invalid manifest entry {name}")
    if signed:
        require(signature(folder / EXE) == manifest.get("publisher"), "Publisher mismatch")
        signature(folder / f"CodeSentinel-Setup-x64-v{VERSION}.exe")
    else:
        require(not manifest.get("publisher"), "Signed builds require --signed")
    portable = temp / "便携 版"
    with ZipFile(folder / f"CodeSentinel-Windows-v{VERSION}.zip") as archive:
        archive.extractall(portable)
    contents = verify_files(portable)
    require(digest(portable / EXE) == digest(folder / EXE), "Portable EXE differs")
    smoke(portable, temp)
    installed = temp / "安装 目录"
    setup = folder / f"CodeSentinel-Setup-x64-v{VERSION}.exe"
    silent = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
    subprocess.run([setup, *silent, "/NOICONS", f"/DIR={installed}"], check=True, timeout=120)
    require(verify_files(installed) == contents, "Installer contents differ")
    require(digest(installed / EXE) == digest(folder / EXE), "Installed EXE differs")
    if signed:
        signature(installed / EXE)
    smoke(installed, temp)
    smoke_desktop(installed / EXE, temp)
    env = dict(os.environ, CODESENTINEL_TEST_EXE=str(installed / EXE))
    subprocess.run([sys.executable, "-m", "pytest", "--no-cov", "-W", "error", "tests/integration/test_cli.py"],
                   cwd=ROOT, env=env, check=True)
    uninstaller = installed / "unins000.exe"
    config = installed / "codesentinel.config.json"
    saved = config.read_bytes()
    subprocess.run([uninstaller, *silent], check=True, timeout=90)
    # Inno Setup can finish self-removal after the launcher returns on Windows Arm.
    deadline = time.monotonic() + 60
    while (installed / EXE).exists() or uninstaller.exists():
        require(time.monotonic() < deadline, "Uninstall did not remove the app and uninstaller")
        time.sleep(0.5)
    require(config.read_bytes() == saved, "Uninstall changed the user's configuration")
    print("Windows install, integration tests and uninstall passed", VERSION)


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser()
    parser.add_argument("--public-checksum", help="Expected SHA256 of checksums.txt from the CI artifact")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preview", action="store_true", help="Require GitHub provenance for a public RC")
    mode.add_argument("--signed", action="store_true", help="Require embedded signatures and timestamps")
    parser.add_argument("--desktop", choices=("10", "11"))
    args = parser.parse_args()
    if args.desktop:
        desktop(args.desktop)
    if args.preview and (not args.public_checksum or "-rc." not in VERSION or
                         os.environ.get("GITHUB_REF") != f"refs/tags/v{VERSION}"):
        parser.error("Preview verification requires the exact release candidate tag and checksum")
    if args.public_checksum and not (args.signed or args.preview):
        parser.error("Public releases require --signed")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        assets = ASSETS
        if args.public_checksum:
            assets = root / "download"
            assets.mkdir()
            download(assets, args.public_checksum, args.preview)
        verify(assets, root, args.signed)
