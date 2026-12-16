"""Build and package Windows x64 assets from a clean checkout (Python 3.12)."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"].replace("rc", "-rc.")
DIST = ROOT / "dist"
PAYLOAD = DIST / "portable"
ASSETS = DIST / "assets"
EXE = "CodeSentinel.exe"
REQUIRED = (
    "codesentinel.cmd", "codesentinel.ps1", "quick_start.bat", "codesentinel.config.json",
    "codesentinel.rules.lock.json", "README.md", "README.zh-CN.md", "INSTALLATION.md",
    "src/application/review/theme.css", "RELEASE_NOTES.md", "LICENSE", ".env.example", "config/default.json",
    "examples/review/before.json", "examples/review/after.json",
)


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checksum_list(paths, base):
    return "".join(f"{digest(p)}  {p.relative_to(base).as_posix()}\n" for p in sorted(paths))


def build():
    DIST.mkdir(exist_ok=True)
    version = tuple(map(int, VERSION.partition("-")[0].split("."))) + (0,)
    info = DIST / "version.txt"
    info.write_text(f"""VSVersionInfo(
      ffi=FixedFileInfo({version}, {version}, 0x3F, 0, 0x40004, 1, 0, (0, 0)),
      kids=[StringFileInfo([StringTable('040904B0', [
        StringStruct('ProductName', 'CodeSentinel'), StringStruct('FileDescription', 'CodeSentinel CLI'),
        StringStruct('OriginalFilename', '{EXE}'), StringStruct('FileVersion', '{VERSION}'),
        StringStruct('ProductVersion', '{VERSION}')])]),
        VarFileInfo([VarStruct('Translation', [1033, 1200])])])""", encoding="utf-8", newline="\n")
    subprocess.run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--noupx",
        "--name", "CodeSentinel", "--version-file", info, "--specpath", DIST,
        "--collect-data", "src.infrastructure", "--collect-data", "src.application.review", ROOT / "main.py",
    ], cwd=ROOT, check=True)
    binary = DIST / EXE
    if subprocess.check_output([binary, "--version"], text=True).strip().split()[-1] != VERSION:
        raise SystemExit("CLI version mismatch")
    package()
    seal()


def signature(path):
    publisher = os.environ.get("WINDOWS_PUBLISHER", "").strip()
    if not publisher:
        raise SystemExit("WINDOWS_PUBLISHER must be the expected full certificate subject")
    subprocess.run(["pwsh", "-NoProfile", "-File", ROOT / "scripts/verify_signature.ps1",
                    "-Path", path, "-Publisher", publisher], check=True)
    return publisher


def package(signed=False):
    binary = DIST / EXE
    if signed:
        signature(binary)
    for folder in (ASSETS, PAYLOAD):
        folder.mkdir(parents=True, exist_ok=True)
        if any(folder.iterdir()):
            raise SystemExit(f"Non-empty package directory: {folder}")
    compiler = shutil.which("ISCC") or Path(os.environ["ProgramFiles(x86)"]) / "Inno Setup 6" / "ISCC.exe"
    shutil.copyfile(binary, ASSETS / EXE)
    shutil.copyfile(binary, PAYLOAD / EXE)
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "docs", "schemas", "policies", "rulepacks"], cwd=ROOT
    ).decode().strip("\0").split("\0")
    for name in [*REQUIRED, *tracked]:
        source = ROOT / name
        if source.is_symlink() or source.suffix.lower() not in {".css", ".md", ".json", ".cmd", ".ps1", ".bat", ".example", ""}:
            raise SystemExit(f"Unexpected package input: {name}")
        dest = PAYLOAD / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
    contents = [p for p in PAYLOAD.rglob("*") if p.is_file()]
    internal = PAYLOAD / "checksums.txt"
    internal.write_text(checksum_list(contents, PAYLOAD), encoding="utf-8", newline="\n")
    archive = ASSETS / f"CodeSentinel-Windows-v{VERSION}.zip"
    with ZipFile(archive, "w", compression=ZIP_DEFLATED) as zf:
        for path in sorted([*contents, internal]):
            zf.write(path, path.relative_to(PAYLOAD).as_posix())
    channel = ["/DPreview"] if "-rc." in VERSION else []
    subprocess.run([compiler, "/Qp", *channel, f"/DAppVersion={VERSION}", f"/DFileVersion={VERSION.partition('-')[0]}.0", ROOT / "scripts/windows.iss"], check=True)


def seal(signed=False):
    binary = ASSETS / EXE
    archive = ASSETS / f"CodeSentinel-Windows-v{VERSION}.zip"
    setup = ASSETS / f"CodeSentinel-Setup-x64-v{VERSION}.exe"
    publisher = None
    if signed:
        publisher = signature(binary)
        signature(setup)
    products = [setup, binary, archive]
    manifest = ASSETS / "manifest.json"
    manifest.write_text(json.dumps({
        "version": VERSION, "platform": "windows-x64", "publisher": publisher,
        "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "assets": {p.name: {"sha256": digest(p), "size_bytes": p.stat().st_size} for p in products},
    }, indent=2), encoding="utf-8", newline="\n")
    (ASSETS / "checksums.txt").write_text(checksum_list([setup, ASSETS / EXE, archive, manifest], ASSETS), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", nargs="?", choices=["build", "package-signed", "seal-signed"], default="build")
    phase = parser.parse_args().phase
    if phase == "package-signed":
        package(signed=True)
    elif phase == "seal-signed":
        seal(signed=True)
    else:
        build()
