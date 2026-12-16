"""Build and package Windows x64 assets from a clean checkout (Python 3.12)."""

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
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
DIST = ROOT / "dist"
PAYLOAD = DIST / "portable"
ASSETS = DIST / "assets"
EXE = "CodeSentinel.exe"
REQUIRED = (
    "codesentinel.cmd", "codesentinel.ps1", "quick_start.bat", "codesentinel.config.json",
    "codesentinel.rules.lock.json", "README.md", "README.zh-CN.md", "INSTALLATION.md",
    "RELEASE_NOTES.md", "LICENSE", ".env.example", "config/default.json",
    "examples/review/before.json", "examples/review/after.json",
)


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checksum_list(paths, base):
    return "".join(f"{digest(p)}  {p.relative_to(base).as_posix()}\n" for p in sorted(paths))


def build():
    compiler = shutil.which("ISCC") or Path(os.environ["ProgramFiles(x86)"]) / "Inno Setup 6" / "ISCC.exe"
    for folder in (ASSETS, PAYLOAD):
        folder.mkdir(parents=True, exist_ok=True)
        if any(folder.iterdir()):
            raise SystemExit(f"Build from a clean checkout. Non-empty directory: {folder}")
    version = tuple(map(int, VERSION.split("."))) + (0,)
    info = DIST / "version.txt"
    info.write_text(f"""VSVersionInfo(
      ffi=FixedFileInfo(filevers={version}, prodvers={version}, filetype=1, OS=0x40004),
      kids=[StringFileInfo([StringTable('040904B0', [
        StringStruct('ProductName', 'CodeSentinel'), StringStruct('FileDescription', 'CodeSentinel CLI'),
        StringStruct('OriginalFilename', '{EXE}'), StringStruct('FileVersion', '{VERSION}'),
        StringStruct('ProductVersion', '{VERSION}')])]),
        VarFileInfo([VarStruct('Translation', [1033, 1200])])])""", encoding="utf-8")
    subprocess.run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--noupx",
        "--name", "CodeSentinel", "--version-file", info, "--specpath", DIST,
        "--collect-data", "src.infrastructure", "--collect-data", "src.application.review", ROOT / "main.py",
    ], cwd=ROOT, check=True)
    binary = DIST / EXE
    if subprocess.check_output([binary, "--version"], text=True).strip().split()[-1] != VERSION:
        raise SystemExit("CLI version mismatch")
    shutil.copyfile(binary, ASSETS / EXE)
    shutil.copyfile(binary, PAYLOAD / EXE)
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "docs", "schemas", "policies", "rulepacks"], cwd=ROOT
    ).decode().strip("\0").split("\0")
    for name in [*REQUIRED, *tracked]:
        source = ROOT / name
        if source.is_symlink() or source.suffix.lower() not in {".md", ".json", ".cmd", ".ps1", ".bat", ".example", ""}:
            raise SystemExit(f"Unexpected package input: {name}")
        dest = PAYLOAD / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
    contents = [p for p in PAYLOAD.rglob("*") if p.is_file()]
    internal = PAYLOAD / "checksums.txt"
    internal.write_text(checksum_list(contents, PAYLOAD), encoding="utf-8")
    archive = ASSETS / f"CodeSentinel-Windows-v{VERSION}.zip"
    with ZipFile(archive, "w", compression=ZIP_DEFLATED) as zf:
        for path in sorted([*contents, internal]):
            zf.write(path, path.relative_to(PAYLOAD).as_posix())
    subprocess.run([compiler, "/Qp", f"/DAppVersion={VERSION}", ROOT / "scripts/windows.iss"], check=True)
    setup = ASSETS / f"CodeSentinel-Setup-x64-v{VERSION}.exe"
    products = [setup, binary, archive]
    manifest = ASSETS / "manifest.json"
    manifest.write_text(json.dumps({
        "version": VERSION, "platform": "windows-x64",
        "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "assets": {p.name: {"sha256": digest(p), "size_bytes": p.stat().st_size} for p in products},
    }, indent=2), encoding="utf-8")
    (ASSETS / "checksums.txt").write_text(checksum_list([setup, ASSETS / EXE, archive, manifest], ASSETS), encoding="utf-8")


if __name__ == "__main__":
    build()
