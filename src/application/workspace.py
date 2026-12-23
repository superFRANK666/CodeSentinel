"""Local desktop jobs. Run the same installed CLI in an isolated process."""

from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryFile
from uuid import uuid4

from src.infrastructure.report_output import report_target

MODES = {"本地扫描": "multi_language", "AI 分析": "ai", "混合分析": "hybrid"}
LEVELS = {"全部级别": "all", "中危及以上": "medium", "高危及以上": "high", "仅严重": "critical"}


def storage():
    return Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".local" / "share") / "CodeSentinel" / "desktop"


@dataclass(frozen=True)
class Preferences:
    workers: int = 2
    cache: bool = True
    severity: str = "全部级别"
    dark: bool = False

    def __post_init__(self):
        if type(self.workers) is not int or not 1 <= self.workers <= 32:
            raise ValueError("并发数应为 1 至 32")
        if type(self.dark) is not bool or type(self.cache) is not bool or self.severity not in LEVELS:
            raise ValueError("无效的扫描设置")

    @classmethod
    def load(cls, home):
        try:
            return cls(**json.loads((home / "settings.json").read_text(encoding="utf8")))
        except (OSError, ValueError, TypeError):
            return cls()

    def save(self, home):
        with report_target(home / "settings.json", []) as tmp:
            tmp.write_text(json.dumps(vars(self)), encoding="utf8")


@dataclass(frozen=True)
class Record:
    folder: Path
    title: str
    date: str
    status: str
    summary: str = ""

    @property
    def html(self):
        return self.folder / "report.html"

    @property
    def snapshot(self):
        return self.folder / "snapshot.json"

    def save(self):
        with report_target(self.folder / "info.json", []) as tmp:
            tmp.write_text(json.dumps([self.title, self.date, self.status, self.summary]), encoding="utf8")

    def remove(self):
        for file in (self.snapshot, self.html, self.folder / "info.json"):
            file.unlink(missing_ok=True)
        self.folder.rmdir()


def history(home):
    for info in sorted(home.glob("run-*/info.json"), reverse=True):
        try:
            values = json.loads(info.read_text(encoding="utf8"))
            if isinstance(values, list) and len(values) in (3, 4) and all(isinstance(x, str) for x in values):
                record = Record(info.parent, *values)
                if record.html.is_file() and not info.parent.is_symlink():
                    yield record
        except (OSError, ValueError):
            continue


class Job:
    def __init__(self, home, target, prefs, mode="本地扫描", before=None):
        now = datetime.now()
        self.date = now.strftime("%Y-%m-%d  %H:%M")
        self.folder = home / f"run-{now:%Y%m%d%H%M%S%f}-{uuid4().hex[:8]}"
        self.title = target.name or str(target)
        self.compare = before is not None
        self.cancelled = False
        self.proc = None
        args = [sys.executable]
        if not getattr(sys, "frozen", False):
            import main
            args.append(str(Path(main.__file__).resolve()))
        output = ["-f", "html", "-o", str(self.folder / "report.html")]
        if before is not None:
            self.title = "对比 · " + self.title
            if target.name == "snapshot.json" and target.parent.parent == home:
                self.title = "对比 · " + next((r.title for r in history(home) if r.snapshot == target), self.title)
            args += ["compare", *output, "--", str(before), str(target)]
        else:
            args += [*output, "--save-snapshot", str(self.folder / "snapshot.json"),
                     "--analyzer", MODES[mode], "--workers", str(prefs.workers),
                     "--severity", LEVELS[prefs.severity]]
            if not prefs.cache:
                args.append("--no-cache")
            args += ["--", str(target)]
        self.command = args

    def start(self):
        self.folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.folder.mkdir(mode=0o700)
        self.log = TemporaryFile()
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        try:
            self.proc = subprocess.Popen(
                self.command, cwd=self.folder.parent, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=self.log, start_new_session=os.name != "nt",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError:
            self.log.close()
            self.folder.rmdir()
            raise

    def cancel(self):
        if self.proc.poll() is not None:
            return
        if os.name == "nt":
            subprocess.run(["taskkill.exe", "/PID", str(self.proc.pid), "/T", "/F"],
                           creationflags=subprocess.CREATE_NO_WINDOW, check=True)
        else:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        self.cancelled = True

    def finish(self):
        code = self.proc.wait()
        with self.log:
            self.log.seek(0)
            detail = self.log.read(2000).decode("utf8", "replace")
        status = ("对比受限" if code else "对比完成") if self.compare else ("扫描不完整" if code else "扫描完成")
        record = Record(self.folder, self.title, self.date, status)
        valid = code in (0, 12) if self.compare else code in (0, 1) and record.snapshot.is_file()
        if self.cancelled or not valid or not record.html.is_file():
            # A terminated writer may leave a staging file inside this private run.
            if self.cancelled:
                for tmp in self.folder.glob("tmp*"):
                    if tmp.is_file():
                        tmp.unlink()
            record.remove()
            if self.cancelled:
                return None
            raise ValueError(detail or "未生成报告，请检查输入文件与设置。")
        if not self.compare and record.snapshot.stat().st_size < 2_000_000:
            data = json.loads(record.snapshot.read_text(encoding="utf8"))
            summary = f"{data['total_files']} 个文件 · {data['total_findings']} 个问题"
            record = Record(self.folder, self.title, self.date, status, summary)
        record.save()
        return record
