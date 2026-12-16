"""Drive a real Tk window and scanner with disposable, local-only inputs."""

import json
import os
import sys
import time

import pytest

from src.application.workspace import Job, Preferences, history


def test_settings_and_recovery(tmp_path):
    prefs = Preferences(1, False, "高危及以上")
    prefs.save(tmp_path)
    assert Preferences.load(tmp_path) == prefs
    (tmp_path / "settings.json").write_text("{")
    assert Preferences.load(tmp_path) == Preferences()
    with pytest.raises(ValueError):
        Preferences(0)
    with pytest.raises(ValueError):
        Preferences(severity="invalid")
    assert not list(history(tmp_path))


def test_partial_and_failure(tmp_path):
    src = tmp_path / "a.py"
    src.write_text("def (")
    job = Job(tmp_path / "work", src, Preferences())
    job.start()
    assert job.finish().status == "扫描不完整"
    failed = Job(tmp_path / "work", src, Preferences(), before=src)
    failed.start()
    with pytest.raises(ValueError):
        failed.finish()
    assert not failed.folder.exists()


@pytest.mark.skipif(sys.platform.startswith("linux") and not os.getenv("DISPLAY"), reason="needs Xvfb")
def test_desktop_flow(tmp_path, monkeypatch):
    from src.presentation import desktop as ui

    root = ui.tk.Tk()
    errors = []
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(ui.messagebox, "showerror", lambda *args: errors.append(args))
    monkeypatch.setattr(ui.messagebox, "askyesno", lambda *args: True)
    monkeypatch.setattr(ui.webbrowser, "open", lambda url: url.endswith(".html"))
    app = ui.Desktop(root, tmp_path / "work")
    source = tmp_path / "目标 项目.py"
    source.write_text("x = 1")
    monkeypatch.setattr(ui.filedialog, "askopenfilename", lambda **kw: str(source))

    def wait():
        deadline = time.monotonic() + 50
        while app.job:
            root.update()
            assert time.monotonic() < deadline
            time.sleep(.03)
        assert not errors

    try:
        root.geometry("840x580")
        for page in [3, 1, 2]:
            app.show(page)
            root.update()
        app.workers.set("1")
        app.cache.set(False)
        app.save()
        assert app.prefs.workers == 1
        app.show(0)
        app.scan()
        assert errors.pop()[0] == "无法扫描"
        app.browse(False)
        app.mode.set("AI 分析")
        app.scan()
        assert errors.pop()[0] == "AI 未配置"
        app.mode.set("本地扫描")
        app.scan()
        wait()
        assert app.records[0].status == "扫描完成"
        app.show(0)
        source.write_text("x = 2")
        app.scan()
        wait()
        dest = tmp_path / "copy.json"
        monkeypatch.setattr(ui.filedialog, "asksaveasfilename", lambda **kw: str(dest))
        app.selected("导出快照")
        assert json.loads(dest.read_text(encoding="utf8"))["total_files"] == 1
        app.tree.selection_set("0", "1")
        app.selected("对比")
        wait()
        assert app.records[0].status == "对比完成"
        app.selected("打开")
        app.selected("删除")
        assert len(app.records) == 2
        app.scan()
        app.cancel()
        wait()
        assert app.notice.get() == "已取消"
    finally:
        root.destroy()
