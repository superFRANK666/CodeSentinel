"""Tk desktop front end. All scan work stays outside the event loop."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import webbrowser

from src.application.workspace import Job, LEVELS, MODES, Preferences, history, storage
from src.version import VERSION

INK, DIM, NAV = "#15273e", "#54687c", "#102338"
WASH, PAPER, EDGE = "#f3f6fa", "#ffffff", "#dce4ec"
TEAL, MINT = "#08756b", "#64e0c1"
FONT = {"win32": "Microsoft YaHei UI", "darwin": "PingFang SC"}.get(sys.platform, "sans-serif")


def frame(parent, color=None, **kwargs):
    return tk.Frame(parent, bg=color or parent["bg"], **kwargs)


def label(parent, text, size=14, color=INK, bold=False, **opts):
    return tk.Label(parent, text=text, fg=color, bg=parent["bg"], anchor="w", justify="left",
                    font=(FONT, -size, "bold" if bold else "normal"), **opts)


def button(parent, text, action, primary=False, nav=False):
    bg, fg = (TEAL, PAPER) if primary else ((NAV, "#c8d5e3") if nav else ("#eaf0f6", INK))
    item = label(parent, text, color=fg, bold=True, padx=15, pady=9, takefocus=True,
                 cursor="hand2", highlightthickness=2, highlightcolor=MINT)
    item.configure(bg=bg, highlightbackground=bg, anchor="w" if nav else "center")
    hover = "#075b55" if primary else ("#203e58" if nav else "#dbe7f2")
    item.bind("<Enter>", lambda e: item.configure(bg=hover))
    item.bind("<Leave>", lambda e: item.configure(bg=bg))
    for event in ("<ButtonRelease-1>", "<Return>", "<space>"):
        item.bind(event, lambda e: action())
    return item


def panel(parent):
    box = frame(parent, PAPER, highlightbackground=EDGE, highlightthickness=1, padx=22, pady=18)
    box.pack(fill="x", pady=(0, 16))
    return box


def combo(parent, variable, values, width=15):
    return ttk.Combobox(parent, values=list(values), textvariable=variable, state="readonly",
                        width=width, font=(FONT, -14))


class Desktop:
    pages = ("开始扫描", "报告中心", "设置与诊断", "使用帮助")

    def __init__(self, root, home):
        self.root, self.home = root, home
        root.title("CodeSentinel")
        root.geometry("1030x670")
        root.minsize(840, 580)
        root.configure(bg=WASH)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", font=(FONT, -14), rowheight=36, background=PAPER,
                        fieldbackground=PAPER, foreground=INK, borderwidth=0)
        style.configure("Treeview.Heading", font=(FONT, -13, "bold"), foreground=INK,
                        background="#e4ecf3", padding=8, relief="flat")
        style.map("Treeview", background=[("selected", "#d6f4ed")], foreground=[("selected", "#075b55")])
        style.configure("TCombobox", padding=6, bordercolor=EDGE, arrowsize=14)
        style.map("TCombobox", fieldbackground=[("readonly", PAPER)], foreground=[("readonly", INK)])
        style.configure("TCheckbutton", font=(FONT, -14), background=PAPER, foreground=INK)
        style.configure("Horizontal.TProgressbar", background=TEAL, troughcolor=EDGE)
        self.target = tk.StringVar(root)
        self.mode = tk.StringVar(root, "本地扫描")
        self.prefs = Preferences.load(home)
        self.job = None
        self.closing = False
        self.notice = tk.StringVar(root, "就绪")
        rail = frame(root, NAV, width=194)
        rail.pack(side="left", fill="y")
        rail.pack_propagate(False)
        logo = tk.Canvas(rail, width=190, height=98, bg=NAV, highlightthickness=0)
        logo.pack()
        logo.create_polygon(22, 38, 36, 32, 50, 38, 48, 54, 36, 64, 24, 54,
                            outline=MINT, fill="", width=2)
        logo.create_line(29, 47, 34, 52, 43, 42, width=2, fill=MINT)
        logo.create_text(60, 48, text="CodeSentinel", font=(FONT, -17, "bold"), fill=PAPER, anchor="w")
        self.nav = frame(rail)
        self.nav.pack(fill="x", padx=12)
        label(rail, "v" + VERSION, 13, "#a3bbce").pack(side="bottom", anchor="w", padx=26, pady=25)
        main = frame(root, WASH, padx=30, pady=22)
        main.pack(fill="both", expand=True)
        bar = frame(main)
        bar.pack(fill="x", side="bottom")
        label(bar, "", 13, DIM, textvariable=self.notice, wraplength=485).pack(side="left")
        self.stop = button(bar, "取消任务", self.cancel)
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=98)
        self.body = frame(main)
        self.body.pack(fill="both", expand=True)
        self.show(0)

    def show(self, page):
        self.page = page
        for area in (self.body, self.nav):
            for widget in area.winfo_children():
                widget.destroy()
        for i, name in enumerate(self.pages):
            button(self.nav, f"0{i+1}    {name}", lambda n=i: self.show(n), i == page, True).pack(
                fill="x", pady=3)
        top = frame(self.body)
        top.pack(fill="x", pady=(2, 18))
        label(top, self.pages[page], 26, bold=True).pack(side="left")
        if page == 0:
            hint = label(top, "", 13, TEAL, bold=True, padx=10, pady=5)
            hint.pack(side="right")

            def update_mode(*_):
                local = self.mode.get() == "本地扫描"
                hint.configure(text="●  仅在本地分析" if local else "确认后向 AI 发送代码",
                               bg="#daf4eb" if local else "#fff1db", fg=TEAL if local else "#964718")

            update_mode()
            trace = self.mode.trace_add("write", update_mode)
            hint.bind("<Destroy>", lambda e: self.mode.trace_remove("write", trace))
        (self.scan_page, self.reports, self.settings, self.help_page)[page]()

    def browse(self, directory):
        value = filedialog.askdirectory() if directory else filedialog.askopenfilename()
        if value:
            self.target.set(value)

    def scan_page(self):
        box = panel(self.body)
        label(box, "扫描目标", 16, bold=True).pack(anchor="w")
        label(box, "选择一个文件或项目目录，自动识别 Python、JavaScript 和 TypeScript。", 13, DIM).pack(
            anchor="w", pady=(3, 12))
        row = frame(box)
        row.pack(fill="x")
        button(row, "选目录", lambda: self.browse(True)).pack(side="right")
        button(row, "选文件", lambda: self.browse(False)).pack(side="right", padx=6)
        ttk.Entry(row, textvariable=self.target, font=(FONT, -14), width=18).pack(
            fill="x", expand=True, ipady=5, side="left")
        row = frame(box)
        row.pack(fill="x", pady=(21, 0))
        label(row, "分析模式", bold=True).pack(side="left")
        combo(row, self.mode, MODES, 12).pack(side="left", padx=12)
        button(row, "开始扫描   →", self.scan, True).pack(side="right")
        label(box, f"{self.prefs.severity}   /   {self.prefs.workers} 并发   /   "
              f"缓存{'开启' if self.prefs.cache else '关闭'}", 13, DIM).pack(anchor="w", pady=(12, 0))
        box = panel(self.body)
        row = frame(box)
        row.pack(fill="x")
        label(row, "最近报告", 16, bold=True).pack(side="left")
        button(row, "查看全部", lambda: self.show(1)).pack(side="right")
        latest = next(history(self.home), None)
        if latest:
            label(box, latest.title[:43], 15, bold=True).pack(anchor="w", pady=(8, 0))
            button(box, "打开报告", lambda: self.open_report(latest)).pack(side="right")
            label(box, "   ·   ".join(filter(None, [latest.date, latest.status, latest.summary])), 13, TEAL).pack(side="left")
        else:
            label(box, "首次扫描后，可在这里打开离线报告并对比快照。", 14, DIM).pack(anchor="w", pady=10)

    def scan(self):
        value = self.target.get().strip().strip('"')
        path = Path(value).expanduser()
        if not value or not (path.is_dir() or path.is_file()):
            return messagebox.showerror("无法扫描", "请选择有效的文件或目录。")
        mode = self.mode.get()
        if mode != "本地扫描":
            if not os.getenv("OPENAI_API_KEY"):
                return messagebox.showerror("AI 未配置", "请设置 OPENAI_API_KEY 后重新启动，或使用本地扫描。")
            if not messagebox.askyesno("确认使用 AI", "源码可能发送到外部 AI 服务。继续本次分析？"):
                return
        self.start(Job(self.home, path.resolve(), self.prefs, mode))

    def start(self, job):
        if self.job:
            return messagebox.showinfo("任务运行中", "请等待当前任务结束或先取消。")
        try:
            job.start()
        except OSError as error:
            return messagebox.showerror("启动失败", str(error))
        self.job = job
        self.notice.set(("正在对比" if job.compare else "正在扫描") + " · " + job.title[:36])
        self.stop.pack(side="right")
        self.progress.pack(side="right", padx=8)
        self.progress.start(18)
        self.root.after(150, self.poll)

    def poll(self):
        if self.job.proc.poll() is None:
            self.root.after(150, self.poll)
            return
        self.progress.stop()
        self.progress.pack_forget()
        self.stop.pack_forget()
        job, self.job = self.job, None
        try:
            record = job.finish()
            self.notice.set(record.status if record else "已取消")
            if record and not self.closing and self.page in (0, 1):
                self.show(1)
        except (OSError, ValueError) as error:
            self.notice.set("任务失败")
            messagebox.showerror("任务失败", str(error))
        if self.closing:
            self.root.destroy()

    def cancel(self):
        try:
            self.job.cancel()
            self.notice.set("正在停止…")
        except (OSError, subprocess.SubprocessError) as error:
            self.closing = False
            messagebox.showerror("取消失败", str(error))

    def close(self):
        if not self.job:
            self.root.destroy()
        elif messagebox.askyesno("退出", "要停止当前任务并退出吗？"):
            self.closing = True
            self.cancel()

    def reports(self):
        box = panel(self.body)
        button(box, "导入两份 JSON 对比", self.compare).pack(side="right")
        label(box, "选择两条扫描记录，按时间先后对比。", 13, DIM).pack(side="left")
        actions = frame(self.body)
        actions.pack(side="bottom", fill="x", pady=14)
        self.records = list(history(self.home))
        tree = ttk.Treeview(self.body, columns=("name", "time", "status", "summary"), show="headings", height=8)
        self.tree = tree
        for key, text, width in (("name", "目标", 154), ("time", "时间", 150), ("status", "结果", 92),
                                 ("summary", "概览", 156)):
            tree.heading(key, text=text, anchor="w")
            tree.column(key, width=width, stretch=key == "name")
        scroll = ttk.Scrollbar(self.body, command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True)
        for i, record in enumerate(self.records):
            tree.insert("", "end", iid=str(i), values=(record.title, record.date, record.status, record.summary))
        if self.records:
            tree.selection_set("0")
        else:
            tree.insert("", "end", iid="empty", values=("还没有扫描记录", "", ""))
        tree.bind("<Double-1>", lambda e: self.selected("打开"))
        for name in ("打开", "对比", "导出报告", "导出快照", "删除"):
            button(actions, name, lambda n=name: self.selected(n), name == "打开").pack(side="left", padx=(0, 6))

    def selected(self, action):
        items = [self.records[int(i)] for i in self.tree.selection() if i.isdigit()]
        if action == "对比":
            if len(items) != 2 or not all(r.snapshot.is_file() for r in items):
                return messagebox.showinfo("对比", "请选中两条带快照的扫描记录。")
            old, new = sorted(items, key=lambda r: r.folder)
            return self.compare(old.snapshot, new.snapshot)
        if len(items) != 1:
            return messagebox.showinfo("报告", "请选择一条记录。")
        record = items[0]
        try:
            if action == "打开":
                self.open_report(record)
            elif action == "删除":
                if messagebox.askyesno("删除记录", "将删除本地报告和快照，已导出的文件不受影响。"):
                    record.remove()
                    self.show(1)
            else:
                source = record.snapshot if action == "导出快照" else record.html
                if not source.exists():
                    return messagebox.showinfo("导出", "此记录没有对应的文件。")
                dest = filedialog.asksaveasfilename(defaultextension=source.suffix, initialfile=source.name)
                if dest:
                    shutil.copyfile(source, dest)
                    self.notice.set("已导出至 " + dest)
        except OSError as error:
            messagebox.showerror("操作失败", str(error))

    def compare(self, before=None, after=None):
        if before is None:
            before = filedialog.askopenfilename(title="选择上次扫描 JSON")
            if not before:
                return
            after = filedialog.askopenfilename(title="选择本次扫描 JSON")
            if not after:
                return
        self.start(Job(self.home, Path(after), self.prefs, before=Path(before)))

    def open_report(self, record):
        if not record.html.is_file() or not webbrowser.open(record.html.as_uri()):
            messagebox.showerror("报告无法打开", "请检查文件或导出报告后用浏览器打开。")

    def settings(self):
        box = panel(self.body)
        self.workers = tk.StringVar(self.root, str(self.prefs.workers))
        self.cache = tk.BooleanVar(self.root, self.prefs.cache)
        self.level = tk.StringVar(self.root, self.prefs.severity)
        label(box, "桌面扫描偏好", 16, bold=True).pack(anchor="w")
        for name, variable, values in (("并发任务", self.workers, range(1, 33)),
                                       ("最低风险级别", self.level, LEVELS)):
            row = frame(box)
            row.pack(fill="x", pady=9)
            label(row, name).pack(side="left")
            combo(row, variable, values).pack(side="right")
        row = frame(box)
        row.pack(fill="x", pady=7)
        ttk.Checkbutton(row, text="启用本地扫描缓存", variable=self.cache).pack(side="left")
        button(row, "保存设置", self.save, True).pack(side="right")
        box = panel(self.body)
        label(box, "运行环境", 16, bold=True).pack(anchor="w")
        key = "已配置" if os.getenv("OPENAI_API_KEY") else "未配置"
        label(box, f"{sys.platform}   ·   Python {sys.version.split()[0]}   ·   AI 密钥{key}", 14, DIM).pack(
            anchor="w", pady=6)
        label(box, f"本地数据  {self.home}", 13, DIM, wraplength=490).pack(anchor="w")

    def save(self):
        try:
            prefs = Preferences(int(self.workers.get()), self.cache.get(), self.level.get())
            prefs.save(self.home)
            self.prefs = prefs
            if not self.job:
                self.notice.set("设置已保存，下次扫描生效")
        except (OSError, ValueError) as error:
            messagebox.showerror("无法保存", str(error))

    def help_page(self):
        for heading, text in (
            ("01   本地扫描", "选择文件或文件夹即可开始。仅在明确确认后使用 AI。桌面偏好独立保存，不改变命令行设置。"),
            ("02   报告与隐私", "报告可能含代码片段。快照保存相对路径、规则和摘要。请妥善保管，报告中心可删除记录。"),
            ("03   对比变化", "按住 Ctrl 或 ⌘ 选择两次扫描进行对比，也可导入两个 JSON。范围不完整时请先检查缺失文件。"),
        ):
            box = panel(self.body)
            label(box, heading, 16, bold=True).pack(anchor="w")
            label(box, text, 14, DIM, wraplength=485).pack(anchor="w", pady=(7, 0))


def launch():
    if sys.platform == "win32" and getattr(sys, "frozen", False):
        import ctypes
        kernel = ctypes.windll.kernel32
        if kernel.GetConsoleProcessList((ctypes.c_ulong * 3)(), 3) <= 2:
            kernel.FreeConsole()
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"无法启动桌面窗口，请检查图形环境。{exc}", file=sys.stderr)
        return 1
    Desktop(root, storage())
    root.mainloop()
    return 0
