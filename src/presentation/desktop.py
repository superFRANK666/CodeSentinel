"""Tk desktop front end. All scan work stays outside the event loop."""

from dataclasses import replace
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

from .widgets import Action, FONT, MINT, NAV, WHITE, Palette, Radar, bind_variable, icon, panel


def frame(parent, color=None, **kwargs):
    return tk.Frame(parent, bg=color or parent["bg"], **kwargs)


def label(parent, text, size=14, color=None, bold=False, **opts):
    return tk.Label(parent, text=text, fg=color or parent.winfo_toplevel().palette.ink,
                    bg=parent["bg"], anchor="w", justify="left", padx=0, pady=0,
                    font=(FONT, -size, "bold" if bold else "normal"), **opts)


def combo(parent, variable, values, width=15):
    return ttk.Combobox(parent, values=list(values), textvariable=variable, state="readonly",
                        width=width, font=(FONT, -14))


class Desktop:
    pages = ("开始扫描", "报告中心", "设置与诊断", "使用帮助")

    def __init__(self, root, home):
        self.root, self.home = root, home
        root.title("CodeSentinel")
        root.geometry("1100x740")
        root.minsize(840, 580)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.target = tk.StringVar(root)
        self.mode = tk.StringVar(root, "本地扫描")
        self.prefs = Preferences.load(home)
        self.workers = tk.StringVar(root, str(self.prefs.workers))
        self.cache = tk.BooleanVar(root, self.prefs.cache)
        self.level = tk.StringVar(root, self.prefs.severity)
        self.query = tk.StringVar(root)
        self.state = tk.StringVar(root, "全部状态")
        self.notice = tk.StringVar(root, "就绪")
        self.job = None
        self.closing = False
        self.rail = frame(root, NAV, width=190)
        self.rail.pack(side="left", fill="y")
        self.rail.pack_propagate(False)
        logo = tk.Canvas(self.rail, width=188, height=88, bg=NAV, highlightthickness=0)
        logo.pack()
        logo.create_polygon(20, 34, 35, 28, 50, 34, 48, 51, 35, 62, 22, 51, fill=MINT)
        logo.create_line(27,43,33,49,43,38,fill=NAV,width=3,joinstyle="round")
        logo.create_text(59, 45, text="CodeSentinel", font=(FONT, -17, "bold"), fill=WHITE, anchor="w")
        frame(self.rail, "#27364a", height=1).pack(fill="x", padx=18)
        label(self.rail, "工作区", 12, "#95a9c0", True).pack(anchor="w", padx=26, pady=(27,10))
        self.nav = frame(self.rail)
        self.nav.pack(fill="x", padx=12)
        label(self.rail, "v" + VERSION, 12, "#a3bbce").pack(side="bottom", anchor="w", padx=26, pady=22)
        self.theme = frame(self.rail)
        self.theme.pack(fill="x", side="bottom", padx=12)
        self.main = frame(root, NAV, padx=26, pady=18)
        self.main.pack(fill="both", expand=True)
        self.apply_theme(0)
        root.bind("<Control-f>", self.find)
        if sys.platform == "darwin":
            root.bind("<Command-f>", self.find)
        for i in range(4):
            root.bind(f"<Alt-Key-{i+1}>", lambda e, n=i: self.show(n))

    def find(self, event):
        if self.page != 1:
            self.show(1)
        self.search.focus_set()
        self.search.selection_range(0, "end")
        return "break"

    def toggle_theme(self):
        prefs = replace(self.prefs, dark=not self.prefs.dark)
        try:
            prefs.save(self.home)
        except OSError as error:
            return messagebox.showerror("无法保存主题", str(error))
        selected = self.tree.selection() if self.page == 1 else ()
        if self.job:
            self.progress.stop()
        self.prefs = prefs
        self.apply_theme(self.page)
        if selected and all(self.tree.exists(i) for i in selected):
            self.tree.selection_set(selected)

    def apply_theme(self, page):
        for area in (self.main, self.theme):
            for widget in area.winfo_children():
                widget.destroy()
        p = self.root.palette = Palette(self.prefs.dark)
        self.main.configure(bg=p.bg)
        Action(self.theme, "切换浅色" if p.dark else "切换深色",
               self.toggle_theme, "nav", "moon").pack(fill="x")
        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", font=(FONT, -14), rowheight=42, background=p.paper,
                        fieldbackground=p.paper, foreground=p.ink, borderwidth=0)
        style.configure("Treeview.Heading", font=(FONT, -13, "bold"), foreground=p.dim,
                        background=p.bg, padding=9, relief="flat")
        style.map("Treeview", background=[("selected", p.tint)], foreground=[("selected", p.accent)])
        style.configure("Vertical.TScrollbar", background=p.line, troughcolor=p.bg, arrowcolor=p.dim,
                        bordercolor=p.bg, lightcolor=p.line, darkcolor=p.line)
        style.configure("TCombobox", padding=6, bordercolor=p.line, arrowsize=14,
                        background=p.paper, arrowcolor=p.ink, selectbackground=p.paper, selectforeground=p.ink)
        style.map("TCombobox", fieldbackground=[("readonly", p.paper)], foreground=[("readonly", p.ink)])
        style.configure("Horizontal.TProgressbar", background="#139c86", troughcolor=p.line)
        bar = frame(self.main)
        bar.pack(fill="x", side="bottom")
        self.stop = Action(bar, "取消任务", self.cancel, "danger", "close")
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=100)
        label(bar, "", 12, p.dim, textvariable=self.notice, wraplength=335).pack(side="left")
        if self.job:
            self.busy()
        self.viewport = tk.Canvas(self.main, bg=p.bg, highlightthickness=0, bd=0)
        self.scrollbar = ttk.Scrollbar(self.main, command=self.viewport.yview)
        self.viewport.configure(yscrollcommand=self.scrollbar.set)
        self.viewport.pack(fill="both", expand=True, side="left")
        self.body = frame(self.viewport)
        self.window = self.viewport.create_window(0, 0, window=self.body, anchor="nw")
        self.viewport.bind("<Configure>", self.layout)
        self.body.bind("<Configure>", self.layout)
        self.root.bind("<MouseWheel>", self.wheel)
        self.root.bind("<Button-4>", self.wheel)
        self.root.bind("<Button-5>", self.wheel)
        self.show(page)

    def wheel(self, event):
        if self.scrollbar.winfo_ismapped() and not isinstance(event.widget, ttk.Combobox):
            step = -1 if event.num == 4 or event.delta > 0 else 1
            self.viewport.yview_scroll(step, "units")

    def layout(self, event=None):
        height = self.viewport.winfo_height()
        if height < 2:
            return
        compact = height < 590
        for panel_box, pad in self.body.panels:
            if panel_box.winfo_exists():
                panel_box.pack_configure(pady=7 if compact else pad)
                panel_box.master.pack_configure(pady=(0, 6 if compact else 14))
        content = max(height, self.body.winfo_reqheight()) if self.page != 1 else height
        if content > height:
            if not self.scrollbar.winfo_manager():
                self.scrollbar.pack(side="right", fill="y")
        else:
            self.scrollbar.pack_forget()
        width = self.viewport.winfo_width()
        self.viewport.itemconfigure(self.window, width=width, height=content)
        self.viewport.configure(scrollregion=(0, 0, width, content))

    def show(self, page):
        p = self.root.palette
        self.page = page
        self.viewport.yview_moveto(0)
        self.body.panels = []
        for area in (self.body, self.nav):
            for widget in area.winfo_children():
                widget.destroy()
        for i, name in enumerate(self.pages):
            Action(self.nav, name, lambda n=i: self.show(n), "nav",
                   ("scan","report","tune","help")[i], selected=i == page).pack(fill="x", pady=4)
        top = frame(self.body)
        top.pack(fill="x", pady=(0, 14))
        label(top, self.pages[page], 25, bold=True).pack(side="left")
        if page == 0:
            hint = label(top, "", 13, p.accent, True)
            hint.pack(side="right")

            def update_mode(*_):
                local = self.mode.get() == "本地扫描"
                hint.configure(text="●  仅在本地分析" if local else "●  确认后向 AI 发送代码",
                               fg=p.accent if local else ("#ffcb79" if p.dark else "#975217"))

            update_mode()
            bind_variable(hint, self.mode, update_mode)
        (self.scan_page, self.reports, self.settings, self.help_page)[page]()
        self.layout()

    def browse(self, directory):
        value = filedialog.askdirectory() if directory else filedialog.askopenfilename()
        if value:
            self.target.set(value)

    def scan_page(self):
        p = self.root.palette
        box = panel(self.body, "#122d42", pad=14)
        self.radar = Radar(box)
        self.radar.pack(side="right", padx=(12,0))
        form = frame(box)
        form.pack(side="left", fill="x", expand=True)
        label(form, "扫描目标", 18, WHITE, True).pack(anchor="w")
        label(form, "支持 Python、JavaScript 和 TypeScript", 13, "#b0cadb").pack(anchor="w", pady=(3,10))
        field = frame(form, "#203f54", highlightbackground="#426478", highlightthickness=1)
        field.pack(fill="x")
        entry = tk.Entry(field, textvariable=self.target, font=(FONT,-14), fg=WHITE, bg=field["bg"],
                         insertbackground=MINT, relief="flat", highlightthickness=0, width=12)
        entry.pack(fill="x", padx=10, ipady=7)
        entry.bind("<Return>", lambda _: self.scan())
        entry.bind("<FocusIn>", lambda _: field.configure(highlightbackground=MINT))
        entry.bind("<FocusOut>", lambda _: field.configure(highlightbackground="#426478"))
        prompt = label(field, "输入或粘贴文件、目录路径", 13, "#b5cada")
        prompt.bind("<Button-1>", lambda _: entry.focus_set())

        def path_state(*_):
            if self.target.get() or entry.tk.call("focus") == str(entry):
                prompt.place_forget()
                if entry.tk.call("focus") != str(entry):
                    entry.xview_moveto(1)
            else:
                prompt.place(x=10, rely=.5, anchor="w")

        entry.bind("<FocusIn>", path_state, add="+")
        entry.bind("<FocusOut>", path_state, add="+")
        bind_variable(entry, self.target, path_state)
        path_state()
        choices = frame(form)
        choices.pack(fill="x", pady=(10,0))
        Action(choices, "选择目录", lambda: self.browse(True), "mint", "folder").pack(side="left")
        Action(choices, "选择文件", lambda: self.browse(False), "hero", "report").pack(side="left", padx=10)
        box = panel(self.body, pad=14)
        label(box, "分析模式", 16, bold=True).pack(anchor="w")
        modes = frame(box)
        modes.pack(fill="x", pady=(10,12))
        self.choices = {}
        for i, (mode, symbol, note) in enumerate(zip(MODES, ("local","ai","layers"),
                ("离线运行，无需密钥", "使用已配置的 AI 服务", "本地规则与 AI 协同"))):
            modes.columnconfigure(i, weight=1, uniform="mode")
            item = Action(modes, mode, lambda m=mode: self.mode.set(m), "mode", symbol, note, self.mode.get() == mode)
            item.grid(row=0, column=i, sticky="ew", padx=(0, 9 if i < 2 else 0))
            self.choices[mode] = item

        def highlight(*_):
            for name, item in self.choices.items():
                item.change("selected", name == self.mode.get())

        bind_variable(modes, self.mode, highlight)
        row = frame(box)
        row.pack(fill="x")
        label(row, f"{self.prefs.severity}    ·    {self.prefs.workers} 并发    ·    "
              f"缓存{'开启' if self.prefs.cache else '关闭'}", 13, p.dim).pack(side="left")
        self.run_button = Action(row, "开始扫描", self.scan, "primary", "play")
        self.run_button.pack(side="right")
        self.run_button.change("enabled", not self.job)
        box = panel(self.body, pad=12)
        row = frame(box)
        row.pack(fill="x")
        label(row, "最近报告", 16, bold=True).pack(side="left")
        Action(row, "查看全部", lambda: self.show(1), "link", "arrow").pack(side="right")
        latest = next(history(self.home), None)
        if latest:
            Action(box, "打开报告", lambda: self.open_report(latest), symbol="report").pack(side="right")
            label(box, latest.title[:30], 14, bold=True).pack(anchor="w")
            label(box, "  ·  ".join(filter(None, [latest.date, latest.status, latest.summary])),
                  12, p.dim).pack(anchor="w", pady=(3,0))
        else:
            label(box, "完成首次扫描后，可在这里查看报告和对比快照。", 13, p.dim).pack(anchor="w", pady=6)

    def busy(self):
        self.stop.pack(side="right")
        self.progress.pack(side="right", padx=8)
        self.progress.start(50)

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
        self.busy()
        if self.page == 0:
            self.run_button.change("enabled", False)
        self.root.after(150, self.poll)

    def poll(self):
        if self.job.proc.poll() is None:
            if self.page == 0:
                self.radar.sweep(16)
            self.root.after(150, self.poll)
            return
        if self.page == 0:
            self.run_button.change("enabled", True)
        self.progress.stop()
        self.progress.pack_forget()
        self.stop.pack_forget()
        job, self.job = self.job, None
        try:
            record = job.finish()
            self.notice.set(record.status if record else "已取消")
            if record and not self.closing and self.page in (0, 1):
                self.clear_filters()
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
        p = self.root.palette
        box = panel(self.body, pad=12)
        Action(box, "导入对比", self.compare, "normal", "layers").pack(side="right")
        combo(box, self.state, ["全部状态", "扫描完成", "扫描不完整", "对比完成", "对比受限"], 10).pack(side="right", padx=10)
        bar = frame(box, p.bg)
        bar.pack(fill="x", expand=True)
        lens = tk.Canvas(bar, width=32, height=36, highlightthickness=0, bg=p.bg)
        lens.pack(side="left")
        icon(lens, "search", 8, 8, p.dim)
        Action(bar, "清空", self.clear_filters, "link").pack(side="right")
        self.search = tk.Entry(bar, textvariable=self.query, width=8, font=(FONT,-14), bg=p.bg,
                               fg=p.ink, insertbackground=p.ink, relief="flat", highlightthickness=0)
        self.search.pack(side="left", expand=True, fill="x", ipady=6)
        self.search.bind("<Escape>", lambda _: self.clear_filters())
        actions = frame(self.body)
        actions.pack(side="bottom", fill="x", pady=12)
        self.records = list(history(self.home))
        self.count = label(self.body, "", 13, p.dim)
        self.count.pack(anchor="w", pady=(0,10))
        tree = ttk.Treeview(self.body, columns=("name", "time", "status", "summary"), show="headings", height=6)
        self.tree = tree
        for key, text, width in (("name", "扫描目标", 154), ("time", "时间", 152), ("status", "结果", 100),
                                 ("summary", "概览", 162)):
            tree.heading(key, text=text, anchor="w")
            tree.column(key, width=width, stretch=key == "name")
        scroll = ttk.Scrollbar(self.body, command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True)
        tree.tag_configure("partial", foreground="#ffc775" if p.dark else "#9e5112")
        tree.bind("<Double-1>", lambda e: self.selected("打开") if tree.identify_row(e.y).isdigit() else None)
        tree.bind("<Return>", lambda e: self.selected("打开"))
        self.actions = {}
        for name, kind in (("打开","primary"),("对比","normal"),("导出报告","normal"),
                           ("导出快照","normal"),("删除","danger")):
            item = Action(actions, name, lambda n=name: self.selected(n), kind)
            item.pack(side="right" if name == "删除" else "left", padx=(0,6))
            self.actions[name] = item
        tree.bind("<<TreeviewSelect>>", self.selection_state)
        bind_variable(tree, self.query, self.filter_reports)
        bind_variable(tree, self.state, self.filter_reports)
        self.filter_reports()

    def clear_filters(self):
        self.query.set("")
        self.state.set("全部状态")

    def filter_reports(self, *_):
        term, state = self.query.get().strip().casefold(), self.state.get()
        tree = self.tree
        tree.delete(*tree.get_children())
        for i, r in enumerate(self.records):
            if term in (r.title + " " + r.date).casefold() and state in ("全部状态", r.status):
                tree.insert("", "end", iid=str(i), values=(r.title, r.date, r.status, r.summary),
                            tags=("partial",) if r.status in ("扫描不完整", "对比受限") else ())
        visible = tree.get_children()
        if visible:
            tree.selection_set(visible[0])
        else:
            tree.insert("", "end", iid="empty", values=("没有匹配的记录" if self.records else "暂无扫描记录",))
        self.count.configure(text=f"{len(visible)} 条记录    ·    搜索目标或日期    ·    按住 Ctrl 或 ⌘ 选择两条扫描记录对比")
        self.selection_state()

    def selection_state(self, *_):
        items = [self.records[int(i)] for i in self.tree.selection() if i.isdigit()]
        for name, action in self.actions.items():
            valid = len(items) == (2 if name == "对比" else 1)
            if name in ("对比", "导出快照"):
                valid = valid and all(r.snapshot.is_file() for r in items)
            action.change("enabled", valid)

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
        p = self.root.palette
        box = panel(self.body)
        label(box, "扫描偏好", 17, bold=True).pack(anchor="w")
        for name, note, variable, values in (
            ("并发任务", "低配置设备建议选择 1 或 2。", self.workers, range(1,33)),
            ("最低风险级别", "报告只包含达到此级别的问题。", self.level, LEVELS)
        ):
            row = frame(box)
            row.pack(fill="x", pady=(14,0))
            combo(row, variable, values).pack(side="right")
            label(row, name, bold=True).pack(anchor="w")
            label(row, note, 12, p.dim).pack(anchor="w", pady=(3,0))
        row = frame(box)
        row.pack(fill="x", pady=14)
        cache = Action(row, "启用缓存", lambda: self.cache.set(not self.cache.get()), symbol="check")
        cache.pack(side="right")

        def toggle(*_):
            cache.text = "已开启" if self.cache.get() else "已关闭"
            cache.symbol = "check" if self.cache.get() else "close"
            cache.change("selected", self.cache.get())

        bind_variable(cache, self.cache, toggle)
        toggle()
        label(row, "本地缓存", bold=True).pack(anchor="w")
        label(row, "重复扫描时复用未变更文件的分析结果。", 12, p.dim).pack(anchor="w", pady=(3,0))
        row = frame(box)
        row.pack(fill="x")
        Action(row, "保存设置", self.save, "primary", "check").pack(side="right")
        Action(row, "恢复默认值", self.defaults, "link").pack(side="right", padx=8)
        box = panel(self.body, pad=14)
        label(box, "运行环境", 16, bold=True).pack(anchor="w")
        key = "已配置" if os.getenv("OPENAI_API_KEY") else "未配置"
        platform = {"darwin":"macOS","win32":"Windows","linux":"Linux"}.get(sys.platform, sys.platform)
        label(box, f"{platform}    ·    Python {sys.version.split()[0]}    ·    AI 密钥{key}", 14, p.dim).pack(
            anchor="w", pady=6)
        label(box, f"本地数据  {self.home}", 13, p.dim, wraplength=490).pack(anchor="w")

    def defaults(self):
        prefs = Preferences()
        self.workers.set(str(prefs.workers))
        self.level.set(prefs.severity)
        self.cache.set(prefs.cache)

    def save(self):
        try:
            prefs = Preferences(int(self.workers.get()), self.cache.get(), self.level.get(), self.prefs.dark)
            prefs.save(self.home)
            self.prefs = prefs
            if not self.job:
                self.notice.set("设置已保存，下次扫描生效")
        except (OSError, ValueError) as error:
            messagebox.showerror("无法保存", str(error))

    def help_page(self):
        for heading, text in (
            ("01   本地扫描", "选择文件或文件夹即可开始。用 Alt + 1 至 4 切换页面。仅在明确确认后使用 AI。桌面偏好独立保存，不改变命令行设置。"),
            ("02   报告与隐私", "报告可能含代码片段。快照保存相对路径、规则和摘要。请妥善保管，报告中心可删除记录。"),
            ("03   对比变化", "Ctrl 或 ⌘ + F 搜索记录。按住 Ctrl 或 ⌘ 选择两次扫描进行对比，也可导入两个 JSON。范围不完整时请先检查缺失文件。"),
        ):
            box = panel(self.body)
            label(box, heading, 16, bold=True).pack(anchor="w")
            label(box, text, 14, self.root.palette.dim, wraplength=485).pack(anchor="w", pady=(7, 0))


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
