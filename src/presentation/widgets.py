"""Small, dependency-free Tk components shared by all desktop pages."""

import math
import sys
import tkinter as tk
from tkinter import font

FONT = {"win32": "Microsoft YaHei UI", "darwin": "PingFang SC"}.get(sys.platform, "sans-serif")
NAV, MINT, WHITE = "#101e30", "#64e6ca", "#ffffff"


class Palette:
    def __init__(self, dark):
        self.dark = dark
        self.ink, self.dim, self.line, self.bg, self.paper, self.tint, self.accent, self.danger = (
            ("#eef6ff", "#afc1d5", "#34475d", "#0c1624", "#18273a", "#173e41", MINT, "#ff9b9e")
            if dark else
            ("#14273f", "#566a82", "#dce5ef", "#f3f6fb", WHITE, "#e5f8f3", "#007568", "#ad3846")
        )


def curve(c, x, y, right, bottom, radius, fill, stroke="", width=1):
    r = min(radius, (right-x)/2, (bottom-y)/2)
    return c.create_polygon(x+r, y, right-r, y, right, y, right, y+r, right, bottom-r,
                            right, bottom, right-r, bottom, x+r, bottom, x, bottom,
                            x, bottom-r, x, y+r, x, y, smooth=True, splinesteps=18,
                            fill=fill, outline=stroke, width=width)


# Line icons in a 20 x 20 grid.
PATHS = {
    "scan": [(2,7,2,3,7,3), (13,3,18,3,18,7), (2,13,2,17,7,17), (13,17,18,17,18,13), (1,10,19,10)],
    "report": [(3,18,3,2,12,2,17,7,17,18,3,18), (11,2,11,8,17,8), (7,11,13,11), (7,14,11,14)],
    "tune": [(2,5,6,5), (10,5,18,5), (2,14,11,14), (15,14,18,14)],
    "help": [(7,8,8,6,11,6,13,8,10,11), (10,14,10,14.5)],
    "folder": [(1,16,1,4,7,4,9,6,18,6,18,16,1,16), (2,9,17,9)],
    "local": [(10,2,17,5,16,13,10,18,4,13,3,5,10,2), (7,9,9,11,13,7)],
    "ai": [(9,2,11,8,17,10,11,12,9,18,7,12,1,10,7,8,9,2), (16,1,16,6), (14,3.5,18,3.5)],
    "layers": [(1,6,10,2,19,6,10,10,1,6), (2,10,10,14,18,10), (2,14,10,18,18,14)],
    "play": [(5,3,16,10,5,17,5,3)],
    "arrow": [(3,10,17,10), (12,5,17,10,12,15)],
    "search": [(13,13,18,18)],
    "moon": [(9,2,5,4,3,7,3,12,6,16,10,18,15,17,18,13,14,13,10,11,8,6,9,2)],
    "clock": [(10,5,10,10,14,12)],
    "check": [(3,10,8,15,17,5)],
    "close": [(5,5,15,15), (5,15,15,5)],
}


def icon(c, name, x, y, color):
    circles = {"help": [(10,10,8)], "clock": [(10,10,8)], "search": [(8,8,6)],
               "tune": [(8,5,2), (13,14,2)]}
    for a, b, r in circles.get(name, []):
        c.create_oval(x+a-r, y+b-r, x+a+r, y+b+r, outline=color, width=1.6)
    for path in PATHS.get(name, []):
        c.create_line(*[v + (y if i % 2 else x) for i, v in enumerate(path)],
                      fill=color, width=1.7, capstyle="round", joinstyle="round")


def bind_variable(widget, var, callback):
    token = var.trace_add("write", callback)
    widget.bind("<Destroy>", lambda _: var.trace_remove("write", token), add="+")


class Action(tk.Canvas):
    def __init__(self, parent, text, command, kind="normal", symbol="", note="", selected=False):
        self.p = parent.winfo_toplevel().palette
        self.kind, self.symbol, self.text, self.note = kind, symbol, text, note
        self.selected, self.hot, self.focused, self.enabled = selected, False, False, True
        self.face = (FONT, -14, "bold" if kind in ("primary", "mode", "nav") else "normal")
        width = font.Font(root=parent, font=self.face).measure(text) + (56 if symbol else 30)
        super().__init__(parent, bg=parent["bg"], width=width, height=72 if note else 42 if kind in (
            "nav", "primary") else 36, highlightthickness=0, bd=0, takefocus=1, cursor="hand2")
        self.bind("<Configure>", self.draw)
        for event, field, value in (("Enter", "hot", True), ("Leave", "hot", False),
                                    ("FocusIn", "focused", True), ("FocusOut", "focused", False)):
            self.bind(f"<{event}>", lambda e, f=field, v=value: self.change(f, v))

        def activate(event):
            if self.enabled and (event.keysym in ("Return", "space") or
                                 0 <= event.x < self.winfo_width() and 0 <= event.y < self.winfo_height()):
                command()
            return "break"

        for event in ("<ButtonRelease-1>", "<Return>", "<space>"):
            self.bind(event, activate)

    def change(self, field, value):
        setattr(self, field, value)
        if field == "enabled":
            self.configure(cursor="hand2" if value else "arrow", takefocus=int(value))
        self.draw()

    def draw(self, event=None):
        self.delete("all")
        w, h, p = self.winfo_width(), self.winfo_height(), self.p
        if w < 4:
            return
        bg, fg, line = p.paper, p.ink, p.line
        hot = self.hot and self.enabled
        if self.kind == "nav":
            bg = "#184143" if self.selected else "#1c3249" if hot else NAV
            fg, line = (MINT if self.selected else "#c1cfe1"), ""
        elif self.kind == "primary":
            bg, fg, line = ("#00675b" if hot else "#008273"), WHITE, ""
        elif self.kind == "hero":
            bg, fg, line = ("#324d63" if hot else "#1c384e"), WHITE, "#496375"
        elif self.kind == "mint":
            bg, fg, line = ("#9af5dc" if hot else MINT), NAV, ""
        elif self.kind == "link":
            bg, fg, line = (p.tint if hot else self["bg"]), p.accent, ""
        elif self.selected or hot:
            bg, fg, line = p.tint, p.accent, p.accent
        if self.kind == "danger":
            fg = p.danger
        if not self.enabled:
            bg, fg, line = p.bg, p.dim, p.line
        curve(self, 1, 1, w-1, h-1, 10, bg, "#528bff" if self.focused else line, 2 if self.focused else 1)
        x = 14 if self.kind in ("nav", "mode") else 15
        cy = 22 if self.note else h/2
        if self.symbol:
            icon(self, self.symbol, x, cy-10, fg)
            x += 29
        self.create_text(x, cy, text=self.text, font=self.face, fill=fg, anchor="w")
        if self.note:
            self.create_text(14, h-20, text=self.note, font=(FONT,-12), fill=p.dim, anchor="w")
            self.create_oval(w-29, 15, w-15, 29, outline=p.accent if self.selected else p.dim)
            if self.selected:
                self.create_oval(w-26, 18, w-18, 26, fill=p.accent, outline="")


def panel(parent, color=None, pad=18):
    p = parent.winfo_toplevel().palette
    color = color or p.paper
    surface = tk.Canvas(parent, bg=parent["bg"], highlightthickness=0, bd=0)
    surface.pack(fill="x", pady=(0, 14))
    box = tk.Frame(surface, bg=color)
    box.pack(fill="x", padx=pad+3, pady=pad)
    parent.panels.append((box, pad))

    def draw(event):
        surface.delete("all")
        curve(surface, 1, 1, event.width-1, event.height-1, 16, color, p.line if color == p.paper else "")
    surface.bind("<Configure>", draw)
    return box


class Radar(tk.Canvas):
    """Static when idle. Only the sweep is redrawn during work."""
    def __init__(self, parent):
        super().__init__(parent, width=174, height=140, bg=parent["bg"], highlightthickness=0)
        self.angle = -40
        for x in range(6, 175, 12):
            for y in range(4, 141, 12):
                self.create_oval(x, y, x+1, y+1, fill="#365569", outline="")
        for r in (62, 46, 29, 12):
            self.create_oval(88-r, 70-r, 88+r, 70+r, outline="#2f686d", dash=(3, 3) if r == 62 else ())
        for a in range(0, 360, 6):
            x, y = math.cos(math.radians(a)), math.sin(math.radians(a))
            r = 69 if a % 30 == 0 else 66
            self.create_line(88+64*x, 70+64*y, 88+r*x, 70+r*y, fill="#51898e")
        self.create_line(18,70,158,70,fill="#315568")
        self.create_line(88,0,88,140,fill="#315568")
        for x, y in [(48,49), (104,98), (125,45), (76,87)]:
            self.create_oval(x-6,y-6,x+6,y+6,fill="#1d565c",outline="",tags="dots")
            self.create_oval(x-2,y-2,x+2,y+2,fill=MINT,outline="",tags="dots")
        self.sweep(0)

    def sweep(self, degrees=8):
        self.delete("sweep")
        self.angle = (self.angle+degrees) % 360
        for i, shade in enumerate(("#173a4c", "#194651", "#1c565d", "#206665", "#27756f")):
            self.create_arc(27,9,149,131,start=-self.angle+i*10,extent=11,fill=shade,outline="",tags="sweep")
        a = math.radians(self.angle)
        self.create_line(88,70,88+62*math.cos(a),70+62*math.sin(a),fill=MINT,width=2,tags="sweep")
        self.tag_raise("dots")
