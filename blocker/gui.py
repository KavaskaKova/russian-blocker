"""Графический интерфейс."""
import os, subprocess, sys
import tkinter as tk
from tkinter import ttk, messagebox

from .config import BASE, WHITE, GB
from .engine import Blocker
from .net import flush_dns


class App:
    def __init__(self, root):
        self.root, self.b = root, Blocker()
        root.title("Блокировщик зарубежных сайтов")
        root.resizable(False, False)
        f = ttk.Frame(root, padding=16)
        f.grid()
        self.mode = tk.StringVar(value=self.b.mode)
        for text, value in (("Белый список (white.txt)", "white"),
                            ("Только .ru и .su", "ru"),
                            ("Лимит зарубежного трафика («50 ГБ»)", "limit")):
            ttk.Radiobutton(f, text=text, value=value, variable=self.mode,
                            command=self.apply).pack(anchor="w")
        row = ttk.Frame(f)
        row.pack(anchor="w", pady=8)
        ttk.Label(row, text="Лимит, ГБ:").pack(side="left")
        self.limit = tk.StringVar(value=f"{self.b.limit:g}")
        ttk.Entry(row, textvariable=self.limit, width=8).pack(side="left", padx=6)
        ttk.Button(row, text="Применить", command=self.apply).pack(side="left")
        self.traffic = ttk.Label(f)
        self.traffic.pack(anchor="w")
        self.bar = ttk.Progressbar(f, length=360, maximum=100)
        self.bar.pack(pady=4)
        self.status = tk.Label(f, font=("Segoe UI", 11, "bold"), wraplength=360)
        self.status.pack(pady=8)
        for text, cmd in (("Включить защиту", self.start), ("Выключить защиту", self.stop),
                          ("Редактировать white.txt", lambda: os.startfile(WHITE)),
                          ("Перечитать white.txt", self.reload),
                          ("Сбросить счётчик", self.reset),
                          ("Добавить в автозапуск", self.autostart)):
            ttk.Button(f, text=text, command=lambda c=cmd: self.safe(c)).pack(fill="x", pady=2)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.ticks = 0
        if "--start" in sys.argv:
            self.safe(self.start)
        self.tick()

    def safe(self, action):
        try:
            action()
        except ImportError:
            messagebox.showerror("Ошибка", "Установите: pip install pydivert==2.1.0")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def apply(self):
        try:
            limit = float(self.limit.get().replace(",", "."))
            if not 0 < limit < 1e6:
                raise ValueError
        except ValueError:
            return messagebox.showerror("Ошибка", "Лимит должен быть положительным числом")
        with self.b.lock:
            self.b.mode, self.b.limit = self.mode.get(), limit
        self.safe(self.b.save)
        self.safe(flush_dns)

    def start(self):
        self.apply()
        self.b.start()

    def stop(self):
        if messagebox.askyesno("Подтверждение", "Снять все блокировки?"):
            self.b.stop()

    def reload(self):
        self.b.load_white()
        flush_dns()

    def reset(self):
        if messagebox.askyesno("Подтверждение", "Обнулить счётчик трафика?"):
            with self.b.lock:
                self.b.used = 0
            self.b.save()

    def autostart(self):
        exe = sys.executable.replace("python.exe", "pythonw.exe")
        cmd = f'"{exe}" "{os.path.join(BASE, "main.py")}" --start'
        r = subprocess.run(["schtasks", "/create", "/tn", "ForeignBlocker", "/tr", cmd,
                            "/sc", "onlogon", "/rl", "highest", "/f"],
                           capture_output=True, text=True, encoding="cp866")
        if r.returncode:
            raise RuntimeError(r.stderr)
        messagebox.showinfo("Готово", "Защита будет включаться при входе в Windows")

    def tick(self):
        b = self.b
        used = b.used / GB
        self.traffic["text"] = f"Зарубежный трафик: {used:.3f} из {b.limit:g} ГБ"
        self.bar["value"] = min(100, used / b.limit * 100)
        if not b.handle:
            text, color = "Защита ВЫКЛЮЧЕНА", "red"
        elif b.mode == "limit" and not b.over():
            text, color = "Идёт подсчёт, зарубежные сайты доступны", "darkorange"
        else:
            text, color = "Зарубежные сайты ЗАБЛОКИРОВАНЫ", "green"
        if b.handle and b.mode == "white":
            text = "Доступен только белый список"
        self.status.config(text=f"{text}\nОтклонено пакетов: {b.blocked}\n{b.error}", fg=color)
        self.ticks += 1
        if self.ticks % 5 == 0:
            try:
                b.save()
            except OSError as e:
                b.error = f"Не удалось сохранить: {e}"
        self.root.after(1000, self.tick)

    def close(self):
        if self.b.handle and not messagebox.askyesno(
                "Выход", "Выход отключит блокировку. Выйти? (Иначе просто сверните окно)"):
            return
        self.b.stop()
        self.safe(self.b.save)
        self.root.destroy()
