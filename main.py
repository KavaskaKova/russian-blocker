"""Точка входа: проверяет права администратора и открывает окно."""
import ctypes, os, subprocess, sys
import tkinter as tk
from tkinter import messagebox


def main():
    if os.name != "nt":
        sys.exit("Программа работает только в Windows")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        args = subprocess.list2cmdline([os.path.abspath(__file__)] + sys.argv[1:])
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, args, None, 1)
        return
    root = tk.Tk()
    try:
        from blocker.gui import App
        App(root)
    except Exception as e:
        messagebox.showerror("Ошибка запуска", str(e))
        return
    root.mainloop()


if __name__ == "__main__":
    main()
