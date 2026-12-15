# -*- coding: utf-8 -*-
"""双击入口（pythonw 运行，无黑框）。

流程：
  1. 服务已经在跑 → 直接打开窗口（关窗后再双击就是这一步）；
  2. 服务没跑 → 触发计划任务 SilverFoxSentinel（最高权限，无 UAC 弹窗），
     等端口就绪后用 Edge/Chrome 的 --app 模式开窗。
窗口本身以普通权限运行，只有后台服务是管理员权限。
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(os.environ.get("LOCALAPPDATA") or "", "SilverFoxSentinel")
PORT_FILE = os.path.join(DATA, "runtime_port.txt")
TASK = "SilverFoxSentinel"
CREATE_NO_WINDOW = 0x08000000


def read_port() -> int:
    try:
        with open(PORT_FILE, "r", encoding="ascii") as f:
            return int((f.read() or "0").strip())
    except Exception:
        return 0


def ping(port: int) -> bool:
    if port <= 0:
        return False
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/ping", timeout=0.6) as r:
            d = json.loads(r.read().decode("utf-8"))
            return d.get("app") == "yinhu-sentinel"
    except Exception:
        return False


def find_browser() -> str:
    cands = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for c in cands:
        if os.path.isfile(c):
            return c
    return ""


def _focus_window(title: str = "银狐进程监视器") -> bool:
    """已经有原生窗口就把它叫到前面，不重复开。"""
    try:
        u = ctypes.windll.user32
        h = u.FindWindowW(None, title)
        if h:
            u.ShowWindow(h, 9)          # SW_RESTORE
            u.SetForegroundWindow(h)
            return True
    except Exception:
        pass
    return False


def _native_host(port: int) -> bool:
    """启动 WinForms + WebView2 窗口宿主：渲染的仍是原版网页界面，与旧版 UI 完全一致。"""
    if _focus_window():
        return True
    host = os.path.join(BASE, "native_host.ps1")
    if os.path.isfile(host):
        cands = [shutil.which("pwsh"),
                 r"C:\Program Files\PowerShell\7\pwsh.exe",
                 r"C:\Users\21419\Tools\PowerShell\7.7.0\pwsh.exe"]
        pwsh = next((c for c in cands if c and os.path.isfile(c)), "")
        if pwsh:
            try:
                subprocess.Popen(
                    [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass",
                     "-WindowStyle", "Hidden", "-File", host,
                     "-Url", "http://127.0.0.1:%d/" % port,
                     "-Icon", os.path.join(DATA, "sentinel.ico")],
                    creationflags=CREATE_NO_WINDOW)
                return True
            except Exception:
                pass
    # 兜底：纯原生 WinForms 实验版（仅当旧宿主缺失时）
    exe = os.path.join(BASE, "SilverFoxUI.exe")
    if os.path.isfile(exe):
        try:
            subprocess.Popen([exe, "-Url", "http://127.0.0.1:%d/" % port],
                             cwd=BASE, creationflags=CREATE_NO_WINDOW)
            return True
        except Exception:
            pass
    return False


def open_window(port: int) -> bool:
    if _native_host(port):
        return True
    exe = find_browser()
    if not exe:
        return False
    profile = os.path.join(DATA, ".app-window")
    try:
        os.makedirs(profile, exist_ok=True)
    except Exception:
        pass
    args = [
        exe,
        f"--app=http://127.0.0.1:{port}/",
        f"--user-data-dir={profile}",
        "--window-size=1520,960",
        "--window-position=60,40",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-features=Translate,msEdgeTranslate",
    ]
    try:
        subprocess.Popen(args, creationflags=CREATE_NO_WINDOW)
        return True
    except Exception:
        return False


def start_task() -> bool:
    try:
        r = subprocess.run(["schtasks.exe", "/run", "/tn", TASK],
                           capture_output=True, creationflags=CREATE_NO_WINDOW,
                           timeout=15)
        return r.returncode == 0
    except Exception:
        return False


def main() -> int:
    # 上次“退出监视器”会留下 pause 标记；双击即视为恢复监控
    try:
        os.remove(os.path.join(DATA, "watchdog.pause"))
    except Exception:
        pass
    port = read_port() or 8787
    if _focus_window():
        return 0
    # 服务没起来也先把窗口开出来：窗口里显示“正在启动服务”，
    # 宿主每秒看一次 runtime_port.txt，服务好了自动导航。
    if not ping(port):
        start_task()
    open_window(port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
