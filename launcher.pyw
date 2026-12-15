# -*- coding: utf-8 -*-
"""双击入口（pythonw 运行，无黑框）。

流程：
  1. 服务已经在跑 → 直接打开窗口（关窗后再双击就是这一步）；
  2. 服务没跑 → 以**当前用户（普通权限）**直接拉起 watchdog.py --run，
     不需要管理员、不建计划任务、没有 UAC 弹窗；
  3. 同时立刻打开原生窗口（WinForms + WebView2），加载页自动等待服务就绪后跳转。

后台服务与界面同为普通用户权限：能正常监控进程、签名、外联与系统痕迹；
只有 Defender 排除项等少数需要管理员权限的系统设置读不到（界面会如实标注）。
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(os.environ.get("LOCALAPPDATA") or "", "SilverFoxSentinel")
PORT_FILE = os.path.join(DATA, "runtime_port.txt")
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


def _prefer_pythonw(p: str) -> str:
    """拿到解释器路径后，一律优先换成同目录的 pythonw.exe（GUI 版，无控制台）。"""
    p = (p or "").strip().strip('"')
    if not p:
        return ""
    if os.path.basename(p).lower() == "pythonw.exe":
        return p if os.path.isfile(p) else ""
    if os.path.isfile(p):
        cand = os.path.join(os.path.dirname(p), "pythonw.exe")
        if os.path.isfile(cand):
            return cand
        return p
    return ""


def _pythonw() -> str:
    """找 pythonw.exe：python_path.txt → 当前解释器同目录 → PATH。"""
    try:
        with open(os.path.join(BASE, "python_path.txt"), "r", encoding="utf-8") as f:
            p = (f.read() or "").strip()
        w = _prefer_pythonw(p)
        if w:
            return w
    except Exception:
        pass
    w = _prefer_pythonw(sys.executable or "")
    if w:
        return w
    for name in ("pythonw.exe", "python.exe"):
        w = _prefer_pythonw(shutil.which(name) or "")
        if w:
            return w
    return ""


def _find_shell() -> str:
    """找启动 native_host.ps1 用的 PowerShell：优先真实 pwsh，跳过商店应用别名。

    按 PATH 顺序找真实安装的 pwsh.exe（跳过 WindowsApps 下的应用执行别名，
    避免商店 broker 弹窗/启动慢）；找不到再退回系统自带的 Windows PowerShell 5.1。
    """
    # 1) 先在 PATH 里找真实安装的 pwsh.exe（跳过 WindowsApps 别名）
    for d in (os.environ.get("PATH") or "").split(os.pathsep):
        d = d.strip().strip('"')
        if not d or "windowsapps" in d.lower():
            continue
        p = os.path.join(d, "pwsh.exe")
        if os.path.isfile(p):
            return p
    # 2) 常见安装目录
    cands = []
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        b = os.environ.get(env) or ""
        if b:
            cands.append(os.path.join(b, "PowerShell", "7", "pwsh.exe"))
    cands.append(r"C:\Program Files\PowerShell\7\pwsh.exe")
    for c in cands:
        if os.path.isfile(c):
            return c
    # 3) 退回系统自带的 Windows PowerShell 5.1（Win10/11 必有）
    for c in (os.path.expandvars(r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"),
              r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"):
        if os.path.isfile(c):
            return c
    return ""


def start_service() -> bool:
    """以普通用户权限拉起后台服务（watchdog.py --run → app/main.py --no-window）。"""
    pyw = _pythonw()
    wd = os.path.join(BASE, "watchdog.py")
    if not pyw or not os.path.isfile(wd):
        return False
    try:
        subprocess.Popen(
            [pyw, wd, "--run"],
            cwd=BASE, creationflags=CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


def _native_host(port: int) -> bool:
    """启动 WinForms + WebView2 窗口宿主：渲染原版界面（无地址栏/无标签页）。"""
    if _focus_window():
        return True
    host = os.path.join(BASE, "native_host.ps1")
    if os.path.isfile(host):
        pwsh = _find_shell()
        if pwsh:
            try:
                subprocess.Popen(
                    [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass",
                     "-WindowStyle", "Hidden", "-File", host,
                     "-Url", "http://127.0.0.1:%d/" % port,
                     "-Icon", os.path.join(DATA, "sentinel.ico")],
                    creationflags=CREATE_NO_WINDOW,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
                return True
            except Exception:
                pass
    # 兜底：纯原生 WinForms 版（仅当旧宿主缺失时）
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


def main() -> int:
    # 上次“退出监视器”会留下 pause 标记；双击即视为恢复监控
    try:
        os.remove(os.path.join(DATA, "watchdog.pause"))
    except Exception:
        pass
    port = read_port() or 8787
    # 先确保服务在跑（即使残留了一个旧窗口也不影响拉起服务）；
    # 窗口会自己等端口就绪后跳转，不再要求"必须先手动启动服务"
    if not ping(port):
        start_service()
    if _focus_window():
        return 0
    open_window(port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
