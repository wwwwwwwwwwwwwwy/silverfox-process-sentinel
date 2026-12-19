# -*- coding: utf-8 -*-
"""双击入口（pythonw 运行，无黑框）。

流程：
  1. 服务已经在跑 → 直接打开窗口（关窗后再双击就是这一步）；
  2. 服务没跑 → 以**当前用户（普通权限）**直接拉起 watchdog.py --run，
     不需要管理员、不建计划任务、没有 UAC 弹窗；
  3. 打开窗口，按电脑环境自动选：
       · 64 位 Windows 且装了 WebView2 Runtime → 原生 WinForms + WebView2 窗口；
       · 没装 WebView2 / 32 位老系统 → Edge/Chrome 应用窗口（--app，无地址栏）或默认浏览器；
     两条路加载的都是同一套本地界面，不依赖联网、不弹黑框。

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
import time
import urllib.request
import webbrowser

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


def _reg_exe(name: str) -> str:
    """从注册表 App Paths 读浏览器安装路径（兼容 32/64 位与每用户安装）。"""
    try:
        import winreg
    except Exception:
        return ""
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\\" + name
    keys = [
        (winreg.HKEY_LOCAL_MACHINE, base, 0),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\\" + name, 0),
        (winreg.HKEY_CURRENT_USER, base, 0),
    ]
    for root, path, _ in keys:
        try:
            with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as k:
                v, _ = winreg.QueryValueEx(k, "")
                v = os.path.expandvars(str(v or "").strip().strip('"'))
                if v and os.path.isfile(v):
                    return v
        except Exception:
            continue
    return ""


def find_browser() -> str:
    """找可用于 --app 无地址栏窗口的 Chromium 浏览器（Edge / Chrome）。"""
    env = os.environ.get
    pf = env("ProgramFiles") or r"C:\Program Files"
    pf86 = env("ProgramFiles(x86)") or r"C:\Program Files (x86)"
    lad = env("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
    cands = [
        os.path.join(pf86, r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(pf, r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(pf, r"Google\Chrome\Application\chrome.exe"),
        os.path.join(pf86, r"Google\Chrome\Application\chrome.exe"),
        os.path.join(lad, r"Google\Chrome\Application\chrome.exe"),
        os.path.join(lad, r"Microsoft\Edge\Application\msedge.exe"),
    ]
    for name in ("msedge.exe", "chrome.exe"):
        p = _reg_exe(name)
        if p:
            cands.append(p)
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return ""


def _is_windows_64bit() -> bool:
    a = (os.environ.get("PROCESSOR_ARCHITEW6432")
         or os.environ.get("PROCESSOR_ARCHITECTURE") or "").lower()
    # 仅 x64/IA64 使用随包的 x64 WebView2Loader；ARM64 等一律走浏览器兜底更稳
    return a in ("amd64", "ia64")


def _webview2_runtime_installed() -> bool:
    """检测是否装了 WebView2 Runtime（Evergreen；注册表 pv 值非空）。"""
    if os.environ.get("YINHU_NO_WEBVIEW2") == "1":
        return False
    try:
        import winreg
    except Exception:
        return False
    guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    paths = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\\" + guid),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\EdgeUpdate\Clients\\" + guid),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\EdgeUpdate\Clients\\" + guid),
    ]
    views = [
        winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0),
        winreg.KEY_READ | getattr(winreg, "KEY_WOW64_32KEY", 0),
        winreg.KEY_READ,
    ]
    for root, path in paths:
        for view in views:
            try:
                with winreg.OpenKey(root, path, 0, view) as k:
                    pv, _ = winreg.QueryValueEx(k, "pv")
                    pv = str(pv or "").strip()
                    if pv and pv != "0.0.0.0":
                        return True
            except Exception:
                continue
    return False


def _app_windows(pid: int = 0):
    """当前可见的本程序窗口（标题含“车干的检测工具”或旧名“银狐进程监视器”）；pid>0 时只找该进程的。"""
    out = []
    try:
        from ctypes import wintypes
        u = ctypes.windll.user32
        EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def cb(hwnd, lparam):
            try:
                if not u.IsWindowVisible(hwnd):
                    return True
                n = u.GetWindowTextLengthW(hwnd)
                if n <= 0:
                    return True
                buf = ctypes.create_unicode_buffer(n + 1)
                u.GetWindowTextW(hwnd, buf, n + 1)
                if ("车干的检测工具" in buf.value) or ("银狐进程监视器" in buf.value):
                    wpid = wintypes.DWORD()
                    u.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
                    if (not pid) or int(wpid.value) == int(pid):
                        out.append(int(hwnd))
            except Exception:
                pass
            return True

        u.EnumWindows(EnumProc(cb), 0)
    except Exception:
        pass
    return out


def _focus_window(title: str = "车干的检测工具") -> bool:
    """已经有窗口（原生宿主或老电脑的浏览器应用窗口）就把它叫到前面，不重复开。"""
    try:
        wins = _app_windows()
        if wins:
            u = ctypes.windll.user32
            h = wins[0]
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
        env = os.environ.copy()
        for _k in list(env.keys()):
            if _k.upper().startswith("PYTHON"):
                env.pop(_k, None)
        env["PYTHONNOUSERSITE"] = "1"
        subprocess.Popen(
            [pyw, wd, "--run", "--manual"],
            cwd=BASE, env=env, creationflags=CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


def _native_host(port: int) -> bool:
    """启动 WinForms + WebView2 窗口宿主：渲染原版界面（无地址栏/无标签页）。

    老电脑 / 32 位系统 / 没装 WebView2 Runtime：直接返回 False，由 open_window 走浏览器兜底；
    宿主进程若启动失败或迟迟不出窗口，也会结束它并返回 False，不让用户卡在白窗/黑框。
    """
    if _focus_window():
        return True
    if not (_is_windows_64bit() and _webview2_runtime_installed()):
        return False
    host = os.path.join(BASE, "native_host.ps1")
    if not os.path.isfile(host):
        return False
    pwsh = _find_shell()
    if not pwsh:
        return False
    try:
        proc = subprocess.Popen(
            [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-WindowStyle", "Hidden", "-File", host,
             "-Url", "http://127.0.0.1:%d/" % port,
             "-Icon", os.path.join(DATA, "sentinel.ico")],
            creationflags=CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
    except Exception:
        return False
    deadline = time.time() + 25.0
    while time.time() < deadline:
        if _focus_window() or _app_windows(proc.pid):
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.15)
    # 超时还没出窗口：结束这个卡住的宿主，交给浏览器兜底
    try:
        proc.kill()
    except Exception:
        pass
    time.sleep(0.2)
    return bool(_focus_window())


def _wait_ready(port: int, timeout: float = 45.0) -> None:
    """浏览器兜底路径先等服务就绪，避免老电脑打开后看到“无法连接”页。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if ping(port):
            return
        time.sleep(0.25)


def open_window(port: int) -> bool:
    if _native_host(port):
        return True
    _wait_ready(port)
    url = f"http://127.0.0.1:{port}/"
    exe = find_browser()
    if exe:
        profile = os.path.join(DATA, ".app-window")
        try:
            os.makedirs(profile, exist_ok=True)
        except Exception:
            pass
        args = [
            exe,
            f"--app={url}",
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
            pass
    # 最后兜底：系统默认浏览器（Firefox / 其它 Chromium 浏览器 / 老电脑默认浏览器）
    try:
        webbrowser.open(url)
        return True
    except Exception:
        return False


def main() -> int:
    # 恢复引导：快捷方式统一指向 recovery\launcher.pyw；从恢复副本启动时先还原主目录再转交。
    # 主目录直接启动时顺手刷新恢复副本、修复失效/缺失的快捷方式并开启文件只读锁。
    try:
        _app = os.path.join(BASE, "app")
        if _app not in sys.path:
            sys.path.insert(0, _app)
        import recovery
        if recovery.bootstrap_launcher(BASE):
            return 0
    except Exception:
        pass
    # 上次“退出监视器”会留下暂停标记；双击即视为恢复监控。
    # 暂停标记在 ProgramData 管理员保护目录，普通权限删不掉时提权重启本启动器。
    pause_file = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData",
                              "SilverFoxSentinel", "watchdog.pause")
    if os.path.isfile(pause_file):
        try:
            os.remove(pause_file)
        except Exception:
            try:
                rc = ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", sys.executable or "pythonw.exe",
                    '"%s"' % os.path.abspath(__file__), BASE, 1)
                if int(rc or 0) > 32:
                    return 0
            except Exception:
                pass
    try:
        os.remove(os.path.join(DATA, "watchdog.pause"))  # 清理旧版数据目录残留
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
