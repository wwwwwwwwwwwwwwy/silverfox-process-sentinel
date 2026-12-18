# -*- coding: utf-8 -*-
"""超级敏感模式：严重级恶意进程确认弹窗（独立进程 + 原生 Win32 置顶窗，无第三方依赖）。

用法（由服务端自动拉起，不需要用户手动运行）：
    python.exe app/kill_prompt.py <ticket>

窗口停留最多 10 秒（deadline 存在 selfdefense_pending.json）：
  · 「强制关闭进程」→ POST /api/selfdefense/decision {action:kill} → 服务端核对 PID+创建时间后结束进程树；
  · 「取消」/关闭窗口/超时 → POST cancel/timeout → 不结束任何进程；
  · 守护线程用 WaitForSingleObject 盯住主进程句柄：主进程在确认窗口期内被其他进程结束 →
    立即调用 selfdefense.retaliate() 反制恶意进程并确保看门狗在跑，然后关闭弹窗。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request

APP_DIR = os.path.dirname(os.path.abspath(__file__))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import selfdefense  # noqa: E402

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
gdi32 = ctypes.windll.gdi32

LRESULT = ctypes.c_ssize_t
WPARAM = ctypes.c_size_t
LPARAM = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, WPARAM, LPARAM)

WS_CHILD = 0x40000000
WS_VISIBLE = 0x10000000
WS_POPUP = 0x80000000
WS_CAPTION = 0x00C00000
WS_SYSMENU = 0x00080000
WS_TABSTOP = 0x00010000
WS_EX_TOPMOST = 0x00000008
BS_PUSHBUTTON = 0x00000000
BS_DEFPUSHBUTTON = 0x00000001
SS_LEFT = 0x00000000
SS_NOPREFIX = 0x00000080
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_TIMER = 0x0113
WM_SETFONT = 0x0030
WM_APP = 0x8000
SW_SHOW = 5
HWND_TOPMOST = ctypes.c_void_p(-1)
SWP_NOSIZE = 0x0001
SWP_NOMOVE = 0x0002
SWP_NOACTIVATE = 0x0010
SWP_SHOWWINDOW = 0x0040
SPI_GETWORKAREA = 0x0030
SYNCHRONIZE = 0x00100000
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 0x102
DEFAULT_CHARSET = 1
CLEARTYPE_QUALITY = 5
FW_NORMAL = 400
FW_BOLD = 700

ID_FORCE = 1
ID_CANCEL = 2
WM_APP_FORCE_CLOSE = WM_APP + 1
TIMER_ID = 1


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wt.UINT), ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE), ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE), ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR), ("lpszClassName", wt.LPCWSTR),
    ]


def _setup_api():
    user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    user32.RegisterClassW.restype = wt.ATOM
    user32.CreateWindowExW.argtypes = [
        wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wt.HWND, wt.HMENU, wt.HINSTANCE, ctypes.c_void_p,
    ]
    user32.CreateWindowExW.restype = wt.HWND
    user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
    user32.ShowWindow.restype = wt.BOOL
    user32.UpdateWindow.argtypes = [wt.HWND]
    user32.UpdateWindow.restype = wt.BOOL
    user32.SetForegroundWindow.argtypes = [wt.HWND]
    user32.SetForegroundWindow.restype = wt.BOOL
    user32.BringWindowToTop.argtypes = [wt.HWND]
    user32.BringWindowToTop.restype = wt.BOOL
    user32.SetFocus.argtypes = [wt.HWND]
    user32.SetFocus.restype = wt.HWND
    user32.SetWindowPos.argtypes = [wt.HWND, ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                                    ctypes.c_int, ctypes.c_int, wt.UINT]
    user32.SetWindowPos.restype = wt.BOOL
    user32.SetTimer.argtypes = [wt.HWND, ctypes.c_size_t, wt.UINT, ctypes.c_void_p]
    user32.SetTimer.restype = ctypes.c_size_t
    user32.KillTimer.argtypes = [wt.HWND, ctypes.c_size_t]
    user32.KillTimer.restype = wt.BOOL
    user32.DestroyWindow.argtypes = [wt.HWND]
    user32.DestroyWindow.restype = wt.BOOL
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.SetWindowTextW.argtypes = [wt.HWND, wt.LPCWSTR]
    user32.SetWindowTextW.restype = wt.BOOL
    user32.GetDlgItem.argtypes = [wt.HWND, ctypes.c_int]
    user32.GetDlgItem.restype = wt.HWND
    user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
    user32.PostMessageW.restype = wt.BOOL
    user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
    user32.SendMessageW.restype = LRESULT
    user32.IsDialogMessageW.argtypes = [wt.HWND, ctypes.POINTER(wt.MSG)]
    user32.IsDialogMessageW.restype = wt.BOOL
    user32.GetMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT]
    user32.GetMessageW.restype = ctypes.c_int
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
    user32.TranslateMessage.restype = wt.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
    user32.DispatchMessageW.restype = LRESULT
    user32.AdjustWindowRectEx.argtypes = [ctypes.POINTER(wt.RECT), wt.DWORD, wt.BOOL, wt.DWORD]
    user32.AdjustWindowRectEx.restype = wt.BOOL
    user32.SystemParametersInfoW.argtypes = [wt.UINT, wt.UINT, ctypes.c_void_p, wt.UINT]
    user32.SystemParametersInfoW.restype = wt.BOOL
    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int
    user32.LoadCursorW.argtypes = [wt.HINSTANCE, ctypes.c_void_p]
    user32.LoadCursorW.restype = wt.HANDLE
    user32.GetDpiForSystem.restype = wt.UINT
    user32.GetDpiForSystem.argtypes = []
    kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wt.HMODULE
    kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel32.OpenProcess.restype = wt.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    kernel32.WaitForSingleObject.restype = wt.DWORD
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL
    gdi32.CreateFontW.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                  wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD,
                                  wt.DWORD, wt.DWORD, wt.LPCWSTR]
    gdi32.CreateFontW.restype = wt.HFONT
    gdi32.DeleteObject.argtypes = [wt.HGDIOBJ]
    gdi32.DeleteObject.restype = wt.BOOL


def _set_dpi_aware():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    try:
        user32.SetProcessDPIAware()
    except Exception:
        pass


def _scale_val(scale: float, v: int) -> int:
    return int(round(v * scale))


def _truncate(s: str, n: int) -> str:
    s = str(s or "")
    return s if len(s) <= n else s[: n - 1] + "…"


def _post_decision(ticket: str, action: str) -> tuple[bool, dict | str]:
    try:
        with open(os.path.join(selfdefense.paths.DATA_DIR, "runtime_port.txt"), "r", encoding="ascii") as f:
            port = int((f.read() or "0").strip())
        with open(os.path.join(selfdefense.paths.DATA_DIR, "runtime_token.txt"), "r", encoding="ascii") as f:
            token = (f.read() or "").strip()
        if port <= 0 or not token:
            return False, "服务端口或令牌不可用"
        base = "http://127.0.0.1:%d" % port
        body = json.dumps({"ticket": ticket, "action": action}).encode("utf-8")
        req = urllib.request.Request(
            base + "/api/selfdefense/decision", data=body, method="POST",
            headers={"Content-Type": "application/json", "X-Yinhu-Token": token, "Origin": base})
        with urllib.request.urlopen(req, timeout=3.0) as r:
            raw = r.read().decode("utf-8", "replace")
        try:
            return True, json.loads(raw)
        except Exception:
            return True, raw
    except Exception as e:
        return False, str(e)


def _emergency(pend: dict, by: str):
    """主进程在确认窗口期内消失：反制恶意进程，并确保看门狗还在（由它拉起新监视器）。"""
    try:
        selfdefense.retaliate(pend, by=by, extra_own_pids=[os.getpid()])
    except Exception:
        pass
    try:
        if not selfdefense.is_alive(pend.get("watchdog_pid"), pend.get("watchdog_ct")):
            selfdefense.spawn_watchdog()
    except Exception:
        pass


def main() -> int:
    if len(sys.argv) < 2:
        return 2
    try:
        import winapi as _wa
        _wa.harden_process_acl()
    except Exception:
        pass
    ticket = str(sys.argv[1] or "")
    pend = selfdefense.get_pending()
    if not pend or str(pend.get("ticket") or "") != ticket:
        return 0
    target = pend.get("target") or {}
    deadline = float(pend.get("deadline") or 0)
    main_pid = int(pend.get("main_pid") or 0)
    keep_stderr_quiet = True

    _set_dpi_aware()
    try:
        _setup_api()
    except Exception:
        pass

    try:
        dpi = int(user32.GetDpiForSystem()) or 96
    except Exception:
        dpi = 96
    scale = max(1.0, dpi / 96.0)

    base_w, base_h = 640, 300
    cw, ch = _scale_val(scale, base_w), _scale_val(scale, base_h)
    style = WS_POPUP | WS_CAPTION | WS_SYSMENU
    ex_style = WS_EX_TOPMOST
    rc = wt.RECT(0, 0, cw, ch)
    try:
        user32.AdjustWindowRectEx(ctypes.byref(rc), style, False, ex_style)
    except Exception:
        pass
    ww, wh = rc.right - rc.left, rc.bottom - rc.top
    work = wt.RECT(0, 0, 1920, 1080)
    try:
        user32.SystemParametersInfoW(SPI_GETWORKAREA, 0, ctypes.byref(work), 0)
    except Exception:
        pass
    x = max(0, (work.right - work.left - ww) // 2)
    y = max(0, (work.bottom - work.top - wh) // 2)

    hinst = kernel32.GetModuleHandleW(None)
    cls_name = "SilverFoxKillPromptWnd"
    state = {"hwnd": None, "decided": False, "closed": False, "hwnd_force": None, "hwnd_cancel": None,
             "countdown": None, "fonts": [], "watchdog_spawned": False}
    lock = threading.Lock()
    closed_evt = threading.Event()
    state["closed_evt"] = closed_evt

    def post_decision(action: str) -> bool:
        ok, resp = _post_decision(ticket, action)
        return bool(ok)

    def emergency_once(by: str):
        if state.get("watchdog_spawned"):
            return
        state["watchdog_spawned"] = True
        try:
            _emergency(pend, by)
        except Exception:
            pass

    def finish(action: str):
        with lock:
            if state["decided"]:
                return
            state["decided"] = True
        hwnd = state.get("hwnd")
        try:
            if hwnd:
                user32.KillTimer(hwnd, TIMER_ID)
        except Exception:
            pass
        sent_ok = False
        try:
            sent_ok = post_decision(action)
        except Exception:
            sent_ok = False
        if action == "kill" and not sent_ok:
            emergency_once("prompt-kill-fallback")
        try:
            if hwnd:
                user32.DestroyWindow(hwnd)
        except Exception:
            pass

    def on_timer():
        remaining = deadline - time.time()
        if remaining <= 0:
            finish("timeout")
            return
        hwnd = state.get("hwnd")
        el = state.get("countdown")
        if el:
            try:
                user32.SetWindowTextW(el, "剩余 %.1f 秒 · 超时自动取消（不会结束进程）" % remaining)
            except Exception:
                pass

    def wndproc(hwnd, msg, wp, lp):
        try:
            if msg == WM_COMMAND:
                cid = int(wp) & 0xFFFF
                if cid == ID_FORCE:
                    finish("kill")
                elif cid == ID_CANCEL:
                    finish("cancel")
                return 0
            if msg == WM_CLOSE:
                # X / Alt+F4 = 取消，不结束任何进程
                finish("cancel")
                return 0
            if msg == WM_TIMER:
                if int(wp) == TIMER_ID:
                    on_timer()
                return 0
            if msg == WM_APP_FORCE_CLOSE:
                with lock:
                    state["decided"] = True
                try:
                    user32.KillTimer(hwnd, TIMER_ID)
                except Exception:
                    pass
                user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                state["closed"] = True
                closed_evt.set()
                try:
                    user32.KillTimer(hwnd, TIMER_ID)
                except Exception:
                    pass
                user32.PostQuitMessage(0)
                return 0
        except Exception:
            pass
        return user32.DefWindowProcW(hwnd, msg, wp, lp)

    proc_ref = WNDPROC(wndproc)
    wc = WNDCLASSW()
    wc.style = 0
    wc.lpfnWndProc = proc_ref
    wc.cbClsExtra = 0
    wc.cbWndExtra = 0
    wc.hInstance = hinst
    wc.hIcon = None
    try:
        wc.hCursor = user32.LoadCursorW(None, ctypes.c_void_p(32512))
    except Exception:
        wc.hCursor = None
    wc.hbrBackground = wt.HBRUSH(16)  # COLOR_BTNFACE + 1
    wc.lpszMenuName = None
    wc.lpszClassName = cls_name
    try:
        user32.RegisterClassW(ctypes.byref(wc))
    except Exception:
        pass

    def mkfont(px: int, weight: int):
        try:
            hf = gdi32.CreateFontW(-int(px * scale), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET,
                                   0, 0, CLEARTYPE_QUALITY, 0, "Microsoft YaHei UI")
            if hf:
                state["fonts"].append(hf)
            return hf
        except Exception:
            return None

    f_title = mkfont(20, FW_BOLD)
    f_body = mkfont(15, FW_NORMAL)
    f_small = mkfont(13, FW_NORMAL)

    hwnd = user32.CreateWindowExW(
        ex_style, cls_name, "车干的检测工具 · 发现严重级恶意进程",
        style, x, y, ww, wh, None, None, hinst, None)
    if not hwnd:
        return 3
    state["hwnd"] = hwnd

    def ctl(cls, text, st, bx, by, bw, bh, cid, font):
        h = user32.CreateWindowExW(
            0, cls, text, st | WS_CHILD | WS_VISIBLE,
            _scale_val(scale, bx), _scale_val(scale, by), _scale_val(scale, bw), _scale_val(scale, bh),
            hwnd, ctypes.c_void_p(cid) if cid else None, hinst, None)
        if h and font:
            try:
                user32.SendMessageW(h, WM_SETFONT, font, 1)
            except Exception:
                pass
        return h

    tgt_name = _truncate(target.get("name") or "?", 40)
    tgt_pid = target.get("pid")
    tgt_score = target.get("score") or 0
    tgt_exe = _truncate(target.get("exe") or "（无法读取路径）", 128)
    rules = target.get("rules") or []
    rule_txt = "、".join(
        ("%s %s" % ((r.get("id") or "").strip(), (r.get("title") or "").strip())).strip()
        for r in rules[:3] if isinstance(r, dict)) or "—"
    rule_txt = _truncate(rule_txt, 84)
    lvl = target.get("level") or "critical"
    lvl_zh = {"critical": "严重", "high": "高危"}.get(lvl, lvl)

    ctl("STATIC", "发现%s级恶意进程：%s" % (lvl_zh, tgt_name),
        SS_LEFT | SS_NOPREFIX, 24, 18, 592, 34, 0, f_title)
    info = "PID %s · 评分 %s\n命中规则：%s\n路径：%s" % (tgt_pid, tgt_score, rule_txt, tgt_exe)
    ctl("STATIC", info, SS_LEFT | SS_NOPREFIX, 24, 58, 592, 92, 0, f_body)
    cd = ctl("STATIC", "剩余 %.1f 秒 · 超时自动取消（不会结束进程）" % max(0.0, deadline - time.time()),
             SS_LEFT | SS_NOPREFIX, 24, 160, 592, 24, 0, f_body)
    state["countdown"] = cd
    ctl("STATIC",
        "点「强制关闭进程」将结束该进程及其子进程（未保存数据可能丢失）；\n点「取消」、关闭窗口或超时，都不会结束任何进程。",
        SS_LEFT | SS_NOPREFIX, 24, 188, 592, 44, 0, f_small)
    hb_force = ctl("BUTTON", "强制关闭进程", WS_TABSTOP | BS_PUSHBUTTON,
                   332, 244, 176, 38, ID_FORCE, f_body)
    hb_cancel = ctl("BUTTON", "取消", WS_TABSTOP | BS_DEFPUSHBUTTON,
                    520, 244, 96, 38, ID_CANCEL, f_body)
    state["hwnd_force"] = hb_force
    state["hwnd_cancel"] = hb_cancel

    try:
        user32.SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW)
        user32.ShowWindow(hwnd, SW_SHOW)
        user32.UpdateWindow(hwnd)
        user32.SetForegroundWindow(hwnd)
        user32.BringWindowToTop(hwnd)
        if hb_cancel:
            user32.SetFocus(hb_cancel)
    except Exception:
        pass
    try:
        user32.SetTimer(hwnd, TIMER_ID, 100, None)
    except Exception:
        pass

    # 守护线程：盯住主进程句柄，确认窗口期内主进程被结束 → 反制 + 关窗
    def watcher():
        if main_pid <= 4:
            return
        h = None
        try:
            h = kernel32.OpenProcess(SYNCHRONIZE, False, main_pid)
            if not h:
                return
            while not closed_evt.is_set():
                r = kernel32.WaitForSingleObject(h, 150)
                if r == WAIT_OBJECT_0:
                    if state["decided"] or closed_evt.is_set():
                        return
                    pend2 = selfdefense.get_pending()
                    if not pend2 or str(pend2.get("ticket") or "") != ticket or not pend2.get("active"):
                        # 正常退出/已处理：关掉弹窗即可，不反制
                        user32.PostMessageW(hwnd, WM_APP_FORCE_CLOSE, 0, 0)
                        return
                    with lock:
                        if state["decided"]:
                            return
                        state["decided"] = True
                    emergency_once("prompt")
                    user32.PostMessageW(hwnd, WM_APP_FORCE_CLOSE, 0, 0)
                    return
                if r != WAIT_TIMEOUT:
                    return
                # 用户已点按钮：退出循环
                if state["decided"]:
                    return
        except Exception:
            pass
        finally:
            try:
                if h:
                    kernel32.CloseHandle(h)
            except Exception:
                pass

    threading.Thread(target=watcher, daemon=True, name="prompt-watch").start()

    msg = wt.MSG()
    try:
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if not user32.IsDialogMessageW(hwnd, ctypes.byref(msg)):
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
    except Exception:
        pass
    for hf in state["fonts"]:
        try:
            gdi32.DeleteObject(hf)
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
