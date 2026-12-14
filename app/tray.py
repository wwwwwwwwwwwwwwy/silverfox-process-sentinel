# -*- coding: utf-8 -*-
"""Windows 托盘图标 + 气泡通知（纯 ctypes，不引入第三方依赖）。

能力：
  · 托盘图标常驻，右键菜单：打开界面 / 立即重扫 / 暂停监控 / 退出
  · 高危告警用气泡通知弹出来（Win10/11 会显示为系统通知）
  · 开关由 settings.effective() 决定，轻量模式下完全不启动
"""

from __future__ import annotations

import ctypes
import os
import threading
import time
from ctypes import wintypes as wt

import paths

user32 = ctypes.windll.user32
shell32 = ctypes.windll.shell32
kernel32 = ctypes.windll.kernel32

WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_APP = 0x8000
WM_TRAY = WM_APP + 1
WM_RBUTTONUP = 0x0205
WM_CONTEXTMENU = 0x007B
WM_LBUTTONDBLCLK = 0x0203

NIM_ADD = 0
NIM_MODIFY = 1
NIM_DELETE = 2
NIF_MESSAGE = 0x01
NIF_ICON = 0x02
NIF_TIP = 0x04
NIF_INFO = 0x10
NIIF_INFO = 1
NIIF_WARNING = 2
NIIF_ERROR = 3
MF_STRING = 0x0000
MF_SEPARATOR = 0x0800
TPM_RETURNCMD = 0x0100
TPM_RIGHTBUTTON = 0x0002
IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
LR_DEFAULTSIZE = 0x0040
CREATE_NO_WINDOW = 0x08000000

LRESULT = ctypes.c_ssize_t
WPARAM = ctypes.c_size_t
LPARAM = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, WPARAM, LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wt.UINT), ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE), ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE), ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR), ("lpszClassName", wt.LPCWSTR),
    ]


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD), ("Data3", wt.WORD),
                ("Data4", ctypes.c_ubyte * 8)]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD), ("hWnd", wt.HWND), ("uID", wt.UINT),
        ("uFlags", wt.UINT), ("uCallbackMessage", wt.UINT),
        ("hIcon", wt.HICON), ("szTip", wt.WCHAR * 128),
        ("dwState", wt.DWORD), ("dwStateMask", wt.DWORD),
        ("szInfo", wt.WCHAR * 256), ("uVersion", wt.UINT),
        ("szInfoTitle", wt.WCHAR * 64), ("dwInfoFlags", wt.DWORD),
        ("guidItem", GUID), ("hBalloonIcon", wt.HICON),
    ]


user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
user32.RegisterClassW.restype = wt.ATOM
user32.CreateWindowExW.argtypes = [
    wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    wt.HWND, wt.HMENU, wt.HINSTANCE, wt.LPVOID]
user32.CreateWindowExW.restype = wt.HWND
user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
user32.DefWindowProcW.restype = LRESULT
user32.CreatePopupMenu.restype = wt.HMENU
user32.AppendMenuW.argtypes = [wt.HMENU, wt.UINT, ctypes.c_size_t, wt.LPCWSTR]
user32.TrackPopupMenu.argtypes = [wt.HMENU, wt.UINT, ctypes.c_int, ctypes.c_int,
                                  ctypes.c_int, wt.HWND, wt.LPVOID]
user32.TrackPopupMenu.restype = ctypes.c_int
shell32.Shell_NotifyIconW.argtypes = [wt.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
shell32.Shell_NotifyIconW.restype = wt.BOOL
user32.LoadImageW.argtypes = [wt.HINSTANCE, wt.LPCWSTR, wt.UINT,
                              ctypes.c_int, ctypes.c_int, wt.UINT]
user32.LoadImageW.restype = wt.HANDLE


def _make_icon() -> str | None:
    path = os.path.join(paths.DATA_DIR, "tray.ico")
    if os.path.isfile(path):
        return path
    try:
        from PIL import Image, ImageDraw
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.rounded_rectangle([2, 2, 62, 62], radius=14, fill=(0, 113, 227, 255))
        d.polygon([(32, 11), (51, 18), (51, 34), (32, 53), (13, 34), (13, 18)],
                  fill=(255, 255, 255, 255))
        d.polygon([(32, 20), (44, 24), (44, 34), (32, 45), (20, 34), (20, 24)],
                  fill=(0, 113, 227, 255))
        d.ellipse([27, 27, 37, 37], fill=(215, 0, 21, 255))
        img.save(path, sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])
        return path
    except Exception:
        return None


class Tray:
    def __init__(self, url: str, actions: dict):
        self.url = url
        self.actions = actions or {}
        self.hwnd = None
        self.nid = None
        self.hicon = None
        self._ready = threading.Event()
        self._thread = None
        self._proc = WNDPROC(self._wndproc)   # 必须持有引用，否则被 GC

    # ---------------------------------------------------------- 线程
    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="tray")
        self._thread.start()
        # 最多等 0.5 秒：托盘初始化再慢也不能把服务主线程拖住
        self._ready.wait(0.5)
        return self.hwnd is not None

    def stop(self):
        if self.hwnd:
            user32.PostMessageW(self.hwnd, WM_CLOSE, 0, 0)
        if self._thread:
            self._thread.join(3.0)
        self.hwnd = None

    def _run(self):
        try:
            hinst = kernel32.GetModuleHandleW(None)
            cls = "SilverFoxSentinelTray"
            wc = WNDCLASSW()
            wc.lpfnWndProc = self._proc
            wc.hInstance = hinst
            wc.lpszClassName = cls
            user32.RegisterClassW(ctypes.byref(wc))
            self.hwnd = user32.CreateWindowExW(
                0, cls, "SilverFoxTray", 0, 0, 0, 0, 0, None, None, hinst, None)
            if not self.hwnd:
                self._ready.set()
                return

            icon_path = _make_icon()
            self.hicon = 0
            if icon_path:
                self.hicon = user32.LoadImageW(None, icon_path, IMAGE_ICON,
                                               0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE)
            if not self.hicon:
                self.hicon = user32.LoadIconW(None, ctypes.cast(32518, wt.LPCWSTR))

            nid = NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
            nid.hWnd = self.hwnd
            nid.uID = 1
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
            nid.uCallbackMessage = WM_TRAY
            nid.hIcon = self.hicon
            nid.szTip = "银狐进程监视器 · 正在监控"
            self.nid = nid
            shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))
            self._ready.set()

            msg = wt.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            self._ready.set()

    # ---------------------------------------------------------- 窗口过程
    def _wndproc(self, hwnd, msg, wp, lp):
        try:
            if msg == WM_TRAY:
                code = lp & 0xFFFF
                if code in (WM_RBUTTONUP, WM_CONTEXTMENU):
                    self._menu()
                elif code == WM_LBUTTONDBLCLK:
                    self._fire("open")
                return 0
            if msg == WM_COMMAND:
                cmd = wp & 0xFFFF
                self._fire({1: "open", 2: "scan", 3: "pause", 4: "exit"}.get(cmd))
                return 0
            if msg == WM_CLOSE:
                if self.nid is not None:
                    shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self.nid))
                user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
        except Exception:
            pass
        return user32.DefWindowProcW(hwnd, msg, wp, lp)

    def _menu(self):
        hm = user32.CreatePopupMenu()
        user32.AppendMenuW(hm, MF_STRING, 1, "打开界面")
        user32.AppendMenuW(hm, MF_STRING, 2, "立即重扫")
        user32.AppendMenuW(hm, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(hm, MF_STRING, 3, "暂停监控")
        user32.AppendMenuW(hm, MF_STRING, 4, "退出")
        user32.SetForegroundWindow(self.hwnd)
        pt = wt.POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        cmd = user32.TrackPopupMenu(hm, TPM_RETURNCMD | TPM_RIGHTBUTTON,
                                    pt.x, pt.y, 0, self.hwnd, None)
        user32.DestroyMenu(hm)
        if cmd:
            self._fire({1: "open", 2: "scan", 3: "pause", 4: "exit"}.get(cmd))

    def _fire(self, name):
        fn = self.actions.get(name)
        if fn:
            try:
                threading.Thread(target=fn, daemon=True).start()
            except Exception:
                pass


_lock = threading.RLock()
_tray: Tray | None = None
_actions: dict = {}
_url = ""


def configure(url: str, actions: dict):
    global _url, _actions
    _url = url
    _actions = actions or {}


def start() -> bool:
    global _tray
    with _lock:
        if _tray is not None:
            return True
        if not _url:
            return False
        t = Tray(_url, _actions)
        if not t.start():
            return False
        _tray = t
        return True


def stop():
    global _tray
    with _lock:
        if _tray is not None:
            _tray.stop()
            _tray = None


def running() -> bool:
    return _tray is not None


def notify(title: str, body: str, level: str = "info") -> bool:
    with _lock:
        t = _tray
    if t is None or t.nid is None:
        return False
    try:
        nid = t.nid
        nid.uFlags = NIF_INFO
        nid.szInfoTitle = str(title)[:60]
        nid.szInfo = str(body)[:250]
        nid.dwInfoFlags = (NIIF_ERROR if level in ("critical", "crit")
                           else NIIF_WARNING if level == "high" else NIIF_INFO)
        return bool(shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid)))
    except Exception:
        return False
