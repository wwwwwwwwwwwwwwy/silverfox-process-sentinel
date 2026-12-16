# -*- coding: utf-8 -*-
"""内核事件实时采集（ETW 实时消费者：Microsoft-Windows-Kernel-Process）

为什么需要它：
  · 用户态轮询（1 秒一次）天然看不见「1 秒内启动又退出」的短命进程；
  · 轮询看不到「谁在哪个进程里创建了一个起始地址不在任何模块内的线程」
    —— CreateRemoteThread / APC 注入的实时特征；
  · 轮询看不到 DLL 被加载进进程的瞬间（尤其是从 Temp/Public/Downloads 加载）。

实现方式（纯 ctypes，无驱动、无第三方依赖）：
  · 用 ctypes 调用 advapi32 的 ETW API 开一个**本工具专用的私有实时会话**
    "SilverFoxSentinel-ETW"（需要管理员权限；不占用系统全局的 NT Kernel Logger）；
  · 启用内核清单提供者 Microsoft-Windows-Kernel-Process
    （GUID 22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716， Windows 8 及以上自带）：
      Event 1 ProcessStart（含完整镜像路径 NT 路径）/ 2 ProcessStop
      Event 3 ThreadStart（含 Win32StartAddr）/ 4 ThreadStop
      Event 5 ImageLoad / 6 ImageUnload
  · 事件负载为固定布局，直接 struct 解析（比 TDH 快一个数量级，扛得住高线程事件量）；
  · 回调只做最轻的解析并塞进队列，由独立线程做模块范围比对与业务回调；
  · 主动每 150ms 刷一次缓冲，把投递延迟压到亚秒级。

兼容性：
  · Windows 8 及以上可用；Windows 7 / 非管理员 / 系统禁用时 start() 返回原因，
    调用方降级到用户态扫描（memscan.py），绝不抛异常影响主程序。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import queue
import struct
import threading
import time
import traceback

import iocs
import memscan
import rules

# ---------------------------------------------------------------- Win32 声明
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_SYSTEM_LOGGER_MODE = 0x02000000
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
EVENT_TRACE_CONTROL_STOP = 1
EVENT_TRACE_CONTROL_FLUSH = 3

SESSION_NAME = "SilverFoxSentinel-ETW"
SESSION_GUID = "{7C1F0A2E-5D3B-4A8E-9B6F-2F3E4D5C6B7A}"
PROVIDER_KERNEL_PROCESS = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"
_PROV_RAW = "d62cfb227b0e2b42a0c72fad1fd0e716"

_EID_PROC_START = 1
_EID_PROC_STOP = 2
_EID_THREAD_START = 3
_EID_IMAGE_LOAD = 5
_EID_IMAGE_UNLOAD = 6


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD), ("Data3", wt.WORD),
                ("Data4", ctypes.c_ubyte * 8)]


def _guid_from_str(s: str) -> GUID:
    g = GUID()
    parts = s.strip("{}").split("-")
    g.Data1 = int(parts[0], 16)
    g.Data2 = int(parts[1], 16)
    g.Data3 = int(parts[2], 16)
    b = bytes.fromhex(parts[3] + parts[4])
    for i in range(8):
        g.Data4[i] = b[i]
    return g


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wt.ULONG), ("ProviderId", wt.ULONG),
        ("HistoricalContext", ctypes.c_ulonglong), ("TimeStamp", ctypes.c_longlong),
        ("Guid", GUID), ("ClientContext", wt.ULONG), ("Flags", wt.ULONG),
    ]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [
        ("Wnode", WNODE_HEADER), ("BufferSize", wt.ULONG),
        ("MinimumBuffers", wt.ULONG), ("MaximumBuffers", wt.ULONG),
        ("MaximumFileSize", wt.ULONG), ("LogFileMode", wt.ULONG),
        ("FlushTimer", wt.ULONG), ("EnableFlags", wt.ULONG),
        ("AgeLimit", ctypes.c_long), ("NumberOfBuffers", wt.ULONG),
        ("FreeBuffers", wt.ULONG), ("EventsLost", wt.ULONG),
        ("BuffersWritten", wt.ULONG), ("LogBuffersLost", wt.ULONG),
        ("RealTimeBuffersLost", wt.ULONG), ("LoggerThreadId", wt.HANDLE),
        ("LogFileNameOffset", wt.ULONG), ("LoggerNameOffset", wt.ULONG),
    ]


class EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", wt.USHORT), ("FieldTypeFlags", wt.USHORT), ("Version", wt.ULONG),
        ("ThreadId", wt.ULONG), ("ProcessId", wt.ULONG),
        ("TimeStamp", ctypes.c_longlong), ("Guid", GUID),
        ("ClientContext", wt.ULONG), ("Flags", wt.ULONG),
    ]


class EVENT_TRACE(ctypes.Structure):
    _fields_ = [
        ("Header", EVENT_TRACE_HEADER), ("InstanceId", wt.ULONG),
        ("ParentInstanceId", wt.ULONG), ("ParentGuid", GUID),
        ("MofData", ctypes.c_void_p), ("MofLength", wt.ULONG),
        ("ClientContext", wt.ULONG),
    ]


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [("wYear", wt.WORD), ("wMonth", wt.WORD), ("wDayOfWeek", wt.WORD),
                ("wDay", wt.WORD), ("wHour", wt.WORD), ("wMinute", wt.WORD),
                ("wSecond", wt.WORD), ("wMilliseconds", wt.WORD)]


class TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [("Bias", ctypes.c_long), ("StandardName", wt.WCHAR * 32),
                ("StandardDate", SYSTEMTIME), ("StandardBias", ctypes.c_long),
                ("DaylightName", wt.WCHAR * 32), ("DaylightDate", SYSTEMTIME),
                ("DaylightBias", ctypes.c_long)]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wt.ULONG), ("Version", wt.ULONG),
        ("ProviderVersion", wt.ULONG), ("NumberOfProcessors", wt.ULONG),
        ("EndTime", ctypes.c_longlong), ("TimerResolution", wt.ULONG),
        ("MaximumFileSize", wt.ULONG), ("LogFileMode", wt.ULONG),
        ("BuffersWritten", wt.ULONG), ("LogInstanceGuid", GUID),
        ("LoggerName", wt.LPWSTR), ("LogFileName", wt.LPWSTR),
        ("TimeZone", TIME_ZONE_INFORMATION), ("BootTime", ctypes.c_longlong),
        ("PerfFreq", ctypes.c_longlong), ("StartTime", ctypes.c_longlong),
        ("ReservedFlags", wt.ULONG), ("BuffersLost", wt.ULONG),
    ]


EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_void_p)


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [
        ("LogFileName", wt.LPWSTR), ("LoggerName", wt.LPWSTR),
        ("CurrentTime", ctypes.c_longlong), ("BuffersRead", wt.ULONG),
        ("ProcessTraceMode", wt.ULONG), ("CurrentEvent", EVENT_TRACE),
        ("LogfileHeader", TRACE_LOGFILE_HEADER), ("BufferCallback", ctypes.c_void_p),
        ("BufferSize", wt.ULONG), ("Filled", wt.ULONG), ("EventsLost", wt.ULONG),
        ("EventRecordCallback", EVENT_RECORD_CALLBACK), ("IsKernelTrace", wt.ULONG),
        ("Context", ctypes.c_void_p),
    ]


advapi32.StartTraceW.argtypes = [ctypes.POINTER(wt.ULONG), wt.LPCWSTR, ctypes.c_void_p]
advapi32.StartTraceW.restype = wt.ULONG
advapi32.EnableTraceEx2.argtypes = [ctypes.c_uint64, ctypes.POINTER(GUID), wt.ULONG,
                                    ctypes.c_ubyte, ctypes.c_uint64, ctypes.c_uint64,
                                    wt.ULONG, ctypes.c_void_p]
advapi32.EnableTraceEx2.restype = wt.ULONG
advapi32.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
advapi32.OpenTraceW.restype = ctypes.c_uint64
advapi32.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_uint64), wt.ULONG,
                                  ctypes.c_void_p, ctypes.c_void_p]
advapi32.ProcessTrace.restype = wt.ULONG
advapi32.ControlTraceW.argtypes = [ctypes.c_uint64, wt.LPCWSTR, ctypes.c_void_p, wt.ULONG]
advapi32.ControlTraceW.restype = wt.ULONG
advapi32.CloseTrace.argtypes = [ctypes.c_uint64]
advapi32.CloseTrace.restype = wt.ULONG
k32.QueryDosDeviceW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD]
k32.QueryDosDeviceW.restype = wt.DWORD

_INVALID_HANDLE = ctypes.c_void_p(-1).value


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------- NT 路径 → DOS 路径
_DOS_MAP_CACHE = None


def _dos_map() -> list:
    global _DOS_MAP_CACHE
    if _DOS_MAP_CACHE is not None:
        return _DOS_MAP_CACHE
    out = []
    try:
        buf = ctypes.create_unicode_buffer(1024)
        for ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            letter = ch + ":"
            n = k32.QueryDosDeviceW(letter, buf, 1024)
            if n:
                dev = buf.value.strip().rstrip("\\")
                if dev:
                    out.append((dev.lower(), letter))
        out.sort(key=lambda x: -len(x[0]))
    except Exception:
        pass
    _DOS_MAP_CACHE = out
    return out


def nt_to_dos(path: str) -> str:
    """把 \\Device\\HarddiskVolume3\\x 这类 NT 路径转换成 C:\\x。"""
    if not path:
        return ""
    p = path.strip().strip('"')
    low = p.lower()
    if low.startswith("\\??\\"):
        p = p[4:]
        low = p.lower()
    if low.startswith("\\systemroot\\"):
        win = os.environ.get("SystemRoot") or r"C:\Windows"
        return os.path.join(win, p[len("\\SystemRoot\\"):])
    if low.startswith("\\device\\"):
        for dev, letter in _dos_map():
            if low.startswith(dev + "\\"):
                return letter + p[len(dev):]
            if low == dev:
                return letter + "\\"
    return p


def _utf16z(buf: bytes, off: int) -> str:
    try:
        end = off
        n = len(buf)
        while end + 1 < n and (buf[end] or buf[end + 1]):
            end += 2
        return buf[off:end].decode("utf-16-le", errors="replace")
    except Exception:
        return ""


# ---------------------------------------------------------------- 主类
class EtwMonitor:
    """实时内核事件消费者（Microsoft-Windows-Kernel-Process）。

    on_process(pid, ppid, image_path, cmdline) —— 新进程启动（image_path 为完整 DOS 路径）
    on_thread(pid, tid, addr, region)          —— 线程起始地址不在任何模块内（疑似注入）
    on_image(pid, path, base, size)            —— 镜像从强可写目录加载
    """

    def __init__(self, on_process=None, on_thread=None, on_image=None):
        self.on_process = on_process
        self.on_thread = on_thread
        self.on_image = on_image
        self._lock = threading.Lock()
        self._state = "idle"          # idle / running / unavailable / stopped
        self._reason = ""
        self._started_at = 0.0
        self._session_handle = 0
        self._trace_handle = 0
        self._pt_thread = None
        self._drain_thread = None
        self._flush_thread = None
        self._flush_buf = None
        self._running = False
        self._cb = None
        self._q = queue.SimpleQueue()
        self._stats = {"events": 0, "process_events": 0, "thread_events": 0,
                       "image_events": 0, "suspicious_threads": 0, "image_alerts": 0,
                       "cb_errors": 0, "dropped": 0}
        self._mods = {}               # pid -> {base: size}（ImageLoad 事件也会更新）
        self._mods_full = {}          # pid -> 最近一次 API 枚举到的完整模块表
        self._mods_ts = {}            # pid -> last API refresh time
        self._mods_denied = set()
        self._last_error = ""

    # ------------------------------------------------------------ 状态
    def status(self) -> dict:
        with self._lock:
            st = dict(self._stats)
            return {
                "state": self._state,
                "running": self._state == "running",
                "reason": self._reason,
                "started_at": self._started_at,
                "last_error": self._last_error,
                "stats": st,
                "modules_cached": len(self._mods),
            }

    # ------------------------------------------------------------ ETW 回调（快）
    def _callback(self, pEvent):
        try:
            if not pEvent:
                return
            raw = ctypes.string_at(pEvent, 112)
            if raw[24:40].hex() != _PROV_RAW:
                return
            eid = raw[40] | (raw[41] << 8)
            if eid not in (_EID_PROC_START, _EID_PROC_STOP, _EID_THREAD_START,
                           _EID_IMAGE_LOAD, _EID_IMAGE_UNLOAD):
                return
            ud_len = raw[86] | (raw[87] << 8)
            ud_ptr = struct.unpack_from("<Q", raw, 96)[0]
            if not ud_ptr or ud_len < 4 or ud_len > 65536:
                return
            pay = ctypes.string_at(ud_ptr, ud_len)
            self._stats["events"] += 1
            if eid == _EID_PROC_START:
                pid = struct.unpack_from("<I", pay, 0)[0]
                ppid = struct.unpack_from("<I", pay, 20)[0] if len(pay) >= 24 else 0
                img = ""
                if len(pay) >= 52 and pay[48] == 1:
                    sid_len = 8 + 4 * int(pay[49])
                    off = 48 + sid_len
                    if 0 < off < len(pay):
                        img = _utf16z(pay, off)
                if pid > 4:
                    self._stats["process_events"] += 1
                    self._q.put(("process_start", pid, ppid, img, ""))
            elif eid == _EID_PROC_STOP:
                if len(pay) >= 4:
                    pid = struct.unpack_from("<I", pay, 0)[0]
                    if pid > 4:
                        self._q.put(("process_end", pid))
            elif eid == _EID_THREAD_START:
                if len(pay) >= 60:
                    pid, tid = struct.unpack_from("<II", pay, 0)
                    addr = struct.unpack_from("<Q", pay, 48)[0]
                    if pid > 4 and tid and addr:
                        self._stats["thread_events"] += 1
                        self._q.put(("thread_start", pid, tid, addr))
            elif eid == _EID_IMAGE_LOAD:
                if len(pay) >= 36:
                    base, size = struct.unpack_from("<QQ", pay, 0)
                    pid = struct.unpack_from("<I", pay, 16)[0]
                    name = _utf16z(pay, 36)
                    if pid > 4 and base:
                        self._stats["image_events"] += 1
                        self._q.put(("image_load", pid, base, size, name))
            elif eid == _EID_IMAGE_UNLOAD:
                if len(pay) >= 20:
                    base = struct.unpack_from("<Q", pay, 0)[0]
                    pid = struct.unpack_from("<I", pay, 16)[0]
                    if pid > 4 and base:
                        self._q.put(("image_unload", pid, base))
        except Exception:
            self._stats["cb_errors"] += 1

    # ------------------------------------------------------------ 模块范围缓存
    def _refresh_mods(self, pid: int):
        """向系统枚举一次完整模块表（覆盖/补齐 ImageLoad 事件缓存）。

        返回 None 表示进程打不开或枚举失败 —— 调用方必须放弃本次判定，不能拿不完整的
        事件缓存去定罪（新进程启动瞬间缓存可能只有 exe，主线程却在 ntdll 里）。
        """
        now = time.time()
        if pid in self._mods_denied:
            return None
        last = self._mods_ts.get(pid, 0.0)
        if now - last < 0.3:
            return self._mods_full.get(pid)
        h = memscan.k32.OpenProcess(memscan.PROCESS_QUERY_INFORMATION | memscan.PROCESS_VM_READ,
                                    False, pid)
        if not h:
            self._mods_denied.add(pid)
            return None
        try:
            mods = memscan.proc_modules(h)
        finally:
            try:
                memscan.k32.CloseHandle(h)
            except Exception:
                pass
        if mods is None:
            self._mods_denied.add(pid)
            return None
        d = {b: (e - b) for b, e in mods}
        self._mods_full[pid] = d
        self._mods_ts[pid] = now
        self._mods[pid] = dict(d)
        return d

    @staticmethod
    def _in_mod(addr: int, mods: dict) -> bool:
        if not mods:
            return False
        for b, sz in mods.items():
            if b <= addr < b + sz:
                return True
        return False

    # ------------------------------------------------------------ 消费线程
    def _drain_loop(self):
        while True:
            try:
                ev = self._q.get(timeout=0.25)
            except queue.Empty:
                if not self._running:
                    return
                continue
            if ev is None:
                return
            try:
                kind = ev[0]
                if kind == "process_start":
                    _, pid, ppid, img, cmdline = ev
                    self._mods.pop(pid, None)
                    self._mods_full.pop(pid, None)
                    self._mods_ts.pop(pid, None)
                    self._mods_denied.discard(pid)
                    if self.on_process:
                        self.on_process(pid, ppid, nt_to_dos(img), cmdline)
                elif kind == "process_end":
                    pid = ev[1]
                    self._mods.pop(pid, None)
                    self._mods_full.pop(pid, None)
                    self._mods_ts.pop(pid, None)
                    self._mods_denied.discard(pid)
                elif kind == "image_load":
                    _, pid, base, size, rawpath = ev
                    mods = self._mods.setdefault(pid, {})
                    mods[base] = size or 1
                    path = nt_to_dos(rawpath)
                    if path and rules.in_dirs(path, iocs.WRITABLE_DIRS_STRONG):
                        self._stats["image_alerts"] += 1
                        if self.on_image:
                            self.on_image(pid, path, base, size, rawpath)
                elif kind == "image_unload":
                    _, pid, base = ev
                    m = self._mods.get(pid)
                    if m:
                        m.pop(base, None)
                elif kind == "thread_start":
                    _, pid, tid, addr = ev
                    if addr < 0x10000 or addr > memscan.USER_ADDR_MAX:
                        continue
                    if pid in self._mods_denied:
                        continue
                    mods = self._mods.get(pid)
                    if mods and self._in_mod(addr, mods):
                        continue
                    # 不在缓存里 → 用 API 的**完整模块表**复核；枚举失败就放弃（绝不凭不完整缓存定罪）
                    fresh = self._refresh_mods(pid)
                    if not fresh:
                        continue
                    if self._in_mod(addr, fresh):
                        continue
                    # 必须拿到有效的内存区域，且区域是可执行/已提交的私有内存才报警
                    h = memscan.k32.OpenProcess(
                        memscan.PROCESS_QUERY_INFORMATION | memscan.PROCESS_VM_READ, False, pid)
                    if not h:
                        continue
                    try:
                        mbi = memscan._vq(h, addr)
                    finally:
                        try:
                            memscan.k32.CloseHandle(h)
                        except Exception:
                            pass
                    if mbi is None or int(mbi.State) != memscan.MEM_COMMIT:
                        continue
                    prot = int(mbi.Protect) & 0xFF
                    if prot not in memscan.EXEC_PROTECTS or (int(mbi.Protect) & memscan.PAGE_GUARD):
                        continue
                    region = {
                        "protect": prot,
                        "protect_zh": memscan.PROT_ZH.get(prot, hex(prot)),
                        "executable": True,
                        "private": int(mbi.Type) == memscan.MEM_PRIVATE,
                        "base": int(mbi.BaseAddress),
                        "size": int(mbi.RegionSize),
                    }
                    self._stats["suspicious_threads"] += 1
                    if self.on_thread:
                        self.on_thread(pid, tid, addr, region)
            except Exception:
                self._last_error = traceback.format_exc(limit=2)[-300:]
                self._stats["cb_errors"] += 1

    # ------------------------------------------------------------ 启停
    def _make_props(self) -> ctypes.Array:
        size = 2048
        buf = ctypes.create_string_buffer(size)
        p = ctypes.cast(buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES)).contents
        p.Wnode.BufferSize = size
        p.Wnode.ClientContext = 1
        p.Wnode.Flags = WNODE_FLAG_TRACED_GUID
        p.Wnode.Guid = _guid_from_str(SESSION_GUID)
        p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE
        p.BufferSize = 64
        p.MinimumBuffers = 16
        p.MaximumBuffers = 64
        p.FlushTimer = 1
        p.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
        return buf

    def start(self) -> bool:
        with self._lock:
            if self._state == "running":
                return True
            if os.name != "nt":
                self._state = "unavailable"
                self._reason = "非 Windows 系统"
                return False
            if not _is_admin():
                self._state = "unavailable"
                self._reason = "未以管理员权限运行"
                return False
        # 清掉同名旧会话（本工具上次异常退出残留），不影响其它程序
        try:
            sb = self._make_props()
            advapi32.ControlTraceW(0, SESSION_NAME, sb, EVENT_TRACE_CONTROL_STOP)
        except Exception:
            pass
        props = self._make_props()
        handle = wt.ULONG(0)
        rc = advapi32.StartTraceW(ctypes.byref(handle), SESSION_NAME, props)
        if rc != 0:
            if rc == 5:
                reason = "需要管理员权限"
            else:
                reason = f"启动内核事件会话失败（错误码 {rc}）"
            with self._lock:
                self._state = "unavailable"
                self._reason = reason
                self._last_error = reason
            return False
        # 启用 Microsoft-Windows-Kernel-Process 提供者
        pg = _guid_from_str(PROVIDER_KERNEL_PROCESS)
        rc2 = advapi32.EnableTraceEx2(handle.value, ctypes.byref(pg),
                                      EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4,
                                      0xFFFFFFFFFFFFFFFF, 0, 0, None)
        if rc2 != 0:
            try:
                sb = self._make_props()
                advapi32.ControlTraceW(handle.value, SESSION_NAME, sb, EVENT_TRACE_CONTROL_STOP)
            except Exception:
                pass
            reason = ("系统不支持内核进程事件提供者（需要 Windows 8 及以上；"
                      f"错误码 {rc2}）")
            with self._lock:
                self._state = "unavailable"
                self._reason = reason
                self._last_error = reason
            return False
        logfile = EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = SESSION_NAME
        logfile.ProcessTraceMode = (PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
                                    | EVENT_TRACE_SYSTEM_LOGGER_MODE)
        cb = EVENT_RECORD_CALLBACK(self._callback)
        self._cb = cb
        logfile.EventRecordCallback = cb
        htrace = advapi32.OpenTraceW(ctypes.byref(logfile))
        if not htrace or htrace == _INVALID_HANDLE:
            try:
                sb = self._make_props()
                advapi32.ControlTraceW(handle.value, SESSION_NAME, sb, EVENT_TRACE_CONTROL_STOP)
            except Exception:
                pass
            with self._lock:
                self._state = "unavailable"
                self._reason = "打开内核事件流失败（OpenTrace）"
                self._last_error = self._reason
            return False
        self._session_handle = handle.value
        self._trace_handle = htrace
        self._running = True
        with self._lock:
            self._state = "running"
            self._reason = ""
            self._started_at = time.time()
            self._last_error = ""
        self._drain_thread = threading.Thread(target=self._drain_loop, daemon=True,
                                              name="etw-drain")
        self._drain_thread.start()
        hv = ctypes.c_uint64(htrace)

        def _pt():
            try:
                rc3 = advapi32.ProcessTrace(ctypes.byref(hv), 1, None, None)
                if self._running:
                    with self._lock:
                        self._last_error = f"ProcessTrace 已退出（{rc3}）"
            except Exception:
                pass

        self._pt_thread = threading.Thread(target=_pt, daemon=True, name="etw-pt")
        self._pt_thread.start()
        self._flush_buf = self._make_props()
        self._flush_thread = threading.Thread(target=self._flush_loop, daemon=True,
                                               name="etw-flush")
        self._flush_thread.start()
        return True

    def _flush_loop(self):
        """主动刷缓冲：实时会话默认最多等 1 秒才刷一次，主动每 150ms 刷一次把延迟压到亚秒级。"""
        while self._running:
            time.sleep(0.15)
            try:
                if self._session_handle and self._flush_buf is not None:
                    advapi32.ControlTraceW(self._session_handle, SESSION_NAME,
                                           self._flush_buf, EVENT_TRACE_CONTROL_FLUSH)
            except Exception:
                pass

    def stop(self):
        self._running = False
        try:
            if self._session_handle:
                sb = self._make_props()
                advapi32.ControlTraceW(self._session_handle, SESSION_NAME, sb,
                                       EVENT_TRACE_CONTROL_STOP)
        except Exception:
            pass
        if self._pt_thread is not None:
            try:
                self._pt_thread.join(timeout=3.0)
            except Exception:
                pass
        try:
            if self._trace_handle:
                advapi32.CloseTrace(self._trace_handle)
        except Exception:
            pass
        try:
            self._q.put(None)
        except Exception:
            pass
        if self._drain_thread is not None:
            try:
                self._drain_thread.join(timeout=2.0)
            except Exception:
                pass
        if self._flush_thread is not None:
            try:
                self._flush_thread.join(timeout=1.0)
            except Exception:
                pass
        self._flush_buf = None
        with self._lock:
            if self._state == "running":
                self._state = "stopped"
            self._session_handle = 0
            self._trace_handle = 0


def available_reason() -> str:
    if not _is_admin():
        return "未以管理员权限运行"
    return ""
