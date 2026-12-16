# -*- coding: utf-8 -*-
"""内存 / 线程注入扫描（纯用户态，ctypes，无驱动）

检测两类用户态「纯内存加载 / 注入」痕迹：
  1. 线程起始地址不在任何已加载模块范围内（CreateRemoteThread / APC / 反射加载线程常见特征）；
  2. 进程私有可执行内存（MEM_PRIVATE + EXECUTE_*）中出现 PE 映像（MZ + PE\\0\\0）
     —— 反射 DLL / 手动映射模块的典型特征。

设计约束：
  · 只读，不写目标进程内存，不挂调试器；
  · 普通权限即可扫描当前用户自己的进程（同完整性级别）；
    管理员权限可覆盖系统/服务进程；
  · 受保护进程/拒绝访问的进程直接跳过；单个进程失败不影响其他进程；
  · 提供时间预算与轮转深度扫描，避免拖慢低配机器。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import time

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
THREAD_QUERY_INFORMATION = 0x0040
TH32CS_SNAPTHREAD = 0x00000004
LIST_MODULES_ALL = 0x03
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_GUARD = 0x100
EXEC_PROTECTS = (0x10, 0x20, 0x40, 0x80)
PROT_ZH = {0x10: "可执行", 0x20: "可读可执行", 0x40: "可读写可执行(RWX)", 0x80: "写时复制可执行"}
MAX_MODULES = 2048
MAX_REGIONS = 60000
USER_ADDR_MAX = 0x00007FFFFFFFFFFF


class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ThreadID", wt.DWORD),
                ("th32OwnerProcessID", wt.DWORD), ("tpBasePri", wt.LONG),
                ("tpDeltaPri", wt.LONG), ("dwFlags", wt.DWORD)]


class MODULEINFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p), ("SizeOfImage", wt.DWORD),
                ("EntryPoint", ctypes.c_void_p)]


class MEMORY_BASIC_INFORMATION64(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
                ("AllocationProtect", wt.DWORD), ("__alignment1", wt.DWORD),
                ("RegionSize", ctypes.c_ulonglong), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD), ("__alignment2", wt.DWORD)]


k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.Thread32First.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.Thread32First.restype = wt.BOOL
k32.Thread32Next.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.Thread32Next.restype = wt.BOOL
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenThread.restype = wt.HANDLE
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.CloseHandle.restype = wt.BOOL
ntdll.NtQueryInformationThread.argtypes = [wt.HANDLE, wt.ULONG, ctypes.c_void_p, wt.ULONG,
                                           ctypes.POINTER(wt.ULONG)]
ntdll.NtQueryInformationThread.restype = wt.LONG
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenProcess.restype = wt.HANDLE
psapi.EnumProcessModulesEx.argtypes = [wt.HANDLE, ctypes.POINTER(ctypes.c_void_p), wt.DWORD,
                                       ctypes.POINTER(wt.DWORD), wt.DWORD]
psapi.EnumProcessModulesEx.restype = wt.BOOL
psapi.GetModuleInformation.argtypes = [wt.HANDLE, ctypes.c_void_p,
                                       ctypes.POINTER(MODULEINFO), wt.DWORD]
psapi.GetModuleInformation.restype = wt.BOOL
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p,
                               ctypes.POINTER(MEMORY_BASIC_INFORMATION64), ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.restype = wt.BOOL


def _threads_snapshot() -> dict:
    out = {}
    try:
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    except Exception:
        return out
    if not snap or snap == wt.HANDLE(-1).value or snap == ctypes.c_void_p(-1).value:
        return out
    try:
        te = THREADENTRY32()
        te.dwSize = ctypes.sizeof(THREADENTRY32)
        ok = k32.Thread32First(snap, ctypes.byref(te))
        while ok:
            out.setdefault(int(te.th32OwnerProcessID), []).append(int(te.th32ThreadID))
            ok = k32.Thread32Next(snap, ctypes.byref(te))
    except Exception:
        pass
    finally:
        try:
            k32.CloseHandle(snap)
        except Exception:
            pass
    return out


def _thread_start(tid: int):
    h = k32.OpenThread(THREAD_QUERY_INFORMATION, False, tid)
    if not h:
        return None
    try:
        addr = ctypes.c_ulonglong(0)
        ret = wt.ULONG(0)
        st = ntdll.NtQueryInformationThread(h, 9, ctypes.byref(addr), 8, ctypes.byref(ret))
        return int(addr.value) if st == 0 else None
    except Exception:
        return None
    finally:
        try:
            k32.CloseHandle(h)
        except Exception:
            pass


def proc_modules(h) -> list | None:
    """返回 [(base, end), ...]；无权限或失败返回 None。"""
    arr = (ctypes.c_void_p * MAX_MODULES)()
    needed = wt.DWORD(0)
    try:
        ok = psapi.EnumProcessModulesEx(h, arr, ctypes.sizeof(arr), ctypes.byref(needed),
                                        LIST_MODULES_ALL)
    except Exception:
        return None
    if not ok:
        return None
    n = min(needed.value // ctypes.sizeof(ctypes.c_void_p), MAX_MODULES)
    out = []
    mi = MODULEINFO()
    for i in range(n):
        try:
            if psapi.GetModuleInformation(h, arr[i], ctypes.byref(mi), ctypes.sizeof(mi)):
                base = int(mi.lpBaseOfDll or 0)
                if base:
                    out.append((base, base + int(mi.SizeOfImage)))
        except Exception:
            continue
    return out


def _in_modules(addr: int, mods: list) -> bool:
    for a, b in mods:
        if a <= addr < b:
            return True
    return False


def _vq(h, addr: int):
    mbi = MEMORY_BASIC_INFORMATION64()
    try:
        r = k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
    except Exception:
        return None
    return mbi if r else None


def _read(h, addr: int, n: int) -> bytes:
    buf = ctypes.create_string_buffer(n)
    got = ctypes.c_size_t(0)
    try:
        if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
            return b""
    except Exception:
        return b""
    return buf.raw[:got.value]


def _has_pe(h, base: int) -> bool:
    head = _read(h, base, 0x40)
    if len(head) < 0x40 or head[:2] != b"MZ":
        return False
    e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
    if not (0x40 <= e_lfanew < 0x2000000):
        return False
    sig = _read(h, base + e_lfanew, 4)
    return sig == b"PE\x00\x00"


def _scan_threads(h, mods, tids):
    outside = []
    for tid in tids:
        addr = _thread_start(tid)
        if not addr or addr < 0x10000 or addr > USER_ADDR_MAX:
            continue
        if _in_modules(addr, mods):
            continue
        mbi = _vq(h, addr)
        if mbi is None:
            continue
        prot = int(mbi.Protect) & 0xFF
        outside.append({
            "tid": tid, "addr": addr, "base": int(mbi.BaseAddress),
            "size": int(mbi.RegionSize), "protect": prot,
            "protect_zh": PROT_ZH.get(prot, hex(prot)),
            "type": int(mbi.Type), "state": int(mbi.State),
            "executable": prot in EXEC_PROTECTS,
            "private": int(mbi.Type) == MEM_PRIVATE,
        })
        if len(outside) >= 64:
            break
    return outside


def _scan_memory(h, deadline: float | None = None):
    pe_regions = []
    exec_private = 0
    rwx = 0
    regions = 0
    addr = 0
    timed_out = False
    while regions < MAX_REGIONS and addr < USER_ADDR_MAX:
        if deadline is not None and (regions & 0xFF) == 0 and time.time() > deadline:
            timed_out = True
            break
        mbi = _vq(h, addr)
        if mbi is None:
            break
        size = int(mbi.RegionSize)
        if size <= 0:
            break
        base = int(mbi.BaseAddress)
        nxt = base + size
        regions += 1
        prot_raw = int(mbi.Protect)
        prot = prot_raw & 0xFF
        if (int(mbi.State) == MEM_COMMIT and int(mbi.Type) == MEM_PRIVATE
                and prot in EXEC_PROTECTS and not (prot_raw & PAGE_GUARD)):
            exec_private += 1
            if prot == 0x40:
                rwx += 1
            if _has_pe(h, base):
                pe_regions.append({"base": base, "size": size, "protect": prot,
                                   "protect_zh": PROT_ZH.get(prot, hex(prot))})
        addr = nxt
    return {
        "pe_regions": pe_regions, "exec_private": exec_private, "rwx": rwx,
        "regions": regions, "timed_out": timed_out,
    }


class MemScanner:
    """周期扫描器（带轮转深度扫描，控制单轮耗时）。"""

    def __init__(self, deep_budget_s: float = 0.9):
        self.deep_budget_s = float(deep_budget_s)
        self.cursor = 0

    def scan(self, procs: list, skip_pids: set, deep_slice: int = 80,
             check_threads: bool = True) -> dict:
        """扫描一批进程。

        procs: [{pid, name, create_time, ...}]（来自 Monitor 快照）
        check_threads=False 时跳过全量线程枚举（ETW 已实时覆盖新线程时省 CPU）
        返回 {"facts": {pid: {...}}, "stats": {...}}
        """
        t0 = time.time()
        threads = _threads_snapshot() if check_threads else {}
        facts: dict = {}
        stats = {"scanned": 0, "denied": 0, "outside_threads": 0, "pe_procs": 0,
                 "deep_scanned": 0, "ms": 0}
        n = len(procs)
        if n == 0:
            stats["ms"] = int((time.time() - t0) * 1000)
            return {"facts": facts, "stats": stats}

        # 深度扫描轮转起点：每次从 cursor 开始覆盖 deep_slice 个进程
        start = self.cursor % n
        order = list(range(start, n)) + list(range(0, start))
        deep_slots = set(order[:max(0, int(deep_slice))])
        self.cursor = (start + max(1, int(deep_slice))) % n
        deep_deadline = time.time() + self.deep_budget_s

        for idx in (range(n) if check_threads else sorted(deep_slots)):
            p = procs[idx]
            pid = int(p.get("pid") or 0)
            if pid <= 4 or pid in skip_pids:
                continue
            h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
            if not h:
                stats["denied"] += 1
                continue
            try:
                mods = proc_modules(h) if check_threads else []
                if mods is None:
                    stats["denied"] += 1
                    continue
                stats["scanned"] += 1
                fact = {}
                tids = threads.get(pid) or []
                if check_threads and tids:
                    outside = _scan_threads(h, mods, tids)
                    if outside:
                        fact["threads_outside"] = outside
                        stats["outside_threads"] += len(outside)
                if idx in deep_slots and time.time() < deep_deadline:
                    mem = _scan_memory(h, deadline=deep_deadline)
                    stats["deep_scanned"] += 1
                    fact["mem"] = mem
                    if mem["pe_regions"]:
                        stats["pe_procs"] += 1
                if fact:
                    facts[pid] = fact
            except Exception:
                stats["denied"] += 1
            finally:
                try:
                    k32.CloseHandle(h)
                except Exception:
                    pass
        stats["ms"] = int((time.time() - t0) * 1000)
        return {"facts": facts, "stats": stats}
