# -*- coding: utf-8 -*-
"""短命进程快速观察器（2026-12-08，红队 H-03）

## 为什么需要它

主循环默认 1 秒扫一次进程。银狐常用的 loader/dropper 存活只有几十到几百毫秒：
落地 → 注入 → 自删除，1 秒采样完全看不到。红队实测 30 个存活 <1 秒的进程，
进程表与告警都是 0 命中。

## 它怎么做

单独一个轻量线程，每 200ms 调一次 `psutil.pids()`（只取 PID 列表，很便宜），
发现新 PID 时立刻抓 name/exe/cmdline/ppid，套用现有 `rules.rules_process()`。
只有真正命中规则才回调主程序，避免把系统正常的短命进程刷进时间线。

## 边界

- 这不是 ETW。进程如果在 200ms 内创建又退出，仍可能漏掉；
  真正的零漏报需要 `Microsoft-Windows-Kernel-Process` 实时 ETW 会话。
- 新进程的签名尚未校验，`signature=None`；依赖签名的规则会保守跳过，
  但 P001/P001B（名字/路径）、P006（用户目录）、P009-P015（命令行）
  这些不依赖签名的规则仍然有效。
- 只读进程元数据，不注入、不挂起、不读取进程内存。
"""

from __future__ import annotations

import os
import threading
import time

import psutil

import rules

FAST_INTERVAL = 0.2          # 200ms；再快收益递减，CPU 线性上升
MAX_ALERTS_PER_MIN = 30      # 防止进程风暴把时间线刷满


class FastWatcher(threading.Thread):
    def __init__(self, on_finding, interval: float = FAST_INTERVAL, ctx_provider=None):
        super().__init__(daemon=True, name="fast-proc-watch")
        self.on_finding = on_finding
        self.ctx_provider = ctx_provider
        self.interval = max(0.1, float(interval))
        self.running = True
        self._known: set[int] = set()
        self._seen: dict[tuple, float] = {}
        self._last_minute = time.time()
        self._minute_count = 0
        self._ctx = {"by_pid": {}, "sig_cache": {}, "artifacts": {},
                     "self_pid": os.getpid()}

    def stop(self):
        self.running = False

    def _remember(self, key: tuple):
        now = time.time()
        self._seen[key] = now
        if len(self._seen) > 4096:
            cutoff = now - 120
            self._seen = {k: v for k, v in self._seen.items() if v > cutoff}

    def _budget_ok(self) -> bool:
        now = time.time()
        if now - self._last_minute >= 60:
            self._last_minute = now
            self._minute_count = 0
        if self._minute_count >= MAX_ALERTS_PER_MIN:
            return False
        self._minute_count += 1
        return True

    def _snapshot(self, pid: int) -> dict | None:
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                name = p.name()
                exe = p.exe()
                cmd = p.cmdline()
                ppid = p.ppid()
                ctime = p.create_time()
                username = p.username()
        except Exception:
            return None
        if not name and not exe:
            return None
        cmd = cmd or []
        return {
            "pid": pid,
            "ppid": ppid,
            "name": name or "",
            "exe": exe or "",
            "dir": os.path.dirname(exe or ""),
            "ext": os.path.splitext(exe or name or "")[1].lower(),
            "cmdline": cmd,
            "cmdline_str": " ".join(cmd),
            "cmdline_loaded": True,
            "username": username or "",
            "parent_name": "",
            "create_time": ctime or 0,
            "rss_mb": 0,
            "threads": 0,
            "status": "",
            "cpu": 0,
            "signature": None,          # 未校验：依赖签名的规则会保守跳过
            "connections": [],
            "fast_watch": True,
        }

    def run(self):
        try:
            self._known = set(psutil.pids())
        except Exception:
            self._known = set()
        while self.running:
            time.sleep(self.interval)
            try:
                now_pids = set(psutil.pids())
            except Exception:
                continue
            new_pids = now_pids - self._known
            self._known = now_pids
            if not new_pids:
                continue
            for pid in new_pids:
                if pid <= 4 or pid == os.getpid():
                    continue
                proc = self._snapshot(pid)
                if not proc:
                    continue
                ctx = self._ctx
                if callable(self.ctx_provider):
                    try:
                        ctx = self.ctx_provider()
                    except Exception:
                        ctx = self._ctx
                try:
                    fs = rules.rules_process(proc, ctx)
                except Exception:
                    continue
                if not fs:
                    continue
                key = (pid, proc.get("create_time"),
                       tuple(sorted(f.get("rule_id", "") for f in fs)))
                if key in self._seen:
                    continue
                self._remember(key)
                if not self._budget_ok():
                    continue
                try:
                    self.on_finding(proc, fs)
                except Exception:
                    pass
