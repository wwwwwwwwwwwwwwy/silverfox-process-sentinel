# -*- coding: utf-8 -*-
"""用户开关（settings.json）。

设计原则：
  · 默认「轻量查看」——双击只是看看，不驻留托盘、不弹通知、不写历史；
  · 每个后台能力都有独立开关，想常驻再自己打开；
  · 所有副作用都由本文件集中判定，避免各处散落 if。
"""

from __future__ import annotations

import json
import os
import threading
import time

import paths

FILE = paths.secure_state_file("settings.json")
_lock = threading.RLock()

DEFAULTS = {
    "lite": True,            # 轻量查看：关掉一切后台常驻能力
    "tray": True,            # 关窗后留在托盘（关掉 lite 后才生效）
    "notify": True,          # 高危/严重告警弹系统通知
    "history": True,         # 记录进程首次/最近出现时间
    "autostart": False,      # 开机自启
    "guard": True,           # 进程守护：看门狗/Defender 守护/计划任务自愈（关闭后不后台常驻守护）
    "theme": "auto",         # auto / light / dark
    "poll_ms": 2000,         # 页面刷新频率（1s / 2s / 5s）
    "lowfreq": False,        # 低频模式：进程扫描放宽到 5s
    "daily_report": False,   # 每天定时生成一份报告
    "daily_time": "20:00",
    "dev_mode": False,       # 开发者模式：允许自己维护开发者白名单
    "sensitive": False,      # 超级敏感模式：弱信号整体抬升，宁肯多报
    "mutes": {},             # 进程名 -> 静音到期时间戳
}

_VALID_THEME = ("auto", "light", "dark")
_cfg = dict(DEFAULTS)
_loaded = False


def _coerce(cfg: dict) -> dict:
    out = dict(DEFAULTS)
    out.update(cfg or {})
    for k in ("lite", "tray", "notify", "history", "autostart", "guard",
              "lowfreq", "daily_report", "dev_mode", "sensitive"):
        out[k] = bool(out.get(k))
    # 开发者模式（白名单/信任）与超级敏感模式（宁肯多报）互斥：开发者模式开启时敏感模式不可用
    if out.get("dev_mode"):
        out["sensitive"] = False
    if out.get("theme") not in _VALID_THEME:
        out["theme"] = "auto"
    try:
        pm = int(out.get("poll_ms") or 2000)
    except Exception:
        pm = 2000
    out["poll_ms"] = pm if pm in (1000, 2000, 5000) else 2000
    t = str(out.get("daily_time") or "20:00")
    try:
        hh, mm = t.split(":")
        assert 0 <= int(hh) <= 23 and 0 <= int(mm) <= 59
        out["daily_time"] = f"{int(hh):02d}:{int(mm):02d}"
    except Exception:
        out["daily_time"] = "20:00"
    mutes = out.get("mutes")
    if not isinstance(mutes, dict):
        mutes = {}
    now = time.time()
    out["mutes"] = {str(k): float(v) for k, v in mutes.items()
                    if isinstance(v, (int, float)) and float(v) > now}
    return out


def load(force: bool = False) -> dict:
    global _cfg, _loaded
    with _lock:
        if _loaded and not force:
            return dict(_cfg)
        try:
            with open(FILE, "r", encoding="utf-8") as f:
                _cfg = _coerce(json.load(f))
        except Exception:
            _cfg = dict(DEFAULTS)
        _loaded = True
        return dict(_cfg)


def _save(cfg: dict):
    os.makedirs(os.path.dirname(FILE), exist_ok=True)
    tmp = FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, FILE)


def get() -> dict:
    return load()


def update(patch: dict) -> dict:
    global _cfg
    with _lock:
        cfg = dict(load())
        for k, v in (patch or {}).items():
            if k not in DEFAULTS:
                continue
            cfg[k] = v
        cfg = _coerce(cfg)
        _cfg = cfg
        try:
            _save(cfg)
        except Exception:
            pass
        return dict(cfg)


def effective(cfg: dict | None = None) -> dict:
    """把总开关展开成实际生效值。"""
    c = dict(cfg if cfg is not None else load())
    e = dict(c)
    if c.get("lite"):
        e["tray"] = False
        e["notify"] = False
        e["history"] = False
        e["autostart"] = False
        e["daily_report"] = False
    if not e.get("tray"):
        e["notify"] = False
    return e


def muted(name: str) -> bool:
    m = load().get("mutes") or {}
    until = m.get(str(name))
    return bool(until and until > time.time())


def mute(name: str, minutes: int) -> dict:
    minutes = max(1, min(24 * 60, int(minutes or 60)))
    m = dict(load().get("mutes") or {})
    m[str(name)] = time.time() + minutes * 60
    return update({"mutes": m})


def unmute(name: str) -> dict:
    m = dict(load().get("mutes") or {})
    m.pop(str(name), None)
    return update({"mutes": m})
