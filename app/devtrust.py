# -*- coding: utf-8 -*-
"""开发者白名单（开发者模式专用）。

与正式白名单 whitelist.py 的区别：
  · 正式白名单要求绑定对象指纹 + 守卫哈希，只能对「已经命中的某条规则」逐条忽略；
  · 开发者白名单是用户自己开启「开发者模式」后的整程序信任：按 完整路径 / 路径前缀 /
    程序名 / 命令行包含 匹配，命中后该进程上的全部发现都不计分、不标记、不告警。
  仅当 settings.dev_mode == True 时才在服务端生效；关闭开发者模式后条目保留但不生效。
  存储：DATA_DIR/dev_trust.json（用户数据，不参与程序完整性基线）。
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid

import paths

FILE = paths.secure_state_file("dev_trust.json")
MATCH_TYPES = {
    "exe_path": "完整路径（精确匹配）",
    "exe_prefix": "路径前缀（文件夹）",
    "proc_name": "程序名（含 .exe）",
    "cmdline_contains": "命令行包含（文本）",
}
_lock = threading.RLock()


def _empty() -> dict:
    return {"version": 1, "entries": []}


def _norm_val(v: str) -> str:
    return (v or "").strip()


def _filter_valid(entries) -> list:
    """R18/R101：直接写文件也要过与 API 相同的校验；不合格/过期条目绝不生效。"""
    out = []
    now = time.time()
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        m = e.get("match") or {}
        if not isinstance(m, dict):
            continue
        ok, _ = validate(str(m.get("type") or ""), str(m.get("value") or ""))
        if not ok:
            continue
        try:
            if float(e.get("expires_at") or 0) <= now:
                continue
        except Exception:
            continue
        out.append(e)
    return out[:500]


def load() -> dict:
    with _lock:
        try:
            with open(FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and isinstance(d.get("entries"), list):
                d["entries"] = _filter_valid(d.get("entries"))
                return d
        except FileNotFoundError:
            pass
        except Exception:
            pass
        return _empty()


def _save(d: dict) -> None:
    os.makedirs(os.path.dirname(FILE), exist_ok=True)
    tmp = FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    os.replace(tmp, FILE)


def listing() -> dict:
    d = load()
    return {
        "file": FILE,
        "match_types": [{"type": k, "label": v} for k, v in MATCH_TYPES.items()],
        "entries": [
            {"id": e.get("id"), "match": e.get("match") or {},
             "note": e.get("note") or "", "created": e.get("created") or "",
             "expires": e.get("expires") or "",
             "expires_at": e.get("expires_at") or 0}
            for e in load().get("entries", [])
        ],
    }


def validate(match_type: str, value: str) -> tuple[bool, str]:
    if match_type not in MATCH_TYPES:
        return False, "不支持的匹配方式"
    v = _norm_val(value)
    if not v:
        return False, "匹配内容不能为空"
    low = v.replace("/", "\\").lower()
    if match_type in ("exe_path", "exe_prefix"):
        if len(low) < 4 or low in ("c:\\", "d:\\", "c:", "d:", "\\"):
            return False, "路径太宽了：请填完整路径或至少一级文件夹（如 D:\\Tools\\App）"
        if ":\\" not in low and not low.startswith("\\\\"):
            return False, "请填写绝对路径（例如 D:\\Tools\\App\\app.exe）"
    elif match_type == "proc_name":
        if len(v) < 3:
            return False, "程序名太短（至少 3 个字符，例如 python.exe）"
        if "\\" in v or "/" in v or "*" in v or "?" in v:
            return False, "程序名只写文件名本身（如 python.exe），不要带路径或通配符"
    elif match_type == "cmdline_contains":
        if len(v) < 4:
            return False, "命令行片段太短（至少 4 个字符）"
    return True, ""


def add(match_type: str, value: str, note: str = "", ttl_hours: float = 24.0) -> dict:
    ok, msg = validate(str(match_type or ""), str(value or ""))
    if not ok:
        raise ValueError(msg)
    v = _norm_val(value)
    try:
        ttl = max(0.1, min(72.0, float(ttl_hours or 24.0)))
    except Exception:
        ttl = 24.0
    note = (note or "").strip()[:120]
    with _lock:
        # 文件存在但内容损坏时拒绝写入，避免把空表覆盖上去
        if os.path.isfile(FILE):
            try:
                with open(FILE, "r", encoding="utf-8") as f:
                    json.load(f)
            except Exception:
                raise ValueError("开发者白名单文件损坏，已拒绝写入；请先备份并删除 dev_trust.json")
        d = load()
        for e in d.get("entries", []):
            m = e.get("match") or {}
            if m.get("type") == match_type and \
                    str(m.get("value") or "").lower() == v.lower():
                raise ValueError("这条已经在开发者白名单里了")
        entry = {
            "id": uuid.uuid4().hex[:10],
            "match": {"type": match_type, "value": v},
            "note": note,
            "created": time.strftime("%Y-%m-%d %H:%M"),
            "expires_at": time.time() + ttl * 3600.0,
            "expires": time.strftime("%Y-%m-%d %H:%M", time.localtime(time.time() + ttl * 3600.0)),
        }
        d.setdefault("entries", []).append(entry)
        d["entries"] = d["entries"][-500:]
        _save(d)
        return entry


def remove(entry_id: str) -> bool:
    eid = str(entry_id or "").strip()
    if not eid:
        return False
    with _lock:
        d = load()
        before = len(d.get("entries", []))
        d["entries"] = [e for e in d.get("entries", []) if e.get("id") != eid]
        if len(d["entries"]) == before:
            return False
        _save(d)
        return True


def matches(entry: dict, subj: dict) -> bool:
    """subj 是进程字典（name / exe / cmdline_str）。"""
    m = entry.get("match") or {}
    mt = m.get("type")
    v = str(m.get("value") or "").strip().lower()
    if not v:
        return False
    name = str(subj.get("name") or "").strip().lower()
    exe = str(subj.get("exe") or "").replace("/", "\\").strip().lower()
    cmd = str(subj.get("cmdline_str") or "").lower()
    if mt == "exe_path":
        return exe == v.replace("/", "\\")
    if mt == "exe_prefix":
        pfx = v.replace("/", "\\").rstrip("\\")
        return exe == pfx or exe.startswith(pfx + "\\")
    if mt == "proc_name":
        return name == v or os.path.basename(exe) == v
    if mt == "cmdline_contains":
        return v in cmd
    return False


def match_any(subj: dict) -> dict | None:
    """返回命中的第一条白名单条目（无命中返回 None）。"""
    try:
        d = load()
    except Exception:
        return None
    for e in d.get("entries", []):
        try:
            if matches(e, subj):
                return e
        except Exception:
            continue
    return None
