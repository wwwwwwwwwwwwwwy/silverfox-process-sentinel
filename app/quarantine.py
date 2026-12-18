# -*- coding: utf-8 -*-
"""隔离区：把可疑/高危文件移入管理员保护目录并记录 SHA-256，可还原或删除。

位置：%ProgramData%\\SilverFoxSentinel\\quarantine\\（父目录 ACL 仅 Administrators/SYSTEM 可写，
隐藏文件在移入后再收紧为只有 Administrators/SYSTEM 可读写）。
这不是杀毒引擎的“清除”：只是把文件移出可执行位置，证据（哈希/原路径/原因）保留。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import uuid

import paths

ROOT = os.path.join(paths.SECURE_DIR, "quarantine")
INDEX = os.path.join(ROOT, "index.json")
CREATE_NO_WINDOW = 0x08000000
ALLOWED_EXTS = {".exe", ".msi", ".scr", ".pif", ".com", ".cpl", ".hta", ".lnk", ".bat",
                ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".jar",
                ".reg", ".zip", ".rar", ".7z", ".iso", ".img", ".sys", ".dll"}
MAX_QUARANTINE_BYTES = 512 * 1024 * 1024


def _under(path: str, root: str) -> bool:
    try:
        if not root:
            return False
        a = os.path.normcase(os.path.abspath(path))
        b = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath([a, b]) == b
    except Exception:
        return False


def _validate_quarantine_target(p: str) -> tuple[bool, str]:
    """红队 R03/R36：限制可隔离路径/类型，防止泄露的本地 API 令牌把任意管理员文件移走。

    R36：必须按 realpath 校验——普通权限可在 TEMP 下创建目录联接（junction）指向 ProgramData/系统目录，
    仅做字符串前缀判断会被绕过。
    """
    try:
        real = os.path.realpath(os.path.abspath(str(p or "")))
        if os.path.normcase(real) != os.path.normcase(os.path.abspath(str(p or ""))):
            return False, "拒绝：路径经过符号链接/目录联接，请提供文件真实路径"
        p = real
    except Exception:
        return False, "路径解析失败"
    ext = os.path.splitext(p)[1].lower()
    if ext not in ALLOWED_EXTS:
        return False, "只允许隔离可执行/脚本/快捷方式/压缩包类型文件（当前扩展名不允许）"
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    tmp = os.environ.get("TEMP") or os.environ.get("TMP") or ""
    if not (_under(p, home) or (_under(p, tmp) and tmp)):
        return False, "隔离只允许用户目录或当前用户临时目录下的文件（拒绝系统/程序/ProgramData 路径）"
    for prot in (paths.PROGRAM_DIR, paths.SECURE_DIR, paths.DATA_DIR):
        if _under(p, prot):
            return False, "拒绝隔离本工具自身程序目录/数据目录/安全状态目录中的文件"
    try:
        if os.path.getsize(p) > MAX_QUARANTINE_BYTES:
            return False, "文件超过 512MB 隔离上限"
    except Exception:
        return False, "无法读取文件大小"
    return True, ""


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(262144), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def _read_index() -> list[dict]:
    try:
        with open(INDEX, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, list):
            return [x for x in d if isinstance(x, dict)]
    except Exception:
        pass
    return []


def _write_index(items: list[dict]) -> bool:
    try:
        os.makedirs(ROOT, exist_ok=True)
        tmp = INDEX + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False, indent=1)
        os.replace(tmp, INDEX)
        _lockdown(INDEX)
        return True
    except Exception:
        return False


def _lockdown(path: str) -> None:
    """文件级 ACL 收紧：只留 SYSTEM / Administrators 完全控制（去继承）。"""
    try:
        subprocess.run(
            [paths.system_exe("icacls.exe"), path, "/inheritance:r", "/grant:r",
             "*S-1-5-18:(F)", "*S-1-5-32-544:(F)"],
            capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=20)
    except Exception:
        pass


def ensure_root() -> bool:
    try:
        os.makedirs(ROOT, exist_ok=True)
        return os.path.isdir(ROOT)
    except Exception:
        return False


def _safe_name(name: str) -> str:
    s = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(name or "file"))
    s = s.strip(" .")[:90] or "file"
    return s


def _running_pid(path: str) -> int:
    try:
        import psutil
        want = os.path.normcase(os.path.abspath(path))
        for p in psutil.process_iter(["pid", "exe"]):
            try:
                exe = p.info.get("exe") or ""
                if exe and os.path.normcase(os.path.abspath(exe)) == want:
                    return int(p.info["pid"])
            except Exception:
                continue
    except Exception:
        pass
    return 0


def quarantine_file(path: str, reason: str = "", source: str = "manual") -> dict:
    p = os.path.abspath(str(path or ""))
    if not p or not os.path.isfile(p):
        return {"ok": False, "msg": "文件不存在或不是普通文件"}
    if os.path.normcase(p).startswith(os.path.normcase(os.path.abspath(ROOT)) + os.sep):
        return {"ok": False, "msg": "文件已经在隔离区中"}
    if os.path.islink(p):
        return {"ok": False, "msg": "拒绝隔离符号链接/重解析点"}
    okp, why = _validate_quarantine_target(p)
    if not okp:
        return {"ok": False, "msg": why}
    pid = _running_pid(p)
    if pid:
        return {"ok": False, "msg": f"文件正在被进程 PID {pid} 使用，请先结束该进程后再隔离"}
    size = 0
    try:
        size = os.path.getsize(p)
    except Exception:
        pass
    sha = _sha256_file(p)
    if not sha:
        return {"ok": False, "msg": "无法读取文件计算哈希（可能被占用或无权限）"}
    if not ensure_root():
        return {"ok": False, "msg": "需要管理员权限创建/写入隔离区（ProgramData）"}
    ts = time.strftime("%Y%m%d-%H%M%S")
    base = _safe_name(os.path.basename(p))
    stored = "%s_%s_%s_%s.qtn" % (sha[:16], ts, uuid.uuid4().hex[:6], base)
    dst = os.path.join(ROOT, stored)
    try:
        shutil.move(p, dst)
    except Exception as e:
        return {"ok": False, "msg": f"移动文件失败：{type(e).__name__}: {str(e)[:120]}"}
    _lockdown(dst)
    entry = {
        "id": uuid.uuid4().hex[:16],
        "original_path": p,
        "name": os.path.basename(p),
        "sha256": sha,
        "size": size,
        "quarantined_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "ts": time.time(),
        "reason": str(reason or "")[:300],
        "source": str(source or "manual")[:60],
        "stored_name": stored,
    }
    items = _read_index()
    items.insert(0, entry)
    if not _write_index(items):
        # 索引写失败时尝试还原，不把用户文件留在无记录的隔离区
        try:
            shutil.move(dst, p)
        except Exception:
            pass
        return {"ok": False, "msg": "写入隔离区索引失败（是否缺少管理员权限？）"}
    try:
        import auditlog
        auditlog.write("quarantine", "medium", f"文件已隔离：{entry['name']}",
                       f"{p} → {stored} · SHA256 {sha[:16]}… · {reason}"[:500])
    except Exception:
        pass
    return {"ok": True, "msg": f"已隔离 {entry['name']}", "entry": entry}


def list_items() -> list[dict]:
    out = []
    for e in _read_index():
        d = dict(e)
        stored = os.path.join(ROOT, str(e.get("stored_name") or ""))
        d["exists"] = os.path.isfile(stored)
        out.append(d)
    return out


def _find(entry_id: str) -> tuple[list[dict], int, dict | None]:
    items = _read_index()
    for i, e in enumerate(items):
        if str(e.get("id")) == str(entry_id):
            return items, i, e
    return items, -1, None


def restore(entry_id: str) -> dict:
    items, idx, e = _find(entry_id)
    if e is None:
        return {"ok": False, "msg": "隔离条目不存在"}
    stored = os.path.join(ROOT, str(e.get("stored_name") or ""))
    if not os.path.isfile(stored):
        return {"ok": False, "msg": "隔离区中的文件已不存在"}
    if _sha256_file(stored) != str(e.get("sha256") or ""):
        return {"ok": False, "msg": "隔离文件哈希与记录不一致，拒绝还原"}
    orig = os.path.abspath(str(e.get("original_path") or ""))
    if not orig:
        return {"ok": False, "msg": "原路径无效"}
    if os.path.exists(orig):
        return {"ok": False, "msg": "原位置已存在同名文件，拒绝覆盖"}
    try:
        os.makedirs(os.path.dirname(orig), exist_ok=True)
        shutil.move(stored, orig)
    except Exception as ex:
        return {"ok": False, "msg": f"还原失败：{type(ex).__name__}: {str(ex)[:120]}"}
    items.pop(idx)
    _write_index(items)
    try:
        import auditlog
        auditlog.write("quarantine", "medium", f"已从隔离区还原：{e.get('name')}", orig[:400])
    except Exception:
        pass
    return {"ok": True, "msg": f"已还原到 {orig}", "path": orig}


def delete(entry_id: str) -> dict:
    items, idx, e = _find(entry_id)
    if e is None:
        return {"ok": False, "msg": "隔离条目不存在"}
    stored = os.path.join(ROOT, str(e.get("stored_name") or ""))
    try:
        if os.path.isfile(stored):
            os.remove(stored)
    except Exception as ex:
        return {"ok": False, "msg": f"删除隔离文件失败：{type(ex).__name__}: {str(ex)[:120]}"}
    items.pop(idx)
    _write_index(items)
    return {"ok": True, "msg": "已从隔离区删除"}


def status() -> dict:
    items = list_items()
    return {"root": ROOT, "count": len(items), "items": items[:100],
            "exists": os.path.isdir(ROOT),
            "missing_files": sum(1 for x in items if not x.get("exists"))}
