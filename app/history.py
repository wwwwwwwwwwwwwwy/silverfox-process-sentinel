# -*- coding: utf-8 -*-
"""进程出现历史（SQLite）。

只回答三个问题：
  · 这个进程第一次出现是什么时候？
  · 本次开机后新冒出来的是哪些？
  · 它还在不在？
不做每秒全量快照（那会把盘写爆），只按“进程身份”做 upsert：
身份 = 进程名 + 完整路径。同一路径换 PID 不算新进程。
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time

import paths

try:
    import psutil
    BOOT_TIME = float(psutil.boot_time())
except Exception:
    BOOT_TIME = 0.0

def _history_db_path() -> str:
    """红队 R47：历史库迁入安全状态目录（管理员服务下），防止普通权限直接截断/篡改；迁移旧 db/wal/shm。"""
    if paths.SECURE_STATE_DIR == paths.DATA_DIR:
        return os.path.join(paths.DATA_DIR, "history.db")
    import shutil
    for suffix in ("", "-wal", "-shm"):
        src = os.path.join(paths.DATA_DIR, "history.db" + suffix)
        dst = os.path.join(paths.SECURE_STATE_DIR, "history.db" + suffix)
        try:
            if os.path.isfile(src) and not os.path.exists(dst):
                shutil.copy2(src, dst)
        except Exception:
            pass
    return os.path.join(paths.SECURE_STATE_DIR, "history.db")


DB = _history_db_path()
_lock = threading.RLock()
_conn: sqlite3.Connection | None = None
_new_keys: set[str] = set()
_last_record = 0.0
_ready = False


def key_of(p: dict) -> str:
    return (str(p.get("name") or "?").lower() + "|" +
            str(p.get("exe") or "").lower())


def _c() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        os.makedirs(os.path.dirname(DB), exist_ok=True)
        _conn = sqlite3.connect(DB, check_same_thread=False, timeout=5)
        _conn.execute("PRAGMA journal_mode=WAL")
        _conn.execute(
            "CREATE TABLE IF NOT EXISTS procs("
            "key TEXT PRIMARY KEY, name TEXT, exe TEXT, sig TEXT,"
            "first_seen REAL, last_seen REAL, seen INTEGER, level TEXT)")
        _conn.commit()
    return _conn


def init():
    global _ready
    with _lock:
        try:
            c = _c()
            _refresh_new(c)      # 启动时先读出“本次开机后新增”，不等下一轮扫描
            _ready = True
        except Exception:
            _ready = False


def _refresh_new(c):
    global _new_keys
    try:
        rows = c.execute("SELECT key FROM procs WHERE first_seen >= ?",
                         (BOOT_TIME,)).fetchall()
        _new_keys = {r[0] for r in rows}
    except Exception:
        _new_keys = set()


def record(procs: list[dict], force: bool = False) -> bool:
    """把当前进程表合并进历史。默认 30 秒最多写一次。"""
    global _last_record
    if not _ready:
        return False
    now = time.time()
    with _lock:
        if not force and now - _last_record < 30:
            return False
        _last_record = now
        try:
            c = _c()
            empty = c.execute("SELECT COUNT(*) FROM procs").fetchone()[0] == 0
            for p in procs or []:
                k = key_of(p)
                name = str(p.get("name") or "?")
                exe = str(p.get("exe") or "")
                sig = str((p.get("signature") or {}).get("kind") or "")
                lv = str(p.get("level") or "clean")
                if empty:
                    # 第一次建库：现有进程视为“监视开始前就在”，
                    # first_seen 记 0，避免整屏都被标成“新增”。
                    c.execute(
                        "INSERT OR IGNORE INTO procs"
                        "(key,name,exe,sig,first_seen,last_seen,seen,level)"
                        " VALUES(?,?,?,?,?,?,1,?)",
                        (k, name, exe, sig, 0.0, now, lv))
                else:
                    c.execute(
                        "INSERT INTO procs(key,name,exe,sig,first_seen,last_seen,seen,level)"
                        " VALUES(?,?,?,?,?,?,1,?)"
                        " ON CONFLICT(key) DO UPDATE SET"
                        " last_seen=excluded.last_seen,"
                        " seen=procs.seen+1, level=excluded.level,"
                        " sig=excluded.sig",
                        (k, name, exe, sig, now, now, lv))
            # 清理 90 天没出现的记录，控制库大小
            c.execute("DELETE FROM procs WHERE last_seen < ?", (now - 90 * 86400,))
            c.commit()
            _refresh_new(c)
            return True
        except Exception:
            return False


def new_keys() -> set[str]:
    return set(_new_keys)


def first_seen(key: str) -> float:
    if not _ready:
        return 0.0
    with _lock:
        try:
            r = _c().execute("SELECT first_seen FROM procs WHERE key=?",
                             (key,)).fetchone()
            return float(r[0]) if r else 0.0
        except Exception:
            return 0.0


def summary() -> dict:
    if not _ready:
        return {"ready": False, "total": 0, "new": 0, "db": DB}
    with _lock:
        try:
            c = _c()
            total = c.execute("SELECT COUNT(*) FROM procs").fetchone()[0]
            new = len(_new_keys)
            return {"ready": True, "total": int(total), "new": int(new),
                    "boot_time": BOOT_TIME, "db": DB}
        except Exception:
            return {"ready": False, "total": 0, "new": 0, "db": DB}
