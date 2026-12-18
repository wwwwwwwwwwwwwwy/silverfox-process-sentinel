# -*- coding: utf-8 -*-
"""程序自恢复 / 自保护（2026-12-18）

解决两个问题：
  1. 程序文件被删/被改到打不开：
       · 数据目录下常备一份完整运行文件副本 `%LOCALAPPDATA%\\SilverFoxSentinel\\recovery\\`
         （root: launcher.pyw / watchdog.py / native_host.ps1 / python_path.txt + app/**）；
       · 运行中的看门狗每几秒检查安装目录与恢复副本，缺了/坏了就互相补齐；
       · 桌面快捷方式与开机自启快捷方式统一指向恢复副本里的 launcher.pyw——主目录被删
         快捷方式仍然有效；恢复引导会把主目录还原后再启动。
  2. 尽量「删不掉」：
       · 看门狗/主程序对安装目录和恢复副本的关键文件保持只读锁句柄（不共享写/删），
         普通进程尝试改写/删除会得到共享冲突；
       · 管理员运行时把安装目录 ACL 收紧为管理员/SYSTEM 完全控制、普通用户只读执行；
       · 自动更新/修复/备份时通过 unlock 标志短暂释放锁，结束后恢复锁定。

边界（如实说明）：
  · 同权限/管理员恶意程序可以直接杀进程（锁随进程消失），再删文件/改 ACL；用户态无法绝对
    防删，只能提高门槛 + 靠 recovery 副本与快捷方式兜底恢复；
  · 若安装目录、恢复副本、快捷方式同时被清空且无网络，则本地无法自愈，需要重新下载安装。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

import paths

RECOVERY_DIR = os.path.join(paths.DATA_DIR, "recovery")
MANIFEST_FILE = os.path.join(RECOVERY_DIR, "recovery.json")
TEMPLATE_DESKTOP = os.path.join(RECOVERY_DIR, "shortcut_desktop.lnk")
TEMPLATE_STARTUP = os.path.join(RECOVERY_DIR, "shortcut_startup.lnk")
ICON_RECOVERY = os.path.join(RECOVERY_DIR, "sentinel.ico")
ICON_SOURCE = os.path.join(paths.DATA_DIR, "sentinel.ico")
UNLOCK_FLAG = paths.UNLOCK_FILE
BACKUP_LOCK = os.path.join(paths.DATA_DIR, "recovery_backup.lock")
DESKTOP_DIR = os.path.join(os.environ.get("USERPROFILE") or os.path.expanduser("~"), "Desktop")
DESKTOP_LNK = os.path.join(DESKTOP_DIR, "车干的检测工具.lnk")
STARTUP_DIR = os.path.join(os.environ.get("APPDATA") or "", r"Microsoft\Windows\Start Menu\Programs\Startup")
STARTUP_LNK = os.path.join(STARTUP_DIR, "SilverFoxSentinel.lnk")

RUNTIME_ROOT_FILES = ("launcher.pyw", "watchdog.py", "native_host.ps1", "python_path.txt")
CREATE_NO_WINDOW = 0x08000000
UNLOCK_TTL = 600.0
HEAL_INTERVAL = 4.0

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                             wt.DWORD, wt.DWORD, wt.HANDLE]
_k32.CreateFileW.restype = wt.HANDLE
_k32.CloseHandle.argtypes = [wt.HANDLE]
_k32.CloseHandle.restype = wt.BOOL
_INVALID_HANDLE = ctypes.c_void_p(-1).value

_locks: dict[str, int] = {}
_locks_lock = threading.RLock()
_lock_thread_started = False
_last_heal = 0.0


# ============================================================ 基础工具
def _sha256(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(262144), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def _atomic_write(path: str, data: bytes) -> bool:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = "%s.tmp.%d" % (path, os.getpid())
        with open(tmp, "wb") as f:
            f.write(data)
        for _ in range(4):
            try:
                os.replace(tmp, path)
                return True
            except Exception:
                time.sleep(0.03)
        try:
            with open(path, "wb") as f:
                f.write(data)
            return True
        except Exception:
            return False
        finally:
            try:
                os.remove(tmp)
            except Exception:
                pass
    except Exception:
        return False


def _copy_atomic(src: str, dst: str) -> bool:
    try:
        data = open(src, "rb").read()
    except Exception:
        return False
    return _atomic_write(dst, data)


def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(p or ""))


def _read_json(path: str, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _write_json(path: str, obj) -> bool:
    try:
        data = json.dumps(obj, ensure_ascii=False, indent=1).encode("utf-8")
        return _atomic_write(path, data)
    except Exception:
        return False


# ============================================================ 运行文件清单
def runtime_files(root: str) -> list[str]:
    root = os.path.abspath(root)
    rels = []
    for name in RUNTIME_ROOT_FILES:
        if os.path.isfile(os.path.join(root, name)):
            rels.append(name)
    app_dir = os.path.join(root, "app")
    for cur, dirs, files in os.walk(app_dir):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for fn in sorted(files):
            if fn.lower().endswith((".pyc", ".pyo")):
                continue
            fp = os.path.join(cur, fn)
            rels.append(os.path.relpath(fp, root).replace("\\", "/"))
    return rels


def _manifest_files(root: str) -> dict[str, str]:
    out = {}
    for rel in runtime_files(root):
        h = _sha256(os.path.join(root, rel))
        if h:
            out[rel] = h
    return out


def _read_version(root: str) -> str:
    try:
        s = open(os.path.join(root, "app", "version.py"), "r", encoding="utf-8").read()
        m = re.search(r'^\s*VERSION\s*=\s*["\']([^"\']+)["\']', s, re.M)
        return m.group(1) if m else ""
    except Exception:
        return ""


def _read_manifest():
    m = _read_json(MANIFEST_FILE, None)
    if isinstance(m, dict) and isinstance(m.get("files"), dict) and m.get("primary_dir"):
        return m
    return None


def primary_dir() -> str:
    m = _read_manifest()
    return str(m.get("primary_dir") or "") if m else ""


def is_recovery_copy(base: str) -> bool:
    try:
        base = os.path.abspath(base or "")
        if _norm(base) == _norm(RECOVERY_DIR):
            return True
        return os.path.isfile(os.path.join(base, "RECOVERY_COPY"))
    except Exception:
        return False


# ============================================================ 锁（只读句柄，不共享写/删）
def _unlock_flag_active() -> bool:
    try:
        st = os.stat(UNLOCK_FLAG)
        return (time.time() - st.st_mtime) < UNLOCK_TTL
    except Exception:
        return False


def _write_unlock_flag():
    try:
        os.makedirs(os.path.dirname(UNLOCK_FLAG), exist_ok=True)
        with open(UNLOCK_FLAG, "w", encoding="ascii") as f:
            f.write("%d %.3f" % (os.getpid(), time.time()))
    except Exception:
        pass


def _remove_unlock_flag():
    try:
        os.remove(UNLOCK_FLAG)
    except Exception:
        pass


def release_own_locks():
    with _locks_lock:
        for h in list(_locks.values()):
            try:
                _k32.CloseHandle(h)
            except Exception:
                pass
        _locks.clear()


def _lock_one(path: str):
    try:
        h = _k32.CreateFileW(path, 0x80000000, 0x00000001, None, 3, 0x00000080, None)
        if not h or h == _INVALID_HANDLE:
            return None
        return h
    except Exception:
        return None


def _sync_locks(targets: set[str]):
    with _locks_lock:
        for p in list(_locks.keys()):
            if p not in targets:
                try:
                    _k32.CloseHandle(_locks.pop(p))
                except Exception:
                    _locks.pop(p, None)
        for p in list(targets):
            if p in _locks:
                continue
            h = _lock_one(p)
            if h:
                _locks[p] = h


def _lock_targets() -> set[str]:
    m = _read_manifest()
    if not m:
        return set()
    pdir = str(m.get("primary_dir") or "")
    out = set()
    for rel in (m.get("files") or {}).keys():
        r = rel.replace("/", os.sep)
        if pdir:
            p = os.path.join(pdir, r)
            if os.path.isfile(p):
                out.add(os.path.abspath(p))
        p2 = os.path.join(RECOVERY_DIR, r)
        if os.path.isfile(p2):
            out.add(os.path.abspath(p2))
    return out


def _lock_loop():
    while True:
        try:
            if _unlock_flag_active():
                release_own_locks()
            else:
                _sync_locks(_lock_targets())
        except Exception:
            pass
        time.sleep(0.15)


def start_lock_keeper():
    global _lock_thread_started
    with _locks_lock:
        if _lock_thread_started:
            return
        _lock_thread_started = True
    threading.Thread(target=_lock_loop, daemon=True, name="recovery-locks").start()


def _pause_locks():
    _write_unlock_flag()
    release_own_locks()
    time.sleep(0.28)


def _resume_locks():
    _remove_unlock_flag()


# ============================================================ 快捷方式
def _resolve_pythonw(root: str) -> str:
    def _prefer(p: str) -> str:
        p = (p or "").strip().strip('"')
        if not p:
            return ""
        if os.path.basename(p).lower() == "pythonw.exe":
            return p if os.path.isfile(p) else ""
        if os.path.isfile(p):
            cand = os.path.join(os.path.dirname(p), "pythonw.exe")
            return cand if os.path.isfile(cand) else p
        return ""

    try:
        raw = open(os.path.join(root, "python_path.txt"), "r", encoding="utf-8").read().strip()
        w = _prefer(raw)
        if w:
            return os.path.normpath(w)
    except Exception:
        pass
    try:
        raw = open(os.path.join(RECOVERY_DIR, "python_path.txt"), "r", encoding="utf-8").read().strip()
        w = _prefer(raw)
        if w:
            return os.path.normpath(w)
    except Exception:
        pass
    return os.path.normpath(_prefer(sys.executable or "") or (sys.executable or ""))


def _ps_run(script: str, timeout: float = 25.0) -> bool:
    try:
        r = subprocess.run(
            [paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=timeout)
        return r.returncode == 0
    except Exception:
        return False


def _make_shortcut(lnk: str, target: str, args: str, wd: str, icon: str, desc: str) -> bool:
    q = lambda s: "'" + str(s).replace("'", "''") + "'"
    script = (
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + q(lnk) + ");"
        "$s.TargetPath=" + q(target) + ";"
        "$s.Arguments=" + q(args) + ";"
        "$s.WorkingDirectory=" + q(wd) + ";"
        "$s.IconLocation=" + q(icon) + ";"
        "$s.Description=" + q(desc) + ";"
        "$s.WindowStyle=1;$s.Save()"
    )
    return _ps_run(script)


def ensure_templates(root: str | None = None):
    """生成指向恢复副本 launcher.pyw 的快捷方式模板（桌面 + 开机启动）。"""
    rec_launcher = os.path.join(RECOVERY_DIR, "launcher.pyw")
    pyw = _resolve_pythonw(root or RECOVERY_DIR)
    if not pyw or not os.path.isfile(pyw):
        return False
    try:
        os.makedirs(RECOVERY_DIR, exist_ok=True)
    except Exception:
        pass
    icon = ""
    try:
        if os.path.isfile(ICON_SOURCE):
            if _copy_atomic(ICON_SOURCE, ICON_RECOVERY):
                icon = ICON_RECOVERY + ",0"
    except Exception:
        pass
    if not icon:
        icon = pyw + ",0"
    args = '"' + rec_launcher + '"'
    ok1 = _make_shortcut(TEMPLATE_DESKTOP, pyw, args, RECOVERY_DIR, icon, "车干的检测工具")
    ok2 = _make_shortcut(TEMPLATE_STARTUP, pyw, args, RECOVERY_DIR, icon, "车干的检测工具")
    return bool(ok1 and ok2)


def _autostart_effective() -> bool:
    try:
        import settings
        return bool(settings.effective().get("autostart"))
    except Exception:
        return False


def _sync_one_shortcut(lnk: str, template: str) -> bool:
    try:
        tb = open(template, "rb").read()
    except Exception:
        return False
    try:
        cur = open(lnk, "rb").read()
        if cur == tb:
            return False
    except Exception:
        cur = b""
    try:
        os.makedirs(os.path.dirname(lnk), exist_ok=True)
        return _atomic_write(lnk, tb)
    except Exception:
        return False


def ensure_shortcuts() -> dict:
    """桌面快捷方式永远修成恢复引导；开机自启快捷方式在启用时/已存在时同步。"""
    out = {"desktop": False, "startup": False}
    if not (os.path.isfile(TEMPLATE_DESKTOP) and os.path.isfile(TEMPLATE_STARTUP)):
        try:
            ensure_templates(RECOVERY_DIR)
        except Exception:
            pass
    if os.path.isfile(TEMPLATE_DESKTOP):
        out["desktop"] = _sync_one_shortcut(DESKTOP_LNK, TEMPLATE_DESKTOP)
    if os.path.isfile(TEMPLATE_STARTUP) and (os.path.isfile(STARTUP_LNK) or _autostart_effective()):
        out["startup"] = _sync_one_shortcut(STARTUP_LNK, TEMPLATE_STARTUP)
    return out


def copy_startup_shortcut() -> bool:
    """供 autostart.enable() 使用：优先直接复制恢复引导模板，代替临时 PowerShell 创建。"""
    if not os.path.isfile(TEMPLATE_STARTUP):
        try:
            ensure_templates(RECOVERY_DIR)
        except Exception:
            pass
    if not os.path.isfile(TEMPLATE_STARTUP):
        return False
    try:
        os.makedirs(STARTUP_DIR, exist_ok=True)
        return _atomic_write(STARTUP_LNK, open(TEMPLATE_STARTUP, "rb").read())
    except Exception:
        return False


# ============================================================ 备份 / 恢复
class _BackupLock:
    def __enter__(self):
        for _ in range(80):
            try:
                os.makedirs(paths.DATA_DIR, exist_ok=True)
                fd = os.open(BACKUP_LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, str(os.getpid()).encode("ascii"))
                os.close(fd)
                return self
            except FileExistsError:
                try:
                    if time.time() - os.path.getmtime(BACKUP_LOCK) > 60:
                        os.remove(BACKUP_LOCK)
                        continue
                except Exception:
                    pass
                time.sleep(0.05)
            except Exception:
                return self
        return self

    def __exit__(self, *a):
        try:
            os.remove(BACKUP_LOCK)
        except Exception:
            pass
        return False


def _copy_tree_files(root: str, rels: list[str], hashes: dict[str, str]):
    for rel in rels:
        want = hashes.get(rel)
        if not want:
            continue
        src = os.path.join(root, rel)
        dst = os.path.join(RECOVERY_DIR, rel)
        try:
            if os.path.isfile(dst) and _sha256(dst) == want:
                continue
        except Exception:
            pass
        try:
            _copy_atomic(src, dst)
        except Exception:
            pass
    try:
        os.makedirs(RECOVERY_DIR, exist_ok=True)
        open(os.path.join(RECOVERY_DIR, "RECOVERY_COPY"), "w", encoding="ascii").write("recovery copy\n")
    except Exception:
        pass


def _rebuild_backup_locked(root: str) -> dict | None:
    root = os.path.abspath(root)
    if is_recovery_copy(root):
        return None
    if not os.path.isdir(os.path.join(root, "app")):
        return None
    hashes = _manifest_files(root)
    if not hashes:
        return None
    rels = list(hashes.keys())
    _copy_tree_files(root, rels, hashes)
    old = _read_manifest() or {}
    pyw = _resolve_pythonw(root)
    try:
        if (not os.path.isfile(TEMPLATE_DESKTOP) or not os.path.isfile(TEMPLATE_STARTUP)
                or not old.get("pythonw") or os.path.normcase(old.get("pythonw") or "") != os.path.normcase(pyw)):
            ensure_templates(root)
    except Exception:
        pass
    man = {
        "version": _read_version(root),
        "primary_dir": root,
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "pythonw": pyw,
        "files": hashes,
    }
    _write_json(MANIFEST_FILE, man)
    return man


def ensure_backup(root: str | None = None, force: bool = False) -> bool:
    """确保 recovery 副本与主目录一致；只有变化时才重写（重写期间短暂释放锁）。"""
    root = os.path.abspath(root or paths.PROGRAM_DIR)
    if is_recovery_copy(root):
        return False
    if not os.path.isdir(os.path.join(root, "app")):
        return False
    try:
        hashes = _manifest_files(root)
    except Exception:
        return False
    if not hashes:
        return False
    old = _read_manifest()
    if (not force and old and _norm(old.get("primary_dir") or "") == _norm(root)
            and old.get("files") == hashes
            and all(os.path.isfile(os.path.join(RECOVERY_DIR, rel)) for rel in hashes)):
        return False
    with _BackupLock():
        _pause_locks()
        try:
            man = _rebuild_backup_locked(root)
            return bool(man)
        finally:
            _resume_locks()


def refresh_backup_locked(root: str):
    """调用方已持 unlock 标志（更新窗口内）：重建 recovery 副本，不再暂停锁。"""
    try:
        _rebuild_backup_locked(os.path.abspath(root))
    except Exception:
        pass


def _tree_bad(base: str, files: dict[str, str]) -> list[str]:
    bad = []
    for rel, want in files.items():
        p = os.path.join(base, rel.replace("/", os.sep))
        if not os.path.isfile(p) or _sha256(p) != want:
            bad.append(rel)
    return bad


def _clean_primary_extras(pdir: str, files: dict[str, str]) -> list[str]:
    """主目录 app/ 下不在清单里的多余文件（可能是病毒塞的）清掉；__pycache__/pyc 不动。"""
    removed = []
    app_dir = os.path.join(pdir, "app")
    keep = set(k.replace("/", os.sep) for k in files if k.startswith("app/"))
    try:
        for cur, dirs, fns in os.walk(app_dir):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for fn in fns:
                if fn.lower().endswith((".pyc", ".pyo")):
                    continue
                fp = os.path.join(cur, fn)
                rel = os.path.relpath(fp, pdir).replace("\\", "/")
                if rel.startswith("app/") and rel.replace("/", os.sep) not in keep and rel not in files:
                    try:
                        os.remove(fp)
                        removed.append(rel)
                    except Exception:
                        pass
    except Exception:
        pass
    return removed


def repair_all(pdir: str, files: dict[str, str]) -> dict:
    """在主目录与恢复副本之间逐文件取完好一侧补齐；需要持锁暂停（调用方/本函数处理）。"""
    report = {"restored_primary": [], "restored_recovery": [], "removed_extra": [], "errors": [], "ok": False}
    pdir = os.path.abspath(pdir)
    rec = os.path.abspath(RECOVERY_DIR)
    if _norm(pdir) == _norm(rec):
        return report
    _pause_locks()
    try:
        primary_changed = False
        for rel, want in files.items():
            r = rel.replace("/", os.sep)
            sp = os.path.join(pdir, r)
            sr = os.path.join(rec, r)
            pri_ok = os.path.isfile(sp) and _sha256(sp) == want
            rec_ok = os.path.isfile(sr) and _sha256(sr) == want
            if not pri_ok and rec_ok:
                try:
                    if not _copy_atomic(sr, sp):
                        raise OSError("复制失败")
                    report["restored_primary"].append(rel)
                    primary_changed = True
                except Exception as e:
                    report["errors"].append("%s: %s" % (rel, str(e)[:80]))
            elif not rec_ok and pri_ok:
                try:
                    if not _copy_atomic(sp, sr):
                        raise OSError("复制失败")
                    report["restored_recovery"].append(rel)
                except Exception as e:
                    report["errors"].append("recovery %s: %s" % (rel, str(e)[:80]))
        if primary_changed:
            report["removed_extra"] = _clean_primary_extras(pdir, files)
        report["ok"] = not report["errors"]
    finally:
        _resume_locks()
    return report


def restore_primary(pdir: str | None = None) -> dict:
    """用 recovery 副本把主目录缺失/损坏的文件补回来（供恢复引导调用）。"""
    man = _read_manifest()
    target = os.path.abspath(pdir or (man.get("primary_dir") if man else "") or "")
    empty = {"restored_primary": [], "removed_extra": [], "errors": [], "ok": False}
    if not man or not target or _norm(target) == _norm(RECOVERY_DIR):
        return empty
    return repair_all(target, man.get("files") or {})


# ============================================================ 定期体检（看门狗调用）
def health_tick(force: bool = False) -> dict:
    global _last_heal
    now = time.time()
    if not force and now - _last_heal < HEAL_INTERVAL:
        return {"ok": True, "skipped": True}
    _last_heal = now
    out = {"ok": True, "primary": "ok", "recovery": "ok", "shortcuts": {}, "repair": None}
    if _unlock_flag_active():
        return {"ok": True, "skipped": "update"}
    man = _read_manifest()
    try:
        if not man:
            # 没有恢复清单：从主目录尝试建一份
            root = paths.PROGRAM_DIR
            if not is_recovery_copy(root):
                ensure_backup(root)
            out["recovery"] = "rebuilt" if _read_manifest() else "missing"
            return out
        pdir = str(man.get("primary_dir") or "")
        files = man.get("files") or {}
        if not pdir:
            return out
        pri_bad = _tree_bad(pdir, files) if _norm(pdir) != _norm(RECOVERY_DIR) else []
        rec_bad = _tree_bad(RECOVERY_DIR, files)
        if pri_bad or rec_bad:
            rep = repair_all(pdir, files)
            out["repair"] = rep
            out["primary"] = "repaired" if rep.get("restored_primary") else ("bad" if pri_bad else "ok")
            out["recovery"] = "repaired" if rep.get("restored_recovery") else ("bad" if rec_bad else "ok")
            if rep.get("errors"):
                out["ok"] = False
        out["shortcuts"] = ensure_shortcuts()
    except Exception as e:
        out["ok"] = False
        out["error"] = repr(e)
    return out


# ============================================================ ACL 收紧（仅管理员）
def _run_icacls(args: list[str]):
    try:
        return subprocess.run([paths.system_exe("icacls.exe")] + args, capture_output=True,
                              creationflags=CREATE_NO_WINDOW, timeout=30)
    except Exception:
        return None


def _is_admin() -> bool:
    try:
        import winapi
        return bool(winapi.is_admin())
    except Exception:
        return False


def _harden_tree_acl(d: str) -> bool:
    """目录整树收紧：SYSTEM/Administrators 完全控制，普通用户只读执行，属主 Administrators。"""
    d = os.path.abspath(d or "")
    if not d or not os.path.isdir(d):
        return False
    try:
        # 当前用户 SID（继承来的「用户完全控制」在 /inheritance:d 后会变成显式 ACE，必须去掉）
        user_sid = ""
        user_name = ""
        try:
            w = subprocess.run([paths.system_exe("whoami.exe"), "/user", "/fo", "csv", "/nh"], capture_output=True,
                               creationflags=CREATE_NO_WINDOW, timeout=10)
            s = w.stdout.decode("mbcs", "replace")
            m = re.search(r"S-1-5-21-\d+-\d+-\d+-\d+", s)
            if m:
                user_sid = "*" + m.group(0)
        except Exception:
            pass
        try:
            ud = os.environ.get("USERDOMAIN") or ""
            un = os.environ.get("USERNAME") or ""
            if ud and un:
                user_name = ud + "\\" + un
        except Exception:
            pass
        r = _run_icacls([d, "/inheritance:d"])
        if r is None:
            return False
        remove_ids = ["*S-1-5-11", "*S-1-5-32-545", "*S-1-1-0", "*S-1-3-0"]
        if user_sid:
            remove_ids.append(user_sid)
        _run_icacls([d, "/remove:g"] + remove_ids)
        if user_name:
            _run_icacls([d, "/remove:g", user_name])
        # ⚠️ (OI)(CI) 继承参数只能加在目录本身上；带 /T 直接应用到文件会失败/丢权限（实测）。
        for exp in ("*S-1-5-11:(OI)(CI)(RX)", "*S-1-5-32-545:(OI)(CI)(RX)",
                    "*S-1-5-32-544:(OI)(CI)(F)", "*S-1-5-18:(OI)(CI)(F)"):
            _run_icacls([d, "/grant:r", exp])
        # 子项全部重置为只继承本目录的干净 ACL（去掉继承来的个人完全控制等）
        _run_icacls([os.path.join(d, "*"), "/reset", "/T", "/C", "/Q"])
        _run_icacls([d, "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"])
        return True
    except Exception:
        return False


def harden_install_acl(program_dir: str) -> bool:
    """安装目录：管理员/SYSTEM 完全控制，普通用户只读执行；去掉继承来的可写权限。"""
    if not _is_admin():
        return False
    d = os.path.abspath(program_dir or "")
    if not os.path.isdir(d) or not os.path.isdir(os.path.join(d, "app")):
        return False
    if _norm(d) == _norm(RECOVERY_DIR):
        return False
    return _harden_tree_acl(d)


def harden_recovery_acl() -> bool:
    """恢复副本目录（含计划任务执行的 heal_task.py）：只允许管理员/SYSTEM 写。

    红队 F2：此前 recovery 继承数据目录的「当前用户完全控制」，锁只靠进程句柄维持；
    进程被杀后普通用户可改写 heal_task.py，被最高权限计划任务执行 => 本地提权。
    """
    if not _is_admin():
        return False
    return _harden_tree_acl(RECOVERY_DIR)


def harden_secure_state_dir() -> bool:
    """ProgramData 下的关键状态目录：管理员/SYSTEM 完全控制，普通用户只读。"""
    if not _is_admin():
        return False
    try:
        os.makedirs(paths.SECURE_DIR, exist_ok=True)
    except Exception:
        return False
    return _harden_tree_acl(paths.SECURE_DIR)


# ============================================================ 更新窗口协作
def begin_update_window():
    _write_unlock_flag()
    release_own_locks()
    time.sleep(0.35)


def end_update_window():
    _remove_unlock_flag()


# ============================================================ 启动自愈 + 恢复引导
def startup_selfheal(program_dir: str | None = None) -> dict:
    out = {}
    pdir = os.path.abspath(program_dir or paths.PROGRAM_DIR)
    try:
        out["acl"] = harden_install_acl(pdir)
    except Exception:
        out["acl"] = False
    if is_recovery_copy(pdir):
        try:
            prim = primary_dir()
            if prim:
                out["restore"] = restore_primary(prim)
            out["shortcuts"] = ensure_shortcuts()
        except Exception as e:
            out["error"] = repr(e)
    else:
        try:
            out["backup"] = ensure_backup(pdir)
            out["shortcuts"] = ensure_shortcuts()
        except Exception as e:
            out["error"] = repr(e)
    # 红队加固：恢复副本与 ProgramData 关键状态目录只允许管理员/SYSTEM 写
    try:
        out["recovery_acl"] = harden_recovery_acl()
        out["secure_acl"] = harden_secure_state_dir()
    except Exception:
        pass
    try:
        start_lock_keeper()
    except Exception:
        pass
    return out


def _spawn_detached(launcher_path: str, cwd: str) -> bool:
    pyw = _resolve_pythonw(os.path.dirname(launcher_path))
    if not pyw or not os.path.isfile(pyw):
        pyw = sys.executable
    if not pyw or not os.path.isfile(pyw):
        return False
    try:
        subprocess.Popen([pyw, launcher_path], cwd=cwd, env=paths.safe_python_env(),
                         creationflags=CREATE_NO_WINDOW,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


def bootstrap_launcher(base: str) -> bool:
    """launcher.pyw 启动时调用。返回 True = 已转交给主目录 launcher，本进程退出。"""
    base = os.path.abspath(base or "")
    if is_recovery_copy(base):
        man = _read_manifest()
        pdir = str(man.get("primary_dir") or "") if man else ""
        if pdir:
            try:
                rep = restore_primary(pdir)
            except Exception:
                rep = {"ok": False}
            try:
                ensure_shortcuts()
            except Exception:
                pass
            target = os.path.join(pdir, "launcher.pyw")
            if os.path.isfile(target) and os.path.isfile(os.path.join(pdir, "app", "main.py")):
                if _spawn_detached(target, pdir):
                    return True
        # 恢复失败（无权限等）：直接以恢复副本作为运行目录继续
        try:
            ensure_shortcuts()
            start_lock_keeper()
        except Exception:
            pass
        return False
    # 从主目录直接启动：刷新 recovery 副本 + 修复快捷方式
    try:
        ensure_backup(base)
        ensure_shortcuts()
        start_lock_keeper()
    except Exception:
        pass
    return False
