# -*- coding: utf-8 -*-
"""勒索防护增强（借力 Windows + 备份回滚 + 紧急挂起）。

边界（与界面说明一致）：
- 不安装任何内核驱动；不做写入前拦截 / 卡巴斯基式毫秒级回滚。
- 「受控文件夹访问」是 Windows Defender 自带功能，本模块只读取状态并调用系统开关（需管理员）。
- 「保险箱」是备份点回滚：把用户指定目录按时间点增量备份（未变化文件用硬链接省空间），
  恢复时把某个快照复制到新文件夹；它不是实时回滚，最后一次备份之后的改动找不回。
- 「紧急挂起」用 NtSuspendProcess 冻结进程（可恢复），不杀进程、不恢复已写入文件。
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import stat
import threading
import time

import psutil

import paths
import winapi

CONFIG_FILE = paths.secure_state_file("guard_config.json")
DEFAULT_VAULT = os.path.join(paths.DATA_DIR, "vault")
_CFG_LOCK = threading.Lock()
_JOB_LOCK = threading.Lock()
_JOB: dict | None = None
_CFA_CACHE = {"ts": 0.0, "data": None}
_CFA_LOCK = threading.Lock()
_SCHED_STARTED = False


# ============================================================ 配置
def _load_cfg() -> dict:
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            return d
    except Exception:
        pass
    return {}


def _save_cfg(c: dict):
    try:
        os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
        tmp = CONFIG_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(c, f, ensure_ascii=False, indent=1)
        os.replace(tmp, CONFIG_FILE)
    except Exception:
        pass


def get_config() -> dict:
    with _CFG_LOCK:
        c = _load_cfg()
    return {
        "source": str(c.get("source") or ""),
        "vault": str(c.get("vault") or ""),
        "default_vault": DEFAULT_VAULT,
        "auto_enabled": bool(c.get("auto_enabled")),
        "auto_hours": int(c.get("auto_hours") or 6),
        "last_auto": float(c.get("last_auto") or 0.0),
    }


def set_config(patch: dict) -> dict:
    with _CFG_LOCK:
        c = _load_cfg()
        if "source" in patch:
            sv = str(patch.get("source") or "").strip().strip('"')
            sp = os.path.abspath(os.path.expandvars(os.path.expanduser(sv))) if sv else ""
            c["source"] = sp if (sp and _user_space(sp)) else ""
        if "vault" in patch:
            v = str(patch.get("vault") or "").strip().strip('"')
            vp = os.path.abspath(os.path.expandvars(os.path.expanduser(v))) if v else ""
            c["vault"] = vp if (vp and _user_space(vp)) else ""
        if "auto_enabled" in patch:
            c["auto_enabled"] = bool(patch.get("auto_enabled"))
        if "auto_hours" in patch:
            try:
                c["auto_hours"] = max(1, min(168, int(patch.get("auto_hours") or 6)))
            except Exception:
                c["auto_hours"] = 6
        _save_cfg(c)
    return get_config()


# ============================================================ PowerShell 小工具
def _ps_json(script: str, timeout: int = 45) -> dict | None:
    prefix = "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Continue';\n"
    try:
        out = winapi.run_ps(prefix + script, timeout=timeout) or ""
    except Exception:
        return None
    for line in reversed(out.splitlines()):
        s = line.strip()
        if s.startswith("##RES "):
            try:
                d = json.loads(s[6:])
                if isinstance(d, dict):
                    return d
            except Exception:
                pass
    return None


_CFA_STATUS_SCRIPT = r"""
$o = [ordered]@{ ok=$false; value=-1; folders=@(); allowed=@(); error='' }
try {
  $mp = Get-MpPreference -ErrorAction Stop
  $o.ok = $true
  $v = $mp.EnableControlledFolderAccess
  if ($null -ne $v) { $o.value = [int]$v }
  $o.folders = @($mp.ControlledFolderAccessProtectedFolders | Where-Object { $_ } | ForEach-Object { [string]$_ })
  $o.allowed = @($mp.ControlledFolderAccessAllowedApplications | Where-Object { $_ } | ForEach-Object { [string]$_ })
} catch { $o.error = [string]$_.Exception.Message }
Write-Output ('##RES ' + ($o | ConvertTo-Json -Depth 4 -Compress))
"""


def _cfa_map(d: dict) -> dict:
    value = d.get("value", -1)
    state = {0: "disabled", 1: "enabled", 2: "audit"}.get(value, "unknown")
    zh = {"disabled": "未开启", "enabled": "已开启（阻止未知程序修改受保护文件夹）",
          "audit": "仅审核（只记录，不阻止）", "unknown": "未知/不支持"}.get(state, "未知")
    return {
        "ok": bool(d.get("ok")),
        "value": value, "state": state, "state_zh": zh,
        "folders": d.get("folders") or [], "allowed_count": len(d.get("allowed") or []),
        "error": str(d.get("error") or ""),
        "admin": bool(winapi.is_admin()),
    }


def cfa_status(force: bool = False) -> dict:
    """读取 Windows 受控文件夹访问状态（15 秒缓存）。"""
    with _CFA_LOCK:
        if not force and _CFA_CACHE["data"] is not None and time.time() - _CFA_CACHE["ts"] < 15:
            return dict(_CFA_CACHE["data"])
    d = _ps_json(_CFA_STATUS_SCRIPT, timeout=40)
    if d is None:
        res = {"ok": False, "value": -1, "state": "unknown", "state_zh": "查询失败",
               "folders": [], "allowed_count": 0, "error": "PowerShell 查询无输出或超时",
               "admin": bool(winapi.is_admin())}
    else:
        res = _cfa_map(d)
    with _CFA_LOCK:
        _CFA_CACHE["ts"] = time.time()
        _CFA_CACHE["data"] = dict(res)
    return res


def cfa_set(mode: str) -> dict:
    """开启/关闭控制文件夹访问。mode: enabled | audit | disabled（需要管理员权限）。"""
    mode = str(mode or "").strip().lower()
    ps_val = {"enabled": "Enabled", "audit": "Audit", "disabled": "Disabled"}.get(mode)
    if not ps_val:
        return {"ok": False, "msg": "参数错误（mode 只能是 enabled / audit / disabled）"}
    if not winapi.is_admin():
        return {"ok": False, "msg": "需要管理员权限：当前监视器以普通权限运行，无法修改 Defender 设置"}
    script = r"""
$o = [ordered]@{ ok=$false; error='' }
try {
  Set-MpPreference -EnableControlledFolderAccess '%s' -ErrorAction Stop
  $o.ok = $true
} catch { $o.error = [string]$_.Exception.Message }
Write-Output ('##RES ' + ($o | ConvertTo-Json -Compress))
""" % ps_val
    r = _ps_json(script, timeout=40)
    if r is None:
        return {"ok": False, "msg": "设置失败：PowerShell 无输出或超时"}
    if not r.get("ok"):
        err = str(r.get("error") or "未知错误")[:200]
        return {"ok": False, "msg": "设置失败：" + err + "。若被“篡改防护”拦截，请到 Windows 安全中心 → 病毒和威胁防护 → 勒索软件防护 → 管理勒索软件防护 里手动开启受控文件夹访问。", "error": err}
    st = cfa_status(force=True)
    zh = {"enabled": "已开启", "audit": "仅审核", "disabled": "已关闭"}.get(mode, mode)
    return {"ok": True, "msg": "受控文件夹访问已%s" % zh, "status": st}


# ============================================================ 保险箱（备份点回滚）
MANIFEST_NAME = "guard_manifest.json"


def _atomic_write_json(path: str, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def _read_manifest(vault: str) -> dict:
    p = os.path.join(vault, MANIFEST_NAME)
    try:
        with open(p, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("snapshots"), list):
            return d
    except Exception:
        pass
    return {"version": 1, "snapshots": []}


def _write_manifest(vault: str, m: dict):
    _atomic_write_json(os.path.join(vault, MANIFEST_NAME), m)


def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(p))


def _is_inside(child: str, parent: str) -> bool:
    c, p = _norm(child), _norm(parent)
    return c == p or c.startswith(p.rstrip("\\/") + os.sep)


def list_snapshots(vault: str = "") -> list[dict]:
    cfg = get_config()
    vault = (vault or cfg.get("vault") or "").strip() or DEFAULT_VAULT
    vault = os.path.abspath(os.path.expandvars(os.path.expanduser(vault.strip('"'))))
    m = _read_manifest(vault)
    out = []
    for s in m.get("snapshots") or []:
        if not isinstance(s, dict):
            continue
        out.append({
            "id": str(s.get("id") or ""),
            "time": float(s.get("time") or 0),
            "time_zh": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(s.get("time") or 0))),
            "source": str(s.get("source") or ""),
            "files": int(s.get("files") or 0),
            "failed": int(s.get("failed") or 0),
            "linked": int(s.get("linked") or 0),
            "bytes_total": int(s.get("bytes_total") or 0),
            "bytes_copied": int(s.get("bytes_copied") or 0),
            "reason": str(s.get("reason") or "manual"),
        })
    out.sort(key=lambda x: x["time"], reverse=True)
    return out


def _hide_dir(path: str):
    try:
        ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x2)  # FILE_ATTRIBUTE_HIDDEN
    except Exception:
        pass


def _set_readonly(path: str):
    try:
        os.chmod(path, stat.S_IREAD)
    except Exception:
        pass


def _make_writable_tree(path: str):
    for root, dirs, files in os.walk(path):
        for fn in files:
            try:
                os.chmod(os.path.join(root, fn), stat.S_IWRITE | stat.S_IREAD)
            except Exception:
                pass
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except Exception:
        pass


def _job_public(job: dict | None) -> dict:
    if not job:
        return {"ok": True, "running": False, "phase": "idle"}
    return {"ok": True, **{k: v for k, v in job.items() if k != "cancel" and not k.startswith("_")}}


def job_status() -> dict:
    with _JOB_LOCK:
        return _job_public(_JOB)


def _job_set(job: dict, **kw):
    with _JOB_LOCK:
        job.update(kw)


def _job_busy() -> bool:
    with _JOB_LOCK:
        return bool(_JOB and _JOB.get("running"))


def cancel_job() -> dict:
    with _JOB_LOCK:
        if not _JOB or not _JOB.get("running"):
            return {"ok": False, "msg": "当前没有正在运行的备份/恢复任务"}
        _JOB["cancel"] = True
        return {"ok": True, "msg": "已请求取消，当前文件完成后停止"}


def _clean_partial(path: str):
    try:
        if os.path.isdir(path):
            _make_writable_tree(path)
            shutil.rmtree(path, ignore_errors=True)
    except Exception:
        pass


def _protected_roots() -> list[str]:
    """红队 R15：管理员服务执行备份/恢复时绝对不允许触碰的目录（系统/程序/安全状态）。"""
    out = []
    for v in (os.environ.get("SystemRoot") or r"C:\Windows",
              os.environ.get("ProgramFiles") or r"C:\Program Files",
              os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)",
              os.environ.get("ProgramData") or r"C:\ProgramData",
              paths.PROGRAM_DIR, paths.SECURE_DIR):
        if v:
            out.append(os.path.abspath(v))
    return out


def _user_space(p: str) -> bool:
    """只允许用户目录 / 临时目录下的路径（不含任何系统、程序或安全状态目录）。

    红队 R37：按 realpath 校验并拒绝路径中经过目录联接/符号链接——否则 TEMP 下的 junction
    指向 System32\\config 即可让管理员服务备份普通用户无权访问的文件。
    """
    try:
        raw = os.path.abspath(str(p or ""))
        ap = os.path.realpath(raw)
        if os.path.normcase(ap) != os.path.normcase(raw):
            return False
        for prot in _protected_roots():
            if _is_inside(ap, prot):
                return False
        for root in (os.environ.get("USERPROFILE") or os.path.expanduser("~"),
                     os.environ.get("TEMP") or "", os.environ.get("TMP") or ""):
            if root and _is_inside(ap, root):
                return True
        return False
    except Exception:
        return False


_SNAP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def start_backup(source: str, vault: str = "", reason: str = "manual") -> dict:
    global _JOB
    source = os.path.abspath(os.path.expandvars(os.path.expanduser(str(source or "").strip().strip('"'))))
    # 红队 R52：先做路径白名单校验再访问文件系统，避免先 isdir(UNC) 触发管理员 SMB 访问。
    if not _user_space(source):
        return {"ok": False, "msg": "拒绝：只允许备份用户目录或临时目录下的文件夹（不能是系统/程序/ProgramData/本工具安全目录，也不允许 UNC/联接路径）"}
    if not os.path.isdir(source):
        return {"ok": False, "msg": "要备份的文件夹不存在：" + source}
    v = str(vault or "").strip().strip('"')
    vault = os.path.abspath(os.path.expandvars(os.path.expanduser(v))) if v else DEFAULT_VAULT
    if not _user_space(vault):
        return {"ok": False, "msg": "拒绝：保险箱位置只允许用户目录或临时目录（不能指向系统/程序/ProgramData 目录）"}
    if _is_inside(vault, source):
        return {"ok": False, "msg": "保险箱不能放在被备份的文件夹里面（否则勒索会一起加密），请换一个位置（建议移动硬盘或网盘同步目录）"}
    with _JOB_LOCK:
        if _JOB and _JOB.get("running"):
            return {"ok": False, "msg": "已有一个备份/恢复任务正在进行，请等它结束或先取消"}
        _JOB = {
            "id": str(int(time.time() * 1000)), "kind": "backup",
            "running": True, "phase": "scan", "total": 0, "done": 0,
            "current": "", "message": "正在扫描要备份的文件…", "error": "",
            "source": source, "vault": vault, "dest": "",
            "snapshot_id": "", "reason": reason,
            "started_at": time.time(), "finished_at": 0.0, "cancel": False,
            "result": {},
        }
        job = _JOB
    t = threading.Thread(target=_run_backup, args=(job,), name="guard-backup", daemon=True)
    t.start()
    # 记忆配置里的源/保险箱（便于自动备份 UI 回显）
    try:
        set_config({"source": source, "vault": vault})
    except Exception:
        pass
    return {"ok": True, "msg": "已开始备份", "job_id": job["id"], "vault": vault}


def _run_backup(job: dict):
    src, vault = job["source"], job["vault"]
    snap_id = time.strftime("%Y%m%d-%H%M%S")
    snap_dir = os.path.join(vault, "snapshots", snap_id)
    try:
        files = []
        for root, dirs, fns in os.walk(src, onerror=lambda e: None):
            if job.get("cancel"):
                _job_set(job, running=False, phase="cancelled", message="备份已取消", finished_at=time.time())
                return
            dirs[:] = [d for d in dirs if d.lower() not in ("$recycle.bin", "system volume information")
                       and not _is_inside(os.path.join(root, d), vault)]
            for fn in sorted(fns):
                fp = os.path.join(root, fn)
                try:
                    st = os.stat(fp)
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    files.append((os.path.relpath(fp, src), fp, st.st_size, st.st_mtime_ns, st.st_mtime))
                except Exception:
                    continue
                if len(files) % 50 == 0:
                    _job_set(job, current=os.path.relpath(fp, src))
        _job_set(job, phase="copy", total=len(files), message="正在写入快照…")

        os.makedirs(vault, exist_ok=True)
        _hide_dir(vault)
        os.makedirs(os.path.join(vault, "snapshots"), exist_ok=True)
        n = 2
        base_id = snap_id
        while os.path.exists(snap_dir):
            snap_id = "%s-%d" % (base_id, n)
            snap_dir = os.path.join(vault, "snapshots", snap_id)
            n += 1
        _job_set(job, snapshot_id=snap_id)

        man = _read_manifest(vault)
        prev = None
        for s in sorted(man.get("snapshots") or [], key=lambda x: float(x.get("time") or 0), reverse=True):
            if isinstance(s, dict) and _norm(str(s.get("source") or "")) == _norm(src):
                prev = s
                break
        prev_dir = os.path.join(vault, "snapshots", str(prev.get("id") or "")) if prev else ""
        prev_map = {}
        if prev and os.path.isdir(prev_dir):
            for root, dirs, fns in os.walk(prev_dir):
                for fn in fns:
                    fp = os.path.join(root, fn)
                    try:
                        st = os.stat(fp)
                        prev_map[os.path.relpath(fp, prev_dir)] = (st.st_size, st.st_mtime_ns)
                    except Exception:
                        pass

        os.makedirs(snap_dir, exist_ok=True)
        ok_files = failed = linked = copied_files = 0
        bytes_total = bytes_copied = 0
        errors = []
        for idx, (rel, fp, size, mtime_ns, mtime) in enumerate(files, 1):
            if job.get("cancel"):
                _clean_partial(snap_dir)
                _job_set(job, running=False, phase="cancelled",
                         message="备份已取消（未完成的快照已清理）", finished_at=time.time())
                return
            _job_set(job, current=rel, done=idx - 1)
            dst = os.path.join(snap_dir, rel)
            bytes_total += size
            try:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                used_link = False
                if rel in prev_map and prev_map[rel] == (size, mtime_ns):
                    p_src = os.path.join(prev_dir, rel)
                    if os.path.isfile(p_src):
                        try:
                            os.link(p_src, dst)
                            used_link = True
                        except Exception:
                            used_link = False
                if not used_link:
                    shutil.copyfile(fp, dst)
                    try:
                        os.utime(dst, ns=(mtime_ns, mtime_ns))
                    except Exception:
                        pass
                    bytes_copied += size
                    copied_files += 1
                else:
                    linked += 1
                _set_readonly(dst)
                ok_files += 1
            except Exception as e:
                failed += 1
                if len(errors) < 20:
                    errors.append({"file": rel, "error": str(e)[:120]})
        now = time.time()
        entry = {
            "id": snap_id, "time": now, "source": src, "reason": job.get("reason") or "manual",
            "files": ok_files, "failed": failed, "linked": linked,
            "bytes_total": bytes_total, "bytes_copied": bytes_copied, "errors": errors,
        }
        man = _read_manifest(vault)
        man.setdefault("snapshots", []).append(entry)
        _write_manifest(vault, man)
        msg = "备份完成：%d 个文件（新增/改动拷贝 %d 个，硬链接复用 %d 个，失败 %d 个）" % (
            ok_files, copied_files, linked, failed)
        _job_set(job, running=False, phase="done", done=len(files), current="",
                 message=msg, finished_at=time.time(),
                 dest=snap_dir, result={"snapshot": entry, "vault": vault, "snapshot_dir": snap_dir})
    except Exception as e:
        _clean_partial(snap_dir)
        _job_set(job, running=False, phase="error", error="%s: %s" % (type(e).__name__, str(e)[:160]),
                 message="备份任务异常终止", finished_at=time.time())


def start_restore(vault: str, snapshot_id: str, dest: str = "") -> dict:
    global _JOB
    v = str(vault or "").strip().strip('"')
    vault = os.path.abspath(os.path.expandvars(os.path.expanduser(v))) if v else DEFAULT_VAULT
    if not _user_space(vault):
        return {"ok": False, "msg": "拒绝：保险箱位置只允许用户目录或临时目录"}
    sid = str(snapshot_id or "")
    if not _SNAP_ID_RE.match(sid):
        return {"ok": False, "msg": "快照 ID 不合法"}
    man = _read_manifest(vault)
    snap = next((s for s in (man.get("snapshots") or []) if isinstance(s, dict) and str(s.get("id")) == sid), None)
    if not snap:
        return {"ok": False, "msg": "找不到这个快照：" + sid}
    snap_dir = os.path.join(vault, "snapshots", sid)
    if not os.path.isdir(snap_dir) or not _is_inside(snap_dir, vault):
        return {"ok": False, "msg": "快照目录不存在（可能被删除）：" + snap_dir}
    source = str(snap.get("source") or "")
    d = str(dest or "").strip().strip('"')
    if d:
        dest_path = os.path.abspath(os.path.expandvars(os.path.expanduser(d)))
        if not _user_space(dest_path):
            return {"ok": False, "msg": "拒绝：恢复目标只允许用户目录或临时目录（不能写入系统/程序/ProgramData/本工具安全目录）"}
    else:
        src_clean = source.rstrip("\\/")
        # 盘符根目录（如 D:\）没有父路径，不能拼成 "D:_restored_…"，改用保险箱下的 restored 目录
        if src_clean and os.path.dirname(src_clean):
            base = src_clean + "_restored_" + time.strftime("%Y%m%d-%H%M%S")
        else:
            base = os.path.join(vault, "restored_" + time.strftime("%Y%m%d-%H%M%S"))
        dest_path = base
        n = 2
        while os.path.exists(dest_path):
            dest_path = "%s_%d" % (base, n)
            n += 1
    if source and _norm(dest_path) == _norm(source):
        return {"ok": False, "msg": "不能直接覆盖原文件夹（会破坏证据且不可逆）；请恢复到一个新文件夹"}
    if _is_inside(dest_path, snap_dir) or _is_inside(snap_dir, dest_path):
        return {"ok": False, "msg": "恢复目标位置不合法"}
    if os.path.exists(dest_path):
        if not os.path.isdir(dest_path) or os.listdir(dest_path):
            return {"ok": False, "msg": "目标文件夹已存在且不为空（不会覆盖现有文件），请换一个新目录：" + dest_path}
    with _JOB_LOCK:
        if _JOB and _JOB.get("running"):
            return {"ok": False, "msg": "已有一个备份/恢复任务正在进行，请等它结束或先取消"}
        _JOB = {
            "id": str(int(time.time() * 1000)), "kind": "restore",
            "running": True, "phase": "scan", "total": 0, "done": 0,
            "current": "", "message": "正在扫描快照…", "error": "",
            "source": source, "vault": vault, "dest": dest_path, "snapshot_id": str(snapshot_id),
            "started_at": time.time(), "finished_at": 0.0, "cancel": False, "result": {},
        }
        job = _JOB
    t = threading.Thread(target=_run_restore, args=(job, snap_dir), name="guard-restore", daemon=True)
    t.start()
    return {"ok": True, "msg": "已开始恢复快照", "job_id": job["id"], "dest": dest_path}


def _run_restore(job: dict, snap_dir: str):
    dest = job["dest"]
    try:
        files = []
        for root, dirs, fns in os.walk(snap_dir):
            for fn in sorted(fns):
                fp = os.path.join(root, fn)
                if os.path.isfile(fp):
                    files.append((os.path.relpath(fp, snap_dir), fp))
            if job.get("cancel"):
                _job_set(job, running=False, phase="cancelled", message="恢复已取消（目标目录可能是半成品）", finished_at=time.time())
                return
        _job_set(job, phase="copy", total=len(files), message="正在恢复文件…")
        os.makedirs(dest, exist_ok=True)
        done = failed = 0
        processed = 0
        errors = []
        for rel, fp in files:
            if job.get("cancel"):
                _job_set(job, running=False, phase="cancelled", message="恢复已取消（目标目录可能是半成品）", finished_at=time.time())
                return
            _job_set(job, current=rel)
            dst = os.path.join(dest, rel)
            try:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copyfile(fp, dst)
                try:
                    st = os.stat(fp)
                    os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
                except Exception:
                    pass
                done += 1
            except Exception as e:
                failed += 1
                if len(errors) < 20:
                    errors.append({"file": rel, "error": str(e)[:120]})
            processed += 1
            _job_set(job, done=processed)
        msg = "恢复完成：已把快照 %s 恢复到新文件夹（%d 个文件，失败 %d 个）" % (
            job.get("snapshot_id"), done, failed)
        _job_set(job, running=False, phase="done", current="", message=msg, finished_at=time.time(),
                 result={"dest": dest, "files": done, "failed": failed, "errors": errors,
                         "snapshot_id": job.get("snapshot_id"), "source": job.get("source")})
    except Exception as e:
        _job_set(job, running=False, phase="error", error="%s: %s" % (type(e).__name__, str(e)[:160]),
                 message="恢复任务异常终止", finished_at=time.time())


# ============================================================ 紧急挂起 / 恢复运行
PROCESS_SUSPEND_RESUME = 0x0800
# 这些进程被冻结会直接影响系统/网络/杀软运行，无论什么情况都拒绝挂起
_PROTECTED_NAMES = frozenset({
    "system", "registry", "memcompression", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe", "dwm.exe",
    "explorer.exe", "sihost.exe", "taskhostw.exe", "fontdrvhost.exe", "spoolsv.exe",
    "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe", "securityhealthsystray.exe",
    "mssense.exe", "senseir.exe", "sensecncproxy.exe", "audiodg.exe",
})


def _proc_name(pid: int) -> str:
    try:
        return (psutil.Process(pid).name() or "").strip().lower()
    except Exception:
        return ""


def _nt_suspend_resume(pid, resume: bool = False):
    try:
        pid = int(pid)
    except Exception:
        return False, "无效 PID"
    if pid <= 4:
        return False, "拒绝：系统进程"
    if pid == os.getpid():
        return False, "拒绝：本进程"
    if not resume:
        nm = _proc_name(pid)
        if not nm:
            return False, "拒绝：读不到进程名（可能是系统进程或已退出），为安全起见不挂起"
        if nm in _PROTECTED_NAMES:
            return False, "拒绝：%s 是系统关键进程，不允许挂起" % nm
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    h = k32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
    if not h:
        return False, "打开进程失败（权限不足或进程已退出，错误码 %d）" % ctypes.GetLastError()
    try:
        nt = ctypes.windll.ntdll
        fn = nt.NtResumeProcess if resume else nt.NtSuspendProcess
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = ctypes.c_long
        st = fn(h)
        if st != 0:
            return False, ("恢复" if resume else "挂起") + "失败（NTSTATUS 0x%08X）" % (st & 0xFFFFFFFF)
        return True, ("已恢复运行" if resume else "已挂起（冻结）")
    except Exception as e:
        return False, "调用失败：" + str(e)[:80]
    finally:
        try:
            k32.CloseHandle(ctypes.c_void_p(h))
        except Exception:
            pass


def suspend_pid(pid) -> tuple[bool, str]:
    return _nt_suspend_resume(pid, resume=False)


def resume_pid(pid) -> tuple[bool, str]:
    return _nt_suspend_resume(pid, resume=True)


# ============================================================ 自动备份调度
def _auto_tick() -> bool:
    """到点就触发一次自动备份；配置里保险箱留空时用默认保险箱。返回是否已启动。"""
    cfg = get_config()
    if not (cfg.get("auto_enabled") and cfg.get("source")):
        return False
    vault = cfg.get("vault") or cfg.get("default_vault") or DEFAULT_VAULT
    hours = max(1, min(168, int(cfg.get("auto_hours") or 6)))
    last = float(cfg.get("last_auto") or 0.0)
    if time.time() - last < hours * 3600 or _job_busy() or not os.path.isdir(cfg["source"]):
        return False
    r = start_backup(cfg["source"], vault, reason="auto")
    if r.get("ok"):
        with _CFG_LOCK:
            c = _load_cfg()
            c["last_auto"] = time.time()
            _save_cfg(c)
        return True
    return False


def start_auto_scheduler():
    """后台线程：按 guard_config 的 auto_enabled / auto_hours 定时备份（每 30 秒检查一次）。"""
    global _SCHED_STARTED
    if _SCHED_STARTED:
        return
    _SCHED_STARTED = True

    def _loop():
        while True:
            try:
                _auto_tick()
            except Exception:
                pass
            time.sleep(30)

    threading.Thread(target=_loop, name="guard-auto-backup", daemon=True).start()
