# -*- coding: utf-8 -*-
"""超级敏感模式 · 恶意进程确认弹窗 + 确认窗口期自保护（2026-12-18）

## 什么时候弹窗

同时满足以下条件，检出「严重（critical）」级进程时弹出置顶确认窗（10 秒倒计时）：
  · 超级敏感模式开启（settings.sensitive）；
  · 开机自启开启且启动项实际存在（settings.effective().autostart 且 autostart.enabled()）。

## 弹窗怎么工作

  · 服务端写入 selfdefense_pending.json，拉起 app/kill_prompt.py（独立进程 + 原生 Win32 置顶窗）；
  · 10 秒内点「强制关闭进程」→ 弹窗带会话令牌请求 /api/selfdefense/decision → 服务端核对
    PID + 创建时间（防 PID 复用）后结束该进程及其子进程；
  · 点「取消」/点关闭/超时 10 秒 → 只记录决定，不结束任何进程；
    同一进程实例（pid + 创建时间）不会重复弹窗。
  · 确认窗口期内，若本工具进程被其他进程强制结束：
      - 看门狗（watchdog.py）发现主进程消失 → 立即原子认领反制 → 强制结束本次确认的恶意进程
        （及其子进程、确认时记下的子进程、同期同目录严重嫌疑进程）→ 重新拉起监视器；
      - 弹窗助手（以 python.exe 运行，不随 pythonw 一起被按镜像名结束）发现主进程消失 →
        同样反制并确保看门狗在跑；
      - 看门狗/弹窗被别人结束 → 服务端自保护巡检线程反制并补拉；
      - 反制事件落盘 selfdefense_events/，新监视器启动后写入时间线告警。
  · 主进程正常退出（停止脚本 / 更新重启）会清掉 pending，不会触发反制。

## 诚实边界（用户态）

  · Windows 不提供“哪个进程调用了 TerminateProcess”的可靠记录（需要内核回调/驱动）。
    所以反制对象锁定为：本次弹窗确认的恶意进程 + 它的子进程 + 同期同目录严重嫌疑进程；
    不会去猜一个无关进程，也不会碰系统关键进程 / 任务管理器 / Process Explorer。
  · 如果被攻击者同时按镜像名结束全部 pythonw 进程，本模块靠独立的弹窗助手（python.exe）尽力自愈；
    若连 python.exe 助手也一并结束，则仍需要系统服务/内核驱动级保护才能做到绝对防杀。
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import uuid

import psutil

import autostart
import paths
import settings

PROMPT_SECONDS = 10.0
KILL_GRACE = 15.0          # 确认窗口结束后仍允许处理的宽限（弹窗关闭/网络延迟）
# 红队 R33：自保护“待确认恶意进程/反制事件”属于管理员服务可信状态，迁入安全状态目录，
# 防止普通权限伪造 selfdefense_pending.json 借 /api/selfdefense/decision 让管理员结束任意进程
PENDING_FILE = paths.secure_state_file("selfdefense_pending.json")
EVENTS_DIR = paths.secure_state_subdir("selfdefense_events")
CLAIMS_DIR = paths.secure_state_subdir("selfdefense_claims")
DONE_FILE = paths.secure_state_file("selfdefense_done.json")
PROMPT_LOG = paths.secure_state_file("selfdefense_prompt.log")
WATCHDOG_PID_FILE = os.path.join(paths.DATA_DIR, "watchdog.pid")

# 系统关键进程 / 用户主动管理进程：绝不作为弹窗目标或反制对象
PROTECTED_NAMES = frozenset({
    "system", "registry", "memcompression", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe", "dwm.exe",
    "explorer.exe", "sihost.exe", "taskhostw.exe", "fontdrvhost.exe", "spoolsv.exe",
    "lsm.exe", "logonui.exe", "consent.exe", "runtimebroker.exe", "searchhost.exe",
    "startmenuexperiencehost.exe", "shellexperiencehost.exe", "textinputhost.exe",
    "applicationframehost.exe", "ctfmon.exe", "audiodg.exe",
    "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe", "securityhealthsystray.exe",
    "mssense.exe", "senseir.exe", "sensecncproxy.exe",
    "taskmgr.exe", "procexp.exe", "procexp64.exe", "processhacker.exe",
})

CREATE_NO_WINDOW = 0x08000000


# ============================================================ 文件读写
def _read_json(path: str, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if d is not None else default
    except Exception:
        return default


def _write_json(path: str, obj) -> bool:
    """原子写 JSON；Windows 上目标文件正被别的进程短暂读取时 os.replace 会失败，重试几次。"""
    tmp = "%s.tmp.%d.%d" % (path, os.getpid(), int(time.time() * 1000) % 100000)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
    except Exception:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return False
    for _ in range(10):
        try:
            os.replace(tmp, path)
            return True
        except Exception:
            time.sleep(0.012)
    # 目标被读取方短暂占用：最后兜底直接覆盖（写入内容较短，风险最小化）
    ok = False
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
        ok = True
    except Exception:
        ok = False
    try:
        os.remove(tmp)
    except Exception:
        pass
    return ok


# ============================================================ 触发条件 / 资格
def armed() -> bool:
    """超级敏感模式 + 开机自启（实际生效且启动项存在）。"""
    try:
        cfg = settings.load()
        eff = settings.effective(cfg)
        return bool(cfg.get("sensitive")) and bool(eff.get("autostart")) and bool(autostart.enabled())
    except Exception:
        return False


def _norm_dir(p: str) -> str:
    return os.path.normcase(os.path.abspath(p or "")).rstrip("\\/")


def eligible(proc: dict, own_pids=(), program_dir: str = "") -> bool:
    """该进程是否值得弹窗确认强制关闭：严重级 + 非系统关键 + 非本工具目录/自身进程。"""
    try:
        if not isinstance(proc, dict):
            return False
        if str(proc.get("level") or "") != "critical":
            return False
        pid = int(proc.get("pid") or 0)
        if pid <= 4 or pid in set(int(x) for x in (own_pids or ()) if x):
            return False
        name = str(proc.get("name") or "").strip().lower()
        if not name or name in PROTECTED_NAMES:
            return False
        ct = float(proc.get("create_time") or 0)
        if ct <= 0:
            return False
        pdir = program_dir or getattr(paths, "PROGRAM_DIR", "")
        exe = str(proc.get("exe") or "")
        if exe and pdir:
            ex = os.path.normcase(os.path.abspath(exe))
            pd = _norm_dir(pdir) + os.sep
            if ex == _norm_dir(pdir) or ex.startswith(pd):
                return False
        return True
    except Exception:
        return False


def done_key(pid, create_time) -> str:
    try:
        return "%d:%d" % (int(pid), int(round(float(create_time or 0) * 10)))
    except Exception:
        return "%s:%s" % (pid, create_time)


def target_from_proc(proc: dict) -> dict:
    rules = []
    try:
        fs = sorted(proc.get("findings") or [], key=lambda f: -(float(f.get("weight") or 0)))[:3]
    except Exception:
        fs = []
    for f in fs:
        rules.append({
            "id": str(f.get("rule_id") or f.get("id") or ""),
            "title": str(f.get("title") or ""),
            "severity": str(f.get("severity") or ""),
            "weight": float(f.get("weight") or 0),
        })
    return {
        "pid": int(proc.get("pid") or 0),
        "create_time": float(proc.get("create_time") or 0),
        "name": str(proc.get("name") or ""),
        "exe": str(proc.get("exe") or ""),
        "dir": str(proc.get("dir") or ""),
        "level": str(proc.get("level") or ""),
        "score": float(proc.get("score") or 0),
        "rules": rules,
    }


# ============================================================ 已处理记录（避免重复弹窗）
def load_done() -> dict:
    d = _read_json(DONE_FILE, {})
    if not isinstance(d, dict):
        return {}
    now = time.time()
    out = {}
    for k, v in d.items():
        try:
            ts = float((v or {}).get("ts") or 0) if isinstance(v, dict) else float(v or 0)
        except Exception:
            ts = 0.0
        if now - ts <= 7 * 86400:
            out[str(k)] = v if isinstance(v, dict) else {"decision": str(v), "ts": ts}
    if len(out) > 500:
        keep = sorted(out.items(), key=lambda kv: float((kv[1] or {}).get("ts") or 0), reverse=True)[:500]
        out = dict(keep)
    return out


def save_done(d: dict):
    _write_json(DONE_FILE, d or {})


def mark_done(key: str, decision: str) -> dict:
    d = load_done()
    d[str(key)] = {"decision": str(decision), "ts": time.time()}
    save_done(d)
    return d


# ============================================================ pending 状态
def get_pending():
    p = _read_json(PENDING_FILE, None)
    if isinstance(p, dict) and p.get("ticket") and p.get("target"):
        return p
    return None


def pending_active(pend, grace: float = KILL_GRACE) -> bool:
    if not isinstance(pend, dict) or not pend.get("active"):
        return False
    try:
        return time.time() <= float(pend.get("deadline") or 0) + grace
    except Exception:
        return False


def make_pending(target: dict, suspects: list | None = None, main_pid: int = 0,
                 watchdog_pid: int = 0, watchdog_ct: float = 0.0,
                 prompt_seconds: float = PROMPT_SECONDS) -> dict:
    now = time.time()
    ticket = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
    pend = {
        "version": 1,
        "ticket": ticket,
        "active": True,
        "created_at": now,
        "deadline": now + float(prompt_seconds),
        "prompt_seconds": float(prompt_seconds),
        "main_pid": int(main_pid or 0),
        "watchdog_pid": int(watchdog_pid or 0),
        "watchdog_ct": float(watchdog_ct or 0),
        "prompt_pid": 0,
        "target": target,
        "suspects": list(suspects or []),
    }
    _write_json(PENDING_FILE, pend)
    return pend


def set_prompt_pid(ticket: str, pid: int) -> dict | None:
    pend = get_pending()
    if not pend or pend.get("ticket") != ticket:
        return None
    pend["prompt_pid"] = int(pid or 0)
    _write_json(PENDING_FILE, pend)
    return pend


def clear_pending(ticket: str | None = None, main_pid: int | None = None) -> bool:
    """清掉 pending 文件；给了 ticket/main_pid 时只清楚匹配的那一份（防误清别人刚建的）。"""
    pend = get_pending()
    if not pend:
        try:
            os.remove(PENDING_FILE)
        except Exception:
            pass
        return False
    if ticket and str(pend.get("ticket")) != str(ticket):
        return False
    if main_pid is not None and int(pend.get("main_pid") or 0) not in (0, int(main_pid)):
        return False
    try:
        for _ in range(12):
            try:
                os.remove(PENDING_FILE)
                return True
            except FileNotFoundError:
                return True
            except Exception:
                time.sleep(0.012)
        # 仍删不掉（读取方占用）：写成无效/过期内容，让 get_pending() 立刻失效
        _write_json(PENDING_FILE, {"version": 1, "active": False, "cleared": True, "ts": time.time()})
        try:
            os.remove(PENDING_FILE)
        except Exception:
            pass
        return True
    except Exception:
        pass
    return False


# ============================================================ 进程存活 / 结束
def is_alive(pid, create_time: float = 0.0) -> bool:
    try:
        pid = int(pid or 0)
        if pid <= 4:
            return False
        p = psutil.Process(pid)
        if p.status() == psutil.STATUS_ZOMBIE:
            return False
        if create_time:
            if abs(float(p.create_time()) - float(create_time)) > 2.0:
                return False
        return True
    except Exception:
        return False


def watchdog_info() -> tuple[int, float]:
    try:
        with open(WATCHDOG_PID_FILE, "r", encoding="ascii") as f:
            pid = int((f.read() or "0").strip())
    except Exception:
        return 0, 0.0
    try:
        p = psutil.Process(pid)
        if pid > 4 and p.status() != psutil.STATUS_ZOMBIE:
            return pid, float(p.create_time())
    except Exception:
        pass
    return 0, 0.0


def kill_with_children(pid, create_time, own_pids=(), protected=None) -> dict:
    """核对 PID+创建时间后强制结束进程及其子进程。返回结果字典。"""
    prot = protected or PROTECTED_NAMES
    own = set(int(x) for x in (own_pids or ()) if x)
    out = {"pid": int(pid or 0), "name": "", "ok": False, "gone": False, "msg": "", "children": []}
    try:
        pid = int(pid or 0)
    except Exception:
        out["msg"] = "无效 PID"
        return out
    if pid <= 4 or pid in own:
        out["msg"] = "受保护/自身进程，拒绝结束"
        return out
    try:
        p = psutil.Process(pid)
        name = p.name() or ""
        out["name"] = name
        out["pid"] = pid
    except psutil.NoSuchProcess:
        out["gone"] = True
        out["msg"] = "进程已退出（可能已被结束）"
        return out
    except Exception as e:
        out["msg"] = "无法打开进程：%s" % e
        return out
    if name.strip().lower() in prot:
        out["msg"] = "%s 是系统/受保护进程，拒绝结束" % name
        return out
    if create_time:
        try:
            if abs(float(p.create_time()) - float(create_time)) > 2.0:
                out["msg"] = "PID 已被其他进程复用，放弃结束"
                return out
        except Exception:
            pass
    children = []
    try:
        children = p.children(recursive=True)
    except Exception:
        children = []
    killed_children = []
    for ch in children:
        try:
            if ch.pid <= 4 or ch.pid in own:
                continue
            cn = ch.name() or ""
            if cn.strip().lower() in prot:
                continue
            ch.kill()
            killed_children.append({"pid": ch.pid, "name": cn, "ok": True})
        except Exception as e:
            cname = ""
            try:
                cname = ch.name() or ""
            except Exception:
                pass
            killed_children.append({"pid": getattr(ch, "pid", 0), "name": cname, "ok": False, "msg": str(e)[:80]})
    try:
        p.kill()
        out["ok"] = True
        out["msg"] = "已强制结束 %s (PID %d)" % (name, pid)
        if killed_children:
            out["msg"] += "，含子进程 %d 个" % len(killed_children)
    except psutil.NoSuchProcess:
        out["gone"] = True
        out["msg"] = "进程已退出"
    except Exception as e:
        out["msg"] = "结束失败：%s" % str(e)[:160]
    out["children"] = killed_children
    return out


# ============================================================ 反制（确认窗口期被结束）
def claim(ticket: str, by: str = "") -> bool:
    """原子认领反制权（多个守护进程同时发现时只让一个执行）。"""
    try:
        os.makedirs(CLAIMS_DIR, exist_ok=True)
        path = os.path.join(CLAIMS_DIR, "%s.lock" % str(ticket).replace("/", "_").replace("\\", "_"))
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, ("%d %s %.3f" % (os.getpid(), by, time.time())).encode("utf-8", "replace"))
        os.close(fd)
        return True
    except FileExistsError:
        return False
    except Exception:
        return False


def prune_claims(max_age: float = 2 * 86400.0):
    try:
        now = time.time()
        for fn in os.listdir(CLAIMS_DIR):
            p = os.path.join(CLAIMS_DIR, fn)
            try:
                if now - os.path.getmtime(p) > max_age:
                    os.remove(p)
            except Exception:
                pass
    except Exception:
        pass


def spawn_watchdog() -> bool:
    """确认看门狗不在时补拉一个（pythonw 无窗口，管理员权限的看门狗拉起管理员主进程）。"""
    try:
        wd = os.path.join(paths.PROGRAM_DIR, "watchdog.py")
        if not os.path.isfile(wd):
            return False
        pyw = helper_python_exe(prefer_windowless=True)
        if not pyw:
            return False
        _sp = subprocess.Popen([pyw, wd, "--run"], cwd=paths.PROGRAM_DIR, env=paths.safe_python_env(),
                         creationflags=CREATE_NO_WINDOW,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            import winapi as _wa
            _wa.harden_process_acl(_sp.pid)
        except Exception:
            pass
        return True
    except Exception:
        return False


def helper_python_exe(prefer_windowless: bool = False) -> str:
    """弹窗助手优先用同目录 python.exe（CREATE_NO_WINDOW 本身无黑框，且不被按 pythonw 镜像名全杀）。"""
    def _sibling(p: str, want: str) -> str:
        p = (p or "").strip().strip('"')
        if not p:
            return ""
        if os.path.basename(p).lower() == want:
            return p if os.path.isfile(p) else ""
        if os.path.isfile(p):
            cand = os.path.join(os.path.dirname(p), want)
            if os.path.isfile(cand):
                return cand
            return p if not prefer_windowless else ""
        return ""

    try:
        with open(os.path.join(paths.PROGRAM_DIR, "python_path.txt"), "r", encoding="utf-8") as f:
            raw = (f.read() or "").strip()
    except Exception:
        raw = ""
    cands = []
    if raw:
        cands.append(raw)
    try:
        import sys as _sys
        if _sys.executable:
            cands.append(_sys.executable)
    except Exception:
        pass
    for c in cands:
        w = _sibling(c, "python.exe") if not prefer_windowless else (_sibling(c, "python.exe") or _sibling(c, "pythonw.exe"))
        if w:
            return os.path.normpath(w)
    return ""


def retaliate(pending: dict, by: str, extra_own_pids=()) -> dict:
    """确认窗口期内工具被结束后的反制：原子认领 → 结束恶意进程树/嫌疑进程 → 落盘事件。"""
    if not isinstance(pending, dict) or not pending.get("ticket"):
        return {"ok": False, "msg": "没有待处理的确认窗口"}
    ticket = str(pending["ticket"])
    if not claim(ticket, by):
        return {"ok": False, "already": True, "msg": "已由其他守护进程反制"}
    target = pending.get("target") or {}
    own_raw = [pending.get("main_pid") or 0, pending.get("watchdog_pid") or 0,
               pending.get("prompt_pid") or 0, os.getpid()] + [x for x in (extra_own_pids or ())]
    own = set()
    for x in own_raw:
        try:
            if int(x or 0) > 4:
                own.add(int(x))
        except Exception:
            pass
    killed = []
    seen = set()
    res = kill_with_children(int(target.get("pid") or 0), float(target.get("create_time") or 0),
                             own_pids=own)
    killed.append(res)
    seen.add(int(res.get("pid") or 0))
    for s in pending.get("suspects") or []:
        if not isinstance(s, dict):
            continue
        try:
            spid = int(s.get("pid") or 0)
        except Exception:
            continue
        if spid <= 4 or spid in own or spid in seen:
            continue
        seen.add(spid)
        r2 = kill_with_children(spid, float(s.get("create_time") or 0), own_pids=own)
        if r2.get("ok") or not r2.get("gone"):
            killed.append(r2)
    event = {
        "version": 1,
        "ticket": ticket,
        "ts": time.time(),
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "by": str(by),
        "deadline": float(pending.get("deadline") or 0),
        "created_at": float(pending.get("created_at") or 0),
        "main_pid": int(pending.get("main_pid") or 0),
        "watchdog_pid": int(pending.get("watchdog_pid") or 0),
        "target": target,
        "killed": killed,
        "ok": any(bool(k.get("ok")) for k in killed if isinstance(k, dict)),
    }
    try:
        os.makedirs(EVENTS_DIR, exist_ok=True)
        _write_json(os.path.join(EVENTS_DIR, "retaliation_%s.json" % ticket.replace("/", "_").replace("\\", "_")), event)
    except Exception:
        pass
    return event


def drain_events() -> list:
    """读出并移除尚未展示的反制事件（新监视器启动时调用）。"""
    out = []
    try:
        names = sorted(os.listdir(EVENTS_DIR))
    except Exception:
        return out
    for fn in names:
        if not fn.endswith(".json"):
            continue
        p = os.path.join(EVENTS_DIR, fn)
        d = _read_json(p, None)
        if isinstance(d, dict) and d.get("ticket"):
            out.append(d)
        try:
            os.remove(p)
        except Exception:
            pass
    out.sort(key=lambda e: float(e.get("ts") or 0))
    return out


def describe_killed(killed) -> str:
    parts = []
    for k in killed or []:
        if not isinstance(k, dict):
            continue
        nm = k.get("name") or "?"
        ok = "已结束" if k.get("ok") else ("已退出" if k.get("gone") else "未结束")
        parts.append("%s(PID %s) %s%s" % (nm, k.get("pid"), ok,
                                         ("：" + str(k.get("msg"))[:80]) if not k.get("ok") and k.get("msg") else ""))
    return "；".join(parts)
