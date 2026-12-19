# -*- coding: utf-8 -*-
"""银狐进程监视器 · 看门狗（2026-12-08，红队 H-01）

## 为什么需要它

监视器是纯用户态进程，同权限攻击者一条 `taskkill /F` 就能结束它；
原版没有服务、没有看门狗、没有自动重启，杀完就永久失效。
用户态挡不住同权限 kill，但至少要做到"被杀后自己回来并留痕"。

## 它怎么做

- 每 3 秒检查一次 `runtime_port.txt` 指向的本地端口是否能连上；
- 端口不通、且没有 `app/main.py` 进程 → 调 `启动银狐监视器.bat` 拉起；
- 用户主动停止时，`停止监视器.bat` 会写 `watchdog.pause`，看门狗看到就暂停；
- 10 分钟内最多重启 3 次，避免崩溃循环；每次重启写 `watchdog.log`。

## 边界

看门狗本身也是同权限进程，攻击者可以把它一起杀掉。真正的抗杀需要
Windows 服务 + 失败恢复，或 PPL/内核驱动（需 EV 签名）。本文件解决的是
"随手 taskkill 一下就永久失效"这个最低门槛，不是完整自保护。
"""

from __future__ import annotations

import ctypes
import json
import os
import socket
import subprocess
import sys
import time

BASE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.join(BASE, "app")
DATA = (os.environ.get("YINHU_WATCHDOG_DATA")
        or os.path.join(os.environ.get("LOCALAPPDATA") or
                        os.path.join(os.path.expanduser("~"), "AppData", "Local"),
                        "SilverFoxSentinel"))
PORT_FILE = os.path.join(DATA, "runtime_port.txt")
PAUSE_FILE = (os.environ.get("YINHU_PAUSE_FILE")
              or os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData",
                              "SilverFoxSentinel", "watchdog.pause"))
PID_FILE = os.path.join(DATA, "watchdog.pid")
LOG_FILE = os.path.join(DATA, "watchdog.log")
LAUNCHER = (os.environ.get("YINHU_WATCHDOG_LAUNCHER")
            or os.path.join(BASE, "启动界面.bat"))

# 命名互斥体：O_CREAT|O_EXCL 的 PID 文件锁有"创建后还没来得及写 PID"
# 的窗口，两个看门狗可同时读到空文件并都认为自己拿到锁。内核互斥体
# 没有这个窗口，是单实例的正确做法。
_MUTEX_NAME = "Global\\SilverFoxSentinelWatchdog"
_MUTEX_FALLBACK = "Local\\SilverFoxSentinelWatchdog"
_mutex_handle = None


def acquire_single_instance() -> bool:
    global _mutex_handle
    try:
        k32 = ctypes.windll.kernel32
        k32.CreateMutexW.restype = ctypes.c_void_p
        ctypes.set_last_error(0)
        _mutex_handle = k32.CreateMutexW(None, False, _MUTEX_NAME)
        _err = k32.GetLastError() if _mutex_handle else 0
        if not _mutex_handle:
            _mutex_handle = k32.CreateMutexW(None, False, _MUTEX_FALLBACK)
            _err = k32.GetLastError() if _mutex_handle else 0
        if not _mutex_handle:
            return False
        return _err != 183
    except Exception:
        # 非 Windows / 极端环境：退回 PID 文件锁
        return True
CREATE_NO_WINDOW = 0x08000000
CHECK_INTERVAL = 3.0
MAX_RESTARTS = 3
RESTART_WINDOW = 600.0


def log(msg: str):
    try:
        os.makedirs(DATA, exist_ok=True)
        line = time.strftime("%Y-%m-%d %H:%M:%S") + "  " + msg + "\n"
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def _sd_pending():
    """确认窗口期（待处理的恶意进程确认）→ 返回 pending；否则 None。"""
    try:
        if APP_DIR not in sys.path:
            sys.path.insert(0, APP_DIR)
        import selfdefense as sd
        p = sd.get_pending()
        return p if sd.pending_active(p) else None
    except Exception:
        return None


def _sd_retaliate(pend):
    """确认窗口期内监视器被结束：反制本次确认的恶意进程并落盘事件。"""
    try:
        if APP_DIR not in sys.path:
            sys.path.insert(0, APP_DIR)
        import selfdefense as sd
        ev = sd.retaliate(pend, by="watchdog", extra_own_pids=[os.getpid()])
        log("自保护反制：%s" % json.dumps(ev.get("killed") or [], ensure_ascii=False)[:400])
        return ev
    except Exception as e:
        log("自保护反制异常：%r" % (e,))
        return None


def read_port() -> int:
    try:
        with open(PORT_FILE, "r", encoding="ascii") as f:
            return int((f.read() or "0").strip())
    except Exception:
        return 0


def port_open(port: int) -> bool:
    if port <= 0:
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.6):
            return True
    except Exception:
        return False


def _norm_path_text(s: str) -> str:
    return os.path.normcase(s).replace("/", "\\")


def monitor_process_running() -> bool:
    """找**本目录这份** app/main.py 进程。

    2026-12-08 实测的坑：以前只匹配 "app/main.py"，结果 D 盘测试副本
    （D:\\Temp\\silverfox-dev 的 8899 实例）在跑时，看门狗误以为正式实例
    还活着；正式端口 8787 已经断了也不拉起，表现为"双击没反应"。
    现在必须同时包含本程序目录 BASE。
    """
    try:
        import psutil
    except Exception:
        return False
    me = os.getpid()
    base = _norm_path_text(BASE)
    try:
        for p in psutil.process_iter(["pid"]):
            if p.pid == me:
                continue
            try:
                cmd = _norm_path_text(" ".join(p.cmdline() or []))
            except Exception:
                # 系统进程会拒绝 OpenProcess；不能因为一个进程读不到
                # 就中断整轮检测（否则会误判"监视器没在跑"并重复拉起）
                continue
            if base not in cmd:
                continue
            if "\\app\\main.py" in cmd or "app\\main.py" in cmd:
                return True
    except Exception:
        pass
    return False


def http_ok(port: int) -> bool:
    """端口连得上不等于服务活着：半死实例会接受连接但不回包。"""
    if port <= 0:
        return False
    try:
        import json as _json
        import urllib.request
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/ping", timeout=1.5) as r:
            d = _json.loads(r.read().decode("utf-8"))
            return d.get("app") == "yinhu-sentinel"
    except Exception:
        return False


def kill_monitor():
    """只在确认半死时调用：结束本目录这份 main.py。"""
    try:
        import psutil
    except Exception:
        return
    me = os.getpid()
    base = _norm_path_text(BASE)
    for p in psutil.process_iter(["pid"]):
        if p.pid == me:
            continue
        try:
            cmd = _norm_path_text(" ".join(p.cmdline() or []))
        except Exception:
            continue
        if base in cmd and ("\\app\\main.py" in cmd or "app\\main.py" in cmd):
            try:
                p.kill()
                log("已结束半死实例 pid=%d" % p.pid)
            except Exception:
                pass


def already_running() -> bool:
    try:
        with open(PID_FILE, "r", encoding="ascii") as f:
            pid = int((f.read() or "0").strip())
        if pid <= 0:
            return False
        import psutil
        return psutil.pid_exists(pid) and pid != os.getpid()
    except Exception:
        return False


def _pid_alive(pid: int) -> bool:
    try:
        import psutil
        return bool(pid) and psutil.pid_exists(pid)
    except Exception:
        return False


def acquire_instance() -> bool:
    """原子地抢占实例锁，避免双击两次起两个看门狗。

    为什么不用 already_running() + 写 PID：那是"先读后写"，两个进程可以
    同时读到"不存在"，然后都写。O_CREAT|O_EXCL 由内核保证只有一个成功。
    文件里的 PID 已死（崩溃残留）时清掉重试。
    """
    try:
        os.makedirs(DATA, exist_ok=True)
    except Exception:
        pass
    for _ in range(2):
        try:
            fd = os.open(PID_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, str(os.getpid()).encode("ascii"))
            os.close(fd)
            return True
        except FileExistsError:
            try:
                with open(PID_FILE, "r", encoding="ascii") as f:
                    pid = int((f.read() or "0").strip())
            except Exception:
                pid = 0
            if pid and pid != os.getpid() and _pid_alive(pid):
                return False
            try:
                os.remove(PID_FILE)
            except Exception:
                return False
        except Exception:
            return False
    return False


def _prefer_pythonw(p: str) -> str:
    """优先换成同目录的 pythonw.exe（GUI 版，无控制台窗口）。"""
    p = (p or "").strip().strip('"')
    if not p:
        return ""
    if os.path.basename(p).lower() == "pythonw.exe":
        return p if os.path.isfile(p) else ""
    if os.path.isfile(p):
        cand = os.path.join(os.path.dirname(p), "pythonw.exe")
        if os.path.isfile(cand):
            return cand
        return p
    return ""


def _pythonw() -> str:
    """优先用 python_path.txt 里的 pythonw；它没有控制台窗口。"""
    try:
        with open(os.path.join(BASE, "python_path.txt"), "r", encoding="utf-8") as f:
            p = (f.read() or "").strip()
        w = _prefer_pythonw(p)
        if w:
            return w
    except Exception:
        pass
    w = _prefer_pythonw(sys.executable or "")
    return w or sys.executable


def start_monitor():
    """直接以 pythonw 启动 main.py（--no-window），不经过 .bat。

    这样由计划任务拉起时：管理员权限、没有黑框、没有 UAC。
    窗口由用户双击的 launcher.pyw 用普通权限打开。
    """
    pyw = _pythonw()
    main_py = os.path.join(BASE, "app", "main.py")
    if not os.path.isfile(main_py):
        log("启动失败：找不到 " + main_py)
        return
    try:
        # 把服务自己的 stdout/stderr 落到 service.log，崩了/卡了才有据可查
        log_path = os.path.join(DATA, "service.log")
        with open(log_path, "a", encoding="utf-8", errors="replace") as lf:
            lf.write("\n===== %s =====\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
            lf.flush()
            env = os.environ.copy()
            for _k in list(env.keys()):
                if _k.upper().startswith("PYTHON"):
                    env.pop(_k, None)
            env["PYTHONNOUSERSITE"] = "1"
            _mp = subprocess.Popen([pyw, main_py, "--no-window"], cwd=BASE, env=env,
                             creationflags=CREATE_NO_WINDOW,
                             stdin=subprocess.DEVNULL,
                             stdout=lf,
                             stderr=lf)
            try:
                import winapi as _wa2
                _wa2.harden_process_acl(_mp.pid)
            except Exception:
                pass
        log("已拉起监视器（无窗口）")
    except Exception as e:
        log("拉起监视器失败：" + repr(e))


def main():
    if "--status" in sys.argv:
        print(f"data={DATA}\nport={read_port()}\nopen={port_open(read_port())}\n"
              f"paused={os.path.isfile(PAUSE_FILE)}\n"
              f"monitor_running={monitor_process_running()}")
        return
    if "--once" in sys.argv:
        # 供安装/测试脚本调用：检查一次，必要时拉起，然后退出。
        if not os.path.isfile(PAUSE_FILE) and not port_open(read_port()) \
                and not monitor_process_running():
            start_monitor()
        return
    if not acquire_single_instance():
        print("watchdog already running")
        return
    try:
        if APP_DIR not in sys.path:
            sys.path.insert(0, APP_DIR)
        import winapi
        winapi.harden_process_acl()
        winapi.start_self_harden()
    except Exception:
        pass
    try:
        if APP_DIR not in sys.path:
            sys.path.insert(0, APP_DIR)
        import settings as _settings
        if not bool(_settings.load().get("guard", True)) and "--manual" not in sys.argv:
            return
    except Exception:
        pass
    os.makedirs(DATA, exist_ok=True)
    try:
        with open(PID_FILE, "w", encoding="ascii") as f:
            f.write(str(os.getpid()))
    except Exception:
        pass
    log("看门狗启动 (pid=%d)" % os.getpid())
    _rec = None
    _dg = None
    try:
        if APP_DIR not in sys.path:
            sys.path.insert(0, APP_DIR)
        import recovery as _rec
        # 启动自愈：补齐恢复副本 / 修复快捷方式 / 收紧 ACL / 开启文件只读锁（都在拉起主程序之前）
        _rec.startup_selfheal(BASE)
    except Exception as _e:
        log("恢复/自愈初始化异常：%r" % (_e,))
    try:
        if APP_DIR not in sys.path:
            sys.path.insert(0, APP_DIR)
        import defguard as _dg
        _dg.ensure_agent_running()
    except Exception as _e:
        log("Defender 守护进程启动异常：%r" % (_e,))
    restarts: list[float] = []
    was_down = False
    run_now = "--run" in sys.argv
    if run_now:
        # 计划任务模式：立刻拉起服务。
        # 不再先扫一遍所有进程（实测 6 秒）；重复实例交给 main.py 自己检测。
        if not port_open(read_port()):
            start_monitor()
        first_check_at = 0.0
    else:
        # 旧启动器模式：给启动器 6 秒把界面拉起来，避免双开
        first_check_at = time.time() + 6.0
        log("启动宽限期 6 秒，等待启动器拉起界面")
    down_since = None
    sd_cooldown_until = 0.0
    try:
        while True:
            if os.path.isfile(PAUSE_FILE):
                log("收到暂停/退出标记，看门狗退出")
                break
            if _rec is not None:
                try:
                    _rec.health_tick()
                except Exception:
                    pass
            if _dg is not None:
                try:
                    _dg.ensure_agent_running()
                except Exception:
                    pass
            pend = _sd_pending()
            sd_active = pend is not None
            if sd_active and time.time() < sd_cooldown_until:
                # 刚刚反制并重新拉起主进程：给新实例留出启动时间，别重复拉起
                time.sleep(0.35)
                continue
            iv = 0.35 if sd_active else CHECK_INTERVAL
            if time.time() < first_check_at:
                time.sleep(iv)
                continue
            port = read_port()
            if http_ok(port):
                was_down = False
                down_since = None
                restarts = [t for t in restarts if time.time() - t < RESTART_WINDOW]
                time.sleep(iv)
                continue
            # 端口/HTTP 不通：可能正在启动，也可能半死
            if monitor_process_running():
                if down_since is None:
                    down_since = time.time()
                elif time.time() - down_since > 60:
                    log("端口断开超过 60 秒但进程还在，判定半死，强制重启")
                    kill_monitor()
                    time.sleep(1)
                    start_monitor()
                    down_since = None
                    was_down = True
                time.sleep(iv)
                continue
            down_since = None
            if sd_active:
                # 确认窗口期内监视器进程消失：立刻反制（结束本次确认的恶意进程）+ 重新拉起
                log("自保护：确认窗口期内监视器被结束（pending=%s），执行反制并重新拉起" % str(pend.get("ticket")))
                _sd_retaliate(pend)
                sd_cooldown_until = time.time() + 6.0
                restarts = []
                start_monitor()
                time.sleep(0.4)
                continue
            if not was_down:
                log("检测到监视器不在运行（端口 %s 不通）" % (port or "?"))
                was_down = True
            restarts = [t for t in restarts if time.time() - t < RESTART_WINDOW]
            if len(restarts) >= MAX_RESTARTS:
                log("10 分钟内已重启 %d 次，暂停自动拉起（避免崩溃循环）" % len(restarts))
                time.sleep(30)
                continue
            restarts.append(time.time())
            start_monitor()
            time.sleep(5)
    except KeyboardInterrupt:
        log("看门狗退出")
    finally:
        try:
            if os.path.isfile(PID_FILE):
                os.remove(PID_FILE)
        except Exception:
            pass


if __name__ == "__main__":
    main()
