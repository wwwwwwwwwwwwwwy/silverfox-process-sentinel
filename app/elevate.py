# -*- coding: utf-8 -*-
"""开发者模式「一键切换到管理员权限」的提权辅助脚本。

由服务端通过 ShellExecuteW(verb="runas") 以管理员身份拉起（会弹一次 UAC）。
职责：
  1. 停掉当前普通权限的 watchdog.py / app/main.py（仅限本安装目录、仅限本项目进程）；
  2. 等端口释放；
  3. 以管理员权限重新启动 watchdog.py --run（由它拉起 app/main.py --no-window）。

本脚本运行在 pythonw 下（无控制台窗口），过程记录写入数据目录 elevate.log。
"""

from __future__ import annotations

import argparse
import ctypes
import os
import socket
import subprocess
import sys
import time
import traceback

CREATE_NO_WINDOW = 0x08000000


def _norm(s: str) -> str:
    return os.path.normcase(str(s or "")).replace("/", "\\")


def _data_dir(explicit: str) -> str:
    if explicit:
        return explicit
    base = os.environ.get("LOCALAPPDATA") or os.path.join(
        os.path.expanduser("~"), "AppData", "Local")
    return os.path.join(base, "SilverFoxSentinel")


_LOG_PATH = ""


def log(msg: str) -> None:
    try:
        if not _LOG_PATH:
            return
        os.makedirs(os.path.dirname(_LOG_PATH), exist_ok=True)
        with open(_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S") + "  " + msg + "\n")
    except Exception:
        pass


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _find_our_procs(base: str):
    """返回 [(psutil.Process, kind)]，kind 为 'watchdog' 或 'monitor'。

    只匹配命令行里同时包含本安装目录与 watchdog.py / app\\main.py 的 python 进程，
    不按进程名批量结束任何其它程序。
    """
    try:
        import psutil
    except Exception as e:
        log("无法导入 psutil：%r" % (e,))
        return []
    me = os.getpid()
    nb = _norm(base).rstrip("\\")
    out = []
    for p in psutil.process_iter(["pid", "name"]):
        if p.pid == me:
            continue
        try:
            # 先按进程名过滤，避免对几百个系统进程逐个读命令行（实测可省 4~5 秒）
            name = (p.info.get("name") or "").lower()
            if "python" not in name:
                continue
            cmd = p.cmdline() or []
        except Exception:
            continue
        joined = _norm(" ".join(cmd))
        if not nb or nb not in joined:
            continue
        is_wd = "watchdog.py" in joined
        is_main = "app\\main.py" in joined
        if is_wd:
            out.append((p, "watchdog"))
        elif is_main:
            out.append((p, "monitor"))
    return out


def _kill_running(base: str) -> int:
    """先杀 watchdog（防止它重启 main），再杀 main；重复扫几次直到清空。"""
    total = 0
    for round_no in range(6):
        procs = _find_our_procs(base)
        if not procs:
            break
        # 先 watchdog
        procs.sort(key=lambda x: 0 if x[1] == "watchdog" else 1)
        for p, kind in procs:
            try:
                log("结束旧%s pid=%d" % ("看门狗" if kind == "watchdog" else "监视器", p.pid))
                p.kill()
                total += 1
            except Exception as e:
                log("结束 pid=%s 失败：%r" % (getattr(p, "pid", "?"), e))
        try:
            import psutil
            psutil.wait_procs([p for p, _ in procs], timeout=2)
        except Exception:
            pass
        time.sleep(0.4)
    return total


def _port_open(port: int) -> bool:
    if port <= 0:
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.4):
            return True
    except Exception:
        return False


def _prefer_pythonw(p: str) -> str:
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


def _pythonw(base: str) -> str:
    try:
        with open(os.path.join(base, "python_path.txt"), "r", encoding="utf-8") as f:
            p = (f.read() or "").strip()
        w = _prefer_pythonw(p)
        if w:
            return w
    except Exception:
        pass
    return _prefer_pythonw(sys.executable or "")


def main() -> int:
    global _LOG_PATH
    ap = argparse.ArgumentParser(prog="silverfox-elevate")
    ap.add_argument("--base", required=True)
    ap.add_argument("--data", default="")
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()
    base = os.path.abspath(args.base)
    data = _data_dir(args.data)
    _LOG_PATH = os.path.join(data, "elevate.log")
    log("提权辅助启动 pid=%d admin=%s base=%s" % (os.getpid(), _is_admin(), base))
    if not _is_admin():
        log("未获得管理员权限，放弃重启")
        return 2

    # 给服务端一点时间把 HTTP 响应送回浏览器，再动手停旧服务
    time.sleep(1.2)

    try:
        # 双击入口会留下暂停标记；这里是一次显式重启，清掉它（ProgramData 保护位置 + 旧版数据目录）
        try:
            import paths as _paths
            candidates = (_paths.PAUSE_FILE, os.path.join(data, "watchdog.pause"))
        except Exception:
            candidates = (os.path.join(data, "watchdog.pause"),)
        for _p in candidates:
            try:
                os.remove(_p)
            except Exception:
                pass
        port = args.port
        if port <= 0:
            try:
                with open(os.path.join(data, "runtime_port.txt"), "r", encoding="ascii") as f:
                    port = int((f.read() or "0").strip())
            except Exception:
                port = 0
        killed = _kill_running(base)
        log("已清理旧进程 %d 个" % killed)
        t0 = time.time()
        while _port_open(port) and time.time() - t0 < 10:
            time.sleep(0.3)
        if _port_open(port):
            log("警告：端口 %d 仍被占用，继续启动（新实例会选其它端口）" % port)

        pyw = _pythonw(base)
        wd = os.path.join(base, "watchdog.py")
        if not pyw or not os.path.isfile(pyw) or not os.path.isfile(wd):
            log("启动失败：pythonw=%r watchdog=%r" % (pyw, wd))
            return 3
        env = os.environ.copy()
        for _k in list(env.keys()):
            if _k.upper().startswith("PYTHON"):
                env.pop(_k, None)
        env["PYTHONNOUSERSITE"] = "1"
        child = subprocess.Popen(
            [pyw, wd, "--run"],
            cwd=base,
            env=env,
            creationflags=CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        log("已以管理员权限启动看门狗 pid=%d" % child.pid)
        time.sleep(0.8)
        if child.poll() is not None:
            log("看门狗启动后立即退出，退出码=%s" % child.returncode)
            return 4
        log("完成")
        return 0
    except Exception:
        log("异常：\n" + traceback.format_exc())
        return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception:
        log("顶层异常：\n" + traceback.format_exc())
        sys.exit(1)
