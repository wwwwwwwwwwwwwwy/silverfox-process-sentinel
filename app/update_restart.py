# -*- coding: utf-8 -*-
"""更新完成后重启服务的辅助进程（pythonw 无窗口）。

由服务端在文件替换完成、准备退出前拉起：
  1. 等旧服务进程退出；
  2. 等看门狗自动拉起新版本（通常 3~6 秒）；
  3. 若 15 秒内端口仍未恢复（例如没有看门狗），主动启动 watchdog.py --run。
只记录结果到数据目录 update_restart.log，不弹任何窗口。
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

CREATE_NO_WINDOW = 0x08000000
_LOG = ""


def log(msg: str) -> None:
    try:
        if not _LOG:
            return
        os.makedirs(os.path.dirname(_LOG), exist_ok=True)
        with open(_LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S") + "  " + msg + "\n")
    except Exception:
        pass


def ping(port: int) -> bool:
    if port <= 0:
        return False
    try:
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/api/ping" % port, timeout=0.6) as r:
            d = json.loads(r.read().decode("utf-8"))
            return d.get("app") == "yinhu-sentinel"
    except Exception:
        return False


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        return False


def prefer_pythonw(p: str) -> str:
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


def pythonw(base: str) -> str:
    try:
        with open(os.path.join(base, "python_path.txt"), "r", encoding="utf-8") as f:
            w = prefer_pythonw((f.read() or "").strip())
        if w:
            return w
    except Exception:
        pass
    return prefer_pythonw(sys.executable or "") or sys.executable


def main() -> int:
    global _LOG
    ap = argparse.ArgumentParser(prog="silverfox-update-restart")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--base", required=True)
    ap.add_argument("--data", default="")
    args = ap.parse_args()
    base = os.path.abspath(args.base)
    data = args.data or os.path.join(os.environ.get("LOCALAPPDATA") or "", "SilverFoxSentinel")
    _LOG = os.path.join(data, "update_restart.log")
    log("更新重启辅助启动 pid=%d port=%d" % (args.pid, args.port))

    # 1) 等旧服务退出
    deadline = time.time() + 20.0
    while args.pid and pid_alive(args.pid) and time.time() < deadline:
        time.sleep(0.25)
    # 2) 等看门狗自动拉起新服务
    deadline = time.time() + 15.0
    while time.time() < deadline:
        if ping(args.port):
            log("服务已恢复")
            return 0
        time.sleep(0.4)

    # 3) 兜底：主动拉起看门狗
    pyw = pythonw(base)
    wd = os.path.join(base, "watchdog.py")
    if not pyw or not os.path.isfile(pyw) or not os.path.isfile(wd):
        log("自动拉起失败：pythonw=%r watchdog=%r" % (pyw, wd))
        return 3
    try:
        subprocess.Popen([pyw, wd, "--run"], cwd=base,
                         creationflags=CREATE_NO_WINDOW,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=True)
        log("已主动拉起看门狗 %s" % pyw)
    except Exception as e:
        log("拉起看门狗异常：%r" % (e,))
        return 4
    deadline = time.time() + 15.0
    while time.time() < deadline:
        if ping(args.port):
            log("服务已恢复（主动拉起）")
            return 0
        time.sleep(0.4)
    log("等待服务恢复超时")
    return 5


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        log("顶层异常：%r" % (e,))
        sys.exit(1)
