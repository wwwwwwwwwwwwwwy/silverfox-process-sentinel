# -*- coding: utf-8 -*-
"""自保护关键状态（暂停标记）读写辅助。

暂停标记放在 `%ProgramData%\\SilverFoxSentinel\\watchdog.pause`：
  · 目录 ACL 收紧为 SYSTEM / Administrators 完全控制、普通用户只读；
  · 看门狗 / Defender 守护 / 主程序 / 计划任务自愈都只认这个位置，普通用户
    在数据目录里伪造 `watchdog.pause` 不再生效（红队 F1）；
  · 普通权限下停止工具会弹一次 UAC，由管理员权限写入暂停标记。
"""
from __future__ import annotations

import ctypes
import os
import sys
import time

APP_DIR = os.path.dirname(os.path.abspath(__file__))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import paths  # noqa: E402


def write_pause(reason: str = "stopped") -> bool:
    try:
        with open(paths.PAUSE_FILE, "w", encoding="ascii") as f:
            f.write("%s %s pid=%d\n" % (reason, time.strftime("%Y-%m-%d %H:%M:%S"), os.getpid()))
        return True
    except Exception:
        return False


def clear_pause() -> bool:
    try:
        os.remove(paths.PAUSE_FILE)
        return True
    except FileNotFoundError:
        return True
    except Exception:
        return False


def pause_active() -> bool:
    try:
        return os.path.isfile(paths.PAUSE_FILE)
    except Exception:
        return False


def _python_gui() -> str:
    exe = sys.executable or ""
    if os.path.basename(exe).lower() == "python.exe":
        w = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.isfile(w):
            return w
    return exe


def request_elevated(flag: str) -> bool:
    """ShellExecuteW runas 拉起本脚本（弹 UAC）。"""
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", _python_gui(),
            '"%s" %s' % (os.path.abspath(__file__), flag), APP_DIR, 0)
        return int(rc or 0) > 32
    except Exception:
        return False


def pause_elevated_wait(timeout: float = 25.0) -> bool:
    """写暂停标记；普通权限被拒时请求提权写入并等待生效。"""
    if write_pause("stop"):
        return True
    if not request_elevated("--pause"):
        return False
    t0 = time.time()
    while time.time() - t0 < timeout:
        if pause_active():
            return True
        time.sleep(0.25)
    return False


if __name__ == "__main__":
    if "--pause" in sys.argv:
        sys.exit(0 if write_pause("cli") else 5)
    if "--clear" in sys.argv:
        sys.exit(0 if clear_pause() else 5)
    if "--status" in sys.argv:
        print({"pause_file": paths.PAUSE_FILE, "paused": pause_active()})
        sys.exit(0)
    sys.exit(2)
