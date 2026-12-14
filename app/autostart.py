# -*- coding: utf-8 -*-
"""开机自启：在用户的「启动」文件夹放一个快捷方式。

不写注册表、不需要管理员，删掉快捷方式就恢复原状。
"""

from __future__ import annotations

import os
import subprocess

import paths

CREATE_NO_WINDOW = 0x08000000
LAUNCHER = os.path.join(paths.PROGRAM_DIR, "启动银狐监视器.bat")
STARTUP = os.path.join(os.environ.get("APPDATA") or "",
                       r"Microsoft\Windows\Start Menu\Programs\Startup")
LNK = os.path.join(STARTUP, "SilverFoxSentinel.lnk")


def enabled() -> bool:
    return os.path.isfile(LNK)


def _ps(script: str, timeout: float = 25.0):
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=timeout)
        return r.returncode == 0, (r.stderr or r.stdout).decode("mbcs", "replace").strip()
    except Exception as e:
        return False, repr(e)


def enable() -> tuple[bool, str]:
    if not os.path.isfile(LAUNCHER):
        return False, "找不到启动器：" + LAUNCHER
    os.makedirs(STARTUP, exist_ok=True)
    q = lambda s: "'" + str(s).replace("'", "''") + "'"
    script = (
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + q(LNK) + ");"
        "$s.TargetPath=" + q(LAUNCHER) + ";"
        "$s.WorkingDirectory=" + q(paths.PROGRAM_DIR) + ";"
        "$s.WindowStyle=7;"
        "$s.Description='SilverFox Process Sentinel';"
        "$s.Save()"
    )
    ok, msg = _ps(script)
    if ok and os.path.isfile(LNK):
        return True, "已加入开机启动"
    return False, msg or "创建快捷方式失败"


def disable() -> tuple[bool, str]:
    try:
        if os.path.isfile(LNK):
            os.remove(LNK)
        return True, "已取消开机启动"
    except Exception as e:
        return False, f"删除快捷方式失败：{e}"
