# -*- coding: utf-8 -*-
"""开机自启：在用户的「启动」文件夹放一个快捷方式。

指向 launcher.pyw（pythonw 运行，无黑框）；launcher 再触发计划任务，
所以开机也是管理员权限、无 UAC、无控制台窗口。
"""

from __future__ import annotations

import os
import subprocess
import sys

import paths

CREATE_NO_WINDOW = 0x08000000
LAUNCHER = os.path.join(paths.PROGRAM_DIR, "launcher.pyw")
STARTUP = os.path.join(os.environ.get("APPDATA") or "",
                       r"Microsoft\Windows\Start Menu\Programs\Startup")
LNK = os.path.join(STARTUP, "SilverFoxSentinel.lnk")
ICON = os.path.join(paths.DATA_DIR, "sentinel.ico")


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


def _pythonw() -> str:
    try:
        with open(os.path.join(paths.PROGRAM_DIR, "python_path.txt"),
                  "r", encoding="utf-8") as f:
            p = (f.read() or "").strip()
        w = _prefer_pythonw(p)
        if w:
            return w
    except Exception:
        pass
    return _prefer_pythonw(sys.executable or "") or sys.executable


def enabled() -> bool:
    return os.path.isfile(LNK)


def _ps(script: str, timeout: float = 25.0):
    try:
        r = subprocess.run(
            [paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=timeout)
        return r.returncode == 0, (r.stderr or r.stdout).decode("mbcs", "replace").strip()
    except Exception as e:
        return False, repr(e)


def enable() -> tuple[bool, str]:
    if not os.path.isfile(LAUNCHER):
        return False, "找不到启动入口：" + LAUNCHER
    os.makedirs(STARTUP, exist_ok=True)
    # 优先使用恢复引导快捷方式（指向 recovery\launcher.pyw）：主目录被删也能从恢复副本还原
    try:
        import recovery
        if recovery.copy_startup_shortcut():
            return True, "已加入开机启动"
    except Exception:
        pass
    q = lambda s: "'" + str(s).replace("'", "''") + "'"
    script = (
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + q(LNK) + ");"
        "$s.TargetPath=" + q(_pythonw()) + ";"
        "$s.Arguments=" + q('"' + LAUNCHER + '"') + ";"
        "$s.WorkingDirectory=" + q(paths.PROGRAM_DIR) + ";"
        "$s.IconLocation=" + q(ICON) + ";"
        "$s.WindowStyle=1;"
        "$s.Description='车干的检测工具';"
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
