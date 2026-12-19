# -*- coding: utf-8 -*-
"""计划任务自愈入口（SilverFoxSentinelHeal）—— 免费、无驱动的最后一道兜底。

Windows 任务计划程序在以下时机以当前用户（交互式令牌，最高权限、无需 UAC）运行本脚本：
  · 用户登录时一次；
  · 之后每 1 分钟一次（无限期）。
本脚本非常驻、正常情况下几百毫秒内退出：
  1. 如果用户主动停止（ProgramData 管理员保护目录的 watchdog.pause 存在）→ 直接退出，不复活任何东西；
  2. 校验安装目录 + recovery 副本文件哈希、修复缺失/损坏文件（recovery.health_tick）；
  3. 桌面/开机自启快捷方式失效或缺失 → 自动重建（指向恢复引导）；
  4. 独立 Defender 守护进程 / 看门狗 / 主程序任一不在 → 用主目录（损坏则 recovery 副本）
     重新拉起；即使病毒把看门狗 + Defender 守护 + 主进程全杀光，1 分钟内也会被拉回来。
     红队加固：agent_alive/_watchdog_running 严格校验真实脚本路径，伪造 PID 文件不再有效。

安装（管理员，一次即可；当前会话已安装）：
    python app/heal_task.py --install
"""
from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
import time
from xml.sax.saxutils import escape as _xes

APP_DIR = os.path.dirname(os.path.abspath(__file__))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import defguard  # noqa: E402
import heal_system  # noqa: E402
import paths  # noqa: E402
import recovery  # noqa: E402

DATA = paths.DATA_DIR
PAUSE_FILE = paths.PAUSE_FILE
LOG_FILE = os.path.join(DATA, "heal_task.log")
TASK_NAME = "SilverFoxSentinelHeal"
CREATE_NO_WINDOW = 0x08000000


def _log(msg: str):
    try:
        os.makedirs(DATA, exist_ok=True)
        try:
            if os.path.getsize(LOG_FILE) > 256 * 1024:
                open(LOG_FILE, "w", encoding="utf-8").close()
        except Exception:
            pass
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S") + "  " + str(msg)[:400] + "\n")
    except Exception:
        pass


def _manifest_ok(base: str, files: dict) -> bool:
    import hashlib
    if not base or not files:
        return False
    try:
        for rel, want in files.items():
            p = os.path.join(base, rel.replace("/", os.sep))
            if not os.path.isfile(p):
                return False
            with open(p, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != want:
                    return False
        return True
    except Exception:
        return False


def _pythonw(base: str) -> str:
    try:
        raw = open(os.path.join(base, "python_path.txt"), "r", encoding="utf-8").read().strip()
        p = raw.strip('"')
        if os.path.basename(p).lower() == "pythonw.exe":
            if os.path.isfile(p):
                return os.path.normpath(p)
        elif os.path.isfile(p):
            cand = os.path.join(os.path.dirname(p), "pythonw.exe")
            return os.path.normpath(cand if os.path.isfile(cand) else p)
    except Exception:
        pass
    try:
        exe = sys.executable or ""
        if os.path.basename(exe).lower() == "python.exe":
            cand = os.path.join(os.path.dirname(exe), "pythonw.exe")
            if os.path.isfile(cand):
                return cand
        return exe
    except Exception:
        return ""


def _spawn(pyw: str, script: str, cwd: str, extra_args: list[str] | None = None):
    args = [pyw, script] + list(extra_args or [])
    p = subprocess.Popen(args, cwd=cwd, env=paths.safe_python_env(), creationflags=CREATE_NO_WINDOW,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        import winapi as _wa
        _wa.harden_process_acl(p.pid)
    except Exception:
        pass


def run_heal() -> dict:
    try:
        import settings as _settings
        if not bool(_settings.load().get("guard", True)):
            return {"guard_off": True}
    except Exception:
        pass
    if os.path.isfile(PAUSE_FILE):
        return {"paused": True}
    # 1) 修复主目录 / recovery / 快捷方式（只在缺失/损坏时实际写入）
    try:
        rep = recovery.health_tick(force=True)
    except Exception as e:
        rep = {"ok": False, "error": repr(e)}
    man = recovery._read_manifest() or {}
    prim = str(man.get("primary_dir") or "")
    files = man.get("files") or {}
    prim_ok = _manifest_ok(prim, files)
    # 2) 选运行目录：主目录完整用主目录，否则用 recovery 副本
    base = prim if prim_ok else recovery.RECOVERY_DIR
    if not os.path.isdir(os.path.join(base, "app")):
        base = paths.PROGRAM_DIR
    out = {"base": base, "primary_ok": prim_ok, "actions": []}
    # 3) Defender 守护进程
    try:
        if not defguard.agent_alive():
            pyw = _pythonw(base)
            script = os.path.join(base, "app", "defguard.py")
            if pyw and os.path.isfile(script):
                _spawn(pyw, script, base, ["--run"])
                out["actions"].append("spawn defguard")
    except Exception as e:
        out["actions"].append("defguard err " + repr(e))
    # 4) 看门狗（它负责拉起主程序）
    try:
        if not defguard._watchdog_running():
            pyw = _pythonw(base)
            script = os.path.join(base, "watchdog.py")
            if pyw and os.path.isfile(script):
                _spawn(pyw, script, base, ["--run"])
                out["actions"].append("spawn watchdog")
    except Exception as e:
        out["actions"].append("watchdog err " + repr(e))
    if out["actions"] or (isinstance(rep, dict) and (rep.get("repair") or {}).get("restored_primary")):
        _log("自愈执行：" + str(out) + "｜health=" + str(rep)[:200])
    return out


# ============================================================ 安装计划任务（管理员）
def _current_sid() -> str:
    try:
        r = subprocess.run([paths.system_exe("whoami.exe"), "/user", "/fo", "csv", "/nh"], capture_output=True, timeout=10)
        s = r.stdout.decode("mbcs", "replace")
        m = re.search(r"S-1-5-21-\d+-\d+-\d+-\d+", s)
        return m.group(0) if m else ""
    except Exception:
        return ""


def _task_xml() -> str:
    sid = _current_sid()
    if not sid:
        raise RuntimeError("取不到当前用户 SID")
    rec = recovery.RECOVERY_DIR
    pyw = _pythonw(rec)
    if not pyw or not os.path.isfile(pyw):
        pyw = _pythonw(paths.PROGRAM_DIR)
    script = os.path.join(rec, "app", "heal_task.py")
    if not (pyw and os.path.isfile(pyw) and os.path.isfile(script)):
        raise RuntimeError("恢复副本或 pythonw 不存在（请先启动/部署工具）")
    start = time.strftime("%Y-%m-%dT%H:%M:%S")
    return f'''<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>车干的检测工具自愈守护：登录时与每 1 分钟检查恢复文件、快捷方式和保护区进程</Description>
    <Author>车干的检测工具</Author>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>{_xes(sid)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{_xes(sid)}</UserId>
    </LogonTrigger>
    <TimeTrigger>
      <Repetition>
        <Interval>PT1M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>{_xes(start)}</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>{_xes(pyw)}</Command>
      <Arguments>-E -s -X utf8 "{_xes(script)}"</Arguments>
      <WorkingDirectory>{_xes(rec)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
'''


def install_task() -> int:
    try:
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print("需要管理员权限安装计划任务")
            return 2
    except Exception:
        pass
    # 确保恢复副本里已有本脚本，并收紧 recovery / ProgramData 关键目录 ACL
    try:
        recovery.ensure_backup(root=paths.PROGRAM_DIR)
        recovery.startup_selfheal(paths.PROGRAM_DIR)
        recovery.harden_recovery_acl()
        recovery.harden_secure_state_dir()
    except Exception:
        pass
    try:
        xml = _task_xml()
    except Exception as e:
        print("生成任务 XML 失败：" + str(e))
        return 3
    os.makedirs(DATA, exist_ok=True)
    xml_path = os.path.join(DATA, "heal_task.xml")
    try:
        with open(xml_path, "w", encoding="utf-16") as f:
            f.write(xml)
        r = subprocess.run([paths.system_exe("schtasks.exe"), "/Create", "/TN", TASK_NAME, "/XML", xml_path, "/F"],
                           capture_output=True, timeout=30, creationflags=CREATE_NO_WINDOW)
        out = (r.stdout + r.stderr).decode("mbcs", "replace").strip()
        print("schtasks rc=%d: %s" % (r.returncode, out[:400]))
        if r.returncode != 0:
            return 4
        # 额外注册 SYSTEM 兜底任务：开机 + 每分钟检查/重建/启用/触发上面这个用户级自愈任务
        try:
            r2 = heal_system.install(recovery.RECOVERY_DIR, TASK_NAME, xml, heal_system.current_sid())
            print("SYSTEM 兜底任务（%s）：%s %s" % (
                "成功" if r2.get("ok") else "失败", heal_system.SYSTEM_TASK, str(r2.get("msg") or "")[:240]))
        except Exception as e:
            print("SYSTEM 兜底任务安装异常：%r" % (e,))
        return 0
    finally:
        try:
            os.remove(xml_path)
        except Exception:
            pass


if __name__ == "__main__":
    if "--install" in sys.argv:
        sys.exit(install_task())
    if "--status" in sys.argv:
        try:
            print({"manifest_primary": recovery.primary_dir(), "agent_alive": defguard.agent_alive(),
                   "watchdog_running": defguard._watchdog_running(), "paused": os.path.isfile(PAUSE_FILE),
                   "system_guard": heal_system.status(force=True)})
        except Exception as e:
            print("status error: %r" % (e,))
        sys.exit(0)
    try:
        run_heal()
    except Exception as e:
        _log("自愈异常：%r" % (e,))
    sys.exit(0)
