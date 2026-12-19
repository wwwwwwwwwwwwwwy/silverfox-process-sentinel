# -*- coding: utf-8 -*-
"""免费增强 5：SYSTEM 级兜底计划任务（SilverFoxSentinelHealSystem）。

当前用户级自愈任务（SilverFoxSentinelHeal）能被同用户普通权限进程结束工具进程，
但普通权限改不了计划任务本身。本模块由安装/自愈安装流程额外注册一个以
NT AUTHORITY\\SYSTEM 运行的计划任务（开机 + 每分钟）：
  · 检查用户级自愈任务是否存在、是否被禁用；
  · 缺失时用 ProgramData 里保存的 XML 重建；被禁用时 /ENABLE；
  · 主动 /Run 用户级自愈任务（其以当前用户交互式最高权限运行，能拉起看门狗/守护/主程序）。
SYSTEM 进程不受同用户普通权限结束影响；管理员仍可删除两个任务（如实边界）。
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess
import sys
import time
from xml.sax.saxutils import escape as _xes

SYSTEM_TASK = "SilverFoxSentinelHealSystem"
CONFIG_DIR = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", "SilverFoxSentinel")
CONFIG_FILE = os.path.join(CONFIG_DIR, "system_guard.json")
USER_XML_FILE = os.path.join(CONFIG_DIR, "user_heal_task.xml")
SYSTEM_XML_FILE = os.path.join(CONFIG_DIR, "system_heal_task.xml")
LOG_FILE = os.path.join(CONFIG_DIR, "system_guard.log")
CREATE_NO_WINDOW = 0x08000000


def _log(msg: str):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        try:
            if os.path.getsize(LOG_FILE) > 128 * 1024:
                open(LOG_FILE, "w", encoding="utf-8").close()
        except Exception:
            pass
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S") + "  " + str(msg)[:400] + "\n")
    except Exception:
        pass


def _sys32(name: str) -> str:
    return os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", name)


def current_sid() -> str:
    try:
        r = subprocess.run([_sys32("whoami.exe"), "/user", "/fo", "csv", "/nh"], capture_output=True, timeout=10,
                           creationflags=CREATE_NO_WINDOW)
        m = re.search(r"S-1-5-21-\d+-\d+-\d+-\d+", r.stdout.decode("mbcs", "replace"))
        return m.group(0) if m else ""
    except Exception:
        return ""


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _pythonw_for_recovery(recovery_dir: str) -> str:
    rec = os.path.abspath(recovery_dir or "")
    try:
        raw = open(os.path.join(rec, "python_path.txt"), "r", encoding="utf-8").read().strip().strip('"')
    except Exception:
        raw = ""
    p = raw
    if p and os.path.isfile(p):
        if os.path.basename(p).lower() == "python.exe":
            cand = os.path.join(os.path.dirname(p), "pythonw.exe")
            if os.path.isfile(cand):
                return os.path.normpath(cand)
        if os.path.basename(p).lower() == "pythonw.exe":
            return os.path.normpath(p)
        cand = os.path.join(os.path.dirname(p), "pythonw.exe")
        return os.path.normpath(cand if os.path.isfile(cand) else p)
    # 兜底：当前解释器同目录 pythonw
    exe = sys.executable or ""
    if os.path.basename(exe).lower() == "python.exe":
        cand = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.isfile(cand):
            return cand
    return exe


def build_system_task_xml(pyw: str, script: str, cwd: str) -> str:
    start = time.strftime("%Y-%m-%dT%H:%M:%S")
    return f'''<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>车干的检测工具 SYSTEM 兜底守护：开机与每分钟检查并触发用户自愈任务</Description>
    <Author>车干的检测工具</Author>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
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
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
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
      <WorkingDirectory>{_xes(cwd)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
'''


def install(recovery_dir: str, user_task_name: str, user_task_xml: str, user_sid: str) -> dict:
    """管理员调用：保存用户任务 XML + 配置，并注册 SYSTEM 任务。"""
    if not _is_admin():
        return {"ok": False, "msg": "需要管理员权限安装 SYSTEM 兜底任务"}
    rec = os.path.abspath(recovery_dir or "")
    script = os.path.join(rec, "app", "heal_system.py")
    pyw = _pythonw_for_recovery(rec)
    if not (os.path.isfile(script) and pyw and os.path.isfile(pyw)):
        return {"ok": False, "msg": f"恢复副本缺少 heal_system.py 或 pythonw：{script}"}
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(USER_XML_FILE, "w", encoding="utf-16") as f:
            f.write(user_task_xml)
        cfg = {
            "user_task": user_task_name, "user_sid": str(user_sid or ""),
            "recovery_dir": rec, "pythonw": pyw,
            "installed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        tmp = CONFIG_FILE + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=1)
        os.replace(tmp, CONFIG_FILE)
        xml = build_system_task_xml(pyw, script, rec)
        with open(SYSTEM_XML_FILE, "w", encoding="utf-16") as f:
            f.write(xml)
        r = subprocess.run([_sys32("schtasks.exe"), "/Create", "/TN", SYSTEM_TASK, "/XML", SYSTEM_XML_FILE, "/F"],
                           capture_output=True, timeout=30, creationflags=CREATE_NO_WINDOW)
        out = (r.stdout + r.stderr).decode("mbcs", "replace").strip()
        ok = r.returncode == 0
        _log(("安装/更新 SYSTEM 兜底任务成功" if ok else "安装 SYSTEM 兜底任务失败") + f" rc={r.returncode} {out[:200]}")
        return {"ok": ok, "msg": out[:300] or ("成功" if ok else "失败"), "task": SYSTEM_TASK}
    except Exception as e:
        _log("install 异常：%r" % (e,))
        return {"ok": False, "msg": f"安装 SYSTEM 兜底任务异常：{e}"}


def _run(args: list[str], timeout: int = 25):
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
        return r.returncode, (r.stdout + r.stderr).decode("mbcs", "replace").strip()
    except Exception as e:
        return -1, str(e)


def run() -> int:
    """由 SYSTEM 计划任务执行：修复/启用/触发用户级自愈任务。"""
    try:
        import settings as _settings
        if not bool(_settings.load().get("guard", True)):
            return 0
    except Exception:
        pass
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as e:
        _log("读取配置失败：%r" % (e,))
        return 1
    task = str(cfg.get("user_task") or "SilverFoxSentinelHeal")
    st = _sys32("schtasks.exe")
    rc, out = _run([st, "/Query", "/TN", task])
    if rc != 0:
        if os.path.isfile(USER_XML_FILE):
            rc2, out2 = _run([st, "/Create", "/TN", task, "/XML", USER_XML_FILE, "/F"])
            _log(f"用户任务缺失，已从备份 XML 重建 rc={rc2} {out2[:160]}")
        else:
            _log(f"用户任务缺失且备份 XML 不存在（{USER_XML_FILE}）")
    else:
        _run([st, "/Change", "/TN", task, "/ENABLE"])
    rc3, out3 = _run([st, "/Run", "/TN", task])
    # 正常每分钟触发不刷屏：仅当失败或超过 1 小时记录一次心跳
    now = time.time()
    last_hb = 0.0
    try:
        last_hb = os.path.getmtime(LOG_FILE)
    except Exception:
        pass
    if rc3 != 0 or now - last_hb > 3600:
        _log(f"SYSTEM 兜底触发用户任务 rc={rc3} {out3[:160]}")
    return 0


_cached_status: dict = {"ts": 0.0, "data": None}


def status(force: bool = False) -> dict:
    now = time.time()
    if not force and _cached_status.get("data") is not None and now - float(_cached_status.get("ts") or 0) < 20:
        return dict(_cached_status["data"])
    installed = False
    out = ""
    try:
        rc, out = _run([_sys32("schtasks.exe"), "/Query", "/TN", SYSTEM_TASK], timeout=15)
        installed = rc == 0
    except Exception:
        pass
    last = ""
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
        last = lines[-1][:240] if lines else ""
    except Exception:
        pass
    data = {
        "task": SYSTEM_TASK,
        "installed": installed,
        "config_ok": os.path.isfile(CONFIG_FILE),
        "user_xml_ok": os.path.isfile(USER_XML_FILE),
        "last_log": last,
        "last_log_ts": os.path.getmtime(LOG_FILE) if os.path.isfile(LOG_FILE) else 0.0,
        "status_line": out.splitlines()[0][:160] if out else "",
    }
    _cached_status["ts"] = now
    _cached_status["data"] = data
    return dict(data)


if __name__ == "__main__":
    if "--status" in sys.argv:
        print(json.dumps(status(force=True), ensure_ascii=False))
        sys.exit(0)
    if "--run" in sys.argv:
        sys.exit(run())
    sys.exit(run())
