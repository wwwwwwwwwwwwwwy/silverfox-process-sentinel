# -*- coding: utf-8 -*-
"""免费增强 2：持久化面补全（快照 + 变更告警）。

补现有任务/服务/驱动/hosts/注册表启动项之外的常见银狐持久化位置：
  · Run / RunOnce（HKLM/HKCU，含 WOW6432Node）
  · Winlogon Shell / Userinit、AppInit_DLLs、IFEO Debugger
  · HKCU COM 劫持（复用 winapi.get_com_hijack）
  · 启动文件夹文件
  · 浏览器扩展（Chrome / Edge，审计 nativeMessaging / debugger / proxy 等高危权限）
  · WMI 事件订阅（CommandLineEventConsumer / ActiveScriptEventConsumer 等，忽略系统自带 SCM 事件）
  · BITS 后台传输任务
首次运行只建立基线，并对“本身即高危”的配置（WMI 消费者、被改的 Winlogon、危险 COM 劫持等）告警；
之后每次只报“新增/变化”。基线文件写在数据目录 persist_baseline.json（损坏时重建，不删除文件）。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import winreg

import paths

CREATE_NO_WINDOW = 0x08000000
WRITABLE_MARKERS = ("\\appdata\\", "\\temp\\", "\\downloads\\", "\\programdata\\",
                    "\\users\\public\\", "\\desktop\\", "\\$recycle.bin\\")
DANGEROUS_PERMS = {"nativeMessaging", "debugger", "proxy", "management"}
RUN_SUBKEYS = [
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU", winreg.HKEY_CURRENT_USER),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU", winreg.HKEY_CURRENT_USER),
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM", winreg.HKEY_LOCAL_MACHINE),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM", winreg.HKEY_LOCAL_MACHINE),
    (r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM", winreg.HKEY_LOCAL_MACHINE),
    (r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM", winreg.HKEY_LOCAL_MACHINE),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKLM", winreg.HKEY_LOCAL_MACHINE),
]
DEFAULT_WINLOGON = {
    "Shell": "explorer.exe",
    "Userinit": r"C:\Windows\system32\userinit.exe,",
}


def _reg_values(root, sub: str) -> dict[str, str]:
    out = {}
    try:
        with winreg.OpenKey(root, sub) as k:
            i = 0
            while True:
                try:
                    name, val, _typ = winreg.EnumValue(k, i)
                    out[str(name)] = str(val)
                    i += 1
                except OSError:
                    break
    except Exception:
        pass
    return out


def _reg_value(root, sub: str, name: str, default=""):
    try:
        with winreg.OpenKey(root, sub) as k:
            v, _t = winreg.QueryValueEx(k, name)
            return v
    except Exception:
        return default


def _norm_run(snapshot: dict) -> dict[str, str]:
    return dict(snapshot.get("run") or {})


def _collect_browser_ext() -> dict[str, dict]:
    roots = [
        ("Chrome", os.path.join(os.environ.get("LOCALAPPDATA") or "", r"Google\Chrome\User Data\Default\Extensions")),
        ("Edge", os.path.join(os.environ.get("LOCALAPPDATA") or "", r"Microsoft\Edge\User Data\Default\Extensions")),
        ("Brave", os.path.join(os.environ.get("LOCALAPPDATA") or "", r"BraveSoftware\Brave-Browser\User Data\Default\Extensions")),
    ]
    out = {}
    for browser, root in roots:
        if not os.path.isdir(root):
            continue
        try:
            ids = os.listdir(root)
        except Exception:
            continue
        for eid in ids[:500]:
            ep = os.path.join(root, eid)
            if not os.path.isdir(ep):
                continue
            try:
                vers = sorted([v for v in os.listdir(ep) if os.path.isdir(os.path.join(ep, v))])
            except Exception:
                continue
            if not vers:
                continue
            ver = vers[-1]
            name, perms = eid, []
            try:
                with open(os.path.join(ep, ver, "manifest.json"), "r", encoding="utf-8-sig") as f:
                    man = json.load(f)
                if isinstance(man, dict):
                    nm = man.get("name")
                    if isinstance(nm, str) and not nm.startswith("__MSG_"):
                        name = nm[:120]
                    p = man.get("permissions") or []
                    if isinstance(p, list):
                        perms = [str(x) for x in p][:30]
            except Exception:
                pass
            dangerous = sorted(set(x for x in perms if x in DANGEROUS_PERMS or x == "<all_urls>"))
            key = f"{browser}:{eid}"
            out[key] = {"browser": browser, "id": eid, "version": ver, "name": name,
                        "permissions": perms, "dangerous": dangerous}
    return out


def _collect_wmi_ps() -> str:
    return r"""
$o=[ordered]@{filters=@(); cmdline=@(); script=@(); bindings=@()}
try { $o.filters=@(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop | Select-Object -ExpandProperty Name) } catch {}
try { $o.cmdline=@(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction Stop | ForEach-Object { [ordered]@{name=[string]$_.Name; cmd=[string]$_.CommandLineTemplate; executable=[string]$_.ExecutablePath} }) } catch {}
try { $o.script=@(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop | ForEach-Object { [ordered]@{name=[string]$_.Name; script=[string]$_.ScriptText} }) } catch {}
try { $o.bindings=@(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop | ForEach-Object { [string]$_.Consumer + ' <- ' + [string]$_.Filter }) } catch {}
ConvertTo-Json -InputObject $o -Compress -Depth 4
"""


def _collect_wmi() -> dict:
    out = {"filters": [], "cmdline": [], "script": [], "bindings": []}
    raw = ""
    try:
        import winapi
        raw = winapi.run_ps(_collect_wmi_ps(), timeout=25)
    except Exception:
        try:
            r = subprocess.run([paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", _collect_wmi_ps()],
                               capture_output=True, timeout=25, creationflags=CREATE_NO_WINDOW)
            raw = r.stdout.decode("mbcs", "replace")
        except Exception:
            return out
    raw = (raw or "").strip()
    try:
        start = raw.find("{")
        d = json.loads(raw[start:]) if start >= 0 else {}
    except Exception:
        return out
    if not isinstance(d, dict):
        return out
    filt = [str(x) for x in (d.get("filters") or []) if isinstance(x, (str, int))]
    if any(x == "SCM Event Log Filter" for x in filt):
        filt = [x for x in filt if x != "SCM Event Log Filter"]
        out["filters"] = filt
    # 只保留非系统自带 SCM 部分；若过滤器只剩其他名称则保留
    out["filters"] = filt
    cmdl = []
    for x in d.get("cmdline") or []:
        if isinstance(x, dict):
            cmdl.append({"name": str(x.get("name") or ""), "cmd": str(x.get("cmd") or "")[:500],
                         "executable": str(x.get("executable") or "")[:300]})
    out["cmdline"] = cmdl
    scr = []
    for x in d.get("script") or []:
        if isinstance(x, dict):
            scr.append({"name": str(x.get("name") or ""), "script": str(x.get("script") or "")[:500]})
    out["script"] = scr
    binds = []
    for x in d.get("bindings") or []:
        s = str(x)
        if "SCM Event Log" in s or "NTEventLogEventConsumer" in s:
            continue
        binds.append(s[:400])
    out["bindings"] = binds
    return out


def _collect_tasks_ps() -> str:
    return r"""
$o=@()
try { $o=@(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
  $a=@($_.Actions | ForEach-Object { ("{0} {1}" -f [string]$_.Execute, [string]$_.Arguments).Trim() }) -join ' ; '
  [ordered]@{ name=([string]$_.TaskName); path=([string]$_.TaskPath); state=([string]$_.State); action=$a }
}) } catch {}
ConvertTo-Json -InputObject @($o | Select-Object -First 500) -Compress -Depth 3
"""


def _collect_tasks() -> dict:
    """红队 R69：采集非 Microsoft 内置计划任务（用户可创建 ONCE 任务作为持久化）。"""
    out = {}
    raw = ""
    try:
        import winapi
        raw = winapi.run_ps(_collect_tasks_ps(), timeout=25)
    except Exception:
        try:
            r = subprocess.run([paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", _collect_tasks_ps()],
                               capture_output=True, timeout=25, creationflags=CREATE_NO_WINDOW)
            raw = r.stdout.decode("mbcs", "replace")
        except Exception:
            return out
    try:
        i = raw.find("[")
        d = json.loads(raw[i:]) if i >= 0 else []
        if isinstance(d, dict):
            d = [d]
        for x in d[:500]:
            if not isinstance(x, dict):
                continue
            name = str(x.get("name") or "").strip()
            if not name:
                continue
            path = str(x.get("path") or "\\")
            key = (path + name)[:300]
            out[key] = {"name": name[:200], "path": path[:200], "state": str(x.get("state") or "")[:40],
                        "action": str(x.get("action") or "")[:600]}
    except Exception:
        pass
    return out


def _collect_services() -> dict:
    """R102：从注册表采集服务/驱动注册（HKLM\\SYSTEM\\CurrentControlSet\\Services）用于新增/修改比对。"""
    out = {}
    base = r"SYSTEM\CurrentControlSet\Services"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as k:
            i = 0
            while i < 1600:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(k, sub) as sk:
                        img = ""
                        typ = 0
                        try:
                            img = str(winreg.QueryValueEx(sk, "ImagePath")[0] or "")
                        except Exception:
                            pass
                        try:
                            typ = int(winreg.QueryValueEx(sk, "Type")[0] or 0)
                        except Exception:
                            pass
                        if not img:
                            continue
                        out[str(sub)[:160]] = {"image": img[:500], "type": typ}
                except Exception:
                    continue
    except Exception:
        pass
    return out


def _collect_bits() -> list[dict]:
    ps = r"try { $j=@(Get-BitsTransfer -AllUsers -ErrorAction Stop); ConvertTo-Json -InputObject @($j | ForEach-Object { [ordered]@{name=[string]$_.DisplayName; state=[string]$_.JobState; owner=[string]$_.OwnerAccount} }) -Compress } catch { '[]' }"
    raw = ""
    try:
        import winapi
        raw = winapi.run_ps(ps, timeout=20)
    except Exception:
        try:
            r = subprocess.run([paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps],
                               capture_output=True, timeout=20, creationflags=CREATE_NO_WINDOW)
            raw = r.stdout.decode("mbcs", "replace")
        except Exception:
            return []
    try:
        i = raw.find("[")
        d = json.loads(raw[i:]) if i >= 0 else []
        if isinstance(d, dict):
            d = [d]
        return [{"name": str(x.get("name") or ""), "state": str(x.get("state") or ""),
                 "owner": str(x.get("owner") or "")} for x in d if isinstance(x, dict)][:100]
    except Exception:
        return []


def collect_snapshot(include_wmi: bool = True, include_bits: bool = True,
                     include_browser: bool = True, include_tasks: bool = True,
                     include_services: bool = True) -> dict:
    run = {}
    for sub, label, hive in RUN_SUBKEYS:
        for name, val in _reg_values(hive, sub).items():
            run[f"{label}\\{sub}\\{name}"] = str(val)
    wl = {}
    wl_base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    for name in ("Shell", "Userinit"):
        v = _reg_value(winreg.HKEY_LOCAL_MACHINE, wl_base, name, "")
        wl[name] = str(v)
    appinit = {
        "AppInit_DLLs": str(_reg_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", "")),
        "LoadAppInit_DLLs": int(_reg_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "LoadAppInit_DLLs", 0) or 0),
    }
    ifeo = {}
    ifeo_base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ifeo_base) as k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                    i += 1
                except OSError:
                    break
                dbg = _reg_value(winreg.HKEY_LOCAL_MACHINE, ifeo_base + "\\" + sub, "Debugger", "")
                if dbg:
                    ifeo[str(sub)] = str(dbg)
                if i > 1500:
                    break
    except Exception:
        pass
    com = {}
    try:
        import winapi
        for x in winapi.get_com_hijack()[:500]:
            if not isinstance(x, dict):
                continue
            guid = str(x.get("guid") or "")
            field = str(x.get("field") or "")
            exe = str(x.get("exe") or "")
            if not guid or not exe:
                continue
            key = f"{guid}|{field}"
            raw = str(x.get("path") or "")[:400]
            com[key] = {"exe": exe, "raw": raw, "path": raw,
                        "hklm_exists": bool(x.get("hklm_exists"))}
    except Exception:
        pass
    startup = []
    for d in (os.path.join(os.environ.get("APPDATA") or "", r"Microsoft\Windows\Start Menu\Programs\Startup"),
              os.path.join(os.environ.get("PROGRAMDATA") or r"C:\ProgramData", r"Microsoft\Windows\Start Menu\Programs\Startup")):
        try:
            for n in sorted(os.listdir(d)):
                fp = os.path.join(d, n)
                if os.path.isfile(fp) and n.lower() != "desktop.ini":
                    startup.append(fp)
        except Exception:
            pass
    return {
        "run": run,
        "winlogon": wl,
        "appinit": appinit,
        "ifeo": ifeo,
        "com": com,
        "startup": startup,
        "browser_ext": _collect_browser_ext() if include_browser else {},
        "wmi": _collect_wmi() if include_wmi else {"filters": [], "cmdline": [], "script": [], "bindings": []},
        "bits": _collect_bits() if include_bits else [],
        "tasks": _collect_tasks() if include_tasks else {},
        "services": _collect_services() if include_services else {},
    }


def _cmd_risky(cmd: str) -> bool:
    low = str(cmd or "").lower()
    return any(k in low for k in ("powershell", "wscript", "cscript", "mshta", "rundll32",
                                  "regsvr32", "-enc", "hidden", "http://", "https://",
                                  "cmd /c", "cmd.exe /c", "\\\\")) or any(m in low for m in WRITABLE_MARKERS)


def _f(rule_id, level, title, evidence, advice=""):
    return {"rule_id": rule_id, "level": level, "title": title,
            "evidence": str(evidence)[:600], "advice": advice}


def _com_suspicious(info: dict) -> bool:
    """COM 劫持条目是否指向可写位置或脚本宿主解释器（避免把路径空格解析残缺误判为高危）。"""
    raw = str((info or {}).get("raw") or (info or {}).get("path") or (info or {}).get("exe") or "")
    exe = str((info or {}).get("exe") or "")
    low = raw.lower()
    if any(m in low for m in WRITABLE_MARKERS):
        return True
    if re.search(r"(?i)(powershell|wscript|cscript|mshta|rundll32|regsvr32|cmd\.exe|/c\s+)", raw):
        return True
    return False


def _baseline_findings(cur: dict) -> list[dict]:
    """首次运行只报“本身即高危”的持久化异常；普通已有启动项/扩展/COM 仅纳入基线。"""
    out = []
    wmi = cur.get("wmi") or {}
    if wmi.get("cmdline") or wmi.get("script"):
        out.append(_f("PS008", "critical", "存在 WMI 事件订阅消费者（可执行命令/脚本）",
                      f"CommandLine={wmi.get('cmdline')} Script={wmi.get('script')}",
                      "WMI 永久事件订阅是银狐常用持久化方式；确认来源后禁用任务并隔离对应脚本/程序"))
    elif wmi.get("filters") or wmi.get("bindings"):
        out.append(_f("PS008", "high", "存在非默认 WMI 事件订阅",
                      f"filters={wmi.get('filters')} bindings={wmi.get('bindings')}",
                      "核对是否为你自己安装的运维/监控软件；否则按持久化后门处理"))
    wl = cur.get("winlogon") or {}
    shell = str(wl.get("Shell") or "").strip()
    userinit = str(wl.get("Userinit") or "").strip()
    if shell and shell.lower() != "explorer.exe":
        out.append(_f("PS002", "critical", "Winlogon Shell 被修改", f"Shell = {shell!r}",
                      "正常应为 explorer.exe；被修改通常意味着登录即执行木马"))
    if userinit and "userinit.exe" not in userinit.lower():
        out.append(_f("PS002", "critical", "Winlogon Userinit 被修改", f"Userinit = {userinit!r}",
                      "正常包含 C:\\Windows\\system32\\userinit.exe；请核对并还原"))
    if int((cur.get("appinit") or {}).get("LoadAppInit_DLLs") or 0) and str(cur.get("appinit", {}).get("AppInit_DLLs") or "").strip():
        out.append(_f("PS003", "high", "AppInit_DLLs 注入已启用",
                      f"{cur.get('appinit')}", "全局加载 DLL 易被木马滥用；如非必要请清空并关闭 LoadAppInit_DLLs"))
    for k, v in (cur.get("ifeo") or {}).items():
        if _cmd_risky(v) or str(v or "").strip().lower().endswith((".exe", ".bat", ".cmd", ".ps1")):
            # 已有 IFEO 通常是你自己设置的调试器；仅对位于可写目录/带命令解释器的项首轮提醒
            if any(m in str(v).lower() for m in WRITABLE_MARKERS) or re.search(r"(?i)powershell|cmd\.exe|wscript|mshta", str(v)):
                out.append(_f("PS004", "high", "存在可疑的 IFEO Debugger 劫持项", f"{k} → {v}"))
    for k, v in (cur.get("tasks") or {}).items():
        act = str((v or {}).get("action") or "")
        if act and _cmd_risky(act):
            out.append(_f("PS010", "high", "存在高风险计划任务", f"{k} -> {act[:300]}",
                          "计划任务动作含脚本宿主/编码/可写目录等高危特征，请核对来源，未知任务请禁用并删除"))
    for key, info in (cur.get("com") or {}).items():
        if _com_suspicious(info):
            out.append(_f("PS005", "high", "HKCU COM 劫持指向可写/解释器路径",
                          f"{key} → {(info or {}).get('raw') or (info or {}).get('exe')}",
                          "用户级 CLSID 覆盖会随宿主进程加载 DLL；确认后删除对应 HKCU\\Software\\Classes\\CLSID 键"))
    return out


def diff_snapshots(prev: dict | None, cur: dict) -> list[dict]:
    out = []
    if prev is None:
        return _baseline_findings(cur)
    # 1. Run / RunOnce
    pr, cr = _norm_run(prev), _norm_run(cur)
    for k, v in cr.items():
        if k not in pr:
            lvl = "high" if _cmd_risky(v) else "medium"
            out.append(_f("PS001", lvl, "启动项新增", f"{k} = {str(v)[:300]}",
                          "新增自动启动项可能是软件安装或持久化；确认发布者与路径"))
    # 2. Winlogon
    pw, cw = prev.get("winlogon") or {}, cur.get("winlogon") or {}
    for name in ("Shell", "Userinit"):
        if str(pw.get(name) or "") != str(cw.get(name) or ""):
            out.append(_f("PS002", "critical", f"Winlogon {name} 被修改",
                          f"原值 {pw.get(name)!r} → 新值 {cw.get(name)!r}；立即确认是否你本人修改"))
    # 3. AppInit
    if prev.get("appinit") != cur.get("appinit"):
        out.append(_f("PS003", "high", "AppInit_DLLs 配置被修改",
                      f"原 {prev.get('appinit')} → 新 {cur.get('appinit')}"))
    # 4. IFEO
    pi, ci = prev.get("ifeo") or {}, cur.get("ifeo") or {}
    for k, v in ci.items():
        if pi.get(k) != v:
            out.append(_f("PS004", "high", "IFEO Debugger 被写入/修改",
                          f"{k} Debugger={v}"))
    # 5. COM
    pc, cc = prev.get("com") or {}, cur.get("com") or {}
    for k, v in cc.items():
        if k not in pc or pc.get(k) != v:
            raw = str((v or {}).get("raw") or (v or {}).get("path") or (v or {}).get("exe") or "")
            lvl = "high" if _com_suspicious(v) else "medium"
            out.append(_f("PS005", lvl, "HKCU COM 劫持新增/变化",
                          f"{k} → {raw}（原 {pc.get(k)}）"))
    # 6. Startup
    ps, cs = set(prev.get("startup") or []), set(cur.get("startup") or [])
    for fp in sorted(cs - ps):
        out.append(_f("PS006", "medium", "启动文件夹新增文件", fp))
    # 7. Browser extension
    pb, cb = prev.get("browser_ext") or {}, cur.get("browser_ext") or {}
    for k, v in cb.items():
        if k not in pb or (pb.get(k) or {}).get("version") != (v or {}).get("version"):
            danger = set((v or {}).get("dangerous") or [])
            lvl = "high" if danger & DANGEROUS_PERMS else "medium"
            out.append(_f("PS007", lvl, "浏览器扩展新增/更新",
                          f"{v.get('browser')} {v.get('name')} ({k}) v{v.get('version')} 高危权限：{sorted(danger)}"))
    # 8. WMI
    pwmi = prev.get("wmi") or {}
    cwmi = cur.get("wmi") or {}
    if cwmi.get("cmdline") != pwmi.get("cmdline") or cwmi.get("script") != pwmi.get("script"):
        out.append(_f("PS008", "critical", "WMI 事件消费者新增/变化",
                      f"cmd={cwmi.get('cmdline')} script={cwmi.get('script')}"))
    elif (cwmi.get("filters") != pwmi.get("filters") or cwmi.get("bindings") != pwmi.get("bindings")):
        out.append(_f("PS008", "high", "WMI 事件订阅过滤器/绑定变化",
                      f"filters={cwmi.get('filters')} bindings={cwmi.get('bindings')}"))
    # 9. BITS
    # 旧基线没有 tasks 键（升级迁移）：首轮只把现有任务纳入基线，不报“新增”，避免误报全盘任务
    if "tasks" in prev:
        pt, ct = prev.get("tasks") or {}, cur.get("tasks") or {}
        for k, v in ct.items():
            if k in pt:
                continue
            act = str((v or {}).get("action") or "")
            lvl = "high" if _cmd_risky(act) else "medium"
            out.append(_f("PS010", lvl, "计划任务新增", f"{k} -> {act[:300]}",
                          "新增计划任务可能是软件安装或持久化；请核对任务动作与创建来源，未知任务请禁用并删除"))
    if "tasks" in prev:
        _pt2, _ct2 = prev.get("tasks") or {}, cur.get("tasks") or {}
        for _k, _v in _ct2.items():
            _ov = _pt2.get(_k)
            if not isinstance(_ov, dict):
                continue
            _oa = str(_ov.get("action") or "")
            _na = str((_v or {}).get("action") or "")
            if _na and _oa != _na:
                _lvl = "high" if (_cmd_risky(_na) or _cmd_risky(_oa)) else "medium"
                out.append(_f("PS011", _lvl, "计划任务被修改", f"{_k} -> {_na[:300]}",
                              "既有计划任务动作被修改可能是持久化或劫持；请核对任务动作与创建来源"))
    if "services" in prev:
        _psv, _csv = prev.get("services") or {}, cur.get("services") or {}
        for _k, _v in _csv.items():
            _v = _v or {}
            _img = str(_v.get("image") or "")
            _is_drv = bool(int(_v.get("type") or 0) & 3)
            _risky = _cmd_risky(_img) or any(m in _img.lower() for m in WRITABLE_MARKERS)
            _ov = _psv.get(_k)
            if not isinstance(_ov, dict):
                _lvl = "high" if (_is_drv or _risky) else "medium"
                out.append(_f("PS012", _lvl, "系统服务/驱动注册新增", f"{_k} -> {_img[:300]}",
                              "新增服务/驱动可能是软件安装或持久化；请核对 ImagePath 与数字签名来源"))
            elif str(_ov.get("image") or "") != _img or int(_ov.get("type") or 0) != int(_v.get("type") or 0):
                _lvl = "high" if (_is_drv or _risky) else "medium"
                out.append(_f("PS013", _lvl, "系统服务/驱动注册被修改",
                              f"{_k} -> {_img[:300]} (原 {str(_ov.get('image') or '')[:160]})",
                              "服务/驱动注册表项被修改可能是持久化或劫持；请核对来源"))
    pbits, cbits = prev.get("bits") or [], cur.get("bits") or []
    seen_p = {(b.get("name"), b.get("owner")) for b in pbits if isinstance(b, dict)}
    for b in cbits:
        if not isinstance(b, dict):
            continue
        if (b.get("name"), b.get("owner")) not in seen_p:
            out.append(_f("PS009", "low", "BITS 后台传输任务新增",
                          f"{b.get('name')} state={b.get('state')} owner={b.get('owner')}",
                          "后台传输任务变化噪声较大，仅面板展示不进入告警时间线；如来源未知请人工核查"))
    return out


class PersistScanner:
    def __init__(self, baseline_file: str | None = None, collector=None):
        self.baseline_file = baseline_file or paths.secure_state_file("persist_baseline.json")
        self._collector = collector or collect_snapshot
        self.prev: dict | None = None
        self.initialized = False
        self.last_scan = 0.0
        self.last_error = ""
        self.last_findings: list[dict] = []
        self.total = 0
        self._seen: set[str] = set()
        self._loaded = False
        self.last_collect_ms = 0

    def _load(self):
        if self._loaded:
            return
        self._loaded = True
        try:
            with open(self.baseline_file, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                self.prev = d
                self.initialized = True
        except Exception:
            self.prev = None
            self.initialized = False

    def _save(self, cur: dict):
        try:
            os.makedirs(os.path.dirname(self.baseline_file), exist_ok=True)
            tmp = self.baseline_file + ".tmp.%d" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(cur, f, ensure_ascii=False, separators=(",", ":"))
            os.replace(tmp, self.baseline_file)
            return True
        except Exception:
            return False

    def poll(self, force: bool = True) -> list[dict]:
        self._load()
        t0 = time.time()
        try:
            cur = self._collector()
            if not isinstance(cur, dict):
                raise ValueError("collector 返回非 dict")
        except Exception as e:
            self.last_error = f"collect: {e}"[:200]
            return []
        self.last_collect_ms = int((time.time() - t0) * 1000)
        findings = diff_snapshots(self.prev, cur)
        new = []
        for f in findings:
            key = f.get("rule_id", "") + "|" + str(f.get("evidence", ""))[:200]
            if key in self._seen:
                continue
            self._seen.add(key)
            new.append(f)
        self._save(cur)
        self.prev = cur
        self.initialized = True
        self.last_scan = time.time()
        self.last_error = ""
        if new:
            self.last_findings = (new + self.last_findings)[:60]
            self.total += len(new)
        return new

    def status(self) -> dict:
        self._load()
        cur = self.prev or {}

        def _c(name):
            x = cur.get(name)
            return len(x) if hasattr(x, "__len__") else 0

        return {
            "initialized": self.initialized,
            "last_scan": self.last_scan,
            "collect_ms": self.last_collect_ms,
            "last_error": self.last_error,
            "counts": {
                "run": _c("run"), "startup": _c("startup"), "com": _c("com"),
                "browser_ext": _c("browser_ext"), "ifeo": _c("ifeo"),
                "wmi_filters": len((cur.get("wmi") or {}).get("filters") or []),
                "wmi_consumers": len((cur.get("wmi") or {}).get("cmdline") or []) + len((cur.get("wmi") or {}).get("script") or []),
                "bits": len(cur.get("bits") or []),
                "tasks": len(cur.get("tasks") or {}),
                "services": len(cur.get("services") or {}),
            },
            "total_findings": self.total,
            "findings": list(self.last_findings[:30]),
        }
