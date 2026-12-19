# -*- coding: utf-8 -*-
"""Microsoft Defender 守护（强制开启 + 扫描看护 + 服务/策略快速回滚 + 与看门狗互保）

分两层：
1) 独立保护进程 `pythonw app/defguard.py --run`（看门狗负责拉起与看护，它也看护看门狗）：
   · 不启动 PowerShell/子进程（除补拉看门狗）——只用 Win32 SCM API / 注册表 / psutil：
       - 每约 1.2 秒检查并拉起 WinDefend / WdNisSvc / Sense / SecurityHealthService；
       - 删除病毒写进 Policies\\Microsoft\\Windows Defender 的禁用策略值；
       - 检查 MsMpEng 等 Defender 核心进程是否在；服务停了立刻 StartService；
   · 看门狗不在了且没有 watchdog.pause → 补拉 watchdog.py --run（被结束也能互相拉起）。
   · 状态写 defguard_agent.json，日志写 defguard.log；`watchdog.pause` 出现时退出（正常停止）。
2) 主程序里的守护线程（PowerShell 统一走 winapi.run_ps，登记为自家子进程，不吃自家规则：
   · 每 20 秒查询 Get-MpComputerStatus / Get-MpPreference；发现实时保护/行为监控/IOAV 被关或
     WinDefend 服务被停 → 执行强制开启脚本（清禁用策略、拉起服务、Set-MpPreference 全开）并写时间线告警；
   · 扫描看护：默认每 12 小时（启动后约 45 秒首次）拉起 `MpCmdRun.exe -Scan -ScanType 1` 快速扫描；
     退出码非成功（被杀/异常）→ 自动重新拉起（最多 3 次）并告警；不主动结束任何微软进程/扫描。

诚实边界：
   · 无法给用户态进程加“杀不死”属性；Microsoft Defender 核心由 Windows PPL 保护（普通/管理员进程
     taskkill 本就会失败），本模块负责的是“被关掉/停服务/改策略后几秒内强制拉回 + 扫描被终止就重启”。
   · 内核准入攻击（BYOVD 驱动杀 PPL、关闭 Tamper Protection 后改注册表）用户态无法绝对阻止；
     能做的都做了，且不会把本工具进程设成 CriticalProcess（那会蓝屏）。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import glob
import json
import os
import subprocess
import sys
import time
import winreg

import paths

DATA_DIR = paths.DATA_DIR
PID_FILE = os.path.join(DATA_DIR, "defguard.pid")
AGENT_FILE = os.path.join(DATA_DIR, "defguard_agent.json")
LOG_FILE = os.path.join(DATA_DIR, "defguard.log")
PAUSE_FILE = paths.PAUSE_FILE
WATCHDOG_PID_FILE = os.path.join(DATA_DIR, "watchdog.pid")

SERVICES = ("WinDefend", "WdNisSvc", "Sense", "SecurityHealthService")
SCAN_INTERVAL = 12 * 3600.0
SCAN_FIRST_DELAY = 45.0
SCAN_RETRY_MAX = 3
CREATE_NO_WINDOW = 0x08000000
AGENT_MUTEX = "Global\\SilverFoxSentinelDefGuard"
AGENT_INTERVAL = 1.2

# Microsoft Defender ASR（Attack Surface Reduction）规则 —— 由 Windows 内核 WdFilter 执行。
# 全部经本机实测 Add-MpPreference 可启用；守护线程检测到被关闭会重新启用。
# 共 12 条（10 条核心 + USB 未签名程序 + 邮件/Webmail 可执行内容）。
ASR_RULES = (
    ("56a863a9-875e-4185-98a7-b882c64b5ce5", "拦截滥用易受攻击的已签名驱动（BYOVD）"),
    ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "拦截从 LSASS 窃取凭据"),
    ("e6db77e5-3df2-4cf1-b95a-636979351e5b", "拦截通过 WMI 事件订阅持久化"),
    ("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "拦截所有 Office 应用创建子进程"),
    ("3b576869-a4ec-4529-8536-b80a7769e899", "拦截 Office 应用创建可执行内容"),
    ("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "拦截 Office 应用向其他进程注入代码"),
    ("92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "拦截 Office 宏调用 Win32 API"),
    ("7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "拦截 Adobe Reader 创建子进程"),
    ("d3e037e1-3eb8-44c8-a917-57927947596d", "拦截 JS/VBS 脚本启动下载的可执行内容"),
    ("33ddedf1-c6e0-47cb-833e-de6133960387", "拦截将机器重启进安全模式"),
    ("b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "拦截从 USB 运行不受信任或未签名的程序"),
    ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "拦截来自电子邮件客户端和 Webmail 的可执行内容"),
)
ASR_IDS = tuple(x[0] for x in ASR_RULES)


def asr_status(st) -> tuple[int, list[str]]:
    """返回 (已启用阻断的规则数, 未启用/仅审计的规则 ID 列表)。"""
    cur = {}
    for r in (st or {}).get("asr") or []:
        if isinstance(r, dict):
            try:
                cur[str(r.get("id") or "").lower()] = int(r.get("action") or 0)
            except Exception:
                pass
    missing = [i for i in ASR_IDS if cur.get(i) != 1]
    return len(ASR_IDS) - len(missing), missing

_POLICY_KEYS = [
    (r"SOFTWARE\Policies\Microsoft\Windows Defender",
     ("DisableAntiSpyware", "DisableAntiVirus")),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
     ("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection",
      "DisableScriptScanning")),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender\Scan",
     ("DisableArchiveScanning", "DisableEmailScanning", "DisableRemovableDriveScanning",
      "DisableBlockAtFirstSeen", "DisableScanningNetworkFiles", "DisableCatchupQuickScan",
      "DisableCatchupFullScan", "DisableScheduledScanning")),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender\NIS",
     ("DisableIntrusionPreventionSystem",)),
    (r"SOFTWARE\Microsoft\Windows Defender",
     ("DisableAntiSpyware",)),
]


# ============================================================ 通用
def _read_json(path: str, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _write_json(path: str, obj) -> bool:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
        return True
    except Exception:
        return False


def read_agent():
    d = _read_json(AGENT_FILE, None)
    return d if isinstance(d, dict) else None


def _log(msg: str):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        try:
            if os.path.getsize(LOG_FILE) > 512 * 1024:
                with open(LOG_FILE, "w", encoding="utf-8"):
                    pass
        except Exception:
            pass
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S") + "  " + str(msg)[:500] + "\n")
    except Exception:
        pass


def _pythonw_exe() -> str:
    def _prefer(p: str) -> str:
        p = (p or "").strip().strip('"')
        if not p:
            return ""
        if os.path.basename(p).lower() == "pythonw.exe":
            return p if os.path.isfile(p) else ""
        if os.path.isfile(p):
            cand = os.path.join(os.path.dirname(p), "pythonw.exe")
            return cand if os.path.isfile(cand) else p
        return ""

    for base in (paths.PROGRAM_DIR, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))):
        try:
            raw = open(os.path.join(base, "python_path.txt"), "r", encoding="utf-8").read().strip()
            w = _prefer(raw)
            if w:
                return os.path.normpath(w)
        except Exception:
            pass
    return os.path.normpath(_prefer(sys.executable or "") or (sys.executable or ""))


def _norm_path(p) -> str:
    try:
        s = str(p or "").strip().strip('"')
        return os.path.normcase(os.path.abspath(s)) if s else ""
    except Exception:
        return ""


def _expected_pythonw() -> set:
    """本工具启动子进程时可能使用的 pythonw 绝对路径（来自安装目录/恢复副本 python_path.txt）。"""
    out = set()

    def _prefer(p: str) -> str:
        p = (p or "").strip().strip('"')
        if not p:
            return ""
        if os.path.basename(p).lower() == "pythonw.exe":
            return p if os.path.isfile(p) else ""
        if os.path.isfile(p):
            c = os.path.join(os.path.dirname(p), "pythonw.exe")
            return c if os.path.isfile(c) else p
        return ""

    for base in (paths.PROGRAM_DIR, os.path.join(DATA_DIR, "recovery")):
        try:
            raw = open(os.path.join(base, "python_path.txt"), "r", encoding="utf-8").read().strip()
            w = _prefer(raw)
            if w:
                out.add(_norm_path(w))
        except Exception:
            pass
    try:
        w = _pythonw_exe()
        if w:
            out.add(_norm_path(w))
    except Exception:
        pass
    # venv 启动器 stub 会再派生受保护运行时 pythonw，子进程 cmdline[0] 为 runtime 路径（红队 R01）
    try:
        out.add(_norm_path(os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData",
                                        "SilverFoxSentinelRuntime", "pythonw.exe")))
    except Exception:
        pass
    out.discard("")
    return out


def _expected_scripts(name: str) -> set:
    rel = os.path.join("app", name) if name.endswith("defguard.py") else name
    out = set()
    for base in (paths.PROGRAM_DIR, os.path.join(DATA_DIR, "recovery")):
        n = _norm_path(os.path.join(base, rel))
        if n:
            out.add(n)
    return out


def _pid_alive(pid: int, script: str = "") -> bool:
    """严格校验 PID 指向的确实是本工具的脚本进程（防数据目录里的 PID 文件被伪造）。

    红队 F3：普通用户曾可写 defguard.pid/watchdog.pid 指向 `python -c sleep defguard.py` 假进程，
    让主程序/看门狗/计划任务都误以为守护进程还活着。现在要求：
      - 可执行文件必须是 python_path.txt 里的 pythonw/python；
      - argv[1] 必须是本工具安装目录或恢复副本里的对应脚本绝对路径；
      - 带 --run。
    """
    try:
        pid = int(pid or 0)
        if pid <= 4:
            return False
        import psutil
        p = psutil.Process(pid)
        if p.status() == psutil.STATUS_ZOMBIE:
            return False
        if script:
            cmd = list(p.cmdline() or [])
            if len(cmd) < 2:
                return False
            exe = str(cmd[0] or "")
            if os.path.basename(exe).lower() not in ("pythonw.exe", "python.exe"):
                return False
            if _norm_path(exe) not in _expected_pythonw():
                return False
            if _norm_path(cmd[1]) not in _expected_scripts(script):
                return False
            if "--run" not in [str(x) for x in cmd[2:]]:
                return False
        return True
    except Exception:
        return False


def agent_alive() -> bool:
    try:
        pid = int(open(PID_FILE, "r", encoding="ascii").read().strip())
    except Exception:
        return False
    return _pid_alive(pid, "defguard.py")


def _guard_enabled() -> bool:
    try:
        import settings as _settings
        return bool(_settings.load().get("guard", True))
    except Exception:
        return True


def ensure_agent_running(register_pid=None) -> bool:
    """看门狗/主程序调用：独立保护进程 defguard 不在就拉起。"""
    try:
        if not _guard_enabled():
            return False
        if agent_alive():
            return False
        script = os.path.join(paths.APP_DIR, "defguard.py")
        pyw = _pythonw_exe()
        if not os.path.isfile(script) or not pyw or not os.path.isfile(pyw):
            return False
        p = subprocess.Popen([pyw, script, "--run"], cwd=paths.PROGRAM_DIR,
                             env=paths.safe_python_env(),
                             creationflags=CREATE_NO_WINDOW, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            import winapi as _wa2
            _wa2.harden_process_acl(p.pid)
        except Exception:
            pass
        if callable(register_pid):
            try:
                register_pid(p.pid)
            except Exception:
                pass
        return True
    except Exception:
        return False


# ============================================================ 快速层（SCM / 注册表，不 spawn 子进程）
class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [("dwServiceType", wt.DWORD), ("dwCurrentState", wt.DWORD),
                ("dwControlsAccepted", wt.DWORD), ("dwWin32ExitCode", wt.DWORD),
                ("dwServiceSpecificExitCode", wt.DWORD), ("dwCheckPoint", wt.DWORD),
                ("dwWaitHint", wt.DWORD)]


_adv = ctypes.WinDLL("advapi32", use_last_error=True)
_SC_HANDLE = wt.HANDLE
_adv.OpenSCManagerW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
_adv.OpenSCManagerW.restype = _SC_HANDLE
_adv.OpenServiceW.argtypes = [_SC_HANDLE, wt.LPCWSTR, wt.DWORD]
_adv.OpenServiceW.restype = _SC_HANDLE
_adv.QueryServiceStatus.argtypes = [_SC_HANDLE, ctypes.POINTER(_SERVICE_STATUS)]
_adv.QueryServiceStatus.restype = wt.BOOL
_adv.StartServiceW.argtypes = [_SC_HANDLE, wt.DWORD, ctypes.c_void_p]
_adv.StartServiceW.restype = wt.BOOL
_adv.ChangeServiceConfigW.argtypes = [_SC_HANDLE, wt.DWORD, wt.DWORD, wt.DWORD, wt.LPCWSTR,
                                      wt.LPCWSTR, ctypes.c_void_p, wt.LPCWSTR, wt.LPCWSTR,
                                      wt.LPCWSTR, wt.LPCWSTR]
_adv.ChangeServiceConfigW.restype = wt.BOOL
_adv.CloseServiceHandle.argtypes = [_SC_HANDLE]
_adv.CloseServiceHandle.restype = wt.BOOL

SC_MANAGER_CONNECT = 0x0001
SERVICE_QUERY_STATUS = 0x0004
SERVICE_START = 0x0010
SERVICE_CHANGE_CONFIG = 0x0002
SERVICE_NO_CHANGE = 0xFFFFFFFF
SERVICE_AUTO_START = 2
SERVICE_RUNNING = 4
SERVICE_STOPPED = 1
SERVICE_START_PENDING = 2
_STATE_ZH = {1: "已停止", 2: "启动中", 3: "停止中", 4: "运行中", 5: "继续中", 6: "暂停中", 7: "已暂停",
             "missing": "服务不存在"}


def ensure_services_fast() -> dict:
    """SCM 直连：服务被停/被禁用 → 改自动启动并 StartService。返回 {服务名: 状态}。"""
    out = {}
    try:
        scm = _adv.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
    except Exception:
        scm = None
    if not scm:
        return {n: "no-admin" for n in SERVICES}
    try:
        for name in SERVICES:
            # ⚠️ 服务 DACL 不允许 SERVICE_CHANGE_CONFIG（即使管理员也常返回拒绝访问）；
            #    先只要 QUERY_STATUS|START，只有确实停止时才另开 CHANGE_CONFIG 尽力改自动。
            h = _adv.OpenServiceW(scm, name, SERVICE_QUERY_STATUS | SERVICE_START)
            if not h:
                h = _adv.OpenServiceW(scm, name, SERVICE_QUERY_STATUS)
            if not h:
                out[name] = "missing"
                continue
            try:
                st = _SERVICE_STATUS()
                ok = _adv.QueryServiceStatus(h, ctypes.byref(st))
                state = int(st.dwCurrentState) if ok else 0
                if state == SERVICE_STOPPED:
                    try:
                        h2 = _adv.OpenServiceW(scm, name, SERVICE_CHANGE_CONFIG)
                        if h2:
                            _adv.ChangeServiceConfigW(h2, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                                      SERVICE_NO_CHANGE, None, None, None, None,
                                                      None, None, None)
                            _adv.CloseServiceHandle(h2)
                    except Exception:
                        pass
                    _adv.StartServiceW(h, 0, None)
                    time.sleep(0.15)
                    st2 = _SERVICE_STATUS()
                    if _adv.QueryServiceStatus(h, ctypes.byref(st2)):
                        state = int(st2.dwCurrentState)
                out[name] = _STATE_ZH.get(state, "状态%d" % state)
            finally:
                _adv.CloseServiceHandle(h)
    finally:
        _adv.CloseServiceHandle(scm)
    return out


def clean_policy_registry() -> list[str]:
    """删除禁用 Defender 的策略注册表值（Policies\\Microsoft\\Windows Defender 等）。"""
    removed = []
    for keypath, names in _POLICY_KEYS:
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, keypath, 0,
                               winreg.KEY_READ | winreg.KEY_SET_VALUE)
        except FileNotFoundError:
            continue
        except Exception:
            continue
        try:
            for n in names:
                try:
                    winreg.QueryValueEx(k, n)
                except FileNotFoundError:
                    continue
                except Exception:
                    pass
                try:
                    winreg.DeleteValue(k, n)
                    removed.append(keypath + "\\" + n)
                except Exception:
                    pass
        finally:
            try:
                winreg.CloseKey(k)
            except Exception:
                pass
    return removed


def defender_procs() -> dict:
    """看 Microsoft Defender 核心进程在不在（只看，不杀）。"""
    found = {"msmpeng": False, "nissrv": False, "mpdefender": False}
    try:
        import psutil
        for p in psutil.process_iter(["name"]):
            nm = (p.info.get("name") or "").lower()
            if nm == "msmpeng.exe":
                found["msmpeng"] = True
            elif nm == "nissrv.exe":
                found["nissrv"] = True
            elif nm in ("mpdefendercoreservice.exe", "mpcmdrun.exe"):
                found["mpdefender"] = True
    except Exception:
        pass
    return found


def _watchdog_running() -> bool:
    try:
        pid = int(open(WATCHDOG_PID_FILE, "r", encoding="ascii").read().strip())
    except Exception:
        return False
    return _pid_alive(pid, "watchdog.py")


def ensure_watchdog() -> bool:
    """看门狗不在且不是用户主动停止 → 补拉 watchdog.py --run。"""
    try:
        if not _guard_enabled():
            return False
        if os.path.isfile(PAUSE_FILE) or _watchdog_running():
            return False
        base = paths.PROGRAM_DIR
        wd = os.path.join(base, "watchdog.py")
        pyw = _pythonw_exe()
        if not os.path.isfile(wd) or not pyw or not os.path.isfile(pyw):
            return False
        _wp = subprocess.Popen([pyw, wd, "--run"], cwd=base, env=paths.safe_python_env(),
                         creationflags=CREATE_NO_WINDOW,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            import winapi as _wa3
            _wa3.harden_process_acl(_wp.pid)
        except Exception:
            pass
        _log("看门狗不在运行，已由 Defender 守护进程补拉")
        return True
    except Exception:
        return False


# ============================================================ 完整查询 / 强制开启（PowerShell，经 winapi.run_ps 登记自家子进程）
_QUERY_SCRIPT = r"""
$o = [ordered]@{
  ok=$false; error='';
  service=$false; antivirus=$false; realtime=$false; behavior=$false; ioav=$false;
  tamper=$false; sig=''; exclusions=0;
  services=@(); scanExe=''; asr=@()
}
try {
  $st = Get-MpComputerStatus -ErrorAction Stop
  $o.service = [bool]$st.AMServiceEnabled
  $o.antivirus = [bool]$st.AntivirusEnabled
  $o.realtime = [bool]$st.RealTimeProtectionEnabled
  $o.behavior = [bool]$st.BehaviorMonitorEnabled
  $o.ioav = [bool]$st.IoavProtectionEnabled
  $o.tamper = [bool]$st.IsTamperProtected
  $o.sig = [string]$st.AntivirusSignatureVersion
  $o.ok = $true
} catch { $o.error = [string]$_.Exception.Message }
try {
  $m0 = Get-MpPreference -ErrorAction SilentlyContinue
  $ids = @($m0.AttackSurfaceReductionRules_Ids)
  $acts = @($m0.AttackSurfaceReductionRules_Actions)
  $arr = @()
  for ($i = 0; $i -lt $ids.Count; $i++) {
    if ($ids[$i]) { $arr += [pscustomobject]@{ id=[string]$ids[$i]; action=[int]$acts[$i] } }
  }
  $o.asr = $arr
} catch {}
try {
  $o.services = @(Get-Service -Name WinDefend,WdNisSvc,Sense,SecurityHealthService -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{ name=[string]$_.Name; status=[string]$_.Status }
  })
} catch {}
try {
  $mp = Get-MpPreference -ErrorAction SilentlyContinue
  $o.exclusions = @($mp.ExclusionPath | Where-Object { $_ }).Count + @($mp.ExclusionProcess | Where-Object { $_ }).Count + @($mp.ExclusionExtension | Where-Object { $_ }).Count
} catch {}
try {
  $plat = Get-ChildItem (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform') -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
  if ($plat) {
    $c = Join-Path $plat.FullName 'MpCmdRun.exe'
    if (Test-Path -LiteralPath $c) { $o.scanExe = [string]$c }
  }
  if (-not $o.scanExe) {
    $c = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (Test-Path -LiteralPath $c) { $o.scanExe = [string]$c }
  }
} catch {}
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $o -Compress -Depth 5))
"""

_ENFORCE_SCRIPT = r"""
$o = [ordered]@{
  ok=$false; error=''; policy_removed=@(); services=@(); prefs=@(); errors=@();
  service=$false; antivirus=$false; realtime=$false; behavior=$false; ioav=$false; tamper=$false;
  asr_applied=@(); asr_failed=@()
}
$policyKeys = @(
  @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender', @('DisableAntiSpyware','DisableAntiVirus')),
  @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', @('DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableIOAVProtection','DisableScriptScanning')),
  @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Scan', @('DisableArchiveScanning','DisableEmailScanning','DisableRemovableDriveScanning','DisableBlockAtFirstSeen','DisableScanningNetworkFiles','DisableCatchupQuickScan','DisableCatchupFullScan','DisableScheduledScanning')),
  @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\NIS', @('DisableIntrusionPreventionSystem')),
  @('HKLM:\SOFTWARE\Microsoft\Windows Defender', @('DisableAntiSpyware'))
)
foreach ($grp in $policyKeys) {
  $k = [string]$grp[0]; $names = $grp[1]
  if (Test-Path -LiteralPath $k) {
    foreach ($n in $names) {
      try {
        $v = Get-ItemProperty -LiteralPath $k -Name $n -ErrorAction SilentlyContinue
        if ($null -ne $v) {
          Remove-ItemProperty -LiteralPath $k -Name $n -Force -ErrorAction Stop
          $o.policy_removed += ($k + '\' + [string]$n)
        }
      } catch { $o.errors += ('policy ' + [string]$n + ': ' + [string]$_.Exception.Message) }
    }
  }
}
foreach ($svc in @('WinDefend','WdNisSvc','Sense','SecurityHealthService')) {
  $r = [ordered]@{ name=[string]$svc; ok=$false; running=$false; error='' }
  try {
    try { Set-Service -Name $svc -StartupType Automatic -ErrorAction Stop } catch { $r.error = 'startup: ' + [string]$_.Exception.Message }
    $s = Get-Service -Name $svc -ErrorAction Stop
    if ($s.Status -ne 'Running') { Start-Service -Name $svc -ErrorAction Stop }
    $s2 = Get-Service -Name $svc -ErrorAction SilentlyContinue
    $r.running = [bool]($s2 -and $s2.Status -eq 'Running')
    $r.ok = $r.running
    if (-not $r.running -and -not $r.error) { $r.error = 'not running' }
  } catch { if (-not $r.error) { $r.error = [string]$_.Exception.Message } }
  $o.services += [pscustomobject]$r
}
$prefs = [ordered]@{
  DisableRealtimeMonitoring = $false
  DisableBehaviorMonitoring = $false
  DisableIOAVProtection = $false
  DisableScriptScanning = $false
  DisableBlockAtFirstSeen = $false
  DisableArchiveScanning = $false
  DisableEmailScanning = $false
  DisableRemovableDriveScanning = $false
  DisableIntrusionPreventionSystem = $false
  MAPSReporting = 2
  PUAProtection = 1
}
foreach ($key in @($prefs.Keys)) {
  $r = [ordered]@{ name=[string]$key; ok=$false; error='' }
  try {
    $h = @{}; $h[[string]$key] = $prefs[$key]
    Set-MpPreference @h -ErrorAction Stop
    $r.ok = $true
  } catch { $r.error = [string]$_.Exception.Message }
  $o.prefs += [pscustomobject]$r
}
# 3b) 重新启用 ASR 内核规则（防 BYOVD / LSASS 窃取 / WMI 持久化 / Office / 脚本 / 安全模式重启）
$asrRules = @('56a863a9-875e-4185-98a7-b882c64b5ce5','9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2','e6db77e5-3df2-4cf1-b95a-636979351e5b','d4f940ab-401b-4efc-aadc-ad5f3c50688a','3b576869-a4ec-4529-8536-b80a7769e899','75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84','92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b','7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c','d3e037e1-3eb8-44c8-a917-57927947596d','33ddedf1-c6e0-47cb-833e-de6133960387','b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4','be9ba2d9-53ea-4cdc-84e5-9b1eeee46550')
foreach ($id in $asrRules) {
  try {
    Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions Enabled -ErrorAction Stop
    $o.asr_applied += $id
  } catch { $o.asr_failed += ($id + ': ' + [string]$_.Exception.Message) }
}
try {
  $st = Get-MpComputerStatus -ErrorAction Stop
  $o.service = [bool]$st.AMServiceEnabled
  $o.antivirus = [bool]$st.AntivirusEnabled
  $o.realtime = [bool]$st.RealTimeProtectionEnabled
  $o.behavior = [bool]$st.BehaviorMonitorEnabled
  $o.ioav = [bool]$st.IoavProtectionEnabled
  $o.tamper = [bool]$st.IsTamperProtected
  $o.ok = [bool]($o.service -and $o.antivirus -and $o.realtime -and $o.behavior -and $o.ioav)
} catch { $o.error = [string]$_.Exception.Message }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $o -Compress -Depth 5))
"""


def _parse_res(out: str):
    for line in reversed((out or "").splitlines()):
        s = line.strip()
        if s.startswith("##RES "):
            try:
                d = json.loads(s[6:])
                if isinstance(d, dict):
                    return d
            except Exception:
                return None
    return None


def ps_query():
    """查询 Defender 状态（必须由主程序进程调用，PowerShell 才会登记为自家子进程）。"""
    try:
        import winapi
        out = winapi.run_ps(_QUERY_SCRIPT, timeout=45)
    except Exception:
        return None
    return _parse_res(out)


def ps_enforce():
    """强制开启/恢复 Microsoft Defender（清策略、拉服务、全开防护开关）。"""
    try:
        import winapi
        out = winapi.run_ps(_ENFORCE_SCRIPT, timeout=70)
    except Exception as e:
        return {"ok": False, "error": repr(e)}
    d = _parse_res(out)
    return d if isinstance(d, dict) else {"ok": False, "error": "PowerShell 无输出或超时"}


def find_scan_exe() -> str:
    base = os.path.join(os.environ.get("ProgramData", ""),
                        r"Microsoft\Windows Defender\Platform")
    cands = []
    try:
        cands += [os.path.join(d, "MpCmdRun.exe")
                  for d in sorted(glob.glob(os.path.join(base, "*")), reverse=True)]
    except Exception:
        pass
    cands += [r"C:\Program Files\Windows Defender\MpCmdRun.exe",
              r"C:\Program Files (x86)\Windows Defender\MpCmdRun.exe"]
    for c in cands:
        if os.path.isfile(c):
            return c
    return ""


def mpcmdrun_running() -> bool:
    """是否已有 Microsoft 扫描进程（MpCmdRun.exe）在跑——有就不重复启动/不打断它。"""
    try:
        import psutil
        for p in psutil.process_iter(["name"]):
            try:
                if (p.info.get("name") or "").lower() == "mpcmdrun.exe":
                    return True
            except Exception:
                continue
    except Exception:
        pass
    return False


def classify_scan_result(rc, out: str) -> str:
    """把 MpCmdRun 退出码+输出归类：clean / threat / busy / failed。

    注意：单看退出码 2 不可靠——当另一个 Defender 扫描正在进行时，MpCmdRun 也可能
    很快返回 2（本机 2026-12-18 实测踩过），所以必须先看输出/预先检测已有扫描。
    """
    s = (out or "").replace("\r", " ")
    low = s.lower()
    compact = " ".join(s.split())
    busy_markers = ("already running", "already in progress", "scan is currently running",
                    "another scan", "正在运行", "已在进行", "正在进行", "另一个扫描", "已有扫描")
    if any(m in low or m in compact for m in busy_markers):
        return "busy"
    clean_markers = ("no threats", "no threat", "found no threat", "no malware",
                     "未发现威胁", "没有发现威胁", "未检测到威胁", "未发现恶意软件")
    if rc == 0 or any(m in low or m in compact for m in clean_markers):
        return "clean"
    threat_markers = ("found the following threats", "threats were found", "threat found",
                      "threats found", "malware was found", "found malware",
                      "发现威胁", "发现以下威胁", "检测到威胁", "发现的威胁", "发现恶意软件")
    if any(m in low or m in compact for m in threat_markers):
        return "threat"
    if rc == 2:
        return "threat"
    return "failed"


# ============================================================ 独立保护进程
def agent_main() -> int:
    try:
        import winapi as _wa
        _wa.harden_process_acl()
        _wa.start_self_harden()
    except Exception:
        pass
    try:
        import settings as _settings
        if not bool(_settings.load().get("guard", True)):
            return 0
    except Exception:
        pass
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel32.CreateMutexW(None, False, AGENT_MUTEX)
    _err = kernel32.GetLastError() if handle else 0
    if not handle:
        handle = kernel32.CreateMutexW(None, False, "Local\\SilverFoxSentinelDefGuard")
        _err = kernel32.GetLastError() if handle else 0
    if not handle or _err == 183:
        return 0
    os.makedirs(DATA_DIR, exist_ok=True)
    try:
        with open(PID_FILE, "w", encoding="ascii") as f:
            f.write(str(os.getpid()))
    except Exception:
        pass
    _log("Defender 守护进程启动 (pid=%d)" % os.getpid())
    last_policy = 0.0
    last_wd = 0.0
    last_write = 0.0
    n_actions = 0
    services = {}
    policy_removed = []
    while True:
        try:
            if os.path.isfile(PAUSE_FILE):
                _log("收到停止标记，Defender 守护进程退出")
                break
            now = time.time()
            new_services = ensure_services_fast()
            if new_services != services:
                services = new_services
                _log("服务状态：" + json.dumps(services, ensure_ascii=False))
            if now - last_policy >= 2.0:
                last_policy = now
                ch = clean_policy_registry()
                if ch:
                    policy_removed = (policy_removed + ch)[-20:]
                    n_actions += len(ch)
                    _log("已清除禁用 Defender 的策略值：" + "；".join(ch))
            if now - last_wd >= 1.5:
                last_wd = now
                if ensure_watchdog():
                    n_actions += 1
            if now - last_write >= 1.5:
                last_write = now
                procs = defender_procs()
                payload = {
                    "pid": os.getpid(), "ts": now,
                    "services": services,
                    "defender_procs": procs,
                    "policy_removed": policy_removed[-10:],
                    "actions": n_actions,
                    "watchdog_alive": _watchdog_running(),
                }
                try:
                    _write_json(AGENT_FILE, payload)
                except Exception:
                    pass
        except Exception as e:
            _log("守护循环异常：%r" % (e,))
        time.sleep(AGENT_INTERVAL)
    try:
        _write_json(AGENT_FILE, {"pid": 0, "ts": time.time(), "state": "stopped"})
    except Exception:
        pass
    try:
        if os.path.isfile(PID_FILE):
            os.remove(PID_FILE)
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    if "--run" in sys.argv:
        sys.exit(agent_main())
    if "--status" in sys.argv:
        print(json.dumps({"agent": read_agent(), "alive": agent_alive()}, ensure_ascii=False, indent=1))
        sys.exit(0)
    sys.exit(0)
