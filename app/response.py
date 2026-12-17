# -*- coding: utf-8 -*-
"""超级敏感模式 · 异常流量自动应急处置

当「超级敏感模式」开启，且网络检测引擎判定出现**异常流量**
（N001–N004 / N006 等网络规则命中、流量等级 high/critical、目标为公网地址）时：

  1. 断开本机全部网络适配器（Wi-Fi / 以太网 / 虚拟网卡 / 蓝牙 PAN，Loopback 保留）；
  2. 关闭蓝牙（禁用蓝牙无线电与协议设备 + 蓝牙网卡）；
  3. 强制拉起 Windows 防火墙（确保 BFE / MpsSvc 服务运行、开启全部配置文件、
     对异常远端 IP 追加一条出站阻止规则）；
  4. 强制打开全部 Microsoft Defender 安全防护（不弹窗、不开界面）：
     拉起 WinDefend / WdNisSvc / SecurityHealthService / wscv 服务，重新打开实时保护、行为监控、
     IOAV、脚本扫描、BlockAtFirstSeen、压缩包/邮件/可移动盘扫描、云保护（MAPS）、PUA 防护；
     清除 Defender 全部排除项（路径/进程/扩展名/IP）；启动快速查杀（MpCmdRun.exe -Scan -ScanType 1）。
  5. 强制清除所有白名单：本工具的「已知项」白名单（whitelist.json）与「开发者白名单」（dev_trust.json）
     全部清空。

安全设计：
  · 一次处置只执行一次（状态落盘 response.json，执行中/已隔离期间不会重复触发）；
  · 每一步都记录「处置前状态」；设置页与 /api/response/restore 可一键恢复网络与蓝牙
    （防火墙保持开启，只移除本次追加的出站阻止规则）；
  · 非管理员运行时不会静默失败：返回明确原因，由上层写入告警时间线；
  · 管理页通过 127.0.0.1 回环访问，禁用外部网卡不影响界面与「恢复」操作；
  · 测试模式：设置环境变量 SF_RESPONSE_DRY_RUN=1 时只生成计划并写状态，不实际动系统。
"""

from __future__ import annotations

import base64
import ctypes
import ipaddress
import json
import os
import threading
import time
import traceback

import auditlog
import guard
import paths
import winapi

_LOCK = threading.RLock()
_BUSY = False
_STATE_FILE = os.path.join(paths.DATA_DIR, "response.json")

# 触发自动处置的网络规则（纯网络行为规则；N005 只是"高风险进程持有外联"，
# 可能仅由进程侧的弱特征叠加造成，为避免误断网不作为唯一触发依据）
TRIGGER_RULES = ("N001", "N002", "N003", "N004", "N006")


def _dry_run() -> bool:
    return os.environ.get("SF_RESPONSE_DRY_RUN", "") in ("1", "true", "yes")


# ---------------------------------------------------------------- 状态读写
def _load_state() -> dict:
    try:
        with open(_STATE_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            return d
    except Exception:
        pass
    return {"active": False, "actions": {}, "log": []}


def _save_state(st: dict) -> None:
    try:
        os.makedirs(os.path.dirname(_STATE_FILE), exist_ok=True)
        tmp = _STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False, indent=1)
        os.replace(tmp, _STATE_FILE)
    except Exception:
        traceback.print_exc()


def _log(st: dict, msg: str) -> None:
    try:
        st.setdefault("log", []).append(
            {"ts": round(time.time(), 1), "time": time.strftime("%H:%M:%S"), "msg": str(msg)[:400]})
        st["log"] = st["log"][-40:]
    except Exception:
        pass


def _mutate(fn):
    """短锁：读出状态 → 修改 → 写回（绝不在持有 _LOCK 时跑 PowerShell）。"""
    with _LOCK:
        st = _load_state()
        fn(st)
        _save_state(st)
        return st


def status() -> dict:
    with _LOCK:
        st = _load_state()
        return {
            "active": bool(st.get("active")),
            "busy": bool(_BUSY),
            "started_at": st.get("started_at") or 0,
            "restored_at": st.get("restored_at") or 0,
            "trigger": st.get("trigger") or {},
            "actions": st.get("actions") or {},
            "last_error": st.get("last_error") or "",
            "last_error_at": st.get("last_error_at") or 0,
            "log": st.get("log") or [],
        }


# ---------------------------------------------------------------- PowerShell 调用
def _run_ps_json(script: str, extra_env: dict | None = None, timeout: int = 90) -> dict | None:
    prefix = "$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Continue';\n"
    try:
        out = winapi.run_ps(prefix + script, timeout=timeout, extra_env=extra_env) or ""
    except Exception:
        traceback.print_exc()
        return None
    for line in reversed(out.splitlines()):
        s = line.strip()
        if s.startswith("##RES "):
            try:
                d = json.loads(s[6:])
                if isinstance(d, dict):
                    return d
            except Exception:
                pass
    return None


_PLAN_SCRIPT = r"""
$out = [ordered]@{
  adapters = @(); bluetooth = @(); firewallProfiles = @(); firewall = @(); def = [ordered]@{}
  scanExe = ''; errors = @()
}
try {
  $out.adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object {
      $_.Name -notmatch 'Loopback' -and $_.InterfaceDescription -notmatch 'Loopback' -and
      $_.Status -ne 'Disabled'
    } | ForEach-Object {
      [pscustomobject]@{ name=[string]$_.Name; desc=[string]$_.InterfaceDescription; status=[string]$_.Status }
    })
} catch { $out.errors += ('adapters: ' + [string]$_.Exception.Message) }
try {
  $out.bluetooth = @(Get-PnpDevice -Class Bluetooth -ErrorAction Stop | Where-Object {
      $_.Status -eq 'OK' -and ($_.InstanceId -like 'USB\VID_*' -or $_.InstanceId -like 'BTH\MS_*')
    } | ForEach-Object {
      [pscustomobject]@{ id=[string]$_.InstanceId; name=[string]$_.FriendlyName }
    })
} catch { $out.errors += ('bluetooth: ' + [string]$_.Exception.Message) }
try {
  $out.firewall = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
      [pscustomobject]@{ name=[string]$_.Name; enabled=[bool]$_.Enabled }
    })
  $out.firewallProfiles = @($out.firewall | ForEach-Object { $_.name })
} catch { $out.errors += ('firewall: ' + [string]$_.Exception.Message) }
try {
  $st = Get-MpComputerStatus -ErrorAction Stop
  $out.def = [ordered]@{
    service=[bool]$st.AMServiceEnabled; antivirus=[bool]$st.AntivirusEnabled;
    realtime=[bool]$st.RealTimeProtectionEnabled; antispyware=[bool]$st.AntispywareEnabled;
    sig=[string]$st.AntivirusSignatureVersion
  }
} catch { $out.errors += ('defender: ' + [string]$_.Exception.Message) }
try {
  $plat = Get-ChildItem (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform') -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
  if ($plat) {
    $c = Join-Path $plat.FullName 'MpCmdRun.exe'
    if (Test-Path -LiteralPath $c) { $out.scanExe = $c }
  }
  if (-not $out.scanExe) {
    $c = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (Test-Path -LiteralPath $c) { $out.scanExe = $c }
  }
} catch {}
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $out -Compress -Depth 6))
"""

_ISOLATE_SCRIPT = r"""
$plan = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:SF_RESP_PLAN)) | ConvertFrom-Json
$res = [ordered]@{
  adapters = @(); bluetooth = @();
  firewall = [ordered]@{ profiles = @(); rules = @(); errors = @() }
}
foreach ($n in @($plan.adapters)) {
  $r = [ordered]@{ name=[string]$n; ok=$false; error='' }
  try {
    Disable-NetAdapter -Name $n -Confirm:$false -ErrorAction Stop
    $r.ok = $true
  } catch { $r.error = [string]$_.Exception.Message }
  $res.adapters += [pscustomobject]$r
}
foreach ($id in @($plan.bluetooth)) {
  $r = [ordered]@{ id=[string]$id; ok=$false; error='' }
  try {
    Disable-PnpDevice -InstanceId $id -Confirm:$false -ErrorAction Stop
    $r.ok = $true
  } catch { $r.error = [string]$_.Exception.Message }
  $res.bluetooth += [pscustomobject]$r
}
foreach ($svc in @('BFE', 'MpsSvc')) {
  try { Set-Service -Name $svc -StartupType Automatic -ErrorAction SilentlyContinue } catch {}
  try {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($s -and $s.Status -ne 'Running') { Start-Service -Name $svc -ErrorAction Stop }
  } catch { $res.firewall.errors += ('service ' + $svc + ': ' + [string]$_.Exception.Message) }
}
foreach ($p in @($plan.firewallProfiles)) {
  $r = [ordered]@{ name=[string]$p; was=$false; ok=$false; now=$false; error='' }
  try {
    $cur = Get-NetFirewallProfile -Name $p -ErrorAction Stop
    $r.was = [bool]$cur.Enabled
    Set-NetFirewallProfile -Name $p -Enabled True -ErrorAction Stop
    $r.now = [bool](Get-NetFirewallProfile -Name $p -ErrorAction Stop).Enabled
    $r.ok = $r.now
  } catch { $r.error = [string]$_.Exception.Message }
  $res.firewall.profiles += [pscustomobject]$r
}
if ($plan.ruleName) {
  try {
    Remove-NetFirewallRule -DisplayName ([string]$plan.ruleName) -ErrorAction SilentlyContinue
    if ($plan.blockIp) {
      New-NetFirewallRule -DisplayName ([string]$plan.ruleName) -Direction Outbound -RemoteAddress ([string]$plan.blockIp) -Action Block -Profile Any -ErrorAction Stop | Out-Null
      $res.firewall.rules += [pscustomobject]@{ name=[string]$plan.ruleName; ip=[string]$plan.blockIp; ok=$true }
    }
  } catch { $res.firewall.errors += ('rule: ' + [string]$_.Exception.Message) }
}
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 6))
"""

_DEFENDER_SCRIPT = r"""
$plan = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:SF_RESP_PLAN)) | ConvertFrom-Json
$res = [ordered]@{
  ok=$false; service=$false; antivirus=$false; realtime=$false;
  services=@(); preferences=@();
  exclusions_removed=[ordered]@{ paths=@(); processes=@(); extensions=@(); ips=@() };
  exclusions_remaining=[ordered]@{ paths=0; processes=0; extensions=0; ips=0 };
  scan_exe=[string]$plan.scanExe; scan_started=$false; error=''
}
# 1) 拉起所有安全相关服务（静默，无弹窗；受保护服务已运行时不需要改启动类型）
foreach ($svc in @('WinDefend', 'WdNisSvc', 'SecurityHealthService', 'wscsvc')) {
  $r = [ordered]@{ name=[string]$svc; ok=$false; running=$false; startup_set=$false; error='' }
  try {
    $s = Get-Service -Name $svc -ErrorAction Stop
    if ($s.Status -ne 'Running') { Start-Service -Name $svc -ErrorAction Stop }
    $s2 = Get-Service -Name $svc -ErrorAction SilentlyContinue
    $r.running = [bool]($s2 -and $s2.Status -eq 'Running')
    $r.ok = $r.running
    if (-not $r.running) { $r.error = 'not running' }
  } catch { $r.error = [string]$_.Exception.Message }
  try { Set-Service -Name $svc -StartupType Automatic -ErrorAction Stop; $r.startup_set = $true }
  catch { if (-not $r.error) { $r.error = 'startup: ' + [string]$_.Exception.Message } }
  $res.services += [pscustomobject]$r
}
# 2) 重新打开全部 Defender 防护开关（逐个设置，某个参数老系统不支持不影响其他）
$prefs = [ordered]@{
  DisableRealtimeMonitoring = $false
  DisableBehaviorMonitoring = $false
  DisableIOAVProtection = $false
  DisableScriptScanning = $false
  DisableBlockAtFirstSeen = $false
  DisableArchiveScanning = $false
  DisableEmailScanning = $false
  DisableRemovableDriveScanning = $false
  MAPSReporting = 2
  PUAProtection = 1
}
foreach ($k in @($prefs.Keys)) {
  $r = [ordered]@{ name=[string]$k; ok=$false; error='' }
  try {
    $h = @{}
    $h[[string]$k] = $prefs[$k]
    Set-MpPreference @h -ErrorAction Stop
    $r.ok = $true
  } catch { $r.error = [string]$_.Exception.Message }
  $res.preferences += [pscustomobject]$r
}
# 3) 强制清除 Defender 全部排除项（木马的"白名单"）
$mp = Get-MpPreference -ErrorAction SilentlyContinue
foreach ($p in @($mp.ExclusionPath)) {
  if ($p) { try { Remove-MpPreference -ExclusionPath ([string]$p) -ErrorAction Stop; $res.exclusions_removed.paths += [string]$p } catch {} }
}
foreach ($p in @($mp.ExclusionProcess)) {
  if ($p) { try { Remove-MpPreference -ExclusionProcess ([string]$p) -ErrorAction Stop; $res.exclusions_removed.processes += [string]$p } catch {} }
}
foreach ($p in @($mp.ExclusionExtension)) {
  if ($p) { try { Remove-MpPreference -ExclusionExtension ([string]$p) -ErrorAction Stop; $res.exclusions_removed.extensions += [string]$p } catch {} }
}
foreach ($p in @($mp.ExclusionIpAddress)) {
  if ($p) { try { Remove-MpPreference -ExclusionIpAddress ([string]$p) -ErrorAction Stop; $res.exclusions_removed.ips += [string]$p } catch {} }
}
$mp2 = Get-MpPreference -ErrorAction SilentlyContinue
$res.exclusions_remaining.paths = @($mp2.ExclusionPath | Where-Object { $_ }).Count
$res.exclusions_remaining.processes = @($mp2.ExclusionProcess | Where-Object { $_ }).Count
$res.exclusions_remaining.extensions = @($mp2.ExclusionExtension | Where-Object { $_ }).Count
$res.exclusions_remaining.ips = @($mp2.ExclusionIpAddress | Where-Object { $_ }).Count
# 4) 防护状态 + 启动快速查杀（静默后台）
try {
  $st = Get-MpComputerStatus -ErrorAction Stop
  $res.service = [bool]$st.AMServiceEnabled
  $res.antivirus = [bool]$st.AntivirusEnabled
  $res.realtime = [bool]$st.RealTimeProtectionEnabled
  if ($plan.scanExe -and (Test-Path -LiteralPath ([string]$plan.scanExe))) {
    Start-Process -FilePath ([string]$plan.scanExe) -ArgumentList @('-Scan', '-ScanType', '1') -WindowStyle Hidden -ErrorAction Stop
    $res.scan_started = $true
  }
  $res.ok = [bool]($res.service -or $res.antivirus)
} catch { $res.error = [string]$_.Exception.Message }
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 6))
"""

_RESTORE_SCRIPT = r"""
$plan = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:SF_RESP_PLAN)) | ConvertFrom-Json
$res = [ordered]@{ bluetooth=@(); adapters=@(); rules=@() }
foreach ($id in @($plan.bluetooth)) {
  $r = [ordered]@{ id=[string]$id; ok=$false; error='' }
  try {
    $dev = Get-PnpDevice -InstanceId ([string]$id) -ErrorAction SilentlyContinue
    if ($dev -and $dev.Status -eq 'OK') { $r.ok = $true }
    else {
      Enable-PnpDevice -InstanceId ([string]$id) -Confirm:$false -ErrorAction Stop
      $r.ok = $true
    }
  } catch { $r.error = [string]$_.Exception.Message }
  $res.bluetooth += [pscustomobject]$r
}
if (@($plan.bluetooth).Count -gt 0) { Start-Sleep -Milliseconds 900 }
foreach ($n in @($plan.adapters)) {
  $r = [ordered]@{ name=[string]$n; ok=$false; error=''; status='' }
  for ($i = 0; $i -lt 6; $i++) {
    $a = Get-NetAdapter -Name ([string]$n) -ErrorAction SilentlyContinue
    if ($a) {
      if ([string]$a.Status -ne 'Disabled') {
        $r.ok = $true
        $r.status = [string]$a.Status
        break
      }
      try {
        Enable-NetAdapter -Name ([string]$n) -Confirm:$false -ErrorAction Stop
        $r.ok = $true
      } catch { $r.error = [string]$_.Exception.Message }
      $a2 = Get-NetAdapter -Name ([string]$n) -ErrorAction SilentlyContinue
      if ($a2) { $r.status = [string]$a2.Status }
      break
    }
    Start-Sleep -Milliseconds 500
  }
  if (-not $r.ok -and -not $r.error) { $r.error = 'adapter not found' }
  $res.adapters += [pscustomobject]$r
}
foreach ($rn in @($plan.rules)) {
  $r = [ordered]@{ name=[string]$rn; ok=$false; error='' }
  try {
    Remove-NetFirewallRule -DisplayName ([string]$rn) -ErrorAction Stop
    $r.ok = $true
  } catch {
    if ([string]$_.Exception.Message -match 'No MSFT_NetFirewallRule') { $r.ok = $true } else { $r.error = [string]$_.Exception.Message }
  }
  $res.rules += [pscustomobject]$r
}
Write-Output ('##RES ' + (ConvertTo-Json -InputObject $res -Compress -Depth 5))
"""


def _count_entries(path: str) -> int:
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            return len(d.get("entries") or [])
    except Exception:
        pass
    return 0


def _write_json_atomic(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def _clear_tool_whitelists(dry: bool = False) -> dict:
    """强制清空本工具的全部白名单：已知项 whitelist.json + 开发者白名单 dev_trust.json。"""
    out = {"ok": True, "known_removed": 0, "dev_removed": 0, "errors": []}
    try:
        import devtrust
        import whitelist
    except Exception as e:
        out["ok"] = False
        out["errors"].append("import: " + str(e)[:120])
        return out
    for label, path, count_key in (
            ("known", getattr(whitelist, "WHITELIST_FILE", ""), "known_removed"),
            ("dev", getattr(devtrust, "FILE", ""), "dev_removed")):
        if not path:
            continue
        try:
            out[count_key] = _count_entries(path)
            if not dry:
                _write_json_atomic(path, {"version": 1, "entries": []})
        except Exception as e:
            out["ok"] = False
            out["errors"].append(label + ": " + str(e)[:120])
    return out


def _excl_count(d: dict) -> int:
    n = 0
    for key in ("paths", "processes", "extensions", "ips"):
        try:
            v = (d or {}).get(key) or []
            n += len(v) if isinstance(v, list) else 0
        except Exception:
            pass
    return n


def _plan() -> dict | None:
    return _run_ps_json(_PLAN_SCRIPT, timeout=45)


def _b64(obj) -> str:
    return base64.b64encode(json.dumps(obj, ensure_ascii=False).encode("utf-8")).decode("ascii")


# ---------------------------------------------------------------- 自动处置
def auto_respond(trigger: dict | None = None) -> dict:
    """执行应急处置（幂等：已处于 active 状态时立即返回，不重复执行）。"""
    global _BUSY
    with _LOCK:
        st = _load_state()
        if st.get("active"):
            return {"ok": True, "already": True,
                    "msg": "应急处置已处于激活状态（如需联网请先恢复网络与蓝牙）",
                    "actions": st.get("actions") or {}}
        if _BUSY:
            return {"ok": True, "already": True, "msg": "应急处置正在执行中",
                    "actions": st.get("actions") or {}}
        _BUSY = True
    try:
        if not winapi.is_admin():
            msg = "需要管理员权限才能自动断网/断蓝牙/拉起防火墙/调用 Defender"

            def _fail(st):
                st["last_error"] = msg
                st["last_error_at"] = time.time()
                _log(st, "处置失败：" + msg)
            _mutate(_fail)
            return {"ok": False, "msg": msg}
        dry = _dry_run()
        trigger = trigger or {}
        now = time.time()
        try:
            _spid = int(trigger.get("pid") or 0)
        except Exception:
            _spid = 0
        st = {
            "active": True,
            "started_at": now,
            "restored_at": 0.0,
            "trigger": trigger,
            "dry_run": dry,
            "actions": {
                "adapters": {"ok": False, "planned": [], "disabled": [], "failed": []},
                "bluetooth": {"ok": False, "planned": [], "disabled": [], "failed": []},
                "firewall": {"ok": False, "profiles": [], "rules": [], "errors": []},
                "defender": {"ok": False, "scan_started": False, "ui_opened": False},
                "whitelists": {"ok": False, "known_removed": 0, "dev_removed": 0},
                "suspended": {"pid": _spid, "ok": False, "planned": bool(_spid > 4),
                              "error": "", "resumed": None, "resume_msg": ""},
            },
            "log": [],
            "last_error": "",
        }
        _log(st, "开始应急处置：%s → %s:%s（%s）" % (
            trigger.get("name") or "?", trigger.get("rip") or "?", trigger.get("rport") or "?",
            ",".join(trigger.get("rules") or [])))
        with _LOCK:
            _save_state(st)

        # 0) 紧急挂起触发进程（冻结，不杀；恢复网络时一并恢复运行）——在断网/计划之前尽快执行
        if not dry and _spid > 4:
            ok_su, msg_su = guard.suspend_pid(_spid)

            def _susp(s):
                act = s["actions"]
                act["suspended"] = {"pid": _spid, "ok": bool(ok_su), "planned": True,
                                    "error": "" if ok_su else str(msg_su)[:160],
                                    "resumed": None, "resume_msg": ""}
                _log(s, "紧急挂起触发进程 PID %d：%s" % (_spid, msg_su))
            _mutate(_susp)

        # 1) 只读计划：先拿到要断开的网卡/蓝牙/防火墙配置，落盘后再动它们
        plan = {} if dry else _plan()
        if plan is None:
            _mutate(lambda s: s.__setitem__("last_error", "无法枚举网络适配器（PowerShell 计划步骤失败）"))
            plan = {}
        adapters = [str(a.get("name")) for a in (plan.get("adapters") or []) if a.get("name")]
        bts = [str(b.get("id")) for b in (plan.get("bluetooth") or []) if b.get("id")]
        fw_profiles = [str(x.get("name")) for x in (plan.get("firewall") or []) if x.get("name")]
        scan_exe = str(plan.get("scanExe") or "")
        block_ip = ""
        try:
            ip = ipaddress.ip_address(str(trigger.get("rip") or "").strip())
            if not ip.is_loopback:
                block_ip = str(ip)
        except Exception:
            block_ip = ""
        rule_name = ""
        if block_ip:
            rule_name = "SilverFoxSentinel-Response-Block-" + block_ip.replace(":", "_")

        def _set_plan(s):
            act = s["actions"]
            act["adapters"]["planned"] = adapters
            act["bluetooth"]["planned"] = bts
            s["plan"] = plan
        _mutate(_set_plan)

        if dry:
            wl_plan = _clear_tool_whitelists(dry=True)

            def _dry(s):
                act = s["actions"]
                act["suspended"].update({"ok": True, "planned": bool(_spid > 4), "dry_run": True})
                act["adapters"].update({"ok": True, "disabled": adapters, "dry_run": True})
                act["bluetooth"].update({"ok": True, "disabled": bts, "dry_run": True})
                act["firewall"].update({"ok": True, "profiles": fw_profiles,
                                        "rules": [rule_name] if rule_name else [], "dry_run": True})
                act["defender"].update({"ok": True, "scan_started": bool(scan_exe),
                                        "ui_opened": False, "dry_run": True, "scan_exe": scan_exe,
                                        "services": [], "preferences": [],
                                        "exclusions_removed": {}, "exclusions_remaining": {},
                                        "realtime": True})
                act["whitelists"] = dict(wl_plan)
                _log(s, "DRY-RUN：计划断开网卡 %d 个、蓝牙设备 %d 个、防火墙配置 %d 个、"
                        "打开全部 Defender 防护并清除排除项、清除白名单（已知项 %d / 开发者 %d）、Defender 查杀 %s" % (
                            len(adapters), len(bts), len(fw_profiles),
                            wl_plan.get("known_removed", 0), wl_plan.get("dev_removed", 0),
                            "是" if scan_exe else "否（未找到 MpCmdRun）"))
            _mutate(_dry)
        else:
            # 2) 断网 + 断蓝牙 + 防火墙
            iso_plan = {"adapters": adapters, "bluetooth": bts,
                        "firewallProfiles": fw_profiles, "ruleName": rule_name, "blockIp": block_ip}
            r_iso = _run_ps_json(_ISOLATE_SCRIPT,
                                 extra_env={"SF_RESP_PLAN": _b64(iso_plan)}, timeout=90)

            def _apply_iso(s):
                act = s["actions"]
                if r_iso is None:
                    act["adapters"]["error"] = "处置脚本执行失败或超时"
                    act["bluetooth"]["error"] = "处置脚本执行失败或超时"
                    act["firewall"]["errors"].append("处置脚本执行失败或超时")
                    _log(s, "隔离脚本无输出/超时")
                    return
                ra = r_iso.get("adapters") or []
                if isinstance(ra, dict):
                    ra = [ra]
                dis, fail = [], []
                for x in ra:
                    if not isinstance(x, dict):
                        continue
                    if x.get("ok"):
                        dis.append(str(x.get("name") or ""))
                    else:
                        fail.append({"name": str(x.get("name") or ""),
                                     "error": str(x.get("error") or "")[:160]})
                act["adapters"]["disabled"] = dis
                act["adapters"]["failed"] = fail
                act["adapters"]["ok"] = not fail
                rb = r_iso.get("bluetooth") or []
                if isinstance(rb, dict):
                    rb = [rb]
                bdis, bfail = [], []
                for x in rb:
                    if not isinstance(x, dict):
                        continue
                    if x.get("ok"):
                        bdis.append(str(x.get("id") or ""))
                    else:
                        bfail.append({"id": str(x.get("id") or ""),
                                      "error": str(x.get("error") or "")[:160]})
                act["bluetooth"]["disabled"] = bdis
                act["bluetooth"]["failed"] = bfail
                act["bluetooth"]["ok"] = not bfail
                rf = r_iso.get("firewall") or {}
                act["firewall"]["profiles"] = rf.get("profiles") or []
                act["firewall"]["rules"] = [r.get("name") for r in (rf.get("rules") or [])
                                            if isinstance(r, dict) and r.get("name")]
                act["firewall"]["errors"] = rf.get("errors") or []
                profs = act["firewall"]["profiles"]
                act["firewall"]["ok"] = bool(profs) and all(
                    isinstance(p, dict) and p.get("ok") for p in profs)
                _log(s, "已断开网卡 %d/%d，蓝牙设备 %d/%d，防火墙开启 %d 配置文件" % (
                    len(dis), len(adapters), len(bdis), len(bts),
                    sum(1 for p in profs if isinstance(p, dict) and p.get("ok"))))
            _mutate(_apply_iso)

            # 3) 强制清除本工具的两份白名单（已知项 + 开发者白名单）
            wl_res = _clear_tool_whitelists(dry=False)
            _mutate(lambda s: s["actions"].__setitem__("whitelists", dict(wl_res)))

            # 4) Microsoft Defender：静默拉起服务、打开全部防护、清除全部排除项、快速查杀（无弹窗）
            d_plan = {"scanExe": scan_exe}
            r_def = _run_ps_json(_DEFENDER_SCRIPT,
                                 extra_env={"SF_RESP_PLAN": _b64(d_plan)}, timeout=75)

            def _apply_def(s):
                df = s["actions"]["defender"]
                if isinstance(r_def, dict):
                    df.update({
                        "ok": bool(r_def.get("ok")), "service": bool(r_def.get("service")),
                        "antivirus": bool(r_def.get("antivirus")),
                        "realtime": bool(r_def.get("realtime")),
                        "services": r_def.get("services") or [],
                        "preferences": r_def.get("preferences") or [],
                        "exclusions_removed": r_def.get("exclusions_removed") or {},
                        "exclusions_remaining": r_def.get("exclusions_remaining") or {},
                        "scan_exe": str(r_def.get("scan_exe") or scan_exe),
                        "scan_started": bool(r_def.get("scan_started")),
                        "error": str(r_def.get("error") or ""),
                    })
                else:
                    df["error"] = "Defender 脚本执行失败或无输出"
                df["ui_opened"] = False
                ex_n = _excl_count(df.get("exclusions_removed") or {})
                prefs_ok = sum(1 for x in (df.get("preferences") or [])
                               if isinstance(x, dict) and x.get("ok"))
                _log(s, "Defender：防护开关成功 %d 项，清除排除项 %d 条，快速查杀启动=%s" % (
                    prefs_ok, ex_n, df.get("scan_started")))
            _mutate(_apply_def)

        with _LOCK:
            st = _load_state()
            st["finished_at"] = time.time()
            _save_state(st)
        try:
            auditlog.write("response", "critical", "超级敏感模式：异常流量自动应急处置", _summary(st))
        except Exception:
            pass
        return {"ok": True, "msg": "已执行应急处置", "actions": st["actions"], "trigger": trigger}
    finally:
        with _LOCK:
            _BUSY = False


def _summary(st: dict) -> str:
    a = st.get("actions") or {}
    ad = a.get("adapters") or {}
    bt = a.get("bluetooth") or {}
    fw = a.get("firewall") or {}
    df = a.get("defender") or {}
    tr = st.get("trigger") or {}
    parts = []
    parts.append("触发：%s → %s:%s（%s）" % (tr.get("name") or "?", tr.get("rip") or "?",
                                          tr.get("rport") or "?", ",".join(tr.get("rules") or [])))
    parts.append("网卡已断开 %d 个" % len(ad.get("disabled") or []))
    parts.append("蓝牙设备已禁用 %d 个" % len(bt.get("disabled") or []))
    fw_ok = sum(1 for p in (fw.get("profiles") or []) if isinstance(p, dict) and p.get("ok"))
    parts.append("防火墙已开启 %d 个配置文件%s" % (
        fw_ok, "，已阻止出站 IP：" + ",".join(fw.get("rules") or []) if fw.get("rules") else ""))
    wl = a.get("whitelists") or {}
    parts.append("已清除 Defender 排除项 %d 条" % _excl_count(df.get("exclusions_removed") or {}))
    parts.append("已清除本工具白名单：已知项 %d、开发者 %d" % (
        int(wl.get("known_removed") or 0), int(wl.get("dev_removed") or 0)))
    prefs_ok = sum(1 for x in (df.get("preferences") or []) if isinstance(x, dict) and x.get("ok"))
    parts.append("Defender 防护已重新打开（%d 项），快速查杀%s" % (
        prefs_ok, "已启动" if df.get("scan_started") else "未启动"))
    return "；".join(parts)


# ---------------------------------------------------------------- 恢复
def restore() -> dict:
    """恢复被本次处置断开的网络/蓝牙，并移除本次追加的防火墙阻止规则（防火墙保持开启）。"""
    global _BUSY
    with _LOCK:
        st = _load_state()
        if _BUSY:
            return {"ok": False, "msg": "应急处置正在执行中，请稍候再试"}
        if not st.get("active") and not (st.get("actions") or {}):
            return {"ok": False, "msg": "当前没有需要恢复的应急处置"}
        if not winapi.is_admin():
            return {"ok": False, "msg": "需要管理员权限才能恢复网络与蓝牙"}
        _BUSY = True
    try:
        act = st.get("actions") or {}
        ad = act.get("adapters") or {}
        bt = act.get("bluetooth") or {}
        fw = act.get("firewall") or {}
        # 恢复名单取「计划名单 ∪ 已确认禁用名单」，即使上次脚本超时也能恢复
        adapters = []
        for x in list(ad.get("planned") or []) + list(ad.get("disabled") or []):
            if x and x not in adapters:
                adapters.append(x)
        bts = []
        for x in list(bt.get("planned") or []) + list(bt.get("disabled") or []):
            if x and x not in bts:
                bts.append(x)
        rules = []
        for x in list(fw.get("rules") or []):
            if x and x not in rules:
                rules.append(x)
        plan = {"adapters": adapters, "bluetooth": bts, "rules": rules}
        if _dry_run():
            r = {"bluetooth": [{"id": x, "ok": True} for x in bts],
                 "adapters": [{"name": x, "ok": True} for x in adapters],
                 "rules": [{"name": x, "ok": True} for x in rules]}
        else:
            r = _run_ps_json(_RESTORE_SCRIPT, extra_env={"SF_RESP_PLAN": _b64(plan)}, timeout=90)
            if r is None:
                return {"ok": False, "msg": "恢复脚本执行失败或超时"}

        susp = act.get("suspended") or {}
        try:
            _spid = int(susp.get("pid") or 0)
        except Exception:
            _spid = 0
        resume_ok = None
        resume_msg = ""
        if (not _dry_run()) and susp.get("ok") and _spid > 4:
            resume_ok, resume_msg = guard.resume_pid(_spid)

        def _done(s):
            s["active"] = False
            s["restored_at"] = time.time()
            s["restore_result"] = r
            _log(s, "已恢复：蓝牙 %d、网卡 %d、移除防火墙规则 %d（防火墙保持开启）" % (
                len(bts), len(adapters), len(rules)))
            if resume_ok is not None:
                su = s["actions"].setdefault("suspended", {})
                su["resumed"] = bool(resume_ok)
                su["resume_msg"] = str(resume_msg)[:160]
                _log(s, "已恢复被挂起的进程 PID %d：%s" % (_spid, resume_msg))
        _mutate(_done)
        bad = []
        for sec in ("bluetooth", "adapters", "rules"):
            for x in (r.get(sec) or []):
                if isinstance(x, dict) and not x.get("ok"):
                    bad.append(str(x.get("error") or x.get("name") or x.get("id") or "")[:120])
        msg = "已恢复网络与蓝牙（防火墙保持开启）" if not bad else ("已尝试恢复，部分失败：" + "；".join(bad[:3]))
        try:
            auditlog.write("response", "info", "已恢复网络与蓝牙", msg)
        except Exception:
            pass
        return {"ok": not bad, "msg": msg, "result": r}
    finally:
        with _LOCK:
            _BUSY = False
