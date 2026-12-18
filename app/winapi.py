# -*- coding: utf-8 -*-
"""
Windows 平台底层能力封装
--------------------------------------------------
· 管理员权限判定
· PowerShell 安全调用（-EncodedCommand，彻底规避中文/引号编码问题）
· Authenticode 数字签名批量校验（含"签名有效但摘要不符"= 伪造签名判定）
· 计划任务 / 系统服务 / 内核驱动 / 启动项 / hosts / Defender 排除项 采集
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import winreg
from typing import Any

import psutil

# ---------------------------------------------------------------- 基础

CREATE_NO_WINDOW = 0x08000000


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _resolve_pwsh_from_store() -> str:
    """从注册表取 PowerShell 7（MSIX/Store 包）的**真实**安装路径。

    为什么不直接用 `%LOCALAPPDATA%\\Microsoft\\WindowsApps\\pwsh.exe`：
    那是「应用执行别名」（AppExecLink 重解析点）。经它启动时，Windows 的激活
    过程可能插入一个中转进程（broker/stub），于是：
      · `subprocess.Popen` 拿到的 PID 可能是那个中转进程，真正的 pwsh 是它的子进程；
      · 子进程的父进程也不是我们。
    两者都会让"排除自身子进程"失效 —— 本工具会把自己的签名校验进程
    判成 P010B + P011（高危），告警时间线里凭空多一条（实测发生过）。
    直接启动真实 exe 就没有这个问题，顺带省掉一次 MSIX 激活开销。
    """
    try:
        import winreg
        base = (r"Software\Classes\Local Settings\Software\Microsoft"
                r"\Windows\CurrentVersion\AppModel\Repository\Packages")
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base) as k:
            n = winreg.QueryInfoKey(k)[0]
            best = ""
            for i in range(n):
                try:
                    name = winreg.EnumKey(k, i)
                except OSError:
                    continue
                if not name.lower().startswith("microsoft.powershell_"):
                    continue
                try:
                    with winreg.OpenKey(k, name) as sk:
                        root, _ = winreg.QueryValueEx(sk, "PackageRootFolder")
                except OSError:
                    continue
                exe = os.path.join(str(root), "pwsh.exe")
                if os.path.isfile(exe):
                    best = max(best, exe)      # 装了多个版本时取字典序最大的
            return best
    except Exception:
        return ""


def _find_powershell() -> str:
    """优先 pwsh（PowerShell 7），回退 powershell.exe（5.1，系统必备）。

    ⚠️ 三点必须遵守（都是实测踩出来的）：
      1. 返回**绝对路径**，不要返回裸名字 —— 裸名字要走 PATH 解析，
         而 PATH 可能被第三方 shim 目录改写（实测本机 PATH 首项是无效的 `D;`）。
      2. **真实安装路径优先于「应用执行别名」** —— 原因见 _resolve_pwsh_from_store。
      3. 别名只作次选，系统自带 powershell.exe 兜底。
    """
    # 本机 PATH 里的真实 pwsh（如 C:\Users\...\tools\PowerShell\7.7.0\pwsh.exe）
    # 必须排在 Store 包之前：Store 版的激活会经过 broker，真身进程的父进程
    # 不是本工具 → is_own_aux_process 的父链判据失效 → 自己的签名校验子进程
    # 被 P010B+P011 报成 72.5 高危（实测）。直接子进程才能被准确排除。
    import shutil
    which_pwsh = shutil.which("pwsh") or ""
    if "windowsapps" in which_pwsh.lower():
        which_pwsh = ""
    cands = [
        os.path.expandvars(r"%ProgramFiles%\PowerShell\7\pwsh.exe"),
        which_pwsh,
        _resolve_pwsh_from_store(),
        os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe"),
        os.path.expandvars(r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"),
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return "powershell.exe"          # 最后兜底，交给系统解析


PS_EXE = _find_powershell()

# ---------------------------------------------------------------- 自身辅助进程登记
# 为什么需要按 PID 单独登记，而不是只靠"父进程 == 自己"：
#   实测有两种情况会让子进程的 ppid **不等于**本进程 ——
#     ① venv 的 pythonw.exe 是启动器，会再派生一个真解释器，os.getpid() 是后者；
#     ② 经 WindowsApps 的 pwsh.exe「应用执行别名」启动时，激活可能经过 broker。
#   两者都会让 rules.is_own_aux_process 的父进程判据失效，于是**本工具自己的
#   签名校验进程**被判成 P010B（Base64 执行）+ P011（绕过策略）→ 告警时间线里
#   凭空出现一条"高危"（实测发生过）。
#
# 按 (pid, create_time) 精确排除的好处：
#   · 不受父进程关系影响（broker / 启动器都不怕）；
#   · **不给攻击者留伪造空间** —— 父进程链是可以伪造的，PID + 创建时间不能；
#     所以这里绝不能改成"命令行里含本工具 preamble 就放过"那种宽松判据。
_OWN_CHILDREN: dict[int, tuple[float, float]] = {}   # pid -> (create_time, 登记时刻)
_OWN_CHILDREN_LOCK = threading.Lock()
_OWN_CHILDREN_KEEP = 900.0        # 保留 15 分钟（覆盖"进程已退出、快照还没评分"的窗口）
_OWN_CHILDREN_MAX = 500


def _own_child_register(pid: int) -> None:
    ct = 0.0
    try:
        ct = psutil.Process(pid).create_time()
    except Exception:
        pass
    with _OWN_CHILDREN_LOCK:
        _OWN_CHILDREN[pid] = (ct, time.time())
        if len(_OWN_CHILDREN) > _OWN_CHILDREN_MAX:
            for k in list(_OWN_CHILDREN)[:len(_OWN_CHILDREN) - _OWN_CHILDREN_MAX]:
                _OWN_CHILDREN.pop(k, None)


def own_child_create_times() -> dict[int, float]:
    """返回 {pid: create_time}，供规则引擎排除本工具自己拉起的辅助进程。"""
    now = time.time()
    with _OWN_CHILDREN_LOCK:
        for pid in list(_OWN_CHILDREN):
            if now - _OWN_CHILDREN[pid][1] > _OWN_CHILDREN_KEEP:
                del _OWN_CHILDREN[pid]
        return {pid: ct for pid, (ct, _) in _OWN_CHILDREN.items()}


_PS_PREAMBLE = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$ProgressPreference='SilentlyContinue';"
    "try{[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)}catch{};"
)
# 本工具校验子进程的指纹：-EncodedCommand 的 base64 前缀（前 48 字符足够唯一）。
# ⚠️ 不能拿明文 `$ErrorActionPreference` 去匹配命令行 —— 脚本是 base64 传的，
#    命令行里根本没有明文（2026-12-14 实测：按明文匹配，2 个残留子进程一个都没杀掉）。
_PREAMBLE_B64 = base64.b64encode(_PS_PREAMBLE.encode("utf-16-le")).decode("ascii")[:48]


def sweep_orphan_helpers() -> int:
    """结束**历史实例**遗留的校验子进程，返回清理个数。

    为什么需要：服务被强杀（升级、任务管理器结束、计划任务 Stop）时，正在跑的
    pwsh 校验子进程可能既不在 Job 里、也不在新实例的 _OWN_CHILDREN 登记表里，
    于是命令行带着 -EncodedCommand 挂在那里 —— 新实例按 P010B + P011 把它判成
    72.5 分高危，用户看到的就是"监视器自己在报警"（2026-12-14 实际发生：
    两个 18:33 启动的 pwsh 挂了两个半小时）。启动时清一次，从源头消掉这类误报。
    """
    killed = 0
    try:
        import psutil
    except Exception:
        return 0
    own = set(_OWN_CHILDREN)
    try:
        # ⚠️ 只取 pid/name（快速路径），命中 pwsh.exe 的才去读命令行。
        # 2026-12-15 实测：process_iter 带 cmdline 属性要对 340 个进程逐个取命令行，
        # 单这一项就吃掉 5.2 秒 —— 冷启动直接慢半截。按名字过滤后只剩几个 pwsh，
        # 其余进程的命令行根本不用碰。
        it = psutil.process_iter(["pid", "name"])
    except Exception:
        return 0
    for p in it:
        try:
            if (p.info.get("name") or "").lower() != "pwsh.exe":
                continue
            if p.pid in own:
                continue
            try:
                cl = " ".join(p.cmdline() or [])
            except Exception:
                continue
            if _PREAMBLE_B64 not in cl:
                continue
            p.kill()
            killed += 1
        except Exception:
            continue
    return killed

# ---------------------------------------------------------------- 子进程随父退出
# 为什么需要 Job Object：
#   监视器被**强制结束**（任务管理器结束任务、父进程被杀）时，正在跑的校验子进程
#   不会被回收，会变成**孤儿**继续挂着。它的命令行里带着本工具的 preamble，
#   而父进程已经不是监视器了 —— 于是下一次扫描（可能是新起的实例）会把它判成
#   P010B + P011 = 高危，告警时间线里凭空多一条假告警。**实测发生过**：
#   本机曾残留一个孤儿 pwsh.exe（命令行含本工具 preamble、父进程已死）。
#   把子进程放进带 KILL_ON_JOB_CLOSE 的 Job 对象，父进程一消失由内核连带清掉，
#   从根上消灭这一类残留。
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_HANDLE = None
_JOB_LOCK = threading.Lock()


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong)]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32)]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


def _own_job():
    """惰性创建「父进程退出即杀掉全部子进程」的 Job 对象。失败返回 0（静默降级）。"""
    global _JOB_HANDLE
    with _JOB_LOCK:
        if _JOB_HANDLE is not None:
            return _JOB_HANDLE
        _JOB_HANDLE = 0
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.restype = ctypes.c_void_p
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
            h = k32.CreateJobObjectW(None, None)
            if h:
                info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
                info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                k32.SetInformationJobObject.restype = ctypes.c_int
                k32.SetInformationJobObject.argtypes = [
                    ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
                if k32.SetInformationJobObject(
                        h, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                        ctypes.byref(info), ctypes.sizeof(info)):
                    _JOB_HANDLE = h
        except Exception:
            _JOB_HANDLE = 0
        return _JOB_HANDLE


def _assign_to_own_job(pid: int) -> None:
    """把刚拉起的子进程放进 Job。失败无所谓（只是失去"随父退出"的保障）。"""
    h = _own_job()
    if not h:
        return
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.AssignProcessToJobObject.restype = ctypes.c_int
        k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        # PROCESS_TERMINATE(0x0001) | PROCESS_SET_QUOTA(0x0100)
        hp = k32.OpenProcess(0x0001 | 0x0100, False, pid)
        if hp:
            k32.AssignProcessToJobObject(h, hp)
            k32.CloseHandle(hp)
    except Exception:
        pass


def run_ps(script: str, timeout: int = 60, extra_env: dict | None = None) -> str:
    """执行 PowerShell 片段，返回 UTF-8 文本。脚本以 UTF-16LE base64 传入，
    不含任何引号/中文编码风险。extra_env 用于把文件路径等数据经环境变量传入，
    彻底避免任何路径拼接注入（加固：即使 %TEMP% 路径含单引号/反引号/$ 也安全）。

    用 Popen 而不是 run：需要在进程启动的瞬间就
      ① 把 PID 登记进 _OWN_CHILDREN（供规则引擎精确排除）；
      ② 把它放进 Job 对象（保证监视器被强制结束时它一起被回收，不留孤儿）。
    """
    full = _PS_PREAMBLE + script
    encoded = base64.b64encode(full.encode("utf-16-le")).decode("ascii")
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    try:
        p = subprocess.Popen(
            [PS_EXE, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", encoded],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=CREATE_NO_WINDOW, env=env,
        )
    except Exception:
        return ""
    _own_child_register(p.pid)
    _assign_to_own_job(p.pid)
    try:
        out, _err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            p.kill()
            out, _err = p.communicate(timeout=5)
        except Exception:
            out = b""
    except Exception:
        out = b""
    raw = out or b""
    for enc in ("utf-8", "utf-8-sig", "gbk"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def run_ps_json(script: str, timeout: int = 90, extra_env: dict | None = None) -> Any:
    """执行 PowerShell 并解析 JSON 结果；失败返回 None。"""
    out = run_ps(script, timeout=timeout, extra_env=extra_env).strip()
    if not out:
        return None
    # 容忍 PS 输出前的杂项行
    start = out.find("[")
    start2 = out.find("{")
    if start == -1 or (start2 != -1 and start2 < start):
        start = start2
    if start > 0:
        out = out[start:]
    try:
        return json.loads(out)
    except Exception:
        return None


# ---------------------------------------------------------------- 数字签名

# Get-AuthenticodeSignature 的 Status 取值 → 中文说明 + 风险语义
SIG_STATUS_MAP = {
    "Valid": ("有效", "ok"),
    "NotSigned": ("未签名", "unsigned"),
    "HashMismatch": ("摘要校验失败（签名被篡改/伪造）", "forged"),
    "NotTrusted": ("不受信任的根证书", "untrusted"),
    "UnknownError": ("校验异常", "unknown"),
    "NotSupported": ("不支持的文件格式", "unknown"),
    "Incompatible": ("签名格式不兼容", "unknown"),
    "InvalidSignature": ("签名无效", "forged"),
}


def _safe_paths(paths: list[str]) -> list[str]:
    """剔除含控制字符的路径。

    ⚠️ 安全：待校验的文件路径来自**进程枚举**，也就是攻击者可控的输入。
    Windows 文件名在 NTFS 原生接口下可以包含换行等控制字符；
    若把这种路径拼进 PowerShell 脚本文本，就能注入额外语句 ——
    而本工具的 PowerShell 是以当前用户（通常是管理员）身份运行的。
    这里连同下面的"路径走临时文件、不拼进脚本"一起做双重防护。
    """
    out = []
    for p in paths:
        if not p:
            continue
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in p):
            continue
        out.append(p)
    return out


def verify_signatures(paths: list[str], timeout: int = 180) -> dict[str, dict]:
    """批量校验 Authenticode 签名。返回 {小写路径: {status, signer, notafter, cn}}

    实现要点：路径**通过临时文件传给 PowerShell**，不做字符串拼接。
    初版是把路径直接拼进 `$paths=@('...','...')`，虽然转义了单引号，
    但换行等控制字符仍可注入语句 —— 已修正（见 _safe_paths 的说明）。
    """
    paths = _safe_paths([p for p in dict.fromkeys(paths) if p and os.path.isfile(p)])
    result: dict[str, dict] = {}
    if not paths:
        return result

    BATCH = 60
    for i in range(0, len(paths), BATCH):
        chunk = paths[i:i + BATCH]
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(suffix=".txt", prefix="yinhu-paths-")
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(chunk))
            # 加固：临时文件路径经环境变量传给 PowerShell，脚本文本里
            # 不再出现任何路径字符串 —— 路径里即使有引号/反引号/$ 也无法注入。
            script = (
                "$paths=@(Get-Content -LiteralPath $env:YINHU_PATHFILE -Encoding UTF8 | "
                "Where-Object { $_ -ne '' });"
                "$out=foreach($p in $paths){"
                "  if(-not (Test-Path -LiteralPath $p)){continue};"
                "  $s=Get-AuthenticodeSignature -LiteralPath $p;"
                "  $signer='';$notafter='';$cn='';"
                "  if($s.SignerCertificate){"
                "    $signer=[string]$s.SignerCertificate.Subject;"
                "    $notafter=$s.SignerCertificate.NotAfter.ToString('yyyy-MM-dd');"
                "    $m=[regex]::Match($signer,'CN=([^,]+)'); if($m.Success){$cn=$m.Groups[1].Value}"
                "  };"
                "  [pscustomobject]@{path=$p;status=[string]$s.Status;signer=$signer;"
                "notafter=$notafter;cn=$cn}"
                "};"
                "ConvertTo-Json -InputObject @($out) -Compress -Depth 4"
            )
            data = run_ps_json(script, timeout=timeout, extra_env={"YINHU_PATHFILE": tmp})
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except Exception:
                    pass
        if not data:
            continue
        if isinstance(data, dict):
            data = [data]
        for item in data:
            if not isinstance(item, dict):
                continue
            p = str(item.get("path", ""))
            if not p:
                continue
            status = str(item.get("status", "UnknownError"))
            zh, kind = SIG_STATUS_MAP.get(status, (status, "unknown"))
            # MSIX / Store 应用（\WindowsApps\）的二进制由包签名整体保护，
            # 不做单独的 Authenticode 签名 —— 对它们套用"未签名"门控会造成
            # 系统性误报（实测：pwsh.exe 白加黑误报、MicrosoftStartFeedProvider.exe
            # 未签名外联误报）。这里统一标为 packaged，使所有签名门控规则自动跳过。
            # 该目录受 ACL 保护（属主 TrustedInstaller），木马无法写入，故无检测盲区。
            if kind == "unsigned" and "\\windowsapps\\" in p.replace("/", "\\").lower():
                kind, zh = "packaged", "MSIX 包签名（不单独签名）"
            result[p.lower()] = {
                "status": status,
                "status_zh": zh,
                "kind": kind,
                "signer": str(item.get("signer", "") or ""),
                "cn": str(item.get("cn", "") or ""),
                "notafter": str(item.get("notafter", "") or ""),
            }
    return result


# ---------------------------------------------------------------- 计划任务


def collect_system_snapshot(timeout: int = 240) -> dict:
    """一次进程启动取回全部系统制品。

    ⚠️ 性能：初版由 5 个独立函数各起一次进程（计划任务 / 驱动 / 启动项 /
    Defender 排除项 / 可疑注册表键），按 45 秒的制品扫描间隔计算，
    每小时要启动 400 次外部进程 —— 实测这占掉了监视器绝大部分 CPU
    与磁盘读（稳态单核 13.9%、磁盘读 323 MB/小时）。
    合并成一次调用后，进程启动次数降到 1/5，单轮耗时从约 5.6 s 降到约 1.5 s。

    每个小节都单独 try/catch：某一节失败不影响其余小节（保持原函数的降级行为）。
    """
    script = r"""
$out = [ordered]@{
  tasks          = @()
  drivers        = @()
  run_keys       = @()
  defender       = $null
  suspicious_reg = @()
  startup        = @()
}

# ---- 计划任务 ----
try {
  $tasks = Get-ScheduledTask | ForEach-Object {
    $t = $_
    $act = @($t.Actions | ForEach-Object {
      [pscustomobject]@{ exec=[string]$_.Execute; args=[string]$_.Arguments;
                         wd=[string]$_.WorkingDirectory } })
    $trg = @($t.Triggers | ForEach-Object {
      $rep = $_.Repetition
      [pscustomobject]@{ type=[string]$_.CimClass.CimClassName;
                         interval=[string]$rep.Interval; duration=[string]$rep.Duration;
                         enabled=[bool]$_.Enabled } })
    [pscustomobject]@{
      name=[string]$t.TaskName; path=[string]$t.TaskPath; state=[string]$t.State
      hidden=[bool]$t.Settings.Hidden; runlevel=[string]$t.Principal.RunLevel
      userid=[string]$t.Principal.UserId; author=[string]$t.Author
      actions=$act; triggers=$trg }
  }
  $out.tasks = @($tasks)
} catch { $out.tasks = @() }

# ---- 内核驱动 ----
try {
  $d = Get-CimInstance -ClassName Win32_SystemDriver | ForEach-Object {
    [pscustomobject]@{ name=[string]$_.Name; display=[string]$_.DisplayName;
                       path=[string]$_.PathName; state=[string]$_.State;
                       start=[string]$_.StartMode } }
  $out.drivers = @($d)
} catch { $out.drivers = @() }

# ---- 注册表启动项 ----
try {
  $keys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
  )
  $rk = foreach ($k in $keys) {
    $item = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
    if (-not $item) { continue }
    $item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
      [pscustomobject]@{ key=$k; name=$_.Name; value=[string]$_.Value } }
  }
  $out.run_keys = @($rk)
} catch { $out.run_keys = @() }

# ---- Defender 排除项 ----
$def = [ordered]@{ accessible=$false; paths=@(); processes=@(); extensions=@() }
try {
  $p = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' -ErrorAction Stop
  if ($p) {
    $def.paths = @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name })
    $def.accessible = $true
  }
} catch {}
try {
  $q = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes' -ErrorAction Stop
  if ($q) { $def.processes = @($q.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name }) }
} catch {}
try {
  $r = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions' -ErrorAction Stop
  if ($r) { $def.extensions = @($r.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name }) }
} catch {}
$out.defender = $def

# ---- 银狐专用注册表键 ----
try {
  $hits = @()
  foreach ($k in @('HKLM:\SOFTWARE\JDBCC','HKCU:\SOFTWARE\JDBCC','HKLM:\SOFTWARE\WOW6432Node\JDBCC')) {
    if (Test-Path $k) {
      $i = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
      $vals = @()
      if ($i) {
        $vals = @($i.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } |
                  ForEach-Object { [pscustomobject]@{ n=$_.Name; v=[string]$_.Value } })
      }
      $hits += [pscustomobject]@{ key=$k; values=$vals }
    }
  }
  $out.suspicious_reg = @($hits)
} catch { $out.suspicious_reg = @() }

# ---- 开机启动目录（含 .lnk 解析目标/参数）----
# 红队补充：旧版只列 Startup 目录里的文件名，不解析 .lnk 指向哪里；
# 放一个名字正常的 GoogleUpdate.lnk 指向 C:\Users\Public\evIL.exe 完全不被 R005 看到。
try {
  $sdirs = @(
    (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
    (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
  )
  $stlist = @()
  $sh = $null
  try { $sh = New-Object -ComObject WScript.Shell } catch {}
  foreach ($sd in $sdirs) {
    if (Test-Path -LiteralPath $sd) {
      Get-ChildItem -LiteralPath $sd -Force -ErrorAction SilentlyContinue | ForEach-Object {
        if ((-not $_.PSIsContainer) -and ($_.Name -ine 'desktop.ini')) {
          $tg = ''; $ag = ''; $wg = ''
          if ($sh -and ($_.Extension -ieq '.lnk')) {
            try {
              $sc = $sh.CreateShortcut($_.FullName)
              $tg = [string]$sc.TargetPath
              $ag = [string]$sc.Arguments
              $wg = [string]$sc.WorkingDirectory
            } catch {}
          }
          $stlist += [pscustomobject]@{ name=$_.Name; path=$_.FullName;
                                         target=$tg; args=$ag; wd=$wg }
        }
      }
    }
  }
  $out.startup = @($stlist)
} catch { $out.startup = @() }

# ---- WMI 永久事件订阅（无文件持久化）----
try {
  $out.wmi_filters = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop |
    ForEach-Object { [pscustomobject]@{ name=[string]$_.Name; query=[string]$_.Query; eventns=[string]$_.EventNamespace } })
} catch { $out.wmi_filters = @() }
try {
  $wc = @()
  $wc += @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue |
    ForEach-Object { [pscustomobject]@{ type='CommandLineEventConsumer'; name=[string]$_.Name;
                                        command=[string]$_.CommandLineTemplate; script='' } })
  $wc += @(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue |
    ForEach-Object { [pscustomobject]@{ type='ActiveScriptEventConsumer'; name=[string]$_.Name;
                                        command=''; script=([string]$_.ScriptingEngine + ' | ' +
                                        [string]$_.ScriptFileName + ' | ' + [string]$_.ScriptText) } })
  $out.wmi_sub = @($wc)
} catch { $out.wmi_sub = @() }
try {
  $wb = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop |
    ForEach-Object {
      $f = [string]$_.Filter; $c = [string]$_.Consumer; $ctype = ''; $fname = $f; $cname = $c
      if ($f -match 'Name\s*=\s*"([^"]+)"') { $fname = $matches[1] }
      if ($c -match '^\s*([A-Za-z0-9_]+)\s*\(') { $ctype = $matches[1] }
      if ($c -match 'Name\s*=\s*"([^"]+)"') { $cname = $matches[1] }
      [pscustomobject]@{ filter=$fname; consumer=$cname; consumer_type=$ctype }
    })
  $out.wmi_bindings = @($wb)
} catch { $out.wmi_bindings = @() }

# ---- BITS 任务（NotifyCmdLine 持久化手法）----
try {
  $bits = $null
  try { $bits = Get-BitsTransfer -AllUsers -ErrorAction Stop } catch { $bits = Get-BitsTransfer -ErrorAction Stop }
  $out.bits = @($bits | ForEach-Object {
    [pscustomobject]@{ id=[string]$_.JobId; owner=[string]$_.OwnerAccount;
                       name=[string]$_.DisplayName; state=[string]$_.JobState;
                       notify_cmd=[string]$_.NotifyCmdLine; file=[string]$_.FilePath } })
} catch { $out.bits = @() }

# ⚠️ 分节输出，而不是最后一次性输出整个对象。
#    合并调用是为了性能（5 个进程 → 1 个），但"只在末尾输出一次"意味着
#    任一小节挂起、脚本被超时 kill 时，stdout 为空 → 五类制品同时归零，
#    而界面与报告只会显示"未发现异常"。
#    分节之后，已经跑完的节照样能拿到，缺的节由 Python 侧标成"未取到"。
function Emit([string]$name, $obj) {
  Write-Output ("##SEC " + $name)
  Write-Output (ConvertTo-Json -InputObject $obj -Compress -Depth 6)
}
Emit 'tasks'          @($out.tasks)
Emit 'drivers'        @($out.drivers)
Emit 'run_keys'       @($out.run_keys)
Emit 'defender'       $out.defender
Emit 'suspicious_reg' @($out.suspicious_reg)
Emit 'startup'        @($out.startup)
Emit 'wmi_filters'    @($out.wmi_filters)
Emit 'wmi_sub'        @($out.wmi_sub)
Emit 'wmi_bindings'   @($out.wmi_bindings)
Emit 'bits'           @($out.bits)
"""
    # 逐节解析：节头形如 `##SEC tasks`，下一行是该节的压缩 JSON。
    # 缺的节记进 _unavailable —— 让"没查到"和"没取到"分得开。
    _raw = run_ps(script, timeout=timeout)
    data, missing = {}, []
    _lines = (_raw or "").splitlines()
    _i = 0
    while _i < len(_lines):
        if _lines[_i].startswith("##SEC "):
            _name = _lines[_i][6:].strip()
            if _i + 1 < len(_lines):
                try:
                    data[_name] = json.loads(_lines[_i + 1])
                except Exception:
                    missing.append(_name)
            else:
                missing.append(_name)      # 有节头无内容 → 多半是超时被杀
            _i += 2
            continue
        _i += 1
    if not data and not missing:
        data = None                        # 完全没输出（进程起不来等）
    empty = {"tasks": [], "drivers": [], "run_keys": [],
             "defender": {"accessible": False, "paths": [], "processes": [],
                          "extensions": []},
             "suspicious_reg": [], "startup": [],
             "wmi_filters": [], "wmi_sub": [], "wmi_bindings": [], "bits": []}
    if not isinstance(data, dict):
        # 完全没取到：把各类都标成"未取到"，而不是让上层以为"查过了、没异常"。
        empty["_unavailable"] = ["tasks", "drivers", "run_keys",
                                 "defender", "suspicious_reg", "startup",
                                 "wmi_filters", "wmi_sub", "wmi_bindings", "bits"]
        return empty

    def _lst(v):
        if v is None:
            return []
        return [v] if isinstance(v, dict) else list(v)

    tasks = []
    for t in _lst(data.get("tasks")):
        if not isinstance(t, dict):
            continue
        tasks.append({
            "name": str(t.get("name", "")), "path": str(t.get("path", "\\")),
            "state": str(t.get("state", "")), "hidden": bool(t.get("hidden", False)),
            "runlevel": str(t.get("runlevel", "")), "userid": str(t.get("userid", "")),
            "author": str(t.get("author", "")),
            "actions": [{"exec": str(a.get("exec", "") or ""),
                         "args": str(a.get("args", "") or ""),
                         "wd": str(a.get("wd", "") or "")}
                        for a in _lst(t.get("actions")) if isinstance(a, dict)],
            "triggers": [{"type": str(g.get("type", "")),
                          "interval": str(g.get("interval", "") or ""),
                          "duration": str(g.get("duration", "") or ""),
                          "enabled": bool(g.get("enabled", True))}
                         for g in _lst(t.get("triggers")) if isinstance(g, dict)],
        })

    drivers = [{"name": str(d.get("name", "")), "display": str(d.get("display", "")),
                "path": str(d.get("path", "")), "state": str(d.get("state", "")),
                "start": str(d.get("start", ""))}
               for d in _lst(data.get("drivers")) if isinstance(d, dict)]

    run_keys = [{"key": str(r.get("key", "")), "name": str(r.get("name", "")),
                 "value": str(r.get("value", ""))}
                for r in _lst(data.get("run_keys")) if isinstance(r, dict)]

    df = data.get("defender") or {}
    if not isinstance(df, dict):
        df = {}
    defender = {
        "accessible": bool(df.get("accessible", False)),
        "paths": [str(x) for x in _lst(df.get("paths"))],
        "processes": [str(x) for x in _lst(df.get("processes"))],
        "extensions": [str(x) for x in _lst(df.get("extensions"))],
    }

    susp = []
    for h in _lst(data.get("suspicious_reg")):
        if not isinstance(h, dict):
            continue
        susp.append({"key": str(h.get("key", "")),
                     "values": [{"name": str(v.get("n", "")), "value": str(v.get("v", ""))}
                                for v in _lst(h.get("values")) if isinstance(v, dict)]})

    startup = []
    for sf in _lst(data.get("startup")):
        if not isinstance(sf, dict):
            continue
        startup.append({
            "name": str(sf.get("name", "")),
            "path": str(sf.get("path", "")),
            "target": str(sf.get("target", "") or ""),
            "args": str(sf.get("args", "") or ""),
            "wd": str(sf.get("wd", "") or ""),
        })

    wmi_filters = [{"name": str(x.get("name", "")), "query": str(x.get("query", "") or ""),
                    "eventns": str(x.get("eventns", "") or "")}
                   for x in _lst(data.get("wmi_filters")) if isinstance(x, dict)]
    wmi_sub = [{"type": str(x.get("type", "")), "name": str(x.get("name", "")),
                "command": str(x.get("command", "") or ""),
                "script": str(x.get("script", "") or "")}
               for x in _lst(data.get("wmi_sub")) if isinstance(x, dict)]
    wmi_bindings = [{"filter": str(x.get("filter", "")), "consumer": str(x.get("consumer", "")),
                     "consumer_type": str(x.get("consumer_type", "") or "")}
                    for x in _lst(data.get("wmi_bindings")) if isinstance(x, dict)]
    bits = [{"id": str(x.get("id", "")), "owner": str(x.get("owner", "") or ""),
             "name": str(x.get("name", "") or ""), "state": str(x.get("state", "") or ""),
             "notify_cmd": str(x.get("notify_cmd", "") or ""),
             "file": str(x.get("file", "") or "")}
            for x in _lst(data.get("bits")) if isinstance(x, dict)]

    return {"tasks": tasks, "drivers": drivers, "run_keys": run_keys,
            "wmi_filters": wmi_filters, "wmi_sub": wmi_sub,
            "wmi_bindings": wmi_bindings, "bits": bits,
            "defender": defender, "suspicious_reg": susp, "startup": startup,
            # F-008：本次**没取到**的小节。上层必须把它显示出来 ——
            # "没查到"与"没取到"混在一起，对反木马工具就是假阴性。
            "_unavailable": sorted(set(missing))}


def get_scheduled_tasks() -> list[dict]:
    script = (
        "$tasks=Get-ScheduledTask | ForEach-Object {"
        "  $t=$_;"
        "  $act=@($t.Actions | ForEach-Object {"
        "    [pscustomobject]@{exec=[string]$_.Execute;args=[string]$_.Arguments;"
        "wd=[string]$_.WorkingDirectory} });"
        "  $trg=@($t.Triggers | ForEach-Object {"
        "    $rep=$_.Repetition;"
        "    [pscustomobject]@{type=[string]$_.CimClass.CimClassName;"
        "interval=[string]$rep.Interval;duration=[string]$rep.Duration;"
        "enabled=[bool]$_.Enabled} });"
        "  [pscustomobject]@{"
        "name=[string]$t.TaskName;path=[string]$t.TaskPath;"
        "state=[string]$t.State;hidden=[bool]$t.Settings.Hidden;"
        "runlevel=[string]$t.Principal.RunLevel;"
        "userid=[string]$t.Principal.UserId;"
        "author=[string]$t.Author;actions=$act;triggers=$trg}"
        "};"
        "ConvertTo-Json -InputObject @($tasks) -Compress -Depth 6"
    )
    data = run_ps_json(script, timeout=120)
    if not data:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for t in data:
        if not isinstance(t, dict):
            continue
        acts = t.get("actions") or []
        if isinstance(acts, dict):
            acts = [acts]
        trgs = t.get("triggers") or []
        if isinstance(trgs, dict):
            trgs = [trgs]
        out.append({
            "name": str(t.get("name", "")),
            "path": str(t.get("path", "\\")),
            "state": str(t.get("state", "")),
            "hidden": bool(t.get("hidden", False)),
            "runlevel": str(t.get("runlevel", "")),
            "userid": str(t.get("userid", "")),
            "author": str(t.get("author", "")),
            "actions": [{
                "exec": str(a.get("exec", "") or ""),
                "args": str(a.get("args", "") or ""),
                "wd": str(a.get("wd", "") or ""),
            } for a in acts if isinstance(a, dict)],
            "triggers": [{
                "type": str(g.get("type", "")),
                "interval": str(g.get("interval", "") or ""),
                "duration": str(g.get("duration", "") or ""),
                "enabled": bool(g.get("enabled", True)),
            } for g in trgs if isinstance(g, dict)],
        })
    return out


# ---------------------------------------------------------------- 内核驱动

def get_drivers() -> list[dict]:
    script = (
        "$d=Get-CimInstance -ClassName Win32_SystemDriver | ForEach-Object {"
        "[pscustomobject]@{name=[string]$_.Name;display=[string]$_.DisplayName;"
        "path=[string]$_.PathName;state=[string]$_.State;start=[string]$_.StartMode}};"
        "ConvertTo-Json -InputObject @($d) -Compress -Depth 4"
    )
    data = run_ps_json(script, timeout=90)
    if not data:
        return []
    if isinstance(data, dict):
        data = [data]
    return [{
        "name": str(d.get("name", "")),
        "display": str(d.get("display", "")),
        "path": str(d.get("path", "")),
        "state": str(d.get("state", "")),
        "start": str(d.get("start", "")),
    } for d in data if isinstance(d, dict)]


# ---------------------------------------------------------------- 注册表 / 启动项

def get_run_keys() -> list[dict]:
    script = (
        "$keys=@("
        "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce',"
        "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce'"
        ");"
        "$out=foreach($k in $keys){"
        "  $item=Get-ItemProperty -Path $k -ErrorAction SilentlyContinue;"
        "  if(-not $item){continue};"
        "  $item.PSObject.Properties | Where-Object {$_.Name -notlike 'PS*'} | ForEach-Object {"
        "    [pscustomobject]@{key=$k;name=$_.Name;value=[string]$_.Value}"
        "  }"
        "};"
        "ConvertTo-Json -InputObject @($out) -Compress -Depth 4"
    )
    data = run_ps_json(script, timeout=60)
    if not data:
        return []
    if isinstance(data, dict):
        data = [data]
    return [{
        "key": str(d.get("key", "")),
        "name": str(d.get("name", "")),
        "value": str(d.get("value", "")),
    } for d in data if isinstance(d, dict)]


def get_defender_exclusions() -> dict:
    """读取 Defender 排除项。非管理员可能读不到（返回 accessible=False）。"""
    script = (
        "$res=[pscustomobject]@{accessible=$false;paths=@();processes=@();extensions=@()};"
        "try{"
        "  $p=Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths' "
        "-ErrorAction Stop;"
        "  if($p){$res.paths=@($p.PSObject.Properties | Where-Object {$_.Name -notlike 'PS*'} | "
        "ForEach-Object {$_.Name});$res.accessible=$true}"
        "}catch{};"
        "try{"
        "  $q=Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes' "
        "-ErrorAction Stop;"
        "  if($q){$res.processes=@($q.PSObject.Properties | Where-Object {$_.Name -notlike 'PS*'} | "
        "ForEach-Object {$_.Name})}"
        "}catch{};"
        "try{"
        "  $r=Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions' "
        "-ErrorAction Stop;"
        "  if($r){$res.extensions=@($r.PSObject.Properties | Where-Object {$_.Name -notlike 'PS*'} | "
        "ForEach-Object {$_.Name})}"
        "}catch{};"
        "ConvertTo-Json -InputObject $res -Compress -Depth 4"
    )
    data = run_ps_json(script, timeout=60)
    if not isinstance(data, dict):
        return {"accessible": False, "paths": [], "processes": [], "extensions": []}
    return {
        "accessible": bool(data.get("accessible", False)),
        "paths": [str(x) for x in (data.get("paths") or [])],
        "processes": [str(x) for x in (data.get("processes") or [])],
        "extensions": [str(x) for x in (data.get("extensions") or [])],
    }


def get_suspicious_registry_keys() -> list[dict]:
    """检查银狐专用注册表位置（如 HKLM\\SOFTWARE\\JDBCC）。"""
    script = (
        "$hits=@();"
        "$cand=@('HKLM:\\SOFTWARE\\JDBCC','HKCU:\\SOFTWARE\\JDBCC',"
        "'HKLM:\\SOFTWARE\\WOW6432Node\\JDBCC');"
        "foreach($k in $cand){"
        "  if(Test-Path $k){"
        "    $i=Get-ItemProperty -Path $k -ErrorAction SilentlyContinue;"
        "    $vals=@();"
        "    if($i){$vals=@($i.PSObject.Properties|Where-Object {$_.Name -notlike 'PS*'}|"
        "ForEach-Object {[pscustomobject]@{n=$_.Name;v=[string]$_.Value}})};"
        "    $hits+=[pscustomobject]@{key=$k;values=$vals}"
        "  }"
        "};"
        "ConvertTo-Json -InputObject @($hits) -Compress -Depth 4"
    )
    data = run_ps_json(script, timeout=45)
    if not data:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for h in data:
        if not isinstance(h, dict):
            continue
        vals = h.get("values") or []
        if isinstance(vals, dict):
            vals = [vals]
        out.append({
            "key": str(h.get("key", "")),
            "values": [{"name": str(v.get("n", "")), "value": str(v.get("v", ""))}
                       for v in vals if isinstance(v, dict)],
        })
    return out


# ---------------------------------------------------------------- hosts

def read_hosts() -> list[dict]:
    """解析 hosts 文件，返回非注释条目。"""
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                        "System32", "drivers", "etc", "hosts")
    entries = []
    # F-012：先嗅探 BOM 再决定编码。
    # 旧写法用 `utf-8 + errors="replace"` 读 —— 它**永不抛错**，
    # 于是后面那个 gbk 回退是死代码；而 UTF-16 的 hosts 会被整行丢成乱码，
    # H 系列（hosts 劫持）静默漏报。以二进制读入、显式解码才能救回来。
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except Exception:
        return []
    # ⚠️ 必须按**签名**判断编码，不能"逐个编码试解" ——
    #    utf-16 解码很宽容：一段 GBK 字节也能"解成功"，产出的是乱码而不是异常，
    #    于是回退链根本轮不到 gbk，hosts 被整片解成乱码（实测踩过）。
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        enc = "utf-16"                       # 有 BOM，字节序由 BOM 决定
    elif raw[:3] == b"\xef\xbb\xbf":
        enc = "utf-8-sig"
    elif raw.count(b"\x00") > max(2, len(raw) * 0.25):
        # 无 BOM 但大量 NUL → UTF-16；按首字节判断字节序
        enc = "utf-16-be" if raw[:1] == b"\x00" else "utf-16-le"
    else:
        enc = "utf-8"
    try:
        text = raw.decode(enc)
    except Exception:
        # UTF-8 解不动 → 中文 Windows 上的 hosts 多半是 GBK
        text = raw.decode("gbk", errors="replace")
    lines = text.splitlines(keepends=True)
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split("#")[0].split()
        if len(parts) >= 2:
            ip = parts[0]
            # 加固：一行可映射多个主机名（`127.0.0.1 a.com b.com`），
            # 初版只取第二个字段，把 weishi.360.cn 之类的第二主机名
            # 直接丢弃（对抗测试 A3 实测漏检 H001）。
            for h in parts[1:]:
                entries.append({"ip": ip, "host": h.lower()})
    return entries


def hosts_path() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                        "System32", "drivers", "etc", "hosts")


# ---------------------------------------------------------------- 启动目录

def get_startup_files() -> list[dict]:
    dirs = [
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
    ]
    out = []
    for d in dirs:
        try:
            for n in os.listdir(d):
                fp = os.path.join(d, n)
                if os.path.isfile(fp) and n.lower() != "desktop.ini":
                    out.append({"dir": d, "name": n, "path": fp})
        except Exception:
            continue
    return out


# ---------------------------------------------------------------- COM 劫持扫描

def _com_parse_exe(val: str) -> str:
    """从 LocalServer32 / InprocServer32 的命令行值里取出可执行文件/DLL 路径。"""
    s = os.path.expandvars((val or "").strip())
    if not s:
        return ""
    if s.startswith('"'):
        end = s.find('"', 1)
        return s[1:end] if end > 0 else s.strip('"')
    m = re.match(r'^([A-Za-z]:\\[^ ]+?\.(?:exe|dll|ocx|scr|com|cpl))(?:[\s,]|$)', s, re.I)
    if m:
        return m.group(1)
    if s.lower().startswith(("http://", "https://")):
        return s
    return s.split()[0] if s.split() else ""


def get_com_hijack() -> list[dict]:
    """枚举 HKCU\\Software\\Classes\\CLSID 下由当前用户覆盖的 COM 注册。

    银狐等木马常用 HKCU CLSID 劫持：在用户 hive 写入 InprocServer32/LocalServer32
    指向恶意 DLL/EXE，系统加载对应 COM 组件时就会执行。这里只做只读枚举，
    是否可疑交给 rules.rules_com 结合目录/签名/HKLM 是否同名判断。
    """
    out: list[dict] = []
    hklm_clsid = r"Software\Classes\CLSID"

    def _hklm_exists(guid: str):
        for root in (winreg.HKEY_LOCAL_MACHINE,):
            for sub in (hklm_clsid + "\\" + guid, r"Software\Classes\WOW6432Node\CLSID\\" + guid):
                try:
                    k = winreg.OpenKey(root, sub)
                    hk = winreg.OpenKey(k, "InprocServer32")
                    v = str(winreg.QueryValueEx(hk, "")[0] or "")
                except OSError:
                    try:
                        k = winreg.OpenKey(root, sub)
                        hk = winreg.OpenKey(k, "LocalServer32")
                        v = str(winreg.QueryValueEx(hk, "")[0] or "")
                    except OSError:
                        continue
                return True, _com_parse_exe(v)
        return False, ""

    def _scan_base(sub_base: str):
        try:
            base = winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub_base)
        except OSError:
            return
        i = 0
        while True:
            try:
                guid = winreg.EnumKey(base, i)
            except OSError:
                break
            i += 1
            full = sub_base + "\\" + guid
            try:
                ck = winreg.OpenKey(winreg.HKEY_CURRENT_USER, full)
            except OSError:
                continue
            for field in ("InprocServer32", "LocalServer32", "TreatAs", "ScriptletURL"):
                try:
                    sk = winreg.OpenKey(ck, field)
                    raw = str(winreg.QueryValueEx(sk, "")[0] or "")
                except OSError:
                    continue
                if not raw:
                    continue
                if field == "TreatAs":
                    # 指向另一个 CLSID：解析其真实服务器
                    tgt = raw.strip("{} ").upper()
                    target_raw = ""
                    for root, sb in ((winreg.HKEY_CURRENT_USER, sub_base),
                                     (winreg.HKEY_LOCAL_MACHINE, hklm_clsid)):
                        try:
                            tk = winreg.OpenKey(root, sb + "\\" + tgt)
                            for ff in ("InprocServer32", "LocalServer32"):
                                try:
                                    vv = str(winreg.QueryValueEx(winreg.OpenKey(tk, ff), "")[0] or "")
                                    if vv:
                                        target_raw = vv
                                        break
                                except OSError:
                                    continue
                        except OSError:
                            continue
                        if target_raw:
                            break
                    exe = _com_parse_exe(target_raw) if target_raw else ""
                    if not exe:
                        continue
                    hk, hk_path = _hklm_exists(guid)
                    out.append({"guid": guid, "field": field, "path": raw,
                                "resolved_path": target_raw, "exe": exe,
                                "hklm_exists": hk, "hklm_path": hk_path,
                                "key": "HKCU\\" + full})
                    break
                exe = _com_parse_exe(raw)
                if not exe:
                    continue
                hk, hk_path = _hklm_exists(guid)
                out.append({"guid": guid, "field": field, "path": raw, "exe": exe,
                            "hklm_exists": hk, "hklm_path": hk_path,
                            "key": "HKCU\\" + full})
                break
            if len(out) >= 300:
                return

    _scan_base(r"Software\Classes\CLSID")
    _scan_base(r"Software\Classes\WOW6432Node\CLSID")
    return out


# ---------------------------------------------------------------- 进程操作

def kill_process(pid: int) -> tuple[bool, str]:
    """结束进程（需要相应权限）。"""
    try:
        import psutil
        p = psutil.Process(pid)
        name = p.name()
        p.kill()
        return True, f"已发送终止信号：{name} (PID {pid})"
    except Exception as e:
        return False, f"终止失败：{e}"


def _token_integrity_rid(pid: int) -> int:
    """返回进程令牌完整性级别 RID（0x2000 中 / 0x3000 高 / 0x4000 System）；失败 -1。"""
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.windll.kernel32
    adv = ctypes.windll.advapi32
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.OpenProcessToken.restype = wintypes.BOOL
    adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                         wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    adv.GetTokenInformation.restype = wintypes.BOOL
    adv.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
    adv.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    adv.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    adv.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
    h = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return -1
    try:
        tok = wintypes.HANDLE()
        if not adv.OpenProcessToken(h, 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
            return -1
        try:
            size = wintypes.DWORD(0)
            adv.GetTokenInformation(tok, 25, None, 0, ctypes.byref(size))  # TokenIntegrityLevel
            if not size.value:
                return -1
            buf = ctypes.create_string_buffer(size.value)
            if not adv.GetTokenInformation(tok, 25, buf, size, ctypes.byref(size)):
                return -1
            sid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
            cnt = adv.GetSidSubAuthorityCount(sid)[0]
            if not cnt:
                return -1
            rid = adv.GetSidSubAuthority(sid, cnt - 1)[0]
            return int(rid)
        finally:
            k32.CloseHandle(tok)
    finally:
        k32.CloseHandle(h)


def harden_process_acl(pid: int | None = None) -> bool:
    """红队 R96：把进程 DACL 收紧为仅 SYSTEM/Administrators 完全控制。

    实测同用户 medium 进程（同一账户 SID + medium 完整性）可以直接 TerminateProcess 结束
    高完整性的 main/watchdog/defguard；收紧进程 DACL 后 medium 结束操作返回 AccessDenied，
    管理员（高完整性令牌含 Administrators 组）与 SYSTEM 仍可管理/自愈该进程。
    """
    try:
        import ctypes
        from ctypes import wintypes
        adv = ctypes.windll.advapi32
        k32 = ctypes.windll.kernel32
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        h = k32.OpenProcess(0x00040000, False, int(pid or os.getpid()))  # WRITE_DAC
        if not h:
            return False
        try:
            pSD = ctypes.c_void_p()
            adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
                wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)]
            adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
            if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    "D:P(A;;GA;;;SY)(A;;GA;;;BA)", 1, ctypes.byref(pSD), None):
                return False
            try:
                present = wintypes.BOOL(); defaulted = wintypes.BOOL(); pDacl = ctypes.c_void_p()
                adv.GetSecurityDescriptorDacl.argtypes = [
                    ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
                adv.GetSecurityDescriptorDacl.restype = wintypes.BOOL
                if not adv.GetSecurityDescriptorDacl(pSD, ctypes.byref(present), ctypes.byref(pDacl), ctypes.byref(defaulted)):
                    return False
                adv.SetSecurityInfo.argtypes = [
                    wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
                adv.SetSecurityInfo.restype = wintypes.DWORD
                rc = adv.SetSecurityInfo(h, 6, 0x00000004, None, None, pDacl, None)  # SE_KERNEL_OBJECT / DACL
                return rc == 0
            finally:
                k32.LocalFree(pSD)
        finally:
            k32.CloseHandle(h)
    except Exception:
        return False


def start_self_harden(interval: float = 8.0) -> None:
    """R97 补强：后台周期性重新加固自身进程 DACL（防止启动早期单次加固失败/被重置）。"""
    try:
        import threading
        if getattr(start_self_harden, "_started", False):
            return
        start_self_harden._started = True

        def _loop():
            while True:
                try:
                    harden_process_acl()
                except Exception:
                    pass
                time.sleep(float(interval))
        t = threading.Thread(target=_loop, daemon=True, name="acl-harden")
        t.start()
    except Exception:
        pass


def kill_allowed(pid: int) -> tuple[bool, str]:
    """红队 R16：本地 API 只能结束当前用户会话内的普通/中低完整性进程。

    阻止拿到本地令牌的普通权限进程借管理员服务之手结束高完整性进程（管理员应用、Defender）
    或服务会话（session 0）里的系统进程。
    """
    try:
        p = psutil.Process(int(pid))
        name = (p.name() or "").lower()
        if p.pid == os.getpid():
            return False, "拒绝：不能结束监视器自身进程"
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            sid, cur = ctypes.c_ulong(0), ctypes.c_ulong(0)
            if k32.ProcessIdToSessionId(int(pid), ctypes.byref(sid)) and \
                    k32.ProcessIdToSessionId(os.getpid(), ctypes.byref(cur)):
                if sid.value == 0 or sid.value != cur.value:
                    return False, "拒绝：不能通过接口结束服务会话或其他会话的进程"
        except Exception:
            pass
        rid = _token_integrity_rid(pid)
        if rid >= 0x3000:
            return False, "拒绝：不能通过接口结束高完整性（管理员/SYSTEM）进程"
        try:
            owner = (p.username() or "").split("\\")[-1].lower()
            cur_user = (os.environ.get("USERNAME") or "").lower()
            if owner and cur_user and owner != cur_user:
                return False, "拒绝：只能结束当前登录用户的进程"
        except Exception:
            pass
        if name in ("lsass.exe", "winlogon.exe", "csrss.exe", "smss.exe", "services.exe",
                    "wininit.exe", "svchost.exe", "dwm.exe", "explorer.exe", "msmpeng.exe",
                    "securityhealthservice.exe", "securityhealthsystray.exe"):
            return False, "拒绝：系统/安全关键进程不允许通过接口结束"
        return True, ""
    except Exception as e:
        return False, f"拒绝：目标进程不存在或无法校验（{type(e).__name__}）"


def local_path_only(path: str) -> tuple[bool, str]:
    """红队 R34：只允许本机磁盘上的路径；拒绝 UNC / 设备路径 / 网络映射盘。

    防止普通权限持有本地令牌调用 /api/open 时，让管理员服务对任意 UNC 主机发起 SMB 访问
    （NTLM 凭据泄露/中继面）或打开远程路径。
    """
    try:
        p = str(path or "").strip()
        if not p:
            return False, "路径为空"
        if p.startswith(("\\\\", "//", "\\\\.\\", "\\??\\")):
            return False, "拒绝：不允许 UNC / 设备路径（只允许本机磁盘路径）"
        if not os.path.isabs(p):
            return False, "拒绝：必须是本机绝对路径"
        drive = os.path.splitdrive(os.path.abspath(p))[0]
        if not drive:
            return False, "拒绝：无法识别盘符"
        dt = int(ctypes.windll.kernel32.GetDriveTypeW((drive + "\\").replace("/", "\\")))
        if dt not in (2, 3):  # DRIVE_REMOVABLE=2, DRIVE_FIXED=3
            return False, "拒绝：只允许本机固定磁盘或可移动磁盘路径"
        return True, ""
    except Exception as e:
        return False, f"路径校验失败：{type(e).__name__}"


def open_in_explorer(path: str) -> tuple[bool, str]:
    """在资源管理器中定位文件。"""
    try:
        if not os.path.exists(path):
            return False, "文件不存在"
        subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])
        return True, "已打开文件所在位置"
    except Exception as e:
        return False, f"打开失败：{e}"
