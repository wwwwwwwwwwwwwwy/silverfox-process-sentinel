# -*- coding: utf-8 -*-
"""免费增强 3：一键安全体检 + 安全项修复（仅修复白名单内、低风险项）。

检查：Defender 关键开关/ASR、SmartScreen、防火墙、远程桌面、445 监听、UAC、
Office 宏、WSH、HVCI/VBS、安全启动、最近补丁时间、Defender 排除项数量。
修复（需管理员 + 用户点击）：smartscreen_on / firewall_on / rdp_off / office_macro / wsh_off；
Defender 强制开启由 server 调用 defguard_enforce_now() 复用现有逻辑。
"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import socket
import subprocess
import time
import winreg

import paths

CREATE_NO_WINDOW = 0x08000000


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _r_str(root, path: str, name: str, default=None):
    try:
        with winreg.OpenKey(root, path) as k:
            v, _t = winreg.QueryValueEx(k, name)
            return v
    except Exception:
        return default


def _r_dword(root, path: str, name: str, default=None):
    v = _r_str(root, path, name, None)
    try:
        return int(v)
    except Exception:
        return default


def _w_str(root, path: str, name: str, value: str) -> bool:
    try:
        with winreg.CreateKeyEx(root, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(value))
        return True
    except Exception:
        return False


def _w_dword(root, path: str, name: str, value: int) -> bool:
    try:
        with winreg.CreateKeyEx(root, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, int(value))
        return True
    except Exception:
        return False


def _firewall_profiles() -> list[bool] | None:
    ps = ("$o=New-Object -ComObject HNetCfg.FwPolicy2; "
          "Write-Output (([bool]$o.FirewallEnabled(1)).ToString() + ',' + "
          "([bool]$o.FirewallEnabled(2)).ToString() + ',' + ([bool]$o.FirewallEnabled(4)).ToString())")
    try:
        r = subprocess.run([paths.system_exe(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, timeout=15, creationflags=CREATE_NO_WINDOW)
        txt = (r.stdout or b"").decode("mbcs", "replace").strip().splitlines()[-1]
        vals = [x.strip().lower() == "true" for x in txt.split(",")]
        if len(vals) == 3:
            return vals
    except Exception:
        pass
    return None


def _port_listening(port: int) -> bool:
    try:
        import psutil
        for c in psutil.net_connections(kind="tcp"):
            try:
                if c.status == psutil.CONN_LISTEN and int(c.lport) == port:
                    return True
            except Exception:
                continue
    except Exception:
        try:
            s = socket.socket()
            s.settimeout(0.2)
            return s.connect_ex(("127.0.0.1", port)) == 0
        except Exception:
            return False
        finally:
            try:
                s.close()
            except Exception:
                pass
    return False


def _items_defender(dg: dict | None) -> list[dict]:
    if not dg:
        return [{"id": "defender", "name": "Microsoft Defender 防护",
                 "status": "unknown", "detail": "尚未取得 Defender 守护状态（打开设置里的 Defender 守护或等待 20 秒复查）"}]
    if not dg.get("admin") and dg.get("checked_at") in (0, 0.0, None):
        return [{"id": "defender", "name": "Microsoft Defender 防护", "status": "info",
                 "detail": "当前非管理员运行，无法读取/强制 Defender 状态"}]
    ok = bool(dg.get("ok"))
    items = []
    st = "ok" if ok else "risk"
    detail = str(dg.get("status") or "")
    if dg.get("admin") or ok:
        detail = (f"实时保护={'开' if dg.get('realtime') else '关'} · 行为监控={'开' if dg.get('behavior') else '关'}"
                  f" · IOAV={'开' if dg.get('ioav') else '关'} · 篡改防护={'开' if dg.get('tamper') else '关'}"
                  f" · ASR {dg.get('asr_count', 0)}/{dg.get('asr_total', 12)}")
    items.append({"id": "defender", "name": "Microsoft Defender 防护", "status": st, "detail": detail,
                  "fix_id": "defender_enforce" if not ok else ""})
    if dg.get("admin") or dg.get("asr_total"):
        bad_asr = list(dg.get("asr_missing") or [])
        if bad_asr:
            items.append({"id": "defender_asr", "name": "Defender ASR 内核规则", "status": "risk",
                          "detail": f"有 {len(bad_asr)} 条未处于阻断状态：{', '.join(bad_asr[:4])}",
                          "fix_id": "defender_enforce"})
        ex = int(dg.get("exclusions") or 0)
        if ex > 0:
            items.append({"id": "defender_exclusions", "name": "Defender 排除项", "status": "warn",
                          "detail": f"存在 {ex} 个排除项；若非本人配置，可能被用来绕过 Defender"})
    return items


def _items_system() -> list[dict]:
    items = []
    # SmartScreen
    paths = [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"]
    vals = [_r_str(winreg.HKEY_LOCAL_MACHINE, paths[0], "SmartScreenEnabled", None),
            _r_str(winreg.HKEY_CURRENT_USER, paths[0], "SmartScreenEnabled", None)]
    cur = next((str(v) for v in vals if v is not None), None)
    if cur is None:
        items.append({"id": "smartscreen", "name": "SmartScreen 应用与浏览器防护", "status": "info",
                      "detail": "未显式配置（Windows 默认开启）；可一键设为 Warn 确保开启",
                      "fix_id": "smartscreen_on"})
    elif cur.strip().lower() in ("off", "0", "false"):
        items.append({"id": "smartscreen", "name": "SmartScreen 应用与浏览器防护", "status": "warn",
                      "detail": f"当前为 {cur!r}，建议开启", "fix_id": "smartscreen_on"})
    else:
        items.append({"id": "smartscreen", "name": "SmartScreen 应用与浏览器防护", "status": "ok",
                      "detail": f"当前值：{cur}"})
    # Firewall
    fw = _firewall_profiles()
    if fw is None:
        items.append({"id": "firewall", "name": "Windows 防火墙", "status": "unknown",
                      "detail": "读取失败（需要管理员或系统接口不可用）"})
    elif all(fw):
        items.append({"id": "firewall", "name": "Windows 防火墙", "status": "ok",
                      "detail": "域/专用/公用 三个配置文件均已启用"})
    else:
        items.append({"id": "firewall", "name": "Windows 防火墙", "status": "risk",
                      "detail": f"配置文件状态（域/专用/公用）：{fw}", "fix_id": "firewall_on"})
    # RDP
    rdp = _r_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Terminal Server",
                   "fDenyTSConnections", 1)
    if int(rdp or 0) == 0:
        items.append({"id": "rdp", "name": "远程桌面（RDP）", "status": "warn",
                      "detail": "fDenyTSConnections=0，允许远程桌面连接；不需要时建议关闭",
                      "fix_id": "rdp_off"})
    else:
        items.append({"id": "rdp", "name": "远程桌面（RDP）", "status": "ok",
                      "detail": "远程桌面未开启（fDenyTSConnections=1）"})
    # 445
    if _port_listening(445):
        items.append({"id": "smb445", "name": "SMB 445 端口", "status": "warn",
                      "detail": "本机 445 正在监听（局域网共享/打印可能使用；非必要可关闭 SMB 服务）"})
    else:
        items.append({"id": "smb445", "name": "SMB 445 端口", "status": "ok", "detail": "未监听 445"})
    # UAC
    uac = _r_dword(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                   "EnableLUA", 1)
    if int(uac or 0) == 0:
        items.append({"id": "uac", "name": "用户账户控制（UAC）", "status": "risk",
                      "detail": "EnableLUA=0，UAC 被关闭；会显著降低提权门槛（需重启生效，未自动修改）"})
    else:
        items.append({"id": "uac", "name": "用户账户控制（UAC）", "status": "ok", "detail": "UAC 已启用"})
    # Office macros
    macro_bad = []
    macro_ver = []
    for app in ("Word", "Excel", "PowerPoint"):
        sec = r"Software\Microsoft\Office\16.0\%s\Security" % app
        v = _r_dword(winreg.HKEY_CURRENT_USER, sec, "VBAWarnings", None)
        if v is not None:
            macro_ver.append(f"{app}:VBAWarnings={v}")
            if v == 1:
                macro_bad.append(app)
    if macro_bad:
        items.append({"id": "office_macro", "name": "Office 宏安全设置", "status": "warn",
                      "detail": f"{'/'.join(macro_bad)} 允许所有宏（VBAWarnings=1）",
                      "fix_id": "office_macro"})
    elif macro_ver:
        items.append({"id": "office_macro", "name": "Office 宏安全设置", "status": "ok",
                      "detail": "；".join(macro_ver)})
    else:
        items.append({"id": "office_macro", "name": "Office 宏安全设置", "status": "ok",
                      "detail": "未发现“启用所有宏”配置（默认阻止/提示）"})
    # WSH
    wsh = _r_dword(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Script Host\Settings", "Enabled", 1)
    if wsh == 0:
        items.append({"id": "wsh", "name": "Windows Script Host (.js/.vbs)", "status": "ok",
                      "detail": "WSH 已禁用"})
    else:
        items.append({"id": "wsh", "name": "Windows Script Host (.js/.vbs)", "status": "info",
                      "detail": "WSH 处于启用状态（银狐常借 .js/.vbs 投递；禁用可降低风险但可能影响部分登录脚本）",
                      "fix_id": "wsh_off"})
    # HVCI / VBS / Secure Boot
    hvci = _r_dword(winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                    "Enabled", 0)
    if hvci == 1:
        items.append({"id": "hvci", "name": "HVCI / 内存完整性", "status": "ok", "detail": "已启用"})
    else:
        items.append({"id": "hvci", "name": "HVCI / 内存完整性", "status": "info",
                      "detail": "未检测到 HVCI 开启（取决于硬件/BIOS；开启需重启，未自动修改）"})
    sb = _r_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                  "UEFISecureBootEnabled", None)
    if sb == 1:
        items.append({"id": "secureboot", "name": "安全启动（Secure Boot）", "status": "ok", "detail": "已启用"})
    elif sb == 0:
        items.append({"id": "secureboot", "name": "安全启动（Secure Boot）", "status": "warn",
                      "detail": "未启用（需进入 UEFI 开启，未自动修改）"})
    else:
        items.append({"id": "secureboot", "name": "安全启动（Secure Boot）", "status": "unknown",
                      "detail": "未读到 SecureBoot 状态（可能为传统 BIOS 或权限不足）"})
    # Windows Update
    lu = _r_str(winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install",
                "LastSuccessTime", None)
    if lu:
        try:
            ts = time.mktime(time.strptime(str(lu)[:19], "%Y-%m-%d %H:%M:%S"))
            days = int((time.time() - ts) // 86400)
            if days > 60:
                items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "warn",
                              "detail": f"上次成功安装约 {days} 天前（{str(lu)[:10]}），建议检查更新"})
            else:
                items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "ok",
                              "detail": f"{lu}（约 {days} 天前）"})
        except Exception:
            items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "info", "detail": str(lu)})
    else:
        items.append({"id": "update", "name": "最近一次 Windows 更新", "status": "unknown",
                      "detail": "未读到 Windows Update 成功安装时间"})
    return items


def audit(dg: dict | None = None) -> dict:
    """执行只读体检；dg 为 server 的 defguard_state 字典（可缺省）。"""
    items = []
    try:
        items.extend(_items_defender(dg))
    except Exception as e:
        items.append({"id": "defender", "name": "Microsoft Defender 防护", "status": "unknown",
                      "detail": f"检查异常：{type(e).__name__}"})
    try:
        items.extend(_items_system())
    except Exception as e:
        items.append({"id": "system", "name": "系统安全项", "status": "unknown",
                      "detail": f"检查异常：{type(e).__name__}: {str(e)[:100]}"})
    counts = {"ok": 0, "warn": 0, "risk": 0, "info": 0, "unknown": 0}
    for it in items:
        counts[it.get("status", "unknown")] = counts.get(it.get("status", "unknown"), 0) + 1
    return {"ok": True, "checked_at": time.time(), "checked_at_str": time.strftime("%Y-%m-%d %H:%M:%S"),
            "admin": _is_admin(), "counts": counts, "items": items,
            "fixable": [it["id"] for it in items if it.get("fix_id")]}


FIXABLE = {"smartscreen_on", "firewall_on", "rdp_off", "office_macro", "wsh_off"}


def apply_fix(fix_id: str) -> dict:
    if not _is_admin():
        return {"ok": False, "msg": "需要管理员权限才能修复"}
    fid = str(fix_id or "")
    if fid == "smartscreen_on":
        path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
        a = _w_str(winreg.HKEY_LOCAL_MACHINE, path, "SmartScreenEnabled", "Warn")
        b = _w_str(winreg.HKEY_CURRENT_USER, path, "SmartScreenEnabled", "Warn")
        return {"ok": bool(a or b), "msg": "已把 SmartScreen 设为 Warn（如浏览器仍拦截，请重启浏览器）"}
    if fid == "firewall_on":
        try:
            r = subprocess.run([paths.system_exe("netsh.exe"), "advfirewall", "set", "allprofiles", "state", "on"],
                               capture_output=True, timeout=20, creationflags=CREATE_NO_WINDOW)
            ok = r.returncode == 0
        except Exception:
            ok = False
        return {"ok": ok, "msg": "已开启 Windows 防火墙全部配置文件" if ok else "开启防火墙失败（需要管理员）"}
    if fid == "rdp_off":
        ok = _w_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Terminal Server",
                      "fDenyTSConnections", 1)
        return {"ok": ok, "msg": "已禁用远程桌面连接（fDenyTSConnections=1）；已建立的会话可能需重新登录生效" if ok else "写入 RDP 设置失败"}
    if fid == "office_macro":
        changed = []
        for app in ("Word", "Excel", "PowerPoint"):
            sec = r"Software\Microsoft\Office\16.0\%s\Security" % app
            v = _r_dword(winreg.HKEY_CURRENT_USER, sec, "VBAWarnings", None)
            if v == 1:
                if _w_dword(winreg.HKEY_CURRENT_USER, sec, "VBAWarnings", 3):
                    changed.append(app)
        return {"ok": True, "msg": ("已将 " + "/".join(changed) + " 改为禁止未签名宏（VBAWarnings=3）") if changed else "未发现需要修改的 Office 宏设置"}
    if fid == "wsh_off":
        ok = _w_dword(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Script Host\Settings", "Enabled", 0)
        return {"ok": ok, "msg": "已禁用 Windows Script Host（如需运行 .vbs/.js 脚本可在同一注册表值改回 1）" if ok else "写入 WSH 设置失败"}
    return {"ok": False, "msg": "不支持的修复项"}
