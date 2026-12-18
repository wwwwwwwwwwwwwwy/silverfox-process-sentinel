# -*- coding: utf-8 -*-
"""免费增强 6：可选 Sysmon 增强（微软签名组件，不写自研驱动）。

仅用户主动点击安装时：从微软 Sysinternals 官方地址下载 Sysmon.zip 到管理员保护目录
（%ProgramData%\\SilverFoxSentinel\\sysmon），校验 Sysmon64.exe 的 Authenticode 签名
（必须是 Microsoft），写入精简配置（ProcessCreate / CreateRemoteThread / lsass 访问 /
ProcessTampering / WMI 事件 / DriverLoad / DnsQuery），然后 `Sysmon64.exe -accepteula -i`。
默认不安装；可随时一键卸载。

事件读取：wevtutil 读取 Microsoft-Windows-Sysmon/Operational，只把高信号事件写入告警：
  · 25 ProcessTampering → critical
  · 19/20/21 WMI 持久化写入 → high
  · 6 DriverLoad 非有效签名 → high
  · 8 CreateRemoteThread 跨进程注入 → medium
  · 22 DnsQuery 命中银狐 C2 域名 IOC → high
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

import iocs
import paths

CREATE_NO_WINDOW = 0x08000000
WRITABLE_MARKERS = ("\\appdata\\", "\\temp\\", "\\downloads\\", "\\programdata\\",
                    "\\users\\public\\", "\\desktop\\", "\\$recycle.bin\\")
SYSMON_URL = "https://download.sysinternals.com/files/Sysmon.zip"
SERVICES = ("Sysmon64", "Sysmon")
INSTALL_DIR = os.path.join(paths.SECURE_DIR, "sysmon")
EXE_PATH = os.path.join(INSTALL_DIR, "Sysmon64.exe")
CONFIG_PATH = os.path.join(INSTALL_DIR, "sysmon-config.xml")
STATE_FILE = os.path.join(paths.DATA_DIR, "sysmon_state.json")
CONFIG_XML = """<Sysmon schemaversion="4.50">
  <HashAlgorithms>sha256</HashAlgorithms>
  <EventFiltering>
    <ProcessCreate onmatch="exclude" />
    <CreateRemoteThread onmatch="exclude" />
    <ProcessTampering onmatch="exclude" />
    <WmiEvent onmatch="exclude" />
    <DriverLoad onmatch="exclude" />
    <DnsQuery onmatch="exclude" />
    <ProcessAccess onmatch="include">
      <TargetImage condition="is">C:\\Windows\\System32\\lsass.exe</TargetImage>
    </ProcessAccess>
  </EventFiltering>
</Sysmon>
"""
_lock = threading.RLock()
_cached = {"ts": 0.0, "data": None}
_poll_state = {
    "last_record_id": 0, "last_poll": 0.0, "last_error": "", "counts": {}, "alerts": [],
    "seen": set(), "loaded": False,
}


def _norm_cmdline(s: str) -> str:
    return str(s or "").strip().strip('"')


def _service_info() -> dict | None:
    try:
        import psutil
        for name in SERVICES:
            try:
                svc = psutil.win_service_get(name)
                d = svc.as_dict()
                return {"name": name, "status": d.get("status"), "binpath": d.get("binpath") or "",
                        "start_type": d.get("start_type")}
            except Exception:
                continue
    except Exception:
        pass
    return None


def _exe_from_binpath(binpath: str) -> str:
    s = _norm_cmdline(binpath)
    if not s:
        return ""
    if s.lower().startswith('"'):
        end = s.find('"', 1)
        return s[1:end] if end > 0 else s.strip('"')
    m = re.match(r"^(.+?\.exe)(?:\s|$)", s, re.I)
    return m.group(1) if m else s


def _reset_poll_state():
    _poll_state.update({"last_record_id": 0, "last_poll": 0.0, "last_error": "",
                        "counts": {}, "alerts": [], "seen": set(), "loaded": True})
    _save_state()


def _load_state():
    if _poll_state["loaded"]:
        return
    _poll_state["loaded"] = True
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            _poll_state["last_record_id"] = int(d.get("last_record_id") or 0)
    except Exception:
        pass


def _save_state():
    try:
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        tmp = STATE_FILE + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"last_record_id": int(_poll_state.get("last_record_id") or 0)}, f)
        os.replace(tmp, STATE_FILE)
    except Exception:
        pass


def status(force: bool = False) -> dict:
    now = time.time()
    if not force and _cached.get("data") is not None and now - float(_cached.get("ts") or 0) < 10:
        return dict(_cached["data"])
    _load_state()
    svc = _service_info()
    data = {
        "installed": bool(svc),
        "running": bool(svc and str(svc.get("status") or "").lower() == "running"),
        "service": svc or {},
        "install_dir": INSTALL_DIR,
        "exe_exists": os.path.isfile(EXE_PATH),
        "config_exists": os.path.isfile(CONFIG_PATH),
        "last_poll": _poll_state.get("last_poll", 0.0),
        "last_error": _poll_state.get("last_error", ""),
        "event_counts": dict(_poll_state.get("counts") or {}),
        "last_alerts": list((_poll_state.get("alerts") or [])[:20]),
    }
    _cached["ts"] = now
    _cached["data"] = data
    return dict(data)


def _download(url: str, out_path: str) -> bool:
    try:
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        req = urllib.request.Request(url, headers={"User-Agent": "SilverFoxSentinel/1.0"})
        with urllib.request.urlopen(req, timeout=60) as r, open(out_path, "wb") as f:
            shutil.copyfileobj(r, f)
        if os.path.getsize(out_path) > 1000:
            return True
    except Exception:
        pass
    try:
        if os.path.exists(out_path):
            os.remove(out_path)
        r = subprocess.run([paths.system_exe("curl.exe"), "-L", "--fail", "--connect-timeout", "20", "--max-time", "180",
                            "-sS", "-o", out_path, url], capture_output=True, timeout=200,
                           creationflags=CREATE_NO_WINDOW)
        return r.returncode == 0 and os.path.isfile(out_path) and os.path.getsize(out_path) > 1000
    except Exception:
        return False


def _verify_microsoft(path: str) -> tuple[bool, str]:
    try:
        import winapi
        res = (winapi.verify_signatures([path], timeout=60) or {}).get(os.path.abspath(path).lower())
    except Exception as e:
        return False, f"签名校验异常：{e}"
    if not res:
        return False, "签名校验无结果"
    kind = str(res.get("kind") or "")
    signer = str(res.get("signer") or "")
    cn = str(res.get("cn") or "")
    if kind == "ok" and "microsoft" in (signer + " " + cn).lower():
        return True, f"Microsoft 签名有效（{cn or signer[:80]}）"
    return False, f"签名不符合要求：kind={kind} signer={(cn or signer)[:100]}"


def install_sysmon() -> dict:
    with _lock:
        if not _is_admin():
            return {"ok": False, "msg": "需要管理员权限安装 Sysmon"}
        svc = _service_info()
        if svc:
            return {"ok": True, "already": True, "msg": f"Sysmon 已安装（服务 {svc.get('name')}）"}
        try:
            os.makedirs(INSTALL_DIR, exist_ok=True)
        except Exception as e:
            return {"ok": False, "msg": f"无法创建安装目录：{e}"}
        zpath = os.path.join(INSTALL_DIR, "Sysmon.zip")
        if not _download(SYSMON_URL, zpath):
            return {"ok": False, "msg": "下载 Sysmon.zip 失败（需要联网访问 download.sysinternals.com）"}
        try:
            with zipfile.ZipFile(zpath) as z:
                names = [n for n in z.namelist() if os.path.basename(n).lower() in ("sysmon64.exe", "sysmon.exe")]
                if not any(n.lower().endswith("sysmon64.exe") for n in names):
                    return {"ok": False, "msg": "Sysmon.zip 中未找到 Sysmon64.exe"}
                for n in names:
                    if n.lower().endswith("sysmon64.exe"):
                        with z.open(n) as src, open(EXE_PATH, "wb") as dst:
                            shutil.copyfileobj(src, dst)
                        break
        except Exception as e:
            return {"ok": False, "msg": f"解压 Sysmon64.exe 失败：{e}"}
        ok, detail = _verify_microsoft(EXE_PATH)
        if not ok:
            try:
                os.remove(EXE_PATH)
            except Exception:
                pass
            return {"ok": False, "msg": "拒绝安装：" + detail}
        try:
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                f.write(CONFIG_XML)
        except Exception as e:
            return {"ok": False, "msg": f"写入 Sysmon 配置失败：{e}"}
        try:
            r = subprocess.run([EXE_PATH, "-accepteula", "-i", CONFIG_PATH],
                               capture_output=True, timeout=90, creationflags=CREATE_NO_WINDOW)
            raw_out = (r.stdout or b"") + (r.stderr or b"")
            out = raw_out.decode("mbcs", "replace")
            # Sysmon 卸载后旧事件日志文件残留会导致重装时 wevtutil im 报 4201；
            # 此时把旧 evtx 改名备份后重试一次（不删除证据文件）。
            if r.returncode != 0 and ("wevtutil.exe im failed" in out or "4201" in out or "wevtutil" in out.lower()):
                logp = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows",
                                    r"System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx")
                if os.path.isfile(logp):
                    bk = logp + ".sfbak-%d" % int(time.time())
                    try:
                        os.rename(logp, bk)
                        out += f"\n[retry] renamed old evtx to {bk}\n"
                        r = subprocess.run([EXE_PATH, "-accepteula", "-i", CONFIG_PATH],
                                           capture_output=True, timeout=90, creationflags=CREATE_NO_WINDOW)
                        out += ((r.stdout or b"") + (r.stderr or b"")).decode("mbcs", "replace")
                    except Exception as e2:
                        out += f"\n[retry failed] {e2}"
            if r.returncode != 0:
                return {"ok": False, "msg": f"Sysmon 安装失败 rc={r.returncode}：{out[:300]}"}
        except Exception as e:
            return {"ok": False, "msg": f"运行 Sysmon 安装程序失败：{e}"}
        time.sleep(1.5)
        st = status(force=True)
        if not st.get("installed"):
            return {"ok": False, "msg": "Sysmon 安装命令已执行但未检测到服务，请检查事件日志/安全软件拦截"}
        try:
            with open(STATE_FILE, "w", encoding="utf-8") as f:
                json.dump({"installed_at": time.strftime("%Y-%m-%d %H:%M:%S")}, f)
        except Exception:
            pass
        _reset_poll_state()
        return {"ok": True, "msg": f"Sysmon 已安装并运行（Microsoft 签名校验通过）", "status": st}


def uninstall_sysmon() -> dict:
    with _lock:
        if not _is_admin():
            return {"ok": False, "msg": "需要管理员权限卸载 Sysmon"}
        svc = _service_info()
        if not svc:
            return {"ok": True, "msg": "Sysmon 未安装"}
        exe = _exe_from_binpath(svc.get("binpath") or "") or EXE_PATH
        if not os.path.isfile(exe):
            return {"ok": False, "msg": f"找不到 Sysmon64.exe：{exe}"}
        outs = []
        try:
            for args in ([exe, "-u"], [exe, "-u", "force"]):
                r = subprocess.run(args, capture_output=True, timeout=60, creationflags=CREATE_NO_WINDOW)
                outs.append((r.stdout + r.stderr).decode("mbcs", "replace")[:160])
                time.sleep(1.0)
                if not _service_info():
                    break
        except Exception as e:
            return {"ok": False, "msg": f"卸载 Sysmon 失败：{e}"}
        st = status(force=True)
        if st.get("installed"):
            return {"ok": False, "msg": "卸载后服务仍在：" + " | ".join(outs)[:240]}
        _reset_poll_state()
        return {"ok": True, "msg": "Sysmon 服务已卸载（配置/程序文件保留在 ProgramData 以便再次启用）", "status": st}


def _is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _tag(t: str) -> str:
    return t.rsplit("}", 1)[-1] if "}" in t else t


def parse_events_xml(raw: str) -> list[dict]:
    """解析 wevtutil /f:xml 的多 <Event> 输出。"""
    s = (raw or "").strip()
    if not s:
        return []
    s = s.replace("\ufeff", "")
    # 剥掉每个事件前的 XML 声明（如果有）
    s = re.sub(r"<\?xml[^>]*\?>", "", s)
    try:
        root = ET.fromstring("<root>" + s + "</root>")
    except Exception:
        return []
    out = []
    for ev in root:
        if _tag(ev.tag) != "Event":
            continue
        rec = {"id": 0, "record_id": 0, "time": "", "data": {}}
        for child in ev:
            tg = _tag(child.tag)
            if tg == "System":
                for x in child:
                    xt = _tag(x.tag)
                    if xt == "EventID":
                        try:
                            rec["id"] = int((x.text or "0").strip())
                        except Exception:
                            pass
                    elif xt == "EventRecordID":
                        try:
                            rec["record_id"] = int((x.text or "0").strip())
                        except Exception:
                            pass
                    elif xt == "TimeCreated":
                        rec["time"] = x.attrib.get("SystemTime", "")
            elif tg == "EventData":
                for x in child:
                    if _tag(x.tag) == "Data":
                        nm = x.attrib.get("Name") or ""
                        if nm:
                            rec["data"][nm] = x.text or ""
        out.append(rec)
    return out


def _ioc_domain(name: str) -> str:
    d = str(name or "").strip().rstrip(".").lower()
    if not d:
        return ""
    for bad in getattr(iocs, "MALICIOUS_DOMAINS", []):
        b = str(bad).lower().rstrip(".")
        if b and (d == b or d.endswith("." + b)):
            return b
    return ""


def _event_to_finding(ev: dict) -> list[dict]:
    eid = int(ev.get("id") or 0)
    d = ev.get("data") or {}
    out = []
    if eid == 25:
        img = str(d.get("Image") or "")
        typ = str(d.get("Type") or "")
        low = (img + " " + typ).lower()
        # Sysmon 15 对 PowerShell 7/部分 .NET 主机会报 "Image is replaced"（镜像文件被替换），
        # 并非都等于恶意空洞注入；只有用户可写目录里的进程或明确 hollow/herpaderping 才报严重。
        if any(m in low for m in WRITABLE_MARKERS) or "hollow" in typ.lower() or "herpaderp" in typ.lower():
            out.append({"rule_id": "SM025", "level": "critical", "title": "Sysmon：进程篡改/空洞行为（ProcessTampering）",
                        "evidence": f"Image={img} Type={typ}",
                        "advice": "进程被篡改/替换镜像是银狐常见注入手法；先断网并结束该进程、隔离其文件，再做全盘扫描"})
        else:
            out.append({"rule_id": "SM025", "level": "low", "title": "Sysmon：ProcessTampering 观察",
                        "evidence": f"Image={img} Type={typ}", "advice": "镜像位于系统/工具目录，可能为正常自更新；仅计数观察"})
    elif eid in (19, 20, 21):
        op = str(d.get("Operation") or "").strip()
        if op.lower() in ("created", "创建", ""):
            typ = {19: "WMI 事件过滤器", 20: "WMI 事件消费者", 21: "WMI 订阅绑定"}.get(eid, "WMI 事件")
            out.append({"rule_id": "SM0%d" % (eid - 10), "level": "critical", "title": f"Sysmon：WMI 持久化写入（{typ}）",
                        "evidence": f"User={d.get('User','')} Name={d.get('Name','')} {d.get('Query','') or d.get('Destination','') or d.get('Consumer','')}"[:500],
                        "advice": "WMI 永久订阅是常用无文件持久化；确认后删除对应订阅并隔离相关程序"})
    elif eid == 6:
        sig = str(d.get("SignatureStatus") or "")
        if sig and sig.lower() not in ("valid",):
            out.append({"rule_id": "SM006", "level": "high", "title": "Sysmon：加载了未签名/无效签名驱动",
                        "evidence": f"ImageLoaded={d.get('ImageLoaded','')} Signature={d.get('Signature','')} Status={sig}",
                        "advice": "核对驱动来源；非你安装的硬件/安全驱动请勿重启后继续使用"})
    elif eid == 8:
        src, tgt = str(d.get("SourceImage") or ""), str(d.get("TargetImage") or "")
        if src and tgt and os.path.normcase(src) != os.path.normcase(tgt):
            low = (src + " " + tgt).lower()
            if tgt.lower().endswith("\\lsass.exe") or any(m in low for m in WRITABLE_MARKERS):
                out.append({"rule_id": "SM008", "level": "high" if tgt.lower().endswith("\\lsass.exe") else "medium",
                            "title": "Sysmon：跨进程创建远程线程（CreateRemoteThread）",
                            "evidence": f"{src} → {tgt} StartAddress={d.get('StartAddress','')} StartModule={d.get('StartModule','')}"[:500],
                            "advice": "可能是外挂/注入/调试/输入法/安全软件行为；若来源未知请核查该进程签名与路径"})
            else:
                out.append({"rule_id": "SM008", "level": "low", "title": "Sysmon：远程线程观察",
                            "evidence": f"{src} → {tgt}", "advice": "源/目标均在受保护系统目录，仅计数观察"})
    elif eid == 22:
        qn = _ioc_domain(d.get("QueryName") or "")
        if qn:
            out.append({"rule_id": "SM022", "level": "high", "title": "Sysmon：DNS 查询命中银狐 C2 域名 IOC",
                        "evidence": f"QueryName={d.get('QueryName','')}（匹配 {qn}） Image={d.get('Image','')} PID={d.get('ProcessId','')}",
                        "advice": "该进程近期查询了公开银狐 C2 域名；结合进程路径/签名判断，必要时断网隔离"})
    elif eid == 10:
        if str(d.get("TargetImage") or "").lower().endswith("lsass.exe"):
            # 计数观察，不直接弹高危（系统与安全软件正常也会打开 lsass）
            out.append({"rule_id": "SM010", "level": "low", "title": "Sysmon：进程访问 lsass（观察）",
                        "evidence": f"{d.get('SourceImage','')} GrantedAccess={d.get('GrantedAccess','')}"[:400]})
    elif eid == 1:
        return []
    return out


def poll_events() -> list[dict]:
    """读取 Sysmon 事件并产生高信号告警（未安装/未运行则直接返回空）。"""
    st = status()
    if not st.get("installed") or not st.get("running"):
        return []
    _load_state()
    try:
        r = subprocess.run([paths.system_exe("wevtutil.exe"), "qe", "Microsoft-Windows-Sysmon/Operational",
                            "/c:60", "/rd:true", "/f:xml"],
                           capture_output=True, timeout=20, creationflags=CREATE_NO_WINDOW)
        raw = r.stdout.decode("utf-8", "replace")
    except Exception as e:
        _poll_state["last_error"] = f"wevtutil: {e}"[:200]
        _poll_state["last_poll"] = time.time()
        return []
    evs = parse_events_xml(raw)
    last_id = int(_poll_state.get("last_record_id") or 0)
    max_ev = max([int(x.get("record_id") or 0) for x in evs] or [0])
    if evs and max_ev and last_id and max_ev < last_id:
        # Sysmon 事件日志被重建/清空后 EventRecordID 会从头开始：重置游标并清空旧计数
        last_id = 0
        _poll_state["counts"] = {}
        _poll_state["last_error"] = "检测到 Sysmon 事件日志已重建，记录游标已重置"
    max_id = last_id
    new = []
    counts = dict(_poll_state.get("counts") or {})
    for ev in sorted(evs, key=lambda x: int(x.get("record_id") or 0)):
        rid = int(ev.get("record_id") or 0)
        if rid and rid <= last_id:
            continue
        if rid > max_id:
            max_id = rid
        eid = int(ev.get("id") or 0)
        key = f"SYSMON:{eid}"
        counts[key] = counts.get(key, 0) + 1
        for f in _event_to_finding(ev):
            if str(f.get("level")) == "low":
                continue
            dedupe = f"{f['rule_id']}|{f.get('evidence','')[:160]}"
            if dedupe in _poll_state["seen"]:
                continue
            _poll_state["seen"].add(dedupe)
            f["source"] = "sysmon"
            new.append(f)
            _poll_state["alerts"].insert(0, f)
            del _poll_state["alerts"][40:]
    _poll_state["last_record_id"] = max_id
    _poll_state["counts"] = {k: counts[k] for k in sorted(counts, reverse=True)[:40]}
    _poll_state["last_poll"] = time.time()
    _poll_state["last_error"] = ""
    _save_state()
    return new
