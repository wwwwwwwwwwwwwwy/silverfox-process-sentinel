# -*- coding: utf-8 -*-
"""免费增强 1：下载 / 聊天接收目录落盘监控 + 文件静态预检。

监控 Downloads、桌面、微信/QQ 默认接收目录（以及 SILVERFOX_FILEGUARD_DIRS 指定的额外目录），
发现新的可执行/脚本/快捷方式/压缩包时：
  · 校验 SHA-256、PE 头、MOTW、Authenticode 签名（复用 winapi.verify_signatures）；
  · 检查双扩展名、伪装扩展名、银狐文件名 IOC、LNK 指向、脚本高危命令、压缩包成员；
  · 可按需调用 Microsoft Defender 自定义扫描（MpCmdRun -Scan -ScanType 3 -File）。
本模块只分析 + 产生告警，不自动删除；隔离由 quarantine.py / API 完成。
"""
from __future__ import annotations

import hashlib
import io
import os
import queue
import re
import struct
import subprocess
import threading
import time
import zipfile

import iocs
import paths

CREATE_NO_WINDOW = 0x08000000

EXEC_EXTS = {".exe", ".msi", ".scr", ".pif", ".com", ".cpl", ".hta"}
SCRIPT_EXTS = {".lnk", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
               ".wsf", ".wsh", ".jar", ".reg"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".iso", ".img"}
WATCH_EXTS = EXEC_EXTS | SCRIPT_EXTS | ARCHIVE_EXTS | {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".ppsm", ".potm", ".xlam", ".ppam", ".sldm"}
MACRO_EXTS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".ppsm", ".potm", ".xlam", ".ppam", ".sldm"}
DOC_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".pdf", ".doc", ".docx",
            ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv", ".rtf", ".mp4", ".mp3",
            ".wav", ".avi", ".mkv", ".xml", ".json", ".dat", ".log", ".ini"}
TEXT_SCRIPT_EXTS = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
                    ".wsh", ".hta", ".reg"}
SKIP_SUFFIXES = (".tmp", ".part", ".crdownload", ".download", ".partial", ".opdownload")
MAX_ANALYZE_BYTES = 256 * 1024 * 1024
MAX_SCAN_FILES = 30000

SCRIPT_PATTERNS = [
    ("encoded", re.compile(r"-enc(?:odedcommand)?\b|frombase64string", re.I), 30, "编码/Base64 命令"),
    # 红队 R48：powershell -e/-ec/-en 等编码参数缩写同样执行 Base64 命令，旧正则只认 -enc。
    ("encoded_short", re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?\s-(?:e|ec|en|enco|encod|encode|encoded)\b", re.I), 30, "编码/Base64 命令（缩写参数）"),
    ("scriptblock", re.compile(r"\[scriptblock\]::create|invoke-command\b|\bicm\s+", re.I), 25, "动态执行代码块"),
    ("download", re.compile(r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|certutil\b.*-urlcache|bitsadmin\b.*/transfer", re.I), 25, "从网络下载内容"),
    ("iex", re.compile(r"\biex\b|invoke-expression", re.I), 22, "动态执行代码"),
    ("remote_exec", re.compile(r"\b(mshta|regsvr32|rundll32)\b.*(?:https?://|javascript:)", re.I), 22, "远程脚本宿主执行"),
    ("hidden", re.compile(r"-windowstyle\s+hidden|-w(?:in)?\s+hidden", re.I), 12, "隐藏窗口执行"),
    ("bypass", re.compile(r"-executionpolicy\s+(?:bypass|unrestricted)|-ep\s+bypass", re.I), 8, "绕过 PowerShell 策略"),
    ("persist", re.compile(r"schtasks\s+/create|reg\s+add\b.*\\run(?:once)?\b|wmic\b.*process\s+call\s+create|new-scheduledtask", re.I), 18, "写入计划任务/启动项"),
    ("susp_api", re.compile(r"wscript\.shell|shell\.application|createobject\s*\(\s*[\"']wscript\.shell", re.I), 14, "脚本调用系统壳"),
]
WRITABLE_MARKERS = ("\\appdata\\", "\\temp\\", "\\downloads\\", "\\programdata\\",
                    "\\users\\public\\", "\\desktop\\", "\\$recycle.bin\\")
WECHAT_MARKERS = ("wechat files", "xwechat_files", "wechat_data", "tencent files",
                  "nt_qq", "filerecv", "\\msg\\file", "\\filestorage\\file")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(262144), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def _read_motw(path: str) -> bool:
    """读取 NTFS Zone.Identifier ADS：存在 ZoneId=3 视为来自互联网。"""
    try:
        with open(path + ":Zone.Identifier:$DATA", "rb") as f:
            raw = f.read(4096)
        txt = raw.decode("utf-8", "replace")
        m = re.search(r"(?im)^ZoneId\s*=\s*(\d+)", txt)
        return bool(m and int(m.group(1)) >= 3)
    except Exception:
        return False


def _is_pe(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(64)
            if len(head) < 64 or head[:2] != b"MZ":
                return False
            off = struct.unpack_from("<I", head, 0x3C)[0]
            f.seek(off)
            sig = f.read(4)
            return sig == b"PE\x00\x00"
    except Exception:
        return False


def _double_extension(name: str) -> str:
    low = name.lower()
    parts = low.split(".")
    if len(parts) < 3:
        return ""
    last = "." + parts[-1]
    prev = "." + parts[-2]
    if last in WATCH_EXTS and prev in DOC_EXTS:
        return prev + last
    return ""


def _lnk_info(path: str) -> dict:
    out = {"targets": [], "commands": []}
    try:
        with open(path, "rb") as f:
            data = f.read(2 * 1024 * 1024)
    except Exception:
        return out
    texts = []
    for enc in ("utf-16le", "mbcs", "latin-1"):
        try:
            texts.append(data.decode(enc, "ignore"))
        except Exception:
            pass
    targets, cmds = [], []
    for t in texts:
        for m in re.finditer(r"[A-Za-z]:\\[^\"<>\r\n\x00|]{2,220}", t):
            s = m.group(0).strip()
            if s and s not in targets:
                targets.append(s)
        for m in re.finditer(r"\\\\[A-Za-z0-9_.\-]+\\[^\"<>\r\n\x00|]{1,180}", t):
            s = m.group(0).strip()
            if s and s not in targets:
                targets.append(s)
        for m in re.finditer(r"(?i)(powershell|cmd(?:\.exe)?|wscript|cscript|mshta|rundll32|regsvr32|\\\\[^\\]+\\[^\s]{1,80})", t):
            s = m.group(0)
            if s not in cmds:
                cmds.append(s)
        for m in re.finditer(r"(?i)-enc(?:odedcommand)?\b|-w(?:in)?\s+hidden|/c\s+", t):
            s = m.group(0)
            if s not in cmds:
                cmds.append(s)
    out["targets"] = [x for x in targets if re.search(r"\.(exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|scr|com|msi|lnk)\b", x, re.I) or x.startswith("\\\\")][:8]
    out["commands"] = cmds[:8]
    return out


def _origin_label(path: str) -> str:
    low = path.lower()
    if any(m in low for m in WECHAT_MARKERS):
        return "聊天接收目录"
    if "\\downloads\\" in low:
        return "下载目录"
    if "\\desktop\\" in low:
        return "桌面"
    return "监控目录"


def _static_analyze(path: str, sig_result: dict | None = None, run_defender: bool = False) -> dict:
    """纯本地静态预检，返回 {ok, path, name, ext, size, sha256, level, score, reasons, ...}。"""
    p = os.path.abspath(path)
    name = os.path.basename(p)
    ext = os.path.splitext(name)[1].lower()
    out = {"ok": False, "path": p, "name": name, "ext": ext, "source": _origin_label(p),
           "size": 0, "sha256": "", "level": "clean", "score": 0, "reasons": [],
           "signature": None, "motw": False, "defender_scan": None}
    try:
        if not os.path.isfile(p):
            return out
        out["size"] = os.path.getsize(p)
        out["ok"] = True
    except Exception:
        return out
    reasons = []

    def add(rid: str, title: str, weight: int, evidence: str, force_level: str = ""):
        reasons.append({"rule_id": rid, "title": title, "weight": weight,
                        "evidence": str(evidence)[:500], "force_level": force_level})

    score = 0
    if ext in EXEC_EXTS or ext in SCRIPT_EXTS:
        score += 18
        add("FG001", "可执行/脚本类文件落地", 0,
            f"{out['source']} 出现 {ext or '未知类型'} 文件：{p}")
    elif ext in ARCHIVE_EXTS:
        score += 6
        add("FG002", "压缩包/镜像文件落地", 0, f"{out['source']} 出现压缩包/镜像：{p}")
    elif ext in MACRO_EXTS:
        score += 15
        add("FG021", "启用宏的 Office 文档落盘", 0, f"{out['source']} 出现启用宏的 Office 文档 {ext}：{p}")
    else:
        add("FG000", "非常见可执行类型", 0, f"类型 {ext or '无扩展名'}：{p}")

    low_name = name.lower()
    for bad in getattr(iocs, "MALICIOUS_FILENAMES", []):
        if bad and (low_name == bad.lower() or low_name.startswith(bad.lower())):
            add("FG003", "文件名命中银狐 IOC", 80, f"文件名 {name} 在公开银狐样本名单中", "critical")
            break

    dbl = _double_extension(name)
    if dbl:
        add("FG004", "双扩展名伪装", 45, f"文件名 {name} 同时使用文档扩展名与可执行扩展名（{dbl}）", "high")

    is_pe = _is_pe(p)
    if is_pe and ext not in (EXEC_EXTS | {".dll", ".sys", ".ocx"}):
        add("FG005", "PE 程序伪装成非可执行文件", 65,
            f"文件头为 MZ/PE，但扩展名为 {ext or '无'}：{name}", "critical")

    motw = _read_motw(p)
    out["motw"] = motw
    if motw:
        add("FG006", "带网络下载标记（Mark of the Web）", 10, "文件带 Zone.Identifier（ZoneId≥3）")

    if out["size"] > MAX_ANALYZE_BYTES:
        add("FG007", "文件过大仅做基础登记", 0, f"大小 {out['size']} 字节，未读取内容")
        out["reasons"] = reasons
        out["score"] = min(score, 20)
        out["level"] = "low" if ext in WATCH_EXTS else "clean"
        return out

    if out["size"] > 0:
        out["sha256"] = _sha256_file(p)

    # 数字签名（交给调用方注入结果便于单测；默认才调用 winapi 慢校验）
    sig = sig_result
    if sig is None and (is_pe or ext in SCRIPT_EXTS | {".dll", ".sys"}):
        try:
            import winapi
            sig = (winapi.verify_signatures([p]) or {}).get(p.lower())
        except Exception:
            sig = None
    out["signature"] = sig or {}
    kind = str((sig or {}).get("kind") or "")
    signer = str((sig or {}).get("signer") or "")
    cn = str((sig or {}).get("cn") or "")
    if kind in ("forged", "untrusted"):
        add("FG008", "签名无效/不受信任", 45, f"签名状态：{(sig or {}).get('status_zh') or kind}（{signer[:90]}）", "high")
    elif kind == "unsigned":
        add("FG009", "程序未签名", 18, "Authenticode 状态：未签名")
    elif kind == "ok":
        score -= 12
        add("FG010", "已签名（已降低风险权重）", 0, f"签名主体：{cn or signer[:100]}")
    for bad_signer in getattr(iocs, "ABUSED_SIGNERS", []):
        if bad_signer and bad_signer.lower() in (signer + " " + cn).lower():
            add("FG011", "签名主体命中滥用名单", 55,
                f"签名主体 {signer[:100]} 命中公开滥用的签名主体 {bad_signer}", "critical")
            break

    # LNK 快捷方式
    lnk = None
    if ext == ".lnk":
        lnk = _lnk_info(p)
        out["lnk"] = lnk
        targets = lnk.get("targets") or []
        cmds = lnk.get("commands") or []
        low_comb = (" ".join(targets) + " " + " ".join(cmds)).lower()
        if targets:
            add("FG012", "快捷方式指向目标", 0, "目标：" + "；".join(targets[:4])[:360])
        if any(k in low_comb for k in ("powershell", "cmd.exe", "cmd ", "wscript", "cscript",
                                       "mshta", "rundll32", "regsvr32", "-enc", "-encodedcommand",
                                       "hidden", "/c ")):
            add("FG013", "快捷方式携带脚本/命令行执行", 35,
                f"命令特征：{'；'.join((cmds or targets)[:6])[:300]}", "high")
        if any(m in t.lower() for t in targets for m in WRITABLE_MARKERS):
            add("FG014", "快捷方式指向用户可写目录", 25,
                "目标位于 AppData/Temp/Downloads/ProgramData 等可写目录：" + "；".join(targets[:3])[:260])
        if any(t.startswith("\\\\") for t in targets):
            add("FG015", "快捷方式指向网络共享路径", 30, "目标：" + "；".join([t for t in targets if t.startswith("\\\\")][:3])[:260])

    # 文本脚本内容检查
    if ext in TEXT_SCRIPT_EXTS:
        raw = b""
        try:
            with open(p, "rb") as f:
                # 红队 R35：旧版只读前 1MB，前面塞满注释即可让恶意命令完全逃过静态检测。
                # 改为读取最多 16MB；超大脚本取“前 8MB + 尾 8MB”，头部填充再也藏不住尾部。
                _sz = int(out.get("size") or 0)
                if _sz <= 16 * 1024 * 1024:
                    raw = f.read(16 * 1024 * 1024)
                else:
                    _half = 8 * 1024 * 1024
                    raw = f.read(_half)
                    try:
                        f.seek(max(0, _sz - _half))
                        raw += b"\n" + f.read(_half)
                    except Exception:
                        pass
        except Exception:
            raw = b""
        text = ""
        for enc in ("utf-8-sig", "utf-16", "gbk", "latin-1"):
            try:
                text = raw.decode(enc)
                break
            except Exception:
                continue
        matched = []
        pattern_score = 0
        for key, rx, weight, label in SCRIPT_PATTERNS:
            m = rx.search(text or "")
            if m:
                matched.append((key, label, weight, m.group(0)[:80]))
        for key, label, weight, sample in matched:
            pattern_score += weight
            add("FG016", f"脚本含高危命令：{label}", weight,
                f"命中片段：{sample}（规则 {key}）", "high" if (weight >= 25 or len(matched) >= 3) else "")
        out["script_matches"] = matched
        if len(matched) >= 2 and any(k in ("encoded", "download", "iex", "remote_exec") for k, *_ in matched):
            add("FG017", "脚本包含多条下载/解码/执行组合命令", 15,
                "组合特征：" + "、".join(label for _, label, _, _ in matched[:5]), "high")

    # Office 宏文档检查（红队 R68：.docm/.xlsm 等 ZIP/OOXML 文档内嵌 VBA 工程）
    if ext in MACRO_EXTS:
        has_vba = False
        try:
            if zipfile.is_zipfile(p):
                with zipfile.ZipFile(p) as _z:
                    for _n in _z.namelist()[:3000]:
                        _ln = _n.replace("\\", "/").lower()
                        if "vbaproject.bin" in _ln or _ln.endswith("vbadata.xml"):
                            has_vba = True
                            break
        except Exception:
            pass
        if has_vba:
            add("FG022", "宏文档包含 VBA 宏工程", 35, f"压缩包内发现 vbaProject.bin：{name}", "high")
        else:
            add("FG023", "启用宏的 Office 文档（未检出 VBA 工程）", 20, f"{ext} 文档：{name}")

    # ZIP 成员检查
    if ext == ".zip":
        members = []
        risky_members = []
        try:
            with zipfile.ZipFile(p) as z:
                infos = z.infolist()
                if len(infos) > 2000:
                    add("FG018", "压缩包成员数量异常", 15, f"共 {len(infos)} 个条目")
                for zi in infos[:2000]:
                    n = zi.filename
                    if zi.is_dir():
                        continue
                    members.append(n)
                    ne = os.path.splitext(n)[1].lower()
                    if ne in WATCH_EXTS or _double_extension(os.path.basename(n)):
                        risky_members.append(n)
        except Exception:
            pass
        out["archive_members"] = len(members)
        out["archive_risky"] = risky_members[:12]
        if risky_members:
            w = 22 if len(risky_members) == 1 else 35
            if any(os.path.splitext(m)[1].lower() in (".lnk", ".scr", ".pif", ".hta") for m in risky_members):
                w += 12
            add("FG019", "压缩包内含可执行/快捷方式/脚本", w,
                f"发现 {len(risky_members)} 个：{'；'.join(risky_members[:6])}"[:360],
                "high" if w >= 45 else "")

    # 来源加成（聊天接收目录比普通下载更常被用于投递）
    if out["source"] == "聊天接收目录":
        score += 8
        add("FG020", "来自聊天/微信/QQ 接收目录", 0, f"路径：{p}")

    total = max(0, score + sum(int(x.get("weight") or 0) for x in reasons))
    out["score"] = min(100, total)
    if any(x.get("force_level") == "critical" for x in reasons):
        lvl = "critical"
    elif out["score"] >= 85:
        lvl = "critical"
    elif out["score"] >= 60 or any(x.get("force_level") == "high" for x in reasons):
        lvl = "high"
    elif out["score"] >= 35:
        lvl = "medium"
    elif out["score"] >= 15:
        lvl = "low"
    else:
        lvl = "clean"
    out["level"] = lvl
    out["reasons"] = [{k: v for k, v in r.items() if k != "force_level"} for r in reasons]

    if run_defender and out["level"] in ("medium", "high", "critical") and os.path.isfile(p):
        out["defender_scan"] = _defender_scan(p)
    return out


def _defender_scan(path: str) -> dict:
    """调用 Microsoft Defender 自定义扫描单个文件（MpCmdRun -Scan -ScanType 3 -File）。"""
    out = {"ran": False, "result": "skipped", "rc": None, "exe": ""}
    try:
        import defguard
        exe = defguard.find_scan_exe()
    except Exception:
        exe = ""
    out["exe"] = exe
    if not exe or not os.path.isfile(exe) or not os.path.isfile(path):
        return out
    try:
        r = subprocess.run([exe, "-Scan", "-ScanType", "3", "-File", path],
                           capture_output=True, timeout=60, creationflags=CREATE_NO_WINDOW)
        out["ran"] = True
        out["rc"] = r.returncode
        txt = (r.stdout + r.stderr).decode("mbcs", "replace")
        low = txt.lower()
        negative = ("no threat" in low or "found no" in low or "未发现威胁" in txt
                    or "没有威胁" in txt or "无威胁" in txt)
        threat_sig = (r.returncode == 2
                      or "found the following" in low
                      or "threats found" in low
                      or ("threat" in low and not negative)
                      or ("威胁" in txt and not negative))
        if threat_sig:
            out["result"] = "threat"
        elif r.returncode == 0 or negative:
            out["result"] = "clean"
        elif "already running" in low:
            out["result"] = "busy"
        else:
            out["result"] = "unknown"
    except Exception as e:
        out["result"] = "error:" + type(e).__name__
    return out


def _default_roots() -> list[str]:
    roots = []
    env = os.environ.get("SILVERFOX_FILEGUARD_DIRS") or ""
    for x in env.split(os.pathsep):
        if x.strip():
            roots.append(os.path.abspath(os.path.expandvars(x.strip())))
    try:
        # 仅读取管理员保护的安全状态目录下的额外监控目录配置（红队 R13：旧版用户数据目录配置可被改成 C:\ 造成扫描 DoS）
        cfg = os.path.join(paths.SECURE_DIR, "fileguard_dirs.json")
        import json
        with open(cfg, "r", encoding="utf-8") as f:
            for x in json.load(f):
                if isinstance(x, str) and x.strip():
                    p = os.path.abspath(os.path.expandvars(x.strip()))
                    low = p.lower().rstrip("\\")
                    if low in ("c:", "d:", "e:", "c:\\windows", "c:\\program files", "c:\\program files (x86)"):
                        continue
                    roots.append(p)
    except Exception:
        pass
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    docs = os.path.join(home, "Documents")
    for p in (os.path.join(home, "Downloads"), os.path.join(home, "Desktop"),
              os.path.join(docs, "WeChat Files"), os.path.join(docs, "xwechat_files"),
              os.path.join(docs, "WeChat_Data"), os.path.join(home, "WeChat Files"),
              os.path.join(docs, "Tencent Files"), os.path.join(docs, "nt_qq"),
              os.path.join(home, "Tencent Files"), os.path.join(home, "nt_qq")):
        roots.append(p)
    return roots


def discover_roots() -> list[str]:
    """把聊天软件的收件目录展开成实际文件目录（限制深度，避免全盘扫描）。"""
    out, seen = [], set()

    def add(p: str):
        try:
            p = os.path.abspath(p)
            k = os.path.normcase(p)
            if k not in seen and os.path.isdir(p):
                seen.add(k)
                out.append(p)
        except Exception:
            pass

    for raw in _default_roots():
        if not os.path.isdir(raw):
            continue
        base = os.path.basename(raw).lower()
        if base in ("wechat files", "xwechat_files", "wechat_data", "tencent files", "nt_qq", "tencent files"):
            # 找该聊天根下的接收文件子目录（最多 6 层、最多 80 个候选）
            found = 0
            for cur, dirs, _files in os.walk(raw):
                depth = cur[len(raw):].count(os.sep)
                if depth > 5:
                    dirs[:] = []
                    continue
                dirs[:] = [d for d in dirs if d.lower() not in ("cache", "emoji", "image", "video", "audio", "avatar", "sns")]
                bn = os.path.basename(cur).lower()
                if bn in ("file", "filerecv", "download", "downloads", "filecache", "attach"):
                    add(cur)
                    found += 1
                    if found >= 80:
                        break
            if found == 0:
                add(raw)
        else:
            add(raw)
    if not out:
        for p in _default_roots():
            add(p)
    return out


def check_path(path: str, run_defender: bool = False, sig_result: dict | None = None) -> dict:
    return _static_analyze(path, sig_result=sig_result, run_defender=run_defender)


def path_allowed_for_analysis(path: str) -> bool:
    """R10：接口只允许分析用户目录/TEMP 下的普通文件，避免令牌泄露后被用作系统文件哈希探针。"""
    def _under(p: str, root: str) -> bool:
        try:
            if not root:
                return False
            a = os.path.normcase(os.path.abspath(p))
            b = os.path.normcase(os.path.abspath(root))
            return os.path.commonpath([a, b]) == b
        except Exception:
            return False
    try:
        raw = os.path.abspath(str(path or ""))
        # 红队 R38：按 realpath 解析并拒绝联接/符号链接，否则 TEMP 下的 junction 可让管理员服务
        # 读取普通用户无权访问的系统文件元数据/哈希。
        p = os.path.realpath(raw)
        if os.path.normcase(p) != os.path.normcase(raw):
            return False
        if not os.path.isfile(p):
            return False
        for prot in (paths.PROGRAM_DIR, paths.SECURE_DIR, paths.DATA_DIR):
            if _under(p, prot):
                return False
        home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
        tmp = os.environ.get("TEMP") or os.environ.get("TMP") or ""
        if not (_under(p, home) or _under(p, tmp)):
            return False
        if os.path.getsize(p) > MAX_ANALYZE_BYTES:
            return False
        return True
    except Exception:
        return False


class FileGuard:
    """后台落盘监控：基线只登记已有文件，之后新增/变化的风险类型文件才进入分析队列。"""

    def __init__(self, on_finding=None, run_defender: bool = True, scan_roots: list[str] | None = None):
        self.on_finding = on_finding
        self.run_defender = run_defender
        self._roots_override = scan_roots
        self.roots: list[str] = []
        self.known: dict[str, tuple[int, int]] = {}
        self.pending: dict[str, tuple[tuple[int, int], float]] = {}
        self.queue: "queue.Queue[str]" = queue.Queue(maxsize=128)
        self.dropped = 0
        self.rate_limited = 0
        self._sig_times: list[float] = []
        self._def_times: list[float] = []
        self.results: list[dict] = []
        self.findings: list[dict] = []
        self.alerted: set[str] = set()
        self.last_scan = 0.0
        self.last_root_refresh = 0.0
        self.last_error = ""
        self.scanned_roots = 0
        self.baseline_files = 0
        self.ready = False
        self.total_findings = 0
        self.defender_scans = 0
        self._stop = False
        self._threads_started = False
        self._lock = threading.RLock()
        self._last_status_dump = 0.0

    def roots_list(self) -> list[str]:
        if self._roots_override is not None:
            return [os.path.abspath(p) for p in self._roots_override if os.path.isdir(p)]
        now = time.time()
        if not self.roots or now - self.last_root_refresh > 120:
            self.roots = discover_roots()
            self.last_root_refresh = now
        return list(self.roots)

    def _walk_risky(self, roots: list[str]) -> dict[str, tuple[int, int]]:
        out = {}
        count = 0
        for root in roots:
            try:
                for cur, dirs, files in os.walk(root):
                    depth = cur[len(root):].count(os.sep)
                    if depth > 6:
                        dirs[:] = []
                        continue
                    dirs[:] = [d for d in dirs if not d.startswith(".") and d.lower() not in ("node_modules", "__pycache__", ".git")]
                    for fn in files:
                        low = fn.lower()
                        if low.endswith(SKIP_SUFFIXES):
                            continue
                        if os.path.splitext(low)[1] not in WATCH_EXTS:
                            continue
                        fp = os.path.join(cur, fn)
                        try:
                            st = os.stat(fp)
                            out[os.path.normcase(os.path.abspath(fp))] = (st.st_mtime_ns, st.st_size)
                            count += 1
                            if count >= MAX_SCAN_FILES:
                                return out
                        except Exception:
                            continue
            except Exception as e:
                self.last_error = f"{root}: {e}"[:200]
        return out

    def _scan_and_queue(self, baseline: bool = False):
        roots = self.roots_list()
        self.scanned_roots = len(roots)
        now = time.time()
        cur = self._walk_risky(roots)
        # 自检：清理已消失条目
        for p in list(self.known.keys()):
            if p not in cur:
                self.known.pop(p, None)
        for p in list(self.pending.keys()):
            if p not in cur:
                self.pending.pop(p, None)
        if baseline:
            self.known = cur
            self.baseline_files = len(cur)
            self.ready = True
            self.last_scan = now
            return []
        queued = []
        for p, key in cur.items():
            if self.known.get(p) == key:
                continue
            # 文件刚写入可能还没稳定：延迟到下一次采样（或至少 0.8s）
            pend = self.pending.get(p)
            if pend is None or pend[0] != key:
                self.pending[p] = (key, now)
                continue
            if now - pend[1] < 0.6:
                continue
            if len(queued) >= 24:
                self.dropped += 1
                continue
            self.known[p] = key
            self.pending.pop(p, None)
            queued.append(p)
            try:
                self.queue.put_nowait(p)
            except queue.Full:
                self.dropped += 1
                self.known.pop(p, None)
        self.last_scan = now
        return queued

    def _process_path(self, p: str):
        try:
            now = time.time()
            # 限流（红队 R14）：短时间大量文件涌入时限制昂贵的签名校验/Defender 扫描次数；
            # 超限的文件仍按静态+“批量涌入”告警，不会静默放过。
            self._sig_times = [t for t in self._sig_times if now - t < 60.0]
            self._def_times = [t for t in self._def_times if now - t < 60.0]
            do_sig = len(self._sig_times) < 40
            if do_sig:
                self._sig_times.append(now)
            res = _static_analyze(p, sig_result=(None if do_sig else {"kind": "unknown", "status_zh": "签名校验已限流"}),
                                  run_defender=False)
            if not res.get("ok"):
                return
            if not do_sig:
                self.rate_limited += 1
                res["reasons"].append({"rule_id": "FG040", "title": "短时间大量文件涌现（签名校验已限流）",
                                       "weight": 30, "evidence": "60 秒内超过 40 个新文件，签名校验进入限流",
                                       "force_level": ""})
                res["score"] = min(100, int(res.get("score") or 0) + 30)
                if res.get("level") in ("clean", "low"):
                    res["level"] = "medium" if res["score"] >= 35 else "low"
            if self.run_defender and res.get("level") in ("medium", "high", "critical") and len(self._def_times) < 6:
                self._def_times.append(now)
                res["defender_scan"] = _defender_scan(p)
                if (res.get("defender_scan") or {}).get("ran"):
                    self.defender_scans += 1
                if (res.get("defender_scan") or {}).get("result") == "threat":
                    res["level"] = "critical"
                    res["score"] = max(100, int(res.get("score") or 0))
                    res["reasons"].insert(0, {
                        "rule_id": "FG030", "title": "Microsoft Defender 定向扫描发现威胁",
                        "evidence": f"MpCmdRun 返回码 {(res.get('defender_scan') or {}).get('rc')}，Defender 已报告威胁"})
                elif (res.get("defender_scan") or {}).get("result") == "clean":
                    res["reasons"].append({
                        "rule_id": "FG031", "title": "Defender 定向扫描未发现威胁",
                        "evidence": "MpCmdRun -Scan -ScanType 3 -File 返回 0"})
            dedupe = "%s|%s|%s" % (os.path.normcase(p), res.get("sha256", ""), res.get("level"))
            with self._lock:
                self.results.insert(0, res)
                del self.results[120:]
            if res.get("level") in ("medium", "high", "critical"):
                if dedupe not in self.alerted:
                    self.alerted.add(dedupe)
                    with self._lock:
                        self.findings.insert(0, self._public(res))
                        del self.findings[120:]
                        self.total_findings += 1
                    if callable(self.on_finding):
                        try:
                            self.on_finding(res)
                        except Exception:
                            pass
        except Exception as e:
            self.last_error = f"analyze {p}: {e}"[:200]

    @staticmethod
    def _public(res: dict) -> dict:
        d = dict(res)
        d["reasons"] = [{k: v for k, v in r.items() if k != "force_level"} for r in res.get("reasons") or []]
        return d

    def _watch_loop(self):
        # 启动后先做一轮基线，避免把用户已有文件全部当成新落地
        while not self._stop:
            try:
                self._scan_and_queue(baseline=not self.ready)
            except Exception as e:
                self.last_error = f"watch: {e}"[:200]
            time.sleep(2.0)

    def _work_loop(self):
        while not self._stop:
            try:
                p = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            except Exception:
                continue
            if self._stop:
                break
            self._process_path(p)

    def start(self):
        with self._lock:
            if self._threads_started:
                return
            self._threads_started = True
        threading.Thread(target=self._watch_loop, daemon=True, name="fileguard-watch").start()
        threading.Thread(target=self._work_loop, daemon=True, name="fileguard-work").start()

    def stop(self):
        self._stop = True

    def rescan_baseline(self):
        self.ready = False
        self.known.clear()
        self.pending.clear()

    def scan_now(self, baseline: bool = False) -> list[str]:
        return self._scan_and_queue(baseline=baseline)

    def analyze_now(self, path: str, run_defender: bool | None = None) -> dict:
        res = _static_analyze(path, run_defender=self.run_defender if run_defender is None else run_defender)
        if not res.get("ok"):
            return res
        ds = res.get("defender_scan") or {}
        if ds.get("result") == "threat":
            res["level"] = "critical"
            res["score"] = max(100, int(res.get("score") or 0))
            res["reasons"].insert(0, {"rule_id": "FG030", "title": "Microsoft Defender 定向扫描发现威胁",
                                      "evidence": f"MpCmdRun 返回码 {ds.get('rc')}"})
        with self._lock:
            self.results.insert(0, res)
            del self.results[120:]
            if res.get("level") in ("medium", "high", "critical"):
                self.findings.insert(0, self._public(res))
                del self.findings[120:]
        return res

    def status(self) -> dict:
        with self._lock:
            roots = list(self.roots)
            return {
                "ready": self.ready,
                "roots": roots[:20],
                "root_count": len(roots),
                "baseline_files": self.baseline_files,
                "last_scan": self.last_scan,
                "last_error": self.last_error,
                "total_findings": self.total_findings,
                "defender_scans": self.defender_scans,
                "dropped": self.dropped,
                "rate_limited": self.rate_limited,
                "findings": list(self.findings[:40]),
                "recent": [self._public(x) for x in self.results[:20]],
            }
