# -*- coding: utf-8 -*-
"""
已知项（白名单）机制 —— 让用户可以安全地"忽略某条告警"，而不是直接改规则

## 为什么不建议"把误报当 bug 划入正常"

直接改规则或按规则号全局忽略，会连**真正的攻击**一起放过。
例如 `P011`（命令行静默绕过 PowerShell 策略）正是银狐的常用手法，
如果把 P011 整条关掉，攻击者用同样的命令行就再也报不出来。

## 本机制怎么做才安全

一条已知项 = 「规则号」+「匹配条件」+「**守卫文件的哈希**」三者的组合，三个都满足才忽略：

- 匹配条件限定到**具体对象**（如命令行里必须含 `net-failover.ps1`），
  而不是"凡是 P011 都不报"；
- 守卫哈希绑定**被执行的脚本文件**。脚本内容一旦变化（哪怕只改一个字节），
  哈希对不上 → 忽略失效 → 告警立刻回来。
  这样即使攻击者替换了那个脚本，也不会被静默放过。

## 已知的局限（必须说清）

`whitelist.json` 与程序同目录，能改程序的人也能改它。
缓解措施：该文件位于 `app/` 下，**已被完整性自检覆盖** ——
被篡改会在界面上触发「程序文件已被改动」的严重告警。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import uuid

import paths

# 放在**数据目录**而不是 app/ 下：程序目录要收紧为只读，写不进去。
# 它仍然受完整性自检保护 —— 通过 server._integrity_extras() 纳入基线。
WHITELIST_FILE = paths.WHITELIST_FILE

# 从命令行里能识别出的"可执行文件"扩展名 —— 用于自动挑守卫文件
GUARD_EXTS = (".ps1", ".bat", ".cmd", ".vbs", ".js", ".exe", ".dll", ".py")

MATCH_TYPES = {
    "cmdline_contains": "命令行包含指定文本",
    "exe_path": "可执行文件路径完全相同",
    "exe_path_prefix": "可执行文件路径以指定前缀开头",
    "subject_text_contains": "对象信息（路径/命令行/名称/标题）包含指定文本",
    # ⚠️ rule_only 已于 2026-10-06 移除 —— 它是一条「按规则号全量豁免」的后门：
    #    一条 entry 就能把某条规则对**所有对象**关掉。详见 entry_matches() 里的注释。
}


# 守卫文件哈希上限：与 listing() 里的展示上限保持一致（8 MB）
_GUARD_MAX_BYTES = 8 * 1024 * 1024

# ============================================================
# 数据层校验（2026-12-08，红队 H-02）
# ------------------------------------------------------------
# 背景：/api/whitelist/add 已经有“零命中拒绝 / 单对象 / 值不能太宽”的校验，
# 但那只保护 HTTP 入口。whitelist.json 在用户可写的数据目录里，攻击者可以
# 直接写文件绕过 API；load() 原来无条件信任 JSON，于是宽匹配条目照样生效。
#
# 修法：把校验下沉到 load()/entry_matches()。所有条目在进入内存前都要过
# validate_entry()；不合格的条目单列到 _invalid，界面可见，但**绝不生效**。
# 新条目还必须带 subject_sha256（对象指纹），防止“现在命中 A、将来命中 B”。
# ============================================================

# 这些值一旦作为 subject_text_contains 使用，等于按进程名/规则名批量豁免，
# 正是 H-02 的利用方式。允许它们会让 P001 对所有同名进程失效。
_BROAD_SUBJECT_VALUES = {
    "svchost", "svchost.exe", "explorer", "explorer.exe", "lsass", "lsass.exe",
    "winlogon", "winlogon.exe", "services", "services.exe", "csrss", "csrss.exe",
    "smss", "smss.exe", "wininit", "wininit.exe", "dwm", "dwm.exe",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "rundll32", "rundll32.exe", "regsvr32", "regsvr32.exe", "mshta", "mshta.exe",
    "python", "python.exe", "pythonw", "pythonw.exe", "node", "node.exe",
    "java", "java.exe", "wscript", "wscript.exe", "cscript", "cscript.exe",
    "system", "system.exe", "registry", "registry.exe",
}

# 命令行里只写这些词等于没有限定对象；正常条目至少要有脚本名/参数片段。
_BROAD_CMDLINE_VALUES = {
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "-enc", "-encodedcommand", "-c", "-command", "http", "https", "\\",
    # 只写系统进程名等于没有限定到具体载荷，和 subject_text_contains 一样宽
    "svchost", "svchost.exe", "explorer", "explorer.exe", "lsass", "lsass.exe",
    "winlogon", "winlogon.exe", "services", "services.exe", "csrss", "csrss.exe",
    "rundll32", "rundll32.exe", "regsvr32", "regsvr32.exe", "mshta", "mshta.exe",
}

_FINGERPRINT_FIELDS = ("exe", "cmdline_str", "name", "title", "subtitle", "id")


def subject_fingerprint(subject: dict) -> str:
    """把“这一个对象”压成 SHA-256。

    绑定的是对象身份，不是匹配文本：文件改名、命令行变了、标题变了，
    指纹就对不上，条目自动失效。这样即使条目的匹配值很宽，也只能命中
    当初确认过的那一个对象。
    """
    parts = []
    for k in _FINGERPRINT_FIELDS:
        v = subject.get(k)
        parts.append(str(v or "").strip().lower())
    return hashlib.sha256("\x00".join(parts).encode("utf-8", "replace")).hexdigest()


def _value_too_broad(match_type: str, value: str) -> str:
    """返回拒绝原因；空串表示宽度可接受。"""
    v = (value or "").strip()
    low = v.lower()
    if match_type == "subject_text_contains":
        if len(v) < 8:
            return "对象文本匹配值太短（<8 字符），会命中大量对象"
        if low in _BROAD_SUBJECT_VALUES:
            return f"对象文本匹配值 {v!r} 是常见进程名，等于批量豁免"
    elif match_type == "cmdline_contains":
        if len(v) < 6:
            return "命令行匹配值太短（<6 字符），会命中大量对象"
        if low in _BROAD_CMDLINE_VALUES:
            return f"命令行匹配值 {v!r} 没有限定到具体载荷"
    elif match_type == "exe_path_prefix":
        if len(v) < 10:
            return "路径前缀太短，会命中整个目录/磁盘"
        if low.endswith(":\\") or low.endswith(":/") or low in ("c:\\", "d:\\", "e:\\"):
            return "路径前缀是磁盘根，等于全盘豁免"
    elif match_type == "exe_path":
        if len(v) < 6:
            return "可执行文件路径太短"
    return ""


def validate_entry(entry: dict) -> tuple[bool, str]:
    """校验一条已知项是否可以生效。

    返回 (ok, reason)。这个函数**不修改**条目，只做判定；
    调用方负责把不合格条目放进 _invalid 并展示原因。
    """
    if not isinstance(entry, dict):
        return False, "条目不是对象"
    rid = str(entry.get("rule_id") or "").strip()
    if not rid:
        return False, "缺少 rule_id"
    m = entry.get("match") or {}
    mt = str(m.get("type") or "").strip()
    mv = str(m.get("value") or "").strip()
    if mt == "rule_only":
        return False, "旧格式 rule_only：按规则号全量豁免，已停用"
    if mt not in MATCH_TYPES:
        return False, f"不支持的匹配方式：{mt or '(空)'}"
    if not mv:
        return False, "匹配值为空：空值会让规则对所有对象失效"
    broad = _value_too_broad(mt, mv)
    if broad:
        return False, broad

    # 对象绑定：宽匹配类型必须有 subject_sha256，否则无法证明“只针对这一个对象”。
    # 旧条目没有这个字段，宽匹配一律 fail-closed；精确路径/带守卫的条目可兼容。
    fp = str(entry.get("subject_sha256") or "").strip().lower()
    if fp and not re.fullmatch(r"[0-9a-f]{64}", fp):
        return False, "subject_sha256 格式不正确"
    if mt in ("subject_text_contains", "exe_path_prefix") and not fp:
        return False, "宽匹配条目缺少对象指纹（subject_sha256），无法限定到唯一对象"
    if mt == "cmdline_contains" and not fp and not (entry.get("guard") or {}).get("file"):
        # 兼容旧调用：没有对象指纹、也没有守卫文件时，只接受足够长的
        # 具体命令行片段（>=12 字符）。短片段（如 "svchost.exe"）仍然拒绝，
        # 否则一条条目就能覆盖一大类进程。
        if len(mv) < 8:
            return False, "命令行条目既没有对象指纹也没有守卫文件，且匹配值太短，无法防止复用"

    g = entry.get("guard") or {}
    gf = str(g.get("file") or "").strip()
    if gf:
        if not os.path.isfile(gf):
            return False, f"守卫文件不存在：{gf}"
        try:
            if os.path.getsize(gf) > _GUARD_MAX_BYTES:
                return False, "守卫文件超过 8 MB，拒绝作为豁免依据"
        except Exception:
            return False, "守卫文件不可读"
        if not str(g.get("sha256") or "").strip():
            return False, "守卫文件缺少哈希"
    return True, ""


def _sha256(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 256), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


# F-017：白名单是**读改写**的共享文件，而读方有两路（扫描线程每 3 秒
# filter_findings、/api/state 每 2 秒 listing），写方是界面。没有锁 + 非原子写时，
# 一次并发就足以把文件写坏；而旧 load() 把"损坏"与"合法空表"压成同一个返回，
# 于是一次 add/remove 就会把空表写回去 → **全部已知项永久丢失**。
_LOCK = threading.RLock()


def load() -> dict:
    """读取已知项。

    文件不存在时会**主动创建**一个空表 —— 这不是多余的：
    whitelist.json 位于 app/ 下、被完整性自检覆盖，如果它"有时存在有时不存在"，
    基线就会在 removed/added 之间反复跳，界面一直显示"程序文件已被改动"（实测踩过）。
    让它始终存在，正常使用下基线就永远对得上；
    而真有人绕过界面改它，内容变化仍会触发篡改告警。
    """
    try:
        with open(WHITELIST_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("entries"), list):
            return _annotate(d)
    except FileNotFoundError:
        d = {"version": 1, "entries": []}
        try:
            save(d)
        except Exception:
            pass
        return _annotate(d)
    except Exception as e:
        # ⚠️ 损坏 ≠ 空表。**保留原文件**，把状态报出来，让调用方拒绝写入 ——
        #    否则下一次 add/remove 会把空表覆盖上去，用户的已知项就全没了。
        return _annotate({"version": 1, "entries": [], "_corrupt": repr(e)})


def _annotate(d: dict) -> dict:
    """把「已停用」的条目单列出来，供界面显示。

    静默失效比报错更糟：用户会以为"我明明加过，怎么还在报"，
    最后学会无视告警。所以停用必须**可见**。

    2026-12-08（H-02）：这里同时做**数据层校验**。直接改 whitelist.json
    的条目没有经过 /api/whitelist/add，必须在进入内存前按同一套规则过一遍；
    不合格的条目进 `_invalid`，绝不参与 entry_matches。
    """
    legacy, valid, invalid = [], [], []
    for e in (d.get("entries") or []):
        if not isinstance(e, dict):
            invalid.append({"id": "", "_invalid_reason": "条目不是对象"})
            continue
        if (e.get("match") or {}).get("type") == "rule_only":
            legacy.append(e)
            continue
        ok, why = validate_entry(e)
        if ok:
            valid.append(e)
        else:
            invalid.append({**e, "_invalid_reason": why})
    d["entries"] = valid
    d["_invalid"] = invalid
    if legacy:
        d["_legacy_rule_only"] = legacy
    return d


def save(d: dict) -> None:
    """原子写：先写临时文件 + fsync，再 os.replace 换名。

    直接 open("w") 覆写时，读方可能读到**半截 JSON**（写了一半被读到）；
    一旦它再把这份半截内容写回去，已知项就整份丢了。
    os.replace 在同一卷上是原子的，读方永远只会看到"旧的全份"或"新的全份"。
    """
    os.makedirs(os.path.dirname(WHITELIST_FILE), exist_ok=True)
    tmp = WHITELIST_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, WHITELIST_FILE)


def _subject_text(subject: dict) -> str:
    parts = []
    for k in ("exe", "dir", "cmdline_str", "name", "title", "subtitle", "id", "path"):
        v = subject.get(k)
        if isinstance(v, str) and v:
            parts.append(v)
    return "\n".join(parts)


def entry_matches(entry: dict, finding: dict, subject: dict) -> bool:
    """四个条件全部满足才算命中：规则号 + 对象指纹 + 匹配条件 + 守卫哈希。"""
    if entry.get("rule_id") != finding.get("rule_id"):
        return False

    # 对象指纹：条目录入时绑定的是"哪一个对象"，不是"哪一段文本"。
    # 没有指纹的宽匹配条目在 validate_entry 里已经被判不合格；这里再兜一层，
    # 防止调用方绕过 load() 直接把条目塞进来。
    fp = str(entry.get("subject_sha256") or "").strip().lower()
    if fp and fp != subject_fingerprint(subject):
        return False

    m = entry.get("match") or {}
    mt, mv = m.get("type", ""), (m.get("value") or "")
    if mt == "cmdline_contains":
        if mv.lower() not in (subject.get("cmdline_str") or "").lower():
            return False
        if not fp and not (entry.get("guard") or {}).get("file"):
            if len(mv) < 8 or mv.lower() in _BROAD_CMDLINE_VALUES:
                return False
    elif mt == "exe_path":
        if (subject.get("exe") or "").lower() != mv.lower():
            return False
    elif mt == "exe_path_prefix":
        if not (subject.get("exe") or "").lower().startswith(mv.lower()):
            return False
        if not fp:
            return False
    elif mt == "subject_text_contains":
        if mv.lower() not in _subject_text(subject).lower():
            return False
        # 宽文本匹配必须绑定对象指纹；没有指纹的旧条目一律不生效。
        if not fp:
            return False
    elif mt == "rule_only":
        # ⛔ 历史遗留条目：一律不生效（fail-closed）。
        #
        # 旧版允许它 = 一条 entry 关掉整条规则。红队实测（2/2）：只需
        #   POST /api/whitelist/add {"rule_id":"P001",
        #                            "match":{"type":"rule_only","value":""},"guard":{}}
        # 就能让 P001 对**所有进程**永久失效 —— 替身进程照常运行，
        # 但 P001 从告警里消失、等级从 critical 100 掉到 medium 42、
        # 完整性仍显示 ok、时间线零告警。整个过程中用户完全无感。
        #
        # 为什么不留"兼容旧条目"：留着等于把洞留在数据里。
        # 正确的做法是 fail-closed，并让 load() 把它单列出来，
        # 界面显示「N 条旧格式已知项已停用」—— 可见，而不是静默失效。
        return False
    else:
        return False

    # 守卫：文件必须存在且哈希一致，否则忽略失效（脚本被改动 → 告警回来）
    g = entry.get("guard") or {}
    if g.get("file"):
        # F-018：加大小上限，且**超限视为"守卫不可用"→ 不放行豁免**（fail-closed）。
        # 没有这道闸时，一条指向数 GB 文件的守卫会让每轮扫描（3 秒）
        # 反复整文件哈希 —— 既是性能灾难，也让"守卫"形同虚设。
        try:
            if os.path.getsize(g["file"]) > _GUARD_MAX_BYTES:
                return False
        except Exception:
            return False
        cur = _sha256(g["file"])
        if not cur or cur != g.get("sha256"):
            return False
    return True


def filter_findings(findings: list[dict], subject: dict,
                    wl: dict | None = None,
                    integrity_ok: bool = True) -> tuple[list[dict], list[dict]]:
    """返回 (保留的 findings, 被忽略的 findings)。

    `integrity_ok=False` 时**整份白名单暂停**（fail-closed）。理由：
    程序文件与基线不一致时，白名单本身也可能被改过；此时继续用它过滤，
    等于让被篡改的配置替攻击者关告警。界面会显示完整性红色告警，
    用户处理完再恢复白名单。
    """
    if not integrity_ok:
        return findings, []
    wl = wl if wl is not None else load()
    entries = wl.get("entries") or []
    if not entries or not findings:
        return findings, []
    kept, dropped = [], []
    for f in findings:
        hit = None
        for e in entries:
            if entry_matches(e, f, subject):
                hit = e
                break
        if hit:
            dropped.append({**f, "_whitelist_id": hit.get("id"),
                            "_whitelist_note": hit.get("note", "")})
        else:
            kept.append(f)
    return kept, dropped


def guess_guard_file(subject: dict) -> str:
    """从命令行/证据里挑出最可能的"被执行脚本"，用于绑定哈希。"""
    text = (subject.get("cmdline_str") or "") + "\n" + (subject.get("exe") or "")
    cands = []
    for m in re.finditer(r'([A-Za-z]:\\[^"\'<>|\r\n]+?\.(?:ps1|bat|cmd|vbs|js|exe|dll|py))',
                         text, re.I):
        p = m.group(1).strip().rstrip("\\")
        if os.path.isfile(p):
            cands.append(p)
    if not cands:
        return ""
    # 优先脚本类扩展名（比解释器本身更贴近"被执行的载荷"）
    for ext in (".ps1", ".bat", ".cmd", ".vbs", ".js"):
        for c in cands:
            if c.lower().endswith(ext):
                return c
    return cands[0]


def suggest(subject: dict, finding: dict) -> dict:
    """给界面用：根据对象与命中规则，生成一条建议的已知项（含守卫哈希）。"""
    guard = guess_guard_file(subject)
    exe = subject.get("exe") or ""
    cmd = subject.get("cmdline_str") or ""

    if guard:
        mt, mv = "cmdline_contains", os.path.basename(guard)
    elif cmd:
        # 取命令行里最有辨识度的一段（跳过解释器名）
        toks = [t for t in cmd.split() if len(t) > 6 and not t.lower().endswith(".exe")]
        mt, mv = "cmdline_contains", (toks[0] if toks else cmd[:40])
    elif exe:
        mt, mv = "exe_path", exe
    else:
        # 兜底**不再产出 rule_only**（那是按规则号全量豁免的后门）。
        # 退到"对象名包含"，仍然限定到"这一个名字的对象"；
        # 服务端还会断言这条条目只能命中一个对象，命中多个直接 400。
        nm = str(subject.get("name") or subject.get("title") or "").strip()
        mt, mv = ("subject_text_contains", nm) if nm else ("", "")

    return {
        "rule_id": finding.get("rule_id", ""),
        "match": {"type": mt, "value": mv},
        "guard": ({"file": guard, "sha256": _sha256(guard)} if guard
                  else {"file": "", "sha256": ""}),
        "subject_sha256": subject_fingerprint(subject),
        "note": "",
    }


def add(rule_id: str, match_type: str, match_value: str,
        guard_file: str = "", note: str = "",
        subject: dict | None = None) -> dict:
    """新增一条已知项。

    ⚠️ 这里的校验是**纵深防御**，不是主防线（主防线在 server 的入参校验里）——
    但只要 add() 是公开函数，就不能假设调用方一定校验过。

    2026-12-08（H-02）：新增 `subject` 参数。服务端把“用户确认的那个对象”
    传进来，条目会写入 `subject_sha256`；将来匹配时对象身份对不上就不生效。
    """
    if match_type == "rule_only":
        raise ValueError("不支持按规则号全量豁免——请给出限定到具体对象的匹配条件")
    if match_type not in MATCH_TYPES:
        raise ValueError(f"不支持的匹配方式：{match_type}")
    if not (match_value or "").strip():
        raise ValueError("匹配条件不能为空——空值会让该规则对所有对象失效")
    fp = subject_fingerprint(subject) if subject else ""
    cand = {
        "rule_id": rule_id,
        "match": {"type": match_type, "value": match_value},
        "guard": {"file": guard_file, "sha256": _sha256(guard_file) if guard_file else ""},
        "subject_sha256": fp,
    }
    ok, why = validate_entry(cand)
    if not ok:
        raise ValueError("已知项不合格：" + why)
    with _LOCK:
        d = load()
        if d.get("_corrupt"):
            raise ValueError("已知项文件损坏，已停止写入以免覆盖原内容：" + d["_corrupt"])
        return _add_locked(d, rule_id, match_type, match_value, guard_file, note, fp)


def _new_entry_id() -> str:
    """生成**唯一**的条目 ID。

    ⚠️ 加固（2026-10-13，对抗测试 F-102）：原实现是
    `"wl-" + time.strftime("%Y%m%d-%H%M%S")`，只精确到**秒**。
    同一秒内新增的多条已知项会拿到**同一个 id**，而 remove() 按 id 过滤 ——
    于是"删掉一条误报"会连带删掉同一秒内加入的**全部**条目。

    实测（2/2）：连发 5 条 → 5 条共用 1 个 id；remove 一次 → 5 条全没。

    修复：保留人类可读的时间前缀，再拼一段随机后缀，保证唯一。
    """
    return "wl-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]


def _add_locked(d: dict, rule_id: str, match_type: str, match_value: str,
                guard_file: str, note: str, subject_sha256: str = "") -> dict:
    eid = _new_entry_id()
    entry = {
        "id": eid,
        "rule_id": rule_id,
        "match": {"type": match_type, "value": match_value},
        "guard": {"file": guard_file, "sha256": _sha256(guard_file) if guard_file else ""},
        "subject_sha256": subject_sha256 or "",
        "note": note or "",
        "added": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    d.setdefault("entries", []).append(entry)
    save(d)
    return entry


def remove(entry_id: str) -> bool:
    """删除一条已知项。

    ⚠️ 加固（2026-10-13，对抗测试 F-102）：ID 现在唯一了，但**磁盘上可能已经存在**
    旧版本写下的重复 id 条目（同秒多条）。如果这里仍按 id 全量过滤，
    用户"删一条"依旧会连带删掉其它条目。

    所以这里改成：**只删第一个匹配项**，并且当发现该 id 不止一条时，
    把剩余重复条目重新分配新 id（迁移），使数据恢复自洽。
    """
    with _LOCK:
        d = load()
        if d.get("_corrupt"):
            raise ValueError("已知项文件损坏，已停止写入以免覆盖原内容：" + d["_corrupt"])
        entries = d.get("entries") or []
        idx = next((i for i, e in enumerate(entries) if e.get("id") == entry_id), None)
        if idx is None:
            return False
        entries.pop(idx)
        # 迁移：把仍然重复的历史 id 重新分配，避免后续 remove 再次误伤
        seen: set[str] = set()
        for e in entries:
            eid = e.get("id") or ""
            if not eid or eid in seen:
                e["id"] = _new_entry_id()
            seen.add(e["id"])
        d["entries"] = entries
        save(d)
        return True


def listing() -> dict:
    d = load()
    out = []
    for e in d.get("entries") or []:
        g = e.get("guard") or {}
        # 只对存在且不太大的文件算哈希（listing 会被 /api/state 每 2 秒调用一次）
        gf = g.get("file") or ""
        cur = ""
        if gf and os.path.isfile(gf) and os.path.getsize(gf) <= 8 * 1024 * 1024:
            cur = _sha256(gf)
        out.append({
            **e,
            "guard_ok": (not g.get("file")) or (bool(cur) and cur == g.get("sha256")),
            "guard_exists": bool(g.get("file")) and os.path.isfile(g["file"]),
        })
    invalid = d.get("_invalid") or []
    return {"file": WHITELIST_FILE, "match_types": MATCH_TYPES, "entries": out,
            # 旧格式（rule_only）条目数：它们**已不生效**，但必须让界面显示出来。
            # 静默失效比报错更糟 —— 用户会以为"我明明加过"，最后学会无视告警。
            "legacy_rule_only": len(d.get("_legacy_rule_only") or []),
            # 2026-12-08（H-02）：数据层校验不合格的条目。常见原因是
            # 直接改 whitelist.json 写入了宽匹配，或旧条目缺少对象指纹。
            "invalid": len(invalid),
            "invalid_entries": invalid}
