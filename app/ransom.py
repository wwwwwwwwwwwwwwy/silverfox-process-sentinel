# -*- coding: utf-8 -*-
"""勒索解密指引：本地只读识别 + 免费解密器目录。

- 目录：`ransom_catalog.json`（No More Ransom 184 个家族 / 223 个官方工具链接）
- 识别：`ransom_rules.json`（扩展名 / 勒索信文件名 / 勒索信关键词 / 文件命名规则）
- 只读本地文件头（最多几 KB），不上传、不写入、不运行任何第三方程序。
"""

from __future__ import annotations

import json
import math
import os
import re

_DIR = os.path.dirname(os.path.abspath(__file__))
_CATALOG_FILE = os.path.join(_DIR, "ransom_catalog.json")
_RULES_FILE = os.path.join(_DIR, "ransom_rules.json")

_CATALOG: dict | None = None
_RULES: list[dict] | None = None
_RE_CACHE: dict[tuple[str, str], re.Pattern | None] = {}

GENERIC_EXT = {
    "enc", "encrypted", "lock", "locked", "crypt", "crypto", "crypted", "crypton",
    "file", "files", "zip", "data", "id", "key", "ransom", "readme", "html", "txt",
}

STATUS_ZH = {
    "yes": "有免费解密器（一般可用）",
    "partial": "部分情况可解",
    "listed": "已收录官方解密器",
    "no": "暂无公开解密器",
    "unknown": "可解性未知",
}


def _load() -> tuple[dict, list[dict]]:
    global _CATALOG, _RULES
    if _CATALOG is None:
        try:
            with open(_CATALOG_FILE, "r", encoding="utf-8") as f:
                _CATALOG = json.load(f)
        except Exception:
            _CATALOG = {"families": [], "family_count": 0, "tool_count": 0}
    if _RULES is None:
        try:
            with open(_RULES_FILE, "r", encoding="utf-8") as f:
                _RULES = (json.load(f).get("rules") or [])
        except Exception:
            _RULES = []
    return _CATALOG, _RULES


def _rx(pattern: str, flags: int) -> re.Pattern | None:
    key = (pattern, str(flags))
    if key not in _RE_CACHE:
        try:
            _RE_CACHE[key] = re.compile(pattern, flags)
        except Exception:
            _RE_CACHE[key] = None
    return _RE_CACHE[key]


EXTRA_URLS = {
    "https://id-ransomware.malwarehunterteam.com/",
    "https://www.nomoreransom.org/en/decryption-tools.html",
}


def allowed_url(url: str) -> bool:
    """只允许打开目录内/官方识别入口的链接，避免被当作任意 URL 跳转器。"""
    url = str(url or "").strip()
    if not url:
        return False
    if url in EXTRA_URLS:
        return True
    cat, rules = _load()
    for f in cat.get("families") or []:
        for t in f.get("tools") or []:
            if url == (t.get("download") or "") or url == (t.get("guide") or ""):
                return True
        for l in f.get("links") or []:
            if url == (l.get("url") or ""):
                return True
    for r in rules:
        if url == ((r.get("recovery") or {}).get("official_tool_url") or ""):
            return True
    return False


def catalog() -> dict:
    cat, _ = _load()
    fams = []
    for f in cat.get("families") or []:
        fams.append({
            "id": f.get("id") or "",
            "name": f.get("name") or "",
            "short": f.get("short") or f.get("name") or "",
            "tools": f.get("tools") or [],
            "notes": f.get("notes") or "",
            "links": f.get("links") or [],
        })
    return {
        "ok": True,
        "version": cat.get("version") or "",
        "source": cat.get("source") or "",
        "family_count": len(fams),
        "tool_count": sum(len(f.get("tools") or []) for f in fams),
        "families": fams,
    }


def _basename(name: str) -> str:
    s = str(name or "").strip()
    s = s.replace("/", "\\")
    return s.rsplit("\\", 1)[-1]


def _decode_text(head: bytes) -> tuple[str, bool]:
    """返回 (文本, 是否像文本)。"""
    if not head:
        return "", False
    raw = head
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            t = raw.decode("utf-16", "replace")
            txt = t.replace("\x00", "")
            printable = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
            return txt[:4000], (len(txt) > 0 and printable / max(1, len(txt)) >= 0.86)
        except Exception:
            pass
    try:
        t = raw.decode("utf-8")
    except Exception:
        t = raw.decode("latin-1", "replace")
    sample = t[:4000]
    printable = sum(1 for ch in sample if ch.isprintable() or ch in "\r\n\t")
    is_text = len(sample) >= 8 and printable / max(1, len(sample)) >= 0.86
    return sample, is_text


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    ent = 0.0
    for c in freq:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 2)


def _fmt_size(n: int) -> str:
    try:
        n = int(n)
    except Exception:
        return ""
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    if n < 1024 ** 3:
        return f"{n / 1024 / 1024:.1f} MB"
    return f"{n / 1024 ** 3:.2f} GB"


STOP_MARKER = b"{36A698B9-D67C-4E07-BE82-0EC5B14B4DF5}"


def _stop_marker_pid(tail: bytes) -> str:
    """从文件尾部 78 字节判断 STOP/Djvu 标记并取出 40 字符 Personal ID；不是则返回空串。"""
    if not tail or len(tail) < 78:
        return ""
    if tail[-38:] != STOP_MARKER:
        return ""
    try:
        pid = tail[:40].decode("ascii")
    except Exception:
        return ""
    return pid if re.fullmatch(r"[A-Za-z0-9]{40}", pid or "") else ""


def identify(name: str, head: bytes, size: int = 0, tail: bytes = b"") -> dict:
    """根据文件名 + 文件头（前 4KB 左右）+ 可选文件尾（后 78 字节）做本地特征识别。"""
    cat, rules = _load()
    base = _basename(name or "")
    low = base.lower()
    text, is_text = _decode_text(head or b"")
    low_text = text.lower() if is_text else ""
    ent = _entropy((head or b"")[:4096])

    # 统计扩展名共用情况：多个家族共用的扩展名只作弱证据
    ext_share: dict[str, int] = {}
    for r in rules:
        for e in (r.get("extensions") or []):
            e = str(e).lower()
            if e:
                ext_share[e] = ext_share.get(e, 0) + 1

    fam_by_id = {f.get("id"): f for f in (cat.get("families") or [])}

    # 先看哪些规则的勒索信文件名命中当前文件名：多个家族共用的（如 readme.txt）只作弱证据
    fn_hit: dict[int, bool] = {}
    fn_count = 0
    for idx, r in enumerate(rules):
        ok = False
        for pat in (r.get("note_filenames") or []):
            rx = _rx(str(pat), re.I)
            if rx and rx.search(low):
                ok = True
                break
        fn_hit[idx] = ok
        if ok:
            fn_count += 1

    matches = []
    for idx, r in enumerate(rules):
        score = 0
        ev: list[str] = []

        # 1) 扩展名（简单后缀）
        hit_ext = None
        for e in (r.get("extensions") or []):
            e = str(e).lower().lstrip(".")
            if not e:
                continue
            if low == e or low.endswith("." + e):
                hit_ext = e
                break
        if hit_ext:
            shared = ext_share.get(hit_ext, 1) > 1 or hit_ext in GENERIC_EXT
            if shared:
                score += 12
                ev.append(f"扩展名 .{hit_ext}（多个家族共用，仅作参考）")
            else:
                score += 38
                ev.append(f"文件扩展名 .{hit_ext}")

        # 2) 文件命名规则（正则）
        for pat in (r.get("extension_patterns") or []):
            rx = _rx(str(pat), re.I)
            if rx and rx.search(low):
                score += 36
                ev.append("文件名符合该家族的加密命名规则")
                break

        # 3) 勒索信文件名
        if fn_hit.get(idx):
            if fn_count > 1:
                score += 12
                ev.append(f"勒索信文件名：{base}（多个家族共用，仅作参考）")
            else:
                score += 38
                ev.append(f"勒索信文件名匹配：{base}")

        # 4) 勒索信正文特征（只在文本类文件上）
        if low_text:
            hits = 0
            for pat in (r.get("note_patterns") or []):
                rx = _rx(str(pat), re.I | re.S)
                if not rx:
                    continue
                m = rx.search(low_text)
                if m:
                    hits += 1
                    if hits == 1:
                        score += 30
                        snippet = re.sub(r"\s+", " ", m.group(0)).strip()[:40]
                        ev.append("勒索信内容命中特征：" + (snippet or "（关键词）"))
                    elif hits == 2:
                        score += 6
                    elif hits == 3:
                        score += 4
                    if hits >= 3:
                        break

        if score <= 0:
            continue
        score = min(100, score)
        if score < 18:
            continue

        nmr_ids = [x for x in (r.get("nmr_ids") or []) if x in fam_by_id]
        fams = [fam_by_id[x] for x in nmr_ids]
        rec = r.get("recovery") or {}
        status = str(rec.get("status") or "unknown")
        matches.append({
            "id": r.get("id") or "",
            "name": r.get("name") or r.get("id") or "",
            "aliases": r.get("aliases") or [],
            "score": score,
            "confidence": "high" if score >= 65 else ("medium" if score >= 36 else "low"),
            "evidence": ev,
            "recovery": {
                "status": status,
                "status_zh": STATUS_ZH.get(status, STATUS_ZH["unknown"]),
                "notes": rec.get("notes") or "",
                "official_tool": rec.get("official_tool") or "",
                "official_tool_url": rec.get("official_tool_url") or "",
            },
            "catalog": [{
                "id": f.get("id") or "",
                "name": f.get("name") or "",
                "short": f.get("short") or f.get("name") or "",
                "notes": f.get("notes") or "",
                "tools": f.get("tools") or [],
                "links": f.get("links") or [],
            } for f in fams],
        })

    # 文件尾 78 字节 STOP/Djvu 标记：不依赖扩展名，任意随机后缀的加密文件也能认出 STOP/Djvu
    _pid = _stop_marker_pid(tail or b"")
    if _pid:
        mr = next((r for r in rules if r.get("id") == "stop_djvu"), None)
        if mr:
            ev = ["文件尾部带有 STOP/Djvu 标记（38 字节）",
                  ("Personal ID 以 t1 结尾：离线密钥变体，可用下方「一键批量解密」"
                   if _pid.endswith("t1") else
                   "Personal ID 不是 t1 结尾：在线密钥，目前无公开解密方法（会统计为跳过）")]
            mrec = mr.get("recovery") or {}
            m_old = next((x for x in matches if x.get("id") == "stop_djvu"), None)
            for e in (m_old.get("evidence") if m_old else []) or []:
                if e not in ev:
                    ev.append(e)
            m_nmr = [x for x in (mr.get("nmr_ids") or []) if x in fam_by_id]
            marker_match = {
                "id": "stop_djvu",
                "name": mr.get("name") or "STOP / Djvu",
                "aliases": mr.get("aliases") or [],
                "score": 96,
                "confidence": "high",
                "evidence": ev,
                "recovery": {
                    "status": str(mrec.get("status") or "partial"),
                    "status_zh": STATUS_ZH.get(str(mrec.get("status") or "partial"), STATUS_ZH["unknown"]),
                    "notes": mrec.get("notes") or "",
                    "official_tool": mrec.get("official_tool") or "",
                    "official_tool_url": mrec.get("official_tool_url") or "",
                },
                "catalog": [{
                    "id": f.get("id") or "", "name": f.get("name") or "",
                    "short": f.get("short") or f.get("name") or "",
                    "notes": f.get("notes") or "", "tools": f.get("tools") or [],
                    "links": f.get("links") or [],
                } for f in [fam_by_id[x] for x in m_nmr]],
            }
            matches = [x for x in matches if x.get("id") != "stop_djvu"]
            matches.insert(0, marker_match)

    # 有官方目录收录的排前面；分数降序
    matches.sort(key=lambda m: (-m["score"], 0 if m["catalog"] else 1, m["name"].lower()))
    matches = matches[:6]

    return {
        "ok": True,
        "filename": base,
        "size": int(size or 0),
        "size_zh": _fmt_size(size or 0),
        "is_text": is_text,
        "entropy": ent,
        "looks_encrypted": bool((not is_text) and len(head or b"") >= 64 and ent >= 6.9),
        "matches": matches,
        "unknown": len(matches) == 0,
        "catalog_family_count": cat.get("family_count") or len(cat.get("families") or []),
    }
