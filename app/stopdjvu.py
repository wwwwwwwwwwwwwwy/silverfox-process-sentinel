# -*- coding: utf-8 -*-
"""STOP/Djvu 离线密钥变体：批量解密（纯标准库，无第三方依赖）。

原理（公开资料整理）：
- 现代 STOP/Djvu（2019-08 之后）在文件末尾追加 334 字节：
  [256 字节 RSA-OAEP(SHA-1) 加密块][40 字节 Personal ID][38 字节标记
  {36A698B9-D67C-4E07-BE82-0EC5B14B4DF5}]，文件开头 5 字节为 salt，
  其后最多 153600 字节被 Salsa20 加密，其余内容保持原样。
- Personal ID 以 t1 结尾属于「离线密钥」变体：Emsisoft 官方密钥接口
  （https://decrypter.emsisoft.com/keys/stopdjvu/<ID>）按 ID 返回 RSA 私钥
  （.NET RSA XML）。用私钥解出 RSA 块里的 UUID，取 UUID 前 32 字节做
  Salsa20 key、前 8 字节做 nonce（Salsa20 64-bit nonce），即可解出被加密段。
- 早期 Djvu（约 2018–2019-08，78 字节尾：40 字节 ID + 38 字节标记）使用
  对称离线密钥：file_key = MD5(salt || MD5(offline_key).hex().upper()).hex().upper()，
  Salsa20(file_key, nonce=file_key[:8]) 生成密钥流。

安全与边界：
- 只读源文件；输出写到单独目录，不覆盖原文件；不删除、不改名源文件。
- 只把 Personal ID 发往 Emsisoft 官方密钥接口，不上传文件内容。
- 在线密钥（ID 非 t1 / 接口无记录）无法离线解密，会统计为跳过。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
import threading
import time
import urllib.request

import paths

SALT_LEN = 5
ENC_LEN = 153600
FOOTER_OLD = 78
FOOTER_NEW = 334
ID_LEN = 40
MARKER = b"{36A698B9-D67C-4E07-BE82-0EC5B14B4DF5}"
API_URL = "https://decrypter.emsisoft.com/keys/stopdjvu/{}"
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/125.0 Safari/537.36")

KNOWN_EXTS = {
    "djvu", "djvuq", "djvur", "djvus", "djvut", "djvuu", "udjvu", "uudjvu", "pdff",
    "tro", "tfude", "tfudeq", "tfudet", "adobe", "adobee", "blower", "promos", "shadow",
    "stop", "peet", "domn", "karl", "nesa", "gero", "boot", "noos", "kuus", "reco",
    "btos", "reha", "meds", "kvag", "npsg", "topi", "cosd", "ioqa", "ygkz", "qlkm",
    "coos", "orkf", "oori", "oopu", "ooii", "mmvb", "maak", "fatp", "repp", "nobu",
    "rigj", "robm", "reptm", "tirp", "darj", "dewd", "pahd", "cdmx", "iisa",
    "kqgs", "boop", "coot", "kook", "nile", "geno", "moss", "usam", "maas", "bora",
    "zlet", "zohi", "zaho", "mzlq", "karl", "peet", "zqqw", "zzzz", "vvoq", "vvoi",
    "eiza", "kimi", "lisp", "nksv", "nwti", "ogdo", "oqbp", "ojiy", "opau", "oqva",
    "owmd", "pcqq", "qazx", "rntm", "rusa", "sfsf", "stst", "tomy", "vbnm", "vvmm",
    "wqew", "xcvv", "xxdd", "yhnj", "zzzx", "aaaa",
}
GENERIC_ORIG = {"jpg", "jpeg", "png", "gif", "bmp", "mp4", "mp3", "pdf", "doc", "docx",
                "xls", "xlsx", "ppt", "pptx", "txt", "zip", "rar", "7z", "avi", "mov"}

_ID_RE = re.compile(r"^[A-Za-z0-9]{40}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


# ============================================================ Salsa20（纯 Python）
_SIGMA = b"expand 32-byte k"


def _rotl(v: int, c: int) -> int:
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _salsa20_block(state):
    x = list(state)
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11),
                           (0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14)):
            x[b] ^= _rotl((x[a] + x[d]) & 0xFFFFFFFF, 7)
            x[c] ^= _rotl((x[b] + x[a]) & 0xFFFFFFFF, 9)
            x[d] ^= _rotl((x[c] + x[b]) & 0xFFFFFFFF, 13)
            x[a] ^= _rotl((x[d] + x[c]) & 0xFFFFFFFF, 18)
    return struct.pack("<16I", *[(a + b) & 0xFFFFFFFF for a, b in zip(x, state)])


def salsa20_stream(key: bytes, nonce: bytes, length: int) -> bytes:
    """原始 Salsa20/20（32 字节 key、8 字节 nonce、64 位计数器）。"""
    if len(key) != 32 or len(nonce) != 8:
        raise ValueError("Salsa20 key/nonce 长度错误")
    k = struct.unpack("<8I", key)
    n = struct.unpack("<2I", nonce)
    c = struct.unpack("<4I", _SIGMA)
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += _salsa20_block((c[0], k[0], k[1], k[2], k[3], c[1], n[0], n[1],
                               counter & 0xFFFFFFFF, counter >> 32, c[2], k[4],
                               k[5], k[6], k[7], c[3]))
        counter += 1
    return bytes(out[:length])


# ============================================================ RSA-OAEP(SHA-1)
def _mgf1(seed: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha1(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def rsa_oaep_decrypt(block: bytes, n: int, d: int, p: int | None = None, q: int | None = None) -> bytes | None:
    """RSAES-OAEP 解密（MGF1-SHA1，空 label），失败返回 None。"""
    try:
        k = (n.bit_length() + 7) // 8
        if len(block) != k:
            return None
        c = int.from_bytes(block, "big")
        if c >= n:
            return None
        if p and q and p * q == n:
            m1 = pow(c, d % (p - 1), p)
            m2 = pow(c, d % (q - 1), q)
            h = ((m1 - m2) * pow(q, p - 2, p)) % p
            m = m2 + q * h
        else:
            m = pow(c, d, n)
        em = m.to_bytes(k, "big")
        if em[0] != 0:
            return None
        hlen = 20
        masked_seed = em[1:1 + hlen]
        masked_db = em[1 + hlen:]
        seed = _xor(masked_seed, _mgf1(masked_db, hlen))
        db = _xor(masked_db, _mgf1(seed, k - hlen - 1))
        if db[:hlen] != hashlib.sha1(b"").digest():
            return None
        rest = db[hlen:]
        idx = rest.find(b"\x01")
        if idx < 0:
            return None
        if any(rest[:idx]):
            return None
        return rest[idx + 1:]
    except Exception:
        return None


def parse_rsa_xml(xml: str) -> dict | None:
    """.NET RSA XML → {n, e, d, p, q}。"""
    def tag(name: str):
        m = re.search(r"<%s>\s*([^<]+?)\s*</%s>" % (name, name), xml or "", re.I)
        if not m:
            return None
        try:
            return int.from_bytes(base64.b64decode(m.group(1).strip()), "big")
        except Exception:
            return None

    n, e, d = tag("Modulus"), tag("Exponent"), tag("D")
    if not n or not d:
        return None
    return {"n": n, "e": e or 65537, "d": d, "p": tag("P"), "q": tag("Q")}


# ============================================================ 文件格式工具
def is_stop_marker_tail(tail: bytes) -> bool:
    return len(tail) >= 38 and tail[-38:] == MARKER


def probe_stop_file(path: str) -> dict | None:
    """检查文件是否带 STOP/Djvu 标记；是则返回 {size, personal_id, offline_hint}。"""
    try:
        st = os.stat(path)
        if not os.path.isfile(path) or st.st_size < FOOTER_OLD + SALT_LEN:
            return None
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            if size < FOOTER_OLD + SALT_LEN:
                return None
            f.seek(-ID_LEN - 38, os.SEEK_END)
            id_and_marker = f.read(ID_LEN + 38)
            if len(id_and_marker) != ID_LEN + 38 or not is_stop_marker_tail(id_and_marker):
                return None
            raw_id = id_and_marker[:ID_LEN]
        try:
            pid = raw_id.decode("ascii")
        except Exception:
            return None
        if not _ID_RE.match(pid):
            return None
        return {"size": size, "personal_id": pid, "offline_hint": pid.endswith("t1")}
    except Exception:
        return None


def strip_ransom_ext(rel: str) -> str:
    """去掉末尾的勒索扩展名，保留原始文件名。"""
    d, fn = os.path.split(rel)
    stem, ext = os.path.splitext(fn)
    e = ext[1:].lower() if ext.startswith(".") else ""
    if e and (e in KNOWN_EXTS or (2 <= len(e) <= 12 and stem and not stem.startswith("."))):
        fn2 = stem if stem else fn + ".decrypted"
    else:
        fn2 = fn + ".decrypted" if not e else fn
    return os.path.join(d, fn2) if d else fn2


def _xor_stream(data: bytes, ks: bytes) -> bytes:
    n = min(len(data), len(ks))
    if n <= 0:
        return data
    x = (int.from_bytes(data[:n], "big") ^ int.from_bytes(ks[:n], "big")).to_bytes(n, "big")
    return x + data[n:]


def _decrypt_modern_bytes(path: str, keystream: bytes) -> bytes | None:
    """按现代 334 字节尾格式解密一个文件，返回完整明文。"""
    try:
        size = os.path.getsize(path)
        content_len = size - FOOTER_NEW - SALT_LEN
        if content_len < 0:
            return None
        with open(path, "rb") as f:
            salt = f.read(SALT_LEN)
            if len(salt) != SALT_LEN:
                return None
            enc_len = min(ENC_LEN, content_len)
            enc = f.read(enc_len)
            if len(enc) != enc_len:
                return None
            plain = _xor_stream(enc, keystream[:enc_len]) if enc_len else b""
            out = bytearray()
            out += salt
            out += plain
            remain = content_len - enc_len
            while remain > 0:
                chunk = f.read(min(1 << 20, remain))
                if not chunk:
                    return None
                out += chunk
                remain -= len(chunk)
        return bytes(out)
    except Exception:
        return None


def _decrypt_old_file(path: str, key_str: str, ks_cache: dict) -> bytes | None:
    """按早期 78 字节尾（对称离线密钥）格式解密。"""
    try:
        size = os.path.getsize(path)
        body = size - FOOTER_OLD
        if body <= SALT_LEN:
            with open(path, "rb") as f:
                return f.read(max(body, 0))
        with open(path, "rb") as f:
            head = f.read(min(SALT_LEN + ENC_LEN, body))
            salt = head[:SALT_LEN]
            n = len(head) - SALT_LEN
            ks = ks_cache.get(salt)
            if ks is None:
                pw = hashlib.md5(key_str.encode()).hexdigest().upper().encode()
                fk = hashlib.md5(salt + pw).hexdigest().upper().encode()
                ks = salsa20_stream(fk, fk[:8], ENC_LEN)
                if len(ks_cache) < 96:
                    ks_cache[salt] = ks
            plain = _xor_stream(head[SALT_LEN:], ks[:n])
            out = bytearray()
            out += salt
            out += plain
            remain = body - len(head)
            while remain > 0:
                chunk = f.read(min(1 << 20, remain))
                if not chunk:
                    return None
                out += chunk
                remain -= len(chunk)
        return bytes(out)
    except Exception:
        return None


def _fetch_keys(pid: str, timeout: float = 20.0) -> list:
    """向 Emsisoft 官方密钥接口查询该 Personal ID 的离线密钥（只发送 ID）。"""
    req = urllib.request.Request(API_URL.format(pid),
                                 headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read(2 * 1024 * 1024).decode("utf-8", "replace"))
    if isinstance(data, dict):
        data = [data]
    return data if isinstance(data, list) else []


def _split_keys(entries: list) -> tuple[list[dict], list[dict]]:
    """返回 (现代 RSA 私钥列表, 旧版对称密钥列表)。"""
    modern, old = [], []
    for it in entries or []:
        if not isinstance(it, dict):
            continue
        key = str(it.get("key") or "")
        if not key:
            continue
        if "<D>" in key or "<Modulus>" in key:
            parsed = parse_rsa_xml(key)
            if parsed:
                modern.append({"xml": key, **parsed})
        elif not it.get("rsa"):
            old.append({"key": key, "extension": str(it.get("extension") or "").lower()})
    return modern, old


# ============================================================ 后台任务
_JOB_LOCK = threading.Lock()
_JOB: dict | None = None
_MAX_FAILED_SAMPLES = 8


def _auto_out_dir(folder: str) -> str:
    base = folder.rstrip("\\/") + "_decrypted"
    out = base
    n = 2
    while os.path.exists(out):
        out = "%s_%d" % (base, n)
        n += 1
    return out


def status() -> dict:
    with _JOB_LOCK:
        if not _JOB:
            return {"ok": True, "running": False, "phase": "idle"}
        return {"ok": True, **{k: v for k, v in _JOB.items() if k != "cancel" and not k.startswith("_")}}


def request_cancel() -> dict:
    with _JOB_LOCK:
        if not _JOB or not _JOB.get("running"):
            return {"ok": False, "msg": "当前没有正在运行的解密任务"}
        _JOB["cancel"] = True
        return {"ok": True, "msg": "已请求取消，当前文件完成后停止"}


def _sd_user_space(p: str) -> bool:
    """红队 R51：扫描/输出目录只允许用户目录或临时目录（realpath 且拒绝联接/符号链接）。"""
    def _inside(x: str, root: str) -> bool:
        try:
            if not root:
                return False
            a = os.path.normcase(os.path.abspath(x))
            b = os.path.normcase(os.path.abspath(root))
            return os.path.commonpath([a, b]) == b
        except Exception:
            return False
    try:
        raw = os.path.abspath(str(p or ""))
        ap = os.path.realpath(raw)
        if os.path.normcase(ap) != os.path.normcase(raw):
            return False
        for prot in (os.environ.get("SystemRoot") or r"C:\Windows",
                     os.environ.get("ProgramFiles") or r"C:\Program Files",
                     os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)",
                     os.environ.get("ProgramData") or r"C:\ProgramData",
                     paths.PROGRAM_DIR, paths.SECURE_DIR, paths.DATA_DIR):
            if _inside(ap, prot):
                return False
        for root in (os.environ.get("USERPROFILE") or os.path.expanduser("~"),
                     os.environ.get("TEMP") or "", os.environ.get("TMP") or ""):
            if root and _inside(ap, root):
                return True
        return False
    except Exception:
        return False


def start_job(folder: str, out_dir: str = "") -> dict:
    global _JOB
    folder = os.path.abspath(os.path.expandvars(os.path.expanduser(str(folder or "").strip().strip('"'))))
    if not _sd_user_space(folder):
        return {"ok": False, "msg": "拒绝：只允许解密用户目录或临时目录下的文件夹（不能是系统/程序/ProgramData/本工具目录，也不允许 UNC/联接路径）"}
    if not os.path.isdir(folder):
        return {"ok": False, "msg": "文件夹不存在，或不是一个文件夹：" + folder}
    if out_dir:
        out_dir = os.path.abspath(os.path.expandvars(os.path.expanduser(str(out_dir).strip().strip('"'))))
    else:
        out_dir = _auto_out_dir(folder)
    if not _sd_user_space(out_dir):
        return {"ok": False, "msg": "拒绝：输出文件夹只允许在用户目录或临时目录下"}
    if os.path.normcase(out_dir) == os.path.normcase(folder):
        return {"ok": False, "msg": "输出文件夹不能和原文件夹相同（避免覆盖原文件），请换一个输出目录"}
    with _JOB_LOCK:
        if _JOB and _JOB.get("running"):
            return {"ok": False, "msg": "已有一个解密任务正在进行，请等它结束或先取消"}
        _JOB = {
            "id": str(int(time.time() * 1000)),
            "folder": folder, "out_dir": out_dir,
            "running": True, "phase": "scan", "total": 0, "done": 0,
            "ok": 0, "skipped": 0, "failed": 0, "online": 0, "online_ids": 0,
            "current": "", "message": "正在扫描文件夹…", "key_msg": "",
            "error": "", "failed_samples": [],
            "started_at": time.time(), "finished_at": 0.0,
            "cancel": False,
        }
        job = _JOB
    t = threading.Thread(target=_run_job, args=(job,), name="stopdjvu-decrypt", daemon=True)
    t.start()
    return {"ok": True, "job_id": job["id"], "folder": folder, "out_dir": out_dir, "msg": "已开始扫描并解密"}


def _set(job: dict, **kw):
    with _JOB_LOCK:
        job.update(kw)


def _bump(job: dict, **kw):
    with _JOB_LOCK:
        for k, v in kw.items():
            job[k] = job.get(k, 0) + v


def _fail_sample(job: dict, rel: str, why: str):
    with _JOB_LOCK:
        job["failed"] += 1
        samples = job.get("failed_samples")
        if isinstance(samples, list) and len(samples) < _MAX_FAILED_SAMPLES:
            samples.append({"file": rel, "why": why})


def _run_job(job: dict):
    t0 = time.time()
    try:
        folder, out_dir = job["folder"], job["out_dir"]
        # 1) 扫描：靠文件尾 38 字节 STOP/Djvu 标记识别（不依赖扩展名）
        candidates = []
        for root, dirs, files in os.walk(folder, onerror=lambda e: None):
            if job.get("cancel"):
                _set(job, running=False, phase="cancelled", message="已取消", finished_at=time.time())
                return
            # 跳过输出目录与系统目录
            pruned = []
            for d in dirs:
                dp = os.path.abspath(os.path.join(root, d))
                if os.path.normcase(dp) == os.path.normcase(out_dir):
                    continue
                if d.lower() in ("$recycle.bin", "system volume information"):
                    continue
                pruned.append(d)
            dirs[:] = pruned
            for fn in sorted(files):
                fp = os.path.join(root, fn)
                info = probe_stop_file(fp)
                if not info:
                    continue
                rel = os.path.relpath(fp, folder)
                candidates.append((rel, fp, info["personal_id"], info["size"]))
                if len(candidates) % 20 == 0:
                    _set(job, current=rel)
        _set(job, total=len(candidates), phase="decrypt", current="")
        if not candidates:
            _set(job, running=False, phase="done", finished_at=time.time(),
                 message="没有找到 STOP/Djvu 加密文件（按文件末尾 38 字节标记判断）")
            return

        # 2) 按 Personal ID 分组，逐个 ID 取密钥
        groups: dict[str, list] = {}
        for item in candidates:
            groups.setdefault(item[2], []).append(item)

        api_cache: dict[str, tuple[list, list, str]] = {}
        modern_ctx: dict[str, dict] = {}
        old_cache: dict[str, dict] = {}
        key_errors: list[str] = []

        for pid, items in groups.items():
            if job.get("cancel"):
                _set(job, running=False, phase="cancelled", message="已取消", finished_at=time.time())
                return
            _set(job, message="正在向 Emsisoft 官方接口查询离线密钥（只发送 Personal ID）…", current="")
            if pid not in api_cache:
                try:
                    entries = _fetch_keys(pid)
                    modern, old = _split_keys(entries)
                    msg = ""
                    if modern:
                        msg = "已获取到离线 RSA 密钥"
                    elif old:
                        msg = "已获取到旧版 Djvu 离线密钥"
                    elif entries:
                        msg = "接口有返回，但没有可用的离线密钥"
                    else:
                        msg = "Emsisoft 密钥库没有该 ID 的离线密钥（在线密钥无法解密）"
                    api_cache[pid] = (modern, old, msg)
                except Exception as e:
                    api_cache[pid] = ([], [], "查询 Emsisoft 密钥接口失败：" + str(e)[:120])
                    key_errors.append(str(e)[:120])
            modern, old, msg = api_cache[pid]
            if msg:
                _prev_msg = job.get("key_msg") or ""
                if msg not in _prev_msg:
                    _set(job, key_msg=(_prev_msg + "；" if _prev_msg else "") + msg)
            if not modern and not old:
                online = sum(1 for _ in items)
                with _JOB_LOCK:
                    job["skipped"] += online
                    job["online"] += online
                    job["online_ids"] += 1
                    job["done"] += online
                continue

            # 现代 RSA 私钥：用第一份文件解 RSA 块拿 UUID + 生成整段 keystream（同一 ID 复用）
            if modern and pid not in modern_ctx:
                ctx = None
                # 挑一份足够大的文件读 RSA 块
                for rel, fp, _, sz in sorted(items, key=lambda x: -x[3]):
                    if sz < FOOTER_NEW + SALT_LEN:
                        continue
                    try:
                        with open(fp, "rb") as f:
                            f.seek(-FOOTER_NEW, os.SEEK_END)
                            block = f.read(256)
                    except Exception:
                        continue
                    for mk in modern:
                        dec = rsa_oaep_decrypt(block, mk["n"], mk["d"], mk.get("p"), mk.get("q"))
                        if not dec:
                            continue
                        uuid_str = dec.rstrip(b"\x00").decode("ascii", "ignore")
                        if _UUID_RE.match(uuid_str):
                            ks = salsa20_stream(uuid_str[:32].encode("ascii"), uuid_str[:8].encode("ascii"), ENC_LEN)
                            ctx = {"uuid": uuid_str, "keys": [mk], "keystream": ks}
                            break
                    if ctx:
                        break
                if ctx:
                    modern_ctx[pid] = ctx

            if pid not in old_cache and old:
                old_cache[pid] = {"keys": old, "ks": {}}

            # 3) 逐文件解密输出
            for rel, fp, _, sz in items:
                if job.get("cancel"):
                    _set(job, running=False, phase="cancelled", message="已取消", finished_at=time.time())
                    return
                _set(job, current=rel)
                out_rel = strip_ransom_ext(rel)
                out_path = os.path.join(out_dir, out_rel)
                if os.path.exists(out_path):
                    with _JOB_LOCK:
                        job["skipped"] += 1
                        job["done"] += 1
                    continue
                data = None
                if modern_ctx.get(pid):
                    data = _decrypt_modern_bytes(fp, modern_ctx[pid]["keystream"])
                if data is None and old_cache.get(pid):
                    ext = os.path.splitext(rel)[1].lower().lstrip(".")
                    keys = old_cache[pid]["keys"]
                    order = [k for k in keys if k["extension"].lstrip(".").lower() == ext] + \
                            [k for k in keys if k["extension"].lstrip(".").lower() != ext and not k["extension"]]
                    if not order:
                        # 有旧版密钥但都标了别的扩展名：只尝试与扩展名匹配的；没有匹配就失败
                        order = []
                    for k in order[:3]:
                        d2 = _decrypt_old_file(fp, k["key"], old_cache[pid]["ks"])
                        if d2 is not None:
                            data = d2
                            break
                if data is None:
                    why = "不是可解的离线密钥格式" if not (modern_ctx.get(pid) or old_cache.get(pid)) else "解密失败（密钥不匹配或文件损坏）"
                    _fail_sample(job, rel, why)
                    _bump(job, done=1)
                    continue
                try:
                    os.makedirs(os.path.dirname(out_path), exist_ok=True)
                    tmp = out_path + ".part"
                    with open(tmp, "wb") as fo:
                        fo.write(data)
                    os.replace(tmp, out_path)
                    _bump(job, ok=1, done=1)
                except Exception as e:
                    _fail_sample(job, rel, "写入失败：" + str(e)[:80])
                    _bump(job, done=1)

        msg = "解密完成：成功 %d 个" % job["ok"]
        if job["online"]:
            msg += "；在线密钥/无离线密钥跳过 %d 个" % job["online"]
        if job["skipped"] and job["skipped"] != job["online"]:
            msg += "；已存在跳过 %d 个" % (job["skipped"] - job["online"])
        if job["failed"]:
            msg += "；失败 %d 个" % job["failed"]
        if key_errors and not job["ok"]:
            msg = "查询 Emsisoft 密钥接口失败，请检查网络后重试：" + key_errors[0]
        _set(job, running=False, phase="done", message=msg, current="", finished_at=time.time())
    except Exception as e:
        _set(job, running=False, phase="error", error="%s: %s" % (type(e).__name__, str(e)[:160]),
             message="解密任务异常终止", finished_at=time.time())
