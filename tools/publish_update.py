# -*- coding: utf-8 -*-
"""发布签名自动更新清单（在仓库根目录运行）。

用法：
  python tools/publish_update.py --key "D:\\银狐更新密钥\\update_private_key.txt" \
      --notes "更新说明" [--min-version 2026.12.16.5]

它会：
  1. 读取 app/version.py、app/iocs.py 与 app/updater.py 里的内置公钥；
  2. 核对私钥派生的公钥与程序内置公钥一致；
  3. 为 app/ 下全部文件 + 根目录四个启动文件计算 SHA-256；
  4. 生成仓库根目录的 update.json，并用私钥签名生成 update.sig（base64）。
注意：私钥文件不要放进仓库/安装目录，也不要在聊天里粘贴。
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "app"))
import ed25519  # noqa: E402

ROOT_FILES = [
    "launcher.pyw",
    "watchdog.py",
    "native_host.ps1",
    "启动银狐监视器.vbs",
]
SKIP_EXT = {".pyc", ".pyo", ".log", ".tmp", ".bak", ".orig", ".swp"}
VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,4}$")
VERSION_PY_RE = re.compile(r'^\s*VERSION\s*=\s*["\']([^"\']+)["\']', re.M)
IOC_RE = re.compile(r'^\s*IOC_VERSION\s*=\s*["\']([^"\']+)["\']', re.M)
PUBKEY_RE = re.compile(r'^\s*PUBKEY_HEX\s*=\s*["\']([0-9a-fA-F]{64})["\']', re.M)


BINARY_EXT = {".png", ".jpg", ".jpeg", ".ico", ".exe", ".dll", ".zip", ".gif", ".bin"}


def canonical_bytes(rel: str, data: bytes) -> bytes:
    """与 GitHub raw 提供的 git blob 字节对齐。

    仓库 `.gitattributes` 为 `* text=auto eol=lf`：文本文件进 git 时 CRLF 会归一成 LF，
    raw.githubusercontent.com / tag zip 取到的也是 LF 字节。因此清单必须按 LF 归一后的
    内容计算大小和 SHA-256，否则 Windows 上 CRLF 文件下载回来会校验失败。
    """
    ext = os.path.splitext(rel)[1].lower()
    if ext in BINARY_EXT:
        return data
    return data.replace(b"\r\n", b"\n")


def manifest_entry(rel: str, path: str):
    with open(path, "rb") as f:
        data = canonical_bytes(rel, f.read())
    return {"path": rel, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def main() -> int:
    ap = argparse.ArgumentParser(description="生成并签名 update.json / update.sig")
    ap.add_argument("--key", required=True, help="Ed25519 私钥种子文件（64 位 hex）")
    ap.add_argument("--tag", default="", help="默认 v<VERSION>")
    ap.add_argument("--min-version", default="2026.12.16.5",
                    help="低于该版本的客户端需手动安装（默认 2026.12.16.5）")
    ap.add_argument("--notes", default="", help="更新说明")
    ap.add_argument("--root", default=ROOT, help="仓库根目录")
    args = ap.parse_args()
    root = os.path.abspath(args.root)
    app_dir = os.path.join(root, "app")

    vtext = read_text(os.path.join(app_dir, "version.py"))
    m = VERSION_PY_RE.search(vtext)
    if not m:
        print("错误：读不到 app/version.py 的 VERSION")
        return 2
    ver = m.group(1).strip()
    if not VERSION_RE.match(ver):
        print("错误：版本号格式不合法：" + ver)
        return 2
    tag = (args.tag or ("v" + ver)).strip()
    if tag != "v" + ver:
        print("错误：tag 必须等于 v" + ver + "，当前为 " + tag)
        return 2
    if not VERSION_RE.match(args.min_version):
        print("错误：min-version 格式不合法")
        return 2

    itext = read_text(os.path.join(app_dir, "iocs.py"))
    im = IOC_RE.search(itext)
    ioc_ver = im.group(1).strip() if im else ""

    utext = read_text(os.path.join(app_dir, "updater.py"))
    pm = PUBKEY_RE.search(utext)
    if not pm:
        print("错误：app/updater.py 里找不到 PUBKEY_HEX")
        return 2
    embedded_pub = pm.group(1).lower()

    try:
        seed_hex = read_text(args.key).strip()
        # 允许文件里出现注释行；取第一行非 # 内容
        for line in seed_hex.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                seed_hex = line
                break
        seed = bytes.fromhex(seed_hex)
    except Exception as e:
        print("错误：读取私钥失败：%r" % (e,))
        return 2
    if len(seed) != 32:
        print("错误：私钥长度应为 32 字节（64 位 hex）")
        return 2
    pub_hex = ed25519.publickey(seed).hex()
    if pub_hex != embedded_pub:
        print("错误：私钥与程序内置公钥不匹配！")
        print("  私钥对应公钥：" + pub_hex)
        print("  内置 PUBKEY_HEX：" + embedded_pub)
        return 3

    files = []
    for cur, dirs, names in os.walk(app_dir):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for fn in sorted(names):
            ext = os.path.splitext(fn)[1].lower()
            if ext in SKIP_EXT:
                continue
            p = os.path.join(cur, fn)
            rel = os.path.relpath(p, root).replace("\\", "/")
            files.append((rel, p))
    for name in ROOT_FILES:
        p = os.path.join(root, name)
        if os.path.isfile(p):
            files.append((name, p))
        else:
            print("警告：找不到根目录文件 " + name + "（跳过）")
    files.sort(key=lambda x: x[0])
    if not any(rel == "app/version.py" for rel, _ in files):
        print("错误：缺少 app/version.py")
        return 2

    entries = []
    total = 0
    for rel, p in files:
        ent = manifest_entry(rel, p)
        total += ent["size"]
        entries.append(ent)
    manifest = {
        "schema": 1,
        "version": ver,
        "tag": tag,
        "min_version": args.min_version.strip(),
        "published_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ioc_version": ioc_ver,
        # 命令行里用 \n 表示换行，发布时转成真正的多行公告
        "notes": args.notes.replace("\\n", "\n").strip()[:2000],
        "files": entries,
    }
    # ① 新格式：内嵌签名 sig_v2，客户端只下载 update.json 一个文件即可验签，
    #    避免 update.json 与 update.sig 两个 URL 缓存不同步导致误报签名失败。
    core = json.dumps(manifest, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    sig_v2 = base64.b64encode(ed25519.sign(seed, core)).decode("ascii")
    if not ed25519.verify(bytes.fromhex(embedded_pub), core, base64.b64decode(sig_v2)):
        print("错误：内嵌签名自检失败")
        return 4
    full = dict(manifest)
    full["sig_v2"] = sig_v2
    raw = (json.dumps(full, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    # ② 兼容旧客户端：update.sig 对最终 update.json 原始字节签名
    sig = ed25519.sign(seed, raw)
    if not ed25519.verify(bytes.fromhex(embedded_pub), raw, sig):
        print("错误：兼容签名自检失败")
        return 4
    out_json = os.path.join(root, "update.json")
    out_sig = os.path.join(root, "update.sig")
    with open(out_json, "wb") as f:
        f.write(raw)
    with open(out_sig, "w", encoding="ascii", newline="\n") as f:
        f.write(base64.b64encode(sig).decode("ascii") + "\n")
    print("已生成：" + out_json)
    print("已生成：" + out_sig)
    print("version=%s tag=%s ioc=%s files=%d bytes=%d" % (ver, tag, ioc_ver, len(entries), total))
    print("公钥指纹：" + pub_hex[:16] + "…")
    print("下一步：提交并推送仓库，再创建 tag " + tag + "（确保 tag 指向包含同一批文件的提交）。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
