# -*- coding: utf-8 -*-
"""签名自动更新（不需要自己的服务器：GitHub 仓库就是更新源）。

安全模型（详见 CHANGELOG / README 的更新说明）：
  · update.json 必须附带 update.sig；客户端用内置 Ed25519 公钥验签，
    验签失败直接拒绝，不解析、不下载、不覆盖任何文件。
  · 签名覆盖版本号、tag、最小版本、更新说明与每个文件的路径/大小/SHA-256。
  · 只允许更新白名单路径：app/ 下的文件 + 根目录四个启动文件；拒绝 ../、盘符等越界路径。
  · 文件先下载到临时目录，逐个核对大小与 SHA-256，再备份旧文件、原子替换；
    任何一步失败都回滚并保留旧版本。
  · 后台只负责检查并公告新版本（设置页 + 更新公告弹窗）；任何更新都必须由用户
    点「立即更新」确认后才安装（IOC 特征库数据更新也一样，不会静默自动安装）。
  · 安装完成后重建完整性基线、拉起重启辅助进程并退出当前服务（看门狗会拉起新版本）。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import threading
import time
import urllib.parse
import urllib.request

import ed25519
import integrity
import iocs
import paths
import version

REPO = "wwwwwwwwwwwwwwy/chegan-detection-tool"
RAW_BASES = (
    "https://raw.githubusercontent.com/" + REPO + "/{ref}/{path}",
    # jsDelivr 只作备用传输通道：内容同样必须通过内置公钥验签 + SHA-256 校验
    "https://cdn.jsdelivr.net/gh/" + REPO + "@{ref}/{path}",
)
# 更新签名公钥（私钥离线保存在发布者手里，绝不进入仓库/安装目录）
PUBKEY_HEX = "dc9935104d7a8d15121776d1873540d3150c4c7ea757326f1f23e026d5ef78f8"

ALLOWED_ROOT_FILES = {
    "launcher.pyw",
    "watchdog.py",
    "native_host.ps1",
    "启动银狐监视器.vbs",
}
# 只改这些文件时属于“特征库/版本数据更新”（仅用于界面说明；同样需要用户点击确认）
DATA_ONLY_FILES = {"app/iocs.py", "app/version.py"}

MAX_MANIFEST_BYTES = 256 * 1024
MAX_SIG_BYTES = 2048
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 48 * 1024 * 1024
HTTP_TIMEOUT = 12.0
CHECK_INTERVAL = 24 * 3600.0
INITIAL_CHECK_DELAY = 6.0
_VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,4}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class UpdateError(Exception):
    pass


def _short_err(e) -> str:
    if isinstance(e, UpdateError):
        return str(e)[:200]
    msg = str(e) or type(e).__name__
    low = msg.lower()
    if "timed out" in low or "timeout" in low:
        return "连接更新源超时"
    if "name or service not known" in low or "getaddrinfo" in low or "temporary failure" in low:
        return "无法解析更新源域名（可能离线）"
    if "certificate" in low or "ssl" in low:
        return "HTTPS 证书校验失败"
    return msg[:160]


def _clean_rel(raw) -> str:
    if not isinstance(raw, str):
        raise UpdateError("更新清单包含非法路径")
    s = raw.replace("\\", "/").strip()
    if not s or s.startswith("/") or ":" in s or "\x00" in s:
        raise UpdateError("更新清单包含非法路径")
    parts = [p for p in s.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise UpdateError("更新清单包含非法路径")
    rel = "/".join(parts)
    if rel.startswith("app/"):
        if any(p == "__pycache__" for p in parts):
            raise UpdateError("更新清单包含非法路径：" + rel)
        if len(parts) < 2 or not parts[-1]:
            raise UpdateError("更新清单包含非法路径：" + rel)
        return rel
    if rel in ALLOWED_ROOT_FILES:
        return rel
    raise UpdateError("更新清单包含不允许更新的文件：" + rel)


def _target_path(program_dir: str, rel: str) -> str:
    base = os.path.abspath(program_dir)
    target = os.path.abspath(os.path.join(base, *rel.split("/")))
    try:
        common = os.path.commonpath([base, target])
    except Exception:
        raise UpdateError("路径校验失败")
    if os.path.normcase(common) != os.path.normcase(base):
        raise UpdateError("更新路径越界：" + rel)
    return target


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _parse_version_py(data: bytes) -> str:
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return ""
    m = re.search(r'^\s*VERSION\s*=\s*["\']([^"\']+)["\']', text, re.M)
    return m.group(1) if m else ""


def _canonical_bytes(obj) -> bytes:
    """规范化 JSON 字节：发布脚本与客户端共用同一份算法（与 update.json 排版无关）。"""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _verify_sig(sig: bytes, msg: bytes) -> None:
    if len(sig) != 64:
        raise UpdateError("更新签名长度错误")
    try:
        pub = bytes.fromhex(PUBKEY_HEX)
        if not ed25519.verify(pub, msg, sig):
            raise UpdateError("更新清单签名校验失败，已拒绝更新")
    except UpdateError:
        raise
    except Exception:
        raise UpdateError("更新清单签名校验失败，已拒绝更新")


def validate_manifest(raw: bytes, sig_data: bytes) -> dict:
    """旧格式（update.json + 独立 update.sig）：先验签，再校验清单内容。"""
    try:
        sig = base64.b64decode(sig_data.strip(), validate=True)
    except Exception:
        raise UpdateError("更新签名格式错误")
    _verify_sig(sig, raw)
    try:
        m = json.loads(raw.decode("utf-8"))
    except Exception:
        raise UpdateError("更新清单不是合法 JSON")
    return _manifest_from_obj(m)


def validate_embedded_manifest(raw: bytes) -> dict:
    """新格式：签名内嵌在 update.json 的 sig_v2 字段里（只下载一个文件，原子验签）。

    验签内容是不含 sig_v2 的规范化 JSON；GitHub/CDN 缓存整个 update.json 原文，
    不会出现清单与单独签名文件缓存不同步的问题。
    """
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        raise UpdateError("更新清单不是合法 JSON")
    if not isinstance(obj, dict):
        raise UpdateError("更新清单格式不支持")
    sig_b64 = obj.get("sig_v2")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        raise UpdateError("更新清单缺少内嵌签名")
    try:
        sig = base64.b64decode(sig_b64.strip(), validate=True)
    except Exception:
        raise UpdateError("更新签名格式错误")
    core = dict(obj)
    core.pop("sig_v2", None)
    _verify_sig(sig, _canonical_bytes(core))
    return _manifest_from_obj(core)


def _manifest_from_obj(m) -> dict:
    if not isinstance(m, dict) or m.get("schema") != 1:
        raise UpdateError("更新清单格式不支持")
    ver = m.get("version")
    tag = m.get("tag")
    if not isinstance(ver, str) or not _VERSION_RE.match(ver):
        raise UpdateError("更新版本号格式错误")
    if not isinstance(tag, str) or tag != "v" + ver:
        raise UpdateError("更新 tag 与版本号不一致")
    minv = m.get("min_version") or ""
    if not isinstance(minv, str) or (minv and not _VERSION_RE.match(minv)):
        raise UpdateError("最低版本格式错误")
    notes = m.get("notes")
    if not isinstance(notes, str):
        notes = ""
    files = m.get("files")
    if not isinstance(files, list) or not files:
        raise UpdateError("更新文件列表为空")
    seen = {}
    total = 0
    for ent in files:
        if not isinstance(ent, dict):
            raise UpdateError("更新文件条目格式错误")
        rel = _clean_rel(ent.get("path"))
        sha = ent.get("sha256")
        size = ent.get("size")
        if not isinstance(sha, str) or not _SHA_RE.match(sha.lower()):
            raise UpdateError("文件哈希格式错误：" + rel)
        if not isinstance(size, int) or size < 0 or size > MAX_FILE_BYTES:
            raise UpdateError("文件大小不合法：" + rel)
        if rel in seen:
            raise UpdateError("更新清单包含重复文件：" + rel)
        total += size
        if total > MAX_TOTAL_BYTES:
            raise UpdateError("更新包总体积超出限制")
        seen[rel] = {"path": rel, "sha256": sha.lower(), "size": size}
    if "app/version.py" not in seen:
        raise UpdateError("更新清单缺少 app/version.py")
    return {
        "schema": 1,
        "version": ver,
        "tag": tag,
        "min_version": minv,
        "published_at": str(m.get("published_at") or ""),
        "ioc_version": str(m.get("ioc_version") or ""),
        "notes": notes[:2000],
        "files": [seen[k] for k in sorted(seen)],
    }


def _url_for(tpl: str, ref: str, rel: str, bust: bool = False) -> str:
    url = tpl.format(ref=urllib.parse.quote(ref, safe=""),
                     path=urllib.parse.quote(rel, safe="/"))
    if bust:
        url += ("&" if "?" in url else "?") + "t=" + str(int(time.time() // 60))
    return url


def _http_get(tpl: str, ref: str, rel: str, max_bytes: int,
              timeout: float = HTTP_TIMEOUT, bust: bool = False) -> bytes:
    url = _url_for(tpl, ref, rel, bust=bust)
    req = urllib.request.Request(url, headers={
        "User-Agent": "SilverFoxSentinel/" + version.VERSION,
        "Accept": "*/*",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(max_bytes + 1)
    except UpdateError:
        raise
    except Exception as e:
        raise UpdateError(_short_err(e))
    if len(data) > max_bytes:
        raise UpdateError("响应超过大小限制")
    return data


def fetch_verified_manifest(timeout: float = HTTP_TIMEOUT):
    """从固定仓库拉取 update.json 并验签；返回 (manifest, base, raw, sig)。

    优先使用内嵌签名 sig_v2（单文件原子验签，避免 update.json/update.sig 缓存不同步）；
    没有 sig_v2 的旧格式则回退下载 update.sig 做兼容验证。
    """
    errors = []
    for base in RAW_BASES:
        try:
            raw = _http_get(base, "main", "update.json", MAX_MANIFEST_BYTES,
                            timeout=timeout, bust=True)
            try:
                obj = json.loads(raw.decode("utf-8"))
            except Exception:
                raise UpdateError("更新清单不是合法 JSON")
            if isinstance(obj, dict) and obj.get("sig_v2"):
                m = validate_embedded_manifest(raw)
                return m, base, raw, b""
            sig = _http_get(base, "main", "update.sig", MAX_SIG_BYTES,
                            timeout=timeout, bust=True)
            m = validate_manifest(raw, sig)
            return m, base, raw, sig
        except Exception as e:
            errors.append(e)
            continue
    verify_errs = [e for e in errors
                   if isinstance(e, UpdateError) and
                   ("签名" in str(e) or "清单" in str(e) or "签名" in str(e))]
    if verify_errs:
        raise UpdateError(_short_err(verify_errs[-1]))
    last = errors[-1] if errors else None
    raise UpdateError("无法连接更新源：%s" % _short_err(last) if last else "无法连接更新源")


def _download_file(tag: str, ent: dict, preferred: str = "") -> bytes:
    order = list(RAW_BASES)
    if preferred in order:
        order.remove(preferred)
        order.insert(0, preferred)
    last = None
    for base in order:
        try:
            data = _http_get(base, tag, ent["path"], ent["size"] + 64)
            if len(data) != ent["size"]:
                raise UpdateError("文件大小不符：" + ent["path"])
            if _sha256_bytes(data) != ent["sha256"]:
                raise UpdateError("SHA-256 校验失败：" + ent["path"])
            return data
        except Exception as e:
            last = e
            continue
    raise UpdateError("下载失败 %s：%s" % (ent["path"], _short_err(last)))


class UpdateManager:
    def __init__(self, workspace: str | None = None,
                 program_dir: str | None = None,
                 app_dir: str | None = None):
        self.workspace = os.path.abspath(workspace or paths.DATA_DIR)
        self.program_dir = os.path.abspath(program_dir or paths.PROGRAM_DIR)
        self.app_dir = os.path.abspath(app_dir or os.path.dirname(os.path.abspath(__file__)))
        self.state_path = os.path.join(self.workspace, "update_state.json")
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None
        self._checking = False
        self._applying = False
        self._pending_version = ""
        self.restart_cb = None
        self._state = self._load_state()

    # ------------------------------------------------------------ 状态
    def _default_state(self) -> dict:
        return {
            "last_check": 0.0,
            "status": "idle",          # idle / checking / available / manual / applying / updated / error
            "available_version": "",
            "published_at": "",
            "notes": "",
            "message": "",
            "changed_count": 0,
            "data_only": False,
            "last_error": "",
            "last_applied_version": "",
            "last_applied_at": 0.0,
        }

    def _load_state(self) -> dict:
        st = self._default_state()
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                for k in st:
                    if k in saved:
                        st[k] = saved[k]
        except Exception:
            pass
        # 重启后把“正在更新”转成“已更新到 vX”
        if st.get("status") == "applying":
            if st.get("last_applied_version") == version.VERSION:
                st["status"] = "updated"
                st["message"] = "已更新到 v" + version.VERSION
                st["available_version"] = ""
            else:
                st["status"] = "idle"
                st["message"] = ""
        return st

    def _save_state_locked(self) -> None:
        try:
            os.makedirs(self.workspace, exist_ok=True)
            tmp = self.state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._state, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.state_path)
        except Exception:
            pass

    def brief(self) -> dict:
        with self._lock:
            st = dict(self._state)
        return {
            "current_version": version.VERSION,
            "ioc_version": iocs.IOC_VERSION,
            "status": st.get("status") or "idle",
            "available_version": st.get("available_version") or "",
            "published_at": st.get("published_at") or "",
            "notes": st.get("notes") or "",
            "message": st.get("message") or "",
            "changed_count": int(st.get("changed_count") or 0),
            "data_only": bool(st.get("data_only")),
            "last_check": st.get("last_check") or 0.0,
            "last_error": st.get("last_error") or "",
            "last_applied_version": st.get("last_applied_version") or "",
            "last_applied_at": st.get("last_applied_at") or 0.0,
            "auto_check": True,
        }

    def status(self) -> dict:
        b = self.brief()
        b["ok"] = True
        b["repo"] = REPO
        return b

    # ------------------------------------------------------------ 后台检查
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, daemon=True, name="updater")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        if self._stop.wait(INITIAL_CHECK_DELAY):
            return
        while not self._stop.is_set():
            try:
                self.check(auto=True)
            except Exception:
                pass
            self._stop.wait(CHECK_INTERVAL)

    # ------------------------------------------------------------ 检查
    def _changed_files(self, manifest: dict) -> list[dict]:
        out = []
        for ent in manifest["files"]:
            target = _target_path(self.program_dir, ent["path"])
            try:
                if (not os.path.isfile(target)) or _sha256_file(target) != ent["sha256"]:
                    out.append(ent)
            except Exception:
                out.append(ent)
        return out

    def check(self, auto: bool = False) -> dict:
        with self._lock:
            if self._applying:
                return {"ok": False, "msg": "正在更新中，请稍候"}
            if self._checking:
                return {"ok": False, "msg": "正在检查更新，请稍候"}
            self._checking = True
            self._state["status"] = "checking" if not auto else self._state.get("status", "idle")
        try:
            try:
                m, base, raw, sig = fetch_verified_manifest()
            except Exception as e:
                msg = _short_err(e)
                with self._lock:
                    self._state.update({
                        "last_check": time.time(),
                        "last_error": msg,
                        "status": "idle" if auto else "error",
                        "message": ("" if auto else msg),
                    })
                    self._save_state_locked()
                return {"ok": False, "msg": msg}
            local_v = version.VERSION
            if version.compare(m["version"], local_v) <= 0:
                with self._lock:
                    was_updated = bool(self._state.get("last_applied_version") == local_v)
                    self._state.update({
                        "last_check": time.time(),
                        "status": "updated" if was_updated else "idle",
                        "message": ("已更新到 v" + local_v) if was_updated else "",
                        "available_version": "",
                        "last_error": "",
                        "changed_count": 0,
                        "data_only": False,
                    })
                    self._save_state_locked()
                return {"ok": True, "status": "latest", "msg": "当前已是最新版本"}
            if m["min_version"] and version.compare(local_v, m["min_version"]) < 0:
                msg = f"当前版本 v{local_v} 过旧，需要手动安装新版 v{m['version']}"
                with self._lock:
                    self._state.update({
                        "last_check": time.time(),
                        "status": "manual",
                        "available_version": m["version"],
                        "published_at": m.get("published_at") or "",
                        "notes": m.get("notes") or "",
                        "message": msg,
                        "changed_count": 0,
                        "data_only": False,
                        "last_error": "",
                    })
                    self._save_state_locked()
                return {"ok": True, "status": "manual", "msg": msg,
                        "version": m["version"], "notes": m.get("notes") or ""}
            changed = self._changed_files(m)
            if not changed:
                with self._lock:
                    self._state.update({
                        "last_check": time.time(), "status": "idle",
                        "available_version": "", "last_error": "",
                    })
                    self._save_state_locked()
                return {"ok": True, "status": "latest", "msg": "当前已是最新版本"}
            data_only = all(e["path"] in DATA_ONLY_FILES for e in changed)
            size = sum(e["size"] for e in changed)
            # 无论更新类型（IOC 数据 / 规则 / 程序代码）：后台检查只公告，
            # 绝不自动安装；必须由用户点「立即更新」才会执行 apply()。
            with self._lock:
                self._pending_version = m["version"]
                self._state.update({
                    "last_check": time.time(),
                    "status": "available",
                    "available_version": m["version"],
                    "published_at": m.get("published_at") or "",
                    "notes": m.get("notes") or "",
                    "message": f"发现新版本 v{m['version']}",
                    "changed_count": len(changed),
                    "data_only": data_only,
                    "last_error": "",
                })
                self._save_state_locked()
            return {"ok": True, "status": "available", "msg": f"发现新版本 v{m['version']}",
                    "version": m["version"], "published_at": m.get("published_at") or "",
                    "notes": m.get("notes") or "",
                    "changed_count": len(changed), "data_only": data_only, "size": size}
        finally:
            with self._lock:
                self._checking = False

    # ------------------------------------------------------------ 安装
    def apply(self, expected_version: str = "", auto: bool = False) -> dict:
        with self._lock:
            if self._applying:
                return {"ok": False, "msg": "正在更新中，请稍候"}
        try:
            m, base, raw, sig = fetch_verified_manifest()
            if expected_version and m["version"] != expected_version:
                raise UpdateError("更新版本已发生变化，请重新检查更新")
            if version.compare(m["version"], version.VERSION) <= 0:
                return {"ok": True, "already": True, "msg": "当前已是最新版本"}
            if m["min_version"] and version.compare(version.VERSION, m["min_version"]) < 0:
                raise UpdateError("当前版本过旧，需要手动安装新版")
            return self._apply_manifest(m, base=base, auto=auto)
        except Exception as e:
            msg = _short_err(e)
            with self._lock:
                self._state.update({"status": "error", "message": msg,
                                    "last_error": msg, "last_check": time.time()})
                self._save_state_locked()
            return {"ok": False, "msg": msg}

    def _apply_manifest(self, m: dict, base: str = "", auto: bool = False) -> dict:
        with self._lock:
            if self._applying:
                return {"ok": False, "msg": "正在更新中，请稍候"}
            self._applying = True
        staging = ""
        upd_win = False
        try:
            changed = self._changed_files(m)
            if not changed:
                return {"ok": True, "already": True, "msg": "文件已是最新"}
            data_only = all(e["path"] in DATA_ONLY_FILES for e in changed)
            new_v = m["version"]
            stamp = time.strftime("%Y%m%d-%H%M%S")
            staging = os.path.join(self.workspace, "update_staging", f"v{new_v}-{stamp}")
            os.makedirs(staging, exist_ok=True)
            staged = []
            for ent in changed:
                data = _download_file(m["tag"], ent, preferred=base)
                rel = ent["path"]
                if rel == "app/version.py":
                    got = _parse_version_py(data)
                    if got != new_v:
                        raise UpdateError("更新包版本文件与清单版本不一致")
                sp = _target_path(staging, rel)
                os.makedirs(os.path.dirname(sp), exist_ok=True)
                with open(sp, "wb") as f:
                    f.write(data)
                staged.append((ent, sp, _target_path(self.program_dir, rel)))

            backup_root = os.path.join(self.workspace, "update_backup",
                                       f"v{version.VERSION}-{stamp}")
            replaced = []
            # 锁协作：更新期间短暂释放只读锁（看门狗/主程序），否则 Windows 上无法替换文件
            try:
                import recovery
                recovery.begin_update_window()
                upd_win = True
            except Exception:
                pass
            try:
                for ent, sp, target in staged:
                    rel = ent["path"]
                    bp = ""
                    if os.path.isfile(target):
                        bp = _target_path(backup_root, rel)
                        os.makedirs(os.path.dirname(bp), exist_ok=True)
                        shutil.copy2(target, bp)
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    tmp = target + ".sfnew"
                    try:
                        shutil.copy2(sp, tmp)
                        os.replace(tmp, target)
                    except Exception:
                        try:
                            os.remove(tmp)
                        except Exception:
                            pass
                        raise
                    replaced.append((ent, target, bp))
                # 重建完整性基线（把这次签名验证过的更新当成新的可信基线）
                extra = integrity.default_extras()
                man = integrity.collect_manifest(self.app_dir, extra)
                integrity.save_baseline(self.workspace, man, app_dir=self.app_dir,
                                        note="签名自动更新到 v" + new_v)
                integrity.save_sentinel(self.workspace, man, self.app_dir)
                # 同步刷新恢复副本，避免看门狗把旧版本从 recovery 又盖回来
                if upd_win:
                    try:
                        import recovery
                        recovery.refresh_backup_locked(self.program_dir)
                    except Exception:
                        pass
            except Exception:
                # 回滚已替换文件
                for ent, target, bp in reversed(replaced):
                    try:
                        if bp and os.path.isfile(bp):
                            tmp = target + ".sfrollback"
                            shutil.copy2(bp, tmp)
                            os.replace(tmp, target)
                        elif not bp:
                            try:
                                os.remove(target)
                            except Exception:
                                pass
                    except Exception:
                        pass
                raise
            with self._lock:
                self._pending_version = ""
                self._state.update({
                    "last_check": time.time(),
                    "status": "applying",
                    "available_version": "",
                    "notes": m.get("notes") or "",
                    "message": f"已更新到 v{new_v}，正在重启服务…",
                    "changed_count": 0,
                    "data_only": data_only,
                    "last_error": "",
                    "last_applied_version": new_v,
                    "last_applied_at": time.time(),
                })
                self._save_state_locked()
            # 清理临时下载目录
            try:
                shutil.rmtree(staging, ignore_errors=True)
            except Exception:
                pass
            staging = ""
            self._fire_restart()
            return {
                "ok": True,
                "need_restart": True,
                "version": new_v,
                "auto": bool(auto),
                "data_only": data_only,
                "changed": [e["path"] for e, _s, _t in staged],
                "msg": f"已更新到 v{new_v}，正在重启服务…",
            }
        except Exception as e:
            msg = _short_err(e)
            with self._lock:
                self._state.update({"status": "error", "message": msg,
                                    "last_error": msg, "last_check": time.time()})
                self._save_state_locked()
            return {"ok": False, "msg": msg}
        finally:
            if upd_win:
                try:
                    import recovery
                    recovery.end_update_window()
                except Exception:
                    pass
            if staging:
                try:
                    shutil.rmtree(staging, ignore_errors=True)
                except Exception:
                    pass
            with self._lock:
                self._applying = False

    def _fire_restart(self) -> None:
        cb = self.restart_cb
        if not callable(cb):
            return
        try:
            cb()
        except Exception:
            pass
