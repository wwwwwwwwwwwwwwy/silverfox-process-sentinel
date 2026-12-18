# -*- coding: utf-8 -*-
"""管理员保护的独立 Python 运行时（防普通权限通过用户可写 Python 环境提权）。

问题（红队 R01）：计划任务 `SilverFoxSentinelHeal` / `SilverFoxSentinelHealSystem`
以最高权限/SYSTEM 运行，之前直接使用用户目录下的 Python（venv 的 base Python 与
site-packages 普通用户可写），攻击者放入 `.pth` / `sitecustomize.py` 即可在下次
自愈时获得高权限。

修复：
  · 把 Python 基础运行时复制到 `C:\\ProgramData\\SilverFoxSentinelRuntime`
    （排除 base 的 site-packages/测试/文档），ACL 收紧为
    SYSTEM/Administrators 完全控制、Users/Authenticated Users 只读执行；
  · 安装目录里的 `.venv` 改用这个受保护运行时作为 base 创建（PyPI 依赖只装在
    受安装目录 ACL 保护的 `.venv\\Lib\\site-packages`）；
  · 计划任务调用 heal_task/heal_system 时加 `-E -s`（忽略 PYTHON* 环境变量与
    用户 site），所有 Python 子进程启动时清理 `PYTHON*` 环境变量。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time

CREATE_NO_WINDOW = 0x08000000
_IGNORE_DIRS = {"site-packages", "test", "tests", "idlelib", "tkinter", "turtledemo",
                "include", "libs", "Tools", "Doc", "Scripts", "share", "tcl",
                "__pycache__", ".git"}
_IGNORE_FILES = {".pyc", ".pyo", ".pdb"}


def runtime_dir() -> str:
    return (os.environ.get("SILVERFOX_RUNTIME_DIR")
            or os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData",
                            "SilverFoxSentinelRuntime"))


def _system_exe(name: str) -> str:
    sysroot = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(sysroot, "System32", name)


def _is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run(args, timeout=120):
    try:
        return subprocess.run(args, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
    except Exception:
        return None


def harden_runtime_acl(path: str | None = None) -> bool:
    """目录整树 ACL：SYSTEM/Administrators F，Users/Authenticated Users RX，属主 Administrators。"""
    d = os.path.abspath(path or runtime_dir())
    if not os.path.isdir(d):
        return False
    if not _is_admin():
        return False
    icacls = _system_exe("icacls.exe")
    try:
        _run([icacls, d, "/inheritance:r"], 60)
        _run([icacls, d, "/grant:r",
              "*S-1-5-18:(OI)(CI)(F)", "*S-1-5-32-544:(OI)(CI)(F)",
              "*S-1-5-32-545:(OI)(CI)(RX)", "*S-1-5-11:(OI)(CI)(RX)"], 60)
        _run([icacls, os.path.join(d, "*"), "/reset", "/T", "/C", "/Q"], 180)
        _run([icacls, d, "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"], 120)
        return True
    except Exception:
        return False


def _ignore(base: str):
    base = os.path.abspath(base)

    def _fn(cur, names):
        rel = os.path.relpath(cur, base)
        top = rel == "."
        out = []
        for n in names:
            low = n.lower()
            if n in _IGNORE_DIRS or low.endswith((".pyc", ".pyo", ".pdb")):
                out.append(n)
            elif top and n in _IGNORE_DIRS:
                out.append(n)
        return out
    return _fn


def prepare_runtime(base_prefix: str | None = None, force: bool = False,
                    harden: bool = True) -> dict:
    base = os.path.abspath(base_prefix or sys.base_prefix or "")
    dst = os.path.abspath(runtime_dir())
    res = {"ok": False, "base": base, "runtime": dst, "msg": ""}
    if sys.version_info[:2] < (3, 13):
        res["msg"] = "受保护运行时需要 Python 3.13+（Python 3.12 在工具中实测 native crash 0xC0000005）"
        return res
    if not base or not os.path.isfile(os.path.join(base, "python.exe")):
        res["msg"] = f"找不到基础 Python 运行时：{base}"
        return res
    if os.path.normcase(base) == os.path.normcase(dst):
        res["ok"] = True
        res["msg"] = "当前已在受保护运行时目录中"
        return res
    if os.path.isfile(os.path.join(dst, "python.exe")) and not force:
        res["ok"] = True
        res["msg"] = "受保护运行时已存在（跳过复制）"
        return res
    if os.path.isdir(dst) and force:
        try:
            shutil.rmtree(dst)
        except Exception as e:
            res["msg"] = f"清理旧运行时失败（可能仍被占用）：{e}"
            return res
    try:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copytree(base, dst, ignore=_ignore(base), dirs_exist_ok=True)
        os.makedirs(os.path.join(dst, "Lib", "site-packages"), exist_ok=True)
    except Exception as e:
        res["msg"] = f"复制运行时失败：{type(e).__name__}: {e}"
        return res
    if harden and _is_admin():
        harden_runtime_acl(dst)
    # 验证可运行且带 venv/ensurepip/ssl
    try:
        r = _run([os.path.join(dst, "python.exe"), "-E", "-s", "-c",
                  "import sys, ssl, venv, ensurepip; print(sys.version.split()[0])"], 40)
        if r is None or r.returncode != 0:
            out = ((r.stdout or b"") + (r.stderr or b"")).decode("mbcs", "replace") if r else "no result"
            res["msg"] = "受保护运行时自检失败：" + out[:240]
            return res
        ver = (r.stdout or b"").decode("ascii", "replace").strip().splitlines()[-1].strip()
    except Exception as e:
        res["msg"] = f"运行时自检异常：{e}"
        return res
    try:
        with open(os.path.join(dst, "runtime.json"), "w", encoding="utf-8") as f:
            json.dump({"version": ver, "prepared_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                       "source": base}, f, ensure_ascii=False, indent=1)
    except Exception:
        pass
    if harden and _is_admin():
        harden_runtime_acl(dst)
    res.update({"ok": True, "version": ver, "python": os.path.join(dst, "python.exe"),
                "pythonw": os.path.join(dst, "pythonw.exe"),
                "msg": f"受保护运行时就绪：{ver} → {dst}"})
    return res


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--status" in args:
        d = runtime_dir()
        print(json.dumps({"runtime_dir": d, "exists": os.path.isdir(d),
                          "python": os.path.isfile(os.path.join(d, "python.exe")),
                          "pythonw": os.path.isfile(os.path.join(d, "pythonw.exe")),
                          "admin": _is_admin()}, ensure_ascii=False))
        sys.exit(0)
    if "--prepare" in args or "--force" in args:
        r = prepare_runtime(force=("--force" in args))
        print(json.dumps(r, ensure_ascii=False))
        sys.exit(0 if r.get("ok") else 1)
    print("usage: runtime_security.py --prepare [--force] | --status")
