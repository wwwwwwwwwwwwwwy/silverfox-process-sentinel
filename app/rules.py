# -*- coding: utf-8 -*-
"""
检测规则引擎
============================================================
本文件覆盖 8 类、56 条规则，与 netmon.py 的 5 条网络心跳规则（N 系列）合计 **61 条**：

  P 系列  进程行为（伪装、PPID 欺骗、签名伪造、命令行、外联）
  T 系列  计划任务持久化
  S 系列  系统服务持久化
  D 系列  内核驱动 / BYOVD
  H 系列  hosts 劫持
  R 系列  注册表 / Defender 排除项 / 启动项
  F 系列  文件系统落地特征（伪装扩展名、组合目录特征）
  X 系列  深度扫描（加载模块 / 白加黑侧加载）
  N 系列  网络心跳规律性 —— 见 netmon.py（需要时序证据，故与规则引擎分开放）

评分模型：
    单条规则有独立权重；总分 = min(100, 最高权重 + 0.35 × 其余权重之和)
    该模型避免"5 条低危规则叠加"压过"1 条严重规则"，同时保留关联加成的意义。

规则设计取向：宁可少报，不可误报成灾 —— 用户看到一屏红点就会关掉工具。
每条规则在证据字段里给出可核验的具体字符串。
"""

from __future__ import annotations

import base64
import os
import re
import unicodedata
from functools import lru_cache

import iocs

# ================================================================
# 数据结构
# ================================================================

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_ZH = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示"}
CATEGORY_ZH = {
    "process": "进程行为", "task": "计划任务", "service": "系统服务",
    "driver": "内核驱动", "hosts": "hosts 劫持", "registry": "注册表",
    "file": "文件特征", "network": "网络通信",
}


def finding(rid: str, title: str, severity: str, weight: int,
            category: str, evidence: str, advice: str = "") -> dict:
    return {
        "rule_id": rid,
        "title": title,
        "severity": severity,
        "severity_zh": SEVERITY_ZH[severity],
        "weight": weight,
        "category": category,
        "category_zh": CATEGORY_ZH.get(category, category),
        "evidence": evidence,
        "advice": advice,
    }


def score_findings(fs: list[dict]) -> tuple[float, str]:
    """把一组 finding 折算成 (总分, 等级)。

    ⚠️ 本函数**保证不抛异常** —— 这是刻意的设计约束，不是顺手写的防御。
    2026-10-08 实测：`_store_mod_scan` 存回深度扫描结论时漏掉了 weight 字段，
    于是这里 `f["weight"]` 抛 KeyError；异常从调用方 `_score_all()` 的 for 循环
    里逃逸，**循环剩下的进程全部没被评分**（276 个进程里 156 个没有 score/level），
    界面风险列显示 undefined、标签页计数恒为 0。

    一条畸形 finding 绝不能让整张进程表失明 —— 评分是显示层的基础设施，
    它必须比规则本身更耐用。因此：
      · 用 .get 取 weight，缺失按 0 计（该条不影响分数，但仍留在 findings 里可见）；
      · 非数值（字符串 / None）同样按 0 计，不抛 TypeError；
      · 全部取不到时退回 (0.0, "clean")，而不是报错。
    """
    if not fs:
        return 0.0, "clean"
    weights: list[float] = []
    for f in fs:
        try:
            weights.append(float(f.get("weight", 0) or 0))
        except (TypeError, ValueError):
            weights.append(0.0)
    weights.sort(reverse=True)
    if not weights:
        return 0.0, "clean"
    total = weights[0] + 0.35 * sum(weights[1:])
    total = min(100.0, round(total, 1))
    if total >= 80:
        return total, "critical"
    if total >= 55:
        return total, "high"
    if total >= 30:
        return total, "medium"
    if total >= 10:
        return total, "low"
    return total, "clean"


# 弱特征清单：单独出现只配「轻微/提示」，多条同时命中才是真正异常
_COMBO_WEAK_IDS = {"P010B", "P005", "P006", "P007", "P019", "X003"}


def apply_combo(fs: list[dict], sensitive: bool = False) -> list[dict]:
    """多条弱特征叠加 → 追加一条“多项弱特征叠加”发现。

    校准原则（2026-12-15）：
      · 1 条弱特征 → 轻微/提示（正常软件里也常见，不吓人）；
      · 2 条弱特征 → 现有公式自然落到「留意」；
      · ≥3 条独立弱特征同时命中同一进程 → 追加 P030（high，权重 52），总分升到「可疑/严重」。
    只统计权重 1..29 的弱 finding（权重 0 的提示不计；≥30 的强规则本身已醒目）。
    可重复调用：先移除旧的 P030，再按当前 findings 重新计算。
    """
    fs[:] = [f for f in fs if f.get("rule_id") != "P030"]
    weak: list[dict] = []
    seen_ids: list[str] = []
    for f in fs:
        rid = f.get("rule_id")
        if rid not in _COMBO_WEAK_IDS:
            continue
        try:
            # 用原始权重判断“弱特征”（超级敏感模式会把权重抬升，仍按原始档位计数）
            w = float(f.get("_base_weight", f.get("weight")) or 0)
        except (TypeError, ValueError):
            w = 0.0
        if 0 < w < 30 and rid not in seen_ids:
            seen_ids.append(rid)
            weak.append(f)
    need = 2 if sensitive else 3
    if len(seen_ids) < need:
        return fs
    titles = "；".join(f"{f.get('rule_id')} {f.get('title', '')}" for f in weak[:8])
    fs.append(finding(
        "P030", f"多项弱特征叠加（{len(seen_ids)} 条）", "high",
        70 if sensitive else 52, "process",
        f"以下 {len(seen_ids)} 条独立弱特征同时出现在同一进程上：{titles}",
        ("超级敏感模式：2 条弱特征叠加即升级。单条在正规软件里可能正常，请核对该程序的来源、"
         "安装包与外联对象。" if sensitive else
         "单独每一条在正规软件里都可能出现；但 3 条以上独立弱特征同时命中同一进程，"
         "风险明显升高。请核对该程序的来源、安装包以及它的外联对象。")))
    return fs


def apply_sensitivity(fs: list[dict], enabled: bool = False) -> list[dict]:
    """超级敏感模式：把弱信号整体抬升，让轻微异常也被标记出来。

    规则（按原始权重分档，幂等，关闭后可从 _base_weight/_base_sev 还原）：
      · 提示 info（权重 0）→ medium 32（“留意”）
      · 轻微 low（1–29）→ high 56（“可疑”）
      · 中危 medium（30–54）→ high 68（“可疑”）
      · 高危 high（55–79）→ critical 84（“严重”）
      · 严重 critical（≥80）保持
    同时 apply_combo 的门槛从 3 条弱特征降到 2 条，权重 70。
    """
    for f in fs:
        rid = f.get("rule_id")
        if "_base_weight" not in f:
            f["_base_weight"] = f.get("weight", 0) or 0
            f["_base_sev"] = f.get("severity", "low")
        if not enabled:
            bw = f.pop("_base_weight", None)
            bs = f.pop("_base_sev", None)
            if bw is not None:
                f["weight"] = bw
            if bs is not None:
                f["severity"] = bs
                try:
                    f["severity_zh"] = SEVERITY_ZH.get(bs, f.get("severity_zh", ""))
                except Exception:
                    pass
            continue
        if rid == "P030":
            # 权重与级别由 apply_combo 按模式给定，不参与二次抬升
            continue
        base_w = float(f.get("_base_weight") or 0)
        base_sev = f.get("_base_sev") or "low"
        if base_w <= 0 or base_sev == "info":
            nw, ns = 32, "medium"
        elif base_w < 30:
            nw, ns = 56, "high"
        elif base_w < 55:
            nw, ns = 68, "high"
        elif base_w < 80:
            nw, ns = 84, "critical"
        else:
            nw, ns = int(round(base_w)), "critical"
        f["weight"] = nw
        f["severity"] = ns
        try:
            f["severity_zh"] = SEVERITY_ZH.get(ns, ns)
        except Exception:
            pass
    return fs


# ================================================================
# 工具函数
# ================================================================

@lru_cache(maxsize=16384)
def norm(p: str) -> str:
    return (p or "").replace("/", "\\").lower()


# ================================================================
# 进程名归一化 / 同形字识别（2026-12-08，红队 M-01）
# ----------------------------------------------------------------
# P001 原来用 `lname in SYSTEM_PROCESS_PARENTS` 精确匹配。实测：
#   scvhost.exe / svch0st.exe / svchоst.exe（Cyrillic о）/
#   svc<ZWSP>host.exe / ｓｖｃｈｏｓｔ.exe / "svchost .exe"
# 全部绕过 P001，只剩 P006（medium 42）。
#
# 修法：先做 Unicode NFKC + 去零宽/控制字符 + 常见同形字折叠，
# 再做精确匹配和编辑距离 1 的近似匹配。原始名字与归一化结果不一致时，
# 单独出一条 P001B（high 88），不再依赖"必须一字不差"。
# ================================================================

_CONFUSABLES = str.maketrans({
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h",
    "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x",
    "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h",
    "ӏ": "l", "ɡ": "g", "ѵ": "v", "ѡ": "w",
    # Greek
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w",
    # 常见数字/字母替代
    "0": "o", "1": "l", "5": "s",
})


@lru_cache(maxsize=4096)
def normalize_process_name(name: str) -> str:
    """把进程名折叠成"人眼看到的那个词"。

    NFKC 处理全角；去掉 Cf/Cc（零宽、双向控制、BOM）；同形字折叠；
    去掉点前的空格（"svchost .exe" → "svchost.exe"）。
    """
    s = unicodedata.normalize("NFKC", str(name or ""))
    s = "".join(ch for ch in s
                if unicodedata.category(ch) not in ("Cf", "Cc"))
    s = s.translate(_CONFUSABLES).lower()
    s = re.sub(r"\s+\.", ".", s).strip()
    return s


def _levenshtein(a: str, b: str) -> int:
    """Damerau-Levenshtein（含相邻换位）。

    标准 Levenshtein 把 `scvhost` → `svchost` 算成 2（换位 = 删+插），
    但人眼只看到一个字母错位；银狐的错拼也常是相邻换位。
    这里用 OSA 变体，把相邻换位记为 1 次编辑。
    """
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1,
                          d[i - 1][j - 1] + cost)
            if (i > 1 and j > 1 and a[i - 1] == b[j - 2]
                    and a[i - 2] == b[j - 1]):
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


_SYS_NAME_MAP: dict[str, str] | None = None


def _sys_name_map() -> dict[str, str]:
    """归一化后的系统进程名 → 原名。只算一次。"""
    global _SYS_NAME_MAP
    if _SYS_NAME_MAP is None:
        _SYS_NAME_MAP = {normalize_process_name(k): k
                         for k in iocs.SYSTEM_PROCESS_PARENTS}
    return _SYS_NAME_MAP


@lru_cache(maxsize=4096)
def _lookalike_cached(name: str) -> str:
    raw = str(name or "").strip().lower()
    folded = normalize_process_name(name)
    if not folded:
        return ""
    sys_map = _sys_name_map()
    if folded in sys_map:
        # 归一化后同名，但原始写法不同 → 同形/零宽/全角伪装
        return "" if raw == sys_map[folded].lower() else sys_map[folded]
    for sn, orig in sys_map.items():
        if abs(len(folded) - len(sn)) <= 1 and _levenshtein(folded, sn) == 1:
            return orig
    return ""


def system_name_lookalike(name: str) -> str:
    """如果 name 是某个系统进程名的同形/错拼版本，返回那个系统名；否则空串。

    精确同名（大小写不敏感）不算伪装 —— 那由 P001 按路径判断。
    每个进程每轮都要调一次（300+ 次/轮），进程名高度重复，故按名字缓存结果；
    系统名映射表也只建一次（原来每次调用都重建 + 逐条算编辑距离）。
    """
    try:
        return _lookalike_cached(name)
    except TypeError:          # 万一传入不可哈希对象
        return _lookalike_cached(str(name or ""))


def _parts(p: str) -> list[str]:
    return [x for x in norm(p).strip("\\").split("\\") if x]


def is_loopback_ip(ip: str) -> bool:
    """是否为回环地址。

    用途：把 127.0.0.0/8、::1 以及 IPv4-mapped 形式排除在"对外连接"之外。
    回环连接两端都在本机，不构成 C2 —— 不排除的话，任何未签名的本地工具
    （开发脚本、本地服务客户端）只要连一下 127.0.0.1 就会被判"未签名外联"。
    """
    x = (ip or "").strip().lower()
    if not x:
        return False
    if x.startswith("::ffff:"):
        x = x[7:]
    return x.startswith("127.") or x in ("::1", "0:0:0:0:0:0:0:1", "localhost")


@lru_cache(maxsize=8192)
def _in_dirs_cached(path: str, dirs: tuple) -> str | None:
    parts = _parts(path)
    for d in dirs:
        dp = _parts(d)
        if not dp:
            continue
        for i in range(len(parts) - len(dp) + 1):
            if parts[i:i + len(dp)] == dp:
                return d
    return None


def in_dirs(path: str, dirs) -> str | None:
    """返回命中的目录片段，未命中返回 None。

    按**路径段**匹配（段级包含），修复初版子串匹配的两个实测缺陷：
    1. 误报：`C:\\Program Files\\TempDir\\app.exe` 误命中 `\\Temp`；
    2. 漏报/绕过：攻击者在用户目录自建 `windows\\system32` 子目录
       （`C:\\Users\\Public\\windows\\system32\\svchost.exe`）被当作系统目录放行。
    结果按 (路径, 目录表) 缓存：每轮 900+ 次调用里绝大多数是同一批 exe 反复比对。
    """
    return _in_dirs_cached(path or "", dirs if isinstance(dirs, tuple) else tuple(dirs))


# 系统目录必须锚定到真实 %WINDIR%，不能用段级包含 ——
# 段级包含挡不住"用户目录下伪造 windows\system32 子目录"（对抗测试 A1 实测绕过）。
_WINDIR = norm(os.path.expandvars(r"%WINDIR%"))
SYSTEM_PROCESS_DIRS_REAL = [
    _WINDIR + r"\system32",
    _WINDIR + r"\syswow64",
    _WINDIR + r"\winsxs",
    _WINDIR + r"\servicing",
    _WINDIR + r"\systemapps",
]


def in_anchor_dirs(path: str, dirs: list[str]) -> bool:
    """前缀锚定：路径必须等于目录本身、或以「目录+反斜杠」开头。"""
    n = norm(path)
    return any(n == d or n.startswith(d + "\\") for d in dirs)


def in_real_system_dirs(exe: str, extra_roots: list[str] | None = None) -> bool:
    """判断可执行文件是否位于真实系统目录（防伪造子目录）。"""
    dirs = list(SYSTEM_PROCESS_DIRS_REAL)
    for r in (extra_roots or []):
        dirs.append(norm(os.path.expandvars(r)))
    return in_anchor_dirs(exe, dirs)


_VOWELS = set("aeiouAEIOU")
COMMON_NAMES = {
    "svchost", "explorer", "chrome", "msedge", "firefox", "winlogon", "lsass",
    "services", "csrss", "smss", "wininit", "dwm", "spoolsv", "taskhostw",
    "sihost", "runtimebroker", "ctfmon", "searchindexer", "system", "registry",
    "conhost", "dllhost", "fontdrvhost", "audiodg", "taskmgr", "regedit",
    "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32",
    "regsvr32", "werfault", "wuauclt", "trustedinstaller", "tiworker",
    "widgets", "startmenuexperiencehost", "shellexperiencehost",
    "textinputhost", "applicationframehost", "usoclient", "securityhealthsystray",
    "securityhealthservice", "msmpeng", "nissrv", "onedrive", "teams", "outlook",
    "excel", "winword", "powerpnt", "code", "devenv", "python", "pythonw",
    "node", "java", "git", "wechat", "qq", "dingtalk", "wemeetapp", "sogouinput",
    "yiyong", "notepad", "mspaint", "calculator", "photos", "music", "vlc",
}


def _wordlike(s: str) -> bool:
    """判断是否像一个真实英文单词（元音比例 + 辅音连续长度）。"""
    low = s.lower()
    v = sum(1 for c in low if c in _VOWELS)
    if not low:
        return False
    ratio = v / len(low)
    if ratio < 0.2 or ratio > 0.7:
        return False
    run = 0
    for c in low:
        if c.isalpha() and c not in _VOWELS:
            run += 1
            if run >= 4:
                return False
        else:
            run = 0
    return True


def looks_random(base: str) -> bool:
    """识别银狐式随机命名：5–12 位字母数字、缺乏音节结构。
    例：SXRh6d / VBV4HZ / bcCfOw / cgL18U72 / XsOewfN / O02PwqGh

    关键点：先用 _wordlike 排除"看起来像词"的字符串，否则品牌名会被大量误判 ——
    i4Tools（爱思助手）、AIDA64 都含数字且大小写混杂，初版实现把它们判成了随机名。
    另外本函数只是"加分项"，调用方必须叠加签名等上下文，不能单独定罪。
    """
    if not base or not (5 <= len(base) <= 12):
        return False
    if not re.fullmatch(r"[A-Za-z0-9]+", base):
        return False
    if base.lower() in COMMON_NAMES:
        return False
    if _wordlike(base):
        return False
    has_digit = any(c.isdigit() for c in base)
    has_upper = any(c.isupper() for c in base)
    has_lower = any(c.islower() for c in base)
    if has_upper and has_lower:
        return True
    # 全大写/全小写：仅当同时含数字且长度足够时才判为随机（VBV4HZ、S7UA99K 型）
    return has_digit and len(base) >= 6


def looks_random_dir(name: str) -> bool:
    """目录名是否为银狐式随机命名 —— 比 looks_random 更严的版本。

    ## 为什么需要这个更严的版本

    looks_random 的「大小写混杂即随机」判据，会把**驼峰式品牌名**整片误判。
    2026-10-05 在一台测试机（LAPTOP-B23G59QJ）上实测：

        looks_random("MySQL")     = True
        looks_random("WXWork")    = True
        looks_random("MasterPDF") = True

    于是四条**纯误报**同时出现：

        S002 服务 MySQL80          → C:\\Program Files\\MySQL\\...        （85 分）
        S002 服务 WXWorkUpgrader   → C:\\Program Files (x86)\\WXWork\\... （85 分）
        T004 任务 DocUpdate        → C:\\Program Files (x86)\\MasterPDF\\ （78 分）
        S002 服务 DocService       → C:\\Program Files (x86)\\MasterPDF\\ （85 分）

    根因不在"随机名判据"本身，而在**调用点缺少签名上下文**：
    S004 的写法是 `looks_random(base) and sig_k in UNTRUSTED_KINDS`，
    所以它不会误报；而 T004 / T006 / S002 是**目录级**判断，
    手上只有一个字符串，拿不到签名，只能靠判据自身兜住。

    ## 收紧方式（只用于"目录名"，不影响进程名 / DLL 名的 looks_random）

      · 含数字的随机名（SXRh6d / VBV4HZ / cgL18U72 / O02PwqGh / Pl6VgrWG）
        → 沿用原判据，全部照报；
      · 不含数字的 → 统计**大小写切换次数**，≥3 次才算随机。

    依据：驼峰品牌名的大小写只在"词首"切换（My|SQL、Master|PDF、WX|Work、
    One|Drive），切换次数 ≤2；而随机名的大小写是散乱交替的
    （bcCfOw → b-c-C-f-O-w 切换 4 次；XsOewfN → X-s-O-e-w-f-N 切换 4 次）。

    ⚠️ 两个踩过的坑（不要"优化"回去）：
      1. 不能要求"含元音" —— MySQL 里根本没有 a/e/i/o/u（y 不算），
         用元音判据会把 MySQL 判成随机名。
      2. 不能用 `re.findall(r"[A-Z][a-z]*|[a-z]+")` 切分再看"是否出现单字母片段"
         —— `[a-z]*` 是贪婪的，`bcCfOw` 会被切成 ['bc','Cf','Ow']，
         单字母特征被吃掉，同样失效。

    实测：对 MySQL / WXWork / MasterPDF / Google / NVIDIA / OneDrive 全部
    返回 False；对 bcCfOw / XsOewfN 返回 True。
    """
    if not looks_random(name):
        return False
    if any(c.isdigit() for c in name):
        return True
    switches = sum(1 for a, b in zip(name, name[1:])
                   if a.isalpha() and b.isalpha() and a.isupper() != b.isupper())
    return switches >= 3


def sig_kind(proc: dict) -> str:
    s = proc.get("signature")
    if not s:
        return "unknown"
    return s.get("kind", "unknown")


# 签名状态"明确不可信"。注意：校验中（None）或校验失败（unknown）都不计入 ——
# 不能因为"没查到签名"就给进程定罪，否则首轮扫描会满屏红点。
UNTRUSTED_KINDS = ("unsigned", "forged", "untrusted")

_LEGIT_TASK_TOKEN_SET = set(iocs.LEGIT_TASK_TOKENS)

# T006 用：能"执行脚本"的解释器 / 宿主进程
_SCRIPT_HOSTS = {
    "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "cmd", "cmd.exe", "wscript", "wscript.exe", "cscript", "cscript.exe",
    "mshta", "mshta.exe", "rundll32", "rundll32.exe",
    "regsvr32", "regsvr32.exe", "bitsadmin", "bitsadmin.exe",
    "certutil", "certutil.exe", "msiexec", "msiexec.exe",
    "wmic", "wmic.exe",
}
# T006 用：隐藏窗口 / 无交互 / 编码执行的标志
# 注意：**不要把 `-command` 当成隐藏标志** —— 合法计划任务大量使用它
# （实测：Intel 的 USER_ESRV_SVC_QUEENCREEK 就用 -Command，把 -command 计入
#  隐藏标志会让这条规则几乎命中所有跑 PowerShell 的任务）。
_HIDDEN_FLAGS = (
    "-windowstyle hidden", "-w hidden", "start-process -windowstyle hidden",
    "/hidden", "-nop", "-noprofile", "-noninteractive",
    "-encodedcommand", "-encoded", "-enc ", "-enc:", "-ec ", "-en ", "-e ",
    "start /min", "/c start",
)
# T006 用：从动作参数里抠出被执行的脚本/程序路径
def _task_writable_hit(p: str) -> str:
    """T006 用：判断脚本路径/工作目录是否落在用户可写位置。

    比 nonstandard_target 更宽 —— 后者为了压误报，对 AppData/ProgramData 下的
    路径只认"随机命名的文件或一级子目录"（因为 Defender 就装在 ProgramData 下）。
    但对**计划任务的动作**来说，从 AppData/ProgramData 执行脚本本身就是异常：
    正常软件不会这么干。所以这里在 nonstandard_target 之外再补一层目录级判定。
    """
    if not p:
        return ""
    # 先按「目录语义」排除系统只读目录：Program Files 下默认只有管理员/SYSTEM
    # 可写，子目录叫什么名字都一样 —— 普通用户放不进文件，
    # "脚本可被替换"这个前提就不成立。
    #
    # 注意：不能改用 nonstandard_target 的"子目录名是否随机"来判断 ——
    # looks_random 会把合法的驼峰命名（MyWatchdog / SysMon / Python313）
    # 判成随机名，从而把正常软件的 Program Files 目录误判为"用户可写"（实测踩过）。
    if in_dirs(p, [r"\Program Files", r"\Program Files (x86)", r"\Windows\System32",
                   r"\Windows\SysWOW64"]):
        return ""
    r = nonstandard_target(p)
    if r:
        return r
    return in_dirs(p, iocs.WRITABLE_DIRS) or ""


_REF_PATH_RE = re.compile(r'([A-Za-z]:\\[^"\']+?\.(?:ps1|bat|cmd|vbs|js|py|exe|dll))', re.I)


def is_untrusted(proc: dict) -> bool:
    return sig_kind(proc) in UNTRUSTED_KINDS


def sig_cn(proc: dict) -> str:
    s = proc.get("signature") or {}
    return s.get("cn", "") or ""


def sig_label(proc: dict) -> str:
    s = proc.get("signature")
    if not s:
        return "未校验"
    return f"{s.get('status_zh','')}{(' · ' + s['cn']) if s.get('cn') else ''}"


_USER_DATA_ENV_ROOTS = (r"%ProgramData%", r"%APPDATA%", r"%LOCALAPPDATA%")


def _in_user_data_root(path: str) -> str:
    """路径是否位于 ProgramData / AppData 根目录下（精确锚定环境变量根）。"""
    if not path:
        return ""
    p = os.path.expandvars(path)
    candidates = []
    for env in _USER_DATA_ENV_ROOTS:
        root = os.path.expandvars(env)
        if root and root != env:
            candidates.append((env, norm(root).rstrip("\\")))
    for env, nr in candidates:
        if in_anchor_dirs(p, [nr]):
            return env
    return ""


_SYSTEM_NAME_STEMS = {os.path.splitext(k)[0].lower(): k
                      for k in iocs.SYSTEM_PROCESS_PARENTS}

# P026：系统 LOLBin / 脚本宿主引用用户可写目录里的脚本或 DLL
_SCRIPT_REF_RE = re.compile(
    r'"([A-Za-z]:\\[^"]+?\.(?:dll|ocx|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|scr|com))"'
    r"|'([A-Za-z]:\\[^']+?\.(?:dll|ocx|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|scr|com))'"
    r"|((?:[A-Za-z]:\\|%[A-Za-z0-9_()]+%\\)[^\s\"']+?\.(?:dll|ocx|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|scr|com))",
    re.I,
)
_LOL_DLL_HOSTS = {"rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32"}
_LOL_HTA_HOSTS = {"mshta.exe", "mshta"}
_LOL_SCRIPT_HOSTS = {"wscript.exe", "wscript", "cscript.exe", "cscript"}
_PS_HOSTS_P026 = {"powershell.exe", "powershell", "pwsh.exe", "pwsh"}


def nonstandard_target(exe: str) -> str:
    """判断计划任务/服务的执行目标是否为"非常规位置"。命中返回原因描述，否则返回空串。

    三级判定（这是把误报从 45 条压到个位数的关键）：
      1. 强信号目录：Users\\Public、Windows\\Temp、Downloads、Recycle.Bin 等
         —— 正常软件几乎不会从这里运行，命中即可疑。
      2. ProgramData / AppData：**不能只看目录本身**。Windows Defender 自身就装在
         C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\<版本>\\ 下，
         按目录一刀切会把 Defender 判成木马。这里改为只认"随机命名的文件名或一级子目录"。
      3. Program Files：只认一级随机命名子目录（银狐 G01 的安装方式），
         因此 Microsoft\\Edge、Google\\ 这类合法目录不会误判。
    """
    if not exe:
        return ""
    exe = os.path.expandvars(exe)
    # 服务/驱动路径可能写作 \SystemRoot\...，统一展开成真实 Windows 目录
    if exe.lower().startswith("\\systemroot\\"):
        exe = os.path.expandvars(r"%WINDIR%") + exe[len("\\SystemRoot"):]

    hit = in_dirs(exe, iocs.WRITABLE_DIRS_STRONG)
    if hit:
        return hit

    for root in (r"\ProgramData", r"\AppData\Roaming", r"\AppData\Local"):
        m = re.search(re.escape(root) + r"\\(.+)$", exe, re.I)
        if not m:
            continue
        rel = m.group(1)
        first = rel.split("\\")[0]
        if looks_random_dir(os.path.splitext(first)[0]) or looks_random_dir(os.path.splitext(rel)[0]):
            return f"{root}\\{rel}（随机命名）"

    for root in iocs.RANDOM_INSTALL_ROOTS:
        m = _root_child_match(exe, root)
        if m and looks_random_dir(m.group(1)):
            return f"{root}\\{m.group(1)}\\（随机命名目录）"
    return ""


def is_broad_exclusion(p: str) -> bool:
    """判断 Defender 排除项是否为"整个大目录"被排除。

    必须用**精确相等**判定。初版用 startswith 匹配，结果把
    C:\\Users\\<用户名>\\AppData\\Local\\JetBrains\\PyCharm2026.1 这种
    正常的开发工具排除项也算成了"整个 C:\\Users 被排除" —— 严重误报。
    银狐的信号是排除 C:\\Users 本身，不是它的子目录。

    红队补充（2026-12-16）：直接排除 **整个用户配置文件根目录**
    `C:\\Users\\<用户名>`（以及整个盘符 `C:\\`）同样等于把用户目录全部放行，
    旧名单只有 `C:\\Users` 精确串，改写成带用户名的路径就绕过了 R001；
    这里补上这两类精确形状，仍不碰 AppData 等子目录。
    """
    n = norm(os.path.expandvars(p or "")).rstrip("\\")
    if any(n == norm(b).rstrip("\\") for b in iocs.BROAD_DEFENDER_EXCLUSIONS):
        return True
    if re.match(r"^[a-z]:\\users\\[^\\]+$", n):
        return True
    if re.match(r"^[a-z]:$", n):
        return True
    return False


def path_sig_kind(path: str, sig_cache: dict | None) -> str:
    """查询某个文件路径的签名判定结果（供服务/驱动等制品规则使用）。"""
    if not path or not sig_cache:
        return "unknown"
    key = os.path.expandvars(path).lower()
    s = sig_cache.get(key)
    return (s or {}).get("kind", "unknown")


_BINPATH_RE = re.compile(
    r'^\s*"?([^"]+\.(?:exe|dll|sys|bat|cmd|ps1|jpg|png|dat|db|vbs|com))"?', re.I)

# 银狐主机侧路径 IOC（进程路径 P021 与注册表启动项 R004B 共用）
_PATH_IOC_PATTERNS = [
    (r"\\windows\\temp\\ranchserv\.jpg", "C:\\Windows\\Temp\\ranchserv.jpg（火绒样本驱动落地路径）"),
    (r"\\program files\\common files\\scvhost\.exe", "C:\\Program Files\\Common Files\\scvhost.exe（火绒样本持久化路径）"),
    (r"\\programdata\\microsoft\\edgeupdate\\log\\", "C:\\ProgramData\\Microsoft\\EdgeUpdate\\Log\\（火绒样本 kill.bat 路径）"),
    (r"\\adobe\\h\d{10,}\.ini", "%APPDATA%\\Adobe\\h<长数字>.ini（CNCERT G01 主机特征）"),
    (r"\\users\\public\\venwin\.lock", "C:\\Users\\Public\\venwin.lock（CNCERT G01 主机特征）"),
    (r"\\lnte\\lnte\\scuttled\.dll", "C:\\Program Files (x86)\\lnte\\lnte\\scuttled.dll（CNCERT G01 主机特征）"),
]
# 预编译：规则里每轮对全部进程反复 re.search(字符串) 会走模块级缓存查找，直接编译好更快
_PATH_IOC_RES = [(re.compile(p), desc) for p, desc in _PATH_IOC_PATTERNS]


def bin_from_binpath(binpath: str) -> str:
    """从服务 ImagePath 中提取可执行文件路径（去掉引号与启动参数）。"""
    if not binpath:
        return ""
    m = _BINPATH_RE.match(binpath.strip())
    if m:
        return os.path.expandvars(m.group(1))
    # 无扩展名的兜底：取第一个空白前的片段
    first = binpath.strip().strip('"').split(" ")[0]
    return os.path.expandvars(first) if first else ""


# ================================================================
# P 系列 —— 进程行为
# ================================================================

def is_own_aux_process(proc: dict, ctx: dict) -> bool:
    """判断是否为本工具**自己拉起的辅助进程**（签名校验用的 PowerShell 等）。

    为什么需要这个：本工具的签名校验要调用 PowerShell `-EncodedCommand`，
    这天然命中 P010B（Base64 执行）+ P011（绕过执行策略）。不排除的话，
    工具会把自己的校验进程报成"高危"（实测发生过，告警时间线里凭空多一条）。

    严格判据（2026-12-16 红队修复后）：
      ① `(pid, create_time)` 在"本工具拉起的子进程"登记表里 —— 精确且**不可伪造**；
      ② 命令行精确包含安装目录下的 native_host.ps1（本工具自己的窗口宿主）。
      不再使用任何父进程 / 祖先链判据（父链可被 STARTUPINFOEX 伪造）。

    ⚠️ 为什么只靠自己拉起的登记：实测有两种情况让 ppid ≠ 本进程 ——
      · venv 的 `pythonw.exe` 是启动器，会再派生一个真解释器（`os.getpid()` 是后者）；
      · 经 `%LOCALAPPDATA%\\Microsoft\\WindowsApps\\pwsh.exe` 这个 MSIX「应用执行别名」
        启动时，激活可能经过 broker，子进程的父进程不是我们。
    两者都会让旧版"父进程 == 自己"的判据静默失效。

    ⚠️ 判据绝不能放宽成"命令行里含本工具 preamble 就放过" ——
    那是一条**免杀通道**：攻击者读一遍源码就能把自己的 PowerShell 前缀成同样的
    preamble，从此对本工具隐身。父进程链可以伪造，PID + 创建时间不能。
    """
    # ⚠️ 红队测试（2026-12-16）发现旧实现有一条严重免杀通道：
    #    旧代码把「直接父进程 == 本进程」和「祖先链上有本进程」也当判据；
    #    同权限攻击者用 STARTUPINFOEX 伪造 PPID 为监视器 PID 后，
    #    rules_process 第一行就 return []，所有规则失效。
    #    根因：父进程链可以伪造。现在只认：
    #      ① (pid, create_time) 精确命中本工具登记的 own_children；
    #      ② 命令行里精确包含安装目录下的 native_host.ps1。
    #    真实 PowerShell 校验子进程直接以真实路径启动，Popen PID = pwsh PID，
    #    已被 winapi.run_ps 登记进 own_children。
    own = ctx.get("own_children") or {}
    pid = proc.get("pid")
    if pid in own:
        ct = proc.get("create_time") or 0
        oct_ = own.get(pid) or 0
        # 比对创建时间：PID 会被系统回收再分配，只比 PID 会误伤复用该号的新进程
        if not ct or not oct_ or abs(ct - oct_) < 1.5:
            return True
        # 同一 PID 但创建时间不同：说明是复用后的新进程，不能排除
        return False

    # 本工具自己的原生窗口宿主：launcher 拉起后父进程已退出，父链判据失效；
    # 命令行里是安装目录下的 native_host.ps1（纯窗口脚本，不是攻击面）。
    try:
        import paths
        host = os.path.normcase(os.path.join(paths.PROGRAM_DIR, "native_host.ps1"))
        cmd = os.path.normcase(proc.get("cmdline_str") or "")
        if "native_host.ps1" in cmd and host in cmd:
            return True
    except Exception:
        pass
    return False


_ROOT_CHILD_CACHE: dict[str, re.Pattern] = {}


def _root_child_match(exe: str, root: str):
    """exe 是否位于 root 的直接子项下，返回匹配（root 的正则只编译一次）。"""
    rx = _ROOT_CHILD_CACHE.get(root)
    if rx is None:
        rx = re.compile(re.escape(root) + r"\\([^\\]+)", re.I)
        _ROOT_CHILD_CACHE[root] = rx
    return rx.search(exe)


_CMD_RULE_DEFS = [
    # 红队补充：Set-MpPreference 同样能写排除项/关闭保护；-DisableIOAVProtection 等
    # 不做排除也能关掉 Defender 的关键防护；旧正则只认 Add-MpPreference 的少数参数。
    (r"(?:add|set)-mp(?:preference|pref).*"
     r"(-exclusion(?:path|process|extension)"
     r"|-disable(?:realtimemonitoring|ioavprotection|scriptscanning|behaviormonitoring"
     r"|blockatfirstseen|archivescanning)"
     r"|-mapsreporting\s+(?:disabled|0))",
     "P009", "命令行写入 Windows Defender 排除项/关闭防护", "critical", 88,
     "CNCERT 报告明确将该行为列为银狐标志性动作：把 C:\\Users、C:\\ProgramData、"
     "C:\\Windows\\System32 等大范围目录加入 Defender 排除项，或直接关闭实时/IOAV 防护。"),
    # ⚠️ 取数型 cmdlet（Invoke-RestMethod / Invoke-WebRequest 及其缩写 irm/iwr）
    #    一律排除；.NET 解码类型名要求后跟 `(`，即真的是在被调用。
    #    iex/icm 允许出现在命令行末尾（"iwr ... | iex" 是最常见的下载执行写法）。
    (r"invoke-expression|downloadstring|downloaddata|frombase64string\s*\("
     r"|convert-frombase64string|\b(?:iex|icm)(?:[(\s'\";]|$)",
     "P010", "命令行内存加载 / 下载执行", "high", 82,
     "典型无文件攻击：从网络或 Base64 取载荷直接在内存执行。"
     "（注意：Invoke-RestMethod / Invoke-WebRequest 只是 HTTP 取数，"
     "不执行取回的字节，故明确不计入本条。）"),
    # 红队补充：PowerShell 接受 -EncodedCommand 的缩写 -enc/-ec/-en/-encoded，
    # 也接受 -e（已在 PowerShell 5.1 实测 Write-Output 编码命令可执行）；
    # 旧正则只认 -EncodedCommand/-enc。-e 仅在 powershell/pwsh 上下文中匹配，避免误伤 curl -e。
    (r"-(?:encodedcommand|encoded|enc|ec|en)\b(?::|\s+)[\"']?[a-z0-9+/=]{32,}"
     r"|(?:powershell|pwsh)(?:\.exe)?\b[^|;&\n]*?-e\b(?::|\s+)[\"']?[a-z0-9+/=]{32,}",
     "P010B", "命令行使用 Base64 编码执行", "low", 26,
     "银狐会用 -EncodedCommand 隐藏真实命令，但**这一手法在正规运维中同样常见**"
     "（SCCM / Intune / 各类安装程序、以及本工具自身的签名校验都使用它）。"
     "因此单独出现只给轻微权重，需与其他特征叠加才升级。"
     "（已覆盖 -EncodedCommand / -enc / -ec / -en / -e / -encoded 等写法。）"),
    (r"(?=.*-(?:executionpolicy|ep)\s+[\"']?bypass)(?=.*(-windowstyle\s+[\"']?hidden"
     r"|-w\s+[\"']?hidden|-(?:encodedcommand|encoded|enc|ec|en|e)\b|-nop\b|-noprofile|\.ps1))"
     r"|set-executionpolicy\s+[\"']?(unrestricted|bypass)",
     "P011", "命令行静默绕过 PowerShell 策略", "info", 0,
     "火绒报告中的银狐命令：`powershell -ExecutionPolicy Bypass -File \\updated.ps1`、"
     "`Set-ExecutionPolicy Unrestricted -Scope CurrentUser`。"
     "注意：单独出现 -ExecutionPolicy Bypass 在正规安装程序中也常见，"
     "因此本条只作提示、不计分，需与其他特征叠加才升级。"),
    (r"register-scheduledtask.*(-xml|-action\s+new-scheduledtaskaction"
     r"|-runlevel\s+[\"']?highest|-user\s+[\"']?(?:system|nt authority\\system|s-1-5-18))"
     r"|schtasks.*/create.*(/ru\s+[\"']?(?:system|nt authority\\system|s-1-5-18)[\"']?"
     r"|/rl\s+[\"']?highest[\"']?)",
     "P012", "命令行注册 SYSTEM 级计划任务", "high", 80,
     "银狐使用 `Register-ScheduledTask -TaskPath $taskPath -Xml $xmlContent -Force` 建立持久化。"
     "已覆盖 /ru \"SYSTEM\"、/ru S-1-5-18、/rl \"HIGHEST\" 等引号/账号写法。"),
    # 红队补充：所有内置命令补 (?:\.exe)? —— 写成 vssadmin.exe / wevtutil.exe / net.exe
    # 旧正则全部漏检；另补 wmic shadowcopy delete、fsutil usn deletejournal。
    (r"(?:vssadmin|wbadmin)(?:\.exe)?\s+delete(?:\s+(?:shadows|backup|systemstatebackup|catalog))?"
     r"|wevtutil(?:\.exe)?\s+(?:cl|clear-log)|clear-eventlog"
     r"|netsh(?:\.exe)?\s+(?:advfirewall|firewall).*(?:add|set|delete)"
     r"|bcdedit(?:\.exe)?.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)"
     r"|icacls(?:\.exe)?.*(?:/grant\s+everyone|/deny)"
     r"|net(?:\.exe)?\s+user\s+\S+(?:\s+\S+)?\s+/add"
     r"|net(?:\.exe)?\s+localgroup\s+administrators\s+\S+\s+/add"
     r"|wmic(?:\.exe)?\s+shadowcopy\s+delete"
     r"|fsutil(?:\.exe)?\s+usn\s+deletejournal",
     "P013", "命令行破坏系统恢复/日志/防火墙/ACL/建账户", "high", 78,
     "破坏取证与恢复能力、篡改 ACL、创建账户提权的典型远控/勒索前置动作。"),
    # ⚠️ /pid 分支必须绑定"目标是安全软件"的前提，否则任何清理子进程的
    #    taskkill /pid N /f /t 都会被判 critical —— 那是纯噪音。
    (r"taskkill.*(/im\s+[\"']?(360|huorong|kxe|qqpcmgr|qqpctray|qqpcrtp|avp|msmpeng"
     r"|nissrv|windefend|defender|usysdiag|wsctrl|sysdiag|hipstray|hipsdaemon|ekrn|egui"
     r"|mcshield|mfeef|mfemms|savservice|avguard|ashserv|bdagent|vsserv)"
     r"|(/f\b|/t\b).*(360|huorong|kxe|qqpcmgr|qqpctray|qqpcrtp|avp|msmpeng|nissrv"
     r"|windefend|defender|usysdiag|wsctrl|sysdiag|hipstray|hipsdaemon|ekrn|egui"
     r"|mcshield|mfeef|mfemms|savservice|avguard|ashserv|bdagent|vsserv)"
     r"|(360|huorong|kxe|qqpcmgr|qqpctray|qqpcrtp|avp|msmpeng|nissrv|windefend|defender"
     r"|usysdiag|wsctrl|sysdiag|hipstray|hipsdaemon|ekrn|egui|mcshield|mfeef|mfemms"
     r"|savservice|avguard|ashserv|bdagent|vsserv).*(/f\b|/t\b))"
     r"|stop-process.*(-name|-processname)\s+[\"']?(360|huorong|kxe|qqpcmgr|qqpctray"
     r"|qqpcrtp|avp|msmpeng|nissrv|windefend|defender|usysdiag|wsctrl|sysdiag|hipstray"
     r"|hipsdaemon|ekrn|egui|mcshield|mfeef|mfemms|savservice|avguard|ashserv|bdagent|vsserv)"
     r"|sc(?:\.exe)?\s+(stop|delete|config)\s+(windefend|wscsvc|sense|mdcoresvc|mpssvc"
     r"|usysdiag|wsctrl|sysdiag|hipstray|hipsdaemon|ekrn|mcshield|mfeef|mfemms|savservice"
     r"|avguard|ashserv|bdagent|vsserv)",
     "P014", "命令行终止安全软件进程/服务", "critical", 92,
     "银狐内置 212 个安全软件映像名列表用于批量查杀，配合 BYOVD 驱动强杀。"
     "（已覆盖 taskkill / Stop-Process / sc stop 三种写法。）"
     "\n\n【本条为何不覆盖 `taskkill /pid <纯数字>`】按 PID 杀进程本身没有任何"
     "恶意语义 —— 任何程序收尾清理自己拉起的子进程都会这么做（实测本机 3 条"
     "此类命令全部来自正规桌面程序）。银狐的真实手法是按**映像名**批量查杀"
     "安全软件（`/im 360tray.exe` 等），因此本条只认能指认目标的写法。"),
    # 红队补充：reg.exe / RunOnce / PowerShell Set-ItemProperty 都能写启动项，
    # 旧正则只认 “reg add ...\Run”。
    (r"(?:reg(?:\.exe)?\s+add|(?:set|new)-itemproperty)(?:.*)[\\/]run(?:once)?\b",
     "P015", "命令行写入注册表启动项", "high", 72,
     "银狐使用 HKCU\\...\\CurrentVersion\\Run 建立用户级持久化。"
     "已覆盖 reg.exe、RunOnce、Set-ItemProperty/New-ItemProperty 写法。"),
]
_CMD_RULES = [(re.compile(p), rid, title, sev, w, advice)
               for (p, rid, title, sev, w, advice) in _CMD_RULE_DEFS]
# 必要字面量预筛（语义安全：正则能命中 ⇒ 字面量必在串里；只是省掉整串回溯）。
# P011 用了两个 (?=.*...) 前瞻，对 4KB 的 Base64 命令行每条都要全串扫两遍 ——
# 实测单条规则就吃掉 50.9ms/轮（占整个 rules_process 的 85%），而它的两个分支
# 分别必然包含 "bypass"（-ep/-executionpolicy bypass，以及 set-executionpolicy bypass）
# 或 "unrestricted"（set-executionpolicy unrestricted）。加上这层预筛后掉到噪声级。
_CMD_PREFILTER = {
    "P011": ("bypass", "unrestricted"),
}


def scan_cmdline_rules(cmd: str, category: str = "process") -> list[dict]:
    """对任意命令行字符串套用 P009–P015 规则（供启动项/任务动作等制品复用）。"""
    lc = (cmd or "").lower()
    out: list[dict] = []
    if not lc:
        return out
    for rx, rid, title, sev, w, advice in _CMD_RULES:
        must = _CMD_PREFILTER.get(rid)
        if must and not any(k in lc for k in must):
            continue
        if rx.search(lc):
            out.append(finding(rid, title, sev, w, category,
                               f"命令行：{cmd[:400]}", advice))
    return out


# ================================================================
# M 系列 —— 行为意图 / 动机检测（红队第二轮，2026-12-16）
# ----------------------------------------------------------------
# 思路：静态关键字很容易被换写法绕过（Set-MpPreference、-e、RunOnce、
# 域名拆分、编码执行……）。这一层不追求“某个词命中”，而是抽取行为维度：
#   执行宿主 / 隐藏或编码 / 网络下载 / 持久化 / 关闭防护 / 混淆 / 可写目录
# 再判断这些维度组合起来是否呈现出恶意意图；对 PowerShell -EncodedCommand
# 直接安全解码（不执行）后继续做同样的意图分析。
# ================================================================

_ENCODED_ARG_RE = re.compile(
    r"-(?:encodedcommand|encoded|enc|ec|en|e)\b(?::|\s+)[\"']?([A-Za-z0-9+/=]{16,})",
    re.I)
_INTENT_EXEC_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "cmd.exe", "cmd",
    "wscript.exe", "wscript", "cscript.exe", "cscript", "mshta.exe", "mshta",
    "rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32",
    "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
}
_INTENT_OFFICE_ARCHIVE_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
    "acrord32.exe", "acrobat.exe", "wps.exe", "et.exe", "wpp.exe",
    "winrar.exe", "7zfm.exe", "7z.exe", "bandizip.exe", "360zip.exe", "haozip.exe",
}
_INTENT_BROWSER_PARENTS = {
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe",
    "opera.exe", "360se.exe", "qqbrowser.exe",
}
_INTENT_CHAIN_CHILDREN = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "cmd.exe", "cmd",
    "wscript.exe", "wscript", "cscript.exe", "cscript", "mshta.exe", "mshta",
    "rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32",
    "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "schtasks.exe", "schtasks", "reg.exe", "reg", "sc.exe", "sc",
    "wevtutil.exe", "wevtutil", "vssadmin.exe", "vssadmin",
    "bcdedit.exe", "bcdedit", "wmic.exe", "wmic", "icacls.exe", "icacls",
}
_INTENT_DIMS_ZH = {
    "execution": "脚本执行", "exec_primitive": "代码执行原语",
    "conceal": "隐藏/编码执行", "download": "网络下载",
    "persistence": "持久化写入", "evasion": "关闭防护/破坏痕迹",
    "obfusc": "混淆载荷", "writable": "用户可写目录",
}
# 真正会“执行/生成代码”的原语（比仅出现 powershell 字样更严格；
# 用于避免把 `pwsh -Command "python -c ... http://... C:\Temp\..."` 这类
#  正常工具脚本误判为下载执行）。
_EXEC_PRIMITIVE_RE = re.compile(
    r"\b(?:iex|icm|invoke-expression|frombase64string|scriptblock\s*\]?\s*::\s*create"
    r"|start-process|cmd(?:\.exe)?\s+/c|powershell(?:\.exe)?\s+-(?:command|c)\b"
    r"|wscript|cscript|mshta)\b|&\s*[\(\'\"]",
    re.I)
# M 系列 writable 维度用：命令行里引用可写目录中的可执行体/脚本/载荷
_INTENT_ARTIFACT_RE = re.compile(
    r'"([A-Za-z]:\\[^"]+?\.(?:exe|dll|ocx|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|scr|com))"'
    r"|'([A-Za-z]:\\[^']+?\.(?:exe|dll|ocx|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|scr|com))'"
    r"|((?:[A-Za-z]:\\|%[A-Za-z0-9_()]+%\\)[^\s\"']+?\.(?:exe|dll|ocx|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|scr|com))",
    re.I,
)
# 注意：不把裸 `http://` 当成下载维度（脚本参数里带本地/配置 URL 很常见，
# 如 native_host.ps1 -Url http://127.0.0.1:8787/）；必须是真正的取数动作。
_DOWNLOAD_RE = re.compile(
    r"downloadstring|downloadfile|downloaddata|webclient|openread"
    r"|invoke-webrequest|\biwr\b|start-bitstransfer|urlcache"
    r"|bitsadmin(?:\.exe)?[^\n]*transfer|\bcurl(?:\.exe)?\b[^\n]*https?://|\bwget\b"
    r"|(?:certutil|lwp-download)|\binvoke-restmethod\b[^\n]*https?://",
    re.I)
_PERSIST_RE = re.compile(
    r"schtasks(?:\.exe)?[^\n|]*/create|register-scheduledtask|new-service"
    r"|sc(?:\.exe)?\s+create|reg(?:\.exe)?\s+add[^\n]*\\run(?:once)?\b"
    r"|(?:set|new)-itemproperty[^\n]*\\run(?:once)?\b"
    r"|copy[^\n]*\\start menu\\programs\\startup"
    r"|new-item[^\n]*\\start menu\\programs\\startup",
    re.I)
_EVASION_RE = re.compile(
    r"add-mppreference|set-mppreference|mp(?:preference|pref)[^\n]*"
    r"(?:exclusion|disable)|disable(?:realtime|ioav|scriptscanning|behaviormonitoring)"
    r"|vssadmin(?:\.exe)?[^\n]*delete|wevtutil(?:\.exe)?[^\n]*(?:cl|clear)"
    r"|clear-eventlog|bcdedit[^\n]*(?:recoveryenabled|bootstatuspolicy)"
    r"|taskkill[^\n]*(?:360|huorong|kxe|qqpcmgr|avp|msmpeng|windefend|defender|usysdiag|ekrn|wsctrl)"
    r"|sc(?:\.exe)?\s+(?:stop|delete|config)\s*(?:windefend|wscsvc|sense|mdcoresvc|mpssvc|usysdiag|wsctrl)"
    r"|icacls(?:\.exe)?[^\n]*(?:/grant\s+everyone|/deny)"
    r"|net(?:\.exe)?\s+user[^\n]*/add|net(?:\.exe)?\s+localgroup[^\n]*/add"
    r"|wmic(?:\.exe)?\s+shadowcopy\s+delete",
    re.I)
_OBFUSC_RE = re.compile(
    r"frombase64string|scriptblock\s*\]?\s*::\s*create|\[char\]|-bxor"
    r"|(?:`[a-z]){2,}|\^[a-z]{2,}",
    re.I)
_CONCEAL_RE = re.compile(
    r"-windowstyle\s+[\"']?hidden|-w\s+[\"']?hidden|\s/hidden\b"
    r"|-(?:executionpolicy|ep)\s+[\"']?(?:bypass|unrestricted)"
    r"|-(?:encodedcommand|encoded|enc|ec|en)\b"
    r"|(?:powershell|pwsh)(?:\.exe)?[^\n]*\s-e\b(?::|\s+)[a-z0-9+/=]{16,}"
    r"|start\s+/min",
    re.I)


def intent_dimensions(cmd: str, exe: str = "") -> dict:
    """从命令行/进程路径抽取行为维度（不执行任何内容）。"""
    text = cmd or ""
    low = text.lower()
    base = os.path.basename((exe or "").lower())
    dims: dict[str, bool] = {}
    if base in _INTENT_EXEC_HOSTS or any(
            k in low for k in ("powershell", "pwsh", "wscript", "cscript",
                               "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin")):
        dims["execution"] = True
    if _CONCEAL_RE.search(text):
        dims["conceal"] = True
    if _DOWNLOAD_RE.search(text):
        dims["download"] = True
    if _PERSIST_RE.search(text):
        dims["persistence"] = True
    if _EVASION_RE.search(text):
        dims["evasion"] = True
    if _OBFUSC_RE.search(text):
        dims["obfusc"] = True
    if _EXEC_PRIMITIVE_RE.search(text):
        dims["exec_primitive"] = True
    writable = bool(exe and in_dirs(exe, iocs.WRITABLE_DIRS_STRONG))
    if not writable:
        for mm in _INTENT_ARTIFACT_RE.finditer(text):
            pp = os.path.expandvars((mm.group(1) or mm.group(2) or mm.group(3) or "").strip().strip('"\''))
            if pp and in_dirs(pp, iocs.WRITABLE_DIRS_STRONG):
                writable = True
                break
    if writable:
        dims["writable"] = True
    return dims


def intent_combo_risk(dims: dict):
    """把行为维度组合成 (severity, weight, 描述)；不足以定性时返回 None。"""
    d = dims or {}
    if "conceal" in d and "download" in d:
        return ("high", 84, "隐藏执行 + 网络下载")
    if "conceal" in d and "persistence" in d:
        return ("high", 84, "隐藏执行 + 持久化写入")
    if "conceal" in d and "evasion" in d:
        return ("high", 84, "隐藏执行 + 关闭防护/破坏痕迹")
    if "conceal" in d and "obfusc" in d:
        return ("high", 80, "隐藏执行 + 混淆执行")
    if "download" in d and ("obfusc" in d or ("exec_primitive" in d and "writable" in d)):
        return ("high", 80, "网络下载 + " + ("混淆载荷" if "obfusc" in d else "可写目录 + 代码执行"))
    if "persistence" in d and ("writable" in d or "obfusc" in d or "evasion" in d):
        return ("high", 80, "持久化写入 + 异常条件")
    if "obfusc" in d and "execution" in d and ("download" in d or "persistence" in d or "evasion" in d):
        return ("high", 80, "混淆执行 + 危险动作")
    if "evasion" in d and ("exec_primitive" in d or "execution" in d) and ("obfusc" in d or "download" in d or "writable" in d):
        return ("high", 82, "关闭防护/破坏痕迹 + 异常执行")
    if "download" in d and "writable" in d:
        return ("medium", 52, "网络下载 + 写入用户可写目录")
    return None


def decode_powershell_encoded(cmd: str, exe: str = "") -> list[str]:
    """安全解码命令行里的 PowerShell -EncodedCommand 参数（仅解码，不执行）。

    红队补充：攻击者可把 powershell.exe 改名成 upd.exe 后再用 -enc，
    旧实现只在命令行出现 powershell/pwsh 字样时才解码 → 改名即绕过。
    现在：出现无歧义参数 -encodedcommand/-encoded/-enc/-ec/-en 时，
    即使进程被改名也尝试解码；只有 -e 缩写仍要求 powershell/pwsh 上下文，
    避免把 curl -e 等无关参数当编码命令。
    """
    if not cmd:
        return []
    low = cmd.lower()
    base = os.path.basename((exe or "").lower())
    if not (ps_ctx := bool("powershell" in low or "pwsh" in low or base in _INTENT_EXEC_HOSTS)) \
            and not re.search(r"-(?:encodedcommand|encoded|enc|ec|en|e)\b", low):
        return []
    out: list[str] = []
    for m in _ENCODED_ARG_RE.finditer(cmd):
        b64 = m.group(1).strip()
        try:
            raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
        except Exception:
            continue
        txt = ""
        for enc in ("utf-16-le", "utf-8", "mbcs"):
            try:
                cand = raw.decode(enc)
            except Exception:
                continue
            if "\x00" not in cand and len(cand.strip()) >= 3:
                txt = cand
                break
        if txt:
            out.append(txt[:16000])
    return out


def ancestor_names(proc: dict, ctx: dict) -> list[tuple[str, str]]:
    """返回 [(父进程名小写, exe), ...]（最多 4 层）；拿不到父进程对象时退回 parent_name。"""
    by_pid = ctx.get("by_pid") or {}
    cur = proc.get("ppid") or 0
    out: list[tuple[str, str]] = []
    seen = set()
    for _ in range(4):
        if not cur or cur in seen:
            break
        seen.add(cur)
        parent = by_pid.get(cur)
        if not parent:
            break
        pn = (parent.get("name") or "").lower()
        if not pn:
            break
        out.append((pn, parent.get("exe") or ""))
        cur = parent.get("ppid") or 0
    if not out and proc.get("parent_name"):
        out.append((str(proc.get("parent_name")).lower(), ""))
    return out


def rules_process(proc: dict, ctx: dict) -> list[dict]:
    fs: list[dict] = []

    # 排除本工具**自身**进程。
    # 2026-10-08 实测：监视器实际运行在
    #   %LOCALAPPDATA%\Programs\WorkBuddyAI\resources\vendor\python\pythonw.exe
    # （venv 的 base 解释器就是它），于是自己的进程被 P006 判成
    # "未签名程序运行于用户目录"（medium 34）。
    # 一个安全工具报告自己，是纯噪音，还会让用户怀疑整份检测结果的可信度。
    # is_own_aux_process 只覆盖"自己拉起的子进程"，覆盖不到自身，故这里单独判一次。
    # 注意：只是不打分，进程仍留在表格里（显示为"正常"），不是隐身。
    if ctx.get("self_pid") and proc.get("pid") == ctx["self_pid"]:
        return fs

    # 排除本工具自己拉起的辅助进程。
    # 签名校验会调用 PowerShell（-EncodedCommand），这些子进程的命令行天然带高危特征；
    # 若不排除，工具会把自己的校验进程判成"严重风险"（实测确实发生过）。
    if is_own_aux_process(proc, ctx):
        return fs

    name = (proc.get("name") or "")
    lname = name.lower()
    exe = proc.get("exe") or ""
    nex = norm(exe)
    base = os.path.splitext(name)[0]
    cmd = proc.get("cmdline_str") or ""
    lcmd = cmd.lower()
    conns = proc.get("connections") or []
    kind = sig_kind(proc)
    by_pid = ctx["by_pid"]

    # ---- P001 系统进程名伪装 -------------------------------------------
    # 红队补充：旧规则只认完整系统进程名（svchost.exe）。把样本改名为
    # svchost.scr / lsass.com 后，名字不在名单里 → P001/P001B 全不命中，
    # 只剩 P006（22 分/轻微）。这里补上「同名不同可执行扩展名」分支。
    p001_hit = False
    if lname in iocs.SYSTEM_PROCESS_PARENTS:
        extra = iocs.SYSTEM_PROCESS_EXTRA_DIRS.get(lname, [])
        if exe and not in_real_system_dirs(exe, extra):
            p001_hit = True
            fs.append(finding(
                "P001", f"伪装系统进程：{name}", "critical", 95, "process",
                f"进程名 {name} 是系统进程名，但可执行文件位于 {exe}，"
                f"不在 System32/SysWOW64/WinSxS 等系统目录",
                "银狐常用手法：把木马命名为 svchost.exe / winlogon.exe 等系统进程名。"
                "请核对该文件签名与来源，确认后立即终止并删除。"))
    elif exe:
        _stem = os.path.splitext(lname)[0]
        if _stem in _SYSTEM_NAME_STEMS and lname != _stem + ".exe":
            _canon = _SYSTEM_NAME_STEMS[_stem]
            _extra = iocs.SYSTEM_PROCESS_EXTRA_DIRS.get(_canon, [])
            if not in_real_system_dirs(exe, _extra):
                p001_hit = True
                fs.append(finding(
                    "P001", f"伪装系统进程（扩展名替换）：{name}", "critical", 95, "process",
                    f"进程名 {name} 使用系统进程 {_stem} 的名字但扩展名不是 .exe，"
                    f"且可执行文件位于 {exe}（系统目录之外）",
                    "银狐/远控常把样本改名为 svchost.scr、lsass.com 等——"
                    "名字看起来像系统进程，扩展名换一个来绕过按完整文件名的规则。"
                    "请核对该文件签名与来源，确认后立即终止并删除。"))

    # ---- P001B 同形/错拼伪装系统进程 ------------------------------------
    # 与 P001 分工：P001 看"名字精确、路径不对"；P001B 看"名字看起来对、
    # 但其实被同形字符/零宽字符/错拼改过"。两条都命中时只多一条证据，不冲突。
    _alias = system_name_lookalike(name)
    if _alias:
        fs.append(finding(
            "P001B", f"疑似伪装系统进程（同形/错拼）：{name}", "high", 88, "process",
            f"进程名 {name!r} 归一化后与系统进程 {_alias} 相同或仅差一个字符；"
            f"原始写法与系统进程名不一致（同形 Unicode / 零宽字符 / 错拼）。",
            "银狐会用同形字符、零宽字符或错拼绕过按进程名的检测。"
            "请核对该文件签名与来源，确认后立即终止并删除。"))

    # ---- P002 父进程异常（PPID 欺骗）-----------------------------------
    pname = (proc.get("parent_name") or "").lower()
    ppid = proc.get("ppid") or 0
    if lname in iocs.SYSTEM_PROCESS_PARENTS:
        allowed = iocs.SYSTEM_PROCESS_PARENTS[lname]
        if pname and pname != lname and pname not in allowed:
            parent = by_pid.get(ppid)
            pexe = (parent or {}).get("exe") or ""
            # 仅当父进程本身也非系统目录时才告警，抑制系统内部合法调用造成的误报
            if pexe and not in_real_system_dirs(pexe):
                fs.append(finding(
                    "P002", f"父进程异常（疑似 PPID 欺骗）：{name}", "high", 80, "process",
                    f"{name} 的父进程为 {pname}（{pexe}），而合法父进程应为 "
                    f"{'/'.join(sorted(allowed))}",
                    "银狐会伪造进程树把子进程挂到 services.exe 下以逃避检测。"
                    "请检查该父进程是否为恶意程序。"))

    # ---- P002B 系统父进程 + 非常规子进程（银狐 PPID 欺骗核心手法）-------
    # 对抗测试 A2 实测：初版只检查"系统名子进程的父进程是否异常"，
    # 对"随机名子进程挂在系统父进程名下"完全看不见 —— 而后者才是银狐的真实手法。
    # 排除 explorer.exe：用户启动的一切程序都是它的子进程，不能作为指控依据。
    if pname in iocs.SYSTEM_SPAWNERS and exe and not in_real_system_dirs(exe):
        if is_untrusted(proc):
            _strong = in_dirs(exe, iocs.WRITABLE_DIRS_STRONG)
            _data_root = _in_user_data_root(exe)
            if _strong or _data_root:
                # 强信号目录（Public/Temp/Downloads 等）→ high 82；
                # ProgramData/AppData 的非随机目录（如 \ProgramData\MyFolder）→ medium 50，
                # 覆盖红队实测的「普通名字目录 + 系统父进程」变体。
                _sev, _w = ("high", 82) if _strong else ("medium", 50)
                fs.append(finding(
                    "P002B", f"疑似 PPID 欺骗：{name} 挂在系统父进程 {pname} 下", _sev, _w, "process",
                    f"{name}（{exe}）的父进程为系统进程 {pname}，"
                    f"自身位于用户可写目录（{_strong or _data_root}）且未签名 —— "
                    f"符合银狐伪造进程树特征",
                    "银狐通过 STARTUPINFOEX 把子进程挂到 services.exe / wininit.exe 等"
                    "系统父进程名下以逃避检测。请核实该进程是否为你主动启动。"))

    # ---- P003 签名伪造（摘要校验失败）----------------------------------
    if kind == "forged":
        fs.append(finding(
            "P003", "数字签名伪造（摘要校验失败）", "critical", 96, "process",
            f"文件 {exe} 内嵌签名主体「{sig_cn(proc) or '未知'}」，但文件摘要与签名不符 —— "
            f"这是签名被篡改或伪造的确凿证据",
            "CNCERT 报告确认：银狐样本内嵌伪造的「Bytedance Pte. Ltd.」签名。"
            "合法软件绝不会出现摘要不符。请立即隔离该文件。"))

    # ---- P004 滥用已知签名主体 -----------------------------------------
    cn = sig_cn(proc)
    if cn:
        for abused in iocs.ABUSED_SIGNERS:
            if abused.lower() in cn.lower():
                fs.append(finding(
                    "P004", f"使用被滥用/伪造的签名主体：{abused}", "critical", 90, "process",
                    f"{exe} 的签名主体为「{cn}」",
                    "该签名主体在银狐样本中被反复滥用（白加黑的白文件或伪造签名）。"
                    "请核验文件来源。"))
                break

    # ---- P005 未签名进程外联 -------------------------------------------
    # 注意：仅在"明确判定为未签名"时告警。签名尚未校验（None）或校验失败（unknown）
    # 都不作为指控依据 —— 宁可漏报，不可凭"没查到"就给人定罪。
    # 排除回环：127.0.0.1 的连接两端都在本机，不是"对外"连接
    established = [c for c in conns
                   if c.get("status") == "ESTABLISHED" and c.get("rip")
                   and not is_loopback_ip(c.get("rip"))]
    if established and kind == "unsigned":
        fs.append(finding(
            "P005", "未签名程序持有对外连接", "low", 24, "network",
            f"{exe or name} 无有效数字签名，但持有 {len(established)} 条 ESTABLISHED 外联："
            + "，".join(f"{c['raddr']}" for c in established[:3]),
            "请核对该程序是否为正常业务软件。银狐远控组件通常无签名且长期保持外联。"))

    # ---- P006 位于用户可写目录 -----------------------------------------
    strong_dir = in_dirs(exe, iocs.WRITABLE_DIRS_STRONG)
    weak_dir = in_dirs(exe, iocs.WRITABLE_DIRS)
    if strong_dir:
        fs.append(finding(
            "P006", "程序运行于用户可写目录", "low", 22, "process",
            f"{exe} 位于 {strong_dir}",
            "银狐常把组件释放到 Users\\Public、Windows\\Temp、Downloads 等目录。"
            "正常软件极少从这些位置运行。"))
    elif weak_dir and is_untrusted(proc):
        fs.append(finding(
            "P006", "未签名程序运行于用户目录", "info", 0, "process",
            f"{exe} 位于 {weak_dir}，且数字签名不可信（{sig_label(proc)}）",
            "ProgramData / AppData 下的正常软件通常带有效签名。"))

    # ---- P007 随机命名 --------------------------------------------------
    if looks_random(base) and is_untrusted(proc):
        fs.append(finding(
            "P007", f"随机化程序名：{name}", "low", 26, "process",
            f"文件名 {name} 符合随机生成特征（大小写混杂、无实义），且未通过签名校验",
            "CNCERT 报告：银狐各阶段组件普遍采用 5–8 位随机命名。"))

    # ---- P008 可执行文件伪装扩展名 --------------------------------------
    ext = (proc.get("ext") or "").lower()
    if ext and ext not in (".exe", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".sys", ".dll"):
        fs.append(finding(
            "P008", f"可执行文件伪装扩展名：{name}", "high", 78, "process",
            f"正在运行的进程 {name} 的扩展名为 {ext}（{exe}）",
            "CNCERT / 火绒报告：银狐使用 .jpg/.png/.dat/.db 等迷惑性扩展名承载 PE 载荷。"))

    # ---- P009–P015 命令行规则 -------------------------------------------
    # 2026-10-04 对抗性测试后加固：
    #   · P010B 补上 `-EncodedCommand:xxx`（冒号形式）与 `-enc` 缩写 —— 原正则漏检；
    #   · P011 补上 `-ep bypass` 缩写；
    #   · P013/P014 合并原 iocs.SUSPICIOUS_CMDLINE_PATTERNS / SECURITY_VENDOR_TOKENS
    #     中的 bcdedit 破坏恢复、sc 停安全服务、Stop-Process 杀安全软件、
    #     icacls 改 ACL、net user 建账户等原为死代码的模式。
    #
    # 2026-10-08 第二轮误报修复 —— 这两条规则此前把**正规软件的对外联网动作**
    # 判成了"无文件攻击"，实测证据（同一台机器、同一批 critical 告警）：
    #
    #   P010 误报源：正则把 `invoke-webrequest` 与 `invoke-restmethod`（含缩写 `irm`）
    #   和 `invoke-expression` 归成了同一分支，但两者的语义**完全相反**：
    #     · `invoke-expression` / `iex` / `downloadstring` / `frombase64string`
    #       = 取回内容后**直接执行**（这才是内存加载，无文件攻击的本体）；
    #     · `invoke-restmethod` / `invoke-webrequest` = 取回内容**当数据用**，
    #       是 PowerShell 里最标准的 HTTP 客户端，绝不执行取回的字节。
    #   实测 5 条 critical(82) 全部是 `Invoke-RestMethod` —— 一个 AI 编程辅助工具
    #   用 pwsh 从 api.github.com 拉取仓库文件清单，命令行里同时出现了下载 URL
    #   与 `[System.Text.UTF8Encoding]` 这类**编解码类型名**，于是被"从网络或
    #   Base64 取载荷直接在内存执行"这条描述一网打尽（`encoding` 里的 `enc`
    #   还额外触发了 P010B）。
    #   修复要点：① 取数型 cmdlet 不进 P010；② 光有 .NET 类型名不算证据 ——
    #   `FromBase64String` / `UTF8Encoding` / `DeflateStream` 作为**类型名**在
    #   大量正常脚本里出现，只有真正的**解码调用**（后面跟着 `(`）才作数。
    #
    #   P014 误报源：原正则的 `/pid\s+\d+` 分支**没有任何前提**，于是
    #   `taskkill /pid 1234 /f /t` —— 任何程序收尾时清理自己拉起的子进程 ——
    #   都被判成 critical(92)「命令行终止安全软件进程」。实测 3 条命中分别来自
    #   WorkBuddyAI.exe 与另一个无父进程记录的工具调用，目标全是自己的子进程。
    #   修复要点：按 PID 杀进程**本身没有任何恶意语义**，唯一有意义的场景是
    #   "能指认出目标是安全软件"；指认不出来就不该定罪。
    # 只有命令行里出现 -enc 才去做 Base64 解码（避免给每个进程白付一次开销）
    own_ps = bool(cmd) and ("-enc" in lcmd) and looks_like_own_aux_ps(cmd)
    for rx, rid, title, sev, w, advice in _CMD_RULES:
        must = _CMD_PREFILTER.get(rid)
        if must and not any(k in lcmd for k in must):
            continue
        if rx.search(lcmd):
            adv = advice
            if own_ps and rid in ("P010B", "P011"):
                adv = advice + _OWN_PS_HINT
            fs.append(finding(rid, title, sev, w, "process",
                              f"命令行：{cmd[:400]}", adv))

    # ---- P026 LOLBin / 脚本宿主从用户可写目录加载脚本或 DLL ----------------
    # 红队实测：rundll32.exe C:\Users\Public\evil.dll,Start
    # / regsvr32 / mshta / wscript / powershell -File 指向 Public/Temp/Downloads
    # 里的文件时，旧规则全部 0 命中（宿主本身是签名的系统程序，进程路径在
    # System32，P006/P021 都不看命令行引用的载荷路径）。
    if cmd and lname in (_LOL_DLL_HOSTS | _LOL_HTA_HOSTS | _LOL_SCRIPT_HOSTS | _PS_HOSTS_P026):
        refs = []
        for m in _SCRIPT_REF_RE.finditer(cmd):
            rawp = m.group(1) or m.group(2) or m.group(3) or ""
            exp = os.path.expandvars(rawp.strip().strip('"\''))
            if not exp:
                continue
            if not in_dirs(exp, iocs.WRITABLE_DIRS_STRONG):
                continue
            refs.append(exp)
        mshta_remote = (lname in _LOL_HTA_HOSTS
                        and ("http://" in lcmd or "https://" in lcmd))
        if refs or mshta_remote:
            ext_set = {os.path.splitext(p)[1].lower() for p in refs}
            p026 = None
            if lname in _LOL_HTA_HOSTS and ((".hta" in ext_set) or mshta_remote):
                p026 = ("high", 84, "mshta 从用户可写目录或网络执行 HTA",
                        "mshta 执行用户目录里的 HTA 或远程 URL 是典型 LOLBin 无文件执行手法。")
            elif lname in _LOL_DLL_HOSTS and (ext_set & {".dll", ".ocx"}):
                p026 = ("high", 78, "系统程序从用户可写目录加载 DLL",
                        "rundll32 / regsvr32 不会无缘无故从用户可写目录加载 DLL；"
                        "攻击者常把 DLL 放在 Public/Temp/Downloads，再用系统白文件执行。"
                        "请核对该 DLL 来源与签名。")
            elif lname in _LOL_SCRIPT_HOSTS and (ext_set & {".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh"}):
                p026 = ("high", 74, "脚本宿主从用户可写目录执行脚本",
                        "wscript/cscript 执行 Public/Temp/Downloads 里的脚本；"
                        "正常软件通常把脚本放在 Program Files 下。")
            elif lname in _PS_HOSTS_P026 and (ext_set & {".ps1", ".psm1"}):
                # PowerShell -File 在 Temp 下跑脚本在正规安装器里也有（体面降为留意）
                p026 = ("medium", 46, "PowerShell 执行用户可写目录中的脚本",
                        "PowerShell 从 Public/Temp/Downloads 加载脚本；"
                        "正常安装器偶尔也会这样（故仅标留意），请核对脚本来源。")
            if p026:
                sev, w, title, adv = p026
                ev = (f"{name} 命令行引用用户可写目录中的载荷：\n" + "\n".join(refs[:4])
                      if refs else
                      f"{name} 命令行直接使用远程 URL：\n{cmd[:200]}")
                fs.append(finding(
                    "P026", f"{title}：{name}", sev, w, "process",
                    ev + (f"\n… 另有 {len(refs) - 4} 个" if len(refs) > 4 else "")
                    + f"\n命令行：{cmd[:300]}", adv))

    # ---- M001–M003 行为意图 / 动机检测 -----------------------------------
    _intent_dims = intent_dimensions(cmd, exe)
    decoded_scripts = decode_powershell_encoded(cmd, exe)
    if decoded_scripts:
        best = None
        best_excerpt = ""
        for dec in decoded_scripts:
            dec_fs = [f for f in scan_cmdline_rules(dec, "process")
                      if f.get("weight", 0) >= 40]
            for mm in _SCRIPT_REF_RE.finditer(dec):
                pp = os.path.expandvars((mm.group(1) or mm.group(2) or mm.group(3) or "").strip().strip('"\''))
                if pp and in_dirs(pp, iocs.WRITABLE_DIRS_STRONG):
                    dec_fs.append(finding("P026", "解码后的脚本引用用户可写目录载荷",
                                          "high", 78, "process", f"脚本引用：{pp}", ""))
                    break
            dec_dims = intent_dimensions(dec, "")
            for k in ("execution", "exec_primitive", "conceal"):
                if k in _intent_dims:
                    dec_dims.setdefault(k, True)
            dec_dims.setdefault("conceal", True)
            combo = intent_combo_risk(dec_dims)
            if dec_fs:
                top = max(dec_fs, key=lambda f: f.get("weight", 0))
                if top.get("weight", 0) >= 90:
                    cand = (96, "critical", top, combo)
                else:
                    cand = (86, "high", top, combo)
            elif combo:
                cand = (combo[1], combo[0], None, combo)
            else:
                cand = None
            if cand and (best is None or cand[0] > best[0]):
                best = cand
                best_excerpt = dec[:420]
        if best:
            w, sev, top, combo = best
            if top is not None:
                desc = f"解码后命中 {top['rule_id']}（{top['title']}）"
                if combo:
                    desc += f"；意图组合：{combo[2]}"
            else:
                desc = "解码后行为意图：" + combo[2]
            fs.append(finding(
                "M001", "编码命令解码后暴露高危意图", sev, w, "process",
                f"命令行：{cmd[:220]}\n{desc}\n解码摘录：{best_excerpt}",
                "PowerShell 用 Base64 隐藏真实命令；解码后出现下载执行/持久化/关闭防护等恶意行为。"
                "不要只按 -EncodedCommand 的表面低权重处理。"))

    combo2 = intent_combo_risk(_intent_dims)
    if combo2:
        sev, w, label = combo2
        present = "、".join(_INTENT_DIMS_ZH[k] for k in
                            ("execution", "exec_primitive", "conceal", "download",
                             "obfusc", "persistence", "evasion", "writable")
                            if k in _intent_dims)
        fs.append(finding(
            "M002", f"行为意图异常：{label}", sev, w, "process",
            f"命中行为维度：{present}\n命令行：{cmd[:360]}",
            "单条命令换个写法就能绕过固定关键字；这条按行为意图组合判定"
            "（如隐藏执行 + 下载/混淆/持久化/关闭防护），请核对进程来源与用途。"))

    _anc = ancestor_names(proc, ctx)
    if _anc:
        _p0 = _anc[0][0]
        _chain_txt = " → ".join([n for n, _ in reversed(_anc[:3])] + [lname])
        _risky_child = bool(set(_intent_dims) & {"conceal", "download", "obfusc",
                                                 "persistence", "evasion", "writable"})
        _child_cmd_risky = any((f.get("weight") or 0) >= 60 for f in fs)
        # 允许中间隔一层（WINWORD → cmd /c → powershell 也是常见链）；
        # 在最多 3 层祖先里找文档/压缩包/浏览器父进程。
        _parent_office = next((n for n, _ in _anc[:3]
                               if n in _INTENT_OFFICE_ARCHIVE_PARENTS), "")
        _parent_browser = next((n for n, _ in _anc[:3]
                                if n in _INTENT_BROWSER_PARENTS), "")
        if _parent_office and lname in _INTENT_CHAIN_CHILDREN:
            _high_child = lname in ("mshta.exe", "mshta", "wscript.exe", "wscript",
                                    "rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32",
                                    "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin")
            sev, w = ("critical", 90) if (_risky_child or _high_child) else ("high", 82)
            fs.append(finding(
                "M003", f"异常进程链：{_parent_office} → {lname}", sev, w, "process",
                f"进程链：{_chain_txt}\n子进程命令行：{cmd[:300]}",
                "文档/压缩包/邮件程序直接或间接拉起脚本宿主或系统 LOLBin 是钓鱼投递、宏病毒的常见手法；"
                "正常文档程序极少产生这类子进程。"))
        elif _parent_browser and lname in _INTENT_CHAIN_CHILDREN:
            _strong_child = lname in ("powershell.exe", "powershell", "pwsh.exe", "pwsh",
                                      "mshta.exe", "mshta", "wscript.exe", "wscript",
                                      "cscript.exe", "cscript", "rundll32.exe", "rundll32",
                                      "regsvr32.exe", "regsvr32", "certutil.exe", "certutil",
                                      "bitsadmin.exe", "bitsadmin")
            if _risky_child or _strong_child:
                sev, w = ("critical", 88) if _risky_child else ("high", 78)
                fs.append(finding(
                    "M003", f"异常进程链：浏览器 {_parent_browser} → {lname}", sev, w, "process",
                    f"进程链：{_chain_txt}\n子进程命令行：{cmd[:300]}",
                    "浏览器进程直接或经中间进程拉起脚本宿主/LOLBin 异常少见；"
                    "请检查是否由网页或下载文件触发。"))
            elif lname == "cmd.exe":
                fs.append(finding(
                    "M003", f"异常进程链：浏览器 {_parent_browser} → {lname}", "medium", 56, "process",
                    f"进程链：{_chain_txt}\n子进程命令行：{cmd[:300]}",
                    "浏览器直接启动 cmd.exe 较少见，请确认来源。"))
        elif _p0 in _INTENT_EXEC_HOSTS and lname in _INTENT_CHAIN_CHILDREN \
                and (_risky_child or _child_cmd_risky):
            fs.append(finding(
                "M003", f"异常进程链：{_p0} → {lname}", "high", 78, "process",
                f"进程链：{_chain_txt}\n子进程命令行：{cmd[:300]}",
                "脚本宿主/LOLBin 再拉起第二个解释器或系统工具，且子进程带危险行为特征；"
                "请核对整条链的来源。"))

    # ---- P016–P019 网络规则 ---------------------------------------------
    for c in conns:
        rip = c.get("rip") or ""
        rport = c.get("rport") or 0
        raddr = c.get("raddr") or ""
        if rip in iocs.MALICIOUS_IPS:
            fs.append(finding(
                "P016", f"连接已知银狐 C2：{raddr}", "critical", 100, "network",
                f"{name} (PID {proc['pid']}) → {raddr}",
                "该 IP 为 CNCERT / 火绒报告披露的银狐远控服务器。"
                "请立即断网、终止进程并全盘排查。"))
        # P017 加固：只对"明确未签名"的进程告警。
        # 初版对任何进程都告警 —— 8443/7000/9999 是大量合法业务与开发工具常用端口，
        # 已签名软件连这些端口会大面积误报。
        # 同样排除回环：本地服务之间用 8081/9999 这类端口通信是常见做法
        if (rport in iocs.SUSPICIOUS_PORTS and is_untrusted(proc)
                and not is_loopback_ip(rip)):
            fs.append(finding(
                "P017", f"未签名进程连接银狐常用非标端口：{raddr}", "high", 85, "network",
                f"{name} → {raddr}（端口 {rport} 属银狐常用 C2 端口段）",
                "银狐专用 C2 使用大端口直连（如 18300、7000、8001）。"
                "请核对该连接是否为业务所需。"))
        if rip in iocs.DOH_RESOLVERS and rport == 443:
            if is_untrusted(proc) and not _is_browser(lname):
                fs.append(finding(
                    "P019", "非常规进程直连公共 DNS（疑似 DoH 隐蔽信道）", "low", 20, "network",
                    f"{name} → {raddr}",
                    "银狐 DoH 变种使用 https://223.5.5.5/dns-query 与 https://8.8.8.8/dns-query "
                    "作为隐蔽 C2 通道。非浏览器程序不应直连公共 DNS。"))

    # ---- P018 命中银狐传播/C2 域名 ---------------------------------------
    # 加固说明：psutil 连接表只有 IP、没有域名，初版把域名匹配放在连接循环里，
    # 且只对"有连接的进程"检查 —— 实测两条都是死代码。现在改为独立检查命令行，
    # 无连接、无网络权限的进程只要命令行里带银狐域名也会被告警。
    if any(d in lcmd for d in iocs.MALICIOUS_DOMAINS):
        fs.append(finding(
            "P018", "命中银狐传播/C2 域名", "critical", 98, "network",
            f"进程 {name} 命令行中出现已知银狐域名：{cmd[:400]}",
            "该域名在 CNCERT 报告中列为银狐载荷托管或 C2 地址。"
            "如需域名级网络检测，请配合能记录 DNS 查询的工具。"))

    # ---- P020 进程名命中 IOC ---------------------------------------------
    for bad in iocs.MALICIOUS_FILENAMES:
        if lname == bad.lower():
            fs.append(finding(
                "P020", f"进程名命中银狐 IOC：{name}", "critical", 100, "process",
                f"{exe}",
                "该文件名在银狐公开报告中明确列出。请立即隔离。"))
            break

    # ---- P021 路径命中 IOC 目录特征 --------------------------------------
    # 银狐的目录特征：在系统目录下直接创建"随机名"子目录并常驻其中。
    # 必须用 looks_random 校验目录名，且必须取原始大小写路径（norm 会把路径转小写，
    # 导致 mixed_case 判定失效）。全小写的 Microsoft / Defender / EdgeWebView
    # 这类合法目录因此不会被误判 —— 这是初版实现踩过的坑。
    hit_desc = ""
    for rx, desc in _PATH_IOC_RES:
        if rx.search(nex):
            hit_desc = desc
            break
    if not hit_desc and exe:
        for root, label in (
            (r"\Users\Public", r"C:\Users\Public"),
            (r"\ProgramData", r"C:\ProgramData"),
            (r"\Program Files (x86)", r"C:\Program Files (x86)"),
            (r"\Program Files", r"C:\Program Files"),
        ):
            m = _root_child_match(exe, root)
            if m and looks_random(m.group(1)):
                hit_desc = (f"{label}\\{m.group(1)}\\ —— 随机命名目录，"
                            f"符合 CNCERT G01 载荷目录特征")
                break
    if hit_desc and is_untrusted(proc):
        fs.append(finding(
            "P021", "进程路径命中银狐 IOC 目录特征", "critical", 98, "process",
            f"{exe}\n匹配特征：{hit_desc}\n签名状态：{sig_label(proc)}",
            "该路径结构在银狐公开报告中作为主机侧 IOC 列出。"))

    # ---- P022 Program Files (x86) 下的随机目录 ---------------------------
    if exe:
        for root in iocs.RANDOM_INSTALL_ROOTS:
            m = _root_child_match(exe, root)
            if m and looks_random(m.group(1)) and is_untrusted(proc):
                fs.append(finding(
                    "P022", "运行于 Program Files 下的随机目录", "high", 70, "process",
                    f"{exe}\n子目录「{m.group(1)}」符合随机命名特征，"
                    f"签名状态：{sig_label(proc)}",
                    "CNCERT 报告：银狐把二级载荷安装到 C:\\Program Files (x86)\\<随机名>\\。"))
                break

    # ---- P024 从 Startup 启动目录运行 ------------------------------------
    if in_dirs(exe, [r"\Start Menu\Programs\Startup"]):
        fs.append(finding(
            "P024", "程序位于开机启动目录", "high", 75, "process",
            f"{exe}",
            "火绒报告：银狐会把自身复制到 Startup 目录建立持久化。"))

    # ---- P025 用户目录程序监听端口（后门监听）----------------------------
    listeners = [c for c in conns if c.get("status") == "LISTEN"]
    if listeners and is_untrusted(proc) and in_dirs(exe, iocs.WRITABLE_DIRS_STRONG):
        fs.append(finding(
            "P025", "非常规程序监听端口", "high", 72, "network",
            f"{name}（{exe}）正在监听：" + "，".join(c.get("laddr", "") for c in listeners[:3]),
            "远控组件常监听端口等待连接。请确认该端口用途。"))

    _sens = bool(ctx.get("sensitive"))
    apply_combo(fs, _sens)
    apply_sensitivity(fs, _sens)
    return fs


def _is_browser(lname: str) -> bool:
    return any(b in lname for b in
               ("chrome", "msedge", "firefox", "iexplore", "opera", "brave", "360se", "qqbrowser"))


# 本工具自己调用 PowerShell 时固定使用的开头（见 winapi._PS_PREAMBLE）。
_OWN_PS_MARK = "$ErrorActionPreference='SilentlyContinue';$ProgressPreference='SilentlyContinue'"


_ENC_CMD_RX = re.compile(r"-(?:encodedcommand|enc)\b[:\s]+([A-Za-z0-9+/=]{40,})", re.I)


def looks_like_own_aux_ps(cmd: str) -> bool:
    """命令行里的 Base64 载荷解出来，是不是**本工具自己**的 PowerShell 开头。

    ⚠️ 这个函数**只用来给证据补一句说明**，绝对不参与"是否告警"的判断。
    原因：如果拿它来免除告警，就成了一条**免杀通道** —— 攻击者读一遍源码，
    把自己的 PowerShell 前缀成同样的 preamble，从此对本工具隐身。
    （自身辅助进程的排除走的是 PID 登记表 + 祖先链 + Job 回收，见
      rules.is_own_aux_process；那套判据不可伪造。）

    用途：同一个工具跑两份副本、或在监视器运行期间跑 tools/ 下的验证脚本时，
    对方的校验进程会被本实例看到并告警。这一句说明能让人立刻明白
    "这不是恶意行为，是同类工具的兄弟进程"，而不是去查一个不存在的木马。
    """
    m = _ENC_CMD_RX.search(cmd)
    if not m:
        return False
    b64 = m.group(1)
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
        text = raw.decode("utf-16-le", "ignore")
    except Exception:
        return False
    return _OWN_PS_MARK in text


_OWN_PS_HINT = (
    "\n\n⚠ 该 Base64 解出的内容与本工具自己的 PowerShell 开头一致 —— "
    "极可能是**另一个本工具实例或 tools/ 下的验证脚本**拉起的校验进程，不是恶意行为。"
    "确认后可用「已知项」忽略。"
)


# ================================================================
# T 系列 —— 计划任务
# ================================================================

def rules_tasks(art: dict, sig_cache: dict | None = None) -> list[dict]:
    out = []
    for t in art.get("tasks", []):
        fs: list[dict] = []
        tname = t.get("name", "")
        tpath = t.get("path", "") or "\\"
        acts = t.get("actions", []) or []
        execs = [a.get("exec", "") for a in acts if a.get("exec")]
        exec_joined = " | ".join(execs)

        # T001 任务名字面命中 IOC
        for bad in iocs.MALICIOUS_TASK_NAMES:
            if bad.lower() in tname.lower():
                fs.append(finding(
                    "T001", "计划任务名命中银狐 IOC", "critical", 100, "task",
                    f"任务「{tname}」（路径 {tpath}）执行 {exec_joined}",
                    "该任务名在银狐公开报告中明确列出。"))
                break

        # T002 冒用系统更新任务名（必须同时满足"执行目标与该厂商无关"）
        # 初版只看"是否在官方目录列表里"，结果把 Google 的
        # C:\Program Files (x86)\Google\GoogleUpdater\...\updater.exe 误判为冒用。
        # 改为按厂商特征串匹配，兼容厂商子目录结构的变化。
        for pref, tokens in iocs.UPDATE_TASK_VENDOR_TOKENS.items():
            if not tname.lower().startswith(pref.lower()):
                continue
            joined = " ".join(norm(os.path.expandvars(e)) for e in execs)
            if not any(tok in joined for tok in tokens):
                fs.append(finding(
                    "T002", f"冒用系统更新任务名：{pref}", "critical", 92, "task",
                    f"任务「{tname}」以「{pref}」开头，但执行目标为 {exec_joined}，"
                    f"不含该厂商的官方路径特征（应包含 {' 或 '.join(tokens)}）",
                    "CNCERT 报告：银狐注册名为 "
                    "`MicrosoftEdgeUpdateTaskUA Task-S-1-5-18 ...` 的隐藏任务，"
                    "实际执行 C:\\Users\\Public、C:\\ProgramData 下的随机名程序。"))
            break

        # T003 隐藏 + 高频重复 + 目标在非常规目录
        intervals = [g.get("interval", "") for g in (t.get("triggers") or [])]
        short_interval = False
        for iv in intervals:
            m = re.match(r"^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$", iv or "")
            if m:
                mins = int(m.group(1) or 0) * 60 + int(m.group(2) or 0) + int(m.group(3) or 0) / 60
                if 0 < mins <= 30:
                    short_interval = True
        tgt_reason = ""
        for e in execs:
            tgt_reason = nonstandard_target(e)
            if tgt_reason:
                break
        if t.get("hidden") and short_interval and tgt_reason:
            fs.append(finding(
                "T003", "隐藏的高频计划任务指向非常规目录", "high", 88, "task",
                f"任务「{tname}」设为隐藏、重复间隔 ≤30 分钟、执行 {exec_joined}\n"
                f"目标非常规：{tgt_reason}",
                "CNCERT 排查建议：重点检查「每隔 1 至 30 分钟重复执行、设为隐藏且无限期运行」的任务。"))

        # T004 目标位于非常规目录
        hit = ""
        for e in execs:
            hit = nonstandard_target(e)
            if hit:
                break
        # ⚠️ 高权限任务交给 T006 报（它更精确），T004 不重复计分。
        #    实测：同一个任务被 T004(78) + T006(85) 各计一次，
        #    score = 85 + 0.35*78 = 112 → 截断成 100，把"中等置信度"
        #    顶成了"严重 100 分"。同一事实只应计一次分。
        _is_high_priv = t.get("runlevel", "").lower() in ("highest", "highestavailable")
        if (hit and not _is_high_priv
                and not any(f["rule_id"] in ("T001", "T002", "T003") for f in fs)):
            fs.append(finding(
                "T004", "计划任务执行目标位于非常规目录", "high", 78, "task",
                f"任务「{tname}」执行 {exec_joined}（命中 {hit}）",
                "正常软件的计划任务极少直接执行 Users\\Public / ProgramData "
                "或 Program Files 下随机命名目录中的程序。"))

        # T008 隐藏执行脚本 + 脚本或工作目录位于用户可写位置
        #
        # ⚠️ 这条规则补的是一个**实测确认的检测盲区**：
        # 此前的任务规则只看 exec 的路径（T004）与任务名（T001/T002/T005），
        # 完全不检查**动作本身**是否用了"隐藏窗口 + 解释器执行脚本"。
        # 实测：构造 Execute=powershell、
        # Arguments=-Command "Start-Process -WindowStyle Hidden task.bat"、
        # WorkingDirectory=C:\Users\Public\Downloads 的任务，全部规则 0 命中。
        # 而"注册一个隐藏执行脚本的计划任务"正是最经典的持久化手法。
        #
        # 误报控制（关键）：**仅当脚本路径或工作目录落在用户可写位置时才告警**。
        # 实测对照组：Intel 的 USER_ESRV_SVC_QUEENCREEK 任务同样是
        # powershell -Command "Start-Process -WindowStyle Hidden task.bat"，
        # 但工作目录在 C:\Program Files\Intel\... —— 因此不会误报。
        for a in acts:
            ex = os.path.basename((a.get("exec") or "").strip().lower())
            if ex not in _SCRIPT_HOSTS:
                continue
            args = a.get("args") or ""
            la = args.lower()
            if not any(h in la for h in _HIDDEN_FLAGS):
                continue

            ref = ""
            m_ref = _REF_PATH_RE.search(args)
            if m_ref:
                ref = m_ref.group(1)

            reasons = []
            if ref:
                r = _task_writable_hit(ref)
                if r:
                    reasons.append(f"脚本位于用户可写位置（命中 {r}）：{ref}")
            wd = a.get("wd") or ""
            if wd:
                r = _task_writable_hit(wd)
                if r:
                    reasons.append(f"工作目录位于用户可写位置（命中 {r}）：{wd}")
            if not ref and not wd:
                reasons.append("未给出脚本绝对路径与工作目录，实际执行内容无法确定")

            if reasons:
                fs.append(finding(
                    "T008", "计划任务以隐藏方式执行脚本，且目标位于用户可写位置",
                    "medium", 52, "task",
                    f"任务「{tname}」执行：{a.get('exec', '')} {args}\n" + "\n".join(reasons),
                    "「注册一个隐藏窗口执行脚本的计划任务」是最常见的持久化手法之一。"
                    "目标落在用户可写目录时，任意程序都能替换该脚本内容，"
                    "从而在每次登录时获得执行机会。"
                    "正常软件的计划任务通常把脚本放在 Program Files 下。"))

        # T005 长英文句子式任务名（AI 生成特征）
        # 误报控制是这条规则的命门：初版只判"长度>28 且词数>=4"，结果把
        # Windows Defender Scheduled Scan / .NET Framework NGEN v4.0.30319 /
        # Office ClickToRun Service Monitor 等 20+ 个合法任务全判成了木马。
        # 现在要求：① 不含数字、括号、点号等符号；② 不含任何厂商名或技术术语。
        #
        # 关键细节：术语必须**按词**匹配，不能按子串 —— 否则
        # "Our Empowering Procedure Standardization And" 里的 "Empowering"
        # 会命中术语 "power" 而被误放过（这是实测踩到的坑）。
        low = tname.lower()
        words_low = re.findall(r"[a-z]+", low)
        tokens = _LEGIT_TASK_TOKEN_SET
        if " " in tname.strip():
            has_legit = any(w in tokens for w in words_low)
        else:
            has_legit = any(tok in low for tok in tokens)
        # 兜底：\Microsoft\Windows\ 下的任务是系统自带的，不参与本规则判定
        # （银狐的同类任务名注册在任务根路径 \ 下，不受影响）
        system_task = "microsoft\\windows" in tpath.lower()
        if (not system_task and len(words_low) >= 3 and len(tname) > 24
                and not re.search(r"[0-9_.(){}\[\]\\/+\-]", tname)
                and not has_legit):
            fs.append(finding(
                "T005", "计划任务名为长英文语句（AI 批量生成特征）", "medium", 45, "task",
                f"任务「{tname}」执行 {exec_joined}\n"
                f"该名称由 {len(words_low)} 个通用英文词拼成，不含任何厂商名或技术术语",
                "CNCERT 报告中的恶意任务名形如 "
                "`Our Empowering Procedure Standardization And`、"
                "`Software Business Prioritization`、"
                "`Assessment Intelligent Data Objective Seamlessly`。"))

        # T006 SYSTEM/Highest 权限 + 非常规目录目标
        if t.get("runlevel", "").lower() in ("highest", "highestavailable") and tgt_reason:
            if not any(f["rule_id"] == "T003" for f in fs):
                fs.append(finding(
                    "T006", "高权限计划任务指向非常规目录", "high", 85, "task",
                    f"任务「{tname}」以 {t.get('runlevel')} 权限（用户 {t.get('userid','')}）"
                    f"执行 {exec_joined}\n目标非常规：{tgt_reason}",
                    "提权 + 非常规目录写入是持久化后门的典型组合。"))

        # T007 系统任务路径下的异常任务
        # 初版判据是"路径含 AppID 且任务名不含 microsoft"，把 EDP Policy Manager、
        # PolicyConverter、VerifiedPublisherCertStoreCheck 等合法 AppID 任务全判成恶意。
        # 改为要求"目标非常规"或"任务名随机"，合法 AppID 任务的目标都是 System32 组件。
        if "appid" in tpath.lower() and (tgt_reason or looks_random(tname)):
            fs.append(finding(
                "T007", "系统任务路径下存在异常任务", "high", 72, "task",
                f"任务路径 {tpath}，任务名「{tname}」，执行 {exec_joined}"
                + (f"\n目标非常规：{tgt_reason}" if tgt_reason else ""),
                "火绒报告：银狐把任务注册到 \\Microsoft\\Windows\\AppID\\ 以伪装成系统任务。"
                "合法 AppID 任务的目标都是 System32 下的系统组件。"))

        # T009：ProgramData / AppData 下非随机目录的未签名目标
        # 红队补充：nonstandard_target 对 ProgramData/AppData 只认随机目录（为压 Defender
        # 误报），攻击者把载荷放在 C:\ProgramData\MyFolder\updater.exe 这种普通名字目录，
        # T003/T004/T006 全部漏检。这里用签名兜底：只有目标“验签不可信”时才成立，
        # 本机 Defender（签名有效）因此零误伤。
        data_targets = []
        if sig_cache:
            for a in acts:
                ex = os.path.expandvars((a.get("exec") or "").strip())
                if not ex:
                    continue
                root = _in_user_data_root(ex)
                if root and path_sig_kind(ex, sig_cache) in UNTRUSTED_KINDS:
                    data_targets.append((ex, root))
        if data_targets:
            combo_high = bool(t.get("hidden")) or (short_interval and _is_high_priv)
            if combo_high or short_interval or _is_high_priv:
                sev, w = ("high", 76) if combo_high else ("medium", 58)
                why = []
                if t.get("hidden"):
                    why.append("隐藏")
                if short_interval:
                    why.append("高频(≤30分钟)")
                if _is_high_priv:
                    why.append("最高权限")
                fs.append(finding(
                    "T009", "计划任务从数据目录运行未签名程序", sev, w, "task",
                    f"任务「{tname}」执行：" + "；".join(f"{e}（{r}）" for e, r in data_targets[:3])
                    + f"\n特征：{' / '.join(why)}",
                    "ProgramData / AppData 是普通用户可写目录，未签名程序放在这里"
                    "属于异常持久化。合法软件通常会带有效签名。请核对任务来源与程序签名。"))

        # 计划任务动作里的高危命令行（隐藏/编码 PowerShell、破坏命令、LOLBin 等）
        try:
            _seen_cmd_rules = set()
            for a in acts:
                full_cmd = ((a.get("exec") or "") + " " + (a.get("args") or "")).strip()
                for cf in scan_cmdline_rules(full_cmd, "task"):
                    if cf.get("weight", 0) >= 40 and cf["rule_id"] not in _seen_cmd_rules:
                        fs.append(cf)
                        _seen_cmd_rules.add(cf["rule_id"])
        except Exception:
            pass

        if fs:
            score, level = score_findings(fs)
            out.append({
                "kind": "task", "id": f"{tpath}{tname}", "title": tname,
                "subtitle": exec_joined or "（无执行动作）",
                "score": score, "level": level, "findings": fs,
                "hidden": t.get("hidden"), "state": t.get("state"),
                "runlevel": t.get("runlevel"), "userid": t.get("userid"),
                "path": tpath, "execs": execs,
            })
    return out


# ================================================================
# S 系列 —— 系统服务
# ================================================================

def rules_services(art: dict, sig_cache: dict | None = None) -> list[dict]:
    out = []
    for s in art.get("services", []):
        fs: list[dict] = []
        name = s.get("name", "")
        binpath = s.get("binpath", "") or ""
        exe = bin_from_binpath(binpath)
        nb = norm(exe)
        sig_k = path_sig_kind(exe, sig_cache)

        for bad in iocs.MALICIOUS_FILENAMES:
            if bad.lower() in nb:
                fs.append(finding("S001", "服务二进制命中银狐 IOC", "critical", 100, "service",
                                  f"服务 {name} → {binpath}",
                                  "该文件名在银狐公开报告中列出。"))
                break

        hit = nonstandard_target(exe)
        if hit:
            fs.append(finding(
                "S002", "服务二进制位于非常规目录", "high", 85, "service",
                f"服务 {name}（{s.get('display','')}）→ {binpath}\n命中：{hit}",
                "合法服务极少从 Users\\Public、Temp 或随机命名目录加载。"
                "注意：Windows Defender 自身位于 C:\\ProgramData\\Microsoft\\Windows Defender\\，"
                "本工具已将其排除在误判之外。"))

        ext = os.path.splitext(exe)[1].lower()
        if ext in iocs.DISGUISED_EXTENSIONS:
            fs.append(finding(
                "S003", f"服务指向伪装扩展名文件（{ext}）", "high", 80, "service",
                f"服务 {name} → {binpath}",
                "银狐用 .jpg/.dat/.db 等扩展名伪装 PE 载荷。"))

        # S004 必须叠加"签名不可信"，否则 SGuardSvc64 / GameInputSvc / WmiApSrv
        # 这类驼峰式技术命名会被 looks_random 大面积误判。
        base = os.path.splitext(os.path.basename(exe))[0]
        if looks_random(base) and sig_k in UNTRUSTED_KINDS and not fs:
            fs.append(finding(
                "S004", "服务指向随机命名的未签名程序", "medium", 55, "service",
                f"服务 {name} → {binpath}\n文件名「{base}」符合随机命名特征，且签名不可信",
                "银狐组件普遍随机命名且无有效签名。"))

        # S005：ProgramData / AppData 普通名字目录里的未签名服务二进制
        # 红队补充：nonstandard_target 对 ProgramData 只认随机目录；把服务指向
        # C:\ProgramData\MyFolder\updater.exe 旧规则全漏，这里用“验签不可信”兜底。
        data_root = _in_user_data_root(exe)
        if data_root and sig_k in UNTRUSTED_KINDS and not fs:
            fs.append(finding(
                "S005", "服务从数据目录运行未签名程序", "high", 76, "service",
                f"服务 {name}（{s.get('display','')}）→ {binpath}\n"
                f"位于 {data_root}（普通用户可写），且签名不可信（{sig_k}）",
                "正常系统服务的二进制通常带有效签名并位于系统目录；"
                "ProgramData/AppData 下的未签名服务程序属于异常持久化，请核对该服务来源。"))

        if fs:
            score, level = score_findings(fs)
            out.append({"kind": "service", "id": name, "title": name,
                        "subtitle": binpath, "score": score, "level": level,
                        "findings": fs, "status": s.get("status"),
                        "start_type": s.get("start_type"), "display": s.get("display")})
    return out


# ================================================================
# D 系列 —— 内核驱动 / BYOVD
# ================================================================

def rules_drivers(art: dict) -> list[dict]:
    out = []
    for d in art.get("drivers", []):
        fs: list[dict] = []
        name = d.get("name", "")
        path = d.get("path", "") or ""
        fname = os.path.basename(path).lower()

        for vd in iocs.VULNERABLE_DRIVERS:
            if fname == vd.lower():
                fs.append(finding(
                    "D001", f"加载了已知易受攻击驱动：{vd}", "critical", 88, "driver",
                    f"驱动 {name}（{d.get('display','')}）→ {path}",
                    "银狐使用 BYOVD（自带易受攻击驱动）关闭安全软件。"
                    "viusctrivial.sys（Adlice TrueSight）已被火绒确认为银狐所用；"
                    "其余为业界已知的可被滥用驱动。若你未安装对应硬件工具，请立即卸载该驱动。"))
                break

        if fname in [os.path.basename(x).lower() for x in iocs.MALICIOUS_FILENAMES]:
            fs.append(finding("D002", "驱动文件名命中银狐 IOC", "critical", 100, "driver",
                              f"驱动 {name} → {path}", "该文件名在银狐报告中列出。"))

        hit = nonstandard_target(path)
        if hit:
            fs.append(finding("D003", "驱动文件位于非常规目录", "high", 80, "driver",
                              f"驱动 {name} → {path}（命中 {hit}）",
                              "合法驱动应位于 System32\\drivers 或 DriverStore。"))

        ext = os.path.splitext(fname)[1].lower()
        if ext in iocs.DISGUISED_EXTENSIONS:
            fs.append(finding(
                "D004", f"驱动文件伪装扩展名（{ext}）", "critical", 95, "driver",
                f"驱动 {name} → {path}",
                "火绒报告：银狐把 viusctrivial.sys 落地并重命名为 C:\\Windows\\Temp\\ranchserv.jpg。"))

        if fs:
            score, level = score_findings(fs)
            out.append({"kind": "driver", "id": name, "title": name,
                        "subtitle": path, "score": score, "level": level,
                        "findings": fs, "state": d.get("state"), "start": d.get("start")})
    return out


# ================================================================
# H 系列 —— hosts
# ================================================================

def _is_hosts_loopback_target(ip: str) -> bool:
    """hosts 条目是否指向本机/黑洞地址（含 127.0.0.0/8、localhost、::ffff:127.*）。

    红队补充：旧代码只认 127.0.0.1 / 0.0.0.0 / ::1，把安全厂商域名指到
    127.0.0.2 或 localhost 同样能阻断访问，却完全不触发 H001/H002。
    """
    x = (ip or "").strip().lower()
    if x.startswith("::ffff:"):
        x = x[7:]
    if x in ("0.0.0.0", "::", "::1", "0:0:0:0:0:0:0:1", "localhost"):
        return True
    return x.startswith("127.")


def rules_hosts(art: dict) -> list[dict]:
    out = []
    entries = art.get("hosts", [])
    vendor_hits, loop_hits = [], []
    for e in entries:
        ip, host = e.get("ip", ""), e.get("host", "")
        hit_loop = _is_hosts_loopback_target(ip)
        if any(v in host for v in iocs.HOSTS_HIJACK_DOMAINS):
            if hit_loop:
                vendor_hits.append(e)
        if hit_loop:
            loop_hits.append(e)

    if vendor_hits:
        fs = [finding(
            "H001", "安全厂商域名被劫持到回环地址", "critical", 96, "hosts",
            "；".join(f"{e['ip']} {e['host']}" for e in vendor_hits[:6]),
            "CNCERT 报告：银狐修改 hosts 把 weishi.360.cn、www.360.cn、sd.360.cn "
            "指向 127.0.0.1，阻断用户访问安全软件站点。请立即删除这些条目。")]
        score, level = score_findings(fs)
        out.append({"kind": "hosts", "id": "hosts-hijack",
                    "title": "hosts 文件被恶意篡改", "subtitle": art.get("hosts_path", ""),
                    "score": score, "level": level, "findings": fs})

    non_vendor = [e for e in loop_hits if e not in vendor_hits]
    if non_vendor:
        fs = [finding(
            "H002", "hosts 存在指向回环地址的条目", "medium", 40, "hosts",
            "；".join(f"{e['ip']} {e['host']}" for e in non_vendor[:8]),
            "可能是你自己为屏蔽广告添加的，也可能是恶意劫持。请核对。")]
        score, level = score_findings(fs)
        out.append({"kind": "hosts", "id": "hosts-loopback",
                    "title": "hosts 存在回环劫持条目",
                    "subtitle": art.get("hosts_path", ""),
                    "score": score, "level": level, "findings": fs})
    return out


# ================================================================
# R 系列 —— 注册表 / Defender / 启动项
# ================================================================

def rules_registry(art: dict, sig_cache: dict | None = None) -> list[dict]:
    out = []
    df = art.get("defender") or {}

    # R001 宽泛 Defender 排除路径（精确匹配，见 is_broad_exclusion 的说明）
    broad = [p for p in df.get("paths", []) if is_broad_exclusion(p)]
    if broad:
        fs = [finding(
            "R001", "Defender 排除项包含大范围系统目录", "critical", 94, "registry",
            "；".join(broad[:8]),
            "CNCERT 报告：银狐以 SYSTEM 权限把 C:\\Users、C:\\ProgramData、"
            "C:\\Windows\\System32、C:\\Program Files (x86) 等加入 Defender 排除项，"
            "使整个系统失去防护。合法软件绝不会这样做。请立即清除这些排除项。")]
        score, level = score_findings(fs)
        out.append({"kind": "registry", "id": "defender-broad",
                    "title": "Defender 被大面积排除", "subtitle": "Exclusions\\Paths",
                    "score": score, "level": level, "findings": fs})

    # R002 排除进程命中
    bad_proc = [p for p in df.get("processes", [])
                if p.lower() in [x.lower() for x in iocs.DEFENDER_EXCLUSION_PROCESSES]]
    if bad_proc:
        fs = [finding(
            "R002", "Defender 排除了银狐相关进程", "critical", 92, "registry",
            "；".join(bad_proc),
            "CNCERT 报告：银狐通过 PowerShell 把 xwizard.exe、wuauclt.exe 加入 Defender 进程排除项。")]
        score, level = score_findings(fs)
        out.append({"kind": "registry", "id": "defender-proc",
                    "title": "Defender 排除可疑进程", "subtitle": "Exclusions\\Processes",
                    "score": score, "level": level, "findings": fs})

    # R003 银狐专用注册表键
    for k in art.get("suspicious_reg", []):
        fs = [finding(
            "R003", f"存在银狐专用注册表键：{k['key']}", "critical", 90, "registry",
            f"{k['key']} → " + "；".join(f"{v['name']}={v['value']}" for v in k.get("values", [])[:5]),
            "火绒报告：银狐把数据写入 HKLM\\SOFTWARE\\JDBCC → data 作为持久化/配置存储。")]
        score, level = score_findings(fs)
        out.append({"kind": "registry", "id": k["key"], "title": "银狐专用注册表键",
                    "subtitle": k["key"], "score": score, "level": level, "findings": fs})

    # R004 启动项指向非常规目录 / R004B 启动项命中银狐路径 IOC
    for rk in art.get("run_keys", []):
        val = rk.get("value", "")
        # 加固：先展开环境变量。初版直接正则，`%APPDATA%\...` 形式的启动项
        # 完全不参与路径判定（对抗测试 A10 实测漏检）。
        val_exp = os.path.expandvars(val)
        nval = norm(val_exp)
        fs = []

        # R004B：注册表启动项命中银狐主机侧路径 IOC（如 %APPDATA%\Adobe\h<长数字>.ini）
        ioc_desc = ""
        for rx, desc in _PATH_IOC_RES:
            if rx.search(nval):
                ioc_desc = desc
                break
        if ioc_desc:
            fs.append(finding(
                "R004B", "注册表启动项命中银狐路径 IOC", "critical", 95, "registry",
                f"{rk['key']} → {rk['name']} = {val}\n匹配特征：{ioc_desc}",
                "CNCERT 报告：银狐把 %APPDATA%\\Adobe\\h<长数字>.ini 等载荷路径"
                "写入注册表 Run 键建立持久化。请立即核查。"))

        m = re.search(r'([A-Za-z]:\\[^"]+?\.(?:exe|dll|bat|cmd|ps1|vbs|js|wsf|hta|ocx|scr|com|jpg|dat|db))', val_exp, re.I)
        exe = m.group(1) if m else val_exp
        hit = nonstandard_target(exe)
        if hit:
            fs.append(finding(
                "R004", "注册表启动项指向非常规目录", "high", 75, "registry",
                f"{rk['key']} → {rk['name']} = {val}\n命中：{hit}",
                "启动项可执行文件位于非常规位置，属异常。"))

        # 红队补充：启动项值用系统解释器/PowerShell 编码命令时，路径本身在 System32，
        # 旧 R004 看不出问题；复用命令行规则扫描启动项内容。
        cmd_fs = [f for f in scan_cmdline_rules(val_exp, "registry")
                  if f.get("weight", 0) >= 40]
        if cmd_fs and not any(f["rule_id"] == "R006" for f in fs):
            top = max(cmd_fs, key=lambda f: f.get("weight", 0))
            fs.append(finding(
                "R006", "注册表启动项命令行命中高危特征", top["severity"], top["weight"], "registry",
                f"{rk['key']} → {rk['name']} = {val}\n命中命令行规则："
                + "、".join(f"{f['rule_id']} {f['title']}" for f in cmd_fs[:3]),
                "启动项里直接写隐藏/编码脚本、破坏命令或侧加载调用，正常软件极少这样配置。"))
        lval = val_exp.lower()
        if (not any(f["rule_id"] == "R006" for f in fs)
                and re.search(r"(?:powershell|pwsh)(?:\.exe)?\b", lval)
                and re.search(r"-(?:encodedcommand|encoded|enc|ec|en|e)\b(?::|\s+)[a-z0-9+/=]{24,}", lval)):
            fs.append(finding(
                "R006", "注册表启动项使用编码命令执行脚本", "high", 74, "registry",
                f"{rk['key']} → {rk['name']} = {val}",
                "PowerShell 在启动项里使用 -EncodedCommand/-enc/-e 执行编码命令；"
                "正常软件很少通过注册表 Run 键跑编码脚本，请核对来源。"))

        if fs:
            score, level = score_findings(fs)
            out.append({"kind": "registry", "id": f"{rk['key']}\\{rk['name']}",
                        "title": f"启动项：{rk['name']}", "subtitle": val,
                        "score": score, "level": level, "findings": fs})

    # R005 启动目录中的可疑文件
    for sf in art.get("startup", []):
        name = sf.get("name", "")
        path = sf.get("path", "")
        base = os.path.splitext(name)[0]
        ext = os.path.splitext(name)[1].lower()
        try:
            import collector
            magic = collector.file_magic(path)
        except Exception:
            magic = None
        sig_k = path_sig_kind(path, sig_cache)
        # 红队补充：解析 .lnk 目标与参数 —— 启动目录里的快捷方式可以名字很正规，
        # 却指向 C:\Users\Public\evil.exe，或在参数里塞隐藏/编码 PowerShell。
        target = os.path.expandvars((sf.get("target") or "").strip())
        args = sf.get("args") or ""
        target_hit = nonstandard_target(target) if target else ""
        target_data = _in_user_data_root(target) if target else ""
        target_sig = path_sig_kind(target, sig_cache) if target else "unknown"
        target_susp = bool(target_hit or (target_data and target_sig in UNTRUSTED_KINDS))
        cmd_extra = []
        if target:
            full_cmd = (target + " " + args).strip()
            cmd_extra = [f for f in scan_cmdline_rules(full_cmd, "registry")
                         if f.get("weight", 0) >= 40]
            # 快捷方式通过解释器执行参数里用户可写目录的脚本
            if not cmd_extra:
                for mm in _SCRIPT_REF_RE.finditer(args):
                    pp = os.path.expandvars((mm.group(1) or mm.group(2) or mm.group(3) or "").strip().strip('"\''))
                    if pp and in_dirs(pp, iocs.WRITABLE_DIRS_STRONG):
                        cmd_extra.append(finding(
                            "P026", "启动快捷方式经解释器执行用户可写目录脚本", "high", 78, "registry",
                            f"{path} → {target} {args}\n引用载荷：{pp}",
                            "开机启动快捷方式指向用户可写目录里的脚本/DLL，正常软件极少这样配置。"))
                        break
            if not cmd_extra and os.path.basename(target).lower() in ("powershell.exe", "pwsh.exe", "powershell", "pwsh"):
                la = (args or "").lower()
                if re.search(r"-(?:encodedcommand|encoded|enc|ec|en|e)\b(?::|\s+)[a-z0-9+/=]{24,}", la):
                    cmd_extra.append(finding(
                        "R006", "开机启动快捷方式使用编码命令执行脚本", "high", 74, "registry",
                        f"{path} → {target} {args[:220]}",
                        "PowerShell 编码命令出现在开机启动快捷方式参数里，正常软件极少这样配置。"))
        base_susp = (
            (magic == "PE" and ext in iocs.DISGUISED_EXTENSIONS)          # 伪装扩展名的 PE
            or (looks_random(base) and sig_k in UNTRUSTED_KINDS)          # 随机名 + 未签名
        )
        # 快捷方式指向 Public/Temp/Downloads（或随机目录）→ high 78；
        # 只指向 ProgramData/AppData 的非随机未签名程序 → medium 56（可能是合法的绿色软件）。
        only_data_target = bool(target_susp and not target_hit and not base_susp)
        suspicious = bool(base_susp or target_susp)
        if suspicious or cmd_extra:
            fs = []
            if suspicious:
                r005_sev, r005_w = ("medium", 56) if only_data_target else ("high", 78)
                fs.append(finding(
                    "R005", "开机启动目录存在可疑文件/快捷方式", r005_sev, r005_w, "registry",
                    f"{path}\n文件头：{magic or '未知'}，扩展名 {ext or '无'}，"
                    f"签名状态：{sig_k}"
                    + (f"\n快捷方式目标：{target}" + (f"\n参数：{args[:200]}" if args else "")
                       + (f"\n目标命中：{target_hit}" if target_hit else "")
                       + (f"\n目标位于 {target_data} 且签名不可信（{target_sig}）" if target_data and target_sig in UNTRUSTED_KINDS else "")
                       if target else ""),
                    "火绒报告：银狐把自身以随机名复制到 Startup 目录，"
                    "或放置指向用户可写目录的启动快捷方式。"))
            fs.extend(cmd_extra)
            score, level = score_findings(fs)
            out.append({"kind": "registry", "id": path, "title": f"启动目录：{name}",
                        "subtitle": (target or path), "score": score, "level": level, "findings": fs})
    return out


# ================================================================
# F 系列 —— 文件系统落地特征
# ================================================================

_SUSPECT_SCAN_DIRS = [
    os.path.expandvars(r"%PUBLIC%"),
    os.path.expandvars(r"%PROGRAMDATA%"),
    os.path.expandvars(r"%WINDIR%\Temp"),
    os.path.expandvars(r"%TEMP%"),
    # ⚠️ 这里**刻意不包含 %PROGRAMFILES(X86)% 的全量遍历**。
    #    2026-10-05 实测：把整个 Program Files (x86) 按深度 ≤3 走一遍，
    #    会把正常软件目录里的资源文件（扩展名是 .dat/.db/.ico/.ini，
    #    内容其实是 PE）整片报成「伪装扩展名的 PE」——
    #    测试机上因此凭空出现「共 5 个」的严重项（90 分）。
    #    银狐在 Program Files (x86) 的落点是**一级随机命名子目录**
    #    （见 iocs.RANDOM_INSTALL_ROOTS 与 nonstandard_target 的注释），
    #    所以改为只下钻这些随机命名子目录，见 _pf86_random_subdirs()。
]


def _pf86_random_subdirs() -> list[str]:
    """Program Files (x86) 下的**随机命名一级子目录**。

    只扫这些目录，而不是整个 Program Files (x86)：
    既保留"银狐把载荷丢进随机名目录"的检出能力，
    又避免把 MySQL / WXWork / MasterPDF 这类正常软件目录里的
    资源文件当成伪装 PE 批量误报。
    """
    root = os.path.expandvars(r"%PROGRAMFILES(X86)%")
    if not root or not os.path.isdir(root):
        return []
    out = []
    try:
        for name in os.listdir(root):
            sub = os.path.join(root, name)
            if os.path.isdir(sub) and looks_random_dir(name):
                out.append(sub)
    except Exception:
        return out
    return out


def _in_strong_scan_context(dirpath: str) -> bool:
    """F001 用：当前目录是否处于「强信号」上下文。

    强信号 = ① 路径位于 Public / Temp / Downloads / Recycle.Bin 之下，
             或 ② 路径中存在**随机命名**的一层目录（银狐落点特征）。

    为什么要加这道闸：`.dat/.db/.ico/.ini` 这类扩展名承载 PE 内容，
    在正常软件目录里并不罕见（安装缓存、资源打包）。2026-10-05 测试机
    因此在 Program Files (x86) 整片扫出「共 5 个伪装 PE」（严重 90 分）。
    真正需要定罪的是"随机目录 / 用户可写目录"里的伪装 PE ——
    正常软件不会把自己的可执行体藏在 `C:\\ProgramData\\aBcDe1\\x.dat`。
    """
    # ⚠️ 必须按**路径段**匹配（in_dirs），不能用子串包含。
    #    子串匹配会把 `C:\\ProgramData\\Vendor\\TempData`、`...\\Downloads_old`
    #    这类正常软件目录也当成「Temp / Downloads 之下」，
    #    于是把刚刚排除掉的资源文件重新放回 F001 的射程里 ——
    #    正是本次要修的那类误报。项目里已有段级匹配工具，直接用。
    if in_dirs(dirpath, iocs.WRITABLE_DIRS_STRONG):
        return True
    # ⚠️ 这里**不能用 _parts()** —— 它内部走 norm() 会把路径整串小写化，
    #    而 looks_random_dir 恰恰依赖大小写分布，小写化后 bcCfOw → bccfow
    #    会被判成"非随机"（实测踩过）。必须保留原始大小写来切分。
    for part in dirpath.replace("/", "\\").split("\\"):
        if part and looks_random_dir(part):
            return True
    return False


def rules_filesystem(art: dict, max_files: int = 4000) -> list[dict]:
    """扫描银狐常驻目录：识别伪装扩展名的 PE、组合目录特征、IOC 文件名。"""
    out: list[dict] = []
    import collector

    combined_dirs: dict[str, set] = {}
    pe_disguised: list[dict] = []
    ioc_hits: list[dict] = []
    scanned = 0

    for root_dir in (_SUSPECT_SCAN_DIRS + _pf86_random_subdirs()):
        if not root_dir or not os.path.isdir(root_dir):
            continue
        for dirpath, dirnames, filenames in os.walk(root_dir):
            # 限制深度，避免全盘遍历
            depth = dirpath[len(root_dir):].count(os.sep)
            if depth > 3:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d.lower() not in
                           ("winsxs", "assembly", "installer", "packages",
                            "windowsapps", "microsoft", "windows defender",
                            "node_modules", "cache", "logs")]
            for fn in filenames:
                scanned += 1
                if scanned > max_files:
                    break
                fp = os.path.join(dirpath, fn)
                base, ext = os.path.splitext(fn)
                ext = ext.lower()

                # 组合目录特征（先知社区：edge.xml + edge.jpg + 随机 exe + 同名 .dat）
                combined_dirs.setdefault(dirpath.lower(), set()).add(fn.lower())

                if fn.lower() in [x.lower() for x in iocs.MALICIOUS_FILENAMES]:
                    ioc_hits.append({"path": fp, "name": fn})

                if ext in iocs.DISGUISED_EXTENSIONS and _in_strong_scan_context(dirpath):
                    magic = collector.file_magic(fp)
                    if magic == "PE":
                        pe_disguised.append({"path": fp, "ext": ext, "magic": magic})
            if scanned > max_files:
                break
        if scanned > max_files:
            break

    if pe_disguised:
        fs = [finding(
            "F001", "发现伪装扩展名的可执行文件（PE 头）", "critical", 90, "file",
            "；".join(f"{x['path']}（扩展名 {x['ext']}，实际为 PE 可执行体）" for x in pe_disguised[:8])
            + (f"\n… 共 {len(pe_disguised)} 个" if len(pe_disguised) > 8 else ""),
            "CNCERT / 火绒报告：银狐使用 .jpg/.png/.dat/.db 等扩展名承载 PE 载荷以规避检测。"
            "请用杀毒软件扫描这些文件，确认后删除。")]
        score, level = score_findings(fs)
        out.append({"kind": "file", "id": "pe-disguised", "title": "伪装扩展名的 PE 文件",
                    "subtitle": f"共 {len(pe_disguised)} 个", "score": score,
                    "level": level, "findings": fs})

    if ioc_hits:
        fs = [finding(
            "F002", "发现银狐 IOC 文件名", "critical", 100, "file",
            "；".join(x["path"] for x in ioc_hits[:8]),
            "这些文件名在银狐公开报告中明确列出，请立即隔离。")]
        score, level = score_findings(fs)
        out.append({"kind": "file", "id": "ioc-file", "title": "银狐 IOC 文件",
                    "subtitle": f"共 {len(ioc_hits)} 个", "score": score,
                    "level": level, "findings": fs})

    # 组合目录特征
    combos = []
    for d, names in combined_dirs.items():
        has_xml = "edge.xml" in names
        has_jpg = "edge.jpg" in names
        # 加固：初版只认全小写 [a-z0-9]{5,10}.exe，银狐实际用大小写混合随机名
        # （bcCfOw.exe 型，对抗测试 A6 实测漏检）。改用与 P007 一致的 looks_random。
        rand_exe = any(
            re.fullmatch(r"[A-Za-z0-9]{5,12}\.exe", n) and looks_random(n[:-4])
            for n in names)
        if has_xml and has_jpg and rand_exe:
            combos.append(d)
    if combos:
        fs = [finding(
            "F003", "发现银狐组合落地目录特征", "critical", 95, "file",
            "；".join(combos[:5]) + "\n特征组合：同目录同时存在 edge.xml + edge.jpg + 随机名 .exe",
            "先知社区应急复盘记录的银狐落地结构：一个 edge.xml（去 MZ 头的 PE）、"
            "一个 edge.jpg（内含 shellcode）、一个随机名 exe 及同名 dat。")]
        score, level = score_findings(fs)
        out.append({"kind": "file", "id": "combo-dir", "title": "银狐组合落地目录",
                    "subtitle": f"共 {len(combos)} 处", "score": score,
                    "level": level, "findings": fs})

    return out


# ================================================================
# 深度扫描 —— 针对高风险进程检查加载模块（白加黑 / IOC DLL）
# ================================================================

def deep_scan_process(proc: dict, ctx: dict):
    """针对高风险进程检查加载模块（白加黑 / IOC DLL / 伪装扩展名）。

    返回 (findings, pending_sig_paths)：
      pending_sig_paths —— 尚未做签名校验的模块路径，由 server 排队校验。
      **未校验完成前绝不定罪（宁漏勿冤）**，server 会在签名批次完成后复查该进程。

    ⚠️ 三条实测踩出来的规则：
    1. **必须按规则聚合，不能每个模块产出一条 finding。**
       初版对每个可疑 DLL 各加一条 X003，pwsh.exe 一次加载 15 个同目录 DLL
       就叠加成 15 条 × 82 分 → 分数直接顶到 100，判成"严重"。
    2. **必须排除 MSIX / Store 应用目录（\\WindowsApps\\）。**
       这类应用的 DLL 由包签名整体保护，**不单独做 Authenticode 签名**。
       实测 pwsh.exe（PowerShell 7，装在 D:\\WindowsApps\\Microsoft.PowerShell_*）
       因此被误判为白加黑。合法应用极少从 WindowsApps 之外加载未签名同目录 DLL。
    3. **「尚未校验」永远不等于「可疑」**（2026-10-08 修复，代价很大，见下）。

    ## 为什么删掉了 treat_unknown_as_bad

    2026-10-08 实测：本函数原有一个 `treat_unknown_as_bad=True` 分支，
    在"重试若干次仍未验出"时把未校验的 DLL 直接计入 sideload（定罪）。

    后果是**一次大规模的误报**：`verify_signatures` 实测约 **297 ms/文件**，
    首次运行时签名校验队列积压 647 个文件（≈3 分钟才能排空）；而调用方
    `server._deep_scan_cycle` 的"重试 4 次"只等于 **约 4 秒**。
    4 秒远小于 3 分钟 → 计时器先到期 → 强行定罪。

    实测被定罪的有：Edge、微信、WorkBuddy、网易 UU 远程、Intel DSA ——
    共 48 个同目录 DLL，**逐个复验全部为「签名有效」**
    （Microsoft / Intel / Tencent / NetEase 签发）。
    这些进程因此被判 critical(82)，并连带触发 N005（高风险进程持有对外连接）
    把它们的正常 HTTPS 流量再报一遍，界面上"一片爆红"。

    教训：**"没验完"是校验系统的状态，不是被检对象的属性。**
    拿计时器去猜"验完了没有"，猜错就是把整台机器的正规软件全判成木马。
    正确做法是让调用方在签名结果到达后**复查**（见 server._sig_worker 的
    _deep_pending 释放逻辑），而不是在这里靠超时兜底。
    """
    import collector
    fs: list[dict] = []
    pending_sigs: list[str] = []
    if ctx.get("self_pid") and proc.get("ppid") == ctx["self_pid"]:
        return fs, pending_sigs
    # 本工具自己的辅助进程（签名校验 pwsh、原生窗口宿主）不参与深度扫描：
    # 否则 pwsh 目录里那堆 System.*.dll 会被 X005 记上一笔（实测：窗口宿主 8596
    # 和校验子进程都被判了"签发主体不一致"）。
    if is_own_aux_process(proc, ctx):
        return fs, pending_sigs
    try:
        detail = collector.enrich_process(proc["pid"])
    except Exception:
        return fs, pending_sigs

    own_dir = norm(proc.get("dir") or "")
    ioc_mods: list[str] = []
    disguised_mods: list[str] = []
    sideload: list[str] = []
    sideload_strong_sig: list[str] = []   # 其中签名被篡改 / 不受信任的（比未签名可疑得多）
    _hint_names = {h.lower() for h in iocs.SIDELOAD_DLL_HINTS}
    # 签名**有效**的同目录 DLL。这是原 X003 的盲区：X003 只在签名不可信时定罪，
    # 而银狐可以用一张合法但无关的证书给黑 DLL 签名（或直接搬一个系统组件的拷贝），
    # Authenticode 全绿 → 旧逻辑零告警。实测：同目录放微软签名的 version.dll，静默通过。
    own_signed: list[tuple[str, dict]] = []
    # 非自身目录、但位于 Public / Temp / Downloads 等强可写目录的未签名 DLL
    # （宿主在白名单目录、载荷在别处的落地方式，旧逻辑完全不看）
    foreign_untrusted: list[str] = []

    for m in detail.get("modules", []):
        mp = m.get("path", "")
        nmp = norm(mp)
        base = os.path.basename(mp).lower()
        ext = os.path.splitext(base)[1].lower()

        for bad in iocs.MALICIOUS_FILENAMES:
            if base == bad.lower():
                ioc_mods.append(mp)
                break

        if ext in iocs.DISGUISED_EXTENSIONS and collector.file_magic(mp) == "PE":
            disguised_mods.append(mp)

        # 白加黑：模块位于进程自身目录（非系统目录）且**签名校验结果确认不可信**
        if own_dir and nmp.startswith(own_dir) and ext == ".dll":
            if "\\windowsapps\\" in nmp or "\\windowsapps\\" in own_dir:
                continue          # MSIX / Store 应用：DLL 由包签名保护，跳过
            if in_real_system_dirs(mp):
                continue
            sig = ctx["sig_cache"].get(mp.lower())
            if sig is None:
                # 排队校验，**校验完成前不定罪**。调用方负责在结果到达后复查。
                pending_sigs.append(mp)
            elif sig.get("kind") in UNTRUSTED_KINDS:
                kindm = sig.get("kind")
                is_direct = norm(os.path.dirname(mp) or "") == own_dir
                is_hint = base in _hint_names
                # 普通子目录里随包自带的未签名 DLL（如 Electron 应用的 resources/... 子目录）
                # 不算侧加载 —— 实测 WorkBuddyAI 的 resources\...\WeComAgentConfirmSDK.dll
                # 就是未签名随包组件，旧逻辑把它当白加黑报“留意 45”，属误报。
                # 只有：与 exe 同级目录 / 命中提示名单 / 签名被篡改或不受信任 才计入。
                if is_direct or is_hint or kindm in ("forged", "untrusted"):
                    sideload.append(mp)
                    if kindm in ("forged", "untrusted") and not is_hint:
                        sideload_strong_sig.append(mp)
            elif sig.get("kind") == "ok":
                own_signed.append((mp, sig))
            continue

        # X006：从**别人家的**强可写目录加载 DLL（宿主在白名单目录、载荷在 Public/Temp）
        if ext == ".dll" and not in_real_system_dirs(mp):
            if in_dirs(os.path.dirname(mp), iocs.WRITABLE_DIRS_STRONG):
                sig = ctx["sig_cache"].get(mp.lower())
                if sig is None:
                    pending_sigs.append(mp)
                elif sig.get("kind") in UNTRUSTED_KINDS:
                    foreign_untrusted.append(mp)

    # ---- 签名有效场景的补充判定（X004 / X005）
    host_exe = proc.get("exe") or ""
    host_sig = ctx["sig_cache"].get(host_exe.lower()) if host_exe else None
    host_cn = ((host_sig or {}).get("cn") or "").strip()
    if host_exe and own_signed and (host_sig is None
                                    or (host_sig.get("kind") == "ok" and not host_cn)):
        pending_sigs.append(host_exe)     # 需要主程序签名才能比对签发主体
    # X004 只认**系统组件专有名**（version / duser / lz32 / XPSPLOG / UxEnhance64）：
    # libcurl.dll、jcapture.dll 这类名字正规软件也会自带（实测 FreeCAD / 爱思助手 /
    # 电信客户端就各带了一份 libcurl.dll），拿它们定罪会直接制造误报。
    sys_names = {n.lower() for n in iocs.SIDELOAD_SYSTEM_NAMES}
    signed_hint: list[tuple[str, dict]] = []
    for mp, s in own_signed:
        if os.path.basename(mp).lower() not in sys_names:
            continue
        cn_m = (s.get("cn") or "").strip()
        # 厂商自带同主体副本（自己签的 version.dll）放过，避免误伤
        if host_cn and cn_m and cn_m.lower() == host_cn.lower():
            continue
        signed_hint.append((mp, s))
    signer_mismatch: list[tuple[str, str]] = []
    # Microsoft / .NET 签发的运行库（msvcp140 / vcruntime140 / System.*.dll 等）被大量
    # 软件随包自带，签发主体天然和主程序不同，不构成旁证。
    # 实测（2026-12-14）：pwsh 目录下 78 个 System.*.dll 由 ".NET" 签发，
    # 主程序是 "Microsoft Corporation"，不排除会把 PowerShell 自己刷成中危。
    _ms_cn = {"microsoft windows", "microsoft corporation",
              ".net", ".net foundation", "dotnet foundation"}
    if host_sig and host_sig.get("kind") == "ok" and host_cn:
        for mp, s in own_signed:
            cn = (s.get("cn") or "").strip()
            if not cn or cn.lower() in _ms_cn:
                continue
            # Microsoft 体系下的子品牌（"Microsoft 3rd Party Application Component"
            # 等）同样是随包组件，如 PowerShell 自带的 Newtonsoft.Json / CodeAnalysis。
            if cn.lower().startswith("microsoft"):
                continue
            if cn.lower() != host_cn.lower():
                signer_mismatch.append((mp, cn))

    if ioc_mods:
        fs.append(finding("X001", f"加载银狐 IOC 模块：{os.path.basename(ioc_mods[0])}",
                          "critical", 100, "process",
                          f"PID {proc['pid']}（{proc['name']}）加载了：\n" +
                          "\n".join(ioc_mods[:8]),
                          "该模块名在银狐公开报告中列出。"))
    if disguised_mods:
        fs.append(finding("X002", "加载伪装扩展名的可执行模块", "critical", 95, "process",
                          f"PID {proc['pid']}（{proc['name']}）加载了伪装扩展名的 PE 模块：\n" +
                          "\n".join(disguised_mods[:8]),
                          "银狐把恶意载荷伪装成 .jpg/.dat 等扩展名后映射进内存执行。"))
    if sideload:
        hint = any(os.path.basename(s).lower() in _hint_names for s in sideload)
        # 严重度：命中提示名单 critical 92 / 签名被篡改或不受信任 high 72 / 普通未签名 low 20
        x003_sev = "critical" if hint else ("high" if sideload_strong_sig else "low")
        x003_w = 92 if hint else (72 if sideload_strong_sig else 20)
        # ⚠️ 严重度标定（2026-10-08 修正）：
        #   命中侧加载提示名单（wjcapture.dll / version.dll / libcurl.dll 等经典
        #   劫持名）→ critical 92：这是高精度信号，维持原判。
        #   普通「同目录未签名 DLL」→ **medium 45**（原为 high 82）。
        #
        #   为什么必须降：netmon.py 的 mod_strong 早已写明
        #     mod_strong = mod_ioc or mod_disguised or (mod_sideload and mod_level == "critical")
        #   注释原话是"强信号才自动升级网络风险，**避免把「绿色软件自带未签名 DLL」
        #   误判为高危**"。也就是说网络侧已经把这类情况定性为弱信号，
        #   而进程侧却给它判 high(82) —— 同一份代码里两处标定自相矛盾。
        #
        #   实测依据：D:\Steam 下 24 个 DLL 有 23 个由 Valve/Nvidia/Microsoft 签名，
        #   仅 libpyrowave-shared-0.dll 未签名。按原标定，steam.exe 只要运行就被判
        #   critical(82)，再经 N005 把它的正常联机流量报成"疑似 C2 心跳"共 9 条。
        #   正规软件自带个别未签名 DLL 是常态（规则自己的建议文案就写着"属正常现象"），
        #   把它判成"严重"等于让整页失去焦点 —— 违背项目"宁可少报，不可误报成灾"的取向。
        #
        #   检出能力并未丢失：真正的白加黑载荷进程必然要回连 C2，
        #   此时 N006（白加黑侧加载进程持有公网连接，high 80）仍会升级，
        #   而它同样只在 mod_level == "critical"（即命中提示名单）时才触发。
        fs.append(finding(
            "X003", f"疑似白加黑侧加载（{len(sideload)} 个同目录未签名 DLL"
                    f"{'，命中侧加载提示名单' if hint else ''}）",
            x003_sev, x003_w, "process",
            f"{proc['name']} 从自身目录（{proc.get('dir','')}）加载了 "
            f"{len(sideload)} 个未签名 / 签名异常的 DLL：\n" +
            "\n".join(sideload[:6]) + (f"\n… 另有 {len(sideload)-6} 个" if len(sideload) > 6 else ""),
            ("银狐核心手法：用带有效签名的合法程序（白文件）从自身目录加载恶意 DLL"
             "（黑文件），形成「白加黑」。该 DLL 命中侧加载提示名单，请立即核对其来源与签名。"
             if hint else
             ("该 DLL 的签名被篡改或不受信任 —— 正常软件不会分发这种文件，请立即核对其来源与签名，"
              "必要时断网后检查该进程的外联对象。"
              if sideload_strong_sig else
              "银狐核心手法：用带有效签名的合法程序从自身目录加载恶意 DLL，形成「白加黑」。"
              "但**不少正规软件（Steam、绿色版工具等）本就自带个别未签名 DLL，属正常现象**，"
              "因此本条只作轻微提示。请核对：① 该 DLL 是否为该软件自带（看安装包/版本目录）；"
              "② 该软件近期是否有异常外联（网络页会给出结论）。"
              "确认无误后可在「安全状态 → 已知项」中一键忽略。"))))
    if signed_hint:
        names = "、".join(sorted({os.path.basename(p) for p, _ in signed_hint}))
        cn0 = (signed_hint[0][1].get("cn") or "未知主体")
        fs.append(finding(
            "X004", f"同目录 DLL 占用系统组件名且签名有效（{names}）", "high", 80, "process",
            f"{proc['name']} 从自身目录（{proc.get('dir','')}）加载了与系统组件同名的 DLL：\n"
            + "\n".join(f"{p}　签发：{s.get('cn') or '?'}" for p, s in signed_hint[:6]),
            f"`{names}` 这类模块本应由 System32 提供，合法软件几乎不会在自身目录再带一份。"
            f"该 DLL 的签名是**有效**的（{cn0}），所以不会触发「同目录未签名 DLL」判定 ——"
            "这正是签名白加黑的盲区：黑 DLL 只要有一张能过校验的证书，X003 就完全静默。"
            "请核对签发主体是否就是该软件厂商；若软件目录里凭空出现同名系统 DLL，按恶意处置。"))
    if signer_mismatch:
        fs.append(finding(
            "X005", f"同目录 DLL 与主程序签发主体不一致（{len(signer_mismatch)} 个）",
            "low", 18, "process",
            f"{proc['name']}（主程序签发：{host_cn}）从自身目录加载了由其它主体签发的 DLL：\n"
            + "\n".join(f"{p}　签发：{cn}" for p, cn in signer_mismatch[:6]),
            "白加黑常见形态是「白文件 + 黑 DLL」。黑 DLL 用一张合法证书签名时，"
            "签名校验全绿、X003 不会触发，只剩「签发主体和主程序对不上」这条旁证。"
            "正规软件也会捆绑第三方组件（如 VC 运行库，Microsoft 签发），因此本条只作轻微提示："
            "请核对该 DLL 是否随该软件一起安装、版本是否与软件匹配。"))
    if foreign_untrusted:
        fs.append(finding(
            "X006", "从公共可写目录加载未签名 DLL", "high", 72, "process",
            f"{proc['name']}（{proc.get('dir','')}）加载了位于公共可写目录的未签名 DLL：\n"
            + "\n".join(foreign_untrusted[:6]),
            "进程自身不在该目录，却从 Public / Temp / Downloads 加载未签名 DLL ——"
            "「白文件在明处、黑 DLL 在暗处」的典型落地方式，旧逻辑只查进程自身目录，看不到这一层。"
            "请核对该 DLL 的来源；若该进程是刚启动的陌生程序，优先断网再查。"))
    return fs, pending_sigs


# ================================================================
# 内核事件 / 内存注入 / WMI / COM / BITS（红队第二轮，2026-12-16）
# ================================================================

def memory_findings(proc: dict, fact: dict) -> list[dict]:
    """把 memscan / ETW 线程事件的内存事实转换成 P032（非镜像线程）/ P033（私有内存 PE 映像）。

    严重度分层（避免对正规加壳/自带 JIT 运行时误报，又不放过真正的注入）：
      · 进程不可信 / 位于用户可写目录 / 随机名：高危~严重；
      · 可信进程但只有 1~2 个非镜像线程/PE 区（典型的远程线程注入 / 反射 DLL）：
        medium 52「留意」，若同时有 P032+P033 由评分公式自然升到「可疑」；
      · 可信进程且数量 ≥3（更像自带 JIT / 加壳运行时的批量线程）：仅 info 提示，不计分。
    """
    fs: list[dict] = []
    if not fact or not isinstance(fact, dict):
        return fs
    exe = proc.get("exe") or ""
    name = proc.get("name") or "?"
    base = os.path.splitext(name)[0]
    untrusted = is_untrusted(proc)
    strong = in_dirs(exe, iocs.WRITABLE_DIRS_STRONG)
    weak = in_dirs(exe, iocs.WRITABLE_DIRS)
    rnd = looks_random(base)
    outside = fact.get("threads_outside") or []
    mem = fact.get("mem") or {}
    pe_regions = mem.get("pe_regions") or []

    if outside:
        first = outside[0]
        try:
            faddr = hex(int(first.get("addr") or 0))
        except Exception:
            faddr = str(first.get("addr"))
        ev = (f"进程 {name}（PID {proc.get('pid', '?')}，{exe or '路径未知'}）有 "
              f"{len(outside)} 个线程的起始地址不在任何已加载模块内：\n"
              f"TID {first.get('tid')} · 起始地址 {faddr} · "
              f"内存区域 {first.get('protect_zh', '未知')} · "
              f"{'私有内存' if first.get('private') else '非私有内存'}\n"
              f"（CreateRemoteThread / APC 注入的 shellcode 线程通常落在私有可执行内存中）")
        if untrusted:
            sev, w = ("critical", 92) if (strong or rnd) else ("high", 84)
            fs.append(finding(
                "P032", f"存在不在任何模块内的线程（疑似注入/Shellcode）：{name}",
                sev, w, "process", ev,
                "正常线程的起始地址一定落在某个已加载的 DLL/EXE 内；落在私有可执行内存里"
                "通常意味着远程线程注入或反射加载。请核对进程来源后处置。"))
        elif strong:
            fs.append(finding(
                "P032", f"存在不在任何模块内的线程（疑似注入/Shellcode）：{name}",
                "high", 84, "process", ev,
                "该程序运行在公共可写目录，同时有线程起始于私有可执行内存；"
                "请核对进程来源与是否被其它程序注入。"))
        elif len(outside) >= 3:
            fs.append(finding(
                "P032", f"多个线程起始于私有可执行内存（可能是自带 JIT/加壳运行时）：{name}",
                "info", 0, "process", ev,
                "部分加壳/自带运行时的软件会动态生成代码并创建线程；单看这一条无法定性。"
                "若该程序来源不明，建议核对安装包与签名。"))
        else:
            fs.append(finding(
                "P032", f"线程起始地址不在任何已加载模块内（疑似注入）：{name}",
                "medium", 52, "process", ev,
                "单个线程起始于私有可执行内存 / 未知区域，可能是远程线程注入、APC 或脚本注入；"
                "请核对该进程是否被其它程序操作，以及该程序来源。"))

    if pe_regions:
        r0 = pe_regions[0]
        try:
            fb = hex(int(r0.get("base") or 0))
        except Exception:
            fb = str(r0.get("base"))
        ev = (f"进程 {name}（PID {proc.get('pid', '?')}，{exe or '路径未知'}）的私有可执行内存中"
              f"发现 {len(pe_regions)} 个带 MZ/PE 头的映像：\n"
              f"基址 {fb} · 大小 {int(r0.get('size') or 0)} 字节 · "
              f"权限 {r0.get('protect_zh', '未知')}")
        if untrusted:
            fs.append(finding(
                "P033", f"私有可执行内存中发现 PE 映像（疑似反射加载/手动映射）：{name}",
                "critical", 92, "process", ev,
                "正常加载的 DLL/EXE 会出现在模块列表中（MEM_IMAGE）；私有内存里出现 PE 头"
                "通常是反射式 DLL 加载或手动映射，是木马常用的无文件手法。"))
        elif strong:
            fs.append(finding(
                "P033", f"私有可执行内存中发现 PE 映像（疑似反射加载/手动映射）：{name}",
                "high", 84, "process", ev,
                "该程序位于用户可写目录，私有内存中出现带 PE 头的映像；请核对其来源。"))
        elif len(pe_regions) >= 3:
            fs.append(finding(
                "P033", f"进程私有内存中有多个 PE 映像（可能自带加壳/插件运行时）：{name}",
                "info", 0, "process", ev,
                "少量正规软件会自行解包/映射内嵌模块；如来源可信可忽略，来源不明请核查。"))
        else:
            fs.append(finding(
                "P033", f"私有可执行内存中出现 PE 映像（疑似反射式加载）：{name}",
                "medium", 52, "process", ev,
                "反射式 DLL / 手动映射的模块不在系统模块列表中，正常软件较少这样加载。"
                "请核对该进程是否为可信签名程序及其加载来源。"))
    return fs


def etw_early_findings(proc: dict) -> list[dict]:
    """ETW 新进程实时检查专用：签名尚未验证时，先抓「强可写目录 + 随机名」。"""
    out: list[dict] = []
    exe = proc.get("exe") or ""
    if not exe:
        return out
    kind = sig_kind(proc)
    if kind not in ("unknown", ""):
        return out
    name = proc.get("name") or os.path.basename(exe)
    base = os.path.splitext(name)[0]
    strong = in_dirs(exe, iocs.WRITABLE_DIRS_STRONG)
    if strong and looks_random(base):
        out.append(finding(
            "P035", f"新进程：可写目录 + 随机命名（签名未验完）：{name}", "medium", 44, "process",
            f"{exe} 位于 {strong}，文件名为随机特征，且数字签名尚未校验（内核事件实时捕获）",
            "银狐样本常以随机文件名从 Temp/Public/Downloads 启动；如果它不到一秒就退出，"
            "常规轮询很难看到。请留意来源。"))
    return out


# ---- R007–R009：WMI 事件订阅 / COM 劫持 / BITS 通知命令 ------------

_WMI_SUSPICIOUS_RE = re.compile(
    r"powershell|pwsh|certutil|bitsadmin|mshta|rundll32|regsvr32|wscript|cscript"
    r"|frombase64string|-enc(?:oded)?\b|downloadstring|downloadfile|\biwr\b|\biex\b"
    r"|cmd(?:\.exe)?\s*/c|wscript\.shell|shell\.application|createobject|\beval\s*\(|\bexecute\s*\(",
    re.I)
_WRITABLE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\Users\\[^\\\s\"']+\\(?:AppData|Downloads)[^\s\"']*"
    r"|[A-Za-z]:\\Users\\Public\\[^\s\"']*|[A-Za-z]:\\Windows\\Temp\\[^\s\"']*)",
    re.I)


def _extract_exe_from_cmd(cmd: str) -> str:
    s = (cmd or "").strip()
    if not s:
        return ""
    m = re.match(r'^"([^"]+?\.(?:exe|dll|ocx|scr|com|bat|cmd|vbs|js|ps1))"', s, re.I)
    if m:
        return os.path.expandvars(m.group(1))
    m = re.search(r"([A-Za-z]:\\[^\"'<>|\r\n]+?\.(?:exe|dll|ocx|scr|com|bat|cmd|vbs|js|ps1))", s, re.I)
    if m:
        return os.path.expandvars(m.group(1))
    return s.split()[0].strip('"')


def rules_wmi(art: dict, sig_cache: dict | None = None) -> list[dict]:
    out = []
    filters = {str(x.get("name") or "").lower(): str(x.get("query") or "")
               for x in (art.get("wmi_filters") or []) if isinstance(x, dict)}
    bindings = art.get("wmi_bindings") or []
    for c in art.get("wmi_sub") or []:
        if not isinstance(c, dict):
            continue
        ctype = str(c.get("type") or "")
        name = str(c.get("name") or "?")
        text = (str(c.get("command") or "") + "\n" + str(c.get("script") or "")).strip()
        if not text:
            text = "（空）"
        flt = ""
        for b in bindings:
            if not isinstance(b, dict):
                continue
            if str(b.get("consumer") or "").lower() == name.lower():
                flt = filters.get(str(b.get("filter") or "").lower(), "")
                if not flt:
                    flt = str(b.get("filter") or "")
                break
        risky = bool(_WMI_SUSPICIOUS_RE.search(text)) or bool(_WRITABLE_PATH_RE.search(text))
        ev = (f"WMI 永久事件订阅：{ctype}「{name}」\n"
              f"事件查询：{flt[:240] or '（未找到绑定的 __EventFilter）'}\n"
              f"执行内容：{text[:400]}")
        if risky:
            fs = [finding(
                "R007", f"WMI 事件订阅执行可疑命令：{name}", "critical", 92, "registry", ev,
                "WMI 永久事件订阅（__EventFilter + __EventConsumer）是常见无文件持久化："
                "系统启动或条件触发时执行命令/脚本，无需 Run 键或计划任务。"
                "普通软件几乎不会注册 WMI 事件消费者；请立即核查并删除。")]
        else:
            fs = [finding(
                "R007", f"WMI 事件订阅执行命令/脚本：{name}", "high", 78, "registry", ev,
                "WMI 永久事件订阅属于高权限持久化机制，合法管理软件也较少使用；"
                "请核对订阅名称与执行内容来源。")]
        score, level = score_findings(fs)
        out.append({"kind": "wmi", "id": f"wmi:{name}", "title": "WMI 事件订阅（持久化）",
                    "subtitle": f"{ctype} · {name}", "score": score, "level": level,
                    "findings": fs})
    return out


def rules_com(art: dict, sig_cache: dict | None = None) -> list[dict]:
    out = []
    sig_cache = sig_cache or {}
    for e in art.get("com_hijack") or []:
        if not isinstance(e, dict):
            continue
        exe = str(e.get("exe") or "")
        if not exe:
            continue
        if exe.lower().startswith(("http://", "https://")):
            kind = "untrusted"
        else:
            kind = path_sig_kind(exe, sig_cache)
        strong = in_dirs(exe, iocs.WRITABLE_DIRS_STRONG)
        weak = in_dirs(exe, iocs.WRITABLE_DIRS)
        hklm = bool(e.get("hklm_exists"))
        base = os.path.basename(exe)
        field = str(e.get("field") or "")
        ev = (f"HKCU\\Software\\Classes\\CLSID\\{{{str(e.get('guid') or '').strip('{}')}}}"
              f"\\{field} → {str(e.get('path') or '')[:300]}\n"
              f"解析可执行路径：{exe}（签名状态：{kind or 'unknown'}）"
              + (f"\nHKLM 存在同名 CLSID：{str(e.get('hklm_path') or '')[:160]}" if hklm else ""))
        exe_n = norm(exe)
        hk_n = norm(str(e.get("hklm_path") or ""))
        same_as_hklm = bool(hklm and hk_n and hk_n == exe_n)
        # 与 HKLM 指向同一文件 = 只是同一软件的用户级注册（大量正规软件都会这样做），跳过
        if same_as_hklm and not strong:
            continue
        overrides = bool(hklm and not same_as_hklm)
        if strong or exe.lower().startswith(("http://", "https://")):
            sev, w = "critical", 94
            title = f"COM 劫持：HKCU CLSID 指向公共可写目录（{base}）"
        elif weak and kind in UNTRUSTED_KINDS:
            sev, w = ("critical", 90) if overrides else ("high", 84)
            title = f"COM 劫持：HKCU CLSID 指向未签名组件（{base}）"
        elif hklm and weak and overrides:
            if kind == "ok":
                sev, w = "medium", 48
            elif kind in ("unknown", ""):
                sev, w = "high", 72
            else:
                sev, w = "high", 84
            title = f"HKCU CLSID 覆盖系统组件：{base}"
        elif overrides and kind in UNTRUSTED_KINDS:
            sev, w = "high", 72
            title = f"HKCU CLSID 覆盖系统组件（不同文件且签名不可信）：{base}"
        else:
            continue
        fs = [finding(
            "R008", title, sev, w, "registry", ev,
            "COM 劫持：程序会在 HKCU\\Software\\Classes\\CLSID 写入同名 GUID 覆盖系统组件，"
            "系统或其它软件加载该 COM 对象时即执行恶意 DLL/EXE。若该组件不在你知情范围内，"
            "请立即删除对应 HKCU CLSID 键并核查来源。")]
        score, level = score_findings(fs)
        out.append({"kind": "com", "id": f"com:{e.get('guid')}",
                    "title": "COM 劫持（HKCU CLSID 覆盖）",
                    "subtitle": f"{{{str(e.get('guid') or '').strip('{}')}}} · {base}",
                    "score": score, "level": level, "findings": fs,
                    "_exe": exe})
    return out


def rules_bits(art: dict) -> list[dict]:
    out = []
    for j in art.get("bits") or []:
        if not isinstance(j, dict):
            continue
        cmd = str(j.get("notify_cmd") or "").strip()
        if not cmd:
            continue
        risky = bool(_WMI_SUSPICIOUS_RE.search(cmd)) or bool(_WRITABLE_PATH_RE.search(cmd))
        ev = (f"BITS 任务「{j.get('name') or '?'}」（{j.get('state') or '?'}，"
              f"属主 {j.get('owner') or '?'}）设置了完成通知命令：\n{cmd[:400]}")
        if risky:
            fs = [finding(
                "R009", "BITS 任务设置了可疑完成通知命令", "critical", 90, "registry", ev,
                "BITS（后台智能传输）任务的 NotifyCmdLine 会在下载完成后执行任意命令，"
                "常被用来持久化或绕过防火墙；命令里出现脚本宿主/编码/可写目录路径时高度可疑。")]
        else:
            fs = [finding(
                "R009", "BITS 任务设置了完成通知命令", "high", 78, "registry", ev,
                "正常软件很少使用 BITS 通知命令行；请核对来源，如非知情请删除该任务"
                "（bitsadmin /cancel 或 Remove-BitsTransfer）。")]
        score, level = score_findings(fs)
        out.append({"kind": "bits", "id": f"bits:{j.get('id') or cmd[:32]}",
                    "title": "BITS 任务通知命令（持久化）",
                    "subtitle": f"{j.get('name') or ''} · {cmd[:80]}",
                    "score": score, "level": level, "findings": fs})
    return out
