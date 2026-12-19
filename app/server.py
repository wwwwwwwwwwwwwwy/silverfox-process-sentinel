# -*- coding: utf-8 -*-
"""
监控编排 + HTTP API 服务

· 后台线程按周期刷新进程快照与系统制品
· 数字签名校验在独立线程增量执行（首次较慢，之后命中缓存）
· 对高危进程追加深度扫描（加载模块 → 白加黑 / IOC DLL）
· 通过 stdlib ThreadingHTTPServer 暴露 JSON API 与静态页面
"""

from __future__ import annotations

import csv
import glob
import gzip
import hmac
import json
import math
import os
import secrets
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import psutil

import auditlog
import autostart
import collector
import defguard
import devtrust
import dnsmon
import etw
import fastwatch
import fileguard
import guard
import heal_system
import history
import integrity
import iocs
import memscan
import netmon
import paths
import persist
import quarantine
import ransom
import settings
import stopdjvu
import sysaudit
import sysmon_guard
import tray
import updater
import watch
import whitelist
import response
import rules
import selfdefense
import version
import winapi

CREATE_NO_WINDOW = 0x08000000

# 兼容 PyInstaller 单文件打包后的资源路径
if getattr(sys, "frozen", False):
    APP_DIR = os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), "app")
    PROGRAM_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))
    PROGRAM_DIR = paths.PROGRAM_DIR

# WORKSPACE = 运行期数据目录（用户可写），**不是**程序目录。
# 分离原因见 paths.py：程序目录会被收紧为仅管理员可写，运行期数据必须另放。
WORKSPACE = paths.DATA_DIR
WEB_DIR = os.path.join(APP_DIR, "web")
REPORT_DIR = paths.secure_state_subdir("reports")

# ---------------------------------------------------------------- 接口防护
# ⚠️ 安全：本地 HTTP 服务必须防跨站请求伪造（CSRF）。
# 审计发现：初版对 POST 不做任何来源校验，任何网页都能用
#     fetch('http://127.0.0.1:8787/api/kill', {method:'POST', mode:'no-cors',
#           body: JSON.stringify({pid: 1234})})
# 这种「简单请求」（Content-Type: text/plain，不触发预检）把请求送到服务端，
# 而服务端照单全收 —— 实测可成功终止任意进程，也就能调用 /api/shutdown 关停监视器。
# 对一个「反木马工具」来说这是致命的：恶意软件或钓鱼页面可以直接把它关掉。
#
# 四层校验（见 Handler._guard）：
#   1. 每次启动生成随机令牌，前端通过 <meta> 拿到，POST 必须带 X-Yinhu-Token 头。
#      自定义头会强制浏览器发预检请求，跨域预检必然失败 → 请求根本发不出来。
#   2. Origin 头必须同源（浏览器跨域请求必带 Origin）。
#   3. Host 头必须是回环地址（防 DNS 重绑定）。
#   4. Content-Type 必须是 application/json（挡掉表单与 text/plain 提交）。
#
# 2026-10-04 加固（详见《优化说明.md》对抗测试记录）：
#   · 令牌比较改为常数时间（hmac.compare_digest）；
#   · 请求体超限/非法一律 400（初版超限后仍继续执行 /api/shutdown）；
#   · /api/kill 显式拒绝结束监视器自身；
#   · /api/shutdown 延迟 0.3s 关停，保证响应送达（初版连接被重置）；
#   · /static/ 路径穿越改为 realpath 前缀锚定（初版 startswith 可被
#     「web 前缀兄弟目录」绕过，实测读到了越界文件）；
#   · /api/ping 增加实例密钥（instance.secret），启动器的单实例探测
#     不再能被"伪造 ping 响应"欺骗（初版 APP_ID 是源码常量，人人可伪造）。
#   · 令牌对本地同权限进程仍然是可见的（它就在首页 HTML 里）——这是用户态
#     工具的固有上限，见 README 第九节，这里只保证"远程网页"打不进来。
SESSION_TOKEN = secrets.token_urlsafe(24)
MAX_BODY = 256 * 1024
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}
PROTECTED_PIDS = {0, 4}      # System Idle / System，绝不允许通过接口结束

APP_ID = "yinhu-sentinel"
PORT_RANGE = range(8787, 8817)

# 红队 R54：重型接口（同步拉起 PowerShell/Defender 扫描、全量体检）并发/高频调用节流。
# 普通权限持有本地令牌可并发刷 /api/persist/scan、/api/sysaudit/run、/api/defguard/enforce 等，
# 让管理员服务同时拉起大量 pwsh/MpCmdRun 拖垮机器；按端点做冷却窗口，重复请求直接 429。
_HEAVY_GATE_LOCK = threading.Lock()
_HEAVY_LAST: dict[str, float] = {}


def _heavy_gate(name: str, cooldown: float) -> tuple[bool, float]:
    now = time.time()
    with _HEAVY_GATE_LOCK:
        last = float(_HEAVY_LAST.get(name) or 0.0)
        if now - last < cooldown:
            return False, max(0.0, cooldown - (now - last))
        _HEAVY_LAST[name] = now
        return True, 0.0


def _kill_guard_helpers() -> list:
    """立即结束本工具的守护辅助进程（watchdog / defguard / kill_prompt），用于“退出”时全部停掉。"""
    killed = []
    try:
        me = os.getpid()
        base = os.path.normcase(os.path.abspath(paths.PROGRAM_DIR)).replace("/", "\\")
        rec = os.path.normcase(os.path.join(paths.DATA_DIR, "recovery")).replace("/", "\\")
        for p in psutil.process_iter(["pid", "name"]):
            try:
                if p.info["pid"] == me:
                    continue
                nm = (p.info.get("name") or "").lower()
                if not nm.startswith("python"):
                    continue
                try:
                    cmd = psutil.Process(p.info["pid"]).cmdline()
                except Exception:
                    continue
                cl = (" ".join(cmd or [])).replace("/", "\\")
                low = os.path.normcase(cl)
                if (base in low or rec in low) and any(k in cl for k in ("watchdog.py", "defguard.py", "kill_prompt.py")):
                    psutil.Process(p.info["pid"]).kill()
                    killed.append(p.info["pid"])
            except Exception:
                pass
    except Exception:
        pass
    return killed


def _fast_stop(monitor=None) -> None:
    """点击退出后的立即停止：不等待看门狗/计划任务/HTTP 轮询，直接全部结束并强退主进程。"""
    try:
        os.makedirs(os.path.dirname(paths.PAUSE_FILE), exist_ok=True)
        with open(paths.PAUSE_FILE, "w", encoding="ascii") as _f:
            _f.write("stop %s pid=%d\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), os.getpid()))
    except Exception:
        pass
    try:
        if monitor is not None:
            monitor.running = False
    except Exception:
        pass
    try:
        _kill_guard_helpers()
    except Exception:
        pass
    for _fp in (paths.PORT_FILE, paths.TOKEN_FILE):
        try:
            os.remove(_fp)
        except Exception:
            pass

    def _bye():
        time.sleep(0.05)
        try:
            os._exit(0)
        except Exception:
            pass
    try:
        threading.Thread(target=_bye, daemon=True, name="fast-exit").start()
    except Exception:
        try:
            os._exit(0)
        except Exception:
            pass
    try:
        if monitor is not None:
            monitor.shutdown_selfdefense()
    except Exception:
        pass
    try:
        if monitor is not None:
            monitor._stop_etw()
    except Exception:
        pass


def _disclosure_info() -> dict:
    """给用户的透明披露：保护边界/当前风险提示（用户有权知道哪些能防、哪些防不住）。"""
    try:
        cfg = settings.get()
    except Exception:
        cfg = {}
    dev = bool(cfg.get("dev_mode"))
    entries = []
    try:
        entries = devtrust.load().get("entries") or []
    except Exception:
        pass
    is_admin = bool(winapi.is_admin())
    warnings = []
    if dev:
        warnings.append("开发者模式已开启：本地同用户令牌可调用 /api/dev/trust/add 添加整程序信任（告警清零），仅建议调试时临时开启。")
    if entries:
        warnings.append(f"当前有 {len(entries)} 条开发者白名单生效（每条最长 24 小时）；命中程序的全部告警会被清零。")
    if not is_admin:
        warnings.append("当前非管理员运行：ETW/ASR 强制/Sysmon 安装/自愈任务等增强能力不可用或受限。")
    return {
        "title": "保护边界与透明披露",
        "model": "纯用户态工具（无内核驱动、无 PPL）；管理员服务 + 计划任务自愈",
        "boundaries": [
            {"id": "B1", "title": "同权管理员可结束/修改",
             "detail": "管理员/SYSTEM 与工具同权，可强杀进程、删除任务、修改安装目录；自愈只能恢复未被破坏的部分，无法防御同权管理员。"},
            {"id": "B2", "title": "同用户本地令牌可读",
             "detail": "runtime_token.txt 对同用户进程可读，可调用控制类 API（开关受控文件夹访问、卸载/重装 Sysmon 等）；但无法借此获得管理员任意文件读写/杀进程能力。"},
            {"id": "B3", "title": "开发者模式会放宽检测",
             "detail": "dev_mode 开启时可用令牌把程序加入整程序信任（告警清零）；每条最长 24 小时、需显式确认，仅用于临时调试。"},
            {"id": "B4", "title": "无内核驱动/PPL",
             "detail": "无法像 Defender/卡巴斯基/360 在内核层拒绝管理员打开/注入；检测依赖轮询 + ETW + Sysmon + 静态规则预检，可能被新的免杀手法绕过。"},
            {"id": "B5", "title": "本地同用户可读程序状态",
             "detail": "GET /api/state 等只读接口依赖 Host/Origin 校验防浏览器跨源，但本机同用户进程可直接读取进程清单/命令行（同用户边界）。"},
        ],
        "current": {
            "admin": is_admin,
            "dev_mode": dev,
            "dev_trust_entries": len(entries),
            "token_readable": True,
            "kernel_driver": False,
            "protected_process": False,
            "dacl_hardening": "enabled（D:P(A;;GA;;;SY)(A;;GA;;;BA)）",
        },
        "warnings": warnings,
    }


def _load_instance_secret(workspace: str) -> str:
    """实例密钥：首次运行时生成并落盘，用于 /api/ping 的实例身份验证。"""
    p = os.path.join(workspace, "instance.secret")
    try:
        with open(p, "r", encoding="ascii") as f:
            s = f.read().strip()
        if s:
            return s
    except Exception:
        pass
    s = secrets.token_urlsafe(24)
    try:
        with open(p, "w", encoding="ascii") as f:
            f.write(s)
    except Exception:
        pass
    return s


INSTANCE_SECRET = _load_instance_secret(WORKSPACE)


class Monitor:
    # 进程扫描间隔默认值。
    # 2026-10-07 由 3.0 降到 1.0 —— 用户反馈"扫描速度太慢"。
    # 依据：实测单轮进程扫描 180–215 ms，3 秒一轮时**每轮有约 2.8 秒是空的**；
    # 改成 1 秒后每秒都有一次新快照，单核占用约 18%（原来约 9%），
    # 短命进程的漏报窗口也从 3 秒缩到 1 秒。
    # 想更激进可以用 --proc-interval 0.2（循环下限，约等于背靠背连续扫描）。
    PROC_INTERVAL_DEFAULT = 1.0

    def __init__(self, proc_interval: float = PROC_INTERVAL_DEFAULT,
                 artifact_interval: float = 180.0,
                 net_interval: float = netmon.DEFAULT_SAMPLE_INTERVAL,
                 net_duration: float = netmon.DEFAULT_DURATION,
                 net_enabled: bool = True):
        self.lock = threading.RLock()
        self.proc_interval = proc_interval
        self.artifact_interval = artifact_interval
        self.net_enabled = net_enabled
        self.net_duration = float(net_duration)

        self.procs: list[dict] = []
        self.artifacts: dict = {}
        self.artifact_findings: list[dict] = []
        self.sig_cache: dict[str, dict] = {}
        # 签名结果持久化：重启后只校验新增/变化的文件，不再把几百个文件重验一遍
        self._sig_file = paths.secure_state_file("sigcache.json")
        # F-006：签名校验的连续失败次数（path -> 次数）。
        # 失败结果**不进 sig_cache**（否则本会话永不重试），改用这个可恢复的计数：
        # 3 次以内下一轮自动重试，超过后不再重试但会在界面上显示出来。
        self._sig_failed: dict[str, int] = {}
        self.pending_sig: set[str] = set()
        self.deep_done: set[tuple] = set()
        # 白加黑模块扫描结论的持久化存储：key=(pid, create_time) -> 结论字典。
        # 进程扫描每轮会重建全新的 proc 字典（见 scan_processes），深扫追加在旧对象上的
        # X 系列 findings 会在下一轮被冲掉；这里把结论单独固化，供 _score_all 与 netmon
        # 跨轮复用，使网络页的「白加黑侧加载」信号稳定不闪烁。
        self.mod_scan: dict[tuple, dict] = {}
        self._deep_retry: dict[tuple, int] = {}   # 深度扫描"等签名结果"的复查次数
        # 深度扫描时"因模块尚未完成签名校验而挂起"的进程：key -> {待验模块路径}。
        # ⚠️ 这是"先验签后定罪"能真正成立的**唯一**依据（2026-10-08 修复）。
        #    在此之前，代码靠 `_deep_retry` 计时（重试 4 次 ≈ 4 秒）来猜"验完了没有"，
        #    而首次运行签名队列积压 647 个文件、按实测 297 ms/文件需要约 3 分钟 ——
        #    计时器必然先到期，于是把 48 个**已正确签名**的同目录 DLL
        #    （Edge / 微信 / WorkBuddy / 网易 UU / Intel DSA）全部定罪成白加黑，
        #    界面上"一片爆红"。改为由 _sig_worker 在签名结果到达时释放复查。
        self._deep_pending: dict[tuple, set[str]] = {}
        self.alerts: list[dict] = []
        self.known: dict[int, float] = {}       # pid -> create_time（用于识别新进程）
        self.first_seen_at = time.time()
        self.last_scan = 0.0
        self.last_artifact_scan = 0.0
        self.scan_ms = 0
        self.scan_count = 0
        self.running = True
        self.status = "初始化中"
        self.artifact_busy = False
        self.sig_busy = False
        self._running_jobs: set[str] = set()
        self.bind_addr = "127.0.0.1:?"
        self.integrity: dict = {}
        self.last_integrity = 0.0
        self.integrity_interval = 300.0
        self.artifact_whitelisted = 0
        # 短命进程快速观察器（H-03）。它只补"主循环每 1 秒采样之间"的空白，
        # 不替代主扫描；命中结果进同一份告警时间线，带 fast=True 标记。
        self.fast_alerts = 0
        self.fast_watcher = None

        # ---- 增强检测（红队第二轮）：ETW 内核事件 + 用户态内存/线程注入扫描 ----
        # ETW 需要管理员；memscan 在普通权限下也能扫当前用户的进程。
        self.etw = None
        self.mem_scanner = memscan.MemScanner(deep_budget_s=0.9)
        self.mem_facts: dict = {}       # (pid, create_time) -> 内存/线程事实
        self.image_facts: dict = {}     # (pid, create_time) -> [从可写目录加载的镜像路径]
        self.last_mem_scan = 0.0
        self._last_thread_scan = 0.0
        self.mem_scan_stats: dict = {}
        self.mem_interval = 45.0
        self.last_etw_attempt = 0.0
        self._etw_last_state = ""

        # ---- 网络心跳检测引擎 ----
        # ⚠️ 锁序约定（防死锁，改动时务必遵守）：
        #     netmon 线程可能在持 netmon.lock 时通过告警回调去拿 self.lock，
        #     因此**任何持有 self.lock 的地方都不得再去取 netmon.lock**。
        #     具体地：state() 先取 netmon 快照再进 self.lock；
        #     scan_processes() 在释放 self.lock 之后才推送进程索引。
        self.netmon = netmon.NetMonitor(sample_interval=net_interval) if net_enabled else None
        if self.netmon is not None:
            self.netmon.alert_sink = self._net_alert

        # 先把已知项文件建出来，再做完整性校验。
        # whitelist.json 位于 app/ 下、被基线覆盖；若首次启动时它还不存在，
        # 校验会报 removed → 界面显示"程序文件已被改动"（实测踩过）。
        try:
            whitelist.load()
        except Exception:
            pass

        # ---- 受监控文件 / 目录（2026-10-07 新增，见 watch.py）----
        # 与 integrity 的分工：integrity 管"我这个工具被动了"，
        # watch 管"用户指定的文件/目录被动了"。
        self.watch_interval = 60.0          # 监控目标每 60 秒比一次
        self.last_watch = 0.0
        self.watch_result: dict = {"findings": [], "targets": [], "stats": {}}
        # 去重键：同一条差异（同一个文件、同一种变化、同一个新哈希）
        # 只告警一次 —— 否则每 60 秒就往时间线塞一条，把真告警挤出去。
        self._watch_seen: set[str] = set()
        self.watch_busy = False
        self._last_beep = 0.0

        # ---- 超级敏感模式 · 恶意进程 10 秒确认窗 + 确认窗口期自保护 ----
        self._sd_done: dict = {}
        self._sd_prompt_proc = None
        self._sd_prompt_ticket = ""
        self._sd_lock = threading.RLock()
        self._sd_cooldown_until = 0.0

        # ---- Microsoft Defender 守护（强制开启 + 扫描看护 + 独立保护进程状态）----
        self.defguard_state = {
            "admin": False, "ok": False, "checked_at": 0.0, "status": "未检查",
            "service": False, "antivirus": False, "realtime": False,
            "behavior": False, "ioav": False, "tamper": False, "sig": "",
            "exclusions": 0, "enforced": 0, "last_enforce": 0.0, "last_error": "",
            "asr_count": 0, "asr_total": len(defguard.ASR_IDS), "asr_missing": [],
            "scan": {"state": "idle"}, "agent": {},
        }
        self._defguard_lock = threading.RLock()
        self._defguard_last_query = 0.0
        self._defguard_alerted = False
        self._defguard_scan_proc = None
        self._defguard_scan_loaded = False
        self._defguard_scan_meta = {"last_finish": 0.0, "last_result": "", "attempts": 0,
                                    "pid": 0, "started": 0.0}
        self._defguard_started_at = time.time()

        # ---- 免费增强：落盘监控/持久化面/DNS/Sysmon/安全体检/隔离区 ----
        self.fileguard = None
        self.persist_scanner = persist.PersistScanner()
        self.dnsmon = dnsmon.DnsMonitor()
        self.sysaudit_result = None
        self._aux_seen: dict[str, float] = {}
        self._aux_started_at = time.time()

        # 恢复上次已校验过的签名结果（按 mtime+size 校验，文件变了自动失效）
        try:
            self._load_sig_cache()
        except Exception:
            pass

    # ------------------------------------------------------------ 主循环
    def start(self):
        # 先把历史上发生过的「程序被改动 / 受监控文件被改动」读回时间线。
        # 为什么：告警原本只活在内存里，重启就没了 —— 而用户看到可疑情况时的
        # 第一反应常常就是"重启一下看看"，那一下正好把唯一的证据擦掉。
        # 有了日志文件，重启后取证链是连续的（README 反面清单第 5 条）。
        self._restore_alerts_from_log()
        try:
            self._selfdefense_init()
        except Exception:
            traceback.print_exc()
        auditlog.write("startup", "info", "监视器启动",
                       f"版本 {version.VERSION}  数据目录 {paths.DATA_DIR}")
        threading.Thread(target=self._loop, daemon=True, name="scan-loop").start()
        threading.Thread(target=self._sig_worker, daemon=True, name="sig-worker").start()
        threading.Thread(target=self._selfdefense_loop, daemon=True, name="selfdefense").start()
        threading.Thread(target=self._defguard_loop, daemon=True, name="defguard").start()
        threading.Thread(target=self._aux_loop, daemon=True, name="aux-guard").start()
        # H-03：200ms 快速观察短命进程，补主循环 1 秒采样的空档。
        try:
            self.fast_watcher = fastwatch.FastWatcher(self._fast_finding,
                                                      ctx_provider=self._ctx)
            self.fast_watcher.start()
        except Exception:
            traceback.print_exc()
            self.fast_watcher = None
        # 增强检测：管理员权限时启动内核事件实时采集（NT Kernel Logger）。
        # 非管理员/会话被占用时自动降级为仅用户态 memscan，不影响主功能。
        try:
            self._maybe_start_etw(force=True)
        except Exception:
            traceback.print_exc()
        # 「打开时自动扫描」：启动即开始一轮网络观测，无需用户点任何按钮。
        # 网络监控改为懒启动：用户点“重新检查”/打开网络页时才采样。
        # 启动即采样 120 秒对“只是打开看看”的用户是白耗 CPU。
        # （netmon 的采样线程由 /api/net/start 首次触发）

    # ------------------------------------------------------------ 超级敏感模式：恶意进程确认 + 自保护
    def _selfdefense_init(self):
        """启动时：载入已处理记录、认领清理、消费反制事件并清掉旧实例遗留的 pending。"""
        self._sd_done = selfdefense.load_done()
        selfdefense.prune_claims()
        events = selfdefense.drain_events()
        changed = False
        for ev in events:
            try:
                tgt = ev.get("target") or {}
                key = selfdefense.done_key(tgt.get("pid") or 0, tgt.get("create_time") or 0)
                self._sd_done[key] = {"decision": "retaliated", "ts": time.time()}
                changed = True
            except Exception:
                pass
        try:
            pend = selfdefense.get_pending()
            if pend and int(pend.get("main_pid") or 0) != os.getpid():
                tgt = pend.get("target") or {}
                key = selfdefense.done_key(tgt.get("pid") or 0, tgt.get("create_time") or 0)
                if key not in self._sd_done:
                    self._sd_done[key] = {"decision": "interrupted", "ts": time.time()}
                    changed = True
                selfdefense.clear_pending()
        except Exception:
            pass
        if changed:
            selfdefense.save_done(self._sd_done)
        for ev in events:
            self._selfdefense_alert_from_event(ev)

    def _selfdefense_alert_from_event(self, ev: dict):
        try:
            tgt = ev.get("target") or {}
            killed = ev.get("killed") or []
            desc = selfdefense.describe_killed(killed)
            ok = bool(ev.get("ok"))
            name = tgt.get("name") or "?"
            ts = float(ev.get("ts") or time.time())
            alert = {
                "time": time.strftime("%H:%M:%S", time.localtime(ts)),
                "ts": ts,
                "level": "high",
                "score": 90 if ok else 60,
                "name": "自保护反制：" + (("已强制关闭 " + name) if ok else "确认窗口期内工具被结束，已重新拉起"),
                "pid": int(tgt.get("pid") or 0),
                "ppid": 0, "parent": "", "self_pid": os.getpid(),
                "exe": tgt.get("exe") or "",
                "response": True, "selfdefense": True,
                "rules": [{
                    "id": "SDF",
                    "title": "确认窗口期内工具被结束后的自动反制",
                    "severity": "high",
                    "evidence": "触发进程：%s (PID %s)｜执行者：%s｜反制结果：%s" % (
                        name, tgt.get("pid"), ev.get("by") or "?", desc or "无存活嫌疑进程"),
                    "advice": ("说明有进程在 10 秒确认窗口期内强制结束了本工具。反制对象为本次确认的恶意进程"
                               "及其子进程 / 同期同目录严重嫌疑进程；若其实是你在任务管理器等工具里手动结束了"
                               "本工具，忽略本条即可。"),
                }],
                "text": "[自保护] 确认窗口期内工具被结束，已重新拉起" + ("并反制：" + desc if desc else "（嫌疑进程已不在）"),
            }
            with self.lock:
                self.alerts.insert(0, alert)
                del self.alerts[200:]
            try:
                auditlog.write("selfdefense", "high", "自保护反制（确认窗口期内被结束）",
                               "执行者：%s｜目标：%s (PID %s)｜结果：%s" % (
                                   ev.get("by") or "?", name, tgt.get("pid"), desc or "无存活嫌疑进程"))
            except Exception:
                pass
        except Exception:
            traceback.print_exc()

    def _selfdefense_loop(self):
        while self.running:
            try:
                self._selfdefense_tick()
            except Exception:
                traceback.print_exc()
            try:
                active = self._sd_prompt_proc is not None
            except Exception:
                active = False
            time.sleep(0.25 if active else 0.8)

    def _selfdefense_tick(self):
        now = time.time()
        with self._sd_lock:
            proc = self._sd_prompt_proc
            ticket = self._sd_prompt_ticket
        if proc is not None:
            try:
                rc = proc.poll()
            except Exception:
                rc = None
            if rc is not None:
                with self._sd_lock:
                    if self._sd_prompt_proc is proc:
                        self._sd_prompt_proc = None
                        self._sd_prompt_ticket = ""
                pend = selfdefense.get_pending()
                if (pend and ticket and str(pend.get("ticket")) == str(ticket)
                        and pend.get("active") and now <= float(pend.get("deadline") or 0) + 5.0):
                    self._selfdefense_abnormal_prompt_exit(pend)
                    return
        pend = selfdefense.get_pending()
        if (pend and pend.get("active") and int(pend.get("main_pid") or 0) == os.getpid()
                and now <= float(pend.get("deadline") or 0) + 5.0):
            wpid = int(pend.get("watchdog_pid") or 0)
            if wpid > 4 and not selfdefense.is_alive(wpid, float(pend.get("watchdog_ct") or 0)):
                self._selfdefense_watchdog_dead(pend)

    def _selfdefense_abnormal_prompt_exit(self, pend: dict):
        """弹窗进程没走 decision 就退出（被其他进程结束/异常崩溃）：反制并记入时间线。"""
        ticket = str(pend.get("ticket") or "")
        tgt = pend.get("target") or {}
        ev = selfdefense.retaliate(pend, by="main-prompt-closed", extra_own_pids=[os.getpid()])
        key = selfdefense.done_key(tgt.get("pid") or 0, tgt.get("create_time") or 0)
        self._sd_mark_done(key, "prompt_closed_retaliated" if ev.get("ok") else "prompt_closed")
        selfdefense.clear_pending(ticket, main_pid=os.getpid())
        self._sd_clear_prompt_refs(ticket)
        if not ev.get("already"):
            self._selfdefense_alert_from_event(ev)

    def _selfdefense_watchdog_dead(self, pend: dict):
        """确认窗口期内看门狗被结束：反制并补拉看门狗。"""
        ticket = str(pend.get("ticket") or "")
        tgt = pend.get("target") or {}
        ev = selfdefense.retaliate(pend, by="main-watchdog-closed", extra_own_pids=[os.getpid()])
        key = selfdefense.done_key(tgt.get("pid") or 0, tgt.get("create_time") or 0)
        self._sd_mark_done(key, "watchdog_closed_retaliated" if ev.get("ok") else "watchdog_closed")
        selfdefense.clear_pending(ticket, main_pid=os.getpid())
        self._sd_clear_prompt_refs(ticket)
        if not ev.get("already"):
            self._selfdefense_alert_from_event(ev)
        self._selfdefense_spawn_watchdog()

    def _selfdefense_spawn_watchdog(self):
        try:
            pyw = _pythonw_exe()
            wd = os.path.join(PROGRAM_DIR, "watchdog.py")
            if pyw and os.path.isfile(wd):
                _wd_p = subprocess.Popen([pyw, wd, "--run"], cwd=PROGRAM_DIR, env=paths.safe_python_env(),
                                 creationflags=CREATE_NO_WINDOW,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
                try:
                    winapi.harden_process_acl(_wd_p.pid)
                except Exception:
                    pass
        except Exception:
            traceback.print_exc()

    def _sd_clear_prompt_refs(self, ticket: str):
        with self._sd_lock:
            if self._sd_prompt_ticket == str(ticket):
                self._sd_prompt_proc = None
                self._sd_prompt_ticket = ""

    def _sd_mark_done(self, key: str, decision: str):
        try:
            self._sd_done[str(key)] = {"decision": str(decision), "ts": time.time()}
            selfdefense.save_done(self._sd_done)
        except Exception:
            traceback.print_exc()

    def _selfdefense_maybe_prompt(self, procs: list):
        if self._sd_prompt_proc is not None:
            return
        now = time.time()
        if now < self._sd_cooldown_until:
            return
        pend = selfdefense.get_pending()
        if pend and pend.get("active") and now <= float(pend.get("deadline") or 0) + 2.0:
            return
        if not selfdefense.armed():
            return
        own = set(winapi.own_child_create_times().keys()) | {os.getpid()}
        wd_pid, _wd_ct = selfdefense.watchdog_info()
        if wd_pid > 4:
            own.add(wd_pid)
        cand = None
        for p in sorted(procs or [], key=lambda x: -(float(x.get("score") or 0))):
            if not selfdefense.eligible(p, own_pids=own):
                continue
            key = selfdefense.done_key(p.get("pid"), p.get("create_time"))
            if key in self._sd_done:
                continue
            cand = p
            break
        if cand is None:
            return
        self._selfdefense_open_prompt(cand, procs, own)

    def _selfdefense_open_prompt(self, cand: dict, procs: list, own: set):
        target = selfdefense.target_from_proc(cand)
        key = selfdefense.done_key(target["pid"], target["create_time"])
        suspects = []
        try:
            tdir = os.path.normcase(str(target.get("dir") or os.path.dirname(target.get("exe") or ""))).rstrip("\\/")
            # 目标进程现存子进程先记下来（确认窗口期内目标先退出/被顶替时，子进程仍可被追责）
            try:
                tp = psutil.Process(int(target["pid"]))
                if abs(float(tp.create_time()) - float(target["create_time"])) <= 2.0:
                    for ch in tp.children(recursive=True):
                        try:
                            cname = ch.name() or ""
                            if cname.strip().lower() in selfdefense.PROTECTED_NAMES or ch.pid in own:
                                continue
                            cexe = ch.exe() or ""
                            suspects.append({
                                "pid": int(ch.pid), "create_time": float(ch.create_time()),
                                "name": cname, "exe": cexe, "dir": os.path.dirname(cexe),
                                "level": "child", "score": 0, "rules": [], "child_of": int(target["pid"]),
                            })
                        except Exception:
                            continue
            except Exception:
                pass
            if tdir:
                for p in procs or []:
                    try:
                        if int(p.get("pid") or 0) == target["pid"]:
                            continue
                        if not selfdefense.eligible(p, own_pids=own):
                            continue
                        pdir = os.path.normcase(str(p.get("dir") or os.path.dirname(p.get("exe") or ""))).rstrip("\\/")
                        if pdir == tdir:
                            suspects.append(selfdefense.target_from_proc(p))
                    except Exception:
                        continue
        except Exception:
            suspects = []
        wd_pid, wd_ct = selfdefense.watchdog_info()
        pend = selfdefense.make_pending(target, suspects=suspects, main_pid=os.getpid(),
                                        watchdog_pid=wd_pid, watchdog_ct=wd_ct)
        ticket = pend["ticket"]
        helper = os.path.join(APP_DIR, "kill_prompt.py")
        py = selfdefense.helper_python_exe()
        if not py or not os.path.isfile(helper):
            selfdefense.clear_pending(ticket)
            self._sd_mark_done(key, "prompt_failed")
            try:
                auditlog.write("selfdefense", "medium", "无法弹出恶意进程确认窗",
                               "找不到 python.exe 或 app/kill_prompt.py")
            except Exception:
                pass
            self._sd_cooldown_until = time.time() + 30.0
            return
        logf = None
        try:
            logf = open(selfdefense.PROMPT_LOG, "a", encoding="utf-8", errors="replace")
            logf.write("\n===== %s  ticket=%s target=%s pid=%s =====\n" % (
                time.strftime("%Y-%m-%d %H:%M:%S"), ticket, target.get("name"), target.get("pid")))
            logf.flush()
        except Exception:
            logf = subprocess.DEVNULL
        try:
            p = subprocess.Popen([py, "-X", "utf8", helper, ticket], cwd=PROGRAM_DIR,
                                 env=paths.safe_python_env(),
                                 creationflags=CREATE_NO_WINDOW, stdin=subprocess.DEVNULL,
                                 stdout=logf, stderr=logf)
            if logf not in (None, subprocess.DEVNULL):
                try:
                    logf.close()
                except Exception:
                    pass
            try:
                winapi._own_child_register(p.pid)
            except Exception:
                pass
            selfdefense.set_prompt_pid(ticket, p.pid)
            with self._sd_lock:
                self._sd_prompt_proc = p
                self._sd_prompt_ticket = ticket
            self._sd_cooldown_until = time.time() + 1.0
            try:
                auditlog.write("selfdefense", "high", "发现严重级进程，弹出 10 秒强制关闭确认窗",
                               "%s (PID %s) 评分 %s；命中：%s" % (
                                   target.get("name"), target.get("pid"), target.get("score"),
                                   "、".join((str(r.get("id") or "") + " " + str(r.get("title") or "")).strip()
                                            for r in (target.get("rules") or []))))
            except Exception:
                pass
        except Exception:
            traceback.print_exc()
            selfdefense.clear_pending(ticket)
            self._sd_mark_done(key, "prompt_failed")
            self._sd_cooldown_until = time.time() + 15.0

    def selfdefense_decision(self, ticket: str, action: str) -> dict:
        """弹窗助手提交决定：kill（核对 PID+创建时间后结束进程树）/ cancel / timeout。"""
        action = str(action or "").strip().lower()
        pend = selfdefense.get_pending()
        if not pend or str(pend.get("ticket") or "") != str(ticket or "") or not pend.get("active"):
            return {"ok": False, "msg": "该确认已失效或已处理"}
        # R33：只接受当前监视器实例创建、带合法 PID 的待确认记录（防止伪造 pending 文件触发结束进程）
        if int(pend.get("main_pid") or 0) != os.getpid():
            return {"ok": False, "msg": "该确认不属于当前监视器实例"}
        now = time.time()
        deadline = float(pend.get("deadline") or 0)
        tgt = pend.get("target") or {}
        key = selfdefense.done_key(tgt.get("pid") or 0, tgt.get("create_time") or 0)
        if action == "kill":
            if now > deadline + 3.0:
                return {"ok": False, "msg": "确认已超时"}
            own = {os.getpid(), int(pend.get("watchdog_pid") or 0), int(pend.get("prompt_pid") or 0)}
            own |= set(winapi.own_child_create_times().keys())
            res = selfdefense.kill_with_children(tgt.get("pid"), tgt.get("create_time"), own_pids=own)
            k_ok = bool(res.get("ok"))
            self._sd_mark_done(key, "killed" if k_ok else "kill_failed")
            selfdefense.clear_pending(str(ticket), main_pid=os.getpid())
            self._sd_clear_prompt_refs(str(ticket))
            kids = res.get("children") or []
            alert = {
                "time": time.strftime("%H:%M:%S"), "ts": time.time(),
                "level": "info" if k_ok else "medium", "score": 0,
                "name": ("已强制关闭高危进程：" if k_ok else "强制关闭高危进程未成功：") + str(tgt.get("name") or "?"),
                "pid": int(tgt.get("pid") or 0), "ppid": 0, "parent": "", "self_pid": os.getpid(),
                "exe": tgt.get("exe") or "", "response": True, "selfdefense": True,
                "rules": [{
                    "id": "SDF", "title": "用户确认强制关闭恶意进程",
                    "severity": "info" if k_ok else "medium",
                    "evidence": "确认后执行：%s" % (res.get("msg") or ""),
                    "advice": ("子进程一并结束 %d 个。" % len(kids)) if kids else "未发现/未结束子进程。",
                }],
                "text": "[自保护] " + (res.get("msg") or ""),
            }
            with self.lock:
                self.alerts.insert(0, alert)
                del self.alerts[200:]
            try:
                auditlog.write("selfdefense", "high" if k_ok else "medium",
                               "确认强制关闭高危进程", res.get("msg") or "")
            except Exception:
                pass
            return {"ok": True, "killed": k_ok, "msg": res.get("msg") or "",
                    "pid": int(tgt.get("pid") or 0), "children": kids}
        if action in ("cancel", "timeout"):
            self._sd_mark_done(key, action)
            selfdefense.clear_pending(str(ticket), main_pid=os.getpid())
            self._sd_clear_prompt_refs(str(ticket))
            try:
                auditlog.write("selfdefense", "info",
                               "已取消强制关闭确认" if action == "cancel" else "强制关闭确认超时自动取消",
                               "%s (PID %s)" % (tgt.get("name"), tgt.get("pid")))
            except Exception:
                pass
            return {"ok": True, "killed": False,
                    "msg": "已取消，未结束进程" if action == "cancel" else "已超时，未结束进程"}
        return {"ok": False, "msg": "未知动作"}

    def shutdown_selfdefense(self):
        """主进程正常退出时调用：清 pending（防止助手误判被攻击）并结束弹窗助手。"""
        try:
            selfdefense.clear_pending(main_pid=os.getpid())
        except Exception:
            pass
        with self._sd_lock:
            p = self._sd_prompt_proc
            self._sd_prompt_proc = None
            self._sd_prompt_ticket = ""
        if p is not None:
            try:
                p.terminate()
            except Exception:
                pass

    # ------------------------------------------------------------ Microsoft Defender 守护
    def _defguard_file(self) -> str:
        return os.path.join(WORKSPACE, "defguard_state.json")

    def _defguard_load(self):
        if self._defguard_scan_loaded:
            return
        self._defguard_scan_loaded = True
        d = selfdefense._read_json(self._defguard_file(), {})
        if isinstance(d, dict):
            self._defguard_scan_meta["last_finish"] = float(d.get("last_finish") or 0.0)
            self._defguard_scan_meta["last_result"] = str(d.get("last_result") or "")
            self.defguard_state["enforced"] = int(d.get("enforced") or 0)
            self.defguard_state["last_enforce"] = float(d.get("last_enforce") or 0.0)

    def _defguard_save(self):
        try:
            payload = {
                "last_finish": float(self._defguard_scan_meta.get("last_finish") or 0.0),
                "last_result": str(self._defguard_scan_meta.get("last_result") or ""),
                "enforced": int(self.defguard_state.get("enforced") or 0),
                "last_enforce": float(self.defguard_state.get("last_enforce") or 0.0),
            }
            tmp = self._defguard_file() + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self._defguard_file())
        except Exception:
            pass

    def _defguard_alert(self, level: str, name: str, evidence: str, advice: str):
        try:
            alert = {
                "time": time.strftime("%H:%M:%S"), "ts": time.time(),
                "level": level, "score": 90 if level in ("critical", "high") else 0,
                "name": name, "pid": 0, "ppid": 0, "parent": "", "self_pid": os.getpid(), "exe": "",
                "response": True, "defguard": True,
                "rules": [{"id": "DFG", "title": name, "severity": level,
                           "evidence": str(evidence)[:1200], "advice": advice}],
                "text": "[Defender 守护] " + str(evidence)[:240],
            }
            with self.lock:
                self.alerts.insert(0, alert)
                del self.alerts[200:]
        except Exception:
            pass

    def _defguard_alert_once(self, key: str, level: str, name: str, evidence: str, advice: str, cooldown: float = 300.0):
        """同类守护告警节流，避免刷屏掩盖别的告警。"""
        now = time.time()
        seen = getattr(self, "_defguard_seen", None)
        if seen is None:
            seen = {}
            self._defguard_seen = seen
        if now - float(seen.get(key) or 0.0) < cooldown:
            return
        seen[key] = now
        self._defguard_alert(level, name, evidence, advice)

    def _defguard_loop(self):
        try:
            self._defguard_load()
        except Exception:
            pass
        while self.running:
            try:
                self._defguard_tick()
            except Exception:
                traceback.print_exc()
            time.sleep(2.0)

    def _defguard_tick(self):
        now = time.time()
        # 三重互保：主进程也看护独立 Defender 守护进程与看门狗（被同时杀掉时由主进程补拉）
        try:
            if not os.path.isfile(paths.PAUSE_FILE) and bool(settings.get().get("guard", True)):
                if not defguard.agent_alive():
                    defguard.ensure_agent_running(register_pid=winapi._own_child_register)
                defguard.ensure_watchdog()
        except Exception:
            pass
        admin = winapi.is_admin()
        try:
            ag = defguard.read_agent()
        except Exception:
            ag = None
        with self._defguard_lock:
            self.defguard_state["agent"] = ag or {}
        if not admin:
            with self._defguard_lock:
                self.defguard_state.update({"admin": False, "ok": False, "checked_at": now,
                                            "status": "需管理员权限（当前无法强制开启 Microsoft Defender）"})
            return
        with self._defguard_lock:
            self.defguard_state["admin"] = True
        if now - self._defguard_last_query >= 20.0:
            self._defguard_last_query = now
            st = defguard.ps_query()
            self._defguard_apply_status(st, now)
        self._defguard_scan_tick(now)

    def _defguard_apply_status(self, st, now: float, manual: bool = False):
        if not isinstance(st, dict):
            with self._defguard_lock:
                self.defguard_state.update({"checked_at": now, "ok": False,
                                            "last_error": "查询 Microsoft Defender 状态失败（PowerShell 无输出或超时）",
                                            "status": "查询失败"})
            return
        service = bool(st.get("service"))
        antivirus = bool(st.get("antivirus"))
        realtime = bool(st.get("realtime"))
        behavior = bool(st.get("behavior"))
        ioav = bool(st.get("ioav"))
        asr_count, asr_missing = defguard.asr_status(st)
        asr_total = len(defguard.ASR_IDS)
        core_ok = bool(st.get("ok")) and service and antivirus and realtime and behavior and ioav
        asr_ok = not asr_missing
        ok = core_ok and asr_ok
        with self._defguard_lock:
            self.defguard_state.update({
                "checked_at": now, "service": service, "antivirus": antivirus, "realtime": realtime,
                "behavior": behavior, "ioav": ioav, "tamper": bool(st.get("tamper")),
                "sig": str(st.get("sig") or ""), "exclusions": int(st.get("exclusions") or 0),
                "services": st.get("services") or [], "last_error": str(st.get("error") or ""),
                "asr_count": asr_count, "asr_total": asr_total, "asr_missing": asr_missing,
            })
        if ok and not manual:
            with self._defguard_lock:
                self.defguard_state["ok"] = True
                self.defguard_state["status"] = ("防护正常（实时保护/行为监控/IOAV 已开启；ASR 内核规则 %d/%d 已启用）"
                                                 % (asr_count, asr_total))
            if self._defguard_alerted:
                self._defguard_alerted = False
            return
        # 被关闭/降级/手动要求强制开启 → 执行强制开启脚本（含重装 ASR 内核规则）
        res = defguard.ps_enforce()
        now2 = time.time()
        applied = set()
        if isinstance(res, dict):
            for x in res.get("asr_applied") or []:
                applied.add(str(x).lower())
        still_missing = [i for i in (asr_missing or []) if i.lower() not in applied] if isinstance(res, dict) else list(asr_missing or [])
        # 手动且原本就全开：脚本成功后视为全部已启用
        asr_ok2 = (not still_missing)
        en_core = bool(isinstance(res, dict) and res.get("ok"))
        en_ok = bool(en_core and asr_ok2)
        with self._defguard_lock:
            self.defguard_state["enforced"] = int(self.defguard_state.get("enforced") or 0) + 1
            self.defguard_state["last_enforce"] = now2
            self.defguard_state["checked_at"] = now2
            if isinstance(res, dict):
                self.defguard_state.update({
                    "ok": en_ok, "service": bool(res.get("service")), "antivirus": bool(res.get("antivirus")),
                    "realtime": bool(res.get("realtime")), "behavior": bool(res.get("behavior")),
                    "ioav": bool(res.get("ioav")), "tamper": bool(res.get("tamper")),
                    "asr_count": len(defguard.ASR_IDS) - len(still_missing),
                    "asr_total": len(defguard.ASR_IDS), "asr_missing": still_missing,
                    "last_error": str(res.get("error") or ""),
                    "last_enforce_result": {
                        "ok": en_ok, "policy_removed": res.get("policy_removed") or [],
                        "services": res.get("services") or [], "prefs": res.get("prefs") or [],
                        "asr_applied": res.get("asr_applied") or [], "asr_failed": res.get("asr_failed") or [],
                        "errors": res.get("errors") or [],
                    },
                })
            self.defguard_state["status"] = ("已强制开启并恢复" if en_ok else "强制恢复失败") + (
                "（原状态：防护/ASR 被关闭）" if not ok else "（手动立即强制开启）")
        self._defguard_save()
        evidence = ("检测到 Microsoft Defender 防护/ASR 被关闭或降级，已执行强制开启：服务=%s 实时保护=%s 防病毒=%s "
                    "行为监控=%s IOAV=%s；ASR 内核规则 %d/%d 已启用；退出状态：%s") % (
            self.defguard_state.get("service"), self.defguard_state.get("realtime"),
            self.defguard_state.get("antivirus"), self.defguard_state.get("behavior"),
            self.defguard_state.get("ioav"), self.defguard_state.get("asr_count"),
            self.defguard_state.get("asr_total"), "成功" if en_ok else (
                self.defguard_state.get("last_error") or ("ASR 未全部启用" if not asr_ok2 else "失败")))
        if not ok and not self._defguard_alerted:
            self._defguard_alerted = True
            self._defguard_alert("high", "Microsoft Defender 守护：防护/ASR 被关闭，已强制恢复" if en_ok
                                 else "Microsoft Defender 守护：防护/ASR 被关闭，强制恢复失败", evidence,
                                 "守护线程每 20 秒复查；抢修失败可能被篡改防护/第三方安全软件阻止，"
                                 "请打开 Windows 安全中心手动确认。")
        elif manual:
            self._defguard_alert("info" if en_ok else "high",
                                 "已手动强制开启 Microsoft Defender" if en_ok else "手动强制开启 Microsoft Defender 失败",
                                 evidence, "可在 Windows 安全中心查看当前防护状态。")
        try:
            auditlog.write("defguard", "high" if not en_ok or not ok else "info",
                           "Microsoft Defender 守护", evidence[:300])
        except Exception:
            pass

    def _defguard_start_scan(self, exe: str, now: float):
        try:
            outpath = os.path.join(WORKSPACE, "defguard_scan.log")
            try:
                outf = open(outpath, "wb")
            except Exception:
                outf = subprocess.DEVNULL
            try:
                p = subprocess.Popen([exe, "-Scan", "-ScanType", "1"], creationflags=CREATE_NO_WINDOW,
                                     stdin=subprocess.DEVNULL, stdout=outf, stderr=subprocess.STDOUT)
            finally:
                if outf not in (None, subprocess.DEVNULL):
                    try:
                        outf.close()
                    except Exception:
                        pass
            try:
                winapi._own_child_register(p.pid)
            except Exception:
                pass
            self._defguard_scan_proc = p
            meta = self._defguard_scan_meta
            meta["pid"] = p.pid
            meta["started"] = now
            with self._defguard_lock:
                self.defguard_state["scan"] = {
                    "state": "running", "pid": p.pid, "started": now,
                    "attempts": int(meta.get("attempts") or 0),
                    "last_finish": float(meta.get("last_finish") or 0.0),
                    "last_result": str(meta.get("last_result") or ""),
                }
            try:
                auditlog.write("defguard", "info", "Microsoft Defender 定期快速扫描已启动",
                               "MpCmdRun.exe -Scan -ScanType 1（守护线程看护，被终止会自动重启）")
            except Exception:
                pass
        except Exception as e:
            meta = self._defguard_scan_meta
            meta["last_finish"] = now
            meta["last_result"] = "启动失败：%s" % str(e)[:120]
            self._defguard_save()
            with self._defguard_lock:
                self.defguard_state["scan"] = {"state": "failed", "last_result": meta["last_result"],
                                               "last_finish": now}
            self._defguard_alert_once("scan_start_fail", "medium", "Microsoft Defender 扫描启动失败",
                                      meta["last_result"], "可能是 Defender 未就绪或被禁用；守护线程会继续尝试恢复。")

    def _defguard_scan_tick(self, now: float):
        proc = self._defguard_scan_proc
        meta = self._defguard_scan_meta
        if proc is not None:
            rc = proc.poll()
            if rc is None:
                with self._defguard_lock:
                    self.defguard_state["scan"] = {
                        "state": "running", "pid": proc.pid, "started": meta.get("started", 0.0),
                        "attempts": int(meta.get("attempts") or 0),
                        "last_finish": float(meta.get("last_finish") or 0.0),
                        "last_result": str(meta.get("last_result") or ""),
                    }
                return
            self._defguard_scan_proc = None
            try:
                raw = open(os.path.join(WORKSPACE, "defguard_scan.log"), "rb").read()
                out_txt = raw.decode("utf-8", "replace")
                if "\ufffd" in out_txt[:300] or not out_txt.strip():
                    try:
                        out_txt = raw.decode("mbcs", "replace")
                    except Exception:
                        pass
            except Exception:
                out_txt = ""
            try:
                if os.path.isfile(os.path.join(WORKSPACE, "defguard_scan.log")):
                    os.remove(os.path.join(WORKSPACE, "defguard_scan.log"))
            except Exception:
                pass
            kind = defguard.classify_scan_result(rc, out_txt)
            if kind == "busy":
                meta["last_finish"] = now
                meta["last_result"] = "已有 Microsoft Defender 扫描在进行（本轮不重复启动）"
                meta["attempts"] = 0
                self._defguard_save()
                with self._defguard_lock:
                    self.defguard_state["scan"] = {"state": "external", "pid": 0, "last_finish": now,
                                                   "attempts": 0, "last_result": meta["last_result"]}
                try:
                    auditlog.write("defguard", "info", "Defender 扫描看护",
                                   "检测到已有 Microsoft 扫描在进行，本轮不重复启动")
                except Exception:
                    pass
                return
            if kind in ("clean", "threat"):
                is_threat = (kind == "threat")
                meta["last_finish"] = now
                meta["last_result"] = ("完成（发现威胁，见 Windows 安全中心记录）" if is_threat
                                       else "完成（未发现威胁）")
                meta["attempts"] = 0
                self._defguard_save()
                with self._defguard_lock:
                    self.defguard_state["scan"] = {
                        "state": "done", "pid": 0, "last_finish": now, "attempts": 0,
                        "last_result": meta["last_result"],
                    }
                if is_threat:
                    self._defguard_alert_once("scan_threat", "high", "Microsoft Defender 快速扫描发现威胁",
                                              meta["last_result"],
                                              "请打开 Windows 安全中心查看并处理威胁。")
                try:
                    auditlog.write("defguard", "high" if is_threat else "info",
                                   "Microsoft Defender 定期快速扫描",
                                   meta["last_result"] + (("｜输出：" + out_txt.strip()[-200:]) if out_txt.strip() else ""))
                except Exception:
                    pass
                return
            # 被杀 / 异常退出：自动重试（注意：退出码 2 在并发扫描时也可能出现，已按输出/预检排除）
            meta["attempts"] = int(meta.get("attempts") or 0) + 1
            if meta["attempts"] <= defguard.SCAN_RETRY_MAX:
                self._defguard_alert_once(
                    "scan_retry", "high", "Microsoft Defender 扫描被中断，已自动重启",
                    "MpCmdRun 退出码 %s（疑似被终止/异常退出），第 %d 次自动重试" % (rc, meta["attempts"]),
                    "守护线程会重新拉起快速扫描；若屡次被终止，说明有进程在针对安全扫描。")
                try:
                    auditlog.write("defguard", "high", "Defender 扫描被中断，自动重启",
                                   "退出码 %s，第 %d 次" % (rc, meta["attempts"]))
                except Exception:
                    pass
                exe = defguard.find_scan_exe()
                if exe:
                    self._defguard_start_scan(exe, now)
                return
            meta["last_finish"] = now
            meta["last_result"] = "多次被中断（退出码 %s），已暂停本轮自动重试" % rc
            self._defguard_save()
            with self._defguard_lock:
                self.defguard_state["scan"] = {"state": "failed", "last_result": meta["last_result"],
                                               "last_finish": now, "attempts": meta["attempts"]}
            return
        # 没在扫描：按计划启动
        if not self.defguard_state.get("ok"):
            with self._defguard_lock:
                self.defguard_state["scan"] = {"state": "waiting", "last_finish": float(meta.get("last_finish") or 0.0),
                                               "last_result": str(meta.get("last_result") or "")}
            return
        exe = defguard.find_scan_exe()
        last_finish = float(meta.get("last_finish") or 0.0)
        due = (self._defguard_started_at + defguard.SCAN_FIRST_DELAY) if last_finish <= 0 \
            else (last_finish + defguard.SCAN_INTERVAL)
        if exe and now >= due:
            if defguard.mpcmdrun_running():
                meta["last_finish"] = now
                meta["last_result"] = "已有 Microsoft Defender 扫描在进行（本轮不重复启动）"
                meta["attempts"] = 0
                self._defguard_save()
                with self._defguard_lock:
                    self.defguard_state["scan"] = {"state": "external", "pid": 0, "last_finish": now,
                                                   "attempts": 0, "last_result": meta["last_result"]}
                try:
                    auditlog.write("defguard", "info", "Defender 扫描看护",
                                   "检测到已有 MpCmdRun/Defender 扫描在运行，本轮不重复启动也不打断")
                except Exception:
                    pass
                return
            self._defguard_start_scan(exe, now)
        else:
            with self._defguard_lock:
                self.defguard_state["scan"] = {
                    "state": "idle" if exe else "no-scanner", "next_due": due,
                    "last_finish": last_finish, "last_result": str(meta.get("last_result") or ""),
                    "attempts": int(meta.get("attempts") or 0),
                }

    def defguard_enforce_now(self) -> dict:
        if not winapi.is_admin():
            return {"ok": False, "msg": "需要管理员权限才能强制开启 Microsoft Defender"}
        self._defguard_last_query = time.time()
        st = defguard.ps_query()
        if not isinstance(st, dict):
            st = {"ok": False, "error": "查询 Defender 状态无输出，直接执行强制开启脚本"}
        self._defguard_apply_status(st, time.time(), manual=True)
        ok = bool(self.defguard_state.get("ok"))
        return {
            "ok": ok,
            "msg": "已强制开启并恢复 Microsoft Defender 防护" if ok else
                   ("强制开启失败：" + (self.defguard_state.get("last_error") or "见状态")),
            "status": self.defguard_status(),
        }

    def defguard_status(self) -> dict:
        with self._defguard_lock:
            d = dict(self.defguard_state)
        try:
            d["agent"] = defguard.read_agent() or d.get("agent") or {}
            d["agent_alive"] = defguard.agent_alive()
        except Exception:
            pass
        return d

    def _restore_alerts_from_log(self):
        """把安全类历史事件还原成时间线条目（只还原"重要且低频"的那几类）。

        ⚠️ 只还原安全事件，**不还原进程告警** —— 进程告警数量大且时效性强，
        把昨天的几百条搬回今天的界面，只会让人对时间线脱敏。
        """
        KINDS = {"integrity", "watch", "whitelist"}
        try:
            recs = auditlog.tail(400)
        except Exception:
            return
        restored = []
        for r in recs:
            if r.get("kind") not in KINDS:
                continue
            restored.append({
                "time": (r.get("time") or "")[-8:],
                "ts": r.get("ts") or 0,
                "level": r.get("level") or "medium",
                "score": 100 if r.get("level") == "critical" else 60,
                "name": r.get("title") or "历史安全事件",
                "pid": 0,
                "exe": r.get("detail") or "",
                "from_log": True,          # 界面据此标注「来自日志（重启前）」
                # 来源类别：界面/服务端据此判断"这条历史事件描述的问题是否已不存在"。
                # 目前只对 integrity 做判断（当前状态可以直接重算），
                # watch 由 check_watch 独立重检，不需要在这里推断。
                "log_kind": r.get("kind"),
                "rules": [{"id": "LOG", "title": r.get("title") or "",
                           "severity": r.get("level") or "medium",
                           "evidence": r.get("detail") or ""}],
                "text": "（重启前的记录，来自本地安全日志）" + (r.get("detail") or ""),
            })
        restored.sort(key=lambda x: x.get("ts") or 0, reverse=True)
        with self.lock:
            self.alerts.extend(restored[:80])
            self.alerts.sort(key=lambda x: x.get("ts") or 0, reverse=True)
            self.alerts_from_log = len(restored[:80])

    def _alerts_for_ui(self) -> list[dict]:
        """给界面的告警列表 —— 顺便标注历史条目是否**已恢复**。

        ⚠️ 为什么必须标（2026-10-08 实测）：

        `_restore_alerts_from_log()` 把历史安全事件还原进时间线，**保留原始
        level**（可能是 critical）。若那条事件描述的问题**现在已经不存在**
        ——例如程序文件是被用户自己更新过、并已重建基线——界面却仍把它画成
        一条 critical，就会与顶栏「目前没问题」、KPI「0 严重」、
        安全状态「✓ 文件完整性正常」**同屏自相矛盾**。

        实测后果：一条 11:08 的迁移期误报在界面上挂了整整一天，
        用户据此判断"程序完整性异常"，而实际代码完好。

        判定规则：历史条目 + 来源是 integrity + **当前**完整性状态为 ok
        → 标 `resolved`。当前状态由 check_integrity 独立重算，
        所以这个标注不会掩盖任何**仍然存在**的问题。
        """
        integ_ok = (self.integrity or {}).get("status") == "ok"
        out = []
        for a in self.alerts:
            if a.get("from_log") and a.get("log_kind") == "integrity" and integ_ok:
                b = dict(a)
                b["resolved"] = True
                out.append(b)
            else:
                out.append(a)
        return out

    def _loop(self):
        # 首轮顺序（2026-10-07 调整）：完整性 → **进程** → 系统痕迹（后台）
        #
        # 原来顺序是 完整性 → 系统痕迹 → 进程。而界面窗口要等到
        # summary.scan_count >= 1 才弹出（见 main._open_when_ready），
        # 于是用户必须先等"系统痕迹扫完"（本机实测约 5.6 秒，含一次
        # PowerShell 启动）才能看到窗口 —— 这就是"打开程序要等好久"的来源。
        # 改成先扫进程：冷启动单轮约 2.5 秒（首次枚举进程句柄的一次性开销），
        # 窗口 3 秒内就有数据；系统痕迹与签名校验都改后台补齐，不阻塞首屏。
        self._safe(self.check_integrity)
        self._safe(self.scan_processes)
        self._spawn_once("artifact", self.scan_artifacts)
        while self.running:
            t0 = time.time()
            self._safe(self.scan_processes)
            if time.time() - self.last_artifact_scan > self.artifact_interval:
                self._spawn_once("artifact", self.scan_artifacts)
            if time.time() - self.last_integrity > self.integrity_interval:
                self._spawn_once("integrity", self.check_integrity)
            if time.time() - self.last_watch > self.watch_interval:
                self._spawn_once("watch", self.check_watch)
            # 增强检测：周期内存/线程扫描（低配下自动降频）；ETW 掉线则每 60s 尝试拉起
            _eff = settings.effective()
            _mem_iv = 300.0 if _eff.get("lowfreq") else (180.0 if _eff.get("lite") else 90.0)
            self.mem_interval = _mem_iv
            if time.time() - self.last_mem_scan > _mem_iv:
                self._spawn_once("mem", self._memscan_cycle)
            if winapi.is_admin() and time.time() - self.last_etw_attempt > 60.0:
                self._maybe_start_etw(force=False)
            # 超级敏感模式：保持网络心跳观测常开（否则自动断网联动永远不会被触发）
            try:
                if settings.load().get("sensitive") and self.netmon is not None:
                    if not getattr(self.netmon, "started", False):
                        self.netmon.start()
                    _sess = getattr(self.netmon, "session", None)
                    if not _sess or _sess.get("phase") != "collecting":
                        self.netmon.start_session(7200.0, auto=True)
            except Exception:
                traceback.print_exc()
            time.sleep(max(0.2, self.proc_interval - (time.time() - t0)))

    # ------------------------------------------------------------ 增强检测（内核事件 / 内存扫描）
    def _maybe_start_etw(self, force: bool = False):
        now = time.time()
        if self.etw is not None and self.etw.status().get("running"):
            return
        if not force and now - self.last_etw_attempt < 60.0:
            return
        self.last_etw_attempt = now
        if not winapi.is_admin():
            return
        if self.etw is None:
            self.etw = etw.EtwMonitor(on_process=self._on_etw_process,
                                      on_thread=self._on_etw_thread,
                                      on_image=self._on_etw_image)
        ok = False
        try:
            ok = bool(self.etw.start())
        except Exception:
            traceback.print_exc()
            ok = False
        st = self.etw.status()
        sig = str(st.get("state", "")) + ":" + str(st.get("reason") or "")
        if sig != self._etw_last_state:
            self._etw_last_state = sig
            try:
                if ok:
                    auditlog.write("enhanced", "info", "内核事件监控已启用",
                                   "NT Kernel Logger 实时采集：进程 / 线程 / 镜像加载")
                else:
                    auditlog.write("enhanced", "info", "内核事件监控未启用",
                                   str(st.get("reason") or "未知原因"))
            except Exception:
                pass

    def _stop_etw(self):
        try:
            if self.etw is not None:
                self.etw.stop()
        except Exception:
            traceback.print_exc()

    @staticmethod
    def _query_proc_image(pid: int) -> str:
        """进程还活着时取完整可执行路径（普通权限只能取同用户进程）。"""
        try:
            import ctypes
            import ctypes.wintypes as wt
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
            k32.OpenProcess.restype = wt.HANDLE
            k32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR,
                                                       ctypes.POINTER(wt.DWORD)]
            k32.QueryFullProcessImageNameW.restype = wt.BOOL
            k32.CloseHandle.argtypes = [wt.HANDLE]
            h = k32.OpenProcess(0x1000, False, pid)      # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                return ""
            try:
                buf = ctypes.create_unicode_buffer(1024)
                sz = wt.DWORD(1024)
                if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(sz)):
                    return buf.value
                return ""
            finally:
                k32.CloseHandle(h)
        except Exception:
            return ""

    def _on_etw_process(self, pid: int, ppid: int, image_name: str, cmdline: str):
        """ETW 进程启动事件：几毫秒级实时评分，专抓 1 秒内退出的短命进程。"""
        try:
            if pid <= 4 or pid == os.getpid():
                return
            own = winapi.own_child_create_times()
            if pid in own:
                return
            image_name = str(image_name or "")
            exe = image_name or self._query_proc_image(pid)
            # Kernel-Process 的 ProcessStart 事件不带命令行：进程还活着就顺手读一次
            # （绝大多数短命进程在事件到达时仍存活几十~几百毫秒）。
            cmdline = str(cmdline or "")
            if exe and not cmdline:
                try:
                    import psutil as _ps
                    _pr = _ps.Process(pid)
                    cmdline = " ".join(_pr.cmdline() or [])
                except Exception:
                    pass
            name = os.path.basename(exe) if exe else os.path.basename(image_name)
            if not name:
                name = image_name or "?"
            with self.lock:
                parent = next((p for p in self.procs if p["pid"] == ppid), None)
                sig = self.sig_cache.get(exe.lower()) if exe else None
                if exe and not sig:
                    self.pending_sig.add(exe)
            sig = dict(sig) if sig else {"kind": "unknown"}
            p = {
                "pid": pid, "ppid": ppid, "name": name, "exe": exe,
                "dir": os.path.dirname(exe) if exe else "",
                "ext": os.path.splitext(name)[1].lower(),
                "cmdline": (cmdline or "").split(), "cmdline_str": cmdline or "",
                "cmdline_loaded": True, "cmdline_denied": False,
                "username": (parent or {}).get("username", ""),
                "parent_name": (parent or {}).get("name", ""),
                "create_time": time.time(), "rss_mb": 0, "threads": 0, "status": "",
                "cpu": 0, "signature": sig, "connections": [],
            }
            with self.lock:
                ctx = self._ctx()
                try:
                    fs = rules.rules_process(p, ctx)
                except Exception:
                    fs = []
                try:
                    fs.extend(rules.etw_early_findings(p))
                except Exception:
                    pass
                try:
                    rules.apply_sensitivity(fs, bool(settings.load().get("sensitive")))
                except Exception:
                    pass
                if settings.load().get("dev_mode"):
                    try:
                        if devtrust.match_any(p):
                            fs = []
                    except Exception:
                        pass
                if fs:
                    try:
                        fs, _dropped = whitelist.filter_findings(
                            fs, p, whitelist.load(), integrity_ok=self._whitelist_integrity_ok())
                    except Exception:
                        pass
                score, level = rules.score_findings(fs)
                if not fs or level not in ("critical", "high", "medium"):
                    return
                for a in self.alerts[:80]:
                    if a.get("etw") and a.get("pid") == pid and time.time() - (a.get("ts") or 0) < 12:
                        return
                p["findings"] = fs
                p["score"] = score
                p["level"] = level
                self._push_alert(p, etw=True)
                del self.alerts[200:]
        except Exception:
            traceback.print_exc()

    def _quick_pid_threads(self, pid: int):
        """对一个进程做一次完整线程枚举（ETW 发现可疑线程时调用，拿到该进程全部非镜像线程数）。"""
        try:
            tids = memscan._threads_snapshot().get(pid) or []
            if not tids:
                return []
            h = memscan.k32.OpenProcess(memscan.PROCESS_QUERY_INFORMATION | memscan.PROCESS_VM_READ,
                                        False, pid)
            if not h:
                return None
            try:
                mods = memscan.proc_modules(h)
                if mods is None:
                    return None
                return memscan._scan_threads(h, mods, tids)
            finally:
                try:
                    memscan.k32.CloseHandle(h)
                except Exception:
                    pass
        except Exception:
            return None

    def _on_etw_thread(self, pid: int, tid: int, addr: int, region: dict):
        """ETW 线程启动事件：Win32StartAddr 不在任何模块 → 疑似远程线程 / Shellcode 注入。"""
        try:
            if pid <= 4 or pid == os.getpid():
                return
            region = region or {}
            item = {"tid": tid, "addr": addr, "base": region.get("base", 0),
                    "size": region.get("size", 0), "protect": region.get("protect", -1),
                    "protect_zh": region.get("protect_zh", "未知"), "type": 0, "state": 0,
                    "executable": bool(region.get("executable")),
                    "private": bool(region.get("private"))}
            # 先在锁外做一次该进程的全量线程快照：像 ESurfingSvr 这类自带加壳/JIT 的
            # 正规软件常有 3 个以上这类线程（只算 info 提示）；而真正的远程线程注入
            # 通常只有 1~2 个线程。用全量计数避免把前者误报成「留意」。
            quick = self._quick_pid_threads(pid)
            if quick is None:
                return          # 打不开/枚举失败：无依据，不判定
            with self.lock:
                proc = next((p for p in self.procs if p["pid"] == pid), None)
                stub = False
                if proc is None:
                    # 新进程还没进 1~2 秒一次的进程快照：用 psutil 现建一条临时记录，
                    # 线索按 (pid, create_time) 存下；下一次主扫描会用同一个 create_time 接上。
                    try:
                        import psutil as _ps
                        _pp = _ps.Process(pid)
                        _exe = _pp.exe() or ""
                        _nm = _pp.name() or os.path.basename(_exe)
                        _ct = _pp.create_time()
                        _sig = self.sig_cache.get(_exe.lower()) if _exe else None
                        if _exe and not _sig:
                            self.pending_sig.add(_exe)
                        proc = {"pid": pid, "ppid": _pp.ppid(), "name": _nm, "exe": _exe,
                                "dir": os.path.dirname(_exe),
                                "ext": os.path.splitext(_nm)[1].lower(),
                                "cmdline": [], "cmdline_str": "", "cmdline_loaded": False,
                                "username": "", "parent_name": "", "create_time": _ct,
                                "rss_mb": 0, "threads": 0, "status": "", "cpu": 0,
                                "signature": dict(_sig) if _sig else {"kind": "unknown"},
                                "connections": []}
                        stub = True
                    except Exception:
                        return
                key = (pid, proc.get("create_time"))
                fact = self.mem_facts.setdefault(key, {})
                lst = fact.setdefault("threads_outside", [])
                before = {(x.get("tid"), x.get("addr")) for x in lst}
                items = list(quick)
                if not any(x.get("addr") == addr and x.get("tid") == tid for x in items):
                    if item.get("protect", -1) >= 0:
                        items.append(item)
                if not items:
                    return
                added = 0
                for x in items:
                    k = (x.get("tid"), x.get("addr"))
                    if k not in before and len(lst) < 64:
                        lst.append(x)
                        before.add(k)
                        added += 1
                fact["ts"] = time.time()
                if added == 0 and quick is not None:
                    return
                n_out = len(lst)
                if stub:
                    fs = rules.memory_findings(proc, fact)
                    try:
                        rules.apply_sensitivity(fs, bool(settings.load().get("sensitive")))
                    except Exception:
                        pass
                    if settings.load().get("dev_mode"):
                        try:
                            if devtrust.match_any(proc):
                                fs = []
                        except Exception:
                            pass
                    if fs:
                        try:
                            fs, _dr = whitelist.filter_findings(
                                fs, proc, whitelist.load(),
                                integrity_ok=self._whitelist_integrity_ok())
                        except Exception:
                            pass
                    proc["findings"] = fs
                    proc["score"], proc["level"] = rules.score_findings(fs)
                else:
                    self._score_all()
                lv = proc.get("level")
                # 可信进程仅有 1~2 个非镜像线程 → 留意但也要进时间线；>=3 个（自带运行时形态）只提示
                if lv in ("critical", "high") or (lv == "medium" and n_out <= 2):
                    for a in self.alerts[:80]:
                        if a.get("pid") == pid and time.time() - (a.get("ts") or 0) < 60 \
                                and any(r.get("id") == "P032" for r in (a.get("rules") or [])):
                            return
                    self._push_alert(proc, etw=True)
                    del self.alerts[200:]
        except Exception:
            traceback.print_exc()

    def _on_etw_image(self, pid: int, path: str, base: int, size: int, rawpath: str = ""):
        """ETW 镜像加载事件：从 Public/Temp/Downloads 加载的 DLL 记入事实，签名完成后由 _score_all 定罪。"""
        try:
            if not path or not pid or pid == os.getpid():
                return
            ext = os.path.splitext(path)[1].lower()
            if ext not in (".dll", ".ocx"):
                return
            with self.lock:
                if path.lower() not in self.sig_cache:
                    self.pending_sig.add(path)
                proc = next((p for p in self.procs if p["pid"] == pid), None)
                ct = proc.get("create_time") if proc else None
                if ct is None:
                    try:
                        import psutil as _ps
                        ct = _ps.Process(pid).create_time()
                    except Exception:
                        return
                key = (pid, ct)
                lst = self.image_facts.setdefault(key, [])
                if path not in lst:
                    lst.append(path)
                    if len(lst) > 32:
                        del lst[32:]
        except Exception:
            traceback.print_exc()

    def _memscan_cycle(self):
        with self.lock:
            snap = [(p["pid"], p.get("name") or "", p.get("create_time")) for p in self.procs]
        if not snap:
            self.last_mem_scan = time.time()
            return
        skip = {os.getpid()} | set(winapi.own_child_create_times().keys())
        # 优先深度扫描「可疑/未签名/可写目录」进程：正常的签名进程排在后面轮转。
        with self.lock:
            _prio = {}
            for p in self.procs:
                ex = (p.get("exe") or "")
                pv = 0
                if p.get("level") not in (None, "clean"):
                    pv = 2
                elif ex and rules.in_dirs(ex, iocs.WRITABLE_DIRS):
                    pv = 2
                elif rules.sig_kind(p) not in ("ok", "packaged"):
                    pv = 1
                _prio[p["pid"]] = pv
        snap.sort(key=lambda x: -_prio.get(x[0], 0))
        plist = [{"pid": pid, "name": nm, "create_time": ct} for pid, nm, ct in snap]
        # ETW 运行中：新线程由内核事件实时覆盖，不再每轮枚举全部线程（省 CPU）；
        # 每 10 分钟补一次全量线程扫描，覆盖 ETW 启动前就存在 / 事件漏掉的线程。
        etw_on = bool(self.etw is not None and self.etw.status().get("running"))
        now0 = time.time()
        do_threads = (not etw_on) or (now0 - self._last_thread_scan > 600.0)
        if do_threads:
            self._last_thread_scan = now0
        try:
            res = self.mem_scanner.scan(plist, skip_pids=skip, deep_slice=48,
                                        check_threads=do_threads)
        except Exception:
            traceback.print_exc()
            self.last_mem_scan = time.time()
            return
        now = time.time()
        with self.lock:
            ctimes = {pid: ct for pid, _n, ct in snap}
            alive = {(pid, ct) for pid, ct in ctimes.items()}
            for k in list(self.mem_facts.keys()):
                if k not in alive:
                    self.mem_facts.pop(k, None)
            for k in list(self.image_facts.keys()):
                if k not in alive:
                    self.image_facts.pop(k, None)
            touched = set()
            for pid, fact in (res.get("facts") or {}).items():
                ct = ctimes.get(pid)
                if ct is None:
                    continue
                key = (pid, ct)
                cur = dict(self.mem_facts.get(key) or {})
                if fact.get("threads_outside"):
                    seen = {(x.get("tid"), x.get("addr"))
                            for x in (cur.get("threads_outside") or [])}
                    lst = list(cur.get("threads_outside") or [])
                    for x in fact["threads_outside"]:
                        if (x.get("tid"), x.get("addr")) not in seen:
                            lst.append(x)
                    cur["threads_outside"] = lst[:64]
                if fact.get("mem"):
                    cur["mem"] = fact["mem"]
                cur["ts"] = now
                self.mem_facts[key] = cur
                touched.add(pid)
            self.mem_scan_stats = dict(res.get("stats") or {})
            self.last_mem_scan = now
            if not touched:
                return
            try:
                self._score_all()
            except Exception:
                traceback.print_exc()
            for p in self.procs:
                if p["pid"] not in touched or p.get("level") not in ("critical", "high"):
                    continue
                ids = {f.get("rule_id") for f in (p.get("findings") or [])}
                if not (ids & {"P032", "P033"}):
                    continue
                dup = False
                for a in self.alerts[:80]:
                    if a.get("pid") == p["pid"] and time.time() - (a.get("ts") or 0) < 60 \
                            and any(r.get("id") in ("P032", "P033") for r in (a.get("rules") or [])):
                        dup = True
                        break
                if not dup:
                    self._push_alert(p, source="mem")
                    del self.alerts[200:]

    # ------------------------------------------------------------ 免费增强辅助（落盘/持久化/DNS/Sysmon/体检）
    def _aux_alert(self, level: str, name: str, evidence: str, advice: str = "",
                   rule_id: str = "AUX", tag: str = "增强", key: str = "", cooldown: float = 600.0) -> bool:
        try:
            now = time.time()
            dk = str(key or (str(rule_id) + "|" + str(name) + "|" + str(evidence)[:160]))
            seen = getattr(self, "_aux_seen", None)
            if seen is None:
                seen = {}
                self._aux_seen = seen
            if cooldown > 0 and now - float(seen.get(dk) or 0.0) < cooldown:
                return False
            seen[dk] = now
            if len(seen) > 800:
                for k in sorted(seen, key=lambda x: seen.get(x, 0))[:300]:
                    seen.pop(k, None)
            lvl = level if level in ("critical", "high", "medium", "low", "info") else "medium"
            score = {"critical": 100, "high": 85, "medium": 60, "low": 35, "info": 10}.get(lvl, 60)
            ev = str(evidence or "")[:1200]
            alert = {
                "time": time.strftime("%H:%M:%S"), "ts": now, "level": lvl, "score": score,
                "name": str(name)[:160], "pid": 0, "ppid": 0, "parent": "",
                "self_pid": os.getpid(), "exe": ev[:260], "aux": tag,
                "rules": [{"id": str(rule_id), "title": str(name)[:160], "severity": lvl,
                           "evidence": ev, "advice": str(advice or "")[:600]}],
                "text": f"[{tag}] {name} · {ev[:200]}",
            }
            with self.lock:
                self.alerts.insert(0, alert)
                del self.alerts[200:]
            try:
                auditlog.write("enhance", lvl, str(name)[:120], ev[:300])
            except Exception:
                pass
            return True
        except Exception:
            return False

    def _fileguard_on_result(self, res: dict):
        try:
            lvl = res.get("level") or "clean"
            if lvl not in ("medium", "high", "critical"):
                return
            rs = res.get("reasons") or []
            lines = [f"文件：{res.get('path')}", f"来源：{res.get('source')} · 评分 {res.get('score')}（{lvl}）"]
            if res.get("sha256"):
                lines.append(f"SHA-256：{res.get('sha256')}")
            sig = res.get("signature") or {}
            if sig:
                lines.append(f"签名：{sig.get('status_zh') or sig.get('kind')} {sig.get('cn') or sig.get('signer') or ''}".strip())
            for r in rs[:8]:
                lines.append(f"[{r.get('rule_id')}] {r.get('title')}：{r.get('evidence')}")
            ev = "\n".join(lines)[:1500]
            rid = str((rs[0] or {}).get("rule_id") or "FG") if rs else "FG"
            self._aux_alert(lvl, f"文件落盘告警：{res.get('name')}（{res.get('source')}）", ev,
                            "可在「文件落盘防护」面板中隔离该文件（不会自动删除）；如确认是本人下载的安全软件可忽略。",
                            rule_id=rid, tag="文件落盘",
                            key=f"fileguard|{os.path.normcase(str(res.get('path') or ''))}|{res.get('sha256')}",
                            cooldown=3600.0)
        except Exception:
            traceback.print_exc()

    def _refresh_sysaudit(self):
        try:
            with self._defguard_lock:
                dg = dict(self.defguard_state or {})
            self.sysaudit_result = sysaudit.audit(dg)
        except Exception as e:
            self.sysaudit_result = {"ok": False, "checked_at": time.time(), "error": repr(e),
                                    "counts": {}, "items": [], "fixable": []}

    def _aux_loop(self):
        if self.fileguard is None:
            try:
                self.fileguard = fileguard.FileGuard(on_finding=self._fileguard_on_result, run_defender=True)
                self.fileguard.start()
            except Exception:
                traceback.print_exc()
                self.fileguard = None
        last_persist = 0.0
        last_dns = 0.0
        last_sysmon = 0.0
        last_audit = 0.0
        while self.running:
            now = time.time()
            try:
                if now - last_persist >= 45.0:
                    last_persist = now
                    for f in self.persist_scanner.poll():
                        if f.get("level") not in ("medium", "high", "critical"):
                            continue
                        self._aux_alert(f.get("level", "medium"), f.get("title", "持久化面变更"),
                                        f.get("evidence", ""), f.get("advice", ""),
                                        rule_id=f.get("rule_id", "PS"), tag="持久化",
                                        key=str(f.get("rule_id", "")) + "|" + str(f.get("evidence", ""))[:200],
                                        cooldown=3600.0)
            except Exception:
                traceback.print_exc()
            try:
                if now - last_dns >= 15.0:
                    last_dns = now
                    for f in self.dnsmon.poll():
                        self._aux_alert(f.get("level", "high"), f.get("title", "DNS 命中 IOC"),
                                        f.get("evidence", ""), f.get("advice", ""),
                                        rule_id=f.get("rule_id", "DNS001"), tag="DNS 域名",
                                        key=f.get("rule_id", "DNS001") + "|" + f.get("domain", ""), cooldown=3600.0)
            except Exception:
                traceback.print_exc()
            try:
                if now - last_sysmon >= 20.0:
                    last_sysmon = now
                    for f in sysmon_guard.poll_events():
                        self._aux_alert(f.get("level", "medium"), f.get("title", "Sysmon 事件"),
                                        f.get("evidence", ""), f.get("advice", ""),
                                        rule_id=f.get("rule_id", "SM"), tag="Sysmon",
                                        key=f.get("rule_id", "SM") + "|" + str(f.get("evidence", ""))[:160],
                                        cooldown=1800.0)
            except Exception:
                traceback.print_exc()
            try:
                dg_checked = bool((self.defguard_state or {}).get("checked_at"))
                if (self.sysaudit_result is None and (dg_checked or now - self._aux_started_at > 40.0)) \
                        or (last_audit and now - last_audit >= 300.0):
                    last_audit = now
                    self._refresh_sysaudit()
            except Exception:
                traceback.print_exc()
            time.sleep(1.0)

    def _enhanced_status(self) -> dict:
        admin = winapi.is_admin()
        if self.etw is not None:
            etw_st = self.etw.status()
        else:
            etw_st = {"state": "unavailable" if not admin else "idle", "running": False,
                      "reason": "未以管理员权限运行" if not admin else "", "stats": {}}
        if not admin and not etw_st.get("running"):
            etw_st = dict(etw_st)
            etw_st["state"] = "unavailable"
            etw_st["reason"] = "未以管理员权限运行"
        return {
            "admin": admin,
            "etw": etw_st,
            "memscan": {
                "last_scan": self.last_mem_scan,
                "interval": self.mem_interval,
                "stats": self.mem_scan_stats,
                "facts": len(self.mem_facts),
                "image_facts": len(self.image_facts),
            },
            "defguard": self.defguard_status(),
            "fileguard": (self.fileguard.status() if self.fileguard is not None
                          else {"ready": False, "findings": [], "roots": [], "root_count": 0,
                                "total_findings": 0, "defender_scans": 0, "last_error": "", "last_scan": 0.0}),
            "persist": self.persist_scanner.status(),
            "dnsmon": self.dnsmon.status(),
            "sysmon": sysmon_guard.status(),
            "sysaudit": self.sysaudit_result or {"ok": False, "ready": False, "counts": {}, "items": [], "fixable": []},
            "system_guard": heal_system.status(),
            "quarantine": quarantine.status(),
        }

    # ------------------------------------------------------------ 受监控文件
    def check_watch(self, force_full: bool = False):
        """比对受监控的文件 / 目录，把差异写进告警时间线。

        ⚠️ 与自检同一个道理：**"变了"不等于"被攻击"**。
        用户自己改了自己的文档也会命中。所以：
          · 告警文案必须写清"这是你指定的监控目标发生了变化"，
            而不是含糊地说"检测到威胁"；
          · 提供「确认是我改的」按钮重建基线（/api/watch/accept）；
          · 同一处改动只报一次，避免刷屏（刷屏本身就是一种掩盖）。
        """
        self.watch_busy = True
        try:
            res = watch.verify(force_full=force_full)
            with self.lock:
                self.watch_result = res
                self.last_watch = time.time()
                fresh = []
                for f in res.get("findings") or []:
                    sig = watch.signature(f)
                    if sig in self._watch_seen:
                        continue
                    self._watch_seen.add(sig)
                    fresh.append(f)
                del self.alerts[400:]      # 先腾空间，再插新告警（防被自己截掉）
                for f in fresh[:20]:
                    self._push_watch_alert(f)
                # 去重集合不能无限增长
                if len(self._watch_seen) > 4000:
                    self._watch_seen = set(list(self._watch_seen)[-2000:])
        finally:
            self.watch_busy = False

    def _push_watch_alert(self, f: dict):
        kind_zh = {"changed": "被修改", "added": "新增", "removed": "被删除"}.get(
            f.get("kind"), f.get("kind"))
        title = f"受监控文件{kind_zh}"
        detail = f"{f.get('full_path')}"
        # 一律给「中危」，**刻意不给 critical**：
        # 用户自己编辑文档、软件自动更新都会命中这条规则，
        # 一次正常的文档保存就顶格告警的话，用户三天内就会对告警脱敏 ——
        # 那正是本工具最想避免的事（README 第 4 节的四条通用原则之一：
        # 弱信号必须叠加上下文，强规则才可以独立成立）。
        level = "medium"
        self.alerts.insert(0, {
            "time": time.strftime("%H:%M:%S"),
            "ts": time.time(),
            "level": level,
            "score": 45.0,
            "name": f"{title}：{f.get('label') or ''}",
            "pid": 0,
            "exe": f.get("full_path") or "",
            "watch": True,
            "rules": [{
                "id": "W001", "title": title, "severity": level,
                "evidence": (f"监控目标：{f.get('path')}\n"
                             f"相对路径：{f.get('file')}\n"
                             f"变化：{kind_zh}\n"
                             f"哈希前 16 位：{f.get('old') or '(无)'} → {f.get('new') or '(无)'}"),
                "advice": "如果这次变化是你自己造成的（编辑、更新、整理文件），"
                          "在「规则与 IOC → 安全状态」里点一次「确认，重建监控基线」即可消除。"
                          "如果不是你做的，先别急着重启或清理，先导出报告留证。",
            }],
            "text": f"[文件监控] {f.get('label') or ''} {kind_zh}：{f.get('file')}",
        })
        auditlog.write("watch", level, title, detail,
                       extra={"target": f.get("path"), "file": f.get("file"),
                              "change": f.get("kind")})
        self._notify()

    def accept_watch(self) -> dict:
        """用户确认"这些变化是我做的" → 重建监控基线，并把去重表清空。"""
        watch.rebuild()
        with self.lock:
            self._watch_seen.clear()
        self.check_watch(force_full=True)
        auditlog.write("watch", "info", "受监控基线已重建（用户确认）",
                       f"当前监控目标数：{len(watch.listing().get('targets') or [])}")
        return {"ok": True, "msg": "已重建监控基线"}
    def _refresh_integrity_baseline(self) -> list[str] | None:
        """界面合法增删已知项后刷新基线 —— **只接受 whitelist.json 的差异**。

        ⚠️ 这里曾经是全量重建（把 app/ 下所有文件的哈希重算一遍整体覆盖），
        那是个严重的漏洞：攻击者改掉 rules.py（删检测规则）后，
        用户只要对**任何一条无关告警**点一次"加入已知项"，
        篡改就被写进新基线、告警消失 —— 触发动作完全日常，用户毫不知情。

        现在的语义：除 whitelist.json 之外的任何差异（改动 / 新增 / 缺失）
        都**拒绝刷新**，保留完整性告警，并把差异清单返回给调用方展示。
        全量重建只保留给界面上那个显式按钮（用户明确知道自己在做什么）。

        返回 None 表示刷新成功；返回非空列表表示被拒绝，内容是差异文件。
        """
        try:
            cur = integrity.collect_manifest(APP_DIR, self._integrity_extras())
            # 基线按安装分文件（F-015），所以这里不再需要"属于别的程序目录就丢弃"
            # 那套逻辑 —— 冲突从命名上就不存在了。
            base = integrity.load_baseline(WORKSPACE, APP_DIR)
            if not base:
                # 基线不存在 = 两种可能，**必须区分**：
                #   · 首次运行      → 正常建立
                #   · 基线被人删除  → 告警，**绝不重建**
                # 重建等于替攻击者抹痕：他只需删掉基线文件，然后等用户对
                # 任何一条**无关**告警点一次"加入已知项"，篡改就被写进新基线、
                # 完整性告警从此永远不出现 —— 触发动作完全日常，用户毫不知情。
                # （红队 F-002，实测 2/2；这恰是 integrity.py 注释里声称已堵住的那条路。）
                if integrity.sentinel_belongs_here(
                        integrity.load_sentinel(APP_DIR), APP_DIR):
                    self._integrity_alerted = False   # 让下一轮 check_integrity 重新告警
                    self.check_integrity()
                    # 返回非空 → 端点回 integrity_refresh="blocked" → 界面明示
                    # "已加入已知项，但基线刷新被拒绝"。刻意让用户知道
                    # "你刚才那个动作没能洗掉告警"。
                    return ["（完整性基线丢失，已拒绝刷新基线）"]
                integrity.save_baseline(WORKSPACE, cur, app_dir=APP_DIR,
                                            note="首次运行建立基线")
                integrity.save_sentinel(WORKSPACE, cur, APP_DIR)
                self._integrity_alerted = False
                self.check_integrity()
                return None

            old = base.get("files", {}) or {}
            removed = sorted(k for k in old if k not in cur)
            if removed:
                return ["（缺失）" + r for r in removed]
            changed = sorted(k for k in cur if k in old and cur[k] != old[k])
            added = sorted(k for k in cur if k not in old)
            unexpected = [k for k in changed + added if not _is_whitelist_key(k)]
            if unexpected:
                return unexpected

            integrity.save_baseline(WORKSPACE, cur, app_dir=APP_DIR,
                                            note="界面修改已知项后自动刷新")
            self._integrity_alerted = False
            self.check_integrity()
            return None
        except Exception:
            return ["（内部错误）基线刷新失败"]

    @staticmethod
    def _integrity_extras() -> list[str]:
        """完整性校验要覆盖的「app/ 之外」的文件。

        ⚠️ **覆盖范围不在这里决定** —— 一律走 integrity.default_extras()。
        这里保留成薄封装只是因为历史上被多处引用。

        原先这里是一份内联实现，而 main.py --verify-only 与 accept_integrity
        各写了另一份（都漏了 python_path.txt / whitelist.json）——
        结果是**健康安装上 --verify-only 也报「程序文件已被改动」并 exit 2**，
        而且重建基线用的弱清单怎么点都消不掉。详见 integrity.default_extras()。
        """
        return integrity.default_extras()

    def check_integrity(self):
        """校验程序自身文件是否被改动。结果会出现在界面的「安全状态」里。"""
        res = integrity.verify(APP_DIR, WORKSPACE, self._integrity_extras())
        with self.lock:
            self.integrity = res
            self.last_integrity = time.time()
            # 加固：基线文件被删除（baseline_lost）与文件被改动（changed）同等告警 ——
            # 初版会把"基线没了"当成首次运行，静默重建基线，攻击者只需删一个文件
            # 就能让完整性告警永远哑火。
            if res.get("status") in ("changed", "baseline_lost") and \
                    not getattr(self, "_integrity_alerted", False):
                self._integrity_alerted = True
                # ⚠️ 去重：时间线里已经有同类（SELF）告警就不再插。
                # 为什么必须去重：_refresh_integrity_baseline 在"基线丢失 +
                # 用户点加入已知项"时会复位 _integrity_alerted 并重新校验
                # （否则那一瞬间删掉基线就永远不会告警）。但如果没有这道去重，
                # 反复点"加入已知项"就会把时间线刷满同类告警 ——
                # **刷屏本身就是一种掩盖手段**，会把别的告警挤出去。
                _dup = any((a.get("rules") or [{}])[0].get("id") == "SELF"
                           for a in self.alerts)
                if not _dup:
                    self.alerts.insert(0, {
                        "time": time.strftime("%H:%M:%S"),
                        "ts": time.time(),
                        "level": "critical",
                        "score": 100,
                        "name": "本程序文件完整性异常",
                        "pid": 0,
                        "exe": "、".join((res.get("changed") or [])[:3])
                               or (res.get("status_zh") or "见安全状态"),
                        "rules": [{
                            "id": "SELF", "title": "程序文件已被改动/基线丢失",
                            "severity": "critical",
                            "evidence": "被修改：" + "、".join(res.get("changed") or [])
                                        + "\n新增：" + "、".join(res.get("added") or [])
                                        + "\n缺失：" + "、".join(res.get("removed") or [])
                                        + ("\n基线状态：" + res.get("status_zh", "")
                                           if res.get("status") == "baseline_lost" else "")}],
                        "text": "本程序文件与首次运行时的基线不一致，检测规则可能已被篡改",
                    })
                    del self.alerts[200:]
                    # 留痕 + 发声：这两件事原本都没有。
                    # 不留痕 → 重启就查不到"什么时候被改的"；
                    # 不发声 → 用户没盯着界面时就错过了（顶栏变红只在看着时才有效）。
                    auditlog.write(
                        "integrity", "critical", "程序文件完整性异常",
                        f"状态：{res.get('status_zh')}｜被修改：{'、'.join(res.get('changed') or []) or '无'}"
                        f"｜新增：{'、'.join(res.get('added') or []) or '无'}"
                        f"｜缺失：{'、'.join(res.get('removed') or []) or '无'}",
                        extra={"status": res.get("status")})
                    self._notify()

    def accept_integrity(self):
        """用户确认改动是自己做的 → 重建基线。"""
        # ⚠️ 与运行期、--verify-only 用同一份覆盖范围，否则重建出来的基线
        #    与运行期比对口径不一致 → 告警消不掉（实测过）
        extra = integrity.default_extras()
        m = integrity.collect_manifest(APP_DIR, extra)
        integrity.save_baseline(WORKSPACE, m, app_dir=APP_DIR,
                                        note="用户从界面确认并重建")
        integrity.save_sentinel(WORKSPACE, m, APP_DIR)
        self._integrity_alerted = False
        auditlog.write("integrity", "info", "完整性基线已重建（用户确认）",
                       f"共 {len(m)} 个文件")
        self.check_integrity()
        return True

    def _spawn_once(self, name: str, fn):
        """单飞守卫：同一类后台任务同时只允许一个实例在跑。
        初版无条件起线程，若某轮耗时超过间隔就会堆积（审计中曾观察到并发叠加）。"""
        with self.lock:
            if name in self._running_jobs:
                return False
            self._running_jobs.add(name)

        def _run():
            try:
                self._safe(fn)
            finally:
                with self.lock:
                    self._running_jobs.discard(name)
        threading.Thread(target=_run, daemon=True, name=f"job-{name}").start()
        return True

    @staticmethod
    def _safe(fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except Exception:
            traceback.print_exc()
            return None

    def _notify(self):
        """安全告警发声提示。

        为什么要它：顶栏变红**只在用户正看着界面时才有效**，
        而这类工具恰恰是"挂在后台等出事"的。声音是唯一能穿透"没在看"的通道。

        三条约束（都是踩过的常识）：
          · 用 stdlib 的 winsound.MessageBeep，不引入任何依赖、不做网络通知；
          · 5 秒节流 —— 一次批量改动可能产生几十条告警，
            不做节流就会变成机关枪，用户第一反应是把工具关掉；
          · 全程 try 包住 —— 没有声卡 / 远程会话静音时也必须照常告警，
            发不出声不能影响检测本身。
        """
        now = time.time()
        if now - getattr(self, "_last_beep", 0.0) < 5.0:
            return
        self._last_beep = now
        try:
            import winsound
            winsound.MessageBeep(winsound.MB_ICONHAND)
        except Exception:
            pass

    # ------------------------------------------------------------ 采集
    def scan_processes(self):
        t0 = time.time()
        procs = collector.collect_processes(self.sig_cache)
        with self.lock:
            self.procs = procs
            for p in procs:
                exe = p.get("exe")
                if exe and exe.lower() not in self.sig_cache:
                    self.pending_sig.add(exe)
            self._score_all()
            self._detect_new_processes()
            self.last_scan = time.time()
            self.scan_ms = int((time.time() - t0) * 1000)
            self.scan_count += 1
            self.status = "运行中"
        # ⚠️ 必须在锁外推送：netmon.update_proc_index 要拿 netmon.lock，
        #    在 self.lock 内取它就是反向锁序（见 Monitor.__init__ 的锁序约定）。
        if self.netmon is not None:
            self.netmon.update_proc_index({p["pid"]: p for p in procs})
        # 进程出现历史：只在开关打开时写，30 秒最多一次
        try:
            if settings.effective().get("history"):
                history.record(procs)
        except Exception:
            pass
        try:
            self._selfdefense_maybe_prompt(procs)
        except Exception:
            traceback.print_exc()
        self._spawn_once("deep", self._deep_scan_cycle)

    def scan_artifacts(self):
        self.artifact_busy = True
        try:
            art = collector.collect_artifacts()
            with self.lock:
                self.artifacts = art
                self._queue_artifact_binaries(art)
                self._score_artifacts()
                self.last_artifact_scan = time.time()
                self._alert_artifacts(self.artifact_findings)
        finally:
            self.artifact_busy = False

    def _queue_artifact_binaries(self, art: dict):
        """把服务 / 驱动 / 计划任务 / 启动项引用的二进制纳入签名校验队列。
        没有这一步，S004、R005 这类"随机命名 + 未签名"的组合规则就无从判断。"""
        cands: list[str] = []
        for s in art.get("services", []):
            cands.append(rules.bin_from_binpath(s.get("binpath", "")))
        for d in art.get("drivers", []):
            cands.append(d.get("path", ""))
        for t in art.get("tasks", []):
            for a in t.get("actions", []):
                cands.append(os.path.expandvars(a.get("exec", "") or ""))
        for f in art.get("startup", []):
            cands.append(f.get("path", ""))
            if f.get("target"):
                cands.append(f.get("target", ""))
        # 红队第二轮新增制品：COM 劫持指向的 DLL/EXE、BITS 通知命令行里的 EXE
        for c in art.get("com_hijack", []) or []:
            if isinstance(c, dict):
                cands.append(c.get("exe", ""))
        for j in art.get("bits", []) or []:
            if isinstance(j, dict) and j.get("notify_cmd"):
                cands.append(rules._extract_exe_from_cmd(str(j.get("notify_cmd") or "")))
        for c in cands:
            if c and os.path.isfile(c) and c.lower() not in self.sig_cache:
                self.pending_sig.add(c)

    def _score_artifacts(self):
        art = self.artifacts or {}
        af = (rules.rules_tasks(art, self.sig_cache) +
              rules.rules_services(art, self.sig_cache) +
              rules.rules_drivers(art) +
              rules.rules_hosts(art) +
              rules.rules_registry(art, self.sig_cache) +
              rules.rules_filesystem(art) +
              rules.rules_wmi(art, self.sig_cache) +
              rules.rules_com(art, self.sig_cache) +
              rules.rules_bits(art))
        # 已知项过滤（制品类：任务/服务/驱动/hosts/注册表/文件系统）
        wl = whitelist.load()
        integ_ok = self._whitelist_integrity_ok()
        sensitive = bool(settings.load().get("sensitive"))
        kept, suppressed = [], 0
        for item in af:
            try:
                rules.apply_sensitivity(item.get("findings", []), sensitive)
            except Exception:
                traceback.print_exc()
            fs, dropped = whitelist.filter_findings(
                item.get("findings", []), item, wl, integrity_ok=integ_ok)
            if dropped:
                suppressed += len(dropped)
                if not fs:
                    continue                      # 全部被忽略 → 不再显示该项
            # 无论有没有被过滤，都用最终 findings 重算一次 score/level。
            # 原先只在 dropped 非空时才重算，于是"没被过滤"的项依赖 rules_* 事先
            # 算好的值 —— 一旦某个 rules_* 分支忘了算，界面就又是 undefined。
            # 统一在出口处重算，让"每个制品项都带 score/level"成为出口不变式。
            item = {**item, "findings": fs, "whitelisted": len(dropped)}
            item["score"], item["level"] = rules.score_findings(fs)
            kept.append(item)
        kept.sort(key=lambda x: -(x.get("score") or 0.0))
        self.artifact_findings = kept
        self.artifact_whitelisted = suppressed

    @staticmethod
    def _has_external_conn(p: dict) -> bool:
        # 判断进程是否握有「对外（非回环）的 ESTABLISHED 连接」。
        # 用于拓宽深度扫描的覆盖范围：银狐「白加黑」的核心是外观正常的进程
        # （签名有效、名字合法）从自身目录加载恶意 DLL —— 这类进程在进程行为评分里
        # 往往是 clean，不会被原「只扫 critical/high」的逻辑覆盖。把它们也纳入模块扫描，
        # 才能在网络页暴露其白加黑本质。仅当进程确实在对外通信时才值得付出扫描开销。
        for c in (p.get("connections") or []):
            rip = c.get("rip") or ""
            if rip and c.get("status") == "ESTABLISHED" and not rules.is_loopback_ip(rip):
                return True
        return False

    def _deep_scan_cycle(self, limit: int = 4):
        # 对高危进程、以及持有对外连接的进程追加深度扫描（加载模块检查）。
        with self.lock:
            targets = [p for p in self.procs
                       if (p.get("level") in ("critical", "high")
                           or self._has_external_conn(p))
                       and (p["pid"], p.get("create_time")) not in self.deep_done][:limit]
            ctx = self._ctx()
            # 回收已退出进程的待复查登记，避免 _deep_pending 无界增长
            live = {(p["pid"], p.get("create_time")) for p in self.procs}
            for k in [k for k in self._deep_pending if k not in live]:
                self._deep_pending.pop(k, None)
        if not targets:
            return
        changed = False
        for p in targets:
            key = (p["pid"], p.get("create_time"))
            try:
                extra, pending = rules.deep_scan_process(p, ctx)
            except Exception:
                traceback.print_exc()
                extra, pending = [], []
            with self.lock:
                # 无论有没有待验模块，本轮都算"扫过了"。
                # ⚠️ 不能因为"还有模块在等校验"就 continue —— 每轮只有 4 个名额，
                #    一个模块验不出来的进程会长期霸占名额，把其它进程活活饿死。
                #    复查由 _sig_worker 在签名结果到达时驱动（见那里的 _deep_pending 释放）。
                self.deep_done.add(key)
                # 签名校验连续失败 3 次以上的模块不再排队（F-006），也不再等待它。
                pending = [mp for mp in pending
                           if self._sig_failed.get(mp.lower(), 0) < 3]
                if pending:
                    self.pending_sig.update(mp for mp in pending
                                            if mp.lower() not in self.sig_cache)
                    self._deep_pending[key] = set(pending)
                # 复查轮（_deep_retry > 0）即使结论为空也必须写回 mod_scan：
                # 上一轮"等待校验"时留下的结论必须被清掉，否则误报会永久粘住。
                if extra or self._deep_retry.get(key, 0) > 0:
                    p.setdefault("findings", []).extend(extra)
                    p["score"], p["level"] = rules.score_findings(p["findings"])
                    self._store_mod_scan(key, extra)
                    changed = True
        if changed:
            with self.lock:
                self.procs.sort(key=lambda x: -(x.get("score") or 0.0))

    def _store_mod_scan(self, key: tuple, extra: list[dict]):
        # 把深度扫描的 X 系列模块结论固化进 self.mod_scan，跨进程扫描轮次保留。
        # 进程扫描每轮重建全新 proc 字典（见 scan_processes），旧对象上的 X findings 会丢失；
        # 这里单独存一份，使：① _score_all 能把 X 结论重新并回进程评分；
        # ② netmon 的 _analyze_flow 能稳定读到白加黑信号，网络页不闪烁。
        ioc = any(f.get("rule_id") == "X001" for f in extra)
        disguised = any(f.get("rule_id") == "X002" for f in extra)
        sideload = any(f.get("rule_id") in ("X003", "X004", "X005", "X006") for f in extra)
        sevs = [f.get("severity") for f in extra]
        level = ("critical" if "critical" in sevs
                 else "high" if "high" in sevs
                 else "medium" if "medium" in sevs else "low")
        if ioc:
            summary = "加载银狐 IOC 模块"
        elif disguised:
            summary = "加载伪装扩展名的可执行模块"
        elif any(f.get("rule_id") == "X004" for f in extra):
            summary = "同目录 DLL 占用系统组件名（签名有效）"
        elif any(f.get("rule_id") == "X006" for f in extra):
            summary = "从公共可写目录加载未签名 DLL"
        elif any(f.get("rule_id") == "X005" for f in extra):
            summary = "同目录 DLL 签发主体与主程序不一致"
        elif sideload:
            summary = "疑似白加黑侧加载（同目录未签名 DLL）"
        else:
            summary = ""
        # ⚠️ 必须**整条拷贝**，不能只挑几个字段。
        #    2026-10-08 实测缺陷：这里原先白名单式地只保留
        #    rule_id / title / severity / severity_zh / evidence / advice 六个键，
        #    **漏掉了 weight**（以及 category / category_zh）。
        #    这些残缺 finding 会在 _score_all 里被并回进程的 findings 列表，
        #    再交给 rules.score_findings() —— 后者读 f["weight"] 直接抛 KeyError，
        #    而异常从 _score_all 的 for 循环中逃逸，**其后所有进程不再被评分**。
        #    实测后果：276 个进程中 156 个没有 score/level，界面「风险」列显示
        #    undefined、标签页计数恒为 0，服务端每轮扫描（1 秒）打印一次 traceback。
        #    凡是"存一份供后续复用"的结构，字段集必须与生产它的 finding() 一致；
        #    这里直接用 dict(f) 整条复制，从根上避免再次漏字段。
        self.mod_scan[key] = {
            "ioc": ioc, "disguised": disguised, "sideload": sideload,
            "level": level, "summary": summary,
            "findings": [dict(f) for f in extra],
        }
        # 控制体积：只保留最近 512 条，越早的越不重要。
        if len(self.mod_scan) > 512:
            excess = len(self.mod_scan) - 512
            old_keys = sorted(self.mod_scan.keys(),
                              key=lambda k: (k[1] if len(k) > 1 else 0))[:excess]
            for k in old_keys:
                self.mod_scan.pop(k, None)

    # ------------------------------------------------------------ 评分
    def _ctx(self) -> dict:
        return {
            "by_pid": {p["pid"]: p for p in self.procs},
            "sig_cache": self.sig_cache,
            "artifacts": getattr(self, "artifacts", {}),
            "self_pid": os.getpid(),      # 用于排除本工具自己拉起的辅助进程
            # 本工具拉起的子进程登记表（pid → 创建时间）。
            # 只靠"父进程 == 自己"不够 —— venv 启动器与 MSIX 应用执行别名
            # 都会让 ppid 不等于本进程，详见 rules.is_own_aux_process。
            "own_children": winapi.own_child_create_times(),
            "sensitive": bool(settings.load().get("sensitive")),
        }

    def _whitelist_integrity_ok(self) -> bool:
        """程序文件完整性异常时暂停白名单（fail-closed，H-02）。

        首次启动、完整性尚未跑完（status 为空）时放行，避免白名单在启动阶段
        整体失效；一旦 check_integrity 给出 changed/baseline_lost，就暂停。
        """
        st = (self.integrity or {}).get("status")
        return st in (None, "", "ok", "first_run")

    def _score_all(self):
        ctx = self._ctx()
        wl = whitelist.load()
        integ_ok = self._whitelist_integrity_ok()
        dev_mode = bool(settings.load().get("dev_mode"))
        sensitive = bool(settings.load().get("sensitive"))
        for p in self.procs:
            # ⚠️ 逐进程隔离（2026-10-08 加固）。
            #    原先只有 rules_process 被 try 包住，后面几步（并回 mod_scan 结论、
            #    已知项过滤、score_findings）裸奔 —— 其中任何一步抛异常，都会
            #    跳出整个 for 循环，**导致该进程之后的所有进程永远拿不到 score/level**，
            #    界面直接显示 undefined。实测就是这么发生的（详见 _store_mod_scan 注释）。
            #    现在把每个进程的处理整体隔离，并在任何失败下写入兜底值：
            #    评分是显示层的基础设施，宁可某个进程显示为"正常"，
            #    也不能让整张表失去可读性。
            try:
                try:
                    fs = rules.rules_process(p, ctx)
                except Exception:
                    traceback.print_exc()
                    fs = []
                # 保留深度扫描的 X 系列模块结论（白加黑侧加载 / IOC 模块 / 伪装模块）。
                # 这些结论由 _deep_scan_cycle 固化在 self.mod_scan，跨进程扫描轮次保留 ——
                # 否则每轮重建 proc 字典会把它们冲掉，网络页的「白加黑」信号会闪烁。
                mod = self.mod_scan.get((p["pid"], p.get("create_time")))
                if mod:
                    for f in mod["findings"]:
                        if f not in fs:
                            fs.append(f)
                # 红队第二轮：内存 / 线程注入事实（ETW Thread Start + 周期 memscan）
                _mkey = (p["pid"], p.get("create_time"))
                _mfact = self.mem_facts.get(_mkey)
                if _mfact:
                    try:
                        for f in rules.memory_findings(p, _mfact):
                            if f not in fs:
                                fs.append(f)
                    except Exception:
                        traceback.print_exc()
                # ETW 镜像加载事件：从强可写目录加载的 DLL，签名确认不可信后补 X006
                _imgs = self.image_facts.get(_mkey)
                if _imgs:
                    _un = []
                    for _ip in _imgs:
                        _s = self.sig_cache.get(_ip.lower())
                        if _s and _s.get("kind") in rules.UNTRUSTED_KINDS:
                            _un.append(_ip)
                    if _un and not any(f.get("rule_id") == "X006" for f in fs):
                        fs.append(rules.finding(
                            "X006", "从公共可写目录加载未签名 DLL", "high", 72, "process",
                            f"{p.get('name', '?')} 运行中从用户可写目录加载了未签名 DLL：\n"
                            + "\n".join(_un[:6]),
                            "内核镜像加载事件捕获：进程从 Public / Temp / Downloads 加载了无有效签名的 DLL。"
                            "请核对该 DLL 来源；若进程来源不明，优先断网再查。"))
                # 多条弱特征叠加（P/X 合并后再算一次：X003 之类的模块结论也要参与）
                try:
                    rules.apply_combo(fs, sensitive)
                    rules.apply_sensitivity(fs, sensitive)
                except Exception:
                    traceback.print_exc()
                # 开发者白名单（仅 dev_mode 开启时生效）：命中即整程序信任 ——
                # 该进程上的全部发现不计分、不标记、不告警
                p["dev_trusted"] = False
                if dev_mode:
                    try:
                        _de = devtrust.match_any(p)
                    except Exception:
                        _de = None
                    if _de:
                        p["dev_trusted"] = True
                        fs = []
                # 已知项过滤：只忽略"规则号 + 对象指纹 + 匹配条件 + 守卫哈希"都命中的告警
                fs, dropped = whitelist.filter_findings(
                    fs, p, wl, integrity_ok=integ_ok)
                p["findings"] = fs
                p["whitelisted"] = len(dropped)
                p["score"], p["level"] = rules.score_findings(fs)
            except Exception:
                traceback.print_exc()
                p.setdefault("findings", [])
                p.setdefault("whitelisted", 0)
                p["score"], p["level"] = 0.0, "clean"
        # 排序键同样必须容错：任何进程缺 score/name 都不能让排序整体失败。
        self.procs.sort(key=lambda x: (-(x.get("score") or 0.0),
                                       (x.get("name") or "").lower()))

    def _detect_new_processes(self):
        now_ids = {}
        for p in self.procs:
            now_ids[p["pid"]] = p.get("create_time") or 0
            ct = p.get("create_time") or 0
            prev = self.known.get(p["pid"])
            if prev is None and p["level"] in ("critical", "high") and ct > self.first_seen_at - 1:
                # H-03 去重：同一 PID 已经被 200ms 快速观察器报过，就别在主扫描里
                # 再补一条。短命进程通常在下一轮扫描前就消失了；活过 1 秒的
                # 进程会在两处都出现，不去重就会一条告警变两条。
                if any(a.get("fast") and a.get("pid") == p["pid"]
                       for a in self.alerts[:100]):
                    continue
                # 去重：同一 PID 已经被 ETW 内核事件实时报过，也别再补一条
                if any(a.get("etw") and a.get("pid") == p["pid"]
                       for a in self.alerts[:100]):
                    continue
                self._push_alert(p)
        self.known = now_ids

    def _push_alert(self, p: dict, etw: bool = False, source: str = ""):
        # 排序键用 .get 兜底：告警推送发生在扫描线程里，一条畸形 finding
        # 不该让告警时间线整体停摆（同 _score_all 的加固理由）。
        top = sorted(p.get("findings", []), key=lambda f: -(f.get("weight") or 0))[:3]
        if etw:
            text = (f"内核事件实时捕获：{display_proc_name(p)} (PID {p['pid']}) · "
                    + "；".join(f["title"] for f in top))
        elif source == "mem":
            text = (f"内存扫描发现：{display_proc_name(p)} (PID {p['pid']}) · "
                    + "；".join(f["title"] for f in top))
        else:
            text = (f"新增{p.get('level') or 'clean'}级进程：{display_proc_name(p)} (PID {p['pid']}) · "
                    + "；".join(f["title"] for f in top))
        alert = {
            "time": time.strftime("%H:%M:%S"),
            "ts": time.time(),
            "level": p["level"],
            "score": p["score"],
            "name": p["name"],
            "pid": p["pid"],
            # 记下父进程与自身 PID：排查"本工具把自己的辅助进程报成高危"这类
            # 误报时，这两项是唯一能定位根因的线索（实测靠它定位过）。
            "ppid": p.get("ppid") or 0,
            "parent": p.get("parent_name") or "",
            "self_pid": os.getpid(),
            "exe": p.get("exe", ""),
            "rules": [{"id": f["rule_id"], "title": f["title"],
                       "severity": f["severity"], "evidence": f["evidence"],
                       # advice 必须一起带上：像"这条其实可能是本工具自己的同类进程"
                       # 这类关键提示就写在 advice 里，而用户最先看到的就是告警时间线。
                       # 初版只带 evidence，导致提示只在进程详情里出现、在最需要的地方缺席。
                       "advice": f.get("advice", "")} for f in top],
            "text": text,
        }
        if etw:
            alert["etw"] = True
        if source:
            alert["source"] = source
        self.alerts.insert(0, alert)
        del self.alerts[200:]

    def _fast_finding(self, p: dict, fs: list[dict]):
        """短命进程命中 → 写告警时间线（H-03）。

        与 _push_alert 的区别：这里的进程在下一轮主扫描里可能已经不存在，
        所以告警文案明确标注「短命进程」与采集方式，避免用户在主表里找不到它。
        """
        try:
            if settings.load().get("dev_mode"):
                try:
                    if devtrust.match_any(p):
                        return
                except Exception:
                    pass
            _sens = bool(settings.load().get("sensitive"))
            try:
                rules.apply_combo(fs, _sens)
                rules.apply_sensitivity(fs, _sens)
            except Exception:
                pass
            score, level = rules.score_findings(fs)
            # 只记值得一看的（严重/可疑/留意）；轻微/提示类（-ExecutionPolicy Bypass、
            # AppData 下的未签名开发工具等）不往时间线里刷，避免吓到使用者。
            if level not in ("critical", "high", "medium"):
                return
            top = sorted(fs, key=lambda f: -(f.get("weight") or 0))[:3]
            with self.lock:
                # 去重：同一 PID 已经被 ETW 内核事件实时报过，就别再补一条
                if any(a.get("pid") == (p.get("pid") or 0)
                       and (a.get("etw") or a.get("fast"))
                       and time.time() - (a.get("ts") or 0) < 15
                       for a in self.alerts[:60]):
                    return
                self.alerts.insert(0, {
                    "time": time.strftime("%H:%M:%S"),
                    "ts": time.time(),
                    "level": level,
                    "score": score,
                    "name": p.get("name") or display_proc_name(p),
                    "pid": p.get("pid") or 0,
                    "ppid": p.get("ppid") or 0,
                    "parent": p.get("parent_name") or "",
                    "self_pid": os.getpid(),
                    "exe": p.get("exe") or "",
                    "fast": True,
                    "rules": [{"id": f["rule_id"], "title": f["title"],
                               "severity": f["severity"], "evidence": f["evidence"],
                               "advice": f.get("advice", "")} for f in top],
                    "text": f"短命进程（<1 秒，200ms 快速观察）：{display_proc_name(p)} "
                            f"(PID {p.get('pid')}) · " + "；".join(f["title"] for f in top),
                })
                del self.alerts[200:]
                self.fast_alerts += 1
        except Exception:
            traceback.print_exc()

    def _alert_artifacts(self, af: list[dict]):
        for a in af:
            if a["level"] not in ("critical", "high"):
                continue
            if any(x.get("artifact_id") == a["id"] for x in self.alerts[:80]):
                continue
            self.alerts.insert(0, {
                "time": time.strftime("%H:%M:%S"),
                "ts": time.time(),
                "level": a["level"],
                "score": a["score"],
                "name": a["title"],
                "pid": 0,
                "exe": a.get("subtitle", ""),
                "artifact_id": a["id"],
                "artifact_kind": a["kind"],
                "rules": [{"id": f["rule_id"], "title": f["title"],
                           "severity": f["severity"], "evidence": f["evidence"]}
                          for f in a["findings"][:3]],
                "text": f"[{a['kind']}] {a['title']} · " +
                        "；".join(f["title"] for f in a["findings"][:2]),
            })
        del self.alerts[200:]

    def _net_alert(self, f: dict):
        """网络引擎检出高危流量 → 写入告警时间线。

        由 netmon 线程回调，**调用时不得持有 netmon.lock**（见锁序约定）。
        """
        top = sorted(f.get("findings") or [], key=lambda x: -(x.get("weight") or 0))[:3]
        doms = []
        try:
            doms = self.dnsmon.lookup(f.get("rip") or "") if getattr(self, "dnsmon", None) else []
        except Exception:
            doms = []
        rules_out = []
        for x in top:
            ev = str(x.get("evidence") or "")
            if doms:
                ev = (ev + "；DNS 域名：" + ", ".join(doms[:3])).strip("；")
            rules_out.append({"id": x["rule_id"], "title": x["title"], "severity": x["severity"],
                              "evidence": ev, "advice": x.get("advice", "")})
        self.alerts.insert(0, {
            "time": time.strftime("%H:%M:%S"),
            "ts": time.time(),
            "level": f["level"],
            "score": f["score"],
            "name": f"{f['name']} → {f['rip']}:{f['rport']}",
            "pid": f["pid"],
            "exe": f.get("exe", ""),
            "net_key": f["key"],
            "net": True,
            "dns_domains": doms[:4],
            "rules": rules_out,
            "text": f"[网络] {f['verdict']} · " + "；".join(x["title"] for x in top[:2])
                    + (f" · 域名 {doms[0]}" if doms else ""),
        })
        del self.alerts[200:]
        # 超级敏感模式：异常流量 → 自动应急处置（断网/断蓝牙/拉起防火墙/调用 Defender）
        try:
            if settings.load().get("sensitive") and self._response_trigger_ok(f):
                if not response.status().get("active"):
                    threading.Thread(target=self._run_auto_response, args=(f,),
                                     daemon=True, name="auto-response").start()
        except Exception:
            traceback.print_exc()

    def _response_trigger_ok(self, f: dict) -> bool:
        """是否达到「超级敏感模式自动处置」的触发条件。"""
        try:
            if not isinstance(f, dict):
                return False
            if f.get("level") not in ("critical", "high"):
                return False
            if str(f.get("ip_scope") or "") != "public":
                return False
            rul = {str(x.get("rule_id") or x.get("id") or "") for x in (f.get("findings") or [])}
            if not (rul & set(response.TRIGGER_RULES)):
                return False
            pid = int(f.get("pid") or 0)
            if pid and (pid == os.getpid() or pid in winapi.own_child_create_times()):
                return False
            if rules.is_loopback_ip(str(f.get("rip") or "")):
                return False
            return True
        except Exception:
            return False

    def _run_auto_response(self, f: dict):
        try:
            trig = {
                "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "name": f.get("name") or "", "pid": f.get("pid") or 0,
                "exe": f.get("exe") or "", "rip": f.get("rip") or "",
                "rport": f.get("rport") or 0, "proto": f.get("proto") or "",
                "level": f.get("level") or "", "score": f.get("score") or 0,
                "verdict": f.get("verdict") or "",
                "rules": [str(x.get("rule_id") or "") for x in (f.get("findings") or [])][:8],
            }
            res = response.auto_respond(trig)
            if res.get("already"):
                return
            ok = bool(res.get("ok"))
            if ok:
                a = res.get("actions") or {}
                ad = a.get("adapters") or {}
                bt = a.get("bluetooth") or {}
                fw = a.get("firewall") or {}
                df = a.get("defender") or {}
                wl = a.get("whitelists") or {}
                ex = df.get("exclusions_removed") or {}
                ex_n = sum(len(ex.get(k) or []) for k in ("paths", "processes", "extensions", "ips"))
                prefs_ok = sum(1 for x in (df.get("preferences") or [])
                               if isinstance(x, dict) and x.get("ok"))
                svc_ok = sum(1 for x in (df.get("services") or [])
                             if isinstance(x, dict) and (x.get("running") or x.get("ok")))
                sus = a.get("suspended") or {}
                sus_txt = ""
                if sus.get("ok"):
                    sus_txt = "；已挂起触发进程 PID %s（恢复网络时一并恢复运行）" % sus.get("pid")
                elif sus.get("error"):
                    sus_txt = "；挂起触发进程未成功：%s" % str(sus.get("error"))[:120]
                ev = ("触发流量：%s（PID %s）→ %s:%s（%s）%s%s\n"
                      "已断开网络适配器 %d 个；禁用蓝牙设备 %d 个；防火墙开启 %d 个配置文件%s；\n"
                      "已静默打开 Microsoft Defender 全部防护：安全服务 %d 个、防护开关 %d 项、"
                      "实时保护=%s、快速查杀%s；\n"
                      "已强制清除白名单：Defender 排除项 %d 条、本工具已知项 %d 条、开发者白名单 %d 条" % (
                          trig["name"], trig["pid"], trig["rip"], trig["rport"], trig["level"],
                          "［" + ",".join(trig["rules"]) + "］" if trig["rules"] else "",
                          sus_txt,
                          len(ad.get("disabled") or []), len(bt.get("disabled") or []),
                          sum(1 for x in (fw.get("profiles") or [])
                              if isinstance(x, dict) and x.get("ok")),
                          ("，已阻止出站：" + ",".join(fw.get("rules") or [])) if fw.get("rules") else "",
                          svc_ok, prefs_ok, "已开启" if df.get("realtime") else "未知",
                          "已启动" if df.get("scan_started") else "未启动",
                          ex_n, int(wl.get("known_removed") or 0), int(wl.get("dev_removed") or 0)))
                lvl = "critical"
                title = "已触发应急隔离：断网 + 断蓝牙 + 防火墙 + Defender 全部防护 + 清除所有白名单"
                adv = ("这是「超级敏感模式」下的自动应急处置（全程静默无弹窗）。"
                       "确认安全后，可在 设置 → 增强检测 → 「恢复网络与蓝牙」一键恢复"
                       "（防火墙与 Defender 保持开启；已清除的白名单不会自动恢复）。")
                text = f"[应急响应] 已自动隔离：{trig['name']} → {trig['rip']}:{trig['rport']}"
            else:
                ev = ("触发流量：%s → %s:%s（%s）\n应急处置未执行：%s" % (
                    trig["name"], trig["rip"], trig["rport"], trig["level"],
                    res.get("msg") or "未知原因"))
                lvl = "high"
                title = "自动应急处置失败"
                adv = ("需要以管理员权限运行监视器（设置 → 增强检测 → 开启增强检测），"
                       "才能自动断网 / 断蓝牙 / 拉起防火墙 / 调用 Microsoft Defender。")
                text = f"[应急响应] 处置失败：{res.get('msg') or ''}"
            alert = {
                "time": time.strftime("%H:%M:%S"), "ts": time.time(),
                "level": lvl, "score": 100 if ok else 60,
                "name": title, "pid": trig["pid"], "exe": trig["exe"],
                "response": True,
                "rules": [{"id": "RSP", "title": title, "severity": lvl,
                           "evidence": ev, "advice": adv}],
                "text": text,
            }
            with self.lock:
                self.alerts.insert(0, alert)
                del self.alerts[200:]
        except Exception:
            traceback.print_exc()

    # ------------------------------------------------------------ 签名缓存
    def _load_sig_cache(self):
        try:
            with open(self._sig_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            return
        for path, ent in (data or {}).items():
            try:
                st = os.stat(path)
                if (abs(st.st_mtime - float(ent.get("mtime", 0))) < 0.5
                        and int(st.st_size) == int(ent.get("size", -1))):
                    self.sig_cache[path] = ent.get("sig") or {}
            except Exception:
                continue

    def _save_sig_cache(self, snapshot: dict):
        try:
            out = {}
            for path, sig in snapshot.items():
                try:
                    st = os.stat(path)
                    out[path] = {"mtime": st.st_mtime, "size": st.st_size,
                                 "sig": sig}
                except Exception:
                    continue
            tmp = self._sig_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(out, f, ensure_ascii=False)
            os.replace(tmp, self._sig_file)
        except Exception:
            pass

    # ------------------------------------------------------------ 签名线程
    def _sig_worker(self):
        while self.running:
            batch = []
            with self.lock:
                while self.pending_sig and len(batch) < 50:
                    p = self.pending_sig.pop()
                    if p.lower() not in self.sig_cache:
                        batch.append(p)
            if not batch:
                time.sleep(1.5)
                continue
            self.sig_busy = True
            try:
                res = winapi.verify_signatures(batch)
                with self.lock:
                    self.sig_cache.update(res)
                    _snap = dict(self.sig_cache)
                if res:
                    self._save_sig_cache(_snap)
                    for p in batch:
                        if p.lower() not in self.sig_cache:
                            # ⚠️ 失败结果**不写进 sig_cache**，只累加失败计数。
                            # 旧写法把失败固化成 kind="unknown" 缓存起来，而重新入队的
                            # 条件是 `exe not in sig_cache` → 本会话永不重试；
                            # 且 rules.UNTRUSTED_KINDS 不含 unknown → 所有签名门控规则
                            # 对这些文件长期跳过。一次瞬时故障 = 永久盲区（红队 F-006）。
                            # 改成可恢复：失败 3 次内自动重试，超过后不再重试但**计数可见**。
                            k = p.lower()
                            self._sig_failed[k] = self._sig_failed.get(k, 0) + 1
                    for p in batch:
                        if p.lower() in self.sig_cache:
                            self._sig_failed.pop(p.lower(), None)

                    # ★ 关键：把"因模块尚未校验而挂起的深度扫描"放行复查。
                    #   这是"先验签后定罪"能真正成立的唯一依据（2026-10-08 修复）。
                    #   没有这一步，就只能靠计时器猜"验完了没有"—— 实测猜错的代价是
                    #   Edge / 微信 / WorkBuddy / 网易 UU / Intel DSA 这 5 个正规软件
                    #   被判 critical（它们那 48 个同目录 DLL 逐个复验**全部签名有效**，
                    #   只是还排在 647 个文件的校验队列里没轮到）。
                    #   放行方式：把进程从 deep_done 里移除，下一轮 _deep_scan_cycle
                    #   就会带着"已填好的 sig_cache"重新扫描它，从而得出正确结论。
                    for _k, _mods in list(self._deep_pending.items()):
                        _left = {m for m in _mods
                                 if m.lower() not in self.sig_cache
                                 and self._sig_failed.get(m.lower(), 0) < 3}
                        if _left:
                            self._deep_pending[_k] = _left      # 还有模块没验完，继续等
                        else:
                            self._deep_pending.pop(_k, None)
                            _n = self._deep_retry.get(_k, 0) + 1
                            self._deep_retry[_k] = _n
                            if _n <= 3:                          # 复查次数上限，防死循环
                                self.deep_done.discard(_k)

                    self._score_all()
                    if self.artifacts:
                        self._score_artifacts()
            except Exception:
                traceback.print_exc()
            finally:
                self.sig_busy = False

    # ------------------------------------------------------------ 状态输出
    def _slim_procs(self) -> list[dict]:
        """界面只渲染这些字段；报告/详情仍用完整数据。"""
        out = []
        for p in self.procs:
            sig = p.get("signature") or {}
            conns = p.get("connections") or []
            finds = p.get("findings") or []
            out.append({
                "pid": p.get("pid"), "ppid": p.get("ppid"),
                "name": p.get("name"), "exe": p.get("exe"),
                "username": p.get("username"), "parent_name": p.get("parent_name"),
                "create_time": p.get("create_time"),
                "cmdline_str": (p.get("cmdline_str") or "")[:512],
                "score": p.get("score"), "level": p.get("level"),
                "new": p.get("new"), "whitelisted": p.get("whitelisted"),
                "dev_trusted": bool(p.get("dev_trusted")),
                "signature": {"kind": sig.get("kind"), "cn": sig.get("cn"),
                              "signer": sig.get("signer")},
                "connections": [{"status": c.get("status"),
                                 "raddr": c.get("raddr"),
                                 "rip": c.get("rip")} for c in conns],
                "findings": [{"rule_id": f.get("rule_id"),
                              "severity": f.get("severity"),
                              "title": f.get("title"),
                              "evidence": (f.get("evidence") or "")[:300]}
                             for f in finds],
            })
        return out

    def state(self, slim: bool = False) -> dict:
        # 先取网络快照再进 self.lock —— 锁序要求，不能反过来（见 __init__ 的约定）。
        net = self.netmon.snapshot() if self.netmon is not None else None
        with self.lock:
            levels = {"critical": 0, "high": 0, "medium": 0, "low": 0, "clean": 0}
            for p in self.procs:
                levels[p.get("level", "clean")] = levels.get(p.get("level", "clean"), 0) + 1
            conns = sum(len(p.get("connections") or []) for p in self.procs)
            art = getattr(self, "artifacts", {}) or {}
            af = getattr(self, "artifact_findings", []) or []
            art_levels = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for a in af:
                if a["level"] in art_levels:
                    art_levels[a["level"]] += 1
            cfg = settings.get()
            eff = settings.effective(cfg)
            newk = history.new_keys() if eff.get("history") else set()
            for _p in self.procs:
                _p["new"] = bool(newk) and history.key_of(_p) in newk
            alerts_ui = [a for a in self._alerts_for_ui()[:100]
                         if not settings.muted(a.get("name") or "")]
            return {
                "summary": {
                    "total": len(self.procs),
                    "levels": levels,
                    "connections": conns,
                    "artifact_findings": len(af),
                    "whitelisted": (sum(p.get("whitelisted", 0) for p in self.procs)
                                    + getattr(self, "artifact_whitelisted", 0)),
                    "artifact_levels": art_levels,
                    "tasks": len(art.get("tasks", [])),
                    "services": len(art.get("services", [])),
                    "drivers": len(art.get("drivers", [])),
                    "hosts_entries": len(art.get("hosts", [])),
                    # F-008：本次**没取到**的制品小节。
                    # 必须让"没查到"与"没取到"分得开 —— 否则报告与界面显示
                    # "未发现异常"，而实际上那几类根本没采集到，属假阴性。
                    "artifact_unavailable": list(art.get("_unavailable") or []),
                    "scan_ms": self.scan_ms,
                    "scan_count": self.scan_count,
                    "fast_alerts": self.fast_alerts,
                    "last_scan": self.last_scan,
                    "uptime": round(time.time() - self.first_seen_at, 0),
                    "admin": winapi.is_admin(),
                    "status": self.status,
                    "sig_pending": len(self.pending_sig),
                    # F-006：签名校验已重试到上限、不再重试的文件数。
                    # 让"坏了"不再看起来像"正忙" —— 否则用户只会看到 sig_pending 一直不为 0。
                    "sig_failed": sum(1 for v in self._sig_failed.values() if v >= 3),
                    # F-007：本轮有多少进程因**历史慢读**被跳过命令行。
                    # 这个数原先根本不存在，导致"命令行类规则对本会话失明"完全不可见。
                    "cmdline_denied": sum(1 for p in self.procs
                                          if p.get("cmdline_denied")),
                    "artifact_busy": self.artifact_busy,
                    "sig_busy": self.sig_busy,
                    "defender_accessible": bool((art.get("defender") or {}).get("accessible")),
                    "ioc_version": iocs.IOC_VERSION,
                    # ---- 受监控文件 / 目录（2026-10-07）----
                    "watch_findings": len((self.watch_result or {}).get("findings") or []),
                    "watch_busy": bool(getattr(self, "watch_busy", False)),
                    # 重启后从本地安全日志还原的条目数。让它可见，
                    # 用户才会知道"时间线里这几条是重启前的记录，不是刚发生的"。
                    "alerts_from_log": getattr(self, "alerts_from_log", 0),
                },
                "security": {
                    "bind": self.bind_addr,
                    "loopback_only": self.bind_addr.startswith("127.0.0.1"),
                    "token_enabled": True,
                    "post_guards": ["会话令牌 X-Yinhu-Token", "Origin 同源校验",
                                    "Host 回环校验（防 DNS 重绑定）",
                                    "Content-Type 必须为 application/json"],
                    "egress": "无 —— 只监听回环地址，不发起任何外部网络连接",
                    "data_leaves_machine": False,
                    "integrity": self.integrity or {"status": "pending",
                                                    "status_zh": "校验中…"},
                    "ioc_version": iocs.IOC_VERSION,
                    "ioc_sources": iocs.IOC_SOURCES,
                    "rule_count": len(_RULE_DOC),
                    # 数据目录若退到程序目录（用户可写），基线就落在能被改写的位置，
                    # 自检形同虚设 —— 必须让界面看得见，而不是静默降级。
                    "data_dir": paths.DATA_DIR,
                    "data_on_program_dir": bool(
                        paths.describe().get("on_program_dir")),
                    # H-02：完整性异常时白名单整体暂停（fail-closed）。
                    # 让界面能看到"为什么加了白名单却还在报"。
                    "whitelist_suspended": not self._whitelist_integrity_ok(),
                    # 版本号必须下发到界面：本机存在多份副本时，
                    # "我看到的是哪一版"是排查一切问题的第一步。
                    "app_version": version.VERSION,
                    "app_version_line": version.version_line(),
                    "app_build": version.BUILD,
                    "net_enabled": self.netmon is not None,
                    "net_estats": bool(net and net.get("estats")),
                    "net_sample_interval": (net or {}).get("sample_interval"),
                    # 自身辅助进程排除的可观测性：把"本进程 PID"和"已登记的辅助子进程数"
                    # 显示出来，用户与开发者都能据此核对"工具会不会误报自己"。
                    "self_pid": os.getpid(),
                    "own_children": len(winapi.own_child_create_times()),
                },
                                # 已知项随 state 一起下发：前端 poll() 会整体替换 STATE，
                # 单独 fetch 挂在 STATE 上的字段会被下一轮冲掉（实测踩过）。
                "disclosure": _disclosure_info(),
                "whitelist": whitelist.listing(),
                "dev_trust": devtrust.listing(),
                # ⚠️ 必须随 state 一起下发：前端 poll() 是整体替换 STATE，
                #    任何"单独 fetch 后挂在 STATE 上"的字段都会被下一轮冲掉（实测踩过）。
                "watch": watch.listing(),
                "watch_state": self.watch_result or {"findings": [], "targets": [], "stats": {}},
                "auditlog": auditlog.stats(),
                "enhanced": self._enhanced_status(),
                "response": response.status(),
                "net": net,
"processes": self._slim_procs() if slim else self.procs,
                "artifacts": af,
                # 走 _alerts_for_ui：历史条目若"已恢复"会被标出来，
                # 界面据此降级显示且不计入「发现的问题」。
                "alerts": alerts_ui,
                "settings": {
                    "theme": cfg.get("theme"),
                    "lite": bool(cfg.get("lite")),
                    "lowfreq": bool(cfg.get("lowfreq")),
                    "history": bool(eff.get("history")),
                    "tray": tray.running(),
                    "dev_mode": bool(cfg.get("dev_mode")),
                    "sensitive": bool(cfg.get("sensitive")),
                },
                "history": history.summary(),
                "update": (self.updater.brief()
                           if getattr(self, "updater", None) is not None else None),
            }

    def process_detail(self, pid: int) -> dict:
        with self.lock:
            proc = next((p for p in self.procs if p["pid"] == pid), None)
        if not proc:
            return {"error": "进程不存在"}
        detail = collector.enrich_process(pid)
        hashes = {}
        exe = proc.get("exe")
        if exe and os.path.isfile(exe):
            hashes = {
                "md5": collector.file_hash(exe, "md5"),
                "sha256": collector.file_hash(exe, "sha256"),
                "magic": collector.file_magic(exe),
                "size": os.path.getsize(exe),
                "mtime": time.strftime("%Y-%m-%d %H:%M:%S",
                                       time.localtime(os.path.getmtime(exe))),
            }
        # 父进程链
        chain = []
        cur = proc
        seen = set()
        for _ in range(8):
            if not cur or cur["pid"] in seen:
                break
            seen.add(cur["pid"])
            chain.append({"pid": cur["pid"], "name": cur.get("name", ""),
                          "exe": cur.get("exe", "")})
            ppid = cur.get("ppid")
            if not ppid or ppid == cur["pid"]:
                break
            with self.lock:
                cur = next((p for p in self.procs if p["pid"] == ppid), None)
        return {"process": proc, "detail": detail, "hashes": hashes, "chain": chain}


# ================================================================
# HTTP 服务
# ================================================================

def _is_whitelist_key(k: str) -> bool:
    """这个基线键是否代表**真正的那个** whitelist.json（运行期数据目录里的已知项文件）？

    ⚠️ 加固（2026-10-13，对抗测试 F-104）：原先判据写的是裸名
    `k != "whitelist.json"`，而 integrity.collect_manifest() 给 app/ 之外的文件
    生成键时统一加 `<root>/` 前缀 —— 于是真实键是 `<root>/whitelist.json`，
    与裸名**永不相等**。

    后果（干净复现，2/2）：用户每次合法地"加入已知项"，whitelist.json 的哈希都会变，
    却永远被判为 unexpected → 返回 integrity_refresh="blocked" →
    用户看到"检测到其它程序文件与基线不一致"；重启后完整性状态直接变
    `changed`「⚠️ 程序文件已被改动」，并插入一条 critical 告警，
    **而唯一被改的文件正是设计上要豁免的那一个**。

    这恰是 README 反复强调必须避免的"常态化误报"——
    误报一旦常态化，用户就会学会无视它，整个完整性自检等于废掉。

    ⚠️ 判据必须**精确**，不能用宽泛的 basename 匹配（对抗测试 F-105）：
    那样会把 **app/ 下任何**叫 whitelist.json 的文件也一并豁免。实测：
    攻击者在 app/ 里投放 whitelist.json（键为裸名），用户随后加一条
    正常已知项，这个投放文件就被一起写进新基线 —— 篡改被洗白。

    所以只认 `<root>/whitelist.json` 这一个键。理由：已知项文件始终由
    paths.WHITELIST_FILE 指向、经 default_extras() 以 `<root>/` 前缀进入清单；
    而 app/ 内部的同名文件**不在**豁免之列 —— app/ 是程序代码，
    任何新增文件都应当被告警。
    """
    n = str(k).replace("\\", "/").strip()
    return n.lower() == "<root>/whitelist.json"


class Handler(BaseHTTPRequestHandler):
    monitor: Monitor = None
    server_version = "YinhuSentinel/1.0"

    def log_message(self, fmt, *args):    # 静音访问日志
        pass

    # ---------------- 工具 ----------------
    def _send(self, code: int, body: bytes, ctype: str):
        enc = None
        # /api/state 约 400KB，每秒一次；gzip 后约 50KB。
        # 浏览器会自动解压，前端代码不用改。
        if (body and len(body) > 32768
                and ctype.startswith("application/json")
                and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()):
            try:
                body = gzip.compress(body, 6)
                enc = "gzip"
            except Exception:
                enc = None
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if enc:
            self.send_header("Content-Encoding", enc)
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Access-Control-Allow-Origin", "null")
        self.send_header(
            "Set-Cookie",
            "yinhu-token=" + SESSION_TOKEN +
            "; Path=/; SameSite=Strict; Max-Age=86400")
        if ctype.startswith("text/html"):
            # 加固：本地页面也加 CSP，即使将来前端出现注入点也无法执行外部脚本。
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self'; "
                             "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                             "connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _json(self, obj, code: int = 200):
        self._send(code, json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _apply_settings(self, cfg: dict, old_cfg: dict | None = None) -> str:
        """开关变更后的副作用：自启、托盘、扫描频率、进程守护。"""
        eff = settings.effective(cfg)
        notes = []
        try:
            old_guard = True if old_cfg is None else bool((old_cfg or {}).get("guard", True))
            new_guard = bool(eff.get("guard", True))
            if old_cfg is not None and old_guard != new_guard:
                if new_guard:
                    try:
                        if os.path.isfile(paths.PAUSE_FILE):
                            os.remove(paths.PAUSE_FILE)
                    except Exception:
                        pass
                    try:
                        defguard.ensure_agent_running(register_pid=winapi._own_child_register)
                        defguard.ensure_watchdog()
                        notes.append("已开启进程守护（看门狗/Defender 守护/计划任务自愈）")
                    except Exception:
                        notes.append("进程守护启动失败")
                else:
                    try:
                        os.makedirs(os.path.dirname(paths.PAUSE_FILE), exist_ok=True)
                        with open(paths.PAUSE_FILE, "w", encoding="ascii") as _gf:
                            _gf.write("guard_off")
                        notes.append("已关闭进程守护（后台看护/计划任务自愈暂停，手动打开仍可用）")
                    except Exception:
                        notes.append("关闭进程守护失败（需要管理员权限）")
        except Exception:
            pass
        try:
            if eff.get("autostart") and not autostart.enabled():
                ok, _msg = autostart.enable()
                notes.append("已加入开机启动" if ok else "开机自启设置失败")
            elif not eff.get("autostart") and autostart.enabled():
                autostart.disable()
                notes.append("已取消开机启动")
        except Exception:
            pass
        try:
            if eff.get("tray"):
                if tray.start() and not tray.running():
                    notes.append("托盘启动失败")
            elif tray.running():
                tray.stop()
        except Exception:
            pass
        try:
            if eff.get("history"):
                history.init()
        except Exception:
            pass
        try:
            if self.monitor is not None:
                # 轻量 2 秒 / 常驻 1 秒 / 低频 5 秒；
                # 200ms 的 fastwatch 负责补短命进程，不需要全量 5Hz。
                if eff.get("lowfreq"):
                    self.monitor.proc_interval = 5.0
                elif eff.get("lite"):
                    self.monitor.proc_interval = 2.0
                else:
                    self.monitor.proc_interval = 1.0
        except Exception:
            pass
        return "；".join(notes)

    def _file(self, path: str):
        # 加固：路径穿越校验 —— 初版 startswith(WEB_DIR) 会被
        # 「web 前缀兄弟目录」（如 app\web2\…）绕过（活体攻击 L5 实测读到了越界文件）。
        # 改为 realpath + 分隔符锚定；realpath 同时解析 junction/symlink。
        try:
            real = os.path.realpath(path)
            real_web = os.path.realpath(WEB_DIR)
            if not (real == real_web or real.startswith(real_web + os.sep)):
                self._send(403, b"forbidden", "text/plain; charset=utf-8")
                return
        except Exception:
            self._send(403, b"forbidden", "text/plain; charset=utf-8")
            return
        if not os.path.isfile(real):
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        ctype = {
            ".html": "text/html; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".svg": "image/svg+xml",
            ".ico": "image/x-icon",
            ".json": "application/json; charset=utf-8",
        }.get(os.path.splitext(real)[1].lower(), "application/octet-stream")
        with open(real, "rb") as f:
            data = f.read()
        # 令牌不再注入静态 HTML（红队 F-01）：改由 _send 里的
        # Set-Cookie(SameSite=Strict) 下发，避免被任意能读首页的本地进程直接 grep 到。
        self._send(200, data, ctype)

    def _body(self) -> dict | None:
        """解析 JSON 请求体。缺失 / 非法 / 超限一律返回 None（调用方必须拒绝）。"""
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > MAX_BODY:
                return None
            data = json.loads(self.rfile.read(n).decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _guard_origin_host(self) -> bool:
        """**与方法无关**的来源校验：Origin 同源 + Host 回环（防 DNS 重绑定）。

        ⚠️ 这里**不检查令牌**。GET 是界面每 2 秒轮询（/api/state）与启动器探测
        （main.find_running_instance / _open_when_ready，都是裸 urllib）在用的 ——
        给 GET 加令牌这两条会全部 403，界面直接停摆。
        GET 要的是"数据别被别的站点读走"，令牌层对同用户进程本来也不构成屏障。

        ⚠️ Host 切分必须正确处理 IPv6：`[::1]:8787` 按 split(":")[0] 会切成 "[",
        再 strip("[]") 变成空串 → 校验被整个跳过（红队 F-005 指出的旧写法）。
        """
        origin = self.headers.get("Origin")
        if origin:
            if urlparse(origin).hostname not in ALLOWED_HOSTS:
                self._json({"ok": False, "msg": "拒绝：请求来源不被允许"}, 403)
                return False
        _addr = getattr(self.server, "server_address", None)
        my_port = _addr[1] if isinstance(_addr, (tuple, list)) and len(_addr) >= 2 else None

        def _host_ok(hostval: str) -> bool:
            h = (hostval or "").strip()
            if not h:
                return False
            if h.startswith("["):                       # [::1]:8787
                host = h.split("]")[0].lstrip("[").lower()
                port = (h.split("]", 1)[1].lstrip(":") or "")
            elif h.count(":") == 1:                     # 127.0.0.1:8787
                host, port = h.rsplit(":", 1)
                host = host.lower()
            else:                                       # 裸主机名或畸形值
                host, port = h.lower(), ""
            if host not in ALLOWED_HOSTS:
                return False
            if my_port is not None and port:
                try:
                    if int(port) != int(my_port):
                        return False
                except ValueError:
                    return False
            return True

        origin = self.headers.get("Origin")
        if origin:
            op = urlparse(origin)
            oval = (f"{op.hostname}:{op.port}" if op.port
                    else (op.hostname or ""))
            if not _host_ok(oval):
                self._json({"ok": False, "msg": "拒绝：请求来源不被允许"}, 403)
                return False
        h = (self.headers.get("Host") or "").strip()
        if h and not _host_ok(h):
            self._json({"ok": False, "msg": "拒绝：Host 不被允许"}, 403)
            return False
        return True

    def _guard(self) -> bool:
        """POST 来源校验：会话令牌（X-Yinhu-Token 头 或 SameSite Cookie）
        + Origin/Host 同源（含端口）+ Content-Type。任一层不过直接 403。"""
        req_tok = self.headers.get("X-Yinhu-Token") or ""
        cookie_tok = ""
        for _p in (self.headers.get("Cookie") or "").split(";"):
            _k, _, _v = _p.partition("=")
            if _k.strip() == "yinhu-token":
                cookie_tok = _v.strip()
                break
        try:
            token_ok = (hmac.compare_digest(req_tok, SESSION_TOKEN) or
                        hmac.compare_digest(cookie_tok, SESSION_TOKEN))
        except TypeError:
            token_ok = False
        if not token_ok:
            self._json({"ok": False, "msg": "拒绝：访问令牌缺失或不正确"}, 403)
            return False
        if not self._guard_origin_host():
            return False
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._json({"ok": False, "msg": "拒绝：Content-Type 必须为 application/json"}, 403)
            return False
        return True

    # ---------------- 路由 ----------------
    def do_GET(self):
        # GET 也要过来源校验（Origin 同源 + Host 回环），但**不加令牌**。
        # 不加之前：伪造 `Host: evil.example.com` 的 GET 全部 200，
        # 一次 /api/state 就吐出进程清单 / 完整命令行 / 路径 / 哈希 / 白名单，
        # 且 GET / 返回的 HTML 里会话令牌已被替换成真实值（红队 F-005，实测 2/2）。
        if not self._guard_origin_host():
            return
        u = urlparse(self.path)
        p = u.path
        q = parse_qs(u.query)
        m = self.monitor
        if p in ("/", "/index.html"):
            self._file(os.path.join(WEB_DIR, "index.html"))
        elif p.startswith("/static/"):
            rel = p[len("/static/"):]
            # 穿越校验在 _file 内完成（realpath 前缀锚定），这里只做拼接
            self._file(os.path.normpath(os.path.join(WEB_DIR, rel)))
        elif p == "/api/boundaries":
            self._json(_disclosure_info())
        elif p == "/api/state":
            slim = q.get("slim", ["0"])[0] in ("1", "true")
            self._json(m.state(slim=slim))
        elif p == "/api/settings":
            cfg = settings.get()
            self._json({"settings": cfg,
                        "effective": settings.effective(cfg),
                        "autostart": autostart.enabled(),
                        "tray": tray.running(),
                        "history": history.summary()})
        elif p == "/api/ransom/catalog":
            self._json(ransom.catalog())
        elif p == "/api/ransom/stopdjvu/status":
            self._json(stopdjvu.status())
        elif p == "/api/guard/cfa":
            self._json(guard.cfa_status())
        elif p == "/api/guard/job":
            self._json(guard.job_status())
        elif p == "/api/guard/vault":
            cfg = guard.get_config()
            self._json({"ok": True, "config": cfg, "job": guard.job_status(),
                        "snapshots": guard.list_snapshots(cfg.get("vault") or cfg.get("default_vault") or "")})
        elif p == "/api/selfdefense/status":
            self._json({"ok": True, "armed": selfdefense.armed(),
                        "pending": selfdefense.get_pending(),
                        "done_count": len(getattr(m, "_sd_done", {}) or {}),
                        "prompt_running": bool(getattr(m, "_sd_prompt_proc", None) is not None)})
        elif p == "/api/defguard/status":
            self._json({"ok": True, "status": m.defguard_status()})
        elif p == "/api/history":
            self._json(history.summary())
        elif p == "/api/export":
            _okg, _wait = _heavy_gate("export_table", 3.0)
            if not _okg:
                self._json({"ok": False, "busy": True, "msg": f"导出过于频繁，请 {_wait:.1f} 秒后再试"}, 429)
                return
            fmt = (q.get("fmt", ["csv"])[0] or "csv").lower()
            try:
                self._json({"ok": True, "path": export_table(m, fmt)})
            except Exception as e:
                self._json({"ok": False, "msg": f"导出失败：{e}"})
        elif p == "/api/detail":
            try:
                pid = int(q.get("pid", ["0"])[0])
            except Exception:
                pid = 0
            self._json(m.process_detail(pid))
        elif p == "/api/rules":
            self._json(rule_catalog())
        elif p == "/api/iocs":
            self._json(ioc_catalog())
        elif p == "/api/whitelist":
            self._json(whitelist.listing())
        elif p == "/api/watch":
            out = watch.listing()
            out["state"] = getattr(self.monitor, "watch_result", {}) or {}
            out["log"] = auditlog.stats()
            self._json(out)
        elif p == "/api/net/flow":
            if m.netmon is None:
                self._json({"error": "网络检测未启用"})
            else:
                key = q.get("key", [""])[0]
                if not netmon.parse_flow_key(key):
                    self._json({"error": "非法的流量标识"}, 400)
                else:
                    self._json(m.netmon.flow_detail(key))
        elif p == "/api/ping":
            # 供启动时探测"是否已有实例在运行"，避免重复双击开出多个监视器。
            # 加固：携带实例密钥，启动器只认带正确密钥的响应（见 main.find_running_instance）。
            self._json({"app": APP_ID, "version": iocs.IOC_VERSION,
                        "pid": os.getpid(), "secret": INSTANCE_SECRET})
        elif p == "/api/update/status":
            upd = getattr(m, "updater", None)
            if upd is None:
                self._json({"ok": False, "msg": "更新模块未启用"}, 400)
            else:
                self._json(upd.status())
        elif p == "/api/fileguard/status":
            self._json({"ok": True, "status": m.fileguard.status() if m.fileguard is not None else {}})
        elif p == "/api/quarantine/list":
            self._json({"ok": True, "quarantine": quarantine.status()})
        elif p == "/api/sysmon/status":
            force = str(q.get("force", ["0"])[0]).lower() in ("1", "true", "yes")
            self._json({"ok": True, "status": sysmon_guard.status(force=force)})
        elif p == "/api/sysaudit/status":
            self._json({"ok": True, "result": m.sysaudit_result})
        else:
            self._send(404, b"not found", "text/plain; charset=utf-8")

    def do_OPTIONS(self):
        # 显式拒绝跨源预检（红队 F-04 补充）：本服务仅允许同站点同源的 GET/POST，
        # 不接受跨源请求。浏览器跨源非简单请求会先发 OPTIONS 预检，这里直接 405
        # + ACAO:null，杜绝任何误放行。
        self.send_response(405)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Allow", "GET, POST")
        self.send_header("Access-Control-Allow-Origin", "null")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def do_POST(self):
        # 兜底：任何处理分支抛异常时，返回 JSON 错误而不是空响应。
        # 空响应在客户端看来只是"连接被重置"，极难定位（本工具开发时就踩过一次）。
        try:
            self._do_post()
        except Exception as e:
            traceback.print_exc()
            try:
                self._json({"ok": False, "msg": f"服务端处理异常：{type(e).__name__}: {e}"}, 500)
            except Exception:
                pass

    def _do_post(self):
        u = urlparse(self.path)
        p = u.path
        m = self.monitor
        if not self._guard():
            return
        body = self._body()
        if body is None:
            # 加固：请求体缺失/非法/超限一律 400，绝不在这种情况下执行写操作
            self._json({"ok": False, "msg": "拒绝：请求体缺失、无效或超过 256 KB 上限"}, 400)
            return
        if p == "/api/scan":
            _okg, _wait = _heavy_gate("scan", 2.0)
            if not _okg:
                self._json({"ok": False, "busy": True, "msg": f"扫描请求过于频繁，请 {_wait:.1f} 秒后再试"}, 429)
                return
            threading.Thread(target=m._safe, args=(m.scan_processes,), daemon=True).start()
            threading.Thread(target=m._safe, args=(m.scan_artifacts,), daemon=True).start()
            self._json({"ok": True, "msg": "已触发全量重扫"})
        elif p == "/api/sysaudit/run":
            _okg, _wait = _heavy_gate("sysaudit_run", 2.0)
            if not _okg:
                self._json({"ok": False, "busy": True, "msg": f"体检正在进行或过于频繁，请 {_wait:.1f} 秒后再试"}, 429)
                return
            with m._defguard_lock:
                dg = dict(m.defguard_state or {})
            res = sysaudit.audit(dg)
            m.sysaudit_result = res
            c = res.get("counts") or {}
            self._json({"ok": True, "result": res,
                        "msg": f"体检完成：风险 {c.get('risk', 0)} · 提醒 {c.get('warn', 0)} · 可修复 {len(res.get('fixable') or [])}"})
        elif p == "/api/sysaudit/fix":
            _okg, _wait = _heavy_gate("sysaudit_fix", 2.0)
            if not _okg:
                self._json({"ok": False, "busy": True, "msg": f"修复/体检正在进行或过于频繁，请 {_wait:.1f} 秒后再试"}, 429)
                return
            fid = str(body.get("fix_id") or "")
            if fid == "defender_enforce":
                r0 = m.defguard_enforce_now()
                ok = bool(r0.get("ok"))
                msg = str(r0.get("msg") or ("已强制开启/刷新 Defender" if ok else "Defender 修复失败"))
            else:
                r0 = sysaudit.apply_fix(fid)
                ok = bool(r0.get("ok"))
                msg = str(r0.get("msg") or "")
            with m._defguard_lock:
                dg = dict(m.defguard_state or {})
            res = sysaudit.audit(dg)
            m.sysaudit_result = res
            self._json({"ok": ok, "msg": msg, "result": res})
        elif p == "/api/fileguard/quarantine" or p == "/api/quarantine/add":
            path = str(body.get("path") or "")
            reason = str(body.get("reason") or "文件落盘防护判定为可疑/高危")
            res = quarantine.quarantine_file(path, reason, "fileguard" if p == "/api/fileguard/quarantine" else "manual")
            self._json(res)
        elif p == "/api/quarantine/restore":
            self._json(quarantine.restore(str(body.get("id") or "")))
        elif p == "/api/quarantine/delete":
            self._json(quarantine.delete(str(body.get("id") or "")))
        elif p == "/api/fileguard/analyze":
            _okg, _wait = _heavy_gate("fileguard_analyze", 1.0)
            if not _okg:
                self._json({"ok": False, "busy": True, "msg": f"分析请求过于频繁，请 {_wait:.1f} 秒后再试"}, 429)
                return
            path = str(body.get("path") or "")
            if not path or m.fileguard is None:
                self._json({"ok": False, "msg": "文件落盘防护尚未就绪或路径为空"}, 400)
            elif not fileguard.path_allowed_for_analysis(path):
                self._json({"ok": False, "msg": "拒绝：只允许分析用户目录/临时目录下的普通文件"}, 400)
            else:
                res = m.fileguard.analyze_now(path, run_defender=True)
                self._json({"ok": bool(res.get("ok")), "result": res,
                            "msg": "分析完成" if res.get("ok") else "文件不存在"})
        elif p == "/api/persist/scan":
            _okg, _wait = _heavy_gate("persist_scan", 3.0)
            if not _okg:
                self._json({"ok": False, "busy": True, "msg": f"持久化扫描正在进行或过于频繁，请 {_wait:.1f} 秒后再试"}, 429)
                return
            fs = m.persist_scanner.poll()
            for f in fs:
                m._aux_alert(f.get("level", "medium"), f.get("title", "持久化面变更"),
                             f.get("evidence", ""), f.get("advice", ""),
                             rule_id=f.get("rule_id", "PS"), tag="持久化",
                             key=str(f.get("rule_id", "")) + "|" + str(f.get("evidence", ""))[:200],
                             cooldown=3600.0)
            self._json({"ok": True, "status": m.persist_scanner.status(), "new_findings": fs})
        elif p == "/api/sysmon/install":
            r = sysmon_guard.install_sysmon()
            r = dict(r)
            r["status"] = sysmon_guard.status(force=True)
            self._json(r)
        elif p == "/api/sysmon/uninstall":
            r = sysmon_guard.uninstall_sysmon()
            r = dict(r)
            r["status"] = sysmon_guard.status(force=True)
            self._json(r)
        elif p == "/api/kill":
            try:
                pid = int(body.get("pid") or 0)
            except Exception:
                pid = 0
            if pid in PROTECTED_PIDS or pid <= 4 or pid == os.getpid():
                self._json({"ok": False, "msg": f"拒绝：PID {pid} 属受保护的系统进程或监视器自身"}, 400)
                return
            ok_allow, why_not = winapi.kill_allowed(pid)
            if not ok_allow:
                self._json({"ok": False, "msg": why_not}, 403)
                return
            ok, msg = winapi.kill_process(pid) if pid else (False, "无效 PID")
            self._json({"ok": ok, "msg": msg})
        elif p == "/api/open":
            op = str(body.get("path") or "")
            ok_local, why_local = winapi.local_path_only(op)
            if not ok_local:
                self._json({"ok": False, "msg": why_local}, 400)
                return
            ok, msg = winapi.open_in_explorer(op)
            self._json({"ok": ok, "msg": msg})
        elif p == "/api/export":
            _okg, _wait = _heavy_gate("export_report", 3.0)
            if not _okg:
                self._json({"ok": False, "busy": True, "msg": f"导出过于频繁，请 {_wait:.1f} 秒后再试"}, 429)
                return
            try:
                path = export_report(m)
                self._json({"ok": True, "path": path,
                            "msg": f"报告已生成：{path}"})
            except Exception as e:
                self._json({"ok": False, "msg": f"导出失败：{e}"})
        elif p == "/api/settings":
            patch = body.get("settings")
            if not isinstance(patch, dict):
                patch = {k: v for k, v in body.items() if k in settings.DEFAULTS}
            old_cfg = settings.get()
            cfg = settings.update(patch)
            note = self._apply_settings(cfg, old_cfg)
            self._json({"ok": True, "settings": cfg,
                        "effective": settings.effective(cfg),
                        "autostart": autostart.enabled(),
                        "tray": tray.running(), "msg": note})
        elif p == "/api/ransom/identify":
            # 只读本地识别：浏览器只上传文件名 + 前 4KB 文件头（同一台机器回环），不落盘、不执行任何东西
            try:
                import base64 as _b64
                raw = _b64.b64decode(str(body.get("head_b64") or "")[:24000])
                head = raw[:8192]
                name = str(body.get("name") or "")[:260]
                try:
                    size = int(body.get("size") or 0)
                except Exception:
                    size = 0
                try:
                    tail = _b64.b64decode(str(body.get("tail_b64") or "")[:400])[:80]
                except Exception:
                    tail = b""
                self._json(ransom.identify(name, head, size, tail=tail))
            except Exception as e:
                self._json({"ok": False, "msg": f"识别失败：{type(e).__name__}: {e}"}, 500)
        elif p == "/api/ransom/open":
            url = str(body.get("url") or "").strip()
            if not ransom.allowed_url(url):
                self._json({"ok": False, "msg": "只允许打开解密器目录内的官方链接"}, 400)
                return
            try:
                ok_open = bool(webbrowser.open(url, new=2))
            except Exception:
                ok_open = False
            self._json({"ok": True, "msg": "已在默认浏览器打开官方页面" if ok_open else "已请求打开浏览器；若未弹出，请复制链接手动打开"})
        elif p == "/api/ransom/stopdjvu/start":
            self._json(stopdjvu.start_job(str(body.get("folder") or ""), str(body.get("out_dir") or "")))
        elif p == "/api/ransom/stopdjvu/cancel":
            self._json(stopdjvu.request_cancel())
        elif p == "/api/guard/cfa":
            self._json(guard.cfa_set(str(body.get("mode") or "enabled")))
        elif p == "/api/guard/backup":
            self._json(guard.start_backup(str(body.get("source") or ""), str(body.get("vault") or "")))
        elif p == "/api/guard/restore":
            self._json(guard.start_restore(str(body.get("vault") or ""), str(body.get("snapshot_id") or ""), str(body.get("dest") or "")))
        elif p == "/api/guard/cancel":
            self._json(guard.cancel_job())
        elif p == "/api/guard/config":
            patch = {k: body.get(k) for k in ("source", "vault", "auto_enabled", "auto_hours") if k in body}
            self._json({"ok": True, "config": guard.set_config(patch)})
        elif p == "/api/selfdefense/decision":
            r = m.selfdefense_decision(str(body.get("ticket") or ""), str(body.get("action") or ""))
            self._json(r)
        elif p == "/api/defguard/enforce":
            _okg, _wait = _heavy_gate("defguard_enforce", 10.0)
            if not _okg:
                self._json({"ok": False, "busy": True, "msg": f"正在强制恢复 Defender 或操作过于频繁，请 {_wait:.1f} 秒后再试"}, 429)
                return
            r = m.defguard_enforce_now()
            self._json(r)
        elif p == "/api/mute":
            name = str(body.get("name") or "").strip()
            if not name:
                self._json({"ok": False, "msg": "缺少进程名"}, 400)
                return
            try:
                minutes = int(body.get("minutes") or 60)
            except (TypeError, ValueError):
                self._json({"ok": False, "msg": "静音分钟数必须是整数（1~1440 分钟）"}, 400)
                return
            minutes = max(1, min(24 * 60, minutes))
            settings.mute(name, minutes)
            self._json({"ok": True, "msg": f"已静音 {name} {minutes} 分钟（最长 24 小时）"})
        elif p == "/api/unmute":
            name = str(body.get("name") or "").strip()
            settings.unmute(name)
            self._json({"ok": True, "msg": "已取消静音"})
        elif p == "/api/defender":
            self._json(defender_scan(str(body.get("path") or "")))
        elif p == "/api/integrity/accept":
            # 2026-12-08（H-02）：重建基线是"把当前文件当成可信"的高风险操作，
            # 不再接受空 body 的顺手调用。界面必须显式带确认串；
            # 这挡不住已经拿到令牌的同权限攻击者，但能挡住误触、脚本重放
            # 和"改完白名单顺手 POST 一下"的自动化洗白链。
            if str(body.get("confirm") or "") != "REBUILD-BASELINE":
                self._json({"ok": False,
                            "msg": "拒绝：重建完整性基线需要显式确认 "
                                   "(confirm=REBUILD-BASELINE)"}, 400)
                return
            m.accept_integrity()
            self._json({"ok": True, "msg": "已按当前文件重建完整性基线"})
        # ---------------- 受监控文件 / 目录（2026-10-07）----------------
        elif p == "/api/watch/add":
            ok, msg, t = watch.add(str(body.get("path") or ""),
                                   bool(body.get("recursive", True)),
                                   str(body.get("label") or ""))
            if ok:
                # 加完目标必须立刻建基线：否则下一轮比对会把"整个目标都是新增"
                # 报成几百条 added 告警 —— 用户第一次用就会被自己的界面吓到。
                try:
                    watch.rebuild()
                except Exception:
                    pass
                m.check_watch(force_full=True)
                auditlog.write("config", "info", "新增受监控路径",
                               f"{t.get('path')}（递归={'是' if t.get('recursive') else '否'}）")
            self._json({"ok": ok, "msg": msg, "target": t})
        elif p == "/api/watch/remove":
            ok, msg = watch.remove(str(body.get("id") or ""))
            if ok:
                m.check_watch(force_full=True)
                auditlog.write("config", "info", "移除受监控路径",
                               str(body.get("id") or ""))
            self._json({"ok": ok, "msg": msg})
        elif p == "/api/watch/accept":
            self._json(m.accept_watch())
        elif p == "/api/watch/check":
            threading.Thread(target=m._safe, args=(m.check_watch, True),
                             daemon=True).start()
            self._json({"ok": True, "msg": "已触发监控目标全量复核"})
        elif p == "/api/whitelist/suggest":
            pid = int(body.get("pid") or 0)
            rid = str(body.get("rule_id") or "")
            subj, fnd = None, None
            for x in m.procs:
                if x["pid"] == pid:
                    subj = x
                    for f in x.get("findings", []):
                        if f.get("rule_id") == rid:
                            fnd = f
                            break
                    break
            if subj is None:
                for a in m.artifact_findings:
                    if str(a.get("id")) == str(body.get("artifact_id") or ""):
                        subj = a
                        for f in a.get("findings", []):
                            if f.get("rule_id") == rid:
                                fnd = f
                                break
                        break
            if not subj or not fnd:
                self._json({"ok": False, "msg": "未找到对应的告警对象"})
                return
            self._json({"ok": True, "suggest": whitelist.suggest(subj, fnd)})
        elif p == "/api/whitelist/add":
            rid = str(body.get("rule_id") or "")
            m2 = body.get("match") or {}
            # ⚠️ 默认值**不能**回落到 rule_only —— 那等于"不写类型就全量豁免"
            mtype = str(m2.get("type") or "")
            mvalue = str(m2.get("value") or "")
            guard_file = str((body.get("guard") or {}).get("file") or "")

            # 入参校验：否则可以构造"全量豁免"条目 ——
            # 例如 exe_path_prefix + 空 value（"任意路径".startswith("") 恒真）
            # 会让某条规则对所有进程永久失效。
            known_rules = {r[0] for r in _RULE_DOC}
            if rid not in known_rules:
                self._json({"ok": False, "msg": f"未知规则号：{rid or '(空)'}"}, 400)
                return
            # ① 禁止「按规则号全量豁免」——这是把一条规则对所有对象关掉的后门
            if mtype == "rule_only":
                self._json({"ok": False,
                            "msg": "不支持按规则号全量豁免：请给出限定到具体对象的匹配条件"},
                           400)
                return
            if mtype not in whitelist.MATCH_TYPES:
                self._json({"ok": False,
                            "msg": f"不支持的匹配方式：{mtype or '(空)'}"}, 400)
                return
            # ② 所有类型都必须给非空匹配值（空值会让 "" in x / startswith("") 恒真）
            if not mvalue.strip():
                self._json({"ok": False,
                            "msg": "匹配条件不能为空——空值会让该规则对所有对象失效"}, 400)
                return
            # ③ 必须指明对象，并断言「这条条目只命中这一个对象」。
            #    这是**结构性**防线：即使前面几条被绕过，
            #    一条会命中多个对象的条目也进不来，"一条 entry 关掉整条规则"
            #    在数据层面不再可能。红队报告 §2.1.3 的推荐做法。
            scope_pid = body.get("pid")
            scope_aid = str(body.get("artifact_id") or "")
            if scope_pid is None and not scope_aid:
                self._json({"ok": False,
                            "msg": "必须指明这条已知项针对哪个对象（pid 或 artifact_id）"},
                           400)
                return
            # 2026-12-08（H-02）：先定位"用户指定的那个对象"，把它的指纹写进
            # 候选条目。entry_matches 现在要求宽匹配条目必须指纹一致，否则
            # 这里连一次命中都算不出来，正常加白也会被误拒。
            scope_subj = None
            if scope_pid is not None:
                try:
                    want_pid = int(scope_pid)
                except (TypeError, ValueError):
                    want_pid = None
                if want_pid is not None:
                    for x in m.procs:
                        if int(x.get("pid") or -1) == want_pid:
                            scope_subj = x
                            break
            elif scope_aid:
                for a in m.artifact_findings:
                    if str(a.get("id") or "") == scope_aid:
                        scope_subj = a
                        break
            if scope_subj is None:
                self._json({"ok": False,
                            "msg": "找不到你指定的对象（pid/artifact_id），可能已经退出；"
                                   "请等它再次出现后再标记"}, 400)
                return
            cand = {"rule_id": rid,
                    "match": {"type": mtype, "value": mvalue},
                    "guard": {"file": guard_file,
                              "sha256": whitelist._sha256(guard_file) if guard_file else ""},
                    "subject_sha256": whitelist.subject_fingerprint(scope_subj)}
            hits = []
            scope_hit = False
            for x in m.procs:
                for f in x.get("findings", []):
                    if whitelist.entry_matches(cand, f, x):
                        hits.append(f"{x.get('name')}(pid {x.get('pid')})")
                        if x is scope_subj:
                            scope_hit = True
            for a in m.artifact_findings:
                for f in a.get("findings", []):
                    if whitelist.entry_matches(cand, f, a):
                        hits.append(f"{a.get('title')}({a.get('id')})")
                        if a is scope_subj:
                            scope_hit = True
            # ⚠️ 加固（2026-10-13，对抗测试 F-103）：原实现只拒绝 `len(hits) > 1`，
            #    于是 **hits == 0 会静默放行**。而"当前零命中"恰恰是最危险的一类：
            #    它此刻不改变任何结论（界面毫无变化），却为**将来**出现的匹配对象
            #    预先开好了豁免。攻击者（或一次误操作）可以趁目标进程还没起来时
            #    写入 `P001 + cmdline_contains "<载荷特征串>"`，等载荷上线时
            #    P001（critical 95）直接静默消失。
            #
            #    实测杀伤链（2/2）：用无害替身把 cmd.exe 复制成 svchost.exe 放进
            #    用户可写目录 → 阶段1 P001 命中（critical 100）；
            #    停掉替身使 hits 归零 → 写入一条预授权已知项（服务端 200 接受）；
            #    重启同一个替身 → P001 消失、whitelisted=1，等级从 critical 掉到
            #    仅剩 P002/P006。**同一个伪装进程，检测被静默关掉了一条。**
            #
            #    修法（两道）：
            #      ① 零命中一律拒绝 —— 没有"当前就命中"的对象，就没有要忽略的告警；
            #      ② 那唯一一个命中必须**就是**用户指定的那个对象，
            #         否则说明用户指的 A、实际忽略的是 B（请求语义与效果不符）。
            if not hits:
                self._json({"ok": False,
                            "msg": "这条已知项当前没有命中任何对象，已拒绝："
                                   "忽略一个此刻并不存在的告警没有意义，"
                                   "而它会在将来命中时静默放行 —— 请等该告警出现后再处理"}, 400)
                return
            if len(hits) > 1:
                shown = "、".join(hits[:5]) + ("…" if len(hits) > 5 else "")
                self._json({"ok": False,
                            "msg": f"这条已知项会同时命中 {len(hits)} 个对象（{shown}）——"
                                   f"请把匹配条件收窄到只针对你要忽略的那一个"}, 400)
                return
            if not scope_hit:
                self._json({"ok": False,
                            "msg": f"这条已知项命中的对象（{hits[0]}）与你指定的对象不一致 ——"
                                   f"请确认要忽略的是哪一个，避免误伤其它告警"}, 400)
                return

            # ④ 匹配值还要"够具体"：非空不等于够窄 ——
            #    exe_path_prefix + "C:\" 或 cmdline_contains + "a" 依然一网打尽。
            #    放在对象断言之后：先告诉用户"要限定到哪个对象"，再说"值太宽"，
            #    提示顺序才符合排查顺序。
            broad = _match_too_broad(mtype, mvalue)
            if broad:
                self._json({"ok": False, "msg": broad}, 400)
                return

            try:
                e = whitelist.add(rid, mtype, mvalue, guard_file,
                                  str(body.get("note") or ""), subject=scope_subj)
            except ValueError as ex:
                # 已知项文件损坏时拒绝写入 —— 否则会把空表覆盖上去，
                # 用户的已知项全部永久丢失（红队 F-017）。
                self._json({"ok": False, "msg": str(ex)}, 409)
                return
            blocked = m._refresh_integrity_baseline()
            if blocked:
                self._json({"ok": True, "entry": e, "integrity_refresh": "blocked",
                            "changed_files": blocked,
                            "msg": "已加入已知项；但完整性基线刷新被拒绝——"
                                   "检测到其它程序文件与基线不一致，请先在「安全状态」中处理"})
            else:
                self._json({"ok": True, "entry": e,
                            "msg": "已加入已知项，该告警不再显示"})
        elif p == "/api/dev/trust/add":
            if not settings.load().get("dev_mode"):
                self._json({"ok": False, "msg": "开发者模式未开启：请先在设置（齿轮）里打开「开发者模式」"}, 403)
                return
            if str(body.get("confirm") or "") != "TRUST-DEV-PROGRAM":
                self._json({"ok": False, "msg": "开发者白名单仅用于临时调试：需显式确认 confirm=TRUST-DEV-PROGRAM，条目 24 小时有效"}, 400)
                return
            try:
                e = devtrust.add(str(body.get("match_type") or ""),
                                 str(body.get("value") or ""),
                                 str(body.get("note") or ""))
            except ValueError as ex:
                self._json({"ok": False, "msg": str(ex)}, 400)
                return
            self._json({"ok": True, "entry": e, "msg": "已加入开发者白名单，该程序不再标记"})
        elif p == "/api/dev/trust/remove":
            if not settings.load().get("dev_mode"):
                self._json({"ok": False, "msg": "开发者模式未开启"}, 403)
                return
            ok = devtrust.remove(str(body.get("id") or ""))
            self._json({"ok": bool(ok), "msg": "已移出开发者白名单" if ok else "未找到该条目"})
        elif p == "/api/elevate":
            # 开发者模式专用：弹一次 UAC，以管理员权限重启后台服务。
            # 仅在开发者模式开启时允许；POST 已过令牌/同源/Content-Type 校验。
            if not settings.load().get("dev_mode"):
                self._json({"ok": False,
                            "msg": "开发者模式未开启：请先在设置里打开「开发者模式」"}, 403)
                return
            if winapi.is_admin():
                self._json({"ok": True, "already": True,
                            "msg": "当前已经是管理员权限"})
                return
            port = 0
            try:
                port = int(self.server.server_address[1])
            except Exception:
                pass
            ok, msg = request_elevation(port)
            self._json({"ok": ok, "msg": msg}, 200 if ok else 400)
        elif p == "/api/enhanced/enable":
            # 增强检测（ETW 内核事件 + 内存注入扫描）需要管理员权限：
            # 用户主动点击后弹一次 UAC，由 elevate.py 重启服务为管理员权限。
            # 与开发者模式无关，任何用户都可开启；仍需通过 POST 令牌/同源校验。
            if winapi.is_admin():
                self._json({"ok": True, "already": True, "msg": "当前已经是管理员权限，增强检测已启用"})
                return
            port = 0
            try:
                port = int(self.server.server_address[1])
            except Exception:
                pass
            ok, msg = request_elevation(port)
            self._json({"ok": ok, "msg": msg}, 200 if ok else 400)
        elif p == "/api/response/restore":
            # 解除超级敏感模式的应急隔离：恢复网络与蓝牙，移除本次追加的防火墙阻止规则
            r = response.restore()
            if r.get("ok"):
                try:
                    with m.lock:
                        m.alerts.insert(0, {
                            "time": time.strftime("%H:%M:%S"), "ts": time.time(),
                            "level": "info", "score": 0,
                            "name": "已恢复网络与蓝牙", "pid": 0, "exe": "",
                            "response": True,
                            "rules": [{"id": "RSP", "title": "已恢复网络与蓝牙",
                                       "severity": "info", "evidence": r.get("msg") or "",
                                       "advice": "防火墙保持开启。若超级敏感模式仍开启，再次命中异常流量会再次触发隔离。"}],
                            "text": "[应急响应] " + (r.get("msg") or "已恢复网络与蓝牙"),
                        })
                        del m.alerts[200:]
                except Exception:
                    traceback.print_exc()
            self._json(r, 200 if r.get("ok") else 400)
        elif p == "/api/whitelist/remove":
            try:
                ok = whitelist.remove(str(body.get("id") or ""))
            except ValueError as ex:
                self._json({"ok": False, "msg": str(ex)}, 409)
                return
            blocked = m._refresh_integrity_baseline()
            if blocked:
                self._json({"ok": ok, "integrity_refresh": "blocked",
                            "changed_files": blocked,
                            "msg": "已移除；但完整性基线刷新被拒绝——"
                                   "检测到其它程序文件与基线不一致，请先在「安全状态」中处理"})
            else:
                self._json({"ok": ok, "msg": "已移除" if ok else "未找到该条目"})
        elif p == "/api/update/check":
            upd = getattr(m, "updater", None)
            if upd is None:
                self._json({"ok": False, "msg": "更新模块未启用"}, 400)
                return
            r = upd.check(auto=False)
            self._json(r, 200 if r.get("ok") else 400)
        elif p == "/api/update/apply":
            upd = getattr(m, "updater", None)
            if upd is None:
                self._json({"ok": False, "msg": "更新模块未启用"}, 400)
                return
            r = upd.apply(expected_version=str(body.get("version") or ""), auto=False)
            self._json(r, 200 if r.get("ok") else 400)
        elif p == "/api/shutdown":
            # 立即停止：先写管理员保护暂停标记（防看门狗/自愈任务复活），再异步强停辅助进程并退出主进程
            ok_pause = False
            try:
                os.makedirs(os.path.dirname(paths.PAUSE_FILE), exist_ok=True)
                with open(paths.PAUSE_FILE, "w", encoding="ascii") as _pf:
                    _pf.write("stop %s pid=%d\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), os.getpid()))
                ok_pause = True
            except Exception:
                ok_pause = False
            if not ok_pause:
                self._json({"ok": False, "msg": "停止失败：无法写入暂停标记（需要管理员权限）"}, 500)
                return
            try:
                m.running = False
            except Exception:
                pass
            self._json({"ok": True, "msg": "监视器已停止"})
            threading.Thread(target=_fast_stop, args=(m,), daemon=True).start()
        elif p in ("/api/net/start", "/api/net/duration", "/api/net/stop"):
            if m.netmon is None:
                self._json({"ok": False, "msg": "网络检测未启用（启动时用了 --no-net）"})
                return
            try:
                dur = float(body.get("duration") or netmon.DEFAULT_DURATION)
            except Exception:
                dur = float(netmon.DEFAULT_DURATION)
            if not math.isfinite(dur):
                self._json({"ok": False, "msg": "观测时长必须是有限数字（不接受 NaN / 无穷）"}, 400)
                return
            if p == "/api/net/start":
                # ⚠️ 加固（2026-10-13，对抗测试 F-106）：消息必须用**实际生效值**。
                #    start_session 内部同样会钳制到 [5, 7200]，用原始 dur 拼消息
                #    会出现"说 5.3 分、实际 5.0 分"这类说得和做的不一致。
                # 懒启动：第一次开始网络观测时才把采样线程拉起来
                if not getattr(m.netmon, "started", False):
                    m.netmon.start()
                real = m.netmon.start_session(dur)
                eff = (real or {}).get("duration", dur) if isinstance(real, dict) else dur
                self._json({"ok": True,
                            "msg": f"已开始一轮 {netmon.fmt_duration(eff)} 的网络观测"})
            elif p == "/api/net/duration":
                r = m.netmon.set_duration(dur)
                # F-003：非法入参（非数字 / NaN / 无穷）明确回 400 ——
                # 旧写法会把它静默钳成边界值并回"已改为 0.0 秒"，
                # 说的和做的不一样，排查时最费时间。
                if r.get("bad"):
                    self._json({"ok": False, "msg": r.get("msg") or "观测时长不合法"}, 400)
                    return
                # ⚠️ 加固（2026-10-13，对抗测试 F-106）：F-003 只覆盖了 NaN / inf，
                #    **有限但越界**的值（-1、1、4.9、1e308）仍会走进同一坑：
                #    消息用未钳制的原值，r["duration"] 是钳制后的实际值。
                #    实测 `duration=-1` → 消息「已改为 0.0 秒」而实际 5.0；
                #    `duration=1e308` → 消息里印出 300 多位的天文数字，实际 7200。
                #    修法：统一以 r["duration"]（真实生效值）拼消息。
                eff = r.get("duration", dur)
                if r.get("finalized"):
                    msg = f"观测时长已改为 {netmon.fmt_duration(eff)}，已到时间，本轮结算完成"
                elif r.get("restarted"):
                    msg = f"已按 {netmon.fmt_duration(eff)} 重新开始一轮观测"
                else:
                    msg = f"观测时长已改为 {netmon.fmt_duration(eff)}"
                # 原值与实际值不同时，明确说明被钳制到了哪里 —— 不让用户猜
                try:
                    if abs(float(dur) - float(eff)) > 1e-9:
                        _raw_show = f"{float(dur):g} 秒"
                        msg += (f"（你给的 {_raw_show} 超出允许范围 "
                                f"5 秒 ~ 2 小时，已按边界值执行）")
                except (TypeError, ValueError):
                    pass
                self._json({"ok": True, "msg": msg, **r})
            else:
                self._json(m.netmon.stop_session())
        else:
            self._send(404, b"not found", "text/plain; charset=utf-8")


# ================================================================
# 规则 / IOC 目录（供界面展示）
# ================================================================

_RULE_DOC = [
    ("P001", "伪装系统进程", "critical", "进程名是系统进程名但不在系统目录"),
    ("P001B", "同形/错拼伪装系统进程", "high",
     "进程名归一化后与系统进程名相同或仅差一个字符（同形 Unicode/零宽/错拼）"),
    ("P002", "父进程异常（PPID 欺骗）", "high", "系统进程由非系统目录的程序拉起"),
    ("P002B", "系统父进程下的非常规子进程", "high", "未签名程序挂在系统父进程名下（银狐伪造进程树）"),
    ("P003", "数字签名伪造（摘要校验失败）", "critical", "内嵌签名但文件摘要不符"),
    ("P004", "使用被滥用/伪造的签名主体", "critical", "签名主体命中银狐滥用名单"),
    ("P005", "未签名程序持有对外连接", "medium", "无签名 + ESTABLISHED 外联"),
    ("P006", "程序运行于用户可写目录", "medium", "Users\\Public / ProgramData / Temp 等"),
    ("P007", "随机化程序名", "medium", "5–12 位大小写混杂、非英文单词"),
    ("P008", "可执行文件伪装扩展名", "high", "运行中进程的扩展名非可执行类型"),
    ("P009", "命令行写入 Defender 排除项", "critical", "Add-MpPreference -ExclusionPath"),
    ("P010", "命令行内存加载 / 下载执行", "high", "IEX / DownloadString / FromBase64String"),
    ("P010B", "命令行使用 Base64 编码执行", "medium", "-EncodedCommand（正规运维也常用，故权重较低）"),
    ("P011", "命令行静默绕过 PowerShell 策略", "medium", "-ExecutionPolicy Bypass + 隐藏/无配置/脚本文件"),
    ("P012", "命令行注册 SYSTEM 级计划任务", "high", "Register-ScheduledTask -Xml / schtasks /ru system"),
    ("P013", "命令行破坏系统恢复/日志/防火墙", "high", "vssadmin delete shadows / wevtutil cl"),
    ("P014", "命令行终止安全软件进程", "critical", "taskkill 目标为安全软件"),
    ("P015", "命令行写入注册表启动项", "high", "reg add ...\\Run"),
    ("P016", "连接已知银狐 C2", "critical", "IP 命中公开 C2 清单"),
    ("P017", "未签名程序连接银狐常用非标端口", "high", "18300 / 7000 / 8001 等（仅未签名进程）"),
    ("P018", "命中银狐传播/C2 域名", "critical", "域名命中公开 IOC"),
    ("P019", "非常规进程直连公共 DNS", "medium", "疑似 DoH 隐蔽信道"),
    ("P020", "进程名命中银狐 IOC", "critical", "文件名命中公开样本清单"),
    ("P021", "进程路径命中银狐 IOC 目录特征", "critical", "Users\\Public\\<随机>\\ 等"),
    ("P022", "运行于 Program Files 下的随机目录", "high", "Program Files (x86)\\<随机名>\\"),
    ("P024", "程序位于开机启动目录", "high", "Startup 目录"),
    ("P025", "非常规程序监听端口", "high", "无签名 + 用户目录 + LISTEN"),
    ("P026", "系统 LOLBin/脚本宿主从用户可写目录加载脚本或 DLL", "high",
     "rundll32/regsvr32/mshta/wscript/cscript/PowerShell 引用 Public/Temp/Downloads 中的文件"),
    ("P030", "多项弱特征叠加", "high", "3 条以上独立弱特征同时命中同一进程"),
    ("M001", "编码命令解码后暴露高危意图", "high",
     "PowerShell -EncodedCommand 安全解码后命中下载执行/持久化/关闭防护等"),
    ("M002", "行为意图异常", "high",
     "隐藏执行/下载/混淆/持久化/关闭防护等行为维度组合"),
    ("M003", "异常进程链", "high",
     "文档/浏览器/压缩包程序或脚本宿主拉起脚本宿主/LOLBin"),
    ("T001", "计划任务名命中银狐 IOC", "critical", "任务名字面命中"),
    ("T002", "冒用系统更新任务名", "critical", "MicrosoftEdgeUpdateTask* 但目标非官方目录"),
    ("T003", "隐藏的高频计划任务指向非常规目录", "high", "Hidden + ≤30min + 用户目录/随机目录"),
    ("T004", "计划任务执行目标位于非常规目录", "high", "Users\\Public / ProgramData / 随机目录"),
    ("T005", "计划任务名为长英文语句", "medium", "AI 批量生成的废话任务名"),
    ("T008", "计划任务以隐藏方式执行脚本且目标在用户可写位置", "high",
     "powershell/cmd/wscript + 隐藏窗口标志 + 脚本或工作目录在用户可写目录"),
    ("T006", "高权限计划任务指向非常规目录", "high", "Highest + 非常规目录"),
    ("T007", "任务存放于系统任务路径但名称非系统组件", "medium", "\\Microsoft\\Windows\\AppID\\"),
    ("T009", "计划任务从数据目录运行未签名程序", "high",
     "ProgramData/AppData 下的未签名目标 + 隐藏/高频/最高权限"),
    ("S001", "服务二进制命中银狐 IOC", "critical", "文件名命中"),
    ("S002", "服务二进制位于用户可写目录", "high", "非常规服务路径"),
    ("S003", "服务指向伪装扩展名文件", "high", ".jpg/.dat/.db 等"),
    ("S004", "服务指向随机命名程序", "medium", "随机名服务二进制"),
    ("S005", "服务从数据目录运行未签名程序", "high",
     "ProgramData/AppData 下的未签名服务二进制"),
    ("D001", "加载了已知易受攻击驱动", "critical", "BYOVD 驱动名单"),
    ("D002", "驱动文件名命中银狐 IOC", "critical", "文件名命中"),
    ("D003", "驱动文件位于用户可写目录", "high", "非 System32\\drivers"),
    ("D004", "驱动文件伪装扩展名", "critical", "ranchserv.jpg 类"),
    ("H001", "安全厂商域名被劫持到回环地址", "critical", "hosts 劫持"),
    ("H002", "hosts 存在指向回环地址的条目", "medium", "需人工核对"),
    ("R001", "Defender 排除项包含大范围系统目录", "critical", "C:\\Users / C:\\ProgramData 等"),
    ("R002", "Defender 排除了银狐相关进程", "critical", "xwizard.exe / wuauclt.exe"),
    ("R003", "存在银狐专用注册表键", "critical", "HKLM\\SOFTWARE\\JDBCC"),
    ("R004", "注册表启动项指向用户可写目录", "high", "Run 键异常路径"),
    ("R004B", "注册表启动项命中银狐路径 IOC", "critical", "Run 键值命中公开路径特征（如 Adobe\\h<数字>.ini）"),
    ("R005", "开机启动目录存在可疑文件", "high", "随机名 / 伪装扩展名 / 快捷方式指向用户可写目录"),
    ("R006", "注册表启动项以隐藏/编码方式执行脚本", "high",
     "Run 键值命中高危命令行规则，或使用编码 PowerShell"),
    ("F001", "发现伪装扩展名的可执行文件", "critical", "扩展名与 PE 头不符"),
    ("F002", "发现银狐 IOC 文件名", "critical", "文件名命中"),
    ("F003", "发现银狐组合落地目录", "critical", "edge.xml + edge.jpg + 随机 exe"),
    ("X001", "加载银狐 IOC 模块", "critical", "内存模块命中"),
    ("X002", "加载伪装扩展名的可执行模块", "critical", "内存中 PE 伪装"),
    ("X003", "疑似白加黑侧加载", "high", "进程目录下的未签名 DLL"),
    ("X004", "同目录 DLL 占用系统组件名（签名有效）", "high",
     "黑 DLL 签名有效时 X003 静默，靠系统组件同名位置识别"),
    ("X005", "同目录 DLL 与主程序签发主体不一致", "low",
     "签名有效的白加黑：黑 DLL 的签发主体与主程序不同"),
    ("X006", "从公共可写目录加载未签名 DLL", "high",
     "宿主在白名单目录、载荷在 Public / Temp / Downloads"),
    ("N001", "外联呈现周期性心跳", "high",
     "连接建立或数据突发的间隔高度规律（低抖动）—— C2 心跳的典型时间特征"),
    ("N002", "连接已知银狐 C2 地址（网络会话层）", "critical",
     "会话期间实测到与公开披露 C2 的活动连接"),
    ("N003", "规律性外联 + 进程本身已判高风险", "critical",
     "网络规律性与进程行为两条独立证据同时指向同一目标"),
    ("N004", "未签名程序连接银狐常用非标端口", "high",
     "会话期间实测到未签名进程连向 18300 / 7000 / 8001 等端口"),
    ("N005", "高风险进程持有对外连接", "high",
     "进程行为已判 critical/high，且确实保持着公网连接"),
    ("N006", "白加黑侧加载进程持有公网连接", "high",
     "模块侧加载强信号 + 进程持有公网连接"),
    ("P032", "线程起始地址不在任何已加载模块内", "high",
     "疑似远程线程注入 / Shellcode 线程（ETW 线程事件 + 内存扫描）"),
    ("P033", "进程私有可执行内存中出现 PE 映像", "high",
     "反射式 DLL 加载 / 手动映射（私有 MEM_PRIVATE 可执行区含 MZ/PE 头）"),
    ("P035", "新进程：可写目录 + 随机命名（签名未验完）", "medium",
     "ETW 进程启动事件实时捕获：强可写目录 + 随机文件名，签名尚未校验"),
    ("R007", "WMI 事件订阅（持久化）", "high",
     "root\\subscription 中存在 __EventFilter + EventConsumer 命令/脚本消费者"),
    ("R008", "COM 劫持（HKCU CLSID 覆盖）", "high",
     "HKCU\\Software\\Classes\\CLSID 指向用户可写目录或未签名组件"),
    ("R009", "BITS 任务通知命令（持久化）", "high",
     "BITS 任务 NotifyCmdLine 在下载完成后执行命令"),
    ("RSP", "超级敏感模式应急隔离处置", "critical",
     "异常流量自动断网 / 断蓝牙 / 拉起防火墙 / 调用 Microsoft Defender（可在设置恢复）"),
]

# 规则号 → 规则名（报告里还原网络行的判定依据用，见 _flow_rules_text）。
# ⚠️ 必须在这里（_RULE_DOC 之后）**直接定义**，不能在文件前部先写个空字典占位 ——
#    那样会被这个赋值顺序覆盖掉，运行时报 NameError / 拿到空表。
_RULE_TITLE = {rid: title for rid, title, _sev, _desc in _RULE_DOC}


def rule_catalog() -> list[dict]:
    return [{"rule_id": r, "title": t, "severity": s,
             "severity_zh": rules.SEVERITY_ZH[s], "desc": d}
            for r, t, s, d in _RULE_DOC]


def ioc_catalog() -> dict:
    import iocs
    return {
        "version": iocs.IOC_VERSION,
        "sources": iocs.IOC_SOURCES,
        "domains": iocs.MALICIOUS_DOMAINS,
        "ips": iocs.MALICIOUS_IPS,
        "ports": iocs.SUSPICIOUS_PORTS,
        "filenames": iocs.MALICIOUS_FILENAMES,
        "task_names": iocs.MALICIOUS_TASK_NAMES,
        "drivers": iocs.VULNERABLE_DRIVERS,
        "signers": iocs.ABUSED_SIGNERS,
        "hosts_targets": iocs.HOSTS_HIJACK_DOMAINS,
        "reg_keys": iocs.MALICIOUS_REG_KEYS,
    }


# ================================================================
# 报告导出
# ================================================================

# ================================================================
# 排查报告
# ================================================================
# ⚠️ 报告的核心约束：**顶部所有数字必须与下方表格逐行对应**。
#    初版把顶部 KPI 的计数直接取自 summary，而表格行是另外循环出来的，
#    两边口径不同（KPI 只按"进程"分等级，表格却还列了系统痕迹）——
#    于是同一份报告上写着「高危 0」，下面却列出一堆「高危」行。
#    这类自相矛盾比少报更伤可信度：试用者会立刻不再相信任何数字。
#    现在计数与表格行都由 report_buckets() 产出，改一处即同时改两处。

_KIND_ZH = {
    "task": "计划任务", "service": "系统服务", "driver": "内核驱动",
    "hosts": "hosts 文件", "registry": "注册表", "file": "文件特征",
    "wmi": "WMI 订阅", "com": "COM 劫持", "bits": "BITS 任务",
}
_LEVELS = ("critical", "high", "medium", "low")
# 规则号 → 规则名（_RULE_TITLE）在文件后部、_RULE_DOC 之后构建，
# 报告里网络行只有 finding_ids，靠它还原成可读文字。


def _tally(items) -> dict:
    c = {k: 0 for k in _LEVELS}
    c["clean"] = 0
    for it in items:
        lv = (it or {}).get("level") or "clean"
        c[lv] = c.get(lv, 0) + 1
    return c


def report_buckets(st: dict) -> dict:
    """报告里三张表的**行**与**计数** —— 全报告唯一的数字来源。

    网络部分有两类行：
      · `nets`  有规则命中的（计入风险等级）
      · `watch` 规律性 ≥55 但无旁证命中的「观察项」（只展示，不计入风险）
    分开计数并在标题里写明，避免"看着像告警、其实不算风险"的误读。
    """
    procs = [p for p in (st.get("processes") or []) if (p.get("level") or "clean") != "clean"]
    arts = list(st.get("artifacts") or [])
    flows = ((st.get("net") or {}).get("flows") or [])
    nets = [f for f in flows if (f.get("level") or "clean") != "clean"]
    watch = [f for f in flows
             if (f.get("level") or "clean") == "clean" and (f.get("regularity") or 0) >= 55]

    c_proc, c_art, c_net = _tally(procs), _tally(arts), _tally(nets)
    c_all = {k: c_proc[k] + c_art[k] + c_net[k] for k in _LEVELS}
    return {
        "procs": procs, "arts": arts, "nets": nets, "watch": watch,
        "c_proc": c_proc, "c_art": c_art, "c_net": c_net, "c_all": c_all,
        "rows": len(procs) + len(arts) + len(nets),
        "need_action": c_all["critical"] + c_all["high"],
    }


def _flow_rules_text(f: dict) -> str:
    """网络行的「判定依据」文案：优先用规则号 + 规则名，否则退回判决语。

    ⚠️ **绝不能直接访问 `f['findings']`** —— 下发给前端的网络流量是精简结构
    （`netmon._slim_flow`），里面**没有** findings，只有 `finding_ids`。
    报告初版直接取了 `f['findings']`，于是只要存在"规律性观察项"或"可疑外联"，
    导出就会 `KeyError('findings')` 整个失败（实测踩过，用户报的就是这个）。
    """
    ids = f.get("finding_ids") or []
    if ids:
        return "；".join(
            (f"[{i}] {_RULE_TITLE[i]}" if _RULE_TITLE.get(i) else f"[{i}]") for i in ids)
    return f.get("verdict") or ""


def _match_too_broad(mtype: str, value: str) -> str:
    """匹配值是否宽到"一网打尽"。返回错误说明；够具体则返回空串。

    ⚠️ 这是**启发式下限，不是安全边界**。真正的结构性防线是调用点里
    「这条 entry 只命中一个对象」的断言 —— 两者叠加使用：

      · 对象断言挡住"现在就已经命中多个对象"的条目；
      · 具体性下限挡住"现在只命中一个、但宽到能放行**将来**出现的对象"的条目。

    只做前者会漏：`exe_path_prefix = "C:\\"` 在当前快照里可能只命中一个对象
    （因为该规则此刻只有一个对象命中），但它把整个 C 盘都放行了 ——
    以后任何落在 C 盘的同类对象都会被静默忽略。红队 §2.1.3 指的就是这个残留。
    """
    v = (value or "").strip()
    if mtype == "exe_path_prefix":
        # 至少要到「盘符:\目录\子目录」这一级
        segs = [x for x in v.replace("/", "\\").split("\\")
                if x and not x.endswith(":")]
        if len(segs) < 2:
            return (f"路径前缀太宽（{v}）——至少给到「盘符:\\目录\\子目录」，"
                    f"否则等于把这一整片目录都放行")
    elif mtype in ("cmdline_contains", "subject_text_contains"):
        if len(v) < 8:
            return f"匹配文本太短（{v}）——至少 8 个字符，否则会命中大量无关对象"
    return ""


_ARTIFACT_SECTION_ZH = {
    "tasks": "计划任务", "drivers": "内核驱动", "run_keys": "注册表启动项",
    "defender": "Defender 排除项", "suspicious_reg": "可疑注册表键",
    "wmi_sub": "WMI 事件订阅", "bits": "BITS 任务",
}


def display_proc_name(p: dict) -> str:
    """取进程的**可显示**名称。

    受保护的内核/驱动宿主进程（如 PID 312）系统会拒绝读取 name，
    psutil 返回空串。直接渲染就会在表格与报告里留下一格空白 ——
    用户无法判断"这行是什么"，也不知道空白代表"读不到"而非"程序有问题"。
    这里统一兜底成一句明确说明，与界面上的 name_unreadable 词条对应。
    """
    nm = (p or {}).get("name") or ""
    if nm:
        return nm
    pid = (p or {}).get("pid")
    return f"系统受保护进程 · PID {pid}" if pid else "系统受保护进程"


def build_report_html(st: dict) -> str:
    """由一份 state 快照生成 HTML 报告。

    纯函数（只读 st、不碰文件系统）—— 这样可以用合成数据做回归测试，
    专门盯住"顶部数字与下方表格不一致"这类问题。
    """
    import iocs

    s = st["summary"]
    b = report_buckets(st)
    ca, cp, car, cn = b["c_all"], b["c_proc"], b["c_art"], b["c_net"]
    net = st.get("net") or {}
    ns = net.get("summary") or {}
    nses = net.get("session") or {}

    def esc(x):
        return (str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))

    # ---- 结论：与上方计数同源，且覆盖"只有中危/低危"的情况
    #（初版只在 critical/high 时才有话说，于是"有中危"也会显示"未发现高风险特征"）
    if ca["critical"]:
        concl = ('<b style="color:#ff5c5c">发现严重风险项，高度疑似银狐木马活动，'
                 '请立即断网并处置。</b>')
    elif ca["high"]:
        concl = '<b style="color:#ffa53d">存在高危异常项，建议逐条核查。</b>'
    elif ca["medium"]:
        concl = ('<b style="color:#ffd666">存在若干中危可疑项，建议核对后决定是否处置。</b>')
    elif ca["low"]:
        concl = '<b style="color:#63b3ff">仅有低危观察项，通常无需处置。</b>'
    else:
        concl = ('本轮扫描未发现银狐相关风险特征。注意：本工具基于行为特征，'
                 '不能替代杀毒软件全盘扫描。')

    # ---- 未取到的制品小节（F-008）
    # "没查到"和"没取到"必须分开写。合并成一句"未发现异常"就是假阴性 ——
    # 用户会以为那几类查过了、是干净的，实际上根本没采集到。
    _unav = list(s.get("artifact_unavailable") or [])
    _unav_html = ""
    if _unav:
        _names = "、".join(_ARTIFACT_SECTION_ZH.get(k, k) for k in _unav)
        _unav_html = (f'<div class="warnbox">⚠ 本次有 <b>{len(_unav)}</b> 类系统痕迹'
                      f'<b>未取到</b>：{_names}。<br>这几类<b>没有结论</b>，'
                      f'不等于没有异常 —— 请重新扫描或检查权限。</div>')

    # ---- 二、异常进程
    rows = []
    for p in b["procs"]:
        # 一律用 .get + 兜底：报告是"事后取证"的载体，不能因为某个字段缺失
        # 而生成出带 undefined/KeyError 的报告（KeyError 会让整个导出直接失败）。
        _lv = p.get("level") or "clean"
        rows.append(
            "<tr>"
            f"<td class='sev {_lv}'>{rules.SEVERITY_ZH.get(_lv,'')}</td>"
            f"<td>{p.get('score') or 0}</td><td>{p.get('pid')}</td>"
            f"<td>{esc(display_proc_name(p))}</td>"
            f"<td class='path'>{esc(p.get('exe') or '')}</td>"
            f"<td>{esc(rules.sig_label(p))}</td>"
            f"<td>{esc('；'.join(f['title'] for f in p.get('findings') or []))}</td>"
            "</tr>")

    # ---- 三、系统痕迹
    arows = []
    for a in b["arts"]:
        kind = _KIND_ZH.get(a.get("kind", ""), a.get("kind", ""))
        arows.append(
            "<tr>"
            f"<td class='sev {a.get('level') or 'clean'}'>{rules.SEVERITY_ZH.get(a.get('level') or 'clean','')}</td>"
            f"<td>{a.get('score') or 0}</td><td>{esc(kind)}</td><td>{esc(a.get('title') or '')}</td>"
            f"<td class='path'>{esc(a.get('subtitle',''))}</td>"
            f"<td>{esc('；'.join(f['title'] for f in a.get('findings') or []))}</td>"
            "</tr>")

    # ---- 四、网络外联
    nrows = []
    for f in (b["nets"] + b["watch"]):
        lv = f.get("level") or "clean"
        badge = (rules.SEVERITY_ZH.get(lv, "") if lv != "clean" else "观察")
        cls = lv if lv != "clean" else "watch"
        nrows.append(
            "<tr>"
            f"<td class='sev {cls}'>{badge}</td>"
            f"<td>{float(f.get('score') or 0):.0f}</td>"
            f"<td>{esc(f['regularity'] if f['regularity'] is not None else '不可评估')}</td>"
            f"<td>{esc(f['avg_interval'] if f['avg_interval'] is not None else '—')}</td>"
            f"<td>{f['pid']}</td><td>{esc(f['name'])}</td>"
            f"<td class='path'>{esc(f['rip'])}:{f['rport']}</td>"
            f"<td>{esc(f['ip_scope_zh'])}</td>"
            f"<td>{esc(_flow_rules_text(f))}</td>"
            "</tr>")

    net_html = ""
    if net:
        estats_txt = ("可用 —— 已启用每连接字节统计，可识别长连接上的周期性数据心跳"
                      if net.get("estats") else
                      "不可用 —— " + esc(net.get("estats_note") or "未启用") +
                      "；本次仅依据连接建立事件判定，长连接型心跳可能漏检")
        net_html = f"""
<h2>四、网络外联与心跳规律性 —— 可疑 {len(b['nets'])} 项 / 规律性观察 {len(b['watch'])} 项</h2>
<div class="meta">观测 {esc(nses.get('duration', 0))} 秒 ·
 采样周期 {esc(net.get('sample_interval'))} 秒 ·
 活动连接 {esc(net.get('live_conns', 0))} 条 ·
 流量条目 {esc(ns.get('flows', 0))} 个 ·
 其中可评估规律性 {esc(ns.get('evaluated', 0))} 个 ·
 规律性 ≥85 的 {esc(ns.get('high_reg', 0))} 个<br>
 字节统计（estats）：{estats_txt}</div>
<p><b>「观察」是什么意思</b>：规律性 ≥55 但没有旁证（进程可信、目标端点也不可疑）的外联，
只作为时序观察展示，<b>不计入风险等级</b>。软件更新检查、遥测上报同样极其规律，
只凭"像机器打拍子"就告警会让这一页失去意义。</p>
<table><tr><th>等级</th><th>风险分</th><th>规律性</th><th>平均周期(s)</th>
<th>PID</th><th>进程</th><th>远端</th><th>地址归属</th><th>判定依据</th></tr>
{''.join(nrows) or '<tr><td colspan="9">未发现规律性异常或可疑的网络外联</td></tr>'}</table>
"""
    else:
        net_html = ("<h2>四、网络外联与心跳规律性</h2>"
                    "<p>本次未启用网络检测。</p>")

    # ---- 五、高危项详情（进程 + 系统痕迹，与上面的计数同源）
    # ⚠️ 这里的每一项都必须用 .get 取：报告是"事后取证"的载体，
    #    它的正确性不能依赖"上游一定填好了 findings/level/score"。
    #    2026-10-08 回归用例实测：进程缺 findings 键时 p["findings"] 抛 KeyError，
    #    整个导出直接失败 —— 而用户点"导出报告"往往正是为了留证据。
    detail_blocks = []
    for p in b["procs"]:
        if (p.get("level") or "clean") not in ("critical", "high"):
            continue
        items = "".join(
            f"<li><b>[{esc(f.get('rule_id') or '')}] {esc(f.get('title') or '')}</b>"
            f"<div class='ev'>{esc(f.get('evidence') or '')}</div>"
            f"<div class='ad'>{esc(f.get('advice') or '')}</div></li>"
            for f in (p.get("findings") or []))
        _plv = p.get("level") or "clean"
        detail_blocks.append(
            f"<div class='card'><h3>{esc(display_proc_name(p))} <span class='pid'>进程 · PID {p.get('pid')}</span>"
            f"<span class='sev {_plv}'>{rules.SEVERITY_ZH.get(_plv,'')} · {p.get('score') or 0}分</span></h3>"
            f"<div class='path'>{esc(p.get('exe') or '')}</div>"
            f"<div class='path'>命令行：{esc((p.get('cmdline_str') or '')[:300])}</div>"
            f"<ul>{items}</ul></div>")
    for a in b["arts"]:
        if (a.get("level") or "clean") not in ("critical", "high"):
            continue
        items = "".join(
            f"<li><b>[{esc(f.get('rule_id') or '')}] {esc(f.get('title') or '')}</b>"
            f"<div class='ev'>{esc(f.get('evidence') or '')}</div>"
            f"<div class='ad'>{esc(f.get('advice') or '')}</div></li>"
            for f in (a.get("findings") or []))
        kind = _KIND_ZH.get(a.get("kind", ""), a.get("kind", ""))
        _alv = a.get("level") or "clean"
        detail_blocks.append(
            f"<div class='card'><h3>{esc(a.get('title') or '')} <span class='pid'>系统痕迹 · {esc(kind)}</span>"
            f"<span class='sev {_alv}'>{rules.SEVERITY_ZH.get(_alv,'')} · {a.get('score') or 0}分</span></h3>"
            f"<div class='path'>{esc(a.get('subtitle',''))}</div>"
            f"<ul>{items}</ul></div>")

    ts = time.strftime("%Y%m%d-%H%M%S") + "-%03d" % (int(time.time() * 1000) % 1000)
    html = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>车干的检测工具 · 主机排查报告 {ts}</title>
<style>
 body{{background:#0b1220;color:#dbe6f3;font:14px/1.7 "Microsoft YaHei",system-ui,sans-serif;
   margin:0;padding:32px 40px}}
 h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:16px;margin:28px 0 10px;
   border-left:3px solid #3b82f6;padding-left:10px}}
 h3{{font-size:15px;margin:0 0 6px;display:flex;gap:10px;align-items:center}}
 .meta{{color:#7d8fa9;font-size:13px;margin-bottom:18px}}
 .warnbox{{margin:12px 0;padding:10px 14px;border-radius:6px;font-size:13px;line-height:1.7;color:#ffd666;background:rgba(255,166,61,.10);border-left:3px solid #ffa53d}}
 .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}}
 .kpi{{background:#121c2e;border:1px solid #1e2d45;border-radius:10px;padding:12px 14px}}
 .kpi b{{display:block;font-size:24px;color:#e8f0fb}} .kpi span{{color:#7d8fa9;font-size:12px}}
 table{{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}}
 th,td{{border-bottom:1px solid #1c2942;padding:7px 8px;text-align:left;vertical-align:top}}
 th{{background:#101a2b;color:#8fa6c4;font-weight:600}}
 .path{{font-family:Consolas,monospace;font-size:12px;color:#9db4d0;word-break:break-all}}
 .sev{{font-weight:700;white-space:nowrap}}
 .sev.critical{{color:#ff5c5c}} .sev.high{{color:#ffa53d}}
 .sev.medium{{color:#ffd666}} .sev.low{{color:#63b3ff}}
 .sev.watch{{color:#7d8fa9}}
 .tally td,.tally th{{text-align:center}} .tally td:first-child,.tally th:first-child{{text-align:left}}
 .tally tr.sum td{{border-top:2px solid #2b3d5c;font-weight:700;background:#101a2b}}
 .note{{color:#7d8fa9;font-size:12.5px;background:#101a2b;border-left:2px solid #2b3d5c;
   padding:9px 12px;border-radius:6px}}
 .card{{background:#111b2c;border:1px solid #1e2d45;border-radius:10px;
   padding:14px 16px;margin:10px 0}}
 .card ul{{margin:8px 0 0;padding-left:18px}} .card li{{margin-bottom:10px}}
 .ev{{color:#9db4d0;font-size:12.5px;white-space:pre-wrap;margin:2px 0}}
 .ad{{color:#6fbf8b;font-size:12.5px;margin-top:2px}}
 .pid{{color:#7d8fa9;font-size:12px;font-weight:400}}
 footer{{margin-top:32px;color:#5d6f88;font-size:12px;border-top:1px solid #1c2942;padding-top:12px}}
</style></head><body>
<h1>银狐（SilverFox）木马 · 主机排查报告</h1>
<div class="meta">生成时间 {time.strftime('%Y-%m-%d %H:%M:%S')} ·
 主机 {os.environ.get('COMPUTERNAME','')} ·
 用户 {os.environ.get('USERNAME','')} ·
 管理员权限：{'是' if s['admin'] else '否'} ·
 已扫描 {s['scan_count']} 轮 · IOC 版本 {iocs.IOC_VERSION} · 程序版本 {version.VERSION}</div>

<div class="grid">
 <div class="kpi"><b>{s['total']}</b><span>进程总数</span></div>
 <div class="kpi"><b>{b['rows']}</b><span>异常项合计</span></div>
 <div class="kpi"><b style="color:#ff5c5c">{ca['critical']}</b><span>严重项</span></div>
 <div class="kpi"><b style="color:#ffa53d">{ca['high']}</b><span>高危项</span></div>
 <div class="kpi"><b>{s['connections']}</b><span>网络连接</span></div>
 <div class="kpi"><b>{len(b['watch'])}</b><span>规律性观察项</span></div>
</div>

<h2>一、结论摘要</h2>
<p>{concl}</p>
{_unav_html}

<p><b>本报告共列出 {b['rows']} 项异常</b>（其中需优先处置的严重+高危共
<b>{b['need_action']}</b> 项），按类别分布如下：</p>
<table class="tally">
<tr><th>类别</th><th>严重</th><th>高危</th><th>中危</th><th>低危</th><th>合计</th></tr>
<tr><td>异常进程</td><td>{cp['critical']}</td><td>{cp['high']}</td>
    <td>{cp['medium']}</td><td>{cp['low']}</td><td>{len(b['procs'])}</td></tr>
<tr><td>系统痕迹</td><td>{car['critical']}</td><td>{car['high']}</td>
    <td>{car['medium']}</td><td>{car['low']}</td><td>{len(b['arts'])}</td></tr>
<tr><td>网络外联</td><td>{cn['critical']}</td><td>{cn['high']}</td>
    <td>{cn['medium']}</td><td>{cn['low']}</td><td>{len(b['nets'])}</td></tr>
<tr class="sum"><td>合计</td><td>{ca['critical']}</td><td>{ca['high']}</td>
    <td>{ca['medium']}</td><td>{ca['low']}</td><td>{b['rows']}</td></tr>
</table>
<p class="note"><b>口径说明</b>：本表数字与下方各表格<b>逐行对应</b> ——
"异常进程"对应第二节、"系统痕迹"对应第三节、"网络外联"对应第四节。
三者是<b>三类不同的对象</b>（运行中的进程 / 系统里的持久化与落地痕迹 / 网络连接），
所以各自的等级计数分开列，不能只看其中一栏就下结论。</p>

<h2>二、异常进程 —— {len(b['procs'])} 项</h2>
<table><tr><th>等级</th><th>评分</th><th>PID</th><th>名称</th><th>路径</th>
<th>签名</th><th>命中规则</th></tr>{''.join(rows) or '<tr><td colspan="7">无</td></tr>'}</table>

<h2>三、系统痕迹异常 —— {len(b['arts'])} 项</h2>
<p class="note"><b>「系统痕迹」指什么</b>：木马除了"正在运行的进程"之外，
还会在系统里留下需要长期存在的东西 —— 计划任务、系统服务、内核驱动、
hosts 文件改动、注册表启动项与 Defender 排除项、以及磁盘上落地的伪装文件。
它们的特点是<b>进程被杀掉之后依然存在</b>，所以必须单独查、单独清。
本工具把这一类统一叫"系统痕迹"（也叫系统制品 / 制品）。</p>
<table><tr><th>等级</th><th>评分</th><th>类型</th><th>对象</th><th>位置</th>
<th>命中规则</th></tr>{''.join(arows) or '<tr><td colspan="6">无</td></tr>'}</table>

{net_html}

<h2>五、高危项详情与处置建议 —— {b['need_action']} 项</h2>
{''.join(detail_blocks) or '<p>无严重 / 高危项。</p>'}

<footer>本报告由「车干的检测工具」（原名：银狐进程监视器）自动生成。检测规则依据 CNCERT/天融信、FreeBuf、火绒安全实验室、
先知社区等公开技术报告编制；IOC 会随木马迭代失效，请定期更新。<br>
本工具为行为检测辅助工具，无法覆盖纯内存执行、内核级隐藏等场景，不能替代专业 EDR 与杀毒软件。
网络章节的规律性判定基于本机连接表与 TCP 统计计数器，<b>不抓包、不解密、不发起任何网络请求</b>。</footer>
</body></html>"""
    return html


def _prune_reports(keep: int = 50) -> None:
    """红队 R84：导出频率限制之外，报告目录最多保留最近 50 份，防止长期刷导出占满磁盘。"""
    try:
        fs = [os.path.join(REPORT_DIR, x) for x in os.listdir(REPORT_DIR)]
        fs = [x for x in fs if os.path.isfile(x)]
        fs.sort(key=os.path.getmtime, reverse=True)
        for x in fs[keep:]:
            try:
                os.remove(x)
            except Exception:
                pass
    except Exception:
        pass


def export_report(m: Monitor) -> str:
    os.makedirs(REPORT_DIR, exist_ok=True)
    _prune_reports()
    ts = time.strftime("%Y%m%d-%H%M%S") + "-%03d" % (int(time.time() * 1000) % 1000)
    path = os.path.join(REPORT_DIR, f"车干的检测工具-排查报告-{ts}.html")
    html = build_report_html(m.state())
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path


def export_table(m: Monitor, fmt: str = "csv") -> str:
    """把当前进程表导出成 CSV / JSON，供 Excel 或二次分析。"""
    st = m.state()
    os.makedirs(REPORT_DIR, exist_ok=True)
    _prune_reports()
    ts = time.strftime("%Y%m%d-%H%M%S") + "-%03d" % (int(time.time() * 1000) % 1000)
    if fmt == "json":
        path = os.path.join(REPORT_DIR, f"进程清单-{ts}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"summary": st.get("summary"),
                       "processes": st.get("processes"),
                       "alerts": st.get("alerts")},
                      f, ensure_ascii=False, indent=2, default=str)
        return path

    path = os.path.join(REPORT_DIR, f"进程清单-{ts}.csv")
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["PID", "进程名", "路径", "等级", "分数", "签名",
                    "连接数", "远端地址", "命中规则"])
        for p in st.get("processes") or []:
            conns = p.get("connections") or []
            remotes = ";".join(sorted({c.get("rip", "") for c in conns
                                       if c.get("rip")}))
            hits = ";".join(str(x.get("title") or "")
                            for x in (p.get("findings") or []))
            w.writerow([
                p.get("pid"),
                p.get("name") or "",
                p.get("exe") or "",
                p.get("level") or "",
                p.get("score") or 0,
                (p.get("signature") or {}).get("kind") or "",
                len(conns),
                remotes,
                hits,
            ])
    return path


def _defender_exe() -> str:
    base = os.path.join(os.environ.get("ProgramData", ""),
                        r"Microsoft\Windows Defender\Platform")
    cands = []
    try:
        cands += [os.path.join(d, "MpCmdRun.exe")
                  for d in sorted(glob.glob(os.path.join(base, "*")), reverse=True)]
    except Exception:
        pass
    cands += [r"C:\Program Files\Windows Defender\MpCmdRun.exe",
              r"C:\Program Files (x86)\Windows Defender\MpCmdRun.exe"]
    for c in cands:
        if os.path.isfile(c):
            return c
    return ""


def defender_scan(path: str) -> dict:
    """用 Windows Defender 扫一个文件（本地命令行，不联网查询）。"""
    try:
        ok_local, why_local = winapi.local_path_only(path)
    except Exception:
        ok_local, why_local = False, "路径校验失败"
    if not ok_local:
        return {"ok": False, "msg": why_local}
    if not path or not os.path.isfile(path):
        return {"ok": False, "msg": "文件不存在或无法访问"}
    exe = _defender_exe()
    if not exe:
        return {"ok": False, "msg": "找不到 MpCmdRun.exe（Defender 可能已关闭）"}
    try:
        r = subprocess.run(
            [exe, "-Scan", "-ScanType", "3", "-File", path],
            capture_output=True, timeout=180,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = (r.stdout + r.stderr).decode("mbcs", "replace").strip()
        low = out.lower()
        no_threat = ("no threats" in low or "no threat" in low
                     or "未发现威胁" in out or "没有发现威胁" in out)
        found = (not no_threat) and (
            "threat" in low or "威胁" in out or "发现" in out)
        return {"ok": True, "code": r.returncode, "found": bool(found),
                "exe": exe, "output": out[-4000:]}
    except subprocess.TimeoutExpired:
        return {"ok": False, "msg": "扫描超时（180 秒）"}
    except Exception as e:
        return {"ok": False, "msg": f"扫描失败：{e}"}


def _pythonw_exe() -> str:
    """优先用安装目录 python_path.txt 里的 pythonw.exe（无控制台窗口）。"""
    def _prefer(p: str) -> str:
        p = (p or "").strip().strip('"')
        if not p:
            return ""
        if os.path.basename(p).lower() == "pythonw.exe":
            return p if os.path.isfile(p) else ""
        if os.path.isfile(p):
            cand = os.path.join(os.path.dirname(p), "pythonw.exe")
            if os.path.isfile(cand):
                return cand
            return p
        return ""
    try:
        with open(os.path.join(PROGRAM_DIR, "python_path.txt"), "r", encoding="utf-8") as f:
            p = (f.read() or "").strip()
        w = _prefer(p)
        if w:
            return w
    except Exception:
        pass
    return _prefer(sys.executable or "") or (sys.executable or "")


def request_elevation(port: int = 0) -> tuple[bool, str]:
    """弹 UAC（ShellExecuteW runas）启动 app/elevate.py，以管理员权限重启服务。

    说明：ShellExecuteW 在用户点「是/否」之前会阻塞当前请求线程；确认后
    elevate.py 会等 1.2 秒再停旧服务，保证这里的 HTTP 响应能先送回浏览器。
    """
    helper = os.path.join(APP_DIR, "elevate.py")
    pyw = _pythonw_exe()
    if not os.path.isfile(helper) or not pyw or not os.path.isfile(pyw):
        return False, "找不到提权辅助脚本或 pythonw.exe（请确认安装完整）"
    params = f'"{helper}" --base "{PROGRAM_DIR}" --data "{WORKSPACE}" --port {int(port or 0)}'
    try:
        import ctypes
        from ctypes import wintypes
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        fn = shell32.ShellExecuteW
        fn.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
                       wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_int]
        fn.restype = wintypes.HINSTANCE
        # SW_HIDE：即使解释器路径异常指向 python.exe，也不弹黑框（UAC 仍由 runas 触发）
        r = fn(None, "runas", pyw, params, PROGRAM_DIR, 0)
        code = int(r) if r else 0
        if code > 32:
            return True, "已请求管理员权限，请在 UAC 弹窗中点击「是」"
        err = ctypes.get_last_error() or code
        if err == 1223 or code == 5:
            return False, "已取消管理员授权"
        return False, f"无法请求管理员权限（错误码 {err}）"
    except Exception as e:
        return False, f"请求管理员权限失败：{e}"


# ================================================================
# 启动
# ================================================================

def _do_update_restart(srv, port: int) -> None:
    """更新文件已替换完：拉起重启辅助进程，然后退出当前服务（看门狗拉起新版本）。"""
    try:
        pyw = _pythonw_exe()
        helper = os.path.join(APP_DIR, "update_restart.py")
        if pyw and os.path.isfile(helper):
            subprocess.Popen(
                [pyw, helper, "--pid", str(os.getpid()), "--port", str(int(port or 8787)),
                 "--base", PROGRAM_DIR, "--data", WORKSPACE],
                cwd=PROGRAM_DIR, env=paths.safe_python_env(), creationflags=CREATE_NO_WINDOW,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
    except Exception:
        pass
    try:
        srv.shutdown()
    except Exception:
        pass


def serve(host: str = "127.0.0.1", port: int = 8787,
          proc_interval: float = 3.0, artifact_interval: float = 180.0,
          net_interval: float = netmon.DEFAULT_SAMPLE_INTERVAL,
          net_duration: float = netmon.DEFAULT_DURATION,
          net_enabled: bool = True,
          enable_updater: bool = False) -> ThreadingHTTPServer:
    m = Monitor(proc_interval=proc_interval, artifact_interval=artifact_interval,
                net_interval=net_interval, net_duration=net_duration,
                net_enabled=net_enabled)
    m.bind_addr = f"{host}:{port}"
    m.start()
    Handler.monitor = m
    class _ExclusiveHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = False

        def server_bind(self):
            try:
                import socket as _sock
                self.socket.setsockopt(_sock.SOL_SOCKET, getattr(_sock, "SO_EXCLUSIVEADDRUSE", -5), 1)
            except Exception:
                pass
            super().server_bind()

    srv = _ExclusiveHTTPServer((host, port), Handler)
    # 签名自动更新：始终创建管理器（界面/API 可查），仅正式启动时启动后台自动检查线程
    try:
        upd = updater.UpdateManager()
        actual_port = srv.server_address[1] if srv.server_address else port
        def _fire_restart():
            t = threading.Timer(1.2, lambda: _do_update_restart(srv, actual_port))
            t.daemon = True
            t.start()
        upd.restart_cb = _fire_restart
        m.updater = upd
        if enable_updater:
            upd.start()
    except Exception:
        traceback.print_exc()
    try:
        guard.start_auto_scheduler()
    except Exception:
        pass
    return srv, m


def main():
    srv, m = serve()
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print(f"[车干的检测工具] 服务已启动：{url}")
    webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
