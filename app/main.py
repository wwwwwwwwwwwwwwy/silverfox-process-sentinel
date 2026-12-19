# -*- coding: utf-8 -*-
"""
银狐进程监视器 · 启动入口

启动流程：
  1. 在本地回环地址上起 HTTP 服务（默认 127.0.0.1:8787，端口占用则自动顺延）
  2. 以「应用模式」打开一个独立窗口（Edge / Chrome 的 --app 模式，无地址栏、无标签页）
     找不到 Chromium 内核浏览器时回退到系统默认浏览器
  3. 阻塞运行，等待用户关闭窗口后 Ctrl+C 退出

以应用模式运行的好处：无需 WebView2 / Electron 等额外运行时，
界面表现力却与原生应用一致，且部署体积几乎为零。
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import server  # noqa: E402
import paths  # noqa: E402
import history  # noqa: E402
import settings  # noqa: E402
import tray  # noqa: E402

if sys.version_info[:2] < (3, 13):
    # 红队 R07：Python 3.12 下实测 python312.dll 访问冲突 0xC0000005（后台线程随机崩溃）
    try:
        print(f"需要 Python 3.13+（当前 {sys.version.split()[0]}）", flush=True)
    except Exception:
        pass
    sys.exit(2)

CREATE_NO_WINDOW = 0x08000000


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def pick_port(start: int = 8787, tries: int = 30) -> int:
    for p in range(start, start + tries):
        if port_free(p):
            return p
    return 0


def find_chromium() -> str | None:
    cands = [
        os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def launch_window(url: str) -> str:
    """以独立应用窗口打开界面。返回所用方式说明。"""
    exe = find_chromium()
    if exe:
        profile = os.path.join(server.WORKSPACE, ".app-window")
        os.makedirs(profile, exist_ok=True)
        args = [
            exe,
            f"--app={url}",
            f"--user-data-dir={profile}",
            "--window-size=1520,960",
            "--window-position=60,40",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-features=Translate,msEdgeTranslate",
        ]
        try:
            subprocess.Popen(args, creationflags=CREATE_NO_WINDOW)
            return f"独立应用窗口（{os.path.basename(exe)}）"
        except Exception:
            pass
    try:
        webbrowser.open(url)
        return "系统默认浏览器"
    except Exception:
        return "未找到可用浏览器，请手动访问"


def _ping_instance(port: int, timeout: float = 0.25) -> bool:
    """只探测一个端口：是不是我们自己的实例（校验实例密钥）。"""
    import urllib.request
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/ping", timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8"))
            return (d.get("app") == server.APP_ID and
                    d.get("secret") == server.INSTANCE_SECRET)
    except Exception:
        return False


def find_running_instance() -> str | None:
    """探测是否已有监视器实例在运行。

    为什么需要：初版没有单实例保护，重复双击会开出多个实例 ——
    每个实例各占一个端口、各开一个窗口、各自重复做全盘扫描。
    实测中曾出现 3 个实例同时运行（端口 8787/8788/8789）。
    这里用 /api/ping 的专属标识确认是我们自己的实例，而不是恰好占用同端口的别的服务。

    加固（2026-10-04）：APP_ID 是源码常量、人人可见，本地攻击者起一个假 HTTP
    服务应答 `{"app": "yinhu-sentinel"}` 就能让启动器打开假界面（对抗测试 L8）。
    现在必须同时校验实例密钥 —— 密钥在首次运行时随机生成并保存在
    workspace\\instance.secret，伪造者拿不到密钥就骗不过探测。
    （同权限攻击者可以读取该文件，这是用户态工具的固有上限，见 README 第九节。）
    """
    import os
    # 快速路径：上次运行把端口写在 workspace\runtime_port.txt，
    # 命中就只探这一个端口（正常启动时 8787，一次往返就够）。
    try:
        with open(os.path.join(server.WORKSPACE, "runtime_port.txt"),
                  "r", encoding="ascii") as f:
            p = int((f.read() or "").strip())
        if p in server.PORT_RANGE and _ping_instance(p):
            return f"http://127.0.0.1:{p}/"
    except Exception:
        pass

    # 只在“默认 8787 + 下一个端口”上补探。
    # 之前用 16 线程并发 ping 整个端口段，在本机出现过 urllib 的
    # access violation（进程直接半死），稳定性优先，改回串行少量探测。
    for p in (8787, 8788):
        if _ping_instance(p):
            return f"http://127.0.0.1:{p}/"
    return None


def main():
    try:
        import winapi as _wa
        _wa.harden_process_acl()
        _wa.start_self_harden()
    except Exception:
        pass
    # 跨会话单实例互斥体（防 heal_task / heal_system / watchdog 并发拉起重复 main）
    try:
        import ctypes as _ct
        _k32 = _ct.windll.kernel32
        _k32.CreateMutexW.restype = _ct.c_void_p
        _mh = _k32.CreateMutexW(None, False, r"Global\SilverFoxSentinelMain")
        _err = _k32.GetLastError() if _mh else 0
        if not _mh:
            _mh = _k32.CreateMutexW(None, False, r"Local\SilverFoxSentinelMain")
            _err = _k32.GetLastError() if _mh else 0
        if _mh and _err == 183:
            return
        globals()["_MAIN_MUTEX_HANDLE"] = _mh
    except Exception:
        pass
    # 卡死诊断：每 15 秒把线程栈写进 service-stack.log（不依赖控制台）
    # ⚠️ 2026-12-15：原来只追加不封顶 —— 挂机 10 小时涨到 9.4MB（约 20MB/天），
    #    磁盘一直在被白白写入。现在文件超过 512KB 就 ftruncate(0)（O_APPEND 下从头写），
    #    单文件封顶 512KB；启动时若上次残留 >1MB 也先清掉。
    try:
        import faulthandler
        import threading
        _stack_path = os.path.join(server.WORKSPACE, "service-stack.log")
        try:
            if os.path.getsize(_stack_path) > 1024 * 1024:
                open(_stack_path, "w").close()
        except OSError:
            pass
        _fh = open(_stack_path, "a", encoding="utf-8", errors="replace")
        _fh.write("\n===== %s =====\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
        _fh.flush()
        faulthandler.enable(file=_fh, all_threads=True)
        faulthandler.dump_traceback_later(15, repeat=True, file=_fh)

        def _trim_stack_log():
            while True:
                time.sleep(30)
                try:
                    if os.path.getsize(_stack_path) > 512 * 1024:
                        os.ftruncate(_fh.fileno(), 0)
                except Exception:
                    pass

        threading.Thread(target=_trim_stack_log, name="stack-log-trim",
                         daemon=True).start()
    except Exception:
        pass

    import argparse
    ap = argparse.ArgumentParser(
        prog="车干的检测工具",
        description="车干的检测工具 — 银狐（SilverFox）等白加黑远控木马的本机行为监测")
    ap.add_argument("--port", type=int, default=None,
                    help="指定监听端口（默认在 8787-8816 中自动选择空闲端口）")
    ap.add_argument("--host", default="127.0.0.1",
                    help="监听地址，默认 127.0.0.1（仅本机）。不建议改成 0.0.0.0")
    ap.add_argument("--no-window", action="store_true",
                    help="不自动打开界面窗口（只起服务，自己用浏览器访问）")
    ap.add_argument("--verify-only", action="store_true",
                    help="只做程序文件完整性校验然后退出，不启动监视器")
    ap.add_argument("--proc-interval", type=float,
                    default=server.Monitor.PROC_INTERVAL_DEFAULT, metavar="秒",
                    help="进程扫描间隔，默认 1 秒（2026-10-07 由 3 秒调快）。"
                         "调到 0.2 约等于背靠背连续扫描；"
                         "调大会降低 CPU 占用，但存活时间短于该间隔的进程会漏掉")
    ap.add_argument("--artifact-interval", type=float, default=180.0, metavar="秒",
                    help="系统制品（计划任务/服务/驱动/启动项/Defender 排除项）扫描间隔，"
                         "默认 180 秒。这类东西变化很慢，调小意义不大且明显增加磁盘读")
    ap.add_argument("--net-interval", type=float, default=1.0, metavar="秒",
                    help="网络连接采样周期，默认 1 秒。这是「心跳规律性」检测的时间分辨率："
                         "调大会漏掉短周期心跳，调小会增加 CPU 占用（实测 1 秒约 1–2 ms/轮）")
    ap.add_argument("--net-duration", type=float, default=120.0, metavar="秒",
                    help="打开程序时自动开始的网络观测时长，默认 120 秒（界面滑块可随时调整）")
    ap.add_argument("--no-net", action="store_true",
                    help="关闭网络心跳检测（只做进程/制品检测）")
    args = ap.parse_args()

    if not args.verify_only:
        # 清理历史实例遗留的校验子进程（否则新实例会把它们当高危进程报出来）
        try:
            import winapi
            _n = winapi.sweep_orphan_helpers()
            if _n:
                print(f"已清理 {_n} 个历史遗留的校验子进程")
        except Exception:
            pass

    if args.verify_only:
        import integrity
        # 加固：GBK 控制台（chcp 936）下打印 ⚠️ 等字符会抛 UnicodeEncodeError，
        # 把 stdout 改为 errors=replace，避免自检因控制台编码崩溃。
        try:
            sys.stdout.reconfigure(errors="replace")
        except Exception:
            pass
        # ⚠️ 覆盖范围必须与运行期一致，否则健康安装上会误报「程序文件已被改动」
        extra = integrity.default_extras()
        r = integrity.verify(server.APP_DIR, server.WORKSPACE, extra)
        print(f"完整性状态：{r['status_zh']}")
        print(f"  基线时间：{r['baseline_time']}   已校验 {r['checked']} 个文件")
        for label, key in (("被修改", "changed"), ("新增", "added"), ("缺失", "removed")):
            if r.get(key):
                print(f"  {label}：")
                for f in r[key]:
                    print("    " + f)
        print("\n注意：同权限的攻击者可同时改代码与基线，本自检无法发现那种情况。")
        sys.exit(0 if r["status"] in ("ok", "first_run") else 2)

    # 启动自愈：补齐恢复副本、修复失效快捷方式、管理员时收紧安装目录 ACL、开启文件只读锁
    try:
        import recovery
        recovery.startup_selfheal(os.path.dirname(server.APP_DIR))
    except Exception:
        pass
    # 拉起/补拉 Microsoft Defender 独立守护进程（与看门狗互保）
    try:
        import defguard
        import winapi as _wa_dg
        defguard.ensure_agent_running(register_pid=_wa_dg._own_child_register)
    except Exception:
        pass

    if args.host not in ("127.0.0.1", "localhost"):
        print(f"⚠️  警告：监听地址被改为 {args.host}。这会让局域网内其他机器访问本界面，"
              f"强烈建议保持 127.0.0.1。")

    # 用户开关（默认轻量查看）。历史库要在第一轮扫描前就绪。
    try:
        settings.load()
        if settings.effective().get("history"):
            history.init()
    except Exception:
        pass

    existing = find_running_instance()
    if existing:
        print("=" * 62)
        print("  检测到监视器已在运行，直接打开现有实例的窗口。")
        print(f"  地址：{existing}")
        print("=" * 62)
        if not args.no_window:
            launch_window(existing)
        return

    if args.port:
        if not port_free(args.port):
            print(f"错误：端口 {args.port} 已被占用")
            sys.exit(1)
        port = args.port
    else:
        port = pick_port(server.PORT_RANGE.start, len(server.PORT_RANGE))
    if not port:
        print("错误：找不到可用端口")
        sys.exit(1)

    print("  [start] 初始化服务…", flush=True)
    srv, monitor = server.serve(args.host, port,
                                  proc_interval=max(0.2, args.proc_interval),
                                  artifact_interval=max(10.0, args.artifact_interval),
                                  net_interval=max(0.4, args.net_interval),
                                  net_duration=max(5.0, args.net_duration),
                                  net_enabled=not args.no_net,
                                  enable_updater=not args.no_net)
    print("  [start] 服务已绑定", flush=True)
    url = f"http://{args.host}:{port}/"

    # 托盘 / 通知 / 每日报告：全部受 settings 开关控制，默认轻量模式不启动
    try:
        cfg = settings.get()
        eff = settings.effective(cfg)
        if eff.get("lowfreq"):
            monitor.proc_interval = 5.0
        elif eff.get("lite"):
            monitor.proc_interval = 2.0
        def _pause_and_stop():
            # 暂停标记位于管理员保护目录（ProgramData）；立即停掉守护辅助进程并强退主进程
            ok = False
            try:
                import secure_state
                ok = secure_state.write_pause("stop")
                if not ok:
                    ok = secure_state.pause_elevated_wait()
            except Exception:
                ok = False
            if not ok:
                return
            try:
                server._fast_stop(monitor)
            except Exception:
                try:
                    srv.shutdown()
                except Exception:
                    pass

        tray.configure(url, {
            "open": lambda: launch_window(url),
            "scan": lambda: threading.Thread(
                target=monitor.scan_processes, daemon=True).start(),
            "pause": _pause_and_stop,
            "exit": _pause_and_stop,
        })
        if eff.get("tray"):
            tray.start()
        # 通知 / 每日报告线程常驻，每轮读一次开关；
        # 这样用户运行中打开开关也能立刻生效，不用重启。
        threading.Thread(target=_notify_loop, args=(monitor,),
                         daemon=True, name="notify").start()
        threading.Thread(target=_report_loop, args=(monitor,),
                         daemon=True, name="daily-report").start()
    except Exception:
        pass

    # 记录端口与会话令牌，供「停止监视器.bat」定位本实例并携带凭据
    # 加固背景：初版停止脚本裸发 POST /api/shutdown，被四层校验 403 拦截 ——
    # 实测停止功能完全失效（详见《优化说明.md》）。
    port_file = os.path.join(server.WORKSPACE, "runtime_port.txt")
    token_file = os.path.join(server.WORKSPACE, "runtime_token.txt")
    try:
        with open(port_file, "w", encoding="ascii") as f:
            f.write(str(port))
        with open(token_file, "w", encoding="ascii") as f:
            f.write(server.SESSION_TOKEN)
    except Exception:
        port_file = ""
        token_file = ""

    print("=" * 62)
    print("  车干的检测工具  SilverFox Sentinel")
    print("=" * 62)
    print(f"  界面地址 : {url}")
    print(f"  监听范围 : {args.host}（{'仅本机可访问' if args.host.startswith('127.') else '⚠ 已开放给其他机器'}）")
    print("  网络外联 : 无（不发起任何外部连接）")
    print(f"  管理员   : {'是' if __import__('winapi').is_admin() else '否（部分检测能力受限）'}")
    print(f"  工作目录 : {server.WORKSPACE}")
    print(f"  扫描节奏 : 进程每 {args.proc_interval:g} 秒 / "
          f"系统制品每 {args.artifact_interval:g} 秒（可用 --proc-interval、"
          f"--artifact-interval 调整）")
    if args.no_net:
        print("  网络检测 : 已关闭（--no-net）")
    else:
        print(f"  网络检测 : 每 {args.net_interval:g} 秒采样一次，"
              f"打开即自动观测 {args.net_duration:g} 秒（界面滑块可调）")
        print(f"             字节统计（estats）: "
              f"{'可用' if __import__('netapi').available() else '不可用'}"
              f"（{'需管理员权限' if not __import__('winapi').is_admin() else '已具备权限'}）")
    print("=" * 62)

    if args.no_window:
        print(f"  （--no-window：请自行用浏览器打开 {url}）")
    else:
        # 等首次扫描出数据再开窗，避免用户看到空表
        threading.Thread(target=_open_when_ready, args=(url,), daemon=True).start()

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已退出。")
    finally:
        try:
            monitor.shutdown_selfdefense()
        except Exception:
            pass
        try:
            monitor._stop_etw()
        except Exception:
            pass
        monitor.running = False
        srv.server_close()
        for f in (port_file, token_file):
            if f:
                try:
                    os.remove(f)
                except Exception:
                    pass


def _open_when_ready(url: str, timeout: float = 20.0):
    """服务能应答就立刻开窗，不再等第一轮扫描完成。

    2026-12-08 实测：首轮进程扫描约 8.6 秒，以前是等数据齐了才开窗，
    用户双击后要盯着桌面 20 秒才有反应。现在 1–2 秒内先出界面（页面自带
    “正在检查…”状态），数据扫完自动填进去。
    """
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            import urllib.request
            with urllib.request.urlopen(url + "api/ping", timeout=0.5) as r:
                if r.status == 200:
                    break
        except Exception:
            pass
        time.sleep(0.12)
    how = launch_window(url)
    print(f"  界面已通过「{how}」打开。")


def _notify_loop(m):
    """新出现的高危/严重告警 → 系统气泡通知。开关在设置里随时可关。"""
    seen = set()
    while True:
        try:
            if settings.effective().get("notify"):
                for a in list(m.alerts[:20]):
                    key = (a.get("ts"), a.get("name"), a.get("title"))
                    if key in seen:
                        continue
                    seen.add(key)
                    lv = a.get("level")
                    if lv in ("critical", "high") and \
                            not settings.muted(a.get("name") or ""):
                        tray.notify(
                            "车干的检测工具 · " + ("严重" if lv == "critical" else "高危"),
                            f"{a.get('name', '')}  {a.get('title', '')}", lv)
                if len(seen) > 800:
                    seen.clear()
        except Exception:
            pass
        time.sleep(2)


def _report_loop(m):
    """每天的设定时间生成一份 HTML 报告，并弹通知。"""
    last_day = ""
    while True:
        try:
            eff = settings.effective()
            if eff.get("daily_report"):
                now = time.localtime()
                hm = f"{now.tm_hour:02d}:{now.tm_min:02d}"
                day = time.strftime("%Y-%m-%d")
                if hm == eff.get("daily_time") and last_day != day:
                    last_day = day
                    path = server.export_report(m)
                    tray.notify("每日巡检报告", path, "info")
        except Exception:
            pass
        time.sleep(30)


if __name__ == "__main__":
    main()
