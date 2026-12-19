# 更新日志

本文件记录「银狐进程监视器」所有值得记录的变更。

**版本号规则**：`年.月.日.序号`，序号从 0 起 —— 例如 `2026.10.08.2` 表示
10 月 8 日的第 3 版。**只要改了 `app/` 下任何文件就必须递增**，
否则 `本机副本管理.py` 会误判新旧（它会检测"同一版本号却有多份不同内容"并报警）。

**格式**：参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。
每个版本的技术细节在 [README](README.md) 的「三、检测能力」里有完整叙述，
可下载的发布包在 [Releases](../../releases)。

> 说明：本项目的日志**只记事实，不粉饰**。修了什么、没修什么、
> 以及修完之后**仍然做不到**什么，都会如实写出来 —— 安全工具藏着边界比写出来更伤信任。

---

## v2026.12.19.29（2026-12-20）

### 修复退出枚举进程时被受保护进程命令行阻塞
- 实测 v19.28：退出响应 0.005s，但 2 秒后仍有 2 个工具进程与 API 存活，v19.29 定位 `_kill_guard_helpers()` 用 `psutil.process_iter(["pid","name","cmdline"])` 对所有进程（含 LsaIso/NgcIso/WUDFCompanionHost 等 PPL 进程，cmdline 每次阻塞约 1s）读取命令行，导致强退线程被拖住数秒。
- 修复：只对 `name` 以 python 开头的进程单独读取 cmdline，再按安装目录/恢复目录 + 脚本名匹配；强退恢复毫秒级。
- 版本 v2026.12.19.29；更新清单 62 个文件。

## v2026.12.19.28（2026-12-20）

### 修复退出仍不够快（ETW 清理阻塞导致约数秒才退）
- 实测 v19.27：`/api/shutdown` 响应 0.016s，但 2 秒后仍有 4 个工具进程与 API 存活，约数十秒后才全部退出——`_fast_stop()` 先同步调用 `monitor._stop_etw()` 阻塞，后面的 `os._exit(0)` 迟迟不执行。
- 修复：`_fast_stop()` 改为**先杀守护辅助进程、删除端口/令牌文件，再立刻启动独立 `fast-exit` 线程 50ms 后 `os._exit(0)`**；`shutdown_selfdefense()` / `_stop_etw()` 移到后面仅作尽力而为，不再阻塞强退。
- 版本 v2026.12.19.28；更新清单 62 个文件。

## v2026.12.19.27（2026-12-19）

### 点击退出立即全部停止
- 旧问题：设置 → 退出监视器只调 `/api/shutdown` 延迟 0.5s 关 HTTP 服务，不写暂停标记、不停看门狗/Defender 守护；看门狗随后会把主程序重新拉起，退出需要等数秒甚至退不掉。
- 修复：`/api/shutdown` 先同步写入管理员保护 `watchdog.pause`（阻止看门狗/自愈任务复活），返回后由 `server._fast_stop()` 立即：结束本工具 watchdog/defguard/kill_prompt 辅助进程（按命令行路径匹配，不按进程名）、停止 ETW 与自弹窗助手、删除端口/令牌文件、50ms 后 `os._exit(0)` 强退主进程；托盘「退出」同样走 `server._fast_stop()`。
- UI：退出确认改为「将立即停止监视器与全部守护进程」，成功后提示「已停止：监视器与守护进程全部退出」并尝试关闭窗口；下次双击桌面启动器会自动清除暂停标记并恢复。
- 回归套件新增 `_fast_stop`/`_kill_guard_helpers` 存在性断言。
- 版本 v2026.12.19.27；更新清单 62 个文件。

## v2026.12.19.26（2026-12-19）

### 设置新增「进程守护」开关（后台常驻 / 开机自启独立可选）
- 设置 → 运行方式新增 `guard`（进程守护）总开关：默认开启；关闭时向 `C:\ProgramData\SilverFoxSentinel\watchdog.pause` 写入 `guard_off`，看门狗/Defender 守护进程退出且主程序不再补拉，用户级/ SYSTEM 级自愈计划任务读取 `settings.guard=False` 后直接跳过（不复活任何东西），监视器主进程本身继续运行；重新开启立即清除暂停标记并把守护进程拉回来。
- 与现有选项解耦：「轻量查看」不再让人误以为关掉了守护；设置里明确列出「进程守护」「后台常驻（关窗后驻留托盘）」「开机自启」三项可分别控制后台常驻、托盘驻留、开机启动。
- 后端细节：`settings.DEFAULTS` 增加 `guard: True`；`server._apply_settings(cfg, old_cfg)` 在 guard 变更时执行暂停/恢复；`server._defguard_tick` 在 guard 关闭时跳过补拉；`defguard.ensure_agent_running/ensure_watchdog` 尊重 guard；`heal_task.run_heal`、`heal_system.run` 读不到 guard=True 就直接返回；`watchdog.py` 非 `--manual` 启动在 guard 关闭时退出；`launcher.pyw` 手动启动 watchdog 传 `--manual`，保证关闭守护后手动双击仍能打开界面。
- 回归套件新增：guard 默认值、独立于 lite、开关持久化与恢复断言。
- 版本 v2026.12.19.26；更新清单 62 个文件。

## v2026.12.19.25（2026-12-19）

### 交互顺滑升级（对齐 OpenCode 式轻量动效）
- 弹窗/设置面板：遮罩改为 opacity + visibility 过渡（背景柔和 blur 10px），关闭不再瞬间消失；弹窗改为 translateY(14px) scale(.96) → 原位，使用 `cubic-bezier(.22,1,.36,1)` 0.36s 回弹曲线；设置面板同款过渡。
- 更新说明排版：「更新完成 / 更新公告」的说明从纯文本 pre-wrap 框改为分条列表（`.upd-notes` / `.upd-li` / 圆点带柔光），可滚动、行距更舒服；`formatUpdateNotes()` 兼容 `·`、`-`、`*` 前缀与无前缀行。
- 细节：按钮/焦点描边 `:focus-visible`、`confirmBox` 打开后自动聚焦「知道了/确认」按钮并维护 `aria-hidden`，保留 Esc / 点遮罩关闭；标签页切换增加轻微淡入上移 `paneIn`；`prefers-reduced-motion` 下关闭所有新动画。
- 版本 v2026.12.19.25；更新清单 62 个文件。

## v2026.12.19.24（2026-12-19）

### 更新完成说明：程序内弹窗 + GitHub Release 同步
- 程序内：更新完成后首次打开界面，弹出「更新完成 · vX」弹窗，显示本次更新说明（白色卡片、12.5px、`white-space:pre-wrap`，与「发现新版本」公告弹窗同款样式）；`confirmBox` 新增 `hideCancel` 支持单按钮「知道了」；按版本 localStorage 记忆，每个版本只弹一次；设置 → 更新 面板在 updated 状态也常驻显示 `message + notes`。
- 更新说明来源：签名清单 `update.json` 的 `notes`（随更新包一起验签）；每次发布必须填写程序可读的更新说明，并同步写 GitHub Release 正文。
- 本次说明（与程序内文案一致）：
  · 新增「更新完成」提示：更新后第一次打开界面，会把本次更新说明直接显示出来；设置 → 更新 里也能随时回看。
  · 受保护系统进程（Secure System / VBS）显示真实名称，读不到镜像路径时显示「系统受保护进程 · 无镜像路径」。
  · 以后每次更新都会同时附上说明：GitHub Release 和程序内保持一致。
- 补建 GitHub Release：v2026.12.19.23（受保护系统进程显示优化）。
- 版本 v2026.12.19.24；更新清单 62 个文件。

## v2026.12.19.23（2026-12-19）

### 受保护系统进程（Secure System / VBS）可读化显示
- 现象：进程表里 PID 308 显示「(进程名不可读) / (无法读取路径) / 无镜像文件 · 系统伪进程或 VBS …」，容易让用户误以为工具故障。实际 PID 308 是 Windows 11 VBS/HVCI 的 `Secure System`（Session 0，psutil 无法读取其名称/路径，属正常受保护进程）。
- 修复：`collector._resolve_protected_name()` 对无镜像且无名称的少数系统进程调用 `tasklist.exe /FI "PID eq N" /FO CSV /NH` 取真实显示名并按 (pid, create_time) 缓存（只调一次）；PID 308 现显示 `Secure System`。
- 文案优化：`app.js` 中英文案把「（进程名不可读）/（无法读取路径）」改为「（系统受保护进程）/（系统受保护进程 · 无镜像路径）」，无镜像提示改为「Windows 受保护系统进程（如 Secure System / VBS / HVCI），本身没有对应的可执行文件，属正常」；`server.py` 兜底名称同步改为「系统受保护进程 · PID N」。
- 回归套件新增：`collector._resolve_protected_name(当前 PID)` 能通过 tasklist 解析出含 python 的名字。
- 版本 v2026.12.19.23；更新清单 62 个文件。

## v2026.12.19.22（2026-12-19）

### 红队后续加固 · 单实例互斥修复 + 独占端口绑定
- **v19.21 回归修复**：v19.21 的 Global 互斥体用 `ctypes.get_last_error()` 读取错误码（ctypes.windll 默认 `use_last_error=False` 恒为 0），导致 `ERROR_ALREADY_EXISTS(183)` 永远识别不到，实测仍出现 4×main/4×watchdog/4×defguard 重复实例。修复：main/watchdog/defguard 改为紧接 `CreateMutexW` 调用 `kernel32.GetLastError()`；双进程实测 p1 err=0、p2 err=183。
- **独占端口**：`ThreadingHTTPServer` 子类化 `_ExclusiveHTTPServer`（`allow_reuse_address=False` + Windows `SO_EXCLUSIVEADDRUSE`），防止多个实例/本机其它进程通过 SO_REUSEADDR 同时绑定 127.0.0.1:8787 造成请求落到旧实例/假实例。
- 版本 v2026.12.19.22；更新清单 62 个文件。

## v2026.12.19.21（2026-12-19）

### 红队后续加固：透明披露 + 开发者白名单限时/确认 + 单实例互斥 + 服务/任务修改检测
- **用户知情权（透明披露）**：
  - 新增 `server._disclosure_info()`，随 `/api/state` 下发 `disclosure`，并新增只读接口 `GET /api/boundaries`；列出 5 条保护边界（同权管理员可杀/改、同用户令牌可读、开发者模式放宽检测、无内核驱动/PPL、本地同用户可读程序状态）、当前状态（admin/dev_mode/白名单条目/令牌可读/DACL 加固）与实时 warnings（如开发者模式开启提醒）。
  - 前端「规则与 IOC」页新增「保护边界与透明披露（实话实说）」面板（index.html + features.js），每轮 poll 渲染当前模式、warnings 与边界表；用户可直接看到哪些能防、哪些防不住。
- **开发者白名单收紧**：`devtrust.add()` 条目默认 24 小时过期（0.1~72h 上限），`load()/match_any()` 过滤过期条目；`/api/dev/trust/add` 必须携带 `confirm=TRUST-DEV-PROGRAM`，界面调用已同步；listing 显示过期时间。
- **重复进程/自愈竞争修复**：watchdog/defguard 命名互斥体改为 `Global\...`（失败回退 Local），main.py 新增 `Global\SilverFoxSentinelMain` 单实例互斥体，避免计划任务自愈跨会话并发拉起多套 main/watchdog/defguard。
- **持久化覆盖扩展**：`persist` 新增 PS011「计划任务被修改」（动作变更，高危动作 high 否则 medium）、`_collect_services()` 采集注册表服务/驱动并新增 PS012「服务/驱动注册新增」（驱动或可写/脚本路径 high，其余 medium）与 PS013「服务/驱动注册被修改」（ImagePath/Type 变化）；旧基线缺 `services` 键首轮静默迁移；status counts 增加 services。
- 回归套件新增：disclosure 边界与真实字段；devtrust 过期过滤与 24h TTL；PS011/PS012/PS013/服务迁移断言。
- 版本 v2026.12.19.21；更新清单 62 个文件。

## v2026.12.19.20（2026-12-19）

### 红队 100 轮 · R97 进程 DACL 加固最终补强
- 诊断发现：由自愈脚本 `heal_task.py`（计划任务每 60 秒运行）或其补拉逻辑直接 `Popen` 出来的 watchdog/defguard 实例 DACL 仍为默认值（含登录 SID ACE），medium 仍可结束；而由它们再拉起的子进程能正确加固。
- 修复：`heal_task._spawn()`、`selfdefense.spawn_watchdog()`、`server._selfdefense_spawn_watchdog()` 在 `Popen` 后立即调用 `winapi.harden_process_acl(child_pid)`（父进程以管理员权限直接给子进程设置 `D:P(A;;GA;;;SY)(A;;GA;;;BA)`），配合 v19.19 的周期自加固，消除所有启动路径上的未加固窗口。
- 版本 v2026.12.19.20；更新清单 62 个文件。

## v2026.12.19.19（2026-12-19）

### 红队 100 轮 · R97 进程 DACL 加固补强
- v19.18 上线后抓包发现：工具进程树中出现未加固的重复实例（部分进程 DACL 仍是默认值含登录 SID ACE，medium 仍可结束），且自愈竞争会反复拉起多套 watchdog/main/defguard。
- 补强：`winapi.start_self_harden()` 后台线程每 8 秒重新加固自身 DACL（main/watchdog/defguard 启动时调用）；同时父进程在 `Popen` 拉起子进程后立即调用 `harden_process_acl(child_pid)`（watchdog.start_monitor → main；defguard.ensure_agent_running → defguard；defguard.ensure_watchdog → watchdog），确保子进程在自加固前也不存在可杀窗口。
- 版本 v2026.12.19.19；更新清单 62 个文件。

## v2026.12.19.18（2026-12-19）

### 红队 100 轮 · 第十批修复（R96：进程 DACL 加固，阻止同用户 medium 结束管理员进程）
- 实测：同用户普通权限进程用 `psutil.Process(pid).kill()` 可直接结束高完整性的 `main.py`、`watchdog.py`、`defguard.py` 乃至管理员启动的 elevated 占位进程（同一用户 SID 在默认进程 DACL 中拥有终止权限；先前假设 medium 杀不掉管理员进程不成立）。这会造成检测/自愈窗口被反复打断。
- 修复：新增 `winapi.harden_process_acl(pid)`，用 SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` 收紧进程 DACL（仅 SYSTEM 与 Administrators 完全控制）；`main.py`、`watchdog.py`、`defguard.agent_main()`、`kill_prompt.py` 启动即加固自身。原型实测：加固后的子进程被 medium `kill()` 抛 `AccessDenied`，管理员/SYSTEM 仍可管理（自愈链不受影响）。
- 回归套件新增：对子进程 `harden_process_acl` 后 medium kill 必须 AccessDenied。
- 版本 v2026.12.19.18；更新清单 62 个文件。

## v2026.12.19.17（2026-12-19）

### 红队 100 轮 · 第九批修复（R72–R73）
- **R72（无令牌 export 洪泛与文件名碰撞，已修复）**：GET `/api/export?fmt=csv` 不需要令牌（仅 Host/Origin 校验），15 次快速请求 1.56s 完成全部 200，且时间戳只到秒导致同秒导出互相覆盖（1.56s 只落盘 2 个文件）。修复：GET/POST export 接入 `_heavy_gate`（3 秒冷却，超限 429）；导出文件名追加毫秒后缀避免覆盖；`_prune_reports()` 只保留最近 50 份报告防止长期刷导出占满磁盘。
- **R73（/api/net/start 接受 NaN，已修复）**：POST `/api/net/start` 传 `{"duration": NaN}`（Python json 默认接受 NaN）返回 200 并开始 2.0 小时观测，与 `/api/net/duration` 明确拒绝 NaN 不一致。修复：`/api/net/start` 与 duration 共用有限数字校验，NaN/Inf 返回 400「观测时长必须是有限数字（不接受 NaN / 无穷）」。
- 回归套件新增 `_prune_reports` 最多保留 50 份断言。
- 版本 v2026.12.19.17；更新清单 62 个文件。

## v2026.12.19.16（2026-12-19）

### 红队 100 轮 · R69 误报回归修复
- v19.15 上线后旧持久化基线没有 `tasks` 键，被当成“全部任务新增”，实测首轮产生 32 条 PS010 误报（ASUS/GHelper/MSI/EdgeUpdate 等既有任务）。修复：`diff_snapshots` 仅在 `prev` 已含 `tasks` 键时做任务 diff；旧基线首轮静默纳入现有任务并写回，下一轮起只报真正新增。回归套件新增 legacy baseline 静默迁移断言。
- 版本 v2026.12.19.16；更新清单 62 个文件。

## v2026.12.19.15（2026-12-19）

### 红队 100 轮 · 第八批修复（R60/R68/R69）
- **R69（计划任务持久化漏检，严重，已修复）**：medium 用户 `schtasks /Create /SC ONCE /ST 23:59 /TR "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgA"` 创建成功（ONLOGON 被拒但 ONCE 允许）；随后 `/api/persist/scan` new_findings=[]、`/api/scan` artifact_findings 无该任务、state artifacts 未列出该任务——完全漏检。修复：`persist._collect_tasks()` 通过 PowerShell `Get-ScheduledTask` 采集非 `\Microsoft\*` 任务（名称/路径/状态/动作，最多 500 条）；`diff_snapshots` 新增 PS010：新增任务动作命中 `_cmd_risky`（powershell/-enc/hidden/可写目录等）判 high，否则 medium；首次基线对高风险任务报 PS010 high；status counts 增加 tasks。
- **R68（启用宏的 Office 文档静态预检漏检，已修复）**：实测含 `word/vbaProject.bin` 的 `invoice.docm` 与 `salary.xlsm` 仅判 low 18 分（FG000+FG009），且宏扩展名不在监控范围。修复：`MACRO_EXTS`（docm/xlsm/pptm/dotm/xltm/ppsm/potm/xlam/ppam/sldm）纳入 `WATCH_EXTS`；静态分析新增 FG021（宏文档落地 +15）、FG022（ZIP 内发现 vbaProject.bin/vbaData.xml，+35，force high）、FG023（无 VBA 工程 +20）。
- **R60（/api/mute 畸形输入 500 与提示不一致，已修复）**：`minutes="abc"` 旧版抛 ValueError 返回 500；`minutes=10^12` 被钳到 1440 但提示仍写 1000000000000 分钟。修复：非整数返回 400「静音分钟数必须是整数（1~1440 分钟）」；钳制后按真实生效值提示「已静音 X 1440 分钟（最长 24 小时）」。
- 回归套件新增：含 VBA 的 docm 判 high 且命中 FG022、非 ZIP xlsm 至少 medium 且命中 FG021/FG023、新增高风险计划任务 PS010 high、未变化任务不告警。
- 版本 v2026.12.19.15；更新清单 62 个文件。

## v2026.12.19.14（2026-12-19）

### 红队 100 轮 · 第七批修复（R49–R52：报告目录联接写保护目录 / Defender UNC 触发管理员 SMB / stopdjvu 路径越权 / guard 访问顺序）
- **R49（report 目录联接 → 管理员写保护目录，已修复）**：medium 把 `%LOCALAPPDATA%\SilverFoxSentinel\reports` 改为 junction 指向 `C:\ProgramData\SilverFoxSentinel\state`，调 `GET /api/export?fmt=csv`：旧版管理员服务在保护目录中写入 `进程清单-20261219-035632.csv`（32KB，medium 可读）。修复：`server.REPORT_DIR = paths.secure_state_subdir("reports")`（位于管理员保护状态目录内，无法被 junction 替换）。
- **R50（/api/defender UNC 路径触发管理员 SMB，已修复）**：medium 令牌调 `/api/defender` 传 `\\127.0.0.1\c$\Windows\win.ini`：旧版 `os.path.isfile` 与 `MpCmdRun.exe -File <UNC>` 以管理员身份访问 UNC 返回 ok:true（SMB/NTLM 泄露面）。修复：`defender_scan()` 先过 `winapi.local_path_only()`（拒绝 UNC/设备/相对/非本机磁盘路径）。
- **R51（stopdjvu 扫描/输出路径无限制，已修复）**：medium 令牌调 `/api/ransom/stopdjvu/start {folder:"C:\\Windows\\System32\\config", out_dir:"D:\\Temp\\sf-r51-out"}`：旧版管理员服务接受并开始扫描 medium 无权列出的系统配置目录（job phase=scan）。修复：`stopdjvu._sd_user_space()`（realpath 且拒绝联接/符号链接，仅用户目录/TEMP，排除 Windows/Program Files/ProgramData/工具目录/UNC），`start_job()` 先校验 folder 与 out_dir。
- **R52（guard.backup 先 isdir 后校验导致 UNC 探测，已修复）**：`start_backup` 旧顺序对 UNC 源先 `os.path.isdir` 再拒绝（管理员服务已发起 SMB 访问）；改为先 `_user_space`（realpath）校验再访问文件系统。
- 回归套件新增：REPORT_DIR 位于安全目录、defender_scan 拒绝 UNC、stopdjvu 拒绝系统目录/允许用户目录、guard 拒绝 UNC 源。
- 版本 v2026.12.19.14；更新清单 62 个文件。

## v2026.12.19.13（2026-12-19）

### 红队 100 轮 · 第六批修复（R39–R48）
- **R46（重型接口并发滥用 DoS，已修复）**：`/api/persist/scan`、`/api/sysaudit/run`、`/api/sysaudit/fix`、`/api/defguard/enforce`、`/api/fileguard/analyze`、`/api/scan` 每次请求同步拉起 PowerShell/Defender 扫描或全量体检；实测单次 persist/scan 5.64s、sysaudit/run 2.79s、defguard/enforce 29.27s；8 并发 persist/scan 11.48s、8 并发 sysaudit/run 5.81s 全部 200。修复：新增 `_heavy_gate()` 端点级冷却闸门（persist_scan 3s、sysaudit_run/fix 2s、scan 2s、fileguard_analyze 1s、defguard_enforce 10s），冷却期内返回 429 + busy。
- **R47（历史库可被用户截断，已修复）**：`history.db` 位于用户目录可写，medium 写空文件后 `/api/settings` 的 history 汇总变 null（历史记录被抹）。修复：`history.py` 将 db（含 wal/shm 迁移）迁入安全状态目录。
- **R48（FileGuard 脚本参数缩写绕过，已修复）**：实测 `powershell.exe -e <base64>`（短参数 -e/-ec）与 `-EncodedCommand` 等效，但旧 SCRIPT_PATTERNS 只匹配 `-enc(odedcommand)?`，短参数脚本只判 medium（36 分，FG016 0 条）。修复：新增 `encoded_short`（powershell/pwsh 后接 -e/-ec/-en/-enco/-encod/-encode/-encoded 缩写，权重 30）与 `scriptblock`（`[scriptblock]::create`/`Invoke-Command`/`icm`，权重 18）规则。
- **R39（更新模块负向验证，已验防守）**：`/api/update/apply` 传 9999.1.1 / 2026.12.19.999 返回 400「更新版本已发生变化」，空版本返回「当前已是最新版本」；签名清单校验拒绝伪造版本。
- **R40（UI 注入面静态审计，已验防守）**：审计 `app/web/app.js` 中数据字段插值，0 处疑似未转义（`esc()` 转义 & < > " '）。
- **R41–R45（接口/ACL 负向验证，已验防守）**：whitelist/add 拒绝 rule_only/空值/无对象/宽对象；隔离区 ProgramData 目录 index.json/新文件写入 PermissionError；程序目录 rules.py/python_path.txt/launcher.pyw/watchdog.py/runtime_security.py 写入 PermissionError；`/api/settings` 非法 theme/poll_ms/mutes/daily_time 被强制回默认；`/api/ransom/identify` 非法 base64 安全报错、超大字段返回结果不崩溃。
- 回归套件新增：history.db 位于安全目录、-e/-ec 与 scriptblock 脚本规则命中且 high+、重接口闸门首次放行/立即二次拒绝。
- 版本 v2026.12.19.13；更新清单 62 个文件。

## v2026.12.19.12（2026-12-19）

### 红队 100 轮 · 第五批修复（R36–R38：目录联接/符号链接绕过路径白名单）
- **R36（quarantine 联接穿越，严重）**：普通权限在 `D:\Temp` 创建目录联接（mklink /J）指向 `C:\ProgramData\SilverFoxSentinel`，再对 `D:\Temp\link\r36_protected.exe` 调 `/api/quarantine/add`：旧版只做字符串前缀判断，实测管理员服务把受保护目录里的 `.exe` 移入隔离区（原文件从真实路径消失），restore 又可还原。修复：`quarantine._validate_quarantine_target()` 用 `os.path.realpath` 解析，路径经过联接/符号链接一律拒绝。
- **R37（guard 备份联接穿越，严重）**：同样用 TEMP 下的 junction 指向 `C:\Windows\System32\config\systemprofile\...\CrashDumps`（medium 无法列目录），调 `/api/guard/backup`：旧版 R15 的 `_user_space()` 仅 abspath 字符串判断被绕过，实测备份完成 10 个文件复制到用户可读 vault（11 个含 manifest）。修复：`guard._user_space()` 按 realpath 校验且 realpath≠abspath 直接拒绝。
- **R38（fileguard/analyze 联接穿越）**：junction 指向 `C:\Windows\System32\config`，对 `...\kv_storage.db-wal` 调 `/api/fileguard/analyze`：旧版 R10 限制被绕过，实测返回 ok:true 与管理员专用文件 sha256/大小（默认路径 medium 访问 False）。修复：`fileguard.path_allowed_for_analysis()` 按 realpath 解析并拒绝联接/符号链接；`watch.validate_target_path()` 同样拒绝联接路径（`watch.add` 原有目标本身 `_is_reparse_point` 检查）。
- 回归套件新增：用 mklink /J 创建临时联接，断言 quarantine/guard/fileguard/watch 四条路径校验均拒绝联接路径。
- 版本 v2026.12.19.12；更新清单 62 个文件。

## v2026.12.19.11（2026-12-19）

### 红队 100 轮 · 第四批修复（R33–R35 + R29 消息一致性）
- **R33（严重，伪造自保护确认借刀杀进程）**：`selfdefense_pending.json` 位于用户可写数据目录；medium 直接写 pending（ticket/active/deadline/target={pid,create_time}）再 POST `/api/selfdefense/decision {action:kill}`，管理员服务实测结束 elevated 管理员进程（PID 8316，`killed:true`）及普通进程树（含 conhost 子进程），绕过 R16 的 `/api/kill` 限制。修复：`selfdefense` 的 pending/done/events/claims/prompt.log 全部迁入安全状态目录；`selfdefense_decision` 增加 `main_pid == os.getpid()` 校验，只接受当前监视器实例创建的确认。
- **R34（/api/open UNC 路径触发管理员 SMB 访问）**：medium 令牌调 `/api/open` 传 `\\127.0.0.1\c$\Windows\win.ini` 返回 `ok:true`（管理员服务解析 UNC 并启动 explorer，可被用于向任意主机发起 SMB 认证/NTLM 泄露面）。修复：新增 `winapi.local_path_only()` 拒绝 UNC/设备路径/相对路径，并只允许本机固定磁盘或可移动磁盘（GetDriveTypeW ∈ {2,3}）；`/api/open` 校验失败返回 400。
- **R35（FileGuard 脚本静态预检 1MB 前缀截断绕过）**：实测 129 字节恶意脚本判 critical（score 100，FG016×3+FG017）；同样内容前塞 1MB `#` 注释后只读前 1MB，FG016 命中 0 条、仅剩 medium（score 36）。修复：脚本内容读取上限提高到 16MB，超过 16MB 时取前 8MB + 尾 8MB，头部填充无法隐藏尾部命令；回归断言覆盖 1MB 与 17MB 填充脚本。
- **R29 消息一致性**：`/api/net/duration` 超界提示改用原始数值 `{float(dur):g} 秒`（修复 -1 被显示成 0.0 的问题）。
- 回归套件新增：selfdefense 状态文件位于安全目录、local_path_only 拒绝 UNC/相对路径并放行本地路径、1MB/17MB 填充脚本检出 FG016。
- 版本 v2026.12.19.11；更新清单 62 个文件。

## v2026.12.19.10（2026-12-19）

### 红队 100 轮 · R16 回归修复
- 修复 v19.9 `winapi._token_integrity_rid()` 未设置 ctypes 参数类型导致 `GetSidSubAuthorityCount` 抛 `ArgumentError`、`/api/kill` 对普通中完整性进程也返回 403 的回归；补齐 argtypes/restype 后实测：中完整性进程 RID=8192 允许结束，高完整性进程 RID=12288 被拒绝（“不能通过接口结束高完整性（管理员/SYSTEM）进程”），elevated 占位进程保持存活。
- 版本 v2026.12.19.10；更新清单 62 个文件。

## v2026.12.19.9（2026-12-19）

### 红队 100 轮 · 第三批修复（R15–R22：敏感状态保护 + 管理员服务接口越权）
- **R15（严重，guard 备份/恢复管理员任意读写成写入）**：`/api/guard/backup` 可用 `source=C:\Windows\System32\config`、`vault` 指向用户可写目录，由管理员服务把普通用户无权访问的注册表配置目录/系统文件（实测 1086+ 个文件被复制，含 COMPONENTS/DRIVERS/systemprofile 等）复制到用户可读目录；`/api/guard/restore` 用伪造 vault+manifest 可让管理员服务在 `C:\ProgramData\SilverFoxSentinel\rt_restore_probe` 新建目录并写入文件（实测 medium 无法写该目录）。修复：`guard._user_space()` 限定 source/vault/dest 只能是当前用户目录或临时目录，排除 Windows/Program Files/ProgramData/本工具程序与安全目录；快照 ID 仅允许 `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` 并校验 snapshot_dir 在 vault 内；`set_config` 同步拒绝系统路径。
- **R16（严重，/api/kill 越权结束高权限进程）**：普通权限持有本地令牌调用 `/api/kill`，可让管理员服务结束由管理员权限启动的进程（实测结束 elevated 占位进程 PID 26040）；PROTECTED_PIDS 只有 {0,4}。修复：新增 `winapi.kill_allowed()`，只允许结束当前登录用户、当前交互会话内、中/低完整性（令牌完整性 RID < 0x3000）的非系统关键进程；拒绝 session 0/其他会话、管理员高完整性进程、其他用户、系统与安全关键进程。`/api/kill` 返回 403。
- **R17（/api/watch/add 管理员扫描系统目录）**：旧版接受 `C:\Windows\System32\config`（medium 无法列目录），管理员服务建立基线并回报文件/哈希。修复：`watch.add()` 走 `validate_target_path()`，拒绝磁盘根、Windows、Program Files、ProgramData、本工具程序/数据/安全目录。
- **R18（严重，开发者信任文件可直接写入绕过全部检测）**：medium 直接写 `dev_trust.json`（`exe_prefix=C:\` 宽匹配）+ `settings.json dev_mode=true` 后，v19.8 实测 319/371 进程 `dev_trusted=True`、findings 被清零。修复：敏感状态统一迁入管理员保护的 `ProgramData\SilverFoxSentinel\state`（新增 `paths.secure_state_file()`，管理员服务自动启用并迁移旧文件，非管理员便携运行回退用户目录）：`dev_trust.json`、`settings.json`、`whitelist.json`；`devtrust.load()` 对每个条目执行与 API 相同校验（`exe_prefix=C:\` 魔数、过短 proc_name 等无效条目绝不生效）。
- **R19（监控清单/基线可被直接改写）**：medium 直接写 `watchlist.json` 注入 `C:\Windows\System32\config\systemprofile\AppData\Local\CrashDumps`（medium 无权列目录）后管理员服务扫描并回报 10 个文件；`watch.baseline.json` 同样可写。修复：`watchlist.json`/`watch.baseline.json` 迁入安全状态目录；`watch.add` 路径白名单。
- **R20（持久化基线投毒压掉启动项告警）**：medium 写 HKCU Run `SfR20Probe` 后直接改 `persist_baseline.json` 把该值写进基线，diff 结果 PS001 high 告警从 1 变 0。修复：`persist_baseline.json` 迁入安全状态目录。
- **R21（审计日志可截断）**：medium 直接截断 `logs\security.log`（实测 112242 字节 → 0）。修复：审计日志迁入安全状态目录 `state\logs\security.log`。
- **R22（签名缓存投毒伪造可信签名）**：`sigcache.json` 位于用户目录可写（1511 条，包含 kind/signer），注入伪造 `kind=ok, cn=Microsoft Corporation` 条目被文件接受。修复：`sigcache.json`、`guard_config.json`、`response.json` 迁入安全状态目录。
- 回归套件 `tools/test_free_enhancements.py`：测试进程改用隔离的 LOCALAPPDATA + SILVERFOX_SECURE_DIR；新增 R15–R22 断言（状态文件均在安全目录、devtrust 过滤无效条目、guard 拒绝系统备份源/恢复目标/快照 ID 穿越/系统 vault、watch 拒绝系统目录与盘根、kill_allowed 拒绝自身与不存在 PID）。
- 版本 v2026.12.19.9；更新清单 62 个文件。

## v2026.12.19.8（2026-12-19）

### 回归测试抓到的修复：跨盘符路径判断
- 修复 `fileguard.path_allowed_for_analysis()` 中 `os.path.commonpath()` 对跨盘符路径（C: 与 D:）抛 ValueError 被外层吞掉导致用户目录/TEMP 文件也被拒绝的问题；改为逐次安全判断。
- 回归套件 `tools/test_free_enhancements.py` 全量通过。版本 v2026.12.19.8；更新清单 62 个文件。

## v2026.12.19.7（2026-12-19）

### 红队 100 轮 · 第二批修复（R08–R14）
- **R08（回归验证）**：v19.6 上旧数据目录 `watchdog.pause` + 杀光工具进程 → 写恢复副本/ProgramData 暂停标记仍被 ACL 拒绝；计划任务触发后 44.2 秒全量复活（新运行时启动稍慢但成功），旧 pause 被忽略；记录后清理。
- **R10（API 信息面收窄）**：`/api/fileguard/analyze` 仅允许分析用户目录/当前用户 TEMP 下、且不属于本工具程序/数据/安全目录的普通文件（≤256MB）；系统文件（如 win.ini）被拒，避免泄露的本地令牌被当作管理员文件哈希探针。
- **R13（配置 DoS）**：fileguard 额外监控目录配置从用户可写数据目录 `%LOCALAPPDATA%\SilverFoxSentinel\fileguard_dirs.json` 迁到管理员保护的安全状态目录 `ProgramData\SilverFoxSentinel\fileguard_dirs.json`，并拒绝盘符根目录 / Windows / Program Files 等大目录，防止普通权限改写配置让监控线程全盘扫描造成资源消耗。
- **R14（落盘洪泛 DoS）**：FileGuard 队列限制 128、单轮最多入队 24 个；签名校验 60 秒最多 40 次、Defender 定向扫描 60 秒最多 6 次；超限文件仍生成静态 + “短时间大量文件涌现（FG040）” 告警，不静默放过。
- 回归套件 `tools/test_free_enhancements.py` 增补：`safe_python_env` 清除 PYTHONPATH、`system_exe` 绝对路径、`path_allowed_for_analysis` 用户文件放行/系统文件拒绝、隔离区系统路径/非风险扩展名拒绝、任务 XML 含 `-E -s -X utf8`。
- 版本 v2026.12.19.7；更新清单 62 个文件。

## v2026.12.19.6（2026-12-19）

### 红队 100 轮 · 第一批修复（R01–R07）
- **R01（严重提权链，已修复）**：旧版计划任务/自愈链直接使用用户目录可写的 Python（base Python、venv Scripts 与 site-packages 均对当前用户可写），种植 `.pth`/`sitecustomize.py` 会在下一次最高权限自愈/SYSTEM 任务执行。修复：新增 `app/runtime_security.py`，把 Python 基础运行时复制到 `C:\ProgramData\SilverFoxSentinelRuntime` 并收紧 ACL（SYSTEM/Administrators F、Users/AuthUsers RX，属主 Administrators）；安装目录 `.venv` 改用该受保护运行时作为 base 重建；安装目录与 `.venv` 经 ACL 保护；计划任务 `SilverFoxSentinelHeal` 与 `SilverFoxSentinelHealSystem` 参数加 `-E -s -X utf8`；新增 `paths.safe_python_env()` 清理 `PYTHON*` 环境变量并用于所有自家 Python 子进程（defguard/watchdog/heal_task/selfdefense/server/recovery/elevate/launcher）。实测普通权限写受保护运行时/Lib/site-packages/安装目录均 PermissionError，venv `sys.base_prefix` 指向受保护运行时。
- **R02（PATH 劫持面，已修复）**：`powershell.exe`、`netsh`、`icacls`、`wevtutil`、`curl.exe`、`ipconfig`、`schtasks`、`whoami` 等裸命令改为 System32 绝对路径（`paths.system_exe()` / 本地 `_sys32()`），覆盖 autostart/persist/quarantine/dnsmon/sysaudit/sysmon_guard/recovery/heal_task/heal_system。
- **R03（API 任意文件移动，已修复）**：`/api/quarantine/add`、`/api/fileguard/quarantine` 旧版无路径限制，泄露的用户可读本地令牌可让管理员服务移动 ProgramData 等受保护文件。修复：`quarantine._validate_quarantine_target` 仅允许用户目录或当前用户 TEMP 下的可执行/脚本/快捷方式/压缩包（排除本工具程序/数据/安全状态目录，≤512MB）。实测对 `C:\ProgramData\SilverFoxSentinel\rtq_dummy.exe` 返回拒绝且原文件保留。
- **R04/R05（已验防守）**：普通权限对 ProgramData 安全目录创建符号链接（WinError 1314）、硬链接（PermissionError）、删除/重命名安全目录（PermissionError）全部被拒。
- **R06（误报，已修复）**：持久化监控把正常 BITS 传输任务波动报为 medium 告警。BITS 新增降为 low，仅面板展示；持久化低危项不再进入告警时间线。
- **R07（运行时兼容，已修复/规避）**：Python 3.12.7 受保护运行时会随机在 `python312.dll` 触发 `0xC0000005`（WER AppCrash 记录），改用 Python 3.13.14 运行时后连续运行稳定；`runtime_security.py` 与 `main.py` 拒绝 <3.13，安装器改为要求并自动安装 Python 3.13.14（winget Python.Python.3.13 / python.org 3.13.14，SHA-256 固定校验 + PSF 签名校验），保护运行时版本清理为末行版本号。
- 版本 v2026.12.19.6；更新清单 62 个文件（新增 app/runtime_security.py）。

## v2026.12.19.4（2026-12-19）

### Sysmon 重装/日志重建后事件游标修复
- 修复 `sysmon_guard.poll_events()` 在 Sysmon 卸载重装或事件日志重建后 EventRecordID 归零、仍沿用旧的高位 `last_record_id` 导致不再统计/告警的问题：检测到最新 EventRecordID 小于已保存游标时自动重置游标与计数。
- `install_sysmon()` / `uninstall_sysmon()` 成功后同步重置 `sysmon_state.json`，避免重装后沿用旧日志游标。
- 版本 v2026.12.19.4；更新清单 61 个文件。

## v2026.12.19.3（2026-12-19）

### 免费增强全套：落盘防护 / 隔离区 / 持久化面 / DNS / Sysmon / SYSTEM 兜底 / 安全体检 / 回归
- 新增 `app/fileguard.py`：监控下载目录、桌面、微信/QQ 接收目录（及 `SILVERFOX_FILEGUARD_DIRS`），新落盘的可执行/脚本/压缩包先做 SHA-256、PE 头、双扩展名、伪装扩展名、MOTW、Authenticode 签名、银狐文件名 IOC、LNK 目标/命令、脚本高危命令、ZIP 成员静态预检；中危以上可调用 `MpCmdRun.exe -Scan -ScanType 3 -File` 定向扫描；在时间线和「文件落盘 / 下载防护」面板展示。
- 新增 `app/quarantine.py`：`%ProgramData%\SilverFoxSentinel\quarantine` 隔离区，文件与索引 ACL 收紧为仅 Administrators/SYSTEM；记录原路径、SHA-256、原因，支持还原（先校验哈希）与删除；API：`/api/fileguard/quarantine`、`/api/quarantine/list|restore|delete`。只告警不自动删除文件。
- 新增 `app/persist.py`：持久化面快照+变更告警，覆盖 Run/RunOnce、Winlogon Shell/Userinit、AppInit_DLLs、IFEO Debugger、HKCU COM 劫持、启动文件夹、Chrome/Edge/Brave 扩展（nativeMessaging/debugger/proxy 等高危权限）、WMI 事件订阅（忽略系统自带 SCM Event Log）、BITS 传输任务。首次运行只报本身即高危的异常（修改过的 Winlogon、WMI 命令消费者等），其余入基线；之后只报新增/变化。
- 新增 `app/dnsmon.py`：周期解析 `ipconfig /displaydns` 本机缓存，建立 IP→域名映射，命中公开银狐 C2 域名产生 DNS001 高危告警，为网络告警附域名；不抓包、不发网络请求、不解析 DoH 内容。
- 新增 `app/sysmon_guard.py` + UI/API：可选从 Microsoft Sysinternals 官方下载 Sysmon.zip，必须通过 Microsoft 签名校验才安装；精简配置覆盖 ProcessCreate/CreateRemoteThread/lsass ProcessAccess/ProcessTampering/WmiEvent/DriverLoad/DnsQuery。读取 `Microsoft-Windows-Sysmon/Operational`：25 仅对可写目录进程或 hollow/herpaderping 报高危（pwsh Image is replaced 降为计数观察），WMI 写入 19/20/21 高危、无效签名驱动 6 高危、跨进程远程线程 8 中危（需源/目标位于可写目录或命中 lsass）、DNS 22 命中 IOC 高危。处理卸载后旧 evtx 导致重装 wevtutil 4201 的问题（自动改名备份旧日志重试）。API：`/api/sysmon/status|install|uninstall`。
- 新增 `app/heal_system.py`：注册 SYSTEM 级计划任务 `SilverFoxSentinelHealSystem`（开机 + 每分钟，Run As SYSTEM）；检查用户任务 `SilverFoxSentinelHeal`，缺失时用 ProgramData 备份 XML 重建、被禁用时 ENABLE，并 `/Run` 触发用户任务。用户任务被禁用/删除或工具进程全灭时，SYSTEM 兜底自动恢复；普通权限杀不掉 SYSTEM 进程。`heal_task --install` 自动安装。
- 新增 `app/sysaudit.py` + 面板：一键只读体检 Defender/ASR/SmartScreen/防火墙/RDP/445/UAC/Office 宏/WSH/HVCI/安全启动/最近 Windows 更新/Defender 排除项；可修复白名单：`smartscreen_on`、`firewall_on`、`rdp_off`、`office_macro`、`wsh_off`，Defender 复用 `defguard_enforce_now`；API：`/api/sysaudit/run|fix`。
- `server.py` 新增 aux-guard 线程统一调度；`state.enhanced` 增加 fileguard/persist/dnsmon/sysmon/sysaudit/system_guard/quarantine；`_net_alert` 附加 DNS 域名；新增 `fileguard/status|analyze|quarantine`、`persist/scan`、`quarantine/list`、`sysaudit/run|fix`、`sysmon/install|uninstall|status`。界面 `pane-rules` 新增「文件落盘 / 下载防护」「安全体检与系统增强」面板（隔离/还原/删除、体检+修复、Sysmon 安装卸载、持久化重扫、SYSTEM 兜底状态）。
- 新增 `tools/test_free_enhancements.py` 误报回放回归套件：覆盖良性 PDF/TXT/已签名 PE/ZIP 不告警、双扩展名+MOTW+未签名、PE 伪装图片、LNK 调 PowerShell -enc、脚本下载执行、ZIP 内 LNK/EXE、银狐文件名、Run/Winlogon/WMI/浏览器高危权限/COM 可写路径等合成攻击样本，及隔离区往返、DNS 解析、Sysmon 事件解析、XML 校验。
- 实测（中间构建 v19.2 及最终 v19.3 复验）：落盘新文件约 17.7s 检出（含 Defender 定向扫描）→ 隔离 → 还原哈希一致；Sysmon 安装/卸载/重装全部成功（27s 内），事件计数正常、pwsh ProcessTampering 假警报已收敛为 0；管理员禁用用户任务并杀光进程后，SYSTEM 兜底任务 35.7s 自动恢复服务与 ASR 12/12；最终 live 状态复验通过。
- 版本 v2026.12.19.3；更新清单 61 个文件（新增 7 个 Python 模块）。

## v2026.12.19.1（2026-12-19）

### 红队最暴力实测后的修复：堵住普通权限的三条绕过（v18.8 → v19.1）
对 v2026.12.18.8 做红队实测，普通权限（中等完整性）攻击者可完整击毁工具，发现三条可利用链：
- F1 暂停标记可伪造：用户数据目录 `%LOCALAPPDATA%\SilverFoxSentinel\watchdog.pause` 普通用户可写；同用户普通进程实测能结束本工具的高完整性进程（watchdog/main/defguard 及管理员启动的测试进程）。写 pause + 杀光三进程后，计划任务自愈见 pause 直接退出，工具永久停摆。实测复现并在移除 pause 后由任务恢复。
- F2 本地提权：`recovery` 备份目录继承了当前用户完全控制，只靠运行中进程的文件锁与只读属性；普通权限杀光工具进程释放锁后，可直接改写 `recovery\app\heal_task.py`，而计划任务 `SilverFoxSentinelHeal` 以最高权限每 5 分钟执行该脚本。实测标记脚本以管理员完整性 High 运行（IsUserAnAdmin=True），构成普通用户 → 管理员提权。
- F3 PID 文件伪造：`defguard.pid` / `watchdog.pid` 在用户可写数据目录；写假 PID 指向 `python -c sleep defguard.py` 等假进程，`heal_task` 误判守护进程/看门狗存活而不拉起，不写 pause 也能让工具停摆。实测杀光后触发任务无任何进程恢复。
- 管理员级攻击仍可禁用/删除计划任务、杀进程、重命名安装目录/恢复副本、删快捷方式完成清除（用户态不可防，如实标注）。Defender 侧：篡改防护保持开启，`sc stop WinDefend` / `Set-Service Disabled` 被拒绝，`Set-MpPreference -DisableRealtimeMonitoring $true` 返回成功但 RTP 仍为 True（被篡改防护拦下）。

修复（v2026.12.19.1）：
- 暂停标记与更新解锁标记迁到 `%ProgramData%\SilverFoxSentinel\watchdog.pause` / `recovery_unlock.flag`，目录 ACL 收紧为 SYSTEM/Administrators 完全控制、普通用户只读；用户数据目录旧 pause 不再生效。`停止监视器.bat`、托盘退出、`launcher.pyw`、`elevate.py` 同步改用新位置；普通权限停止会请求一次 UAC 提权后写入。新增 `app/secure_state.py` 负责读写/提权请求。
- `recovery.py` 新增通用目录 ACL 收紧，并在 `startup_selfheal` 与 `heal_task --install` 中同步收紧 `recovery` 副本目录（SYSTEM/Administrators F、Users/AuthUsers RX、属主 Administrators）及 ProgramData 关键状态目录；普通用户即使杀光进程也无法改写恢复副本或伪造暂停。
- `defguard._pid_alive` 严格校验：可执行文件必须匹配 `python_path.txt` 的 pythonw、argv[1] 必须是安装目录或恢复副本中的真实脚本绝对路径且含 `--run`；普通用户伪造 PID 文件不再被当作存活。
- 自愈计划任务间隔从 5 分钟缩短为 1 分钟（仍为登录时 + 每分钟，InteractiveToken/HighestAvailable，不隐藏）。
- 实测（v2026.12.19.1）：F1/F2 复测——旧 pause + 杀光进程后普通用户写恢复副本/新建文件/写 ProgramData 暂停全部 PermissionError；旧 pause 仍在时触发自愈任务 12.2 秒全量复活；F3 复测——两种假 PID 进程严格校验均返回 False，任务触发 11.2 秒拉起真实进程并覆盖 PID（后续 `dg_ok=True agent_alive=True ASR 12/12`）；合法停止 `停止监视器.bat --elevated` 写入 ProgramData pause + API 关闭，pause 存在时任务不复活，清除 pause 后 15.3 秒恢复；最终 live：v2026.12.19.1、管理员 True、完整性正常、ETW running、unresolved []、Defender 守护正常、ASR 12/12。
- 版本 v2026.12.19.1；更新清单 54 个文件（新增 app/secure_state.py）。

## v2026.12.18.8（2026-12-18）

### 免费兜底：12 条内核 ASR + Windows 计划任务自愈（SilverFoxSentinelHeal）
- ASR 从 10 条扩到 12 条：新增「拦截从 USB 运行不受信任或未签名的程序」（b2b3f03d…）、「拦截来自电子邮件客户端和 Webmail 的可执行内容」（be9ba2d9…）；修正 7674ba52… 的说明为「拦截 Adobe Reader 创建子进程」。守护线程把任一条未处于阻断(1)视为降级并重装；界面动态显示 ASR 12/12。
- 新增 `app/heal_task.py`：由 Windows 任务计划程序以当前用户交互式最高权限运行（登录时 + 每 5 分钟），不常驻；检测到用户主动停止标记 `watchdog.pause` 直接跳过；否则校验/修复安装目录与 recovery 副本、重建失效快捷方式，并补拉 Defender 守护进程与看门狗（主程序由看门狗拉起）；主目录损坏时直接从 recovery 副本拉起。`--install` 注册计划任务 `SilverFoxSentinelHeal`（InteractiveToken / HighestAvailable，不隐藏，运行 `recovery\app\heal_task.py`）。
- 本机实测：ASR 12 条全部启用并成为守护基线；计划任务注册成功、触发器（登录 + 每 5 分钟）正常；杀光 Defender 守护 + 看门狗 + 主程序后手动触发计划任务成功全量拉起（见部署记录）。
- 版本 v2026.12.18.8；更新清单 53 个文件（新增 app/heal_task.py）。

## v2026.12.18.7（2026-12-18）

### 借力 Windows 内核 ASR：守护线程维持 10 条内核级攻击面缩减规则
- 背景：本机 Secure Boot=True、HVCI/Code Integrity 强制、无 EV/WHQL 驱动签名证书，自研未签名内核驱动无法加载；改为把 Microsoft Defender 的 ASR（Attack Surface Reduction，由内核 WdFilter 强制执行，Windows 11 家庭版可用）纳入 Defender 守护。
- 10 条规则：
  - 拦截滥用易受攻击的已签名驱动（BYOVD 56a863a9…）；
  - 拦截 LSASS 凭据窃取（9e6c4e1f…）；
  - 拦截 WMI 事件订阅持久化（e6db77e5…）；
  - Office 全部子进程 / 创建可执行内容 / 跨进程注入 / Win32 API 宏 / Outlook 子进程 5 条；
  - JS/VBS 启动下载的可执行内容（d3e037e1…）；
  - 拦截将机器重启进安全模式（33ddedf1…）。
- `_QUERY_SCRIPT` 读取 `AttackSurfaceReductionRules_Ids/Actions`；`_ENFORCE_SCRIPT` 用 `Add-MpPreference ... Enabled` 重装 10 条；守护线程把“ASR 任一条未处于阻断(1)”视为降级并强制恢复 + 高危告警；`/api/state.enhanced.defguard` 增加 `asr_count/asr_total/asr_missing`；界面 Defender 守护行显示「ASR 内核规则 10/10」；手动「强制开启/立即检查」同样重装 ASR。
- 本机实测（admin broker）：10 条全部 `Add-MpPreference` 成功（action=1 阻断）；新查询/强制脚本 4.4s 返回 ok、asr 10/10；Tamper Protection=True、HVCI Running=2、CodeIntegrityPolicy=2、Controlled Folder Access=1。
- 版本 v2026.12.18.7；更新清单 52 个文件（无新增文件）。

## v2026.12.18.6（2026-12-18）

### 三重互保：主程序也看护看门狗与 Defender 守护进程
- 主程序 Defender 守护线程每 2 秒额外检查：没有 `watchdog.pause` 时，独立 `defguard` 保护进程或 `watchdog` 不在运行就补拉（`ensure_agent_running` / `ensure_watchdog`）。
- 现在保护链是三方互看：看门狗 ↔ Defender 守护进程 ↔ 主程序；即便病毒同时杀掉看门狗与 Defender 守护进程，只要主程序还活着就会把它们拉回来；只杀掉某一方也会在 1~3 秒内被另外两方补拉；在超级敏感模式确认窗口期仍沿用原有自保护反制链。
- 版本 v2026.12.18.6；更新清单 52 个文件（无新增文件）。

## v2026.12.18.5（2026-12-18）

### 修复 Defender 扫描看护退出码误判（并发扫描时退出码 2 被误报为“发现威胁”）
- 实测：另一个 Defender 扫描（含上一实例遗留的 MpCmdRun）正在运行时，新起的 MpCmdRun 会在约 2 秒内返回退出码 2；旧逻辑把退出码 2 直接当“发现威胁”写高危告警（本机复现）。Get-MpComputerStatus 与 Defender 事件日志（1000/1001）确认该次并无新威胁。
- 修复：
  - 启动定期扫描前先用 psutil 检查是否已有 `MpCmdRun.exe` 在跑；有则本轮不重复启动也不打断，记录“已有 Microsoft 扫描在进行”，按本轮已覆盖处理；
  - 扫描输出改落盘 `defguard_scan.log`，结束后按“退出码 + 输出文本”分类：busy（已有扫描/正在进行）→ 本轮不重复启动；clean（退出码 0 或 no threats / 未发现威胁）→ 完成；threat（明确威胁文本，或已排除 busy/clean 后的退出码 2）→ 高危告警；其他非零退出码（被杀/异常）→ 自动重启最多 3 次并告警；
  - 单元测试补充分类用例与“已有 MpCmdRun 在跑不重复启动”用例。
- 版本 v2026.12.18.5；更新清单 52 个文件（无新增文件）。

## v2026.12.18.4（2026-12-18）

### 修复 Defender 守护进程服务检测（SCM 访问掩码）
- `defguard.ensure_services_fast()` 原先用 `SERVICE_QUERY_STATUS|SERVICE_START|SERVICE_CHANGE_CONFIG (0x16)` 打开 WinDefend 等服务；该服务 DACL 对管理员也不给 CHANGE_CONFIG，OpenService 返回拒绝访问后被误记为 missing，独立守护进程的快层因此检测不到服务状态。改为先 `QUERY_STATUS|START`（失败再 `QUERY_STATUS`），仅当服务确实停止时才另开 `CHANGE_CONFIG` 尽力改自动启动；实测管理员下 WinDefend / WdNisSvc / SecurityHealthService 正确报告“运行中”（Sense 本机未安装 = missing）。
- 版本 v2026.12.18.4；更新清单 52 个文件（无新增文件）。

## v2026.12.18.3（2026-12-18）

### Microsoft Defender 守护：强制开启 + 被关自动拉回 + 扫描看护 + 保护进程互保
- 新增独立保护进程 `app/defguard.py --run`（看门狗拉起并看护；它也反向看护看门狗）：
  - 不 spawn 子进程（除补拉看门狗）；用 Win32 SCM API 每约 1.2 秒检查并拉起 WinDefend / WdNisSvc / Sense / SecurityHealthService（被停止/被禁用 → 改自动并 StartService），并检查 MsMpEng 等 Defender 核心进程；
  - 每约 2 秒清理病毒写入 `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`（各子键）的禁用策略值（DisableAntiSpyware / DisableRealtimeMonitoring 等）；
  - 看门狗不在且没有 watchdog.pause → 补拉 `watchdog.py --run`；状态写 `defguard_agent.json`、日志 `defguard.log`；出现 `watchdog.pause` 时正常退出。
- 主程序内 Defender 守护线程：
  - 每 20 秒用 `Get-MpComputerStatus` / `Get-MpPreference` 查询（PowerShell 统一走 `winapi.run_ps` 登记自家子进程，不会被自家规则误报）；服务/防病毒/实时保护/行为监控/IOAV 任一被关 → 立即执行强制开启脚本（清禁用策略、拉起服务、`Set-MpPreference` 全部打开）并写高危时间线告警；
  - 扫描看护：启动后约 45 秒首次、之后每 12 小时启动 `MpCmdRun.exe -Scan -ScanType 1` 快速扫描；进程被终止/异常退出（退出码非 0/2）→ 自动重启（最多 3 次）并告警；退出码 2（发现威胁）写高危告警；绝不主动结束任何微软进程或扫描；
  - 新接口：`GET /api/defguard/status`、`POST /api/defguard/enforce`；`/api/state.enhanced.defguard` 带守护状态。
- 界面：设置 → 增强检测新增「Microsoft Defender 守护」行，显示实时保护/行为监控/IOAV/篡改防护、强制恢复次数、扫描状态、独立守护进程是否就绪，带「强制开启 / 立即检查」按钮。
- 看门狗与主程序启动时确保 Defender 守护进程在跑；守护进程被结束后由看门狗/主程序补拉。
- 测试：
  - 单元（伪数据目录，不实际改系统 Defender）：降级状态触发强制开启+高危告警、恢复后不再告警、手动立即强制开启、扫描看护（运行中/被杀自动重启/完成/发现威胁/到期启动/未到期 idle）；
  - 真实环境只读查询 `Get-MpComputerStatus` 正常解析（本机 Defender 实时保护/行为监控/IOAV/篡改防护均为开，签名 1.467.32.0）；
  - live 部署后验证：守护进程运行、策略值清理、手动强制开启接口、杀掉守护进程自动补拉（见部署记录）。
- 版本 v2026.12.18.3；更新清单 52 个文件（新增 app/defguard.py）。

## v2026.12.18.2（2026-12-18）

### 程序被删/被改到打不开的自恢复 + 快捷方式失效兜底 + 删不掉加固
- 新增 `app/recovery.py`：数据目录 `%LOCALAPPDATA%\SilverFoxSentinel\recovery\` 常备运行文件完整副本（`launcher.pyw` / `watchdog.py` / `native_host.ps1` / `python_path.txt` + `app/**`，带 SHA-256 清单 `recovery.json`）。
- 桌面快捷方式与开机自启快捷方式统一指向恢复副本的 `launcher.pyw`（不是安装目录）：主目录被删/被改坏时快捷方式仍有效；双击后恢复引导先按清单把主目录还原（并清理 `app/` 下不在清单里的多余文件），再转交主目录 `launcher.pyw` 启动；还原失败（无写权限等）则直接以恢复副本继续运行。快捷方式缺失/被改无效时自动用模板重建。
- 看门狗与主程序启动自愈：启动时刷新恢复副本、重建快捷方式、管理员下收紧安装目录 ACL；运行中看门狗约每 4 秒体检一次安装目录与恢复副本，缺/坏一侧从另一侧补齐，快捷方式失效立即重建。
- 「删不掉」加固：
  - 主程序与看门狗对安装目录和恢复副本清单内文件持有只读锁句柄（只共享读、不共享写/删），普通进程写/删会得到共享冲突；
  - 管理员运行时把安装目录 ACL 收紧为 Administrators/SYSTEM 完全控制、Users/Authenticated Users 只读执行（去掉继承来的可写与当前用户完全控制）；
  - 自动更新/备份/修复时通过 unlock 标志短暂释放锁并在结束后恢复；更新期间同步刷新恢复副本、健康检查暂停，避免旧副本把新版本盖回去。
- `autostart.enable()` 优先复制恢复引导开机启动模板（指向恢复副本），不再每次现场拉 PowerShell 创建。
- 设置页「开机自启」说明补充恢复引导与快捷方式自动重建。
- 测试（隔离的假主目录/伪用户目录，不动真实桌面与安装目录）：
  - recovery 单元：备份清单/模板/桌面+自启快捷方式生成、快捷方式内容指向 `recovery\launcher.pyw`、主目录删改+多余文件清理+快捷方式损坏自动恢复、恢复副本损坏从主目录重建、只读锁拦截写/删、解锁窗口释放锁+健康检查跳过+结束后恢复与还原、`copy_startup_shortcut`、`restore_primary`；
  - `bootstrap_launcher`：主目录被删空后从恢复副本启动 → 还原主目录与快捷方式 → 转交主目录 launcher；
  - ACL 收紧在临时目录实测：普通用户写/删被拒、读取正常；管理员写入正常；
  - 未做：未在真实病毒删除场景实测（管理员级强删仍可能失效，边界见说明）。
- 版本 v2026.12.18.2；更新清单 51 个文件（新增 app/recovery.py）。

## v2026.12.18.1（2026-12-18）

### 超级敏感模式 + 开机自启：严重级进程 10 秒确认窗 + 确认窗口期自保护
- 触发条件：超级敏感模式开启 + 开机自启开启（effective 生效且启动文件夹快捷方式实际存在）；检出严重（critical）级进程时弹出原生 Win32 置顶确认窗（独立进程 `app/kill_prompt.py`，不依赖浏览器窗口/托盘是否打开）。
- 弹窗：显示进程名、PID、评分、命中规则、路径与 10 秒倒计时；按钮「强制关闭进程」/「取消」；关闭窗口或超时 10 秒都视为取消、不结束任何进程；同一进程实例（PID+创建时间）只弹一次。
- 强制关闭：弹窗助手带会话令牌请求 `POST /api/selfdefense/decision`；服务端核对 PID+创建时间（防 PID 复用）、排除系统关键进程/任务管理器/本工具自身后，结束目标进程及其子进程并写入时间线（info）。
- 确认窗口期自保护：
  - 监视器主进程在弹窗期间被其他进程结束 → 看门狗（0.35 秒巡检）与弹窗助手（WaitForSingleObject 盯主进程句柄）任一方先原子认领，强制结束本次确认的恶意进程（及其子进程、确认时记下的子进程、同期同目录严重嫌疑进程），落盘事件并立即重新拉起监视器；看门狗不在时由助手补拉；
  - 看门狗在确认窗口期内被结束 → 服务端巡检线程反制并补拉看门狗；
  - 弹窗助手被结束 → 服务端巡检线程反制并写入时间线；
  - 新监视器启动时消费反制事件，时间线显示「自保护反制」高危告警并记录审计日志。
- 正常退出（停止脚本/更新重启）会清掉 pending，不触发反制。
- 诚实边界：Windows 用户态没有“谁调用 TerminateProcess”的记录；反制对象锁定为本次确认的恶意进程、它的子进程与同期同目录严重嫌疑进程，不猜无关进程、不碰系统关键进程；若攻击者同时结束全部相关 python 进程仍可能失效（需内核级保护）。
- 新模块/接口：`app/selfdefense.py`、`app/kill_prompt.py`；`GET /api/selfdefense/status`、`POST /api/selfdefense/decision`。
- 顺带修复：`server.py` 更新重启处使用未定义的 `CREATE_NO_WINDOW`（NameError 被 try 吞掉会导致更新重启辅助进程拉不起来），补齐模块级常量。
- 设置文案：超级敏感模式开关说明、开启确认弹窗、勒索防护「能力边界」补充确认窗与自保护说明。
- 测试（隔离数据目录/沙箱，不碰真实启动项与系统设置）：
  - 单元：armed 条件、eligible 过滤、pending/done 去重键、进程树结束与创建时间校验、原子认领/二次认领失败、事件落盘与消费、watchdog_info；
  - 弹窗 UI：原生窗口出现且可见、控件文案与倒计时刷新、点取消退出；
  - 接口+助手端到端：强制关闭杀目标+子进程并写告警/done；取消不杀；超时自动取消不杀；迟到 kill 被拒；未授权 403；
  - 全链路（模拟开机自启 + 超级敏感）：自动检出 critical 测试进程 → 弹窗自动出现 → 确认/取消/确认期内主进程被结束 → 助手反制 → 重启后时间线「自保护反制」告警；弹窗助手被结束 → 服务端反制；看门狗主循环仿真中反制并拉起主进程；
  - 未做：未在真实恶意样本上测试；未在本机真实切换开机自启/超级敏感设置。
- 版本 v2026.12.18.1；更新清单 50 个文件（新增 app/selfdefense.py、app/kill_prompt.py）。

## v2026.12.17.4（2026-12-17）

### 勒索防护增强（借力 Windows + 备份回滚，不装内核驱动）+ 能力边界写进「说明」
- 新增「勒索防护（本机）」面板（勒索解密页，识别结果下方）：
  - **受控文件夹访问**：读取并显示 Windows Defender 自带「受控文件夹访问」状态（已开启 / 仅审核 / 未开启、受保护目录、已允许程序数），提供「开启」按钮（需管理员；受 Windows 篡改防护拦截时给出人工开启路径）。这是 Windows 系统级防勒索写入，不是本工具自研驱动。
  - **受保护目录保险箱（备份点回滚）**：选要保护的文件夹与保险箱位置 → 立即备份或自动定时备份（每 1/6/24 小时）；未改动文件用硬链接复用（省空间），快照文件只读；可按快照「回滚到新文件夹」（不覆盖原目录、原文件不动，目标非空/原目录会拒绝），后台任务带进度与取消。属备份恢复，不是实时回滚；最后一次备份之后的改动找不回。
  - **紧急挂起联动**：超级敏感模式触发应急隔离时，先以 `NtSuspendProcess` 冻结触发进程（不杀；系统关键进程与读不到进程名的进程一律拒绝），再执行断网/断蓝牙/防火墙/Defender；恢复网络时一并恢复被挂起进程运行。属于用户态冻结，不能阻止已开始的文件写入。
  - 进程详情抽屉原有「Defender 扫描」继续作为可疑进程一键送 Defender 本地查杀入口。
- 勒索解密页说明区顶部新增「能力边界（实话实说）」：明确不做内核驱动级实时拦截与卡巴斯基式毫秒回滚（需自研文件系统微过滤驱动、微软签名与长期兼容维护）；逐条列出本工具实际能做的 6 项与防加密主力（受控文件夹访问 / 定期备份 / 杀毒软件）。
- 修复与加固：自动备份在保险箱留空时走默认保险箱；快照 mtime 用纳秒精度保存，增量硬链接判断不会因浮点取整失效导致重复拷贝；盘符根目录快照恢复目标不再拼出非法路径；应急响应证据与设置页状态文案会显示「已挂起触发进程 PID」。
- 新接口：`GET /api/guard/cfa`、`GET /api/guard/job`、`GET /api/guard/vault`、`POST /api/guard/cfa`、`POST /api/guard/backup`、`POST /api/guard/restore`、`POST /api/guard/cancel`、`POST /api/guard/config`（POST 均须令牌 + 同源 + JSON，与既有接口一致）。
- 测试（隔离数据目录，未改本机系统设置）：
  - 单元：配置归一化、备份 5 文件、二次备份硬链接复用 3/5（`samefile` 确认）、旧快照不变、恢复拒绝覆盖原目录/非空目录、默认恢复目标、取消清理半成品且不写清单、自动备份走默认保险箱、挂起/恢复真实子进程（冻结 1.5 秒后仍存活、恢复后正常退出）、非法/系统 PID 拒绝、CFA 只读状态（本机已开启，value=1）。
  - 应急隔离联调（`SF_RESPONSE_DRY_RUN=1`）：挂起对象 planned/ok、重复调用幂等、dry-run 恢复后不真正恢复进程。
  - API：未授权 403、非法参数、路径校验、备份/增量/恢复/错误分支/自动配置保存全部通过。
  - UI 端到端（Edge headless）：CFA 状态渲染、空列表→备份→改文件再备份（两行）→回滚旧快照到新文件夹并校验内容恢复/原目录不动→恢复位置与「打开恢复目录」按钮→自动备份保存→0 JS 报错、无横向溢出；截图 `guard_v25_light.png`、`guard_boundary_v25_light.png`。
  - 未做：没有在本机通过本工具实际切换受控文件夹访问开关（会改系统安全设置；本机当前已开启），只验证了只读状态与非法参数；也未在真实勒索爆发中实测挂起/备份恢复。
- 版本 v2026.12.17.4；更新清单 48 个文件（新增 app/guard.py）。

## v2026.12.17.3（2026-12-17）

### 勒索解密补强：按文件尾标记识别 STOP/Djvu（随机扩展名也行）+ 小修
- 识别接口 `/api/ransom/identify` 新增可选 `tail_b64`（文件最后 78 字节）：命中 STOP/Djvu 38 字节尾部标记且 Personal ID 合法时，直接判为 STOP/Djvu（96 分 / 把握较高），不再依赖扩展名——STOP 变体随机生成的任意后缀（如 `.qwerty`）也能识别，并提示 Personal ID 是 t1（离线密钥，可一键解密）还是在线密钥（无公开解法）。
- 前端选文件时同时读取最后 78 字节随识别请求发送；仍是本机回环只读分析、不上传文件。
- 一键解密状态：只有成功解出文件才显示「打开输出文件夹」；0 成功时提示「没有解出文件，未写入输出目录」；同一任务的密钥提示改为合并显示（不再被最后一个在线 ID 覆盖）。
- 强化测试：
  - Salsa20 与已知答案向量 + PyCryptodome 随机/153600 字节对照一致；RSA-OAEP 与 PyCryptodome 双向加解密一致、篡改拒绝；
  - 150 个合成加密文件（含 30 个 200KB）2.13 秒解密完成、输出 SHA-256 全部一致；重复输出目录全部跳过不覆盖；仅在线样本 0 成功且不创建输出目录；
  - UI 端到端：随机扩展名文件靠尾部标记识别 → 填目录 → 一键批量解密 3 成 1 跳过 → 仅在线文件夹不显示打开目录并提示未解出；0 JS 报错。
- 版本 v2026.12.17.3；更新清单 47 个文件（无新增文件）。

## v2026.12.17.2（2026-12-17）

### 勒索解密升级：STOP/Djvu 离线密钥变体「一键批量解密」
- 「勒索解密」页识别到 STOP/Djvu 时新增一键批量解密面板：填被加密文件夹（输出可留空，默认 `<原文件夹>_decrypted`，不覆盖原文件）→ 扫描带 STOP/Djvu 尾部标记的文件 → 向 Emsisoft 官方密钥接口查询离线密钥（只发送 Personal ID，不上传文件；需要联网）→ 解密输出到新目录并保留原目录结构。后台任务 + 进度轮询，可取消；完成后可一键打开输出文件夹。
- 解密引擎 `app/stopdjvu.py`（纯标准库，无第三方依赖）：
  - 现代 STOP/Djvu（2019-08 之后，334 字节尾）：RSA-2048 OAEP(SHA-1) 解出 UUID → Salsa20(key=UUID[:32], nonce=UUID[:8]) 解密前 153600 字节；同一 Personal ID 只查一次密钥、只算一次密钥流。
  - 早期 Djvu（78 字节尾）：按扩展名匹配旧版对称离线密钥，MD5 派生 Salsa20 密钥流。
  - 在线密钥（ID 不是 t1 结尾 / 接口无记录）统计为跳过；密钥接口失败时给出明确提示。
- 识别规则补充 STOP/Djvu 常用扩展名（.iisa/.peet/.cdmx 等 100+ 个），只丢加密文件、不带勒索信也能识别。
- 新接口：`POST /api/ransom/stopdjvu/start`、`GET /api/ransom/stopdjvu/status`、`POST /api/ransom/stopdjvu/cancel`。
- 测试：Salsa20 与参考实现逐字节一致；RSA-OAEP 加解密往返与篡改拒绝；合成现代+旧版+在线样本 3 解 1 跳过，输出与原文件 SHA-256 一致、源文件未被修改；UI 端到端（丢 STOP 勒索信 → 填目录 → 一键批量解密 → 进度 → 完成 → 打开输出文件夹按钮）通过且无 JS 报错；真实 Emsisoft 接口连通性已验证（未知 ID 返回空列表）。
- 边界：只解 STOP/Djvu 离线密钥（ID 以 t1 结尾）变体；在线密钥变体无解；其余家族仍需官方 GUI 解密器，不内置自动运行第三方 exe。
- 版本 v2026.12.17.2；更新清单 47 个文件（新增 app/stopdjvu.py）。

## v2026.12.17.1（2026-12-17）

### 新功能：勒索解密指引（丢文件 → 本地识别 → 官方免费解密器目录）
- 新增侧栏页签「勒索解密」：拖入或选择被加密的文件 / 勒索信，本地只读分析前 4KB（扩展名、勒索信文件名、正文关键词、高熵判断），给出疑似家族、置信度、证据、可解性判断与官方解密器；不上传文件、不改原文件、不运行任何第三方程序。
- 内置免费解密器目录：抓取自 No More Ransom 官方页面（2026-12-16；184 个家族 / 223 个官方工具链接），可离线搜索；支持打开官方下载页 / 使用说明 / 复制链接 / 打开 ID Ransomware 在线识别。`/api/ransom/open` 只允许打开目录内或固定官方入口链接。
- 内置识别规则 68 条（覆盖 69 个 No More Ransom 家族 + 若干独立家族）：种子来自 MIT 许可的 CosmicCoder-X/ransomprint rules.yaml，补充 codingo 公开的扩展名/勒索信文件名与手工规则（Rhysida / Black Basta / BianLian / 8base / FunkSec / HomuWitch / DoNex / Jett 等）；多家族共用的扩展名/勒索信文件名（如 readme.txt）降权为弱证据。
- 新增接口：`GET /api/ransom/catalog`、`POST /api/ransom/identify`、`POST /api/ransom/open`；原生宿主开启外部拖放（Property 不存在时忽略）。
- 边界说明：本机只做特征粗匹配，可能误判/漏判；未内置“一键自动批量解密”（官方解密器多为厂商闭源 GUI 工具且有版本/密钥前提），本页负责识别并把官方工具一键打开/下载；无免费解密器时提示不要付赎金。MIT 许可全文与数据来源写入 `app/ransom_NOTICE.txt`。
- 版本 v2026.12.17.1；更新清单 46 个文件（新增 ransom.py / ransom_catalog.json / ransom_rules.json / ransom_NOTICE.txt）。

## v2026.12.16.21（2026-12-16）

### GitHub 仓库更名为 chegan-detection-tool，自动更新源同步迁移
- 仓库 `wwwwwwwwwwwwwwy/silverfox-process-sentinel` 改名为 `wwwwwwwwwwwwwwy/chegan-detection-tool`（GitHub 仓库名只接受 ASCII 字母/数字/`-`/`_`/`.`，不能直接用中文「车干的检测工具」，所以用拼音 slug；仓库说明与 README 标题显示为「车干的检测工具」）。
- `app/updater.py` 的 `REPO` 常量改为新仓库：更新清单与文件改从 `raw.githubusercontent.com/wwwwwwwwwwwwwwy/chegan-detection-tool`、`cdn.jsdelivr.net/gh/wwwwwwwwwwwwwwy/chegan-detection-tool` 拉取；仍走内置公钥验签 + SHA-256 校验，安全校验未放宽。
- 旧版客户端兼容：GitHub 对改名仓库的旧地址保留跳转，旧 raw / 旧 jsDelivr 路径实测仍能取到仓库内容；老版本收到 v2026.12.16.21 更新并安装后，更新源自动切换到新仓库。若以后旧地址跳转失效，可用冻结的旧名桥接仓库或手动更新一次新版 zip。
- README 的 clone 地址、目录结构与顶部说明同步更新；数据目录（SilverFoxSentinel）、ETW 会话名、防火墙规则前缀等内部标识不变。
- 版本 v2026.12.16.21；更新清单仍为 42 个文件。

## v2026.12.16.20（2026-12-16）

### 对外显示名改为「车干的检测工具」
- 界面：浏览器标题 / 顶栏品牌改为「车干的检测工具」，英文副标精简为 `SILVERFOX SENTINEL`；两套语言文案的 `app_name` 同步更新。
- Windows 原生宿主：`native_host.ps1` 的窗口标题与「正在启动服务」启动页文案改名；`launcher.pyw` 的窗口识别同时兼容新名与旧名（旧窗口也能叫到前台）。
- 托盘提示、系统通知标题、启动项快捷方式描述、控制台横幅 / 命令行程序名、导出 HTML 报告标题与页脚、报告文件名（`车干的检测工具-排查报告-*.html`）全部更新；正文中「银狐（SilverFox）木马」等检测对象措辞保持不变。
- README 标题更新并标注原名；桌面快捷方式更名为「车干的检测工具.lnk」（描述同步，目标 / 参数 / 图标不变，旧快捷方式由本机替换一次）。
- 保持不变的内部标识：仓库名 `silverfox-process-sentinel`、数据目录 `SilverFoxSentinel`、ETW 会话 `SilverFoxSentinel-ETW`、防火墙阻止规则前缀、响应状态文件、自动更新源与清单结构；老用户升级不需要迁移数据。
- 版本 v2026.12.16.20；更新清单仍为 42 个文件（未新增文件）。

## v2026.12.16.19（2026-12-16）

### 界面统一层：统一间距 / 收小圆角 / 去多余描边 / 视觉降噪（theme.css）
- 新增最后加载的 `app/web/theme.css`（不动 JS 依赖的类名与显隐逻辑），全站统一标尺：
  - 间距 4 / 8 / 12 / 16 / 20 / 24 / 32；圆角 6（徽章标签）/ 8（控件按钮、状态胶囊）/ 10（内嵌卡片）/ 12（主卡片）/ 14（浮层）；
  - 层级靠底色与间距：画布 → 主卡片 → 内嵌浅底卡片/列表，不再靠多层描边。
- 降噪：去掉背景彩色光斑、玻璃渐变、虹彩旋转描边（`::after`）、卡片悬浮位移与嵌套边框；
  浅色 `#f5f5f7` 画布 + 纯白主卡 + `#f4f4f6` 内嵌卡；深色 `#0b0b0d` + `#1c1c1e` + `#242426`。
- 圆角统一缩小：KPI / 面板 18–20px → 12px；内嵌卡片 14–16px → 10px；按钮 / 分段 / 输入框 10–11px → 8px；
  状态胶囊 999px → 8px；表格「正常」徽章 999px 胶囊 → 去色块纯文字；命中规则标签 7–8px → 5px 小圆角、去边框。
- 重点组件：顶栏 56px、按钮 32px、分段 32px、开关统一 34×20；KPI 卡高度约 160→115，圆环 94→72；
  表格头浅底 + 发丝线行分隔（去斑马纹）；告警时间线去竖线圆点改浅底卡；安全状态 / 痕迹 / 规则 / IOC / 网络页 / 抽屉 / 设置 / 命令面板 / Toast 全部改为浅底卡片体系；深色下大卡片不做整块彩色底。
- 尼尔森 10 准则落地：
  1 状态可见：保留顶栏实时状态与健康分，表头新增排序方向指示（`aria-sort` → ↑/↓）；页签加 `aria-current`。
  2 贴近用户：沿用「大白话 / 专业用语」两套文案。
  3 用户可控：弹层均可 Esc / 点遮罩 / 关闭按钮退出，保留「恢复网络与蓝牙」。
  4 一致规范：同一套圆角、间距、控件高度与语义色。
  5 防错：危险操作保留危险色与二次确认（超级敏感模式说明弹窗、重建基线确认弹窗）。
  6 识别优于回忆：侧栏文字常显、筛选计数常显、说明贴近功能。
  7 灵活高效：保留 Ctrl+K、列表/树、筛选与搜索。
  8 极简降噪：静态浅底，去掉装饰性描边和光效。
  9 错误恢复：告警按级别用色，证据与建议分区，提供重建基线入口。
  10 帮助文档：提示条弱化为浅底说明卡，不抢主内容。
- 设置页「超级敏感模式」长说明压缩为 3 行（完整提示保留在开启确认弹窗）；
  修复设置页「已启用」按钮被长文案挤压成竖排的布局问题（`.btn` 禁止收缩换行）。
- 版本 v2026.12.16.19；更新清单新增 `app/web/theme.css`（共 42 个文件）。

## v2026.12.16.18（2026-12-16）

### 开启超级敏感模式前弹出确认提示与限制说明
- 在设置里勾选「超级敏感模式」时不再直接生效：先回退勾选并弹出确认框，列明：
  - 开启后会发生什么（更敏感评分、后台网络观测常开、公网异常流量时自动静默断网/断蓝牙/防火墙/打开 Defender 全部防护并查杀/清除 Defender 排除项与本工具全部白名单、恢复按钮只恢复网络蓝牙且白名单不自动恢复）；
  - 可能的限制与风险（误报可能更大并可能因此自动断网断蓝牙、需要管理员权限否则只写处置失败告警、仅公网 N001-N004/N006 触发且内网/回环/N005 不触发、离线无公网流量不触发、与开发者模式互斥）。
- 点「我已知晓，开启超级敏感模式」才保存开启；取消/关闭/点遮罩/Esc 均不改变设置。
- 离线可用性说明：核心检测、ETW、内存扫描、防火墙/Defender 处置与本地界面（127.0.0.1）均不依赖外网；只有「检查更新/下载更新」访问 GitHub，离线时会失败但继续用当前版本与内置特征库；离线没有公网流量，因此不会触发异常流量自动隔离。

## v2026.12.16.17（2026-12-16）

### 超级敏感模式应急处置升级：静默打开全部安全防护 + 强制清除所有白名单
- 「调起微软杀毒」改为真正的防护恢复（全程静默、不打开界面、不弹窗）：
  - 确保 WinDefend / WdNisSvc / SecurityHealthService / wscsvc 安全服务处于运行状态；
  - 逐项重新打开 Defender 防护开关：实时保护、行为监控、IOAV、脚本扫描、BlockAtFirstSeen、压缩包/邮件/可移动盘扫描、云保护（MAPS Advanced）、PUA 防护；
  - 强制清除 Defender 全部排除项（路径/进程/扩展名/IP，即木马常加的“白名单”）；
  - 启动 Microsoft Defender 快速查杀（MpCmdRun.exe -Scan -ScanType 1，后台静默）。
- 强制清除本工具的所有白名单：`whitelist.json`（已知项）+ `dev_trust.json`（开发者白名单）全部清空（不自动恢复）。
- 去掉之前调用 `windowsdefender://threat` 弹出安全中心窗口的行为。
- 处置摘要/时间线告警/设置页状态显示同步更新（防护开关数、排除项清除条数、白名单清除条数）；规则数保持 81（RSP）。
- 实测：只读计划、dry-run、mock 全流程（包含无非管理员路径、触发门控、netmon 敏感抬升）全部通过；未在本机实际断网/断蓝牙/跑 Defender 脚本；测试期间一次误触的 Defender 排除项与扫描开关已按原样恢复（4 条路径 + 原开关值）。

## v2026.12.16.16（2026-12-16）

### 新增「超级敏感模式 · 异常流量自动应急处置」
- 触发条件：开启「超级敏感模式」后，网络监控会话自动保持常开（每 2 小时自动续期，无需手动点开始）；当网络引擎对**公网**流量判定为 high/critical 且命中网络规则 N001/N002/N003/N004/N006（仅 N005 不触发）时，自动执行应急处置。
- 处置动作（`app/response.py`，需管理员权限）：
  1. 立即断开全部非 Loopback 网络适配器（Wi-Fi / 以太网 / 虚拟网卡 / 蓝牙 PAN）；
  2. 关闭蓝牙：禁用蓝牙无线电与协议 PnP 设备（USB 蓝牙无线电、BTH\MS_* 枚举器）；
  3. 强制拉起 Windows 防火墙：确保 BFE / MpsSvc 服务运行、开启 Domain/Private/Public 全部配置文件、对异常远端 IP 追加出站阻止规则；
  4. 调起 Microsoft Defender：确认/尝试开启实时保护、启动**快速查杀**（MpCmdRun.exe -Scan -ScanType 1）、打开 Windows 安全中心「病毒和威胁防护」。
- 安全与可恢复：
  - 状态落盘 `response.json`，同一时间只执行一次，不重复触发；
  - 设置页 → 增强检测 会显示「应急隔离处置进行中」与处置摘要，并提供「恢复网络与蓝牙」按钮（`POST /api/response/restore`）：重新启用蓝牙设备与网卡、移除本次追加的防火墙阻止规则；防火墙保持开启；
  - 时间线写入「应急隔离处置」告警（规则 RSP，规则总数 81）；非管理员时写入「自动应急处置失败」并提示开启管理员增强检测；
  - 提供 `SF_RESPONSE_DRY_RUN=1` 测试模式（只记计划不动系统）。
- 超级敏感模式现在也会抬升网络流规则权重（与进程/制品页一致：medium→high 等），使敏感模式下更多可疑流量进入高中危并触发联动；目标为内网/回环或仅 N005 的流量不会触发自动断网。
- 实测：规则/门控/去重/恢复 dry-run 全部通过；在 192.0.2.1（TEST-NET）上实测创建并移除真实防火墙出站阻止规则成功；MpCmdRun 帮助确认快速查杀为 `-ScanType 1`；未在本机实际断开真实网络与蓝牙。

## v2026.12.16.15（2026-12-16）

### 修正 ETW 线程注入判定在进程启动瞬间的竞态误报（P032）
- 现象：服务重启/新进程启动瞬间，ETW 线程事件若先于模块加载事件到达，事件缓存的模块表不完整，会把 pythonw 的 ntdll 线程误判为「非镜像线程」；打不开目标进程时还会带未知区域继续判定。
- 修正：线程起始地址不在事件缓存时，强制用 API 枚举一次**完整模块表**复核；枚举失败（打不开/进程已退出）直接放弃本次判定，绝不凭不完整缓存定罪；只对已提交且可执行（非 Guard）的内存区域报警；内存扫描线程判定同样要求打开进程并枚举成功、且 ETW 事件须被系统线程快照复现。
- 回归：注入 PING.EXE 远程线程仍稳定命中 medium P032；1.5 秒随机名未签名 exe 仍命中 P035+P006；服务启动/重启 20 秒内无任何进程误报。

## v2026.12.16.14（2026-12-16）

### 修正 COM 劫持判定（R008）误报
- 实测本机把 CuteFTP Pro 的 HKCU\Software\Classes\CLSID\{112EA537-...}\LocalServer32 判成 critical：该 HKCU 条目与 HKLM 同名 CLSID 指向**同一个** ftpte.exe，只是正规软件的用户级重新注册。
- 修正：HKCU 与 HKLM 的 CLSID 指向同一文件时直接跳过；仅对「公共可写目录」「覆盖 HKLM 且指向不同文件（尤其 AppData 未签名组件）」「覆盖且签名不可信」等真正劫持形态告警。本机 16 条 HKCU CLSID 回归 0 告警。

## v2026.12.16.13（2026-12-16）

### 新增「增强检测（管理员）」：ETW 内核事件 + 内存注入扫描 + 持久化补齐
- **ETW 内核事件实时监控**（`app/etw.py`）：私有实时会话 `SilverFoxSentinel-ETW`（不占用系统全局 NT Kernel Logger），启用 `Microsoft-Windows-Kernel-Process`（Win8+；失败/非管理员自动降级）；实时接收进程启动（含完整镜像路径）、线程启动（Win32StartAddr）、镜像加载/卸载；事件负载直接 struct 解析，主动每 150ms 刷缓冲降低投递延迟；Windows 7 或不支持时给出原因并继续用户态检测。
- **短命进程拦截**：ETW 进程启动事件毫秒级实时评分（附带进程存活时补读命令行），可抓到 1 秒内退出、常规轮询看不到的进程；新增 `P035`（可写目录 + 随机命名 + 签名未验完，medium 44）。
- **内存/线程注入扫描**（`app/memscan.py`）：用户态（普通权限也可用）线程起始地址与模块范围比对 + 私有可执行内存 PE 头扫描（反射加载/手动映射）；新增 `P032`（非镜像线程）、`P033`（私有内存 PE 映像），按进程可信度/线程数量分级（可信程序 1~2 条 → medium 52；≥3 条像自带 JIT/加壳 → info 0；未签名/可写目录 → high/critical），实测对正规自带加壳软件（ESurfingSvr，7 线程 + 5 个内存 PE 区）只给 info 不误报。
- **ETW 镜像加载**：从 Public/Temp/Downloads 加载的 DLL 先排队验签，未签名时由 `_score_all` 追加 `X006` 事实（与深度扫描 X006 去重）。
- **持久化检测补齐**：`R007` WMI 永久事件订阅（`__EventFilter` + `CommandLineEventConsumer`/`ActiveScriptEventConsumer`，系统快照新增 `wmi_filters/wmi_sub/wmi_bindings`）、`R008` COM 劫持（枚举 HKCU\Software\Classes\CLSID 的 InprocServer32/LocalServer32/TreatAs/ScriptletURL，结合 HKLM 同名覆盖与签名判定）、`R009` BITS 任务通知命令（`Get-BitsTransfer` 的 `NotifyCmdLine`）；界面新增 WMI 订阅 / COM 劫持 / BITS 任务三类制品标签。
- **随机抖动心跳**（`app/netmon.py`）：`analyze_intervals` 新增 `band_frac`（间隔落在中位数窄带内占比）与 `spread_ratio`（分位距/中位数）→ `bounded_jitter`；N001/N003 在规律性被随机 jitter 压低时仍能命中（仍需「进程不可信或端点可疑」旁证，避免误报正常更新/遥测）；界面判定语与备注同步。
- **设置页新增「增强检测」卡片**：显示 ETW/内存扫描状态；普通权限下点「开启增强检测」→ UAC 确认（`/api/enhanced/enable`，与开发者模式无关）→ 服务以管理员权限重启并自动启用。
- **性能修复**：`collector.enrich_process` 不再调用 `psutil.Process.open_files()`——实测 psutil 7.2.2 在 Windows 每次调用会在本进程创建上百~上千个原生线程（微信实测 +1459），既是隐藏 CPU 开销也会用线程事件淹没 ETW；界面未使用该字段。ETW 运行时 10 分钟才做一次全量线程枚举，其余周期只做轮转内存深扫（预算 0.9 秒），memscan 优先扫描可疑/可写目录/未签名进程。
- 规则数 74 → 80（新增 P032/P033/P035/R007/R008/R009，规则目录/RULE_PLAIN 同步）；红队第三轮单测 25 项全 PASS；活体端到端：向 PING.EXE 注入远程线程 → 时间线 medium P032；1.5 秒随机名未签名 exe → 时间线 medium P035+P006；本机正常 330+ 进程 0 新增非干净告警。

## v2026.12.16.12（2026-12-16）

### 新增「动机 / 行为意图检测」（红队第二轮）
- `M001` 编码命令解码：对 PowerShell `-EncodedCommand/-enc/-ec/-en/-e`（含带引号写法、powershell.exe 被改名的情况）做安全解码（只解码不执行），把解码后的脚本复用规则扫描 + 意图维度分析；解出下载执行、关闭 Defender、持久化写入等直接判 high/critical；良性编码命令仍维持 P010B 低权重提示。P010B 适配带引号的 Base64 参数。
- `M002` 行为意图组合：新增 `intent_dimensions` 抽取行为维度（脚本执行、代码执行原语、隐藏/编码、网络下载、混淆载荷、持久化写入、关闭防护/破坏痕迹、用户可写目录），按危险组合判定；覆盖 `WebClient.OpenRead` + `ScriptBlock::Create`、`[char]`/`-bxor`/反引号混淆、下载落地到可写目录（medium 52）等新写法。
- `M003` 异常进程链：文档/压缩包/邮件/浏览器程序直接或经中间进程（最多 3 层祖先）拉起脚本宿主/LOLBin；脚本宿主链式拉起带危险特征的子进程也归入异常链。
- 防误报校准：隐藏维度不把 `-NoProfile/-NonInteractive` 当隐藏；下载维度不把裸 URL 当下载；普通工具 `pwsh -Command python ... URL/临时文件` 不触发；本机真实进程回归 0 误报。
- 规则目录 `_RULE_DOC` 新增 M001/M002/M003（规则总数 74）；意图红队用例 20 项全部通过（改名 powershell -enc/-e、带引号 Base64、编码恶意脚本、无 IEX 混淆执行、DownloadFile 落地、Word→cmd→powershell、正常工具对照）。

## v2026.12.16.11（2026-12-16）

### 红队对抗测试后的检测加固
- **严重修复**：旧 `is_own_aux_process` 把「父进程链上有监视器 PID」当自己人；同权限攻击者用 STARTUPINFOEX 伪造 PPID 为监视器/子进程 PID，规则引擎第一行就 `return []`，全部检测失效。现在只认 `(pid, create_time)` 精确登记的 `own_children` 与安装目录 `native_host.ps1`，不再信任可伪造父链；`FastWatcher` 动态获取主上下文（含 own_children/sensitive）。
- `P001`：补上同名不同可执行扩展名伪装（`svchost.scr`、`lsass.com` 等）。
- `P009`：覆盖 `Set-MpPreference`/`Add-MpPreference` 写排除项，以及关闭实时/IOAV/脚本/行为/云保护等参数。
- `P010`：覆盖命令末尾裸 `iex`/`icm`（如 `iwr ... | iex`）。
- `P010B`/`P011`：覆盖 `-e/-ec/-en/-encoded` 等 PowerShell 缩写与引号写法（`-e` 仅限 powershell/pwsh 上下文）。
- `P012`：覆盖 `/ru "SYSTEM"`、`S-1-5-18`、`/rl "HIGHEST"`、`Register-ScheduledTask -RunLevel Highest / -User SYSTEM`。
- `P013`/`P014`/`P015`：补齐内置命令 `.exe` 后缀（`vssadmin.exe`/`wevtutil.exe`/`net.exe`/`reg.exe`/`sc.exe` 等）、`wmic shadowcopy delete`、`fsutil usn deletejournal`、`RunOnce`、`Set/New-ItemProperty`；`P014` 补充火绒/QQ/ESET/McAfee 等安全软件映像名。
- `P002B`：扩展到 ProgramData/AppData 普通命名目录里的未签名系统父进程子进程（medium 50）。
- 新增 `P026`：`rundll32/regsvr32/mshta/wscript/cscript/PowerShell` 从 Public/Temp/Downloads 等强可写目录加载 DLL/脚本；PowerShell -File 为 medium 46，其余 high/critical。
- 新增 `T009`/`S005`：ProgramData/AppData 下未签名任务/服务（T009 结合隐藏/高频/最高权限 high 76 或 medium 58；S005 high 76）；`rules_tasks` 接收 sig_cache。
- 启动项：`collect_system_snapshot` 增加 Startup 目录 `.lnk` 解析（target/args/wd）；`R005` 检查快捷方式指向 Public/Temp/Downloads（high 78）或 ProgramData/AppData 未签名目标（medium 56）以及隐藏/编码参数；新增 `R006`：Run 键值/启动快捷方式命中高危命令行规则或编码 PowerShell。
- 计划任务动作命令行接入 `scan_cmdline_rules`（高权重命中并入任务 findings）。
- `hosts` H001/H002 识别 `127.0.0.0/8`、`localhost`、`::ffff:127.*` 等全部回环目标。
- `R001` 识别 Defender 排除整个用户配置文件根（`C:\Users\<用户名>`）或整个盘符。
- 规则目录 `_RULE_DOC` 补 P026 / T009 / S005 / R006 / N006。

## v2026.12.16.10（2026-12-16）

### 修复更新清单与签名文件缓存不同步导致的误报
- 更新清单改为内嵌签名 `sig_v2`（对不含 `sig_v2` 的规范化 JSON 签名）：客户端只下载 `update.json` 一个文件即可完成验签，不受 GitHub/CDN 多个文件缓存不同步影响。
- `fetch_verified_manifest` 优先使用内嵌签名；没有 `sig_v2` 的旧清单回退 `update.sig` 兼容验证；签名/清单错误不再被笼统显示为“无法连接更新源”。
- `publish_update.py` 同时生成 `sig_v2` 与兼容旧客户端的 `update.sig`；公告里的 `\n` 转成真实换行。
- 更新决定权仍完全在用户：所有更新只弹公告，点「立即更新」才安装。

## v2026.12.16.9（2026-12-16）

### 更新公告 + 更新决定权完全交给用户
- 取消所有静默自动安装：无论 IOC 特征库数据更新还是规则/程序更新，后台只检查并公告新版本，只有用户点击「立即更新」并确认后才下载安装；不点就一直保持当前版本。
- 发现新版本时弹出更新公告弹窗：显示当前版本 → 新版本、发布时间、更新公告（发布者通过 publish_update.py --notes 填写，支持多行）、待更新文件数、更新类型；按钮为「立即更新」/「暂不更新」，关闭后本次会话不再重复弹窗，设置 → 更新 仍可查看并手动更新。
- `app/updater.py` 状态增加 published_at，并在 available 状态附上公告内容；`confirmBox` 增加可配置取消按钮文案（默认仍为「取消」）。
- 更新公告弹窗在设置面板打开期间不抢占显示；设置面板里「更新」分组继续显示当前版本、IOC 版本、上次检查与更新说明。

## v2026.12.16.5（2026-12-16）

### 签名自动更新（不需要自建服务器，GitHub 仓库就是更新源）
- 新增 `app/ed25519.py`：纯 Python Ed25519（RFC 8032）验签，兼容 Python 3.8+ 与老 Windows。
- 新增 `app/updater.py`：内置更新公钥 `PUBKEY_HEX`；每次先对 `update.json` 原始字节验证 `update.sig`，验签失败直接拒绝（不解析、不下载、不覆盖任何文件）；版本号只增不减，拒绝回滚。
- 新增 `tools/publish_update.py`：在仓库根目录运行，扫描 `app/` 全部文件 + 根目录 `launcher.pyw`、`watchdog.py`、`native_host.ps1`、`启动银狐监视器.vbs` 生成 `update.json`，用离线私钥签名生成 `update.sig`。私钥保存在仓库外，不进入仓库/安装目录。
- 更新通道：GitHub raw 主通道 + jsDelivr 备用传输；两者都只当不可信通道，必须验签 + 逐文件核对大小/SHA-256。固定仓库路径，不跟随清单里的任意 URL。
- 允许更新路径白名单：`app/` 下文件 + 根目录四个启动文件；拒绝 `../`、盘符与绝对路径。下载到数据目录临时目录，备份旧文件后原子替换，失败回滚；成功后重建完整性基线。
- 启动 6 秒后及每 24 小时自动检查：仅 `app/iocs.py` + `app/version.py` 变化的特征库数据更新验签通过后自动安装并重启；涉及规则/程序代码的更新在「设置 → 更新」提示，需点「立即更新」确认。
- 新增接口 `/api/update/status`、`/api/update/check`、`/api/update/apply`；`/api/state` 下发 `update` 状态；设置面板新增「更新」分组（检查更新 / 立即更新 / 版本与 IOC 状态）。
- 新增 `app/update_restart.py`：更新后等待旧服务退出与看门狗拉起新版本，兜底主动拉起看门狗；服务换版本后界面自动刷新（新会话令牌随之生效）。
- `integrity.default_extras()` 增加根目录 `*.pyw`、`*.ps1`、`*.vbs`、`*.cmd` 覆盖（`launcher.pyw`、`native_host.ps1`、`启动银狐监视器.vbs` 纳入完整性基线）。

## v2026.12.16.4（2026-12-16）

### 老电脑兼容
- `launcher.pyw` 按环境自动选窗口，两条路加载的都是同一套本地界面、都不弹黑框：
  - **64 位且装了 WebView2 Runtime** → WinForms + WebView2 原生宿主；启动后等待窗口真正出现（最长 25 秒），宿主退出/失败/超时自动结束并走浏览器兜底，不再留下白窗。
  - **没装 WebView2 / 32 位或 ARM64 老系统** → 直接等本地服务就绪，再用 Edge/Chrome 应用窗口（`--app`，无地址栏）打开；新增 `%LOCALAPPDATA%` 与注册表 App Paths 查找（32/64 位 + 每用户安装都覆盖）；只有 Firefox 或其它默认浏览器时退回系统默认浏览器打开。
  - `_focus_window` 改为按窗口标题包含“银狐进程监视器”查找，浏览器应用窗口也能正确置前、不重复开。
- `native_host.ps1`：WebView2 初始化失败时关闭白窗并尝试用 Edge/Chrome/默认浏览器兜底；保持 UTF-8 with BOM 兼容 Windows PowerShell 5.1。
- 全部 Python 源码通过 Python 3.8 语法检查（`ast.parse(feature_version=(3,8))` 0 错误），老 Win7 可用官方最后的 Python 3.8.10；前端不含 2021 年后新 JS API，兼容 Win7 可用的 Chrome/Edge 109、Firefox 115 ESR。
- 边界：只装有 IE11 的老电脑无法渲染现代界面，需要装任一现代浏览器（Win7 可装 Chrome 109 / Edge 109 / Firefox 115 ESR）；没有 WebView2 Runtime 的机器用应用窗口模式，内容与交互一致。

## v2026.12.16.3（2026-12-16）

### 启动全链路无黑框（Windows 10/11 通用，仅影响本程序）
- 修复桌面快捷方式带「以管理员身份运行」标志的问题：去掉 RunAsUser 标志后双击为普通权限启动、不弹 UAC。
- `launcher.pyw`：新增 `_prefer_pythonw()`，`python_path.txt` / 当前解释器指向 `python.exe` 时自动换成同目录 `pythonw.exe`；子进程全部使用 `CREATE_NO_WINDOW`（不创建控制台，也不会把 WinForms 窗口隐藏）。
- `_find_shell()`：跳过 `WindowsApps` 商店应用别名，优先 PATH / 安装目录里真实的 PowerShell 7（pwsh.exe），没有则回退系统自带 Windows PowerShell 5.1。
- `native_host.ps1` 改为 UTF-8 with BOM：修复 Windows PowerShell 5.1 解析无 BOM UTF-8 中文脚本报语法错误的问题（此前未装 PowerShell 7 的电脑打不开窗口）。
- `watchdog.py`、`app/elevate.py`、`app/server.py`、`app/autostart.py` 同样把解释器归一为 `pythonw.exe`；提权 `ShellExecuteW runas` 使用 SW_HIDE，UAC 弹窗保留但不会闪控制台。
- 新增 `启动银狐监视器.vbs`（wscript 无窗口启动器）；移除旧的 `启动银狐监视器.bat`、`启动界面.bat`（.bat 双击必然出现 cmd 控制台且旧脚本走废弃路径）。
- 实测：桌面快捷方式与 VBS 冷启动的可见控制台窗口事件均为 0，主窗口正常出现（pwsh 7 约 3.3 秒，PowerShell 5.1 约 5.5 秒），`admin=False`。

## v2026.12.16.2（2026-12-16）

### 开发者模式：一键切换到管理员权限
- 设置 → 开发者：打开「开发者模式」后出现「管理员权限」行和「以管理员权限重启」按钮；顶栏权限徽标也可点击（仅在开发者模式且非管理员时）。
- 新接口 `POST /api/elevate`：仅开发者模式可用（关闭时 403），其余 POST 加固（令牌/同源/Content-Type）同样生效；通过 `ShellExecuteW("runas")` 弹一次 UAC。
- 新增 `app/elevate.py`：UAC 确认后以管理员身份结束本安装目录下旧的 watchdog.py / app/main.py（只按安装目录+脚本路径精确匹配，不碰其它程序），等待端口释放，再以管理员权限启动 `watchdog.py --run`；普通权限服务等待约 1.2 秒再停止，确保 HTTP 响应先返回。
- 前端成功后轮询 `/api/ping` 与 `/api/state`，检测到管理员服务就绪后自动刷新页面（新会话令牌）；若已是管理员则按钮显示「已是管理员权限」。
- 管理员权限是一次性的：选择「退出监视器」或重启后，下次双击快捷方式仍以普通权限启动；需再次点击按钮并确认 UAC。

## v2026.12.16.1（2026-12-16）

### 改为普通用户运行（不再需要管理员权限 / 计划任务）
- `launcher.pyw` 不再调用 `schtasks /run` / 依赖 `SilverFoxSentinel` 管理员计划任务：服务没跑时直接以**当前用户普通权限**启动 `watchdog.py --run` → `app/main.py --no-window`；先拉起服务再聚焦/开窗，避免残留窗口导致服务永远起不来。
- 本机已删除原管理员计划任务 `SilverFoxSentinel`；后台服务、看门狗与界面全部为普通用户权限（`summary.admin = false`）。
- 不降级监控内容：进程列表、命令行、数字签名、外联、计划任务（普通权限可见部分 206 项）、服务（313）、驱动（448）、伪装的落地文件等照常显示；只有 Defender 排除项等少数必须管理员的项读不到，界面如实标注。
- 权限徽标文案改为中性的「普通权限运行中」，不再用警告色/“权限不足”。
- 之前文档里的“管理员计划任务无 UAC 启动”仅作为可选（如果用户主动以管理员运行）；默认双击快捷方式即可，无 UAC、无持久化计划任务。

### 开发者模式与超级敏感模式互斥
- 开发者模式（白名单/信任）开启时，超级敏感模式不可用：
  - 设置层 `settings._coerce`：`dev_mode=True` 时强制 `sensitive=False`；
  - 设置面板：开发者模式开启时敏感开关置灰并提示「开发者模式开启时不能同时开启超级敏感模式（请先关闭开发者模式）」；
  - 反向亦然：敏感模式开着时打开开发者模式会自动关闭敏感模式。

## v2026.12.15.9（2026-12-15）

### 新增：超级敏感模式（`settings.sensitive`，默认关闭）
- 设置（齿轮）→ 运行方式 → 「超级敏感模式」开关（独立于轻量模式/开发者模式）。
- 开启后按“宁肯多报”重新定档（`rules.apply_sensitivity`，幂等、可随时关回）：
  - 提示类 info（权重 0，如 `-ExecutionPolicy Bypass`、AppData 下未签名程序）→ 留意 32；
  - 轻微 low（1–29，如 Base64 编码命令、未签名外联、随机命名、普通同目录未签名组件）→ 可疑 56；
  - 中危 medium（30–54）→ 可疑 68；高危 high（55–79）→ 严重 84；严重保持不变；
  - `P030 多项弱特征叠加`：门槛从 3 条弱特征降到 2 条，权重 70（2 条弱特征叠加直接 100 严重）；
  - 系统痕迹制品 findings 同样抬升；短命进程时间线（留意及以上）与深度扫描（level 非 clean 即入队）自然覆盖更多对象。
- 单测：PowerShell EncodedCommand+Bypass 26 轻微 → 67.2 可疑；AppData 未签名 0 正常 → 32 留意；未签名外联 24 轻微 → 67.2 可疑；Temp 随机名+外联 77.2 可疑 → 100 严重；X003+P005 31 留意 → 100 严重；关闭后还原原始权重。
- 实测本机开启后 6 个进程变「留意 32」（1 个 powershell、1 个 pwsh、4 个 python），其余正常；关闭后恢复全部正常。

## v2026.12.15.8（2026-12-15）

### 新增：开发者模式 + 自定义白名单
- 设置（齿轮）新增「开发者」分组 → **开发者模式**开关（`settings.dev_mode`，独立于轻量模式，默认关闭）。
- 开启后：
  - 规则与 IOC 页出现「开发者白名单」面板：可手动添加 / 移除条目；支持 4 种匹配方式——完整路径、路径前缀（文件夹）、程序名（含 .exe）、命令行包含；
  - 进程详情抽屉新增「加入开发者白名单」按钮：默认按完整路径，可切换为路径前缀 / 程序名 / 命令行包含，并可写备注；
  - 命中条目后该程序**整程序信任**：全部发现不计分、不标记、不告警（时间线/短命进程告警也跳过），进程表「命中规则」列显示「已信任（开发者白名单）」；
  - 条目保存在数据目录 `dev_trust.json`（最多 500 条），不进完整性基线；关闭开发者模式后立即失效但条目保留；后端接口在未开启开发者模式时返回 403。
- 新增后端模块 `app/devtrust.py`、接口 `POST /api/dev/trust/add`、`/api/dev/trust/remove`；`/api/state` 下发 `settings.dev_mode` 与 `dev_trust` 列表；导入 `devtrust`。
- 实测：开发者模式关闭时添加被拒（403）；开启后添加 `python.exe` → 17 个 python 进程全部 `dev_trusted=True`、findings 清空、level=clean；移除后恢复；开关即使轻量模式开启也可用。

## v2026.12.15.7（2026-12-15）

### 平衡（不误报 + 有异常能查出来 + 正常项为低/无威胁）
- X003 侧加载细分：
  - 只统计**与 exe 同级目录**、**命中侧加载提示名单**、或**签名被篡改/不受信任**的 DLL；
  - 子目录里随包自带的未签名 DLL（如 WorkBuddyAI 的 `resources\...\WeComAgentConfirmSDK.dll`）不再计入，消除误报；
  - 分级：提示名单 critical 92 / 签名被篡改或不受信任 high 72 / 普通同级未签名 low 20。
- 新增 **P030「多项弱特征叠加」**：≥3 条独立弱特征（P010B、P005、P006 强目录、P007、P019、X003，权重 1–29）同时命中同一进程 → 追加 high 52，总分升入「可疑/严重」；1 条弱特征仍为轻微/提示，2 条自然落到「留意」。rules_process 与 server 合并模块结论后都会重算。
- 短命进程时间线恢复记录「留意」及以上（P011 归零后不会刷屏）；netmon N006 把 X003 的 high（篡改/不受信任签名）也视为强信号。
- 实测本机 381 个进程全部正常（严重 0 / 可疑 0 / 留意 0 / 轻微 0），WorkBuddyAI-app.exe 恢复「正常 0」；组合单测：随机名 + Temp + 外联 = 77.2 可疑、X003+P005+P007 = 76.5 可疑、2 条弱特征 = 留意、单条 = 轻微。

## v2026.12.15.6（2026-12-15）

### 调整（风险分级校准：只把真正危险的标出来，不吓到使用者）
- 弱信号降级：
  - P011「绕过了脚本执行限制」、P006 弱目录（AppData / ProgramData 下未签名）→ **提示**（info，权重 0，不计分、不在「为什么被标记」列出现、不进告警时间线，详情里仍保留说明）；
  - P010B Base64 编码执行 55→26、P005 未签名外联 45→24、P006 强可写目录（Public/Temp/Downloads）42→22、P007 随机命名 35→26、P019 直连公共 DNS 42→20、X003 同目录普通未签名 DLL 45→18、X005 签发主体不一致 35→18（统一落在「轻微」档，不抬高 KPI）；
  - T008 隐藏计划任务执行可写目录脚本 80→52（不再顶格「严重」）；P002 增加同名父进程豁免（explorer 重启不再报 PPID 欺骗）。
- 短命进程告警（fastwatch）只记录「严重/可疑」，不再把轻微/提示类发现刷进「发现的问题」时间线。
- 界面：提示类 findings 不再显示在「为什么被标记」列（详情抽屉仍可见）；新增中性灰「提示」徽标与更淡的「轻微」样式；大白话下 X003 文案改为「同目录里带了没签名的组件」。
- 实测本机（379 进程）：严重 0 / 可疑 0 / 需要留意 0 / 轻微 1（WorkBuddyAI-app.exe 同目录未签名组件）/ 正常 378，健康分 100。

## v2026.12.15.5（2026-12-15）

### 修复
- 滚动发涩 / 掉帧（性能）：
  - 去掉常驻玻璃面的实时 `backdrop-filter`（KPI、面板、卡片、顶栏、侧栏、粘性表头），用等效半实白底代替，保留配色、渐变、阴影与形状；
  - 停掉常驻装饰动画（`.app-window::before` 背景光斑漂移、卡片 `::after` 虹彩描边旋转），静态外观不变；
  - KPI 改为原地更新文本与类名（不再每 2 秒重建 7 张卡片 DOM；实测跨轮节点同一性保持）；
  - 进程表 / 告警 / 制品 / 网络表 / 安全状态 / 受监控列表加内容去重（`setHTML`），内容没变不重写 innerHTML；受监控路径输入框不再每 2 秒被冲掉；
  - 指针跟随高光不再作用于整块大面板（避免鼠标划过时重绘整面板背景）。

## v2026.12.15.4（2026-12-15）

### 新增
- **侧边栏可拖拽收起**（手势驱动 + 弹簧吸附 + 图标栏，参考 Kites Motion 的 “Sidebar that collapses when you drag it”）：
  - 侧栏右缘新增拖拽手柄（悬停 / 聚焦 / 拖动时显示握把，col-resize 光标）；
  - 拖动时宽度跟手（46–300px）；展开态拖到 120px 以下或快速左甩 → 弹簧收成 64px 图标栏；
  - 图标栏状态下向右拖过 106px 或快速右甩 → 弹簧弹开，恢复记住的展开宽度；
  - 双击手柄或键盘 ← → Enter 也能收起/展开；localStorage 记住收起状态与展开宽度；
  - 尊重 prefers-reduced-motion（弹簧降级为即时吸附）；手柄带 separator 角色与 aria-valuenow/valuetext。
  - 拖拽展开后在窄视口下也保持桌面端横排布局，不会被 ≤1200px 的图标栏断点改成竖排小字。

## v2026.12.15.3（2026-12-15）

### 恢复
- 恢复**原版界面与全部交互**：启动器改回使用 `native_host.ps1`（WinForms + WebView2 宿主）渲染原来的 HTML/CSS/JS 界面（专业用语/大白话、环形 KPI、健康分、详情抽屉、设置浮层、列表/树、合并同名、只看新增、深色主题、Ctrl+K 等与之前完全一致）；
- `SilverFoxUI.exe`（纯 WinForms 界面）保留为宿主缺失时的兜底，不再被启动器调用；
- `native_host.ps1`：窗口显式居中到主屏工作区（修复双屏时 CenterScreen 按鼠标所在显示器居中、窗口跑到屏幕外的问题）。

## v2026.12.15.2（2026-12-15）

### 新增
- **原生窗口程序 `SilverFoxUI.exe`**：.NET WinForms 写的纯本地界面，替换原来的 PowerShell + WebView2 宿主。
  - 不再使用 WebView2 / Edge 内核，没有 `msedgewebview2.exe` 子进程，也不占网页渲染内存；
  - 自带盾牌图标（嵌入 exe 资源），任务栏、标题栏、Alt+Tab 都是独立应用图标；
  - 只访问本机 `http://127.0.0.1:<端口>` 的本地接口（回环），不发起任何外部连接；
  - 视图：运行中的程序（搜索 / 筛选 / 风险徽标 / 标记标签 / 详情面板 / 打开所在位置 / 结束进程 / 静音 1 小时）、联网行为、系统里留下的东西、发现的问题、检查规则与特征库、设置；
  - 窗口居中到主屏工作区（修复双屏时从副屏坐标弹出、看起来跑到屏幕外的问题）；服务未就绪时显示原生“正在启动服务…”并自动重试。
- `launcher.pyw` 优先启动 `SilverFoxUI.exe`（仅当 exe 缺失时才退回旧的 `native_host.ps1`）。

### 优化 / 修复
- 规则热路径缓存、正则预编译、P011 字面量预筛：每轮规则评分 93ms→11ms，单轮扫描 140–160ms→约 33ms；
- 启动孤儿清理只对 pwsh 读命令行：5.18s→9ms；冷启动到服务就绪 11.1s→5.3s；
- `service-stack.log` 超过 512KB 自动截断（此前挂机 10 小时涨到 9.4MB）；
- 无服务时窗口显示“正在启动服务…”并自动跳转到主界面，不再是错误页。

## [v2026.12.08.7](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.12.08.7) — 2026-12-08

**国味主题 + 启动修复**

### 界面

- 去掉 macOS 悬浮窗口、红黄绿交通灯、桌面壁纸、毛玻璃。
- 改为国产政企后台（Ant Design Pro / 政务蓝）：
  深蓝侧边菜单 + 白色顶栏 + 浅灰内容区 + 白卡片 + 蓝色主按钮 + 红色告警。
- 8px 小圆角、1px 边框、密集表格、Ant Design 风格标签/按钮/分页控件。
- 窄屏侧栏折叠为 64px 图标栏，hover 显示中文 tooltip。
- 保留大标题、Hero 风险环和页签切换回顶；窗口最大化/最小化/关闭交给系统原生按钮，不再自绘。

### 启动

- `启动银狐监视器.bat` 恢复“始终调用 `启动界面.bat`”：
  服务已在跑但窗口被关掉时，双击能重新打开现有窗口，而不是什么都不发生。
- 看门狗增加 12 秒启动宽限，避免启动器和看门狗同时拉起两个 monitor（双开/点不开的根因之一）。

---

## [v2026.12.08.6](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.12.08.6) — 2026-12-08

**界面：macOS 窗口外壳 + 侧边栏**

- 应用变成一张悬浮的 macOS 风格圆角窗口：彩色桌面壁纸、22px 圆角、深阴影、
  左上角红黄绿交通灯。
- 左侧新增 vibrancy 侧边栏：宽屏 210px 显示图标 + 文字 + 计数；
  窄屏 96px 显示图标 + 短标签；≤760px 收成图标栏。
- 内容区独立滚动，大标题 / Hero 风险环 / Liquid Glass 全部保留。
- 侧边栏选中项用系统蓝 tint；顶栏、侧栏、内容区三层玻璃叠加。
- 不改后端/接口/检测逻辑。

---

## [v2026.12.08.5](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.12.08.5) — 2026-12-08

**界面：Apple 大标题 + 图标导航 + 风险环**

- 内容区加 macOS 式大标题/副标题，随标签页切换更新。
- 五个标签页加 SF Symbols 风格线性图标（进程/网络/痕迹/告警/规则）。
- 首张 KPI 改为 Hero 卡：左侧总数，右侧用真实等级计数画风险分布环
  （严重/高危/中危/低危/正常），中心显示异常占比；不是装饰假数据。
- KPI 改为 8 列网格，首卡占 2 列：宽屏 7 卡一行，窄屏 4 列两行，均不留空位。
- 切标签页保持回到顶部；语言切换/数据刷新不受影响。

---

## [v2026.12.08.4](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.12.08.4) — 2026-12-08

**界面：Liquid Glass 层**

- 背景增加缓慢漂移的蓝/紫/青/橙光斑（`body::before`），玻璃面有真实内容可透。
- KPI、面板、安全卡片、网络控制区、抽屉、弹窗、标签栏改为半透明 + `backdrop-filter` 毛玻璃；
  加内高光、斜向反光、低透明度旋转虹彩边。
- 指针在卡片上移动时，JS 用 `--mx/--my` 更新高光位置（rAF 合并，不触发布局）。
- 表格保持半透明白底，避免玻璃把正文对比度拖下去。
- 修复上一版玻璃组把 `drawer` 的 `position:fixed` 覆盖成 `relative`、抽屉掉到文档流底部的问题。
- 切换标签页自动回到顶部。

---

## [v2026.12.08.3](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.12.08.3) — 2026-12-08

**界面：Apple 浅色风格**

- 新增 `app/web/apple.css`：macOS Sonoma / iOS 17 浅色语言 —— 半透明毛玻璃顶栏、
  分段控件式标签页、18–20px 圆角卡片、hairline 分隔线、克制阴影、系统蓝强调色。
- `index.html` 引入 `apple.css`，加 `theme-color`，logo 配色改为系统蓝/青/红。
- `app.js` 图表色改为浅色背景可读版本；切换标签页自动回到顶部。
- 不改后端、接口、检测逻辑。

---

## [v2026.12.08.2](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.12.08.2) — 2026-12-08

**启动器单实例修复（v2026.12.08.1 的回归）**

- 默认 `启动银狐监视器.bat` 不再直接 `call 启动界面.bat`，改由看门狗拉起；
  否则启动器和看门狗会同时起一个 monitor，单实例检测来不及看到对方。
- 看门狗单实例改用命名互斥体 `Local\SilverFoxSentinelWatchdog`。
  原 PID 文件用 `O_CREAT|O_EXCL` 仍有“创建成功、PID 还没写入”的窗口，
  两个看门狗会同时认为自己拿到锁。
- 修复 `启动银狐监视器.bat` 的 LF 行尾：cmd.exe 解析报“命令语法不正确”，
  已改为 CRLF（GBK）。

---

## [v2026.12.08.1](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.12.08.1) — 2026-12-08

**红蓝对抗第 3 轮：自保护、已知项数据层、短命进程、同形字、抖动**

> 本轮针对 `v2026.10.13.0` 做攻击面验证：HTTP 鉴权矩阵、路径穿越、伪装变体、
> 短命进程、白名单直改、心跳抖动。HTTP 层仍然没被打穿；问题集中在
> **同权限自保护**、**白名单数据层**和**时序检测的标定**。

### 新增

- **`watchdog.py` 看门狗**：3 秒检查端口，监视器被杀后自动拉起；
  10 分钟最多重启 3 次；`停止监视器.bat` 写 `watchdog.pause`，用户主动停止不会被当成崩溃。
- **`app/fastwatch.py` 短命进程观察器**：200ms 检查新 PID，命中规则后进告警时间线，
  标注“短命进程”；主扫描对同一 PID 去重。
- **P001B 同形/错拼伪装**：NFKC + 去零宽/控制字符 + 同形字折叠 +
  Damerau-Levenshtein 距离 1；`scvhost.exe`、`svch0st.exe`、Cyrillic `о`、
  零宽字符、全角、点前空格不再绕过 P001。
- **默认启动器内置看门狗**：`启动银狐监视器.bat` 先起看门狗再调 `启动界面.bat`
  （原启动器内容）；不再需要单独的“带守护”版本。

### 修复

- **H-02 已知项数据层绕过**：直接改 `whitelist.json` 写
  `subject_text_contains="svchost"` 可以跳过 `/api/whitelist/add` 的校验，
  再调 `/api/integrity/accept` 洗白完整性告警，静默关闭 P001。
  现在 `load()` 复用同一套宽度/对象校验；新条目绑定 `subject_sha256`；
  完整性 `changed/baseline_lost` 时整份白名单暂停（fail-closed）；
  `/api/integrity/accept` 必须带 `confirm=REBUILD-BASELINE`。
- **M-02 心跳抖动**：规律性改为 `max(CV 曲线, MAD 曲线)`，MAD 分再用 CV 设上限。
  20% jitter 从约 38 提升到约 88，30% 约 82，纯随机中位数约 12。

### 测试

- `tools/回归自检.py`：375 项通过，2 项环境限制失败（estats 需管理员、孤儿测试）。
- H-02 端到端：宽条目 + accept 后 `whitelist.invalid=1`，P001B 仍命中。
- 短命进程：2 秒进程被 200ms 观察器抓到，同一 PID 仅一条告警。
- 看门狗：杀掉监视器后 3 秒内拉起；主动停止不拉起。

### 仍然做不到

- ETW 级零漏报、UDP/QUIC/DNS 心跳、PPL、非管理员 estats、GET 令牌。
- 同权限攻击者仍可读令牌/改基线；看门狗不是 PPL。
- 仓库不附带新 exe；旧的 `银狐进程监视器.exe` 不包含本版修复，请用 bat 启动或自行重新打包。

---

## [v2026.10.13.0](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.10.13.0) — 2026-10-13

**红蓝对抗第 2 轮：已知项机制上的三条漏洞（含一条"能静默关掉检测"）**

> 本轮对 `v2026.10.08.3` 做了 7 个攻击面族的对抗测试：21 个 PoC、约 2000 次请求。
> 确认 7 条问题（全部连续 2 次复现）。**HTTP 接口层依旧很硬** —— 路径穿越 22 种变形、
> 请求体 25 种畸形、1536 次并发、编码 25 种、kill 边界 10 种，全部没打穿，零崩溃、零 5xx。
> 短板集中在**「已知项（白名单）+ 完整性自检」这条业务链**上，本版修掉其中 5 条。

### 修复

- **零命中预授权：可以为"还不存在的告警"预先开豁免，等于提前关掉一条 critical 规则。**
  `/api/whitelist/add` 原本只拒绝「一条已知项同时命中**多个**对象」（`len(hits) > 1`），
  于是 **`hits == 0` 被静默放行** —— 而"当前零命中"恰恰是最危险的一类：
  它此刻不改变任何结论（界面毫无变化），却为**将来**出现的匹配对象预先开好了豁免。
  实测杀伤链（2/2）：用无害替身把 `cmd.exe` 复制成 `svchost.exe` 放进用户可写目录，
  确认 `P001`（伪装系统进程，critical 95）命中；停掉替身让命中数归零；
  写入一条 `P001 + cmdline_contains "<将来的载荷特征串>"`（服务端 **200 接受**）；
  重启同一个替身 → **`P001` 消失**，等级从 critical 100 掉到只剩 `P002`/`P006`。
  **同一个伪装进程，检测被静默关掉了一条，用户全程无感。**
  **修法（两道）**：① 零命中一律拒绝 —— 没有"当前就命中"的对象，就没有要忽略的告警；
  ② 那唯一一个命中必须**就是**用户指定的那个对象（防"指定 A、忽略 B"的语义错位）。
- **`whitelist.json` 的基线豁免键名不匹配 —— 每次合法操作都产生一条 critical 假告警。**
  判据写的是裸名 `k != "whitelist.json"`，而 `integrity.collect_manifest()` 给 `app/` 之外
  的文件生成键时统一加 `<root>/` 前缀，真实键是 `<root>/whitelist.json` —— **两者永不相等**。
  于是用户每次合法地"加入已知项"，`whitelist.json` 的哈希都会变，却永远被判为
  未预期差异 → 界面回「检测到其它程序文件与基线不一致」；**重启后完整性状态直接变
  `changed`「⚠️ 程序文件已被改动」并插入一条 critical 告警 —— 而唯一被改的文件，
  正是设计上要豁免的那一个。**（干净数据目录复现，2/2）
  这正是 README 反复强调必须避免的"常态化误报"：误报一旦常态化，用户就会学会无视它，
  整个完整性自检等于废掉。**修法**：豁免判据收敛成一个精确函数，只认 `<root>/whitelist.json`。
- **已知项 ID 只精确到秒 —— 删一条会连带删掉同一秒内加入的全部条目。**
  原实现 `"wl-" + time.strftime("%Y%m%d-%H%M%S")`，同一秒内新增的多条会拿到**同一个 id**，
  而 `remove()` 按 id 过滤。实测（2/2）：连发 5 条 → 5 条共用 1 个 id；删其中一条 →
  **5 条全没**。用户以为只删了一条误报，实际清掉了同秒内建立的**全部**豁免。
  **修法**：id 加随机后缀；`remove()` 改为**只删第一个匹配项**，并对磁盘上已存在的
  重复 id 做一次迁移，让历史数据也恢复自洽。
- **有限但越界的观测时长：返回消息与实际生效值不符（F-003 的同类回归）。**
  上一次只修了 NaN / 无穷，**有限但越界**的值仍会走进同一个坑：消息用未钳制的原值，
  而实际生效值被钳到 `[5, 7200]`。实测 `duration=-1` → 消息「已改为 0.0 秒」而实际 5.0；
  `duration=1e308` → 消息里印出 300 多位的天文数字，实际 7200。
  **修法**：统一用实际生效值拼消息，并在原值被钳制时明确附一句「已按边界值执行」。

### 测试脚本腐化（本轮顺手修好，否则测的是"测试坏了"而不是产品）

- **`tools/_common.py` 的 `session_token()` 一直取到空串。** 上一轮把会话令牌
  从首页 HTML 里移除（改走 `Set-Cookie`，这是对的），但测试工具仍在按老办法
  从 HTML 正则取令牌 —— 于是 `e2e_whitelist` / `e2e_integrity` 全线报
  「访问令牌缺失或不正确」，**看起来像功能坏了，实际是测试没跟上**。
  实测对照：修 `_common` 前后，这两个脚本的失败项数完全相同（5 / 6 项）。
  已改为优先读 `Set-Cookie`，回退读运行时令牌文件。
- **`tools/e2e_integrity.py` 场景之间没有隔离。** 场景 1 故意删掉 `whitelist.json`，
  而"基线/受保护文件丢失"会被**正确地**判成 `baseline_lost`（上一轮 F-002 的修复：
  绝不静默重建）—— 但脚本没有重建基线这一步，于是场景 2/3/4 全在 `baseline_lost`
  状态里跑，断言必然失败。已加「场景隔离：重建基线后再继续」。
- **两个 e2e 脚本没有跟上「必须指明对象」这条校验**（上一轮加的），已补 `pid`；
  `e2e_integrity` 场景 2 的匹配值原先取自 `evidence` 文本（含「命令行：」这类前缀标签，
  不在真实命令行里），已改为取自进程自身的 `cmdline_str`。

### 测试

- `tools/回归自检.py`：**359 → 368 项通过**，新增 **F-024 组 9 条**，专门盯住本轮四条修复。
  这 9 条在**未修复版本上全部失败**（唯一 ID 1/5、删一条清空 5 条、豁免判据不存在…），
  修复后全通过 —— 即"能在修复前失败"，不是为通过而写的测试。
- `tools/e2e_whitelist.py`：**7/12 → 12/12**。
- `tools/e2e_integrity.py`：**4/10 → 11/11**。
- 另有一轮独立复攻（R3，11 项变体）全部通过：命中唯一对象时正常接受、
  命令行改变后豁免不扩大、指定对象不一致被拒、32 线程并发写入 ID 全唯一、
  投放 `app/whitelist.json` 仍被拦下（不被洗进基线）。

### 一处刻意的"不修"（如实说明）

- **HTTP 读操作无超时、连接数无上限。** 实测 2000 条挂住连接 → 2008 线程、
  RSS 136 MB，**但服务始终以 0.0s 正常响应，关闭连接后线程回落至 8（无泄漏）** ——
  未打穿"单次请求不得弄死服务"这条底线，属性能退化而非不可用。
  不修的理由：① 服务只监听 `127.0.0.1`，触发前提是"本机已能发起 TCP 连接"，
  而达到这个前提的攻击者本来就能直接 `taskkill` 结束监视器（README 第九节已承认
  这是用户态工具的固有上限），加超时并不能改变其能力；② 加读超时会误伤
  "慢机器上分块发送的大请求"，加并发闸可能在用户快速点按界面时误伤正常请求 ——
  **需要先采集真实并发数据再定阈值，不该拍一个数**。

### 一个必须说清的边界（本轮修复引入的行为收紧）

- **用户不能再"先加豁免、等告警出现"了。** 零命中一律拒绝之后，必须等告警真的出现
  才能处理它。这是刻意的收紧：忽略一个此刻并不存在的告警没有意义，而它会在将来命中时
  静默放行。若界面传的 `pid` 在快照变化后已失效（进程退出、PID 复用），会返回 400
  并提示重新选择，而不是静默写入。

---

## [v2026.10.08.3](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.10.08.3) — 2026-10-08

**命令行规则的两类误报 ——「取数」不等于「执行」，「清理子进程」不等于「杀软」**

### 修复

- **P010「命令行内存加载 / 下载执行」把「取数」当成了「执行」。**
  原正则把 `invoke-expression` / `iex` / `downloadstring` / `frombase64string`
  与 `invoke-restmethod` / `invoke-webrequest`（含缩写 `irm` / `iwr`）归进了同一分支，
  但两者**语义完全相反**：前者是取回内容后**直接执行**（内存加载的本体），
  后者是取回内容**当数据用** —— PowerShell 里最标准的 HTTP 客户端，绝不执行取回的字节。
  实测 5 条 `critical(82)` 全部来自一个 AI 编程辅助工具用 `pwsh` 调 `api.github.com`
  **拉取仓库文件清单**；命令行里同时出现了下载 URL 与 `[System.Text.UTF8Encoding]`
  这类**编解码类型名**，于是一网打尽（`encoding` 里的 `enc` 还额外触发了 P010B）。
  **修法**：取数型 cmdlet 一律不进 P010；`.NET` 解码类型名要求**后跟 `(`** ——
  只有真的是在**被调用**才算证据。
- **P014「命令行终止安全软件进程/服务」的 `/pid` 分支没有任何前提。**
  原正则的 `/pid\s+\d+` 分支**不要求指认目标**，于是
  `taskkill /pid 1234 /f /t` —— 任何程序收尾时清理自己拉起的子进程 ——
  被判成 `critical(92)`。实测 3 条命中分别来自一个 AI 编程辅助工具与另一个工具，
  **目标全是自己的子进程**。
  **修法**：按 PID 杀进程**本身没有任何恶意语义**，唯一有意义的场景是
  "能指认出目标是安全软件"。删除 `/pid` 分支 —— 银狐的真实手法是按**映像名**
  批量查杀（`/im 360tray.exe` 等），这类写法仍被完整覆盖。

### 一个排查误区（值得单独记下）

**历史告警 ≠ 当前进程。** `alerts` 里的条目是从 `security.log` **回放**出来的，
那些进程**早已退出**；拿当前进程快照去复算这些规则，结果必然是"0 命中"，
看起来像规则没问题。正确做法是**从 `evidence` 里抠出原始命令行原文**再喂回规则引擎。
本轮靠 `tools/verify_history.py` 把误报从 **6/9 清到 9/9**。

### 测试

- 回归自检 **340 → 358 项通过**（新增 F-023 共 18 条）。
- F-023 是**双向**断言：A 组（误报必须消失）+ B 组（真检出必须仍在）。
  只测 A 组的话，"把规则整条删掉"也能通过 —— 那是把误报换成了漏报。
  用例通过 **AST 从 `rules.py` 提取真正则**，避免"改了源码忘了同步测试"的静默失效。
- 实机：告警 `14 → 0`，`critical/high` `0/0`，界面 `undefined`/`NaN` `0/0`。

### 说明

- 规则总数仍为 **61 条**，本版只调整匹配口径，**未降低任何真实恶意行为的检出等级**
  （B 组用例即为证据）。

---

## [v2026.10.08.2](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.10.08.2) — 2026-10-08

**完整性假告警 与 历史条目「已恢复」标注**

### 修复

- **基线键名格式迁移产生的假 critical 告警。**
  `integrity.load_baseline()` 有一处「退到旧文件名」的兼容回退。
  那个旧文件是更早的代码写的 —— `app/` 之外的文件那时记**裸名字**
  （`python_path.txt`），现在是 `<root>/python_path.txt`
  （避免与 `app/` 下同名文件互相覆盖）。拿**新格式清单**去比**旧格式基线**，
  结果是每一个受保护文件都"既新增又缺失"，于是报出 critical「程序文件已被改动」，
  **而程序文件其实完好**。现在回退候选必须**先过键名格式校验**，
  不兼容就不采用（宁可当成"没有基线"走哨兵判断，也不报假的"全部被改动"）。
- **历史条目冒充当前问题。**
  历史安全事件被还原进时间线时保留原始等级，而「发现的问题」徽章把它算作
  "当前的问题"—— 一条早已不成立的记录会长期挂在时间线上，
  与顶栏「目前没问题」、KPI「0 严重」自相矛盾。
  现在：历史条目 + 来源为 `integrity` + **当前**完整性为 `ok` 时标为
  `resolved`（已恢复），降级显示并**不计入**徽章。

### 设计约束（改的时候不要破）

- **只在"当前状态确实已恢复"时才降级。** 当前完整性为 `changed` 时**不**标
  `resolved` —— 不掩盖仍然存在的问题。
- **历史记录不删除**，只标「已恢复」并降级显示，保持取证链完整
  （与「不要用重启来清告警」这条约定一致）。

### 测试

- 回归自检 **323 → 340 项**（新增 F-022 共 17 条：源码层 + 行为层）。

---

## [v2026.10.08.1](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.10.08.1) — 2026-10-08

**评分链路致命缺陷 与 白加黑 X003 大规模误报**

### 修复

- **一条畸形 finding 让整张进程表失明。**
  `server._store_mod_scan()` 用白名单式挑字段重建 finding 副本时**漏了 `weight`**，
  残缺的 finding 交给 `rules.score_findings()` 后抛 `KeyError`，
  异常从 `_score_all()` 的 for 循环**逃逸** —— **其后所有进程不再被评分**。
  实测 276 个进程里 **156 个没有 score/level**，界面大量 `undefined`、标签页计数恒为 0。
  修法：整条 `dict(f)` 复制（根因）+ `score_findings` 对 weight 做 `.get` + float 兜底
  + `_score_all` 逐进程 try 隔离 + 前端与报告模板全部 `.get` 兜底。
- **X003 白加黑把「尚未校验」当成「可疑」。**
  `deep_scan_process` 原有一个「重试 4 次仍未验出就定罪」的分支。
  而实测 `verify_signatures` 约 **297 ms/文件**、首轮队列积压 **647 个**
  （≈3 分钟才能排空），调用方却只等约 **4 秒** → 计时器必然先到期 → 强行定罪。
  被定罪的 48 个 DLL **逐个复验全部「签名有效」**（Microsoft / Intel / Tencent / NetEase 签发）。
  修法：删掉定罪分支（**未校验永不定罪**）+ 登记 `_deep_pending`，
  由签名结果到达后**驱动复查** + X003 普通「同目录未签名 DLL」**high(82) → medium(45)**
  （命中 `SIDELOAD_DLL_HINTS` 仍 critical 92）+ 排除监视器自身 PID。

### 新增

- `app/watch.py` —— 受监控的文件 / 目录（用户指定的任意路径）。
  与 `integrity.py` **刻意不合并**：integrity 管程序自己的文件（基线跟版本走），
  watch 管用户关心的任意路径（基线跟配置走）。
- `app/auditlog.py` —— 安全事件留痕（追加式本地日志）。
  告警时间线原本只存在内存里、重启就清空；有了日志，重启后可读回，
  低频重要事件有持久记录，用户可直接转发。

### 变更

- 扫描提速（单轮 3.4 秒 → 0.1 秒）、界面轮询 2 秒 → 1 秒、
  网络观测时长上限放宽到 30 分钟、首次启动先出进程列表。

### 测试

- 回归自检 **290 → 323 项**（新增 F-020 评分链路健壮性 11 条、F-021 白加黑 X003 13 条）。
- 实机：`critical 4 → 0`，告警 `57 → 1`。

### 教训

> **「尚未完成 X」是系统状态，不是被检对象的属性。**
> 用计时器去猜"X 做完了没有"，猜错就是把整台机器的正规软件全判成木马。
> 这一轮里出现三处同源缺陷（评分链路 weight 缺失、X003 计时竞态、self_pid 自报），
> 说明这是一个**系统性模式**。

---

## [v2026.10.06.0](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.10.06.0) — 2026-10-06

**第七轮：红蓝对抗审计（20 条发现，逐条处置）**

### 修复 · 两条必修

- **F-001 一条 `rule_only` 已知项把任意规则对全部对象关闭。**
  实测：替身进程仍在运行，但对应规则消失、等级从 `critical 100` 掉到 `medium 42`、
  完整性仍显示 ok、**零告警**。
  三层收口：服务端拒绝 `rule_only` 与空值 → **要求指明对象并断言"这条条目只命中一个对象"**
  → 数据层对历史条目 fail-closed 并显示「已停用」。
- **F-002 删掉基线 + 一次日常「加入已知项」→ 基线被静默重建。**
  抽出 `integrity.sentinel_belongs_here()` 作为**唯一口径**，刷新前先判归属。

### 修复 · 一条先决

- **F-013 三处 extras 各写一份，后两处漏了 `python_path.txt` 与 `whitelist.json`。**
  实测：程序文件完全正常时 `--verify-only` 也报「程序文件已被改动」并 exit 2，
  而重建基线用的又是弱清单 —— 怎么点都消不掉。收敛到 `integrity.default_extras()` 唯一来源。
  **不先修这条，任何"启动自检门"都会把用户锁死。**

### 修复 · 其余

- **F-005** GET 加来源校验（Origin 同源 + Host 回环），但**不加令牌**
  （界面轮询与启动器探测都是裸 GET，加了直接停摆）；顺带修 IPv6 Host 切分。
- **F-014** 启动器 `.bat` 与 `runtime\pythonw.exe` 纳入完整性覆盖。
- **F-015** 基线按安装分文件，消除多副本互相顶掉。
- **F-016** 哨兵身份判定只看 `app_dir`；`count` 字段真正用于交叉校验。
- **F-006** 签名校验失败不再固化成缓存，改为可恢复的失败计数。
- **F-007** 命令行慢读拉黑加 600 秒 TTL，并暴露 `cmdline_denied` 计数。
- **F-008** 系统痕迹采集改分节输出，**缺哪节标哪节**；
  报告里显式写「本次有 N 类**未取到**，不等于没有异常」。
- **F-010** 「移除已知项」按钮改事件委托（原先监听器随节点替换被丢弃，按钮永久无效）。
- **F-017** 白名单原子写 + 加锁 + 损坏时**拒绝写入**（否则一次 add/remove 就把空表写回，
  已知项全部永久丢失）。
- **F-003 / F-009 / F-011 / F-012 / F-018 / F-019** 小修（非有限时长明确回 400、
  前端 `localStorage` 包 try、estats 退避重试、hosts 按 BOM 判编码、
  守卫哈希加 8MB 上限、`version.compare` 只认 ASCII 数字）。

### 未做（如实说明）

- **F-020 告警单条忽略** —— 属新增能力，且需设计"忽略只影响这一条历史记录、
  不得影响对同一对象的未来检测"。它是审计者反面清单第 5 条
  （「不要用重启来清告警」）的配套，优先级不低，留待后续。
- **启动器 v4**（启动自检门 + 解释器哈希钉）—— 需要单独一轮验证。

### 测试

- 回归自检 **192 → 290 项**。
- 红队 PoC 复测：F-001 由"打穿"变为 400 拒绝；F-002 变为 `baseline_lost` +
  critical 告警 + 接口回 `blocked`；F-005 由 5×200 变为 5×403；F-013 由 exit 2 变为 exit 0。

---

## [v2026.10.05.3](https://github.com/wwwwwwwwwwwwwwy/silverfox-process-sentinel/releases/tag/v2026.10.05.3) — 2026-10-05

**加版本号 + 本机副本管理（解决"我跑的到底是哪一版"）**

### 新增

- `app/version.py` —— 版本标识。**界面左上角标题下常显**，安全状态页与导出的报告里也带。
  在此之前这套工具**没有任何版本号**，本机同时存在多份副本时"谁新谁旧只能靠文件时间猜"，
  用户以为跑着最新版、实际是旧副本，然后以为功能坏了。
- `本机副本管理.py` + `检查本机副本.bat` —— 列出本机所有副本、比较版本与内容指纹、
  按确认把旧的完全覆盖成新的。四条安全约定：默认只检测 / 改前先备份并列出受影响路径 /
  清理一律**移入暂存**而不是永久删除 / 绝不碰数据目录里的白名单与基线。
- ⛔ 硬闸门：**脱敏副本与完整副本绝不能互相覆盖**（前者会让工具认不出本机真实任务名，
  后者会把真实用户名与路径推到公开仓库）。

### 修复

- 修掉「检测报告导不出来」—— 网络章节访问了精简流里没有的字段。

### 测试

- 回归自检 **173 → 192 项**。

---

## 更早的版本（未打标签）

以下变更发生在引入版本号之前，按 README「三、检测能力」的顺序列出：

- **初始版本** —— 桌面级进程行为监控工具：进程伪装、PPID 欺骗、签名伪造、
  计划任务持久化等规则。
- **安全审查修复** —— 2 个中危 + 4 个低危。
- **启动器改为纯 ASCII** —— 中文 Windows 的 `cmd.exe` 按 GBK 读 `.bat`，
  非 ASCII 注释会被拆成残片当命令执行。
- **网络心跳规律性检测** —— 直接读 Windows 每连接 TCP 字节计数器
  （`GetPerTcpConnectionEStats`，不抓包、不解密、不联网），从时间序列上判断
  "哪条外联在像机器一样打拍子"。
- **修掉"把自己的签名校验进程报成高危"** —— 校验用 `powershell -EncodedCommand`，
  正好命中"内存加载/下载执行"规则；同时把 `-EncodedCommand` 拆成独立的 P010B，
  权重降到中等（该手法在 SCCM / Intune / 各类安装程序中同样常见）。
- **驼峰品牌名不再被判「随机命名目录」** —— 修掉 4 条严重误报
  （`MySQL` / `WXWork` / `MasterPDF` 这类）。
- **修掉四条真实误报 + 一处段级匹配缺陷**（第三方在测试机实测）。
- **报告顶部与下方表格同源** —— 修掉"上面写 0 高危、下面却列一堆高危"。
- **界面文案双语切换** —— 专业用语 / 大白话，默认大白话。
- **处置建议带进告警时间线** —— 关键提示不能只藏在详情里。

---

## 所有版本共有的能力边界

这些是**用户态工具的结构性限制**，不是缺陷，也不会在后续版本里消失 ——
选型前请务必知悉：

- **纯内存执行、内核级隐藏（直接系统调用 / 驱动）、rootkit、短命进程**无法覆盖，
  **不能替代专业 EDR 与杀毒软件**。
- **同权限攻击者可以结束它、改它、读它的会话令牌** —— 用户态工具的固有上限。
  真正阻止需要内核驱动 + PPL（EV 签名 + 微软审核），纯 Python 结构上做不到。
- **非管理员**运行时，长连接型心跳可能漏检（拿不到 TCP 每连接字节计数）。
- **同机同时跑两份副本**时，两个实例会互相把对方的签名校验子进程报成"高危"。
  测试时请用独立数据目录 + 独立端口，并**串行**跑。
- 「名字随机性」启发式有实测局限，同类启发式都要用真实样本回归。
- 本工具**只读本机**、**零外联**，HTTP 服务仅监听 `127.0.0.1`；
  不采集、不上传任何数据。
