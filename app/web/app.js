/* ============================================================
   银狐进程监视器 · 前端逻辑（零依赖）
   ============================================================ */
'use strict';

const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));

/* 每个页签对应的大标题 / 副标题（Apple 大标题式导航） */
const PAGE_META = {
  proc: ['进程监控', '实时查看本机进程、签名与外联'],
  net: ['网络监控', '识别周期性心跳与可疑外联'],
  art: ['系统痕迹', '计划任务、服务、驱动、hosts 与注册表'],
  alert: ['告警时间线', '按时间回看所有发现'],
  rules: ['规则与 IOC', '检测规则、特征库与安全状态'],
  ransom: ['勒索解密', '丢进被加密的文件或勒索信，识别家族并找官方解密工具'],
};
function setPageMeta(tab) {
  const m = PAGE_META[tab];
  if (!m) return;
  const t = $('#pageTitle');
  const s = $('#pageSub');
  if (t) t.textContent = m[0];
  if (s) s.textContent = m[1];
}

/* 表头排序方向指示（系统状态可见）：给当前排序列写 aria-sort，CSS 显示 ↑ / ↓ */
function markSortHeaders(tableSel, key, dir) {
  const attr = tableSel === '#netTable' ? 'nsort' : 'sort';
  document.querySelectorAll(tableSel + ' thead th').forEach((th) => {
    const k = th.dataset[attr];
    if (!k) return;
    th.setAttribute('aria-sort', k === key ? (dir < 0 ? 'descending' : 'ascending') : 'none');
  });
}

/* ============================================================
   界面文案：专业用语版 / 大白话版
   ------------------------------------------------------------
   为什么做两套：这套工具的检测规则是按公开技术报告写的，术语密度很高
   （制品、外联、规律性、变异系数、IOC、PPID 欺骗…）。懂行的人看术语更快更准；
   不懂的人看术语只会一脸问号 —— 一个安全工具如果让人看不懂，就等于没有。
   所以做成开关，**默认给大白话**：第一次打开的人不该先学会行话才能用。

   约定：
     · 术语本身在"专业版"里保持原样，不要为了通俗而改动检测结论的表述；
     · 大白话版只换说法、不换含义，也不弱化风险等级（"严重"仍然是"严重"）；
     · 涉及具体判断依据的地方（证据、规则号）两版一致 —— 那是可核验的事实。
   ============================================================ */
const LANGS = {
  pro: {
    lang_name: '专业用语',
    lang_switch: '切换为专业用语版',
    app_name: '车干的检测工具',
    btn_scan: '立即重扫', btn_export: '导出报告',
    pill_init: '初始化', pill_admin_ok: '管理员权限',
    pill_admin_no: '普通权限运行中', pill_admin_check: '权限检测中',
    uptime: '运行',
    st_changed: '⚠ 程序文件已被改动', st_first: '首次扫描中…',
    st_scanning: '扫描中…', st_ok: '监控中 · 未见异常',
    st_crit_n: '发现 {n} 个严重进程', st_high_n: '{n} 个高危进程待核查',
    admin_ok_tip: '已获得完整检测能力',
    admin_no_tip: '普通权限即可监控进程、签名与联网；Defender 排除项等少数系统设置需管理员权限才可读取，不影响主要检测',

    tab_proc: '进程监控', tab_net: '网络监控', tab_art: '系统痕迹',
    tab_alert: '告警时间线', tab_rules: '规则与 IOC', tab_ransom: '勒索解密',

    ph_proc: '搜索进程名 / 路径 / PID / 命令行…',
    seg_all: '全部', seg_risky: '仅异常',
    chk_conn: '仅看有外联',
    th_risk: '风险', th_proc: '进程', th_path: '路径',
    th_sig: '数字签名', th_net: '外联', th_hit: '命中规则',
    no_match: '没有符合条件的进程',

    net_dur: '观测时长', net_restart: '重新检测', net_stop: '停止',
    net_focus: '重点关注', net_regular: '仅高规律', net_risky: '仅可疑',
    ph_net: '搜索进程 / 远端 IP / 端口…', chk_bytes: '仅看有数据传输',
    th_reg: '规律性', th_remote: '远端地址', th_bytes: '流量 / 事件',
    th_verdict: '判定依据',
    net_empty: '本时段未发现规律性异常的网络外联',

    art_empty_title: '未发现异常系统痕迹',
    art_empty_body: '已检查：计划任务、系统服务、内核驱动、hosts 文件、'
                  + 'Defender 排除项、注册表启动项、常驻目录文件。',
    art_kind_all: '全部', art_kind_task: '计划任务', art_kind_service: '系统服务',
    art_kind_driver: '内核驱动', art_kind_hosts: 'hosts',
    art_kind_registry: '注册表', art_kind_file: '文件',
    art_hint: '<b>「系统痕迹」是什么</b>木马除了"正在运行的进程"之外，还会在系统里留下'
            + '<b>需要长期存在</b>的东西 —— 计划任务、系统服务、内核驱动、hosts 文件改动、'
            + '注册表启动项与 Defender 排除项、以及磁盘上落地的伪装文件。'
            + '<b>进程被杀掉之后它们依然存在</b>，所以必须单独查、单独清。',

    alert_empty_title: '暂无告警',
    alert_empty_body: '监控期间新出现的高风险进程与系统痕迹异常会实时记录在此。',

    sec_status: '安全状态', sec_rules: '检测规则库', sec_ioc: 'IOC 指标库',

    d_rules: '命中规则', d_actions: '处置操作', d_basic: '基本信息',
    d_cmd: '命令行', d_chain: '进程链', d_sig: '数字签名',
    d_file: '文件信息', d_net: '网络连接', d_mods: '加载模块',
    d_loading: '加载中…', d_reading: '正在读取进程详情…', d_readfail: '读取失败',
    d_path_unreadable: '（路径不可读）',
    d_more_mods: '… 另有 {n} 个模块', d_no_mods: '未读取到模块信息',
    d_cmd_denied: '（受保护进程，系统拒绝读取命令行 —— 属正常现象）',
    d_cmd_unreadable: '（不可读，可能受权限限制）',
    d_cmd_pending: '（本轮尚未采集，下一轮自动补上）',
    d_sec_rules_n: '命中规则（{n}）', d_sec_net_n: '网络连接（{n}）',
    d_sec_mods_n: '加载模块（{n}）',
    ioc_domains: 'C2 / 传播域名', ioc_ips: 'C2 IP 地址',
    ioc_ports: '银狐常用非标端口', ioc_filenames: '恶意文件名',
    ioc_tasks: '恶意计划任务名', ioc_signers: '被滥用 / 伪造签名主体',
    ioc_drivers: '易受攻击驱动（BYOVD）', ioc_hosts: '被劫持的安全厂商域名',
    ioc_reg: '银狐专用注册表键', ioc_sources: '情报来源',
    rules_hint: '',
    sec_int_sub: '已校验 <code>{n}</code> 个文件<br>基线建立于 {t}',
    sec_int_self: '本进程 PID <code>{pid}</code> · 自身辅助子进程 <code>{n}</code> 个<br>'
                + '<span style="color:var(--dim)">签名校验需要调用 PowerShell，'
                + '这些子进程的命令行天然带"Base64 执行 / 绕过策略"特征。'
                + '它们按 <b>PID + 创建时间</b>精确排除，且随本进程退出被内核连带回收 —— '
                + '不会出现在告警里，也不会留下孤儿。</span>',
    sec_int_note: '说明：同权限的攻击者可以同时改代码与基线，本自检无法发现那种情况。'
                + '它的作用是发现意外损坏，以及顺手改一把的普通恶意程序。',
    sec_int_btn: '确认是我改的，重建基线',
    sec_expose_ok: '仅本机可访问',
    sec_expose_sub: '监听地址 <code>{a}</code><br>{b}',
    sec_expose_loop: '只绑定回环地址，局域网与公网均无法连接',
    sec_expose_bad: '⚠ 非回环绑定',
    sec_flow_ok: '零外联 · 数据不出本机',
    sec_flow_sub: '{eg}<br>采集到的进程、路径、哈希全部留在本机内存与报告中，'
                + '不上传任何服务器。',
    sec_write_on: '已启用', sec_write_off: '未启用',
    sec_write_note: '目的：防止任意网页通过跨站请求伪造调用本工具的结束进程 / 关停接口。',
    sec_source_big: '{n} 条规则 · IOC {v} · 程序版本 {ver}',
    sec_source_sub: '依据以下公开报告编制：',
    sec_accept_title: '重建完整性基线',
    sec_accept_body: '<div class="danger-note">⚠️ 只有在确认这些改动是你自己做的'
                   + '（例如更新了 IOC 文件）时才这样做。<br>'
                   + '若你不清楚为什么文件变了，说明程序可能已被篡改 —— '
                   + '此时应该重新获取一份干净的副本，而不是接受当前状态。</div>'
                   + '<p>将把当前文件状态记录为新的基线。</p>',
    sec_accept_ok: '确认重建',
    act_open: '打开文件位置', act_copy: '复制路径',
    act_kill: '结束进程', act_known: '标记为已知项',
    known_hint: '仅忽略"本条规则 + 本对象"的这条告警，不影响其他检测',
    no_rule_hit: '未命中任何检测规则',
    no_conn: '无网络连接',

    lv_critical: '严重', lv_high: '高危', lv_medium: '中危',
    lv_low: '低危', lv_clean: '正常',

    kpi_total: '进程总数', kpi_risk_share: '异常占比', kpi_crit: '严重风险进程', kpi_high: '高危进程',
    kpi_med: '中危 / 可疑', kpi_art: '系统痕迹异常', kpi_conn: '网络连接',
    kpi_reg: '高规律性外联',
    kpi_total_sub: '扫描耗时 {ms} ms · 第 {n} 轮',
    kpi_crit_sub: '疑似银狐本体或注入载体', kpi_high_sub: '需人工核查',
    kpi_med_sub: '未签名外联、随机命名等',
    kpi_art_sub: '任务 {t} · 服务 {s} · 驱动 {d}',
    kpi_conn_sub_pending: '签名待校验 {n}', kpi_conn_sub_ready: '签名库已就绪',
    kpi_reg_sub_bad: '其中 {n} 个已判可疑', kpi_reg_sub_ok: '规律性 ≥70 共 {n} 个',

    sec_integrity: '程序文件完整性', sec_expose: '网络暴露面',
    sec_flow: '数据流向', sec_write: '写操作防护（POST 四层校验）',
    sec_source: '检测能力来源',
    wl_title: '已知项（不再告警的条目）',
    wl_none: '暂无。在告警详情里点「标记为已知项」即可添加。',
    wl_note: '每条已知项都绑定<b>被执行文件的哈希</b>：文件一旦被改动，忽略立即失效、告警自动回来。因此它不会成为攻击者的"免死金牌"。',
    wl_legacy: '有 {n} 条旧格式已知项已停用 —— 旧格式是「按规则号全量豁免」，'
             + '一条就能把整条规则对所有对象关掉，属于后门，已不再生效。请按新格式重建需要的那几条。',
    wl_invalid: '有 {n} 条已知项未通过数据层校验，已停用 —— 常见原因是直接改 whitelist.json 写入了宽匹配（只按进程名/常见词豁免），或旧条目缺少对象指纹。',
    wl_suspended: '程序文件完整性异常，已知项已整体暂停生效（fail-closed）。请先在“安全状态”里处理完整性告警，再回来使用已知项。',
    wl_remove_title: '移除已知项',
    wl_remove_body: '移除后，该条告警会重新出现。确定吗？',
    wl_remove_ok: '移除',

    /* ---- 受监控文件 / 目录（2026-10-07 新增）---- */
    watch_h: '受监控的文件 / 目录',
    watch_sub: '把「文件被改动就告警」从"只管本程序"扩展到"你指定的任意路径"',
    watch_none: '尚未添加监控目标。填入任意文件或目录路径，被修改 / 新增 / 删除都会进入告警时间线。',
    watch_ph: '例如 D:\\重要资料   或   C:\\Windows\\System32\\drivers\\etc\\hosts',
    watch_add: '添加监控',
    watch_recursive: '含子目录',
    watch_rebuild: '确认，重建监控基线',
    watch_recheck: '立即全量复核',
    watch_remove: '移除',
    watch_col_path: '监控目标', watch_col_files: '文件数',
    watch_col_diff: '变化', watch_col_act: '操作',
    watch_diff: '改 {c} · 增 {a} · 删 {r}',
    watch_st_missing: '路径不存在', watch_st_reparse: '联接 / 符号链接，已跳过',
    watch_st_nobase: '尚未建立基线', watch_st_disabled: '已停用',
    watch_files: '{n} 个文件',
    watch_over_big: '其中 {n} 个超过 64 MB，未参与哈希比对',
    watch_over_trunc: '超出单目标上限，已跳过 {n} 个文件',
    watch_note: '它只报「变了」，不报「改成了什么」，也不阻断改动。默认每 60 秒比对一次，'
              + '「改完又改回来」在两次比对之间不会被发现。'
              + '若这次变化是你自己造成的，点「重建监控基线」即可消除；否则先导出报告留证。',
    sec_log: '安全事件日志',
    sec_log_note: '完整性异常、受监控文件变化、基线重建都会追加写入本地日志；'
                + '重启后这些记录会被读回告警时间线，避免"重启把取证链剪断"。'
                + '日志位于数据目录，**同权限攻击者可以删改它** —— 它的价值是防遗忘、便于转述，'
                + '不是抗篡改审计存储。',
    alert_from_log: '（重启前的记录）',
    alert_resolved: '已恢复',

    sig_checking: '校验中', sig_ok: '签名有效', sig_forged: '签名伪造',
    sig_untrusted: '根证书不受信任', sig_noimage: '无镜像文件',
    sig_noimage_tip: 'Windows 受保护系统进程（如 Secure System / VBS / HVCI），本身没有对应的可执行文件，属正常',
    sig_packaged: 'MSIX 包签名',
    sig_packaged_tip: '由应用包整体签名保护，不单独签名',
    sig_unsigned: '未签名', sig_failed: '校验失败',
    conn_lost: '连接中断', count_items: '{a} / {b} 项',
    render_err: '界面渲染出错（按 F12 看控制台）',
    path_unreadable: '（系统受保护进程 · 无镜像路径）',
    name_unreadable: '（系统受保护进程）',
    chain_parent: '↑ 父进程',
    kv_pid: 'PID / PPID', kv_parent: '父进程', kv_user: '运行账户',
    kv_start: '启动时间', kv_cpu: 'CPU / 内存', kv_threads: '线程数 / 状态',
    kv_sigresult: '校验结果', kv_signer: '签名主体', kv_cn: '证书主体全名',
    kv_notafter: '证书有效期至', kv_size: '文件大小', kv_mtime: '修改时间',
    kv_magic: '文件头', kv_hash: '哈希',

    net_disabled: '本次启动未启用网络检测（使用了 --no-net 参数）。',
    net_disabled_short: '网络检测未启用',
    net_phase_live: '采集中', net_phase_done: '本轮已完成',
    net_meta: '已观测 {e} / {d}（{p}%） · 活动连接 {c} 条 · 流量条目 {f} 个 · '
            + '可评估规律性 {v} 个',
    net_meta_high: '规律性 ≥85 的 {n} 个', net_meta_susp: '可疑 {n} 个',
    net_meta_sample: '采样 {s} 秒/次（{ms} ms）',
    net_meta_estats_ok: '字节统计 可用', net_meta_estats_no: '字节统计 不可用',
    net_no_match: '当前筛选条件下没有匹配项 —— 试试切到「全部」。',
    net_no_traffic: '观测期间未捕获到任何外联流量。',
    tag_ioc: '命中 IOC', tag_sf_port: '银狐端口',
    tag_unsigned: '进程未签名', tag_reslim: '精度受限',
    reg_none: '不可评估', reg_noeval: '样本不足',
    sub_period: '周期 {v}', sub_jitter: '抖动 {v}%',
    conn_stat: '连接 {a} 条 · 建立事件 {b} · 数据事件 {c}',
    dur_hint: '最长可识别约 {p} 秒周期的心跳（需 ≥3 个完整间隔）',
    note_method: '<b>判定方法</b>：<b>规律性</b>由事件间隔的变异系数换算（0–100，'
               + '越大越像机器在打拍子）；<b>风险</b>由规则判定。软件更新检查、'
               + '遥测上报同样具有周期性，因此规律性高<b>不等于</b>恶意 —— '
               + '只有与可疑进程或可疑目标共振时才会升级为告警。',
    note_streams: '<b>两条证据流</b>：① 连接建立间隔 —— 覆盖"连上→发数据→断开→再连"'
                + '型心跳；② 数据突发间隔 —— 覆盖<b>长连接上的心跳</b>'
                + '（靠 TCP 每连接字节计数器识别，不抓包、不解密）。',
    note_estats_off: '<span class="warn">⚠ 字节统计不可用</span>：{why}。'
                   + '本次仅依据连接建立事件判定，<b>长连接型心跳可能漏检</b>；'
                   + '建议以管理员身份运行。',
    note_history: '<b>上一轮</b>：{t} 起观测 {d}，流量条目 {f} 个，规律性 ≥70 的 {r} 个，'
                + '严重 {c} / 高危 {h}。',
    note_bounds: '<b>观测边界</b>：采样周期 {s} 秒 —— 短于该周期的行为会混叠；'
               + '只读本机连接表与 TCP 统计计数器，<b>不发起任何网络请求</b>'
               + '（无 DNS 解析）；UDP 无远端信息，不参与规律性判定。',
  },
  plain: {
    lang_name: '大白话',
    lang_switch: '切换为大白话版',
    app_name: '车干的检测工具',
    btn_scan: '重新检查', btn_export: '导出报告',
    pill_init: '正在启动', pill_admin_ok: '权限完整',
    pill_admin_no: '普通权限运行中', pill_admin_check: '正在检查权限',
    uptime: '已运行',
    st_changed: '⚠ 程序文件被改过', st_first: '第一次检查中…',
    st_scanning: '正在检查…', st_ok: '正在盯着 · 目前没问题',
    st_crit_n: '发现 {n} 个严重问题', st_high_n: '{n} 个可疑问题待确认',
    admin_ok_tip: '权限完整，能查的都查得到',
    admin_no_tip: '不用管理员也能正常监控；只有杀毒软件白名单这类系统设置看不到，不影响主要检测',

    tab_proc: '运行中的程序', tab_net: '联网行为', tab_art: '系统里留下的东西',
    tab_alert: '发现的问题', tab_rules: '检查规则与特征库', tab_ransom: '勒索解密',

    ph_proc: '搜程序名、文件位置、PID…',
    seg_all: '全部', seg_risky: '只看有问题的',
    chk_conn: '只看正在联网的',
    th_risk: '危险程度', th_proc: '程序', th_path: '文件位置',
    th_sig: '官方签名', th_net: '联网', th_hit: '为什么被标记',
    no_match: '没有符合条件的程序',

    net_dur: '检查多久', net_restart: '重新检查', net_stop: '停止',
    net_focus: '重点看这些', net_regular: '只看很规律的', net_risky: '只看可疑的',
    ph_net: '搜程序、对方地址、端口…', chk_bytes: '只看传过数据的',
    th_reg: '规律程度', th_remote: '连到哪里', th_bytes: '数据量 / 次数',
    th_verdict: '判断理由',
    net_empty: '这段时间没发现异常的联网行为',

    art_empty_title: '没发现异常',
    art_empty_body: '这次查了：定时任务、后台服务、系统底层驱动、网址对照表（hosts）、'
                  + '杀毒软件的白名单设置、开机自启项、常见藏身目录里的文件。',
    art_kind_all: '全部', art_kind_task: '定时任务', art_kind_service: '后台服务',
    art_kind_driver: '系统底层驱动', art_kind_hosts: '网址对照表',
    art_kind_registry: '系统设置库', art_kind_file: '文件',
    art_hint: '<b>「系统里留下的东西」是什么</b>木马除了"正在运行的程序"之外，'
            + '还会在系统里留下<b>需要长期存在</b>的东西 —— 定时任务、后台服务、'
            + '系统底层驱动、网址对照表（hosts）的改动、开机自启项、'
            + '杀毒软件的白名单设置，以及藏在磁盘上的伪装文件。'
            + '<b>程序被结束之后它们依然存在</b>，所以必须单独查、单独清。',

    alert_empty_title: '目前没问题',
    alert_empty_body: '盯着这段时间里新出现的可疑程序和系统改动，有问题会实时出现在这里。',

    sec_status: '它自己的安全状况', sec_rules: '检查规则', sec_ioc: '已知木马特征库',

    d_rules: '为什么被标记', d_actions: '可以做什么', d_basic: '基本信息',
    d_cmd: '启动参数', d_chain: '是谁启动的', d_sig: '官方签名',
    d_file: '文件信息', d_net: '联网情况', d_mods: '加载了哪些文件',
    d_loading: '正在加载…', d_reading: '正在读取程序详情…', d_readfail: '读取失败',
    d_path_unreadable: '（读不到文件位置）',
    d_more_mods: '… 还有 {n} 个', d_no_mods: '没读到加载的文件',
    d_cmd_denied: '（系统保护进程，不允许读取启动参数 —— 这是正常的）',
    d_cmd_unreadable: '（读不到，可能是权限不够）',
    d_cmd_pending: '（这次还没读到，下一次会补上）',
    d_sec_rules_n: '为什么被标记（{n}）', d_sec_net_n: '联网情况（{n}）',
    d_sec_mods_n: '加载了哪些文件（{n}）',
    ioc_domains: '木马服务器与下载网址', ioc_ips: '木马服务器 IP',
    ioc_ports: '木马常用端口', ioc_filenames: '已知木马文件名',
    ioc_tasks: '木马用过的定时任务名', ioc_signers: '被冒用或伪造的签名',
    ioc_drivers: '有漏洞、能被利用的驱动', ioc_hosts: '被劫持的安全厂商网址',
    ioc_reg: '木马专用的系统设置项', ioc_sources: '资料从哪来',
    rules_hint: '<b>这一页是技术细节，看不懂可以直接跳过</b> —— '
              + '它列出的是本工具"凭什么下判断"：每一条检查规则、以及已知木马的特征清单。'
              + '放在这里是给你核对用的，平时不需要看。',
    sec_int_sub: '已经核对过 <code>{n}</code> 个文件<br>参照标准建立于 {t}',
    sec_int_self: '本程序 PID <code>{pid}</code> · 自己拉起的辅助进程 <code>{n}</code> 个<br>'
                + '<span style="color:var(--dim)">验签名要临时调用系统自带的脚本工具，'
                + '这些进程的命令行长得"很像坏人"（带编码执行、绕过限制）。'
                + '它们按 <b>PID + 创建时间</b>精确排除，程序一退出就被系统连带回收 —— '
                + '不会出现在提醒里，也不会留下残留。</span>',
    sec_int_note: '说明：跟你同样权限的程序，可以同时改代码和参照标准，'
                + '所以这个自检发现不了那种情况。它的用处是发现意外损坏，'
                + '以及"顺手改一把"的普通恶意程序。',
    sec_int_btn: '确认是我改的，重建参照标准',
    sec_expose_ok: '只有本机能访问',
    sec_expose_sub: '对外地址 <code>{a}</code><br>{b}',
    sec_expose_loop: '只允许本机访问，同一个局域网或公网的其他机器都连不上',
    sec_expose_bad: '⚠ 不限于本机',
    sec_flow_ok: '不联网 · 数据不出这台电脑',
    sec_flow_sub: '{eg}<br>采集到的程序、路径、指纹都只留在本机内存和报告里，'
                + '不会传到任何服务器。',
    sec_write_on: '已开启', sec_write_off: '没开启',
    sec_write_note: '目的：防止随便一个网页偷偷调用本工具，'
                  + '把你的程序结束掉、或者把它自己关掉。',
    sec_source_big: '{n} 条检查规则 · 特征库 {v} · 程序版本 {ver}',
    sec_source_sub: '判断依据来自这些公开报告：',
    sec_accept_title: '重建参照标准',
    sec_accept_body: '<div class="danger-note">⚠️ 只有在确认这些改动是你自己做的'
                   + '（比如你更新了特征库文件）时才这样做。<br>'
                   + '如果你不清楚文件为什么变了，说明程序可能被人改过 —— '
                   + '这时应该重新弄一份干净的，而不是接受当前状态。</div>'
                   + '<p>会把现在的文件状态记成新的参照标准。</p>',
    sec_accept_ok: '确认重建',
    act_open: '打开所在文件夹', act_copy: '复制路径',
    act_kill: '结束这个程序', act_known: '加入白名单（我知道它没问题）',
    known_hint: '只忽略这一条，不影响别的检查',
    no_rule_hit: '没发现任何问题',
    no_conn: '没有联网',

    lv_critical: '严重', lv_high: '可疑', lv_medium: '留意',
    lv_low: '轻微', lv_clean: '正常',

    kpi_total: '程序总数', kpi_risk_share: '有问题的比例', kpi_crit: '严重问题', kpi_high: '可疑问题',
    kpi_med: '需要留意', kpi_art: '系统里留下的异常', kpi_conn: '网络连接',
    kpi_reg: '很规律的联网',
    kpi_total_sub: '每轮约 {ms} 毫秒 · 第 {n} 次',
    kpi_crit_sub: '很可能是木马本体，或它塞进来的东西', kpi_high_sub: '需要你自己确认一下',
    kpi_med_sub: '没签名却在联网、名字是乱敲的等等',
    kpi_art_sub: '定时任务 {t} · 后台服务 {s} · 驱动 {d}',
    kpi_conn_sub_pending: '还有 {n} 个文件没验签名', kpi_conn_sub_ready: '签名都验完了',
    kpi_reg_sub_bad: '其中 {n} 个已经判定可疑', kpi_reg_sub_ok: '规律程度 ≥70 的有 {n} 个',

    sec_integrity: '程序文件有没有被改过', sec_expose: '有没有对外开放',
    sec_flow: '数据会不会外传', sec_write: '防别人乱指挥',
    sec_source: '检查依据从哪来',
    wl_title: '白名单（不再提醒的东西）',
    wl_none: '还没有。在问题详情里点「加入白名单」就能添加。',
    wl_note: '每条白名单都记着那个文件的<b>指纹</b>：文件只要被改过（哪怕一个字节），这条忽略就立刻失效、提醒会自己回来。所以它不会变成坏人的"免死金牌"。',
    wl_legacy: '有 {n} 条旧格式白名单已停用 —— 旧格式是「整条规则一起忽略」，'
             + '一条就能把这条规则对**所有程序**都关掉，等于后门，现在不再生效。需要的话请按新格式重新加。',
    wl_invalid: '有 {n} 条白名单没通过数据检查，已停用 —— 多半是有人直接改了 whitelist.json，写成"按名字/常见词"的大范围豁免；也可能是旧条目不认识。',
    wl_suspended: '程序文件完整性不正常，白名单先整体停用了（宁可多报，不让被改过的配置替坏人关提醒）。请先处理"安全状态"里的完整性告警。',
    wl_remove_title: '移除这条白名单',
    wl_remove_body: '移除后，这条提醒会重新出现。确定吗？',
    wl_remove_ok: '移除',

    /* ---- 我帮你盯着的文件（2026-10-07 新增）---- */
    watch_h: '我帮你盯着的文件和文件夹',
    watch_sub: '以前只管"程序自己有没有被改"，现在你指定的文件、文件夹也能一起盯',
    watch_none: '还没添加。填一个文件或文件夹的路径，它被改了、多了、少了，都会出现在提醒里。',
    watch_ph: '比如 D:\\重要资料   或   C:\\Windows\\System32\\drivers\\etc\\hosts',
    watch_add: '开始盯着它',
    watch_recursive: '里面的子文件夹也一起盯',
    watch_rebuild: '这些改动是我自己弄的，重新记一遍',
    watch_recheck: '现在全部重查一次',
    watch_remove: '不盯了',
    watch_col_path: '盯着什么', watch_col_files: '文件数',
    watch_col_diff: '变化', watch_col_act: '操作',
    watch_diff: '改了 {c} · 多了 {a} · 少了 {r}',
    watch_st_missing: '这个路径找不到了', watch_st_reparse: '这是个链接，跳过了',
    watch_st_nobase: '还没记过它长什么样', watch_st_disabled: '已停用',
    watch_files: '{n} 个文件',
    watch_over_big: '有 {n} 个文件太大（超过 64 MB），没算指纹',
    watch_over_trunc: '文件太多，有 {n} 个没看',
    watch_note: '它只知道「变了」，不知道「改成什么了」，也不会拦住改动。'
              + '每 60 秒看一次，所以"改完马上改回去"是看不出来的。'
              + '如果这次是你自己弄的，点「重新记一遍」就不报了；'
              + '如果不是你弄的，先别急着重启，先把报告导出留个底。',
    sec_log: '安全事件记录',
    sec_log_note: '程序自己被改、你让我盯着的文件变了、重新记基线 —— 这些都会写进本地一份记录。'
                + '重启之后这些记录会重新出现在提醒里，不会因为重启就全没了。'
                + '记录文件就在数据目录里，跟你同样权限的程序能改它 —— '
                + '它的用处是"帮你记住"，不是"防人删"。',
    alert_from_log: '（重启前记下的）',
    alert_resolved: '已经好了',

    sig_checking: '正在验签名', sig_ok: '签名正常', sig_forged: '签名是假的',
    sig_untrusted: '签名来路不明', sig_noimage: '没有可执行文件',
    sig_noimage_tip: 'Windows 自带的受保护系统进程（比如 Secure System / VBS），本来就没有程序文件，正常',
    sig_packaged: '应用商店签名',
    sig_packaged_tip: '由整个应用包统一签名，不单独签',
    sig_unsigned: '没签名', sig_failed: '验签名失败',
    conn_lost: '连接中断', count_items: '{a} / {b} 个',
    render_err: '界面显示出错了（按 F12 看控制台）',
    path_unreadable: '（系统保护着，没有程序路径）',
    name_unreadable: '（系统受保护进程）',
    chain_parent: '↑ 启动它的',
    kv_pid: 'PID / PPID', kv_parent: '是谁启动的', kv_user: '以谁的身份运行',
    kv_start: '什么时候启动的', kv_cpu: 'CPU / 内存', kv_threads: '线程数 / 状态',
    kv_sigresult: '验签名结果', kv_signer: '签名主体', kv_cn: '证书主体全名',
    kv_notafter: '证书有效期到', kv_size: '文件大小', kv_mtime: '修改时间',
    kv_magic: '文件类型', kv_hash: '指纹（哈希）',

    net_disabled: '这次启动没开启联网检测。',
    net_disabled_short: '联网检测没开启',
    net_phase_live: '正在观察', net_phase_done: '这轮已结束',
    net_meta: '已观察 {e} / {d}（{p}%） · 当前连接 {c} 条 · 连过的地址 {f} 个 · '
            + '能看出规律程度的 {v} 个',
    net_meta_high: '规律程度 ≥85 的 {n} 个', net_meta_susp: '可疑的 {n} 个',
    net_meta_sample: '每 {s} 秒查一次（耗时 {ms} 毫秒）',
    net_meta_estats_ok: '数据量统计 可用', net_meta_estats_no: '数据量统计 不可用',
    net_no_match: '这个筛选条件下没有内容 —— 试试切到「全部」。',
    net_no_traffic: '这段时间没抓到任何联网行为。',
    tag_ioc: '已知木马特征', tag_sf_port: '木马常用端口',
    tag_unsigned: '程序没签名', tag_reslim: '精度不够',
    reg_none: '看不出来', reg_noeval: '数据太少',
    sub_period: '每隔 {v}', sub_jitter: '波动 {v}%',
    conn_stat: '连接 {a} 条 · 连上过 {b} 次 · 传过数据 {c} 次',
    dur_hint: '最慢能看出约 {p} 秒一次的规律（至少要看到 3 次间隔）',
    note_method: '<b>怎么判断的</b>：<b>规律程度</b>是按"每次间隔的波动大小"换算的'
               + '（0–100，越接近 100 越像机器定时打拍子）；<b>危险程度</b>由检查规则判定。'
               + '软件更新、系统上报同样很规律，所以<b>规律不等于有问题</b> —— '
               + '只有"很规律"再加上"程序或目标本身可疑"才会升级成告警。',
    note_streams: '<b>看两个东西</b>：① 每次连上的间隔 —— 能抓住"连上→传数据→断开→再连"'
                + '这种定时报到；② 每次传数据的间隔 —— 能抓住<b>一直连着不挂断、'
                + '但每隔一阵子传一次数据</b>那种（靠系统自带的数据量计数器，不抓包、不解密）。',
    note_estats_off: '<span class="warn">⚠ 数据量统计不可用</span>：{why}。'
                   + '这次只能靠"每次连上的间隔"判断，<b>一直连着的那种可能看不出来</b>；'
                   + '建议右键以管理员身份运行。',
    note_history: '<b>上一轮</b>：{t} 开始看了 {d}，连过的地址 {f} 个，'
                + '规律程度 ≥70 的 {r} 个，严重 {c} / 可疑 {h}。',
    note_bounds: '<b>能看到什么、看不到什么</b>：每 {s} 秒查一次，比这更快的动作可能漏掉；'
               + '只读本机的连接列表和系统自带的数据量计数器，'
               + '<b>不会发出任何网络请求</b>；UDP 看不到对方是谁，所以不参与判断。',
  },
};

// ⚠️ 必须包 try：存储被禁用时（隐私模式 / 组策略）localStorage 会**抛异常**，
//    而这是顶层代码 —— 一抛就整个脚本停止求值，界面永远停在静态 HTML 上，
//    没有任何报错可看（红队 F-009）。同文件后面的 setItem 早就包了，这处属漏改。
let LANG = 'plain';
try {
  LANG = localStorage.getItem('yinhu-lang') || 'plain';
} catch (e) { /* 存储不可用 → 用默认值，不影响其它功能 */ }
if (!LANGS[LANG]) LANG = 'plain';

function T(k) {
  const d = LANGS[LANG] || LANGS.plain;
  const v = d[k];
  return (v === undefined ? (LANGS.pro[k] !== undefined ? LANGS.pro[k] : k) : v);
}

/** 带占位符的文案：Tn('st_crit_n', {n: 3}) */
function Tn(k, vars) {
  let s = T(k);
  Object.keys(vars || {}).forEach((x) => { s = s.split('{' + x + '}').join(vars[x]); });
  return s;
}

/* 危险等级的名称随语言切换。
   ⚠️ 大白话版只换说法、**不弱化等级**：critical 仍然是"严重"。
   安全工具里把"严重"说成"可能有点问题"，会让人漏掉真正该立刻处理的事。 */
let LEVEL_ZH = {};
function rebuildLevels() {
  LEVEL_ZH = {
    critical: T('lv_critical'), high: T('lv_high'), medium: T('lv_medium'),
    low: T('lv_low'), clean: T('lv_clean'), info: '提示',
  };
}

/* 系统痕迹的类型名。两版都用中文，只是大白话版更口语。 */
let KIND_ZH = {};
function rebuildKinds() {
  KIND_ZH = LANG === 'plain'
    ? { task: '定时任务', service: '后台服务', driver: '系统底层驱动',
        hosts: '网址对照表', registry: '系统设置库', file: '文件',
        wmi: 'WMI 订阅', com: 'COM 劫持', bits: 'BITS 任务' }
    : { task: '计划任务', service: '系统服务', driver: '内核驱动',
        hosts: 'hosts', registry: '注册表', file: '文件特征',
        wmi: 'WMI 订阅', com: 'COM 劫持', bits: 'BITS 任务' };
}

const LEVEL_ORDER = { critical: 4, high: 3, medium: 2, low: 1, clean: 0 };

/* ------------------------------------------------------------ 规则名的大白话版
   规则号是稳定标识，所以按规则号映射；查不到就回退到原名（新增规则不会显示成空白）。
   这里只换"说法"，不改变规则本身的判断依据。 */
const RULE_PLAIN = {
  P001: '冒用系统程序的名字', P002: '启动它的程序不对劲',
  P002B: '可疑程序挂在系统程序名下', P003: '签名是假的（内容被改过）',
  P004: '用了被冒用的签名', P005: '没签名的程序在联网',
  P006: '程序放在谁都能改的目录里', P007: '程序名是乱敲的',
  P008: '可执行文件伪装成图片之类', P009: '改了杀毒软件的白名单',
  P010: '联网下载后直接运行', P010B: '把命令编码藏起来执行',
  P011: '绕过了脚本执行限制', P012: '偷偷加了开机自动运行（最高权限）',
  P013: '破坏系统恢复/日志/防火墙', P014: '强行关掉安全软件',
  P015: '偷偷加了开机自启项', P016: '连到了已知的木马服务器',
  P017: '没签名的程序连到木马常用端口', P018: '命令里出现木马网址',
  P019: '不是浏览器的程序直连公共 DNS', P020: '程序名是已知木马的文件名',
  P021: '程序放在木马常用的目录结构里', P022: '装在 Program Files 的乱名目录里',
  P024: '程序放在开机启动目录', P025: '可疑程序在开端口等连接',
  P030: '好几项小疑点凑到了一块儿',
  T001: '定时任务的名称是已知木马用的', T002: '冒用系统更新的名字',
  T003: '藏起来的高频定时任务', T004: '定时任务跑在可疑目录',
  T005: '定时任务名是一句废话长句', T008: '定时任务偷偷跑脚本且脚本可被替换',
  T006: '最高权限的定时任务跑在可疑目录', T007: '混在系统任务里的非系统任务',
  S001: '后台服务指向已知木马文件', S002: '后台服务指向谁都能改的目录',
  S003: '后台服务指向伪装成图片的文件', S004: '后台服务指向乱名程序',
  D001: '加载了有漏洞的驱动', D002: '驱动名是已知木马用的',
  D003: '驱动放在谁都能改的目录', D004: '驱动伪装成图片之类',
  H001: '安全厂商网址被指向本机', H002: '网址对照表里有可疑条目',
  R001: '杀毒软件把大范围目录排除了', R002: '杀毒软件把木马进程排除了',
  R003: '有木马专用的系统设置项', R004: '开机自启项指向可疑目录',
  R004B: '开机自启项命中已知木马路径', R005: '开机启动目录里有可疑文件',
  F001: '发现伪装成图片的可执行文件', F002: '发现已知木马文件名',
  F003: '发现木马常用的文件组合', X001: '内存里加载了木马模块',
  X002: '内存里加载了伪装的模块', X003: '同目录里带了没签名的组件',
  X004: '正常软件目录里冒出系统同名 DLL（签名有效）',
  X005: '同目录 DLL 和主程序不是同一家签的', X006: '从公共可写目录加载了没签名的 DLL',
  N001: '联网很有规律（像定时报到）', N002: '连到了已知的木马服务器',
  N003: '联网规律 + 程序本身已判高风险', N004: '没签名的程序连到木马常用端口',
  N005: '已判高风险的进程正在联网', N006: '带可疑组件的程序在连公网',
  M001: '把隐藏命令解开后发现是木马动作', M002: '这些操作凑在一起像木马',
  M003: '可疑的父子程序链条',
  P032: '有线程的起点不在任何程序模块里（像被注入）',
  P033: '内存里藏着可执行文件映像（像反射加载）',
  P035: '新程序放在谁都能改的目录里、名字是乱敲的',
  R006: '开机自启项用隐藏或编码方式跑脚本',
  R007: '用 WMI 事件订阅留了后门自启',
  R008: 'COM 组件注册被用户目录里的程序覆盖',
  R009: 'BITS 下载任务设了自动执行命令',
  RSP: '发现异常流量：自动断网、断蓝牙、开防火墙、叫 Defender',
  P026: '系统工具从可写目录加载脚本或 DLL',
  T009: '用定时任务在可写目录里悄悄常驻',
  S005: '用后台服务在可写目录里悄悄常驻',
};

function ruleTitle(f) {
  if (LANG === 'plain') {
    const p = RULE_PLAIN[f.rule_id];
    if (p) return p;
  }
  return f.title;
}

/* ------------------------------------------------------------ 语言切换 */
/** 填 index.html 里的静态文案：data-t=纯文本，data-th=HTML，data-tph=占位符 */
function applyStaticLang() {
  $$('[data-t]').forEach((el) => { el.textContent = T(el.dataset.t); });
  $$('[data-th]').forEach((el) => { el.innerHTML = T(el.dataset.th); });
  $$('[data-tph]').forEach((el) => { el.placeholder = T(el.dataset.tph); });
  const ah = $('#artHint');
  if (ah) ah.innerHTML = T('art_hint');
  const rh = $('#rulesHint');
  if (rh) {
    const txt = T('rules_hint');
    rh.innerHTML = txt;
    rh.style.display = txt ? '' : 'none';
  }
}

function syncLangToggle() {
  $$('#langSeg button').forEach((b) => b.classList.toggle('on', b.dataset.lang === LANG));
  const btn = $('#langSeg');
  if (btn) btn.title = T('lang_switch');
}

function setLang(l) {
  LANG = LANGS[l] ? l : 'plain';
  try { localStorage.setItem('yinhu-lang', LANG); } catch (e) { /* 隐私模式下忽略 */ }
  rebuildLevels();
  rebuildKinds();
  applyStaticLang();
  syncLangToggle();
  RULES_LOADED = false;          // 规则页的分组标题是前端生成的，要重画
  if (STATE) render();
}


let STATE = null;
let SORT = { key: 'score', dir: -1 };
let FILTER = { q: '', level: 'all', onlyConn: false };
/* 页面刷新间隔（毫秒），由设置里的“性能”控制；默认 2 秒 */
let POLL_MS = 2000;
/* 进程表视图：树形（按 PPID）/ 同名合并 / 只看新增 */
const VIEW = { tree: false, merge: false, newOnly: false };
const TREE_COLLAPSED = new Set();
const MERGED_OPEN = new Set();
let ART_FILTER = 'all';
let RULES_LOADED = false;
let openArt = new Set();

/* 会话令牌：由服务端注入到 <meta>，POST 必须携带。
   作用是把跨域伪造请求挡在门外（自定义头会强制浏览器预检，跨域预检必然失败）。 */
function _cookieVal(name){try{const m=document.cookie.match(new RegExp('(?:^|; )'+name.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'=([^;]*)'));return m?decodeURIComponent(m[1]):'';}catch(e){return '';}}
const TOKEN = _cookieVal('yinhu-token');

/** 统一的 POST 封装 —— 所有写操作都必须走这里，确保带上令牌与正确的 Content-Type */
async function api(path, payload) {
  const r = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Yinhu-Token': TOKEN },
    body: JSON.stringify(payload || {}),
  });
  try {
    return await r.json();
  } catch (e) {
    return { ok: false, msg: `请求被拒绝（HTTP ${r.status}）` };
  }
}

/* ---------------------------------------------------- 工具 */
function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
/* 只读渲染：内容没变就不碰 DOM。
   原先每 2 秒 poll 都把 KPI、370 行进程表、告警、制品、网络表整片 innerHTML 重写，
   滚动时正好撞上就掉帧；内容不变时跳过替换（也避免打断用户正在输入的表单）。 */
function setHTML(target, html) {
  const el = typeof target === 'string' ? $(target) : target;
  if (!el) return false;
  if (el.__sfHtml === html) return false;
  el.__sfHtml = html;
  el.innerHTML = html;
  return true;
}
function fmtUptime(sec) {
  sec = Math.max(0, Math.floor(sec || 0));
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  const p = (n) => String(n).padStart(2, '0');
  return h > 0 ? `${p(h)}:${p(m)}:${p(s)}` : `${p(m)}:${p(s)}`;
}
function toast(msg, kind = '') {
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = msg;
  $('#toasts').appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .3s'; }, 3400);
  setTimeout(() => el.remove(), 3800);
}
function sigView(p) {
  const s = p.signature;
  if (!s) return { cls: 'none', mark: '…', txt: T('sig_checking'), cn: '' };
  if (s.kind === 'ok') return { cls: 'ok', mark: '✓', txt: T('sig_ok'), cn: s.cn || s.signer || '' };
  if (s.kind === 'forged') return { cls: 'bad', mark: '⚠', txt: T('sig_forged'), cn: s.cn || '' };
  if (s.kind === 'untrusted') return { cls: 'warn', mark: '⚠', txt: T('sig_untrusted'), cn: s.cn || '' };
  if (s.kind === 'noimage') return { cls: 'none', mark: '·', txt: T('sig_noimage'), cn: T('sig_noimage_tip') };
  if (s.kind === 'packaged') return { cls: 'none', mark: '□', txt: T('sig_packaged'), cn: T('sig_packaged_tip') };
  if (s.kind === 'unsigned') return { cls: 'none', mark: '—', txt: T('sig_unsigned'), cn: '' };
  return { cls: 'none', mark: '?', txt: s.status_zh || T('sig_failed'), cn: s.cn || '' };
}

/* ---------------------------------------------------- 轮询 */
async function poll() {
  // 页面最小化/切到后台时不拉 /api/state（400KB/次）
  if (document.hidden) return;
  let st;
  try {
    const r = await fetch('/api/state?slim=1');
    st = await r.json();
  } catch (e) {
    $('#pillStatus').className = 'pill bad';
    $('#pillStatus').innerHTML = `<i class="dot"></i><span>${esc(T('conn_lost'))}</span>`;
    return;
  }
  STATE = st;
  // ⚠️ render 必须和 fetch 分开 try。
  //    混在一起时，**渲染代码里的 bug 会被当成"连接中断"吞掉** ——
  //    页面只是"少了半页"，控制台一片干净，界面测试因为"无 console error"
  //    也照过，极难定位。实测踩过：render 里引用了一个不存在的变量
  //    （sec），结果 KPI、表格全部没渲染，却没有任何报错。
  try {
    render();
  } catch (e) {
    console.error('[render] 渲染失败：', e);
    const p = $('#pillStatus');
    if (p) {
      p.className = 'pill bad';
      p.innerHTML = `<i class="dot"></i><span>${esc(T('render_err'))}</span>`;
    }
  }
}

/* ---------------------------------------------------- 渲染 */
/* KPI 原地更新：每 2 秒重建 7 张卡（渐变/圆环/阴影）会造成周期性掉帧。
   首次（或卡片数量变化）才生成 DOM，之后只改文本与类名，不替换节点。 */
function renderKpis(kpi, ringStyle, riskPct) {
  const box = $('#kpis');
  if (!box) return;
  if (box.children.length !== kpi.length) {
    box.innerHTML = kpi.map(([cls, v, label, sub], i) => i === 0 ? `
    <div class="kpi hero ${cls}">
      <div class="kpi-copy">
        <b>${esc(v)}</b><span>${esc(label)}</span><i>${esc(sub)}</i>
      </div>
      <div class="ring" style="background:${ringStyle}"
           title="${esc(T('kpi_risk_share'))} ${riskPct}%">
        <span><b>${riskPct}%</b><small>${esc(T('kpi_risk_share'))}</small></span>
      </div>
    </div>` : `
    <div class="kpi ${cls}">
      <b>${esc(v)}</b><span>${esc(label)}</span><i>${esc(sub)}</i>
    </div>`).join('');
    return;
  }
  for (let i = 0; i < kpi.length; i++) {
    const [cls, v, label, sub] = kpi[i];
    const el = box.children[i];
    const want = i === 0 ? ('kpi hero' + (cls ? ' ' + cls : '')) : ('kpi' + (cls ? ' ' + cls : ''));
    if (el.className !== want) el.className = want;
    const copy = i === 0 ? el.querySelector('.kpi-copy') : el;
    if (!copy) continue;
    const b = copy.querySelector('b'), sp = copy.querySelector('span'), it = copy.querySelector('i');
    const vTxt = String(v);
    if (b && b.textContent !== vTxt) b.textContent = vTxt;
    if (sp && sp.textContent !== label) sp.textContent = label;
    if (it && it.textContent !== sub) it.textContent = sub;
    if (i === 0) {
      const ring = el.querySelector('.ring');
      if (ring) {
        const wantTitle = T('kpi_risk_share') + ' ' + riskPct + '%';
        if (ring.title !== wantTitle) ring.title = wantTitle;
        if (el.__ring !== ringStyle) { ring.style.background = ringStyle; el.__ring = ringStyle; }
        const rb = ring.querySelector('b'), rs = ring.querySelector('small');
        const pctTxt = riskPct + '%', shareTxt = T('kpi_risk_share');
        if (rb && rb.textContent !== pctTxt) rb.textContent = pctTxt;
        if (rs && rs.textContent !== shareTxt) rs.textContent = shareTxt;
      }
    }
  }
}

function render() {
  const s = STATE.summary;
  const sec = STATE.security || {};
  const L = s.levels;

  /* 顶栏状态 */
  const integ = (STATE.security || {}).integrity || {};
  const busy = s.artifact_busy || s.sig_busy || s.scan_count === 0;
  const pill = $('#pillStatus');
  if (integ.status === 'changed' || integ.status === 'baseline_lost') {
    pill.className = 'pill bad';
    pill.innerHTML = `<i class="dot"></i><span>${esc(T('st_changed'))}</span>`;
  } else if (s.scan_count === 0) {
    pill.className = 'pill busy';
    pill.innerHTML = `<i class="dot"></i><span>${esc(T('st_first'))}</span>`;
  } else if (busy) {
    pill.className = 'pill busy';
    pill.innerHTML = `<i class="dot"></i><span>${esc(T('st_scanning'))}</span>`;
  } else if (L.critical > 0) {
    pill.className = 'pill bad';
    pill.innerHTML = `<i class="dot"></i><span>${esc(Tn('st_crit_n', { n: L.critical }))}</span>`;
  } else if (L.high > 0) {
    pill.className = 'pill warn';
    pill.innerHTML = `<i class="dot"></i><span>${esc(Tn('st_high_n', { n: L.high }))}</span>`;
  } else {
    pill.className = 'pill';
    pill.innerHTML = `<i class="dot"></i><span>${esc(T('st_ok'))}</span>`;
  }

  const pa = $('#pillAdmin');
  pa.className = 'pill';
  pa.innerHTML = s.admin
    ? `<i class="dot"></i><span>${esc(T('pill_admin_ok'))}</span>`
    : `<i class="dot"></i><span>${esc(T('pill_admin_no'))}</span>`;
  pa.title = s.admin ? T('admin_ok_tip') : T('admin_no_tip');
  if (STATE.settings && STATE.settings.dev_mode && !s.admin) {
    pa.title += '；点击切换到管理员权限（会弹出 UAC 确认）';
  } else if (STATE.settings && STATE.settings.dev_mode && s.admin) {
    pa.title += '；开发者模式已开启';
  }

  $('#pillUptime').innerHTML = `<span>${esc(T('uptime'))} ${fmtUptime(s.uptime)}</span>`;

  // 版本号常显：本机可能存在多份副本，"我看到的是哪一版"
  // 是排查一切问题的第一步（实测用户就是因为跑着旧副本而以为功能坏了）。
  const bv = $('#brandVer');
  if (bv) {
    // 升级后旧窗口不会自己刷新，齿轮/新功能会“点了没反应”。
    // 发现页面版本和服务端版本不一致就自动重载一次。
    const shown = (bv.textContent.match(/v([\d.]+)/) || [])[1];
    if (shown && sec.app_version && shown !== sec.app_version && !window.__verReloaded) {
      window.__verReloaded = true;
      location.reload();
      return;
    }
    bv.textContent = sec.app_version ? '  ·  v' + sec.app_version : '';
  }

  /* KPI */
  const netSum = (STATE.net || {}).summary || {};
  const netLv = netSum.levels || {};
  const kpi = [
    ['', s.total, T('kpi_total'), Tn('kpi_total_sub', { ms: s.scan_ms, n: s.scan_count })],
    ['crit', L.critical, T('kpi_crit'), T('kpi_crit_sub')],
    ['high', L.high, T('kpi_high'), T('kpi_high_sub')],
    ['med', L.medium, T('kpi_med'), T('kpi_med_sub')],
    ['', s.artifact_findings, T('kpi_art'),
      Tn('kpi_art_sub', { t: s.tasks, s: s.services, d: s.drivers })],
    ['ok', s.connections, T('kpi_conn'),
      s.sig_pending > 0 ? Tn('kpi_conn_sub_pending', { n: s.sig_pending })
                        : T('kpi_conn_sub_ready')],
  ];
  if (STATE.net) {
    const regN = netSum.regular || 0;
    const badN = (netLv.critical || 0) + (netLv.high || 0);
    kpi.push([badN > 0 ? 'crit' : (regN > 0 ? 'med' : 'ok'), netSum.high_reg || 0,
      T('kpi_reg'),
      badN > 0 ? Tn('kpi_reg_sub_bad', { n: badN }) : Tn('kpi_reg_sub_ok', { n: regN })]);
  }
  // 首张 KPI 的“风险分布环”：用真实等级计数画 Activity Ring，不是装饰假数据。
  const _total = Math.max(1, Number(s.total) || 0);
  const _risk = (L.critical || 0) + (L.high || 0) + (L.medium || 0) + (L.low || 0);
  const _p = (n) => Math.max(0, Math.min(100, ((Number(n) || 0) / _total) * 100));
  const _p1 = _p(L.critical), _p2 = _p1 + _p(L.high);
  const _p3 = _p2 + _p(L.medium), _p4 = _p3 + _p(L.low);
  const _riskPct = Math.round((_risk / _total) * 100);
  const _ring = _risk > 0
    ? `conic-gradient(var(--crit) 0 ${_p1}%,var(--high) ${_p1}% ${_p2}%,` +
      `var(--med) ${_p2}% ${_p3}%,var(--low) ${_p3}% ${_p4}%,` +
      `rgba(36,138,61,.55) ${_p4}% 100%)`
    : 'conic-gradient(rgba(36,138,61,.55) 0 100%)';
  renderKpis(kpi, _ring, _riskPct);

  /* Tab 计数。
     ⚠️ 用 (LEVEL_ORDER[p.level] || 0)：后端一旦没下发 level，`undefined >= 3`
     会静默为 false，计数恒为 0 —— 2026-10-08 实测过这个症状（表现为"明明有
     异常进程，标签页却显示 0"）。宁可退化成 0 也要让表达式有确定的语义。 */
  const risky = STATE.processes.filter((p) => (LEVEL_ORDER[p.level] || 0) >= 3).length;
  $('#tabProcCount').textContent = risky;
  $('#tabProcCount').className = L.critical > 0 ? 'crit' : (L.high > 0 ? 'high' : '');
  $('#tabArtCount').textContent = s.artifact_findings;
  $('#tabArtCount').className = s.artifact_levels.critical > 0 ? 'crit'
    : (s.artifact_levels.high > 0 ? 'high' : '');
  // ⚠️ 排除「已恢复」的历史条目：徽章是"发现的问题"，
  //    一条已经从安全日志还原、且当前状态已正常的记录不是"当前的问题"。
  //    否则它会与顶栏「目前没问题」自相矛盾（2026-10-08 实测踩到）。
  $('#tabAlertCount').textContent =
    STATE.alerts.filter((a) => !a.resolved).length;
  if (STATE.net) {
    const focusN = (STATE.net.flows || []).filter(netIsFocus).length;
    const netBad = (netLv.critical || 0) + (netLv.high || 0);
    $('#tabNetCount').textContent = focusN;
    $('#tabNetCount').className = netBad > 0 ? 'crit'
      : ((netSum.high_reg || 0) > 0 ? 'high' : '');
  }

  renderProcTable();
  renderNet();
  renderArtifacts();
  renderAlerts();
  renderSecurity();
  renderWatch();
  renderDevTrust();
  if (!RULES_LOADED) loadRules();
}

/* ---------------------------- 进程表 */
function renderProcTable() {
  if (!STATE) return;
  let list = STATE.processes.slice();

  if (FILTER.level === 'risky') list = list.filter((p) => LEVEL_ORDER[p.level] >= 2);
  else if (FILTER.level !== 'all') list = list.filter((p) => p.level === FILTER.level);
  if (FILTER.onlyConn) list = list.filter((p) => (p.connections || []).length > 0);
  if (VIEW.newOnly) list = list.filter((p) => p.new);

  const q = FILTER.q.trim().toLowerCase();
  if (q) {
    list = list.filter((p) =>
      (p.name || '').toLowerCase().includes(q) ||
      (p.exe || '').toLowerCase().includes(q) ||
      (p.cmdline_str || '').toLowerCase().includes(q) ||
      String(p.pid).includes(q));
  }

  const k = SORT.key, d = SORT.dir;
  markSortHeaders('#procTable', k, d);
  list.sort((a, b) => {
    let va, vb;
    if (k === 'score') { va = a.score; vb = b.score; }
    else if (k === 'pid') { va = a.pid; vb = b.pid; }
    else if (k === 'name') { va = (a.name || '').toLowerCase(); vb = (b.name || '').toLowerCase(); }
    else if (k === 'exe') { va = (a.exe || '').toLowerCase(); vb = (b.exe || '').toLowerCase(); }
    else if (k === 'sig') { va = (a.signature || {}).kind || ''; vb = (b.signature || {}).kind || ''; }
    else if (k === 'conn') { va = (a.connections || []).length; vb = (b.connections || []).length; }
    else { va = a.score; vb = b.score; }
    if (va < vb) return -1 * d;
    if (va > vb) return 1 * d;
    return (a.name || '').localeCompare(b.name || '');
  });

  $('#procInfo').textContent =
    Tn('count_items', { a: list.length, b: STATE.processes.length });

  const rows = buildDisplay(list).map((d) => {
    const p = d.p;
    const sv = sigView(p);
    // 风险等级 / 分数 / 进程名一律兜底，绝不把 undefined 印到页面上。
    // 2026-10-08 实测：后端评分链路抛异常后，156 个进程的 level/score 缺失，
    // 界面直接渲染出 class="undefined"、徽章文字 "undefined"。
    // 界面是最后一道防线 —— 数据不完整时必须退化成"正常"，而不是把
    // 内部状态泄漏给用户（用户看到 undefined 只会认为工具坏了，且无法判断真假）。
    const lv = LEVEL_ORDER[p.level] != null ? p.level : 'clean';
    const score = (p.score == null ? 0 : p.score);
    // 提示类（info，不计分）不作为“被标记”的依据显示在表格里，只在详情里作为补充说明
    const showF = (p.findings || []).filter((f) => f.severity !== 'info');
    const hits = showF.slice(0, 3).map((f) =>
      `<span class="hit ${f.severity}" title="${esc(f.evidence)}">${esc(ruleTitle(f))}</span>`).join('');
    const more = showF.length > 3
      ? `<span class="hit">+${showF.length - 3}</span>` : '';
    const devChip = p.dev_trusted ? '<span class="hit" title="命中开发者白名单：该程序的全部发现不计分、不标记、不告警">已信任（开发者白名单）</span>' : '';
    const nc = (p.connections || []).length;
    return `<tr class="${lv}" data-pid="${p.pid}">
      <td><span class="badge ${lv}">${esc(LEVEL_ZH[lv] || lv)}</span>
          <span class="score ${lv}">${esc(String(score))}</span></td>
      <td><span class="cname">${nameCell(d)}<small>${esc(p.username || '')}</small></span></td>
      <td class="mono">${p.pid}</td>
      <td><div class="pth" title="${esc(p.exe)}">${esc(p.exe || T('path_unreadable'))}</div></td>
      <td><span class="sig ${sv.cls}">${sv.mark} ${esc(sv.txt)}${sv.cn ? `<small title="${esc(sv.cn)}">${esc(sv.cn)}</small>` : ''}</span></td>
      <td>${nc ? `<span class="netdot"></span> <span class="mono">${nc}</span>` : '<span class="netdot none"></span>'}</td>
      <td><div class="hits">${devChip}${hits}${more}</div></td>
    </tr>`;
  }).join('');

  setHTML('#procBody', rows ||
    `<tr><td colspan="7" style="text-align:center;padding:34px;color:var(--dim)">
       ${esc(T('no_match'))}</td></tr>`);
}

/* 把筛选后的进程表转成“显示行”：树形缩进 / 同名合并 */
function buildDisplay(list) {
  if (VIEW.merge) {
    const groups = new Map();
    for (const p of list) {
      const k = (p.name || '') + '|' + (p.exe || '');
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(p);
    }
    const arr = Array.from(groups.entries())
      .sort((a, b) => (b[1][0].score || 0) - (a[1][0].score || 0));
    const out = [];
    for (const [k, g] of arr) {
      if (g.length === 1) {
        out.push({ p: g[0], depth: 0 });
        continue;
      }
      const open = MERGED_OPEN.has(k);
      out.push({ p: g[0], depth: 0, group: g.length, groupKey: k, expanded: open });
      if (open) g.slice(1).forEach((p) => out.push({ p, depth: 1 }));
    }
    return out;
  }

  if (VIEW.tree) {
    const byPid = new Map(list.map((p) => [p.pid, p]));
    const kids = new Map();
    const roots = [];
    for (const p of list) {
      const pp = p.ppid;
      if (pp && pp !== p.pid && byPid.has(pp)) {
        if (!kids.has(pp)) kids.set(pp, []);
        kids.get(pp).push(p);
      } else {
        roots.push(p);
      }
    }
    const out = [];
    const walk = (p, depth) => {
      const ch = kids.get(p.pid) || [];
      const collapsed = TREE_COLLAPSED.has(p.pid);
      out.push({ p, depth, children: ch.length, collapsed });
      if (!collapsed) {
        ch.sort((a, b) => (b.score || 0) - (a.score || 0))
          .forEach((c) => walk(c, depth + 1));
      }
    };
    roots.sort((a, b) => (b.score || 0) - (a.score || 0))
      .forEach((p) => walk(p, 0));
    return out;
  }

  return list.map((p) => ({ p, depth: 0 }));
}

function nameCell(d) {
  const p = d.p;
  const ind = d.depth
    ? `<span class="tree-indent">${'　'.repeat(Math.min(d.depth, 8))}</span>` : '';
  let tg = '';
  if (d.groupKey) {
    tg = `<span class="row-toggle" data-group="${esc(d.groupKey)}">${d.expanded ? '▾' : '▸'}</span>`;
  } else if (d.children) {
    tg = `<span class="row-toggle" data-toggle="${p.pid}">${d.collapsed ? '▸' : '▾'}</span>`;
  }
  const nw = p.new ? '<span class="proc-new">新</span>' : '';
  const gc = d.group ? `<span class="group-count">×${d.group}</span>` : '';
  return ind + tg + esc(p.name || T('name_unreadable')) + nw + gc;
}

/* ============================================================
   网络监控 —— 心跳规律性
   ------------------------------------------------------------
   界面上刻意把「规律性」与「风险」做成两个独立维度：
     · 规律性 = 纯时序指标（事件间隔的变异系数换算），回答"有多像机器在打拍子"；
     · 风险   = 规则判定结果。
   软件更新检查、遥测上报同样很规律，所以规律性高不等于恶意 ——
   把两者分开显示，用户既能看到"最规律的外联是哪些"，又不会被假告警淹没。
   ============================================================ */
const NET = {
  filter: 'focus',
  q: '',
  onlyBytes: false,
  sort: { key: 'score', dir: -1 },
  touched: false,
  ticksFor: '',
  timer: null,
};

const C = {
  // Apple 浅色主题下的图表色：都能在白底上达到 4.5:1 左右的对比度
  crit: '#d70015', high: '#a34a00', med: '#7a5a00', low: '#0066cc',
  ok: '#248a3d', accent: '#0071e3', dim: '#6e6e73', cyan: '#0071a4', gold: '#b26a00',
};

function regClass(reg) {
  if (reg == null) return 'none';
  if (reg >= 85) return 'r85';
  if (reg >= 70) return 'r70';
  if (reg >= 55) return 'r55';
  return 'r0';
}
function regText(reg) { return reg == null ? '—' : String(Math.round(reg)); }

/** 规律性的"证据来源"是服务端给的中文短语，大白话版换成人话 */
function regSource(s) {
  if (LANG !== 'plain') return s || '';
  if (s === '连接建立间隔') return '每次连上的间隔';
  if (s === '数据突发间隔') return '每次传数据的间隔';
  return s || '';
}

/* 网络页「判断理由」列的文字由服务端（netmon）生成，这里按原句映射成大白话。
   映射不到就原样显示 —— 宁可显示术语，也不能显示空白。 */
const VERDICT_PLAIN = {
  '高度疑似 C2 通道，建议立即处置': '很可能就是木马在跟服务器通信，建议马上处理',
  '疑似 C2 心跳，建议优先核查': '像是木马在定时报到，建议优先确认',
  '存在规律性外联，建议核实': '联网很有规律，建议核实一下',
  '低度可疑，可继续观察': '有点可疑，可以先观察',
  '规律性高但上下文无可疑特征': '联网很规律，但程序本身和目标都正常',
  '未见异常': '没发现问题',
};

function verdictText(v) {
  if (LANG === 'plain' && VERDICT_PLAIN[v]) return VERDICT_PLAIN[v];
  return v || '';
}

function fmtBytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
  return (n / 1073741824).toFixed(2) + ' GB';
}
function fmtPeriod(sec) {
  if (sec == null) return '—';
  sec = Number(sec);
  if (sec < 90) return sec.toFixed(1) + ' 秒';
  if (sec < 3600) return (sec / 60).toFixed(1) + ' 分钟';
  return (sec / 3600).toFixed(1) + ' 小时';
}
function durLabel(sec) {
  sec = Number(sec) || 0;
  if (sec < 60) return sec + ' 秒';
  return (sec / 60) + ' 分钟';
}
function durHint(sec) {
  const p = Math.max(2, Math.round((Number(sec) || 0) / 4));
  return Tn('dur_hint', { p });
}
function clockOf(sec) {
  sec = Math.max(0, Math.floor(sec || 0));
  const m = Math.floor(sec / 60), s = sec % 60;
  return String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
}

/** 事件直方图：心跳在图上表现为等间距尖峰，是最直观的证据 */
function bucketSvg(arr, color) {
  const n = arr.length || 1;
  const max = Math.max(1, ...arr);
  const w = 620, h = 78, bw = w / n;
  let bars = '';
  for (let i = 0; i < n; i++) {
    if (!arr[i]) continue;
    const bh = Math.max(2, (arr[i] / max) * (h - 6));
    bars += `<rect x="${(i * bw).toFixed(2)}" y="${(h - bh).toFixed(2)}"`
      + ` width="${Math.max(1, bw - 1.4).toFixed(2)}" height="${bh.toFixed(2)}"`
      + ` rx="1" fill="${color}"/>`;
  }
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">${bars}</svg>`;
}

/** 间隔序列图：虚线是平均值，柱子越齐 → 规律性越高 */
function intervalSvg(vals, mean) {
  const n = vals.length || 1;
  const max = Math.max(0.001, ...vals, Number(mean) || 0);
  const w = 620, h = 96, pad = 20;
  const bw = (w - 4) / n;
  let bars = '';
  vals.forEach((v, i) => {
    const bh = (v / max) * (h - pad - 8);
    bars += `<rect x="${(2 + i * bw).toFixed(2)}" y="${(h - pad - bh).toFixed(2)}"`
      + ` width="${Math.max(1, bw - 1.8).toFixed(2)}" height="${bh.toFixed(2)}"`
      + ` rx="1" fill="${C.accent}" opacity=".85"/>`;
  });
  const my = h - pad - ((Number(mean) || 0) / max) * (h - pad - 8);
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
    ${bars}
    <line x1="2" y1="${my.toFixed(2)}" x2="${w - 2}" y2="${my.toFixed(2)}"
      stroke="${C.med}" stroke-width="1.2" stroke-dasharray="5 4"/>
    <text x="${w - 3}" y="${Math.max(11, my - 4).toFixed(2)}" text-anchor="end"
      fill="${C.med}" font-size="11">平均 ${esc(fmtPeriod(mean))}</text>
  </svg>`;
}

function netIsFocus(f) {
  return (f.regularity != null && f.regularity >= 55) || f.score >= 30;
}

function renderNet() {
  const net = STATE && STATE.net;
  const pane = $('#pane-net');
  if (!net) {
    $('#netBody').innerHTML = '';
    $('#netEmpty').classList.add('show');
    $('#netEmptyWhy').textContent = T('net_disabled');
    $('#netProgMeta').textContent = T('net_disabled_short');
    return;
  }
  renderNetControl(net);
  renderNetTable(net);
  renderNetNotes(net);
}

function renderNetControl(net) {
  const stops = net.duration_stops || [30, 60, 120, 180, 300, 600, 900, 1800];
  const sl = $('#netSlider');
  const ses = net.session || {};

  const key = stops.join(',');
  if (NET.ticksFor !== key) {
    NET.ticksFor = key;
    sl.max = String(stops.length - 1);
    setHTML('#netTicks', stops.map((s, i) =>
      `<span data-i="${i}">${esc(durLabel(s))}</span>`).join(''));
  }

  if (!NET.touched) {
    const want = ses.duration || net.default_duration || stops[2];
    let idx = 0, best = Infinity;
    stops.forEach((v, i) => { const dd = Math.abs(v - want); if (dd < best) { best = dd; idx = i; } });
    sl.value = String(idx);
    $('#netDurVal').textContent = durLabel(stops[idx]);
    $('#netDurHint').textContent = durHint(stops[idx]);
  }
  // 轨道填充 + 当前档位高亮（跟随滑块实际位置，用户拖动时也即时更新）
  const idxNow = Number(sl.value) || 0;
  sl.style.setProperty('--fill', (stops.length > 1 ? (idxNow / (stops.length - 1)) * 100 : 0) + '%');
  $$('#netTicks span').forEach((sp, i) => sp.classList.toggle('on', i === idxNow));

  const p = Math.round((ses.progress || 0) * 100);
  $('#netBar').style.width = p + '%';
  $('#netBar').className = ses.phase === 'done' ? 'done' : '';

  const st = net.summary || {};
  const lv = st.levels || {};
  const phaseTxt = ses.phase === 'collecting'
    ? `<b class="live">${esc(T('net_phase_live'))}</b>`
    : `<b class="fin">${esc(T('net_phase_done'))}</b>`;
  const parts = [
    Tn('net_meta', { e: clockOf(ses.elapsed), d: clockOf(ses.duration), p,
                      c: net.live_conns, f: st.flows || 0, v: st.evaluated || 0 }),
  ];
  if (st.high_reg) parts.push(Tn('net_meta_high', { n: st.high_reg }));
  const badN = (lv.critical || 0) + (lv.high || 0);
  if (badN) parts.push(Tn('net_meta_susp', { n: badN }));
  parts.push(Tn('net_meta_sample', { s: net.sample_interval, ms: net.sample_ms }));
  parts.push(net.estats ? T('net_meta_estats_ok') : T('net_meta_estats_no'));
  setHTML('#netProgMeta',
    `${phaseTxt} · ${esc(parts[0])}` +
    parts.slice(1).map((x) => ` · <b class="hl">${esc(x)}</b>`).join(''));

  $('#netStart').disabled = false;
  $('#netStop').disabled = ses.phase !== 'collecting';
}

function netProcProvenance(f) {
  const parts = [];
  if (f.parent_name) parts.push(`父 ${esc(f.parent_name)}`);
  if (f.proc_dir) parts.push(`目录 ${esc(f.proc_dir)}`);
  if (f.proc_user) parts.push(`账户 ${esc(f.proc_user)}`);
  if (!parts.length) return '';
  return `<small class="prov">${parts.join(' · ')}</small>`;
}

function netModSection(d) {
  if (!(d.mod_ioc || d.mod_disguised || d.mod_sideload)) return '';
  const cls = d.mod_level === 'critical' ? 'crit' : 'high';
  const title = d.mod_summary || '检测到可疑模块加载';
  const detail = (d.proc_mod_findings || []).map((f) => `
    <div class="dfind ${f.severity}">
      <div class="ft"><span class="badge ${f.severity}">${f.severity_zh || f.severity}</span>
        [${esc(f.rule_id)}] ${esc(f.title)}</div>
      <div class="ev">${esc(f.evidence || '')}</div>
      ${f.advice ? `<div class="ad">${esc(f.advice)}</div>` : ''}
    </div>`).join('') || '<div style="color:var(--ok);font-size:12.5px">无详情</div>';
  return `<div class="dsec bjh">
      <h4>白加黑 / 模块侧加载检测 <span class="badge ${cls}">${esc(title)}</span></h4>
      ${detail}
      <div class="kvline dim">提示：仅凭进程名 / 签名无法识破「白加黑」。请核对父进程、路径与所加载模块是否异常。</div>
    </div>`;
}

function renderNetTable(net) {
  let list = (net.flows || []).slice();

  if (NET.filter === 'focus') list = list.filter(netIsFocus);
  else if (NET.filter === 'regular') list = list.filter((f) => f.regularity != null && f.regularity >= 70);
  else if (NET.filter === 'risky') list = list.filter((f) => f.score >= 30);
  if (NET.onlyBytes) list = list.filter((f) => (f.bytes_out + f.bytes_in) > 0);

  const q = NET.q.trim().toLowerCase();
  if (q) {
    list = list.filter((f) =>
      (f.name || '').toLowerCase().includes(q) ||
      (f.exe || '').toLowerCase().includes(q) ||
      (f.rip || '').toLowerCase().includes(q) ||
      String(f.rport).includes(q) ||
      String(f.pid).includes(q));
  }

  const k = NET.sort.key, d = NET.sort.dir;
  markSortHeaders('#netTable', k, d);
  list.sort((a, b) => {
    let va, vb;
    if (k === 'regularity') { va = a.regularity == null ? -1 : a.regularity; vb = b.regularity == null ? -1 : b.regularity; }
    else if (k === 'name') { va = (a.name || '').toLowerCase(); vb = (b.name || '').toLowerCase(); }
    else if (k === 'rip') { va = (a.rip || '') + ':' + a.rport; vb = (b.rip || '') + ':' + b.rport; }
    else if (k === 'bytes') { va = a.bytes_out + a.bytes_in; vb = b.bytes_out + b.bytes_in; }
    else if (k === 'events') { va = a.conn_events + a.byte_events; vb = b.conn_events + b.byte_events; }
    else { va = a.score; vb = b.score; }
    if (va < vb) return -1 * d;
    if (va > vb) return 1 * d;
    return (a.name || '').localeCompare(b.name || '');
  });

  $('#netInfo').textContent =
    Tn('count_items', { a: list.length, b: (net.flows || []).length });
  $('#netEmpty').classList.toggle('show', list.length === 0);
  if (!list.length) {
    $('#netEmptyWhy').textContent = (net.flows || []).length
      ? T('net_no_match') : T('net_no_traffic');
  }

  setHTML('#netBody', list.map((f) => {
    const rc = regClass(f.regularity);
    const chips = (f.findings || []).slice(0, 3).map((x) =>
      `<span class="hit ${x.severity}" title="${esc(x.evidence)}">${esc(ruleTitle(x))}</span>`).join('');
    const tags = [
      `<span class="tag">${esc(f.ip_scope_zh)}</span>`,
      `<span class="tag">${esc((f.proto || '').toUpperCase())}</span>`,
    ];
    if (f.ioc_ip) tags.push(`<span class="tag bad">${esc(T('tag_ioc'))}</span>`);
    if (f.port_class === 'silverfox') tags.push(`<span class="tag bad">${esc(T('tag_sf_port'))}</span>`);
    if (f.proc_untrusted) tags.push(`<span class="tag warn">${esc(T('tag_unsigned'))}</span>`);
    if (f.resolution_limited) tags.push(`<span class="tag dim">${esc(T('tag_reslim'))}</span>`);
    if (f.mod_ioc || f.mod_disguised || f.mod_sideload) {
      tags.push(`<span class="tag ${f.mod_level === 'critical' ? 'bad' : 'warn'}">白加黑</span>`);
    }

    const sub = [];
    if (f.regularity_source) sub.push(esc(regSource(f.regularity_source)));
    if (f.avg_interval != null) sub.push(esc(Tn('sub_period', { v: fmtPeriod(f.avg_interval) })));
    if (f.jitter_pct != null) sub.push(esc(Tn('sub_jitter', { v: f.jitter_pct })));

    const flv = LEVEL_ORDER[f.level] != null ? f.level : 'clean';
    return `<tr class="${flv} netrow${f.regularity != null && f.regularity >= 85 ? ' reg-hi' : ''}"
        data-nkey="${esc(f.key)}">
      <td><span class="badge ${flv}">${esc(LEVEL_ZH[flv] || flv)}</span>
          <span class="score ${flv}">${esc(String(Math.round(f.score || 0)))}</span></td>
      <td>
        <div class="regcell ${rc}">
          <div class="regbar"><i style="width:${f.regularity == null ? 0 : f.regularity}%"></i></div>
          <span class="regnum">${regText(f.regularity)}</span>
        </div>
        <div class="regsub">${sub.join(' · ') || (f.note ? esc(f.note) : esc(T('reg_noeval')))}</div>
      </td>
      <td><span class="cname">${esc(f.name)}<small>PID ${f.pid} · ${esc(f.signature_zh)}</small></span>${netProcProvenance(f)}</td>
      <td>
        <div class="remote mono">${esc(f.rip)}:${f.rport}</div>
        <div class="rsub">${tags.join('')}</div>
      </td>
      <td>
        <div class="mono bytes">↑${esc(fmtBytes(f.bytes_out))} ↓${esc(fmtBytes(f.bytes_in))}</div>
        <div class="rsub">${esc(Tn('conn_stat', { a: f.live_conns, b: f.conn_events, c: f.byte_events }))}</div>
      </td>
      <td>
        <div class="hits">${chips || `<span class="hit none">${esc(T('no_rule_hit'))}</span>`}</div>
        <div class="verdict">${esc(verdictText(f.verdict))}</div>
      </td>
    </tr>`;
  }).join(''));
}

function renderNetNotes(net) {
  const hist = (net.history || [])[0];
  const notes = [T('note_method'), T('note_streams')];
  if (!net.estats) {
    notes.push(Tn('note_estats_off', { why: esc(net.estats_note || '') }));
  }
  if (hist) {
    notes.push(Tn('note_history', {
      t: esc(hist.started_at), d: esc(durLabel(hist.duration)),
      f: hist.flows, r: hist.regular, c: hist.critical, h: hist.high,
    }));
  }
  notes.push(Tn('note_bounds', { s: net.sample_interval }));
  setHTML('#netNotes', notes.map((n) => `<div class="netnote">${n}</div>`).join(''));
}

/* ---------------------------- 网络详情 ---------------------------- */
async function openNetDetail(key) {
  $('#drawer').classList.add('show');
  $('#mask').classList.add('show');
  $('#dName').textContent = '加载中…';
  $('#dSub').textContent = '';
  $('#dBody').innerHTML = '<div style="color:var(--dim);padding:22px 0">正在读取网络流量详情…</div>';
  let d;
  try {
    d = await fetch('/api/net/flow?key=' + encodeURIComponent(key)).then((r) => r.json());
  } catch (e) {
    $('#dBody').innerHTML = '<div style="color:var(--crit)">读取失败</div>';
    return;
  }
  if (d.error) {
    $('#dName').textContent = d.error;
    $('#dBody').innerHTML = '';
    return;
  }
  renderNetDetail(d);
}

function renderNetDetail(d) {
  $('#dName').textContent = `${d.name} → ${d.rip}:${d.rport}`;
  $('#dSub').textContent = d.exe || `PID ${d.pid}`;

  const rc = regClass(d.regularity);
  const findHtml = (d.findings || []).map((f) => `
    <div class="dfind ${f.severity}">
      <div class="ft"><span class="badge ${f.severity}">${f.severity_zh}</span>
        [${esc(f.rule_id)}] ${esc(f.title)}</div>
      <div class="ev">${esc(f.evidence)}</div>
      ${f.advice ? `<div class="ad">${esc(f.advice)}</div>` : ''}
    </div>`).join('') || '<div style="color:var(--ok);font-size:12.5px">未命中任何网络规则</div>';

  const cs = d.conn_series, bs = d.byte_series, bk = d.buckets;
  const connBlock = cs
    ? `<div class="dsec"><h4>连接建立间隔（${cs.n} 个间隔，来自 ${cs.events} 次连接建立）</h4>
        ${intervalSvg(cs.intervals, cs.mean)}
        <div class="kvline">平均 ${esc(fmtPeriod(cs.mean))} · 中位 ${esc(fmtPeriod(cs.median))} ·
          抖动 ${esc(String(cs.jitter_pct))}% · 变异系数 ${esc(String(cs.cv))} ·
          极差 ${esc(fmtPeriod(cs.min))} ~ ${esc(fmtPeriod(cs.max))} ·
          规律性 <b>${esc(String(cs.regularity))}</b></div>
       </div>`
    : `<div class="dsec"><h4>连接建立间隔</h4>
        <div class="kvline dim">观测到的连接建立次数不足，无法给出间隔统计。</div></div>`;

  const byteBlock = bs
    ? `<div class="dsec"><h4>数据突发间隔（${bs.n} 个间隔，来自 ${bs.events} 次数据突发）</h4>
        ${intervalSvg(bs.intervals, bs.mean)}
        <div class="kvline">平均 ${esc(fmtPeriod(bs.mean))} · 抖动 ${esc(String(bs.jitter_pct))}% ·
          变异系数 ${esc(String(bs.cv))} · 规律性 <b>${esc(String(bs.regularity))}</b></div>
        ${d.byte_amounts && d.byte_amounts.length ? `
        <div class="kvline">每次突发的字节量（前 24 次）：
          <span class="mono">${d.byte_amounts.slice(0, 24).map((x) => esc(fmtBytes(x))).join('、')}</span></div>` : ''}
       </div>`
    : `<div class="dsec"><h4>数据突发间隔</h4>
        <div class="kvline dim">${d.byte_events ? '数据事件过少，样本不足以判断周期。'
          : '该连接期间没有观测到数据传输（或字节统计不可用）。'}</div></div>`;

  const bucketBlock = bk ? `
    <div class="dsec">
      <h4>周期性直方图（每格 ${esc(String(bk.width))} 秒）</h4>
      <div class="sparklabel">数据字节量</div>
      ${bucketSvg(bk.bytes, C.accent)}
      <div class="sparklabel">连接建立次数</div>
      ${bucketSvg(bk.conns, C.cyan)}
      <div class="kvline dim">心跳在图上表现为<b>等间距的尖峰</b>；
        若尖峰间距均匀、高度相近，说明周期性明显。</div>
    </div>` : '';

  const noteHtml = (d.notes || []).length
    ? `<div class="dsec"><h4>观测说明</h4>${d.notes.map((n) => `<div class="kvline">· ${esc(n)}</div>`).join('')}</div>`
    : '';

  $('#dBody').innerHTML = `
    <div class="dsec">
      <div class="netverdict ${d.level}">
        <div class="nvscore">${Math.round(d.score)}<small>风险分</small></div>
        <div class="nvreg ${rc}">
          <div class="nvnum">${regText(d.regularity)}<small>规律性</small></div>
        </div>
        <div class="nvtext">
          <b>${esc(LEVEL_ZH[d.level] || LEVEL_ZH.clean)} · ${esc(d.verdict)}</b>
          <div class="kvline">${d.regularity_source ? '证据来源：' + esc(d.regularity_source) : '无可评估的时序证据'}
            ${d.avg_interval != null ? ' · 平均周期 ' + esc(fmtPeriod(d.avg_interval)) : ''}
            ${d.jitter_pct != null ? ' · 抖动 ' + esc(String(d.jitter_pct)) + '%' : ''}</div>
        </div>
      </div>
    </div>

    <div class="dsec"><h4>命中规则（${(d.findings || []).length}）</h4>${findHtml}</div>

    ${bucketBlock}
    ${connBlock}
    ${byteBlock}

    <div class="dsec">
      <h4>远端端点</h4>
      <dl class="kv">
        <dt>地址</dt><dd class="mono">${esc(d.rip)}:${d.rport}</dd>
        <dt>地址归属</dt><dd>${esc(d.ip_scope_zh)}</dd>
        <dt>端口分类</dt><dd>${esc(d.port_class === 'silverfox' ? '银狐公开报告点名的 C2 端口段'
          : d.port_class === 'abused' ? '常被远控滥用的端口'
          : d.port_class === 'common' ? '常见服务端口' : '非标准端口')}</dd>
        <dt>命中 C2 清单</dt><dd>${d.ioc_ip ? '<span style="color:var(--crit)">是</span>' : '否'}</dd>
        <dt>端点风险</dt><dd>${Math.round(d.endpoint_score)} 分
          ${(d.endpoint_why || []).length ? '<br><span class="dim">' + d.endpoint_why.map(esc).join('；') + '</span>' : ''}</dd>
      </dl>
    </div>

    <div class="dsec">
      <h4>本机进程</h4>
      <dl class="kv">
        <dt>进程 / PID</dt><dd>${esc(d.name)} / ${d.pid}</dd>
        <dt>路径</dt><dd class="mono">${esc(d.exe || '—')}</dd>
        <dt>数字签名</dt><dd>${esc(d.signature_zh)}</dd>
        <dt>进程风险</dt><dd>${esc(LEVEL_ZH[d.proc_level] || d.proc_level)} · ${Math.round(d.proc_score)} 分
          ${d.proc_untrusted ? '<span style="color:var(--high)">（签名不可信）</span>' : ''}</dd>
        <dt>父进程</dt><dd>${esc(d.parent_name || '—')}${d.ppid ? ` <span class="dim">(PID ${d.ppid})</span>` : ''}</dd>
        <dt>进程目录</dt><dd class="mono">${esc(d.proc_dir || '—')}</dd>
        <dt>运行账户</dt><dd>${esc(d.proc_user || '—')}</dd>
        <dt>启动时间</dt><dd>${d.proc_ctime ? esc(new Date(d.proc_ctime * 1000).toLocaleString()) : '—'}</dd>
        <dt>命令行</dt><dd class="mono cmd">${esc(d.proc_cmdline || '—')}</dd>
        <dt>UDP 端口</dt><dd class="mono">${(d.udp_ports || []).join('、') || '—'}</dd>
      </dl>
    </div>

    ${netModSection(d)}

    <div class="dsec">
      <h4>观测统计</h4>
      <dl class="kv">
        <dt>连接实例数</dt><dd>${d.instances} 个（当前存活 ${d.live_conns} 条）</dd>
        <dt>计数重置次数</dt><dd>${d.resets} 次${d.resets ? '<span class="dim">（四元组被新连接复用，属正常）</span>' : ''}</dd>
        <dt>累计流量</dt><dd>↑ ${esc(fmtBytes(d.bytes_out))}　↓ ${esc(fmtBytes(d.bytes_in))}</dd>
        <dt>静默比例</dt><dd>${Math.round((d.idle_ratio || 0) * 100)}%
          <span class="dim">（心跳型应为高静默 + 离散突发）</span></dd>
        <dt>样本置信度</dt><dd>${Math.round((d.regularity_confidence || 0) * 100)}%
          ${d.resolution_limited ? '<span style="color:var(--high)">· 间隔接近采样精度，可靠性下降</span>' : ''}</dd>
      </dl>
    </div>

    ${noteHtml}`;
}

/* ---------------------------- 系统制品 */
function renderArtifacts() {
  if (!STATE) return;
  let list = STATE.artifacts.slice();
  if (ART_FILTER !== 'all') list = list.filter((a) => a.kind === ART_FILTER);
  $('#artInfo').textContent = `${list.length} 项`;
  $('#artEmpty').classList.toggle('show', list.length === 0);

  setHTML('#artList', list.map((a) => {
    const open = openArt.has(a.id) ? ' open' : '';
    const fs = a.findings.map((f) => `
      <div class="finding">
        <div class="ft"><span class="badge ${f.severity}">${esc(LEVEL_ZH[f.severity] || f.severity_zh)}</span>
          [${esc(f.rule_id)}] ${esc(ruleTitle(f))}</div>
        <div class="ev">${esc(f.evidence)}</div>
        ${f.advice ? `<div class="ad">${esc(f.advice)}</div>` : ''}
      </div>`).join('');
    const alv = LEVEL_ORDER[a.level] != null ? a.level : 'clean';
    return `<div class="artcard ${alv}${open}" data-aid="${esc(a.id)}">
      <div class="arthead">
        <span class="artkind">${esc(KIND_ZH[a.kind] || a.kind)}</span>
        <h3>${esc(a.title)}</h3>
        <span class="badge ${alv}">${esc(LEVEL_ZH[alv] || alv)} · ${esc(String(a.score == null ? 0 : a.score))}</span>
      </div>
      <div class="artsub">${esc(a.subtitle || '')}</div>
      <div class="artbody">${fs}</div>
    </div>`;
  }).join(''));
}

/* ---------------------------- 告警 */
function renderAlerts() {
  if (!STATE) return;
  const list = STATE.alerts;
  $('#alertEmpty').classList.toggle('show', list.length === 0);
  setHTML('#alertList', list.map((a) => {
    const rules = (a.rules || []).map((r) => `
      <div class="alarm-rule">[${esc(r.id)}] ${esc(ruleTitle({ rule_id: r.id, title: r.title }))}
        <div class="ev">${esc(r.evidence)}</div>
        ${r.advice ? `<div class="alarm-adv">${esc(r.advice)}</div>` : ''}</div>`).join('');
    return `<div class="alertitem ${a.level}${a.resolved ? ' resolved' : ''}${a.net ? ' netalert' : ''}${a.watch ? ' watchalert' : ''}"
        ${a.net_key ? `data-nkey="${esc(a.net_key)}"` : ''}>
      <div class="alarm-head">
        <time>${esc(a.time)}</time>
        <span class="badge ${a.resolved ? 'clean' : (LEVEL_ORDER[a.level] != null ? a.level : 'clean')}">${esc(a.resolved ? T('alert_resolved') : (LEVEL_ZH[a.level] || LEVEL_ZH.clean))}</span>
        <b>${esc(a.name)}</b>
        ${a.pid ? `<span class="mono" style="color:var(--dim)">PID ${a.pid}</span>` : ''}
        ${a.net ? '<span class="nettag">网络</span>' : ''}
        ${a.watch ? `<span class="nettag">文件监控</span>` : ''}
        ${a.resolved
          ? `<span class="logtag resolved">${esc(T('alert_resolved'))}</span>`
          : (a.from_log ? `<span class="logtag">${esc(T('alert_from_log'))}</span>` : '')}
      </div>
      ${a.exe ? `<div class="artsub">${esc(a.exe)}</div>` : ''}
      <div class="alarm-rules">${rules}</div>
    </div>`;
  }).join(''));
}

/* ---------------------------- 安全状态 */
// 已知项由 /api/state 一并返回（见 renderSecurity 里的 STATE.whitelist）。
// 这里只负责立即拉一次最新状态，让刚增删的条目马上可见。
function refreshWhitelist() {
  poll();
}

function renderSecurity() {
  const sec = STATE && STATE.security;
  if (!sec) return;
  const it = sec.integrity || {};
  const itCls = it.status === 'ok' ? '' : (it.status === 'changed' || it.status === 'baseline_lost' ? 'bad'
    : (it.status === 'first_run' ? 'info' : 'warn'));
  const itIcon = it.status === 'ok' ? '✓' : (it.status === 'changed' || it.status === 'baseline_lost' ? '⚠' : '•');

  const changed = (it.changed || []).concat(it.added || [], it.removed || []);

  $('#secChecked').textContent = sec.bind ? `监听 ${sec.bind}` : '';

  // 已知项管理卡片
  const wl = STATE.whitelist || { entries: [] };
  const ent = wl.entries || [];
  const badGuard = ent.filter((e) => !e.guard_ok).length;
  const legacy = Number(wl.legacy_rule_only || 0);
  const invalid = Number(wl.invalid || 0);
  const wlCard = `
    <div class="seccard ${badGuard || legacy || invalid ? 'warn' : ''}">
      <h5>${esc(T('wl_title'))}</h5>
      <div class="big">${ent.length} 条${badGuard ? ` · ${badGuard} 条守卫失效` : ''}${
        legacy ? ` · ${legacy} 条已停用` : ''}${invalid ? ` · ${invalid} 条未通过校验` : ''}</div>
      ${legacy ? `<div class="sub" style="color:var(--high)">⚠ ${Tn('wl_legacy', { n: legacy })}</div>` : ''}
      ${invalid ? `<div class="sub" style="color:var(--high)">⚠ ${Tn('wl_invalid', { n: invalid })}</div>` : ''}
      ${sec.whitelist_suspended ? `<div class="sub" style="color:var(--high)">⚠ ${esc(T('wl_suspended'))}</div>` : ''}
      ${ent.length ? `<div class="sub">${
        ent.map((e) => `<div class="wlrow">
            <code>${esc(e.rule_id)}</code> ${esc(e.match.type)}:${esc((e.match.value || '').slice(0, 34))}
            ${e.guard && e.guard.file
              ? `<span class="guardtag ${e.guard_ok ? 'ok' : 'bad'}">${
                  e.guard_ok ? '哈希一致' : (e.guard_exists ? '文件已变化' : '文件不存在')}</span>`
              : ''}
            <button class="btn mini" data-wlrm="${esc(e.id)}">移除</button>
          </div>`).join('')
      }</div>` : '<div class="sub">' + esc(T('wl_none')) + '</div>'}
      <div class="sub" style="margin-top:8px">${T('wl_note')}</div>
    </div>`;

  // ⚠️ 「移除已知项」的监听**不在这里绑** —— 见 DOMContentLoaded 里的委托绑定。
  //    原先这里对 [data-wlrm] 逐个 addEventListener，但紧随其后就
  //    `$('#secBox').innerHTML = ...` 换掉了整片节点，监听器随旧节点一起被丢弃，
  //    按钮点了没反应（红队 F-010）。委托给不动的 #secBox 才不受重绘影响。

  const secHtml = `
    <div class="seccard ${itCls}">
      <h5>${esc(T('sec_integrity'))}</h5>
      <div class="big">${itIcon} ${esc(it.status_zh || '校验中…')}</div>
      <div class="sub">${Tn('sec_int_sub', {
        n: esc(it.checked || 0), t: esc(it.baseline_time || '—') })}</div>
      <div class="sub" style="margin-top:8px;border-top:1px solid var(--border);padding-top:8px">
        ${Tn('sec_int_self', { pid: esc(sec.self_pid || '—'),
                                n: esc(sec.own_children || 0) })}
      </div>
      ${changed.length ? `<div class="chg">${changed.slice(0, 8).map(esc).join('<br>')}</div>
        <div class="acts"><button class="btn" id="btnAcceptIntegrity">${esc(T('sec_int_btn'))}</button></div>` : ''}
      <div class="sub" style="margin-top:7px">${esc(T('sec_int_note'))}</div>
    </div>

    <div class="seccard info">
      <h5>${esc(T('sec_expose'))}</h5>
      <div class="big">${esc(T('sec_expose_ok'))}</div>
      <div class="sub">${Tn('sec_expose_sub', { a: esc(sec.bind || '—'),
        b: esc(sec.loopback_only ? T('sec_expose_loop') : T('sec_expose_bad')) })}</div>
    </div>

    <div class="seccard">
      <h5>${esc(T('sec_flow'))}</h5>
      <div class="big">${esc(T('sec_flow_ok'))}</div>
      <div class="sub">${Tn('sec_flow_sub', { eg: esc(sec.egress || '') })}</div>
    </div>

    <div class="seccard">
      <h5>${esc(T('sec_write'))}</h5>
      <div class="big">${esc(sec.token_enabled ? T('sec_write_on') : T('sec_write_off'))}</div>
      <div class="sub"><ul>${(sec.post_guards || []).map((g) => `<li>${esc(g)}</li>`).join('')}</ul></div>
      <div class="sub" style="margin-top:7px">${esc(T('sec_write_note'))}</div>
    </div>

    <div class="seccard info">
      <h5>${esc(T('sec_source'))}</h5>
      <div class="big">${esc(Tn('sec_source_big', { n: sec.rule_count || 0,
        v: sec.ioc_version || '', ver: sec.app_version_line || '—' }))}</div>
      <div class="sub">${esc(T('sec_source_sub'))}<ul>${
        (sec.ioc_sources || []).map((s) => `<li>${esc(s)}</li>`).join('')}</ul></div>
    </div>
    ${wlCard}`;
  setHTML('#secBox', secHtml);

  const b = $('#btnAcceptIntegrity');
  if (b && !b.__sfBound) {
    b.__sfBound = true;
    b.addEventListener('click', async () => {
      const ok = await confirmBox({
        title: T('sec_accept_title'),
        body: T('sec_accept_body'),
        okText: T('sec_accept_ok'),
      });
      if (!ok) return;
      const r = await api('/api/integrity/accept', { confirm: 'REBUILD-BASELINE' });
      toast(r.msg, r.ok ? 'ok' : 'err');
      poll();
    });
  }
}

/* ---------------------------- 受监控的文件 / 目录（2026-10-07 新增）
   数据来自 /api/state 的 STATE.watch（配置）与 STATE.watch_state（上一次比对结果）。

   ⚠️ 两个已经踩过的坑，这里必须避开：
     1. **不能逐个绑监听。** renderSecurity 那一块踩过（红队 F-010）：
        每次渲染都用 innerHTML 换掉整片节点，监听器随旧节点一起被丢弃，
        按钮点了没反应、且不报任何错。这里统一事件委托到 #watchBox 上，
        而 #watchBox 这个元素本身在整个会话里不会被替换。
     2. **数据必须随 /api/state 一起下发。** poll() 是整体替换 STATE，
        任何"单独 fetch 后挂在 STATE 上"的字段都会被下一轮冲掉（实测踩过）。 */
/* ---------------------------- 开发者白名单（开发者模式专用） */
function renderDevTrust() {
  const head = $('#devTrustHead'), box = $('#devTrustBox');
  if (!head || !box) return;
  const on = !!(STATE && STATE.settings && STATE.settings.dev_mode);
  if (!on) {
    head.style.display = 'none';
    box.style.display = 'none';
    return;
  }
  head.style.display = '';
  box.style.display = '';
  const dt = STATE.dev_trust || {};
  const entries = dt.entries || [];
  const types = dt.match_types || [];
  const cntEl = $('#devTrustCount');
  if (cntEl) cntEl.textContent = entries.length ? entries.length + ' 条' : '';
  const labelOf = (t) => {
    const f = types.find((x) => x.type === t);
    return f ? f.label : t;
  };
  const rows = entries.map((e) => `<tr>
      <td><code>${esc(labelOf((e.match || {}).type))}</code></td>
      <td><div class="wpathline" style="white-space:normal">${esc((e.match || {}).value || '')}</div>
          ${e.note ? `<div class="wstatus">${esc(e.note)}</div>` : ''}</td>
      <td class="wact"><button class="btn mini" data-dtrm="${esc(e.id)}">移除</button></td>
    </tr>`).join('');
  const opts = types.map((t) => `<option value="${esc(t.type)}">${esc(t.label)}</option>`).join('');
  setHTML(box, `
    <div class="wcard">
      <div class="wsub">开发者模式已开启：命中的程序会被<b>整程序信任</b>（全部发现不计分、不标记、不告警）。仅对自己确认安全的开发工具使用。</div>
      <div class="wadd">
        <select id="devTrustType" style="padding:7px 9px;border-radius:8px;border:1px solid var(--border);background:var(--panel);color:var(--fg);font-size:12.5px">${opts}</select>
        <input type="text" id="devTrustValue" placeholder="例如 D:\\Tools\\myapp\\myapp.exe 或 python.exe" autocomplete="off" spellcheck="false">
        <input type="text" id="devTrustNote" placeholder="备注（可选）" autocomplete="off" style="max-width:160px">
        <button class="btn primary" id="btnDevTrustAdd">加入</button>
      </div>
      ${entries.length ? `<table class="wtable"><thead><tr><th>匹配方式</th><th>匹配内容 / 备注</th><th class="wact">操作</th></tr></thead><tbody>${rows}</tbody></table>`
        : `<div class="wnone">还没有开发者白名单条目。可在上面手动添加，或在进程详情里点「加入开发者白名单」。</div>`}
      <div class="wnote">条目保存在数据目录 dev_trust.json，只在「开发者模式」开启时生效；关闭开发者模式后立即失效（条目保留）。</div>
    </div>`);
}

function renderWatch() {
  const box = $('#watchBox');
  if (!box) return;
  const cfg = STATE.watch || {};
  const st = STATE.watch_state || {};
  const targets = cfg.targets || [];
  const byId = {};
  (st.targets || []).forEach((r) => { byId[r.id] = r; });
  const log = STATE.auditlog || {};
  const s = STATE.summary || {};

  const cntEl = $('#watchCount');
  if (cntEl) cntEl.textContent = targets.length ? `${targets.length} 个目标` : '';

  const statusOf = (r) => {
    if (!r) return '';
    if (r.status === 'missing') return T('watch_st_missing');
    if (r.status === 'reparse') return T('watch_st_reparse');
    if (r.status === 'disabled') return T('watch_st_disabled');
    if (r.note) return T('watch_st_nobase');
    return '';
  };

  const rows = targets.map((t) => {
    const r = byId[t.id] || {};
    const notes = [];
    const sm = statusOf(r);
    if (sm) notes.push(sm);
    if (r.too_big) notes.push(Tn('watch_over_big', { n: r.too_big }));
    if (r.truncated) notes.push(Tn('watch_over_trunc', { n: r.truncated }));
    const bad = (r.changed || 0) + (r.added || 0) + (r.removed || 0);
    const diff = bad
      ? `<b class="wbad">${esc(Tn('watch_diff', { c: r.changed || 0, a: r.added || 0,
                                                   r: r.removed || 0 }))}</b>`
      : '<span class="wok">—</span>';
    return `<tr>
      <td><div class="wlabel">${esc(t.label || '')}</div>
        <div class="wpathline" title="${esc(t.path || '')}">${esc(t.path || '')}</div>
        ${notes.length ? `<div class="wstatus">${notes.map(esc).join(' · ')}</div>` : ''}</td>
      <td class="wnum">${esc(Tn('watch_files', { n: r.files || 0 }))}</td>
      <td class="wnum">${diff}</td>
      <td class="wact"><button class="btn mini" data-wrm="${esc(t.id)}">${
        esc(T('watch_remove'))}</button></td>
    </tr>`;
  }).join('');

  const watchHtml = `
    <div class="wcard">
      <div class="wsub">${esc(T('watch_sub'))}</div>
      <div class="wadd">
        <input type="text" id="wPath" placeholder="${esc(T('watch_ph'))}"
               autocomplete="off" spellcheck="false">
        <label class="wchk"><input type="checkbox" id="wRec" checked>
          ${esc(T('watch_recursive'))}</label>
        <button class="btn primary" id="btnWatchAdd">${esc(T('watch_add'))}</button>
      </div>
      ${cfg.corrupt ? `<div class="warnbox">监控配置文件已损坏，已拒绝写入 ——
        这样至少不会用一张空表覆盖掉你原有的监控目标。</div>` : ''}
      ${targets.length ? `<table class="wtable">
        <thead><tr>
          <th>${esc(T('watch_col_path'))}</th>
          <th class="wnum">${esc(T('watch_col_files'))}</th>
          <th class="wnum">${esc(T('watch_col_diff'))}</th>
          <th class="wact">${esc(T('watch_col_act'))}</th>
        </tr></thead><tbody>${rows}</tbody></table>`
        : `<div class="wnone">${esc(T('watch_none'))}</div>`}
      <div class="wacts">
        <button class="btn" id="btnWatchAccept">${esc(T('watch_rebuild'))}</button>
        <button class="btn" id="btnWatchCheck">${esc(T('watch_recheck'))}</button>
      </div>
      <div class="wlog"><b>${esc(T('sec_log'))}</b>：
        <code>${esc(log.path || '')}</code>
        ${log.exists ? `· ${(log.bytes / 1024).toFixed(1)} KB` : '（尚未产生）'}
        ${s.alerts_from_log ? `· 本次已从日志还原 ${s.alerts_from_log} 条历史记录` : ''}
      </div>
      <div class="wnote">${T('watch_note')}</div>
      <div class="wnote">${T('sec_log_note')}</div>
    </div>`;
  setHTML(box, watchHtml);
}

async function onWatchClick(ev) {
  const rm = ev.target.closest('[data-wrm]');
  if (rm) {
    const ok = await confirmBox({
      title: T('watch_remove'),
      body: '移除后不再监控该路径，它的基线记录也会一并删除。之后它再被改动就不会告警了。',
      okText: T('watch_remove'),
    });
    if (!ok) return;
    const r = await api('/api/watch/remove', { id: rm.dataset.wrm });
    toast(r.msg, r.ok ? 'ok' : 'err');
    poll();
    return;
  }
  if (ev.target.id === 'btnWatchAdd') {
    const el = $('#wPath');
    const p = (el && el.value ? el.value : '').trim();
    if (!p) { toast('请先填写要监控的路径', 'err'); return; }
    const rec = $('#wRec') ? $('#wRec').checked : true;
    const r = await api('/api/watch/add', { path: p, recursive: rec });
    toast(r.msg, r.ok ? 'ok' : 'err');
    if (r.ok && el) el.value = '';
    poll();
    return;
  }
  if (ev.target.id === 'btnWatchAccept') {
    const ok = await confirmBox({
      title: T('watch_rebuild'),
      body: '会把当前状态整体记为「已知正常」，此后新的改动才会再次告警。'
          + '如果你并不确定这些改动是谁做的，请先点「导出报告」留证。',
      okText: '确认', danger: false,
    });
    if (!ok) return;
    const r = await api('/api/watch/accept');
    toast(r.msg, r.ok ? 'ok' : 'err');
    poll();
    return;
  }
  if (ev.target.id === 'btnWatchCheck') {
    const r = await api('/api/watch/check');
    toast(r.msg, r.ok ? 'ok' : 'err');
    return;
  }
}

/* ---------------------------- 规则 / IOC */
async function loadRules() {
  RULES_LOADED = true;
  try {
    const [rr, ii] = await Promise.all([
      fetch('/api/rules').then((r) => r.json()),
      fetch('/api/iocs').then((r) => r.json()),
    ]);
    $('#ruleCount').textContent = Tn('count_items', { a: rr.length, b: rr.length })
      .split(' / ')[0] + ' 条';
    $('#ruleList').innerHTML = rr.map((r) => `
      <div class="rulerow">
        <span class="rid">${esc(r.rule_id)}</span>
        <div>
          <div class="rt"><span class="badge ${r.severity}">${esc(LEVEL_ZH[r.severity] || r.severity_zh)}</span>
            ${esc(ruleTitle({ rule_id: r.rule_id, title: r.title }))}</div>
          <div class="rd">${esc(r.desc)}</div>
        </div>
      </div>`).join('');

    $('#iocVer').textContent = 'v' + ii.version;
    const grp = (key, arr, bad) => arr && arr.length ? `
      <div class="iocgrp"><h4>${esc(T(key))}</h4>
        <div class="items">${arr.map((x) =>
          `<code class="${bad ? 'bad' : ''}">${esc(x)}</code>`).join('')}</div>
      </div>` : '';
    $('#iocBox').innerHTML =
      grp('ioc_domains', ii.domains, true) +
      grp('ioc_ips', ii.ips, true) +
      grp('ioc_ports', ii.ports, true) +
      grp('ioc_filenames', ii.filenames, true) +
      grp('ioc_tasks', ii.task_names, true) +
      grp('ioc_signers', ii.signers, true) +
      grp('ioc_drivers', ii.drivers, true) +
      grp('ioc_hosts', ii.hosts_targets, true) +
      grp('ioc_reg', ii.reg_keys, true) +
      `<div class="iocgrp"><h4>${esc(T('ioc_sources'))}</h4>
         <ul class="ioc-src">${(ii.sources || []).map((s) => `<li>${esc(s)}</li>`).join('')}</ul>
       </div>`;
  } catch (e) {
    RULES_LOADED = false;
  }
}

/* ---------------------------- 详情抽屉 */
async function openDetail(pid) {
  $('#drawer').classList.add('show');
  $('#mask').classList.add('show');
  $('#dName').textContent = T('d_loading');
  $('#dSub').textContent = '';
  $('#dBody').innerHTML = `<div style="color:var(--dim);padding:22px 0">${esc(T('d_reading'))}</div>`;
  let d;
  try {
    d = await fetch('/api/detail?pid=' + pid).then((r) => r.json());
  } catch (e) {
    $('#dBody').innerHTML = `<div style="color:var(--crit)">${esc(T('d_readfail'))}</div>`;
    return;
  }
  if (d.error) { $('#dName').textContent = d.error; $('#dBody').innerHTML = ''; return; }

  const p = d.process, h = d.hashes || {}, dt = d.detail || {};
  $('#dName').textContent = p.name;
  $('#dSub').textContent = p.exe || T('d_path_unreadable');

  const findHtml = (p.findings || []).map((f) => `
    <div class="dfind ${f.severity}">
      <div class="ft"><span class="badge ${f.severity}">${esc(LEVEL_ZH[f.severity] || f.severity_zh)}</span>
        [${esc(f.rule_id)}] ${esc(ruleTitle(f))}</div>
      <div class="ev">${esc(f.evidence)}</div>
      ${f.advice ? `<div class="ad">${esc(f.advice)}</div>` : ''}
      <div class="facts">
        <button class="btn mini" data-known="${esc(f.rule_id)}" data-pid="${p.pid}">
          ${esc(T('act_known'))}</button>
        <span class="knownhint">${esc(T('known_hint'))}</span>
      </div>
    </div>`).join('') || `<div style="color:var(--ok);font-size:12.5px">${esc(T('no_rule_hit'))}</div>`;

  const chainHtml = (d.chain || []).map((c, i) => `
    ${i ? `<div class="arrow">${esc(T('chain_parent'))}</div>` : ''}
    <div class="node ${i === 0 ? 'cur' : ''}">
      <span class="pid">${c.pid}</span><b>${esc(c.name)}</b>
      <span class="px" title="${esc(c.exe)}">${esc(c.exe)}</span>
    </div>`).join('');

  const conns = (p.connections || []);
  const connHtml = conns.length ? conns.map((c) => `
    <div class="connrow"><span class="st">${esc(c.status || '')}</span>
      <span>${esc(c.laddr || '')} → ${esc(c.raddr || '—')}</span></div>`).join('')
    : `<div style="color:var(--dim);font-size:12px">${esc(T('no_conn'))}</div>`;

  const mods = (dt.modules || []);
  const modHtml = mods.length
    ? mods.slice(0, 60).map((m) => `<div class="modrow">${esc(m.path)}</div>`).join('')
      + (mods.length > 60
          ? `<div class="modrow" style="color:var(--dim)">${esc(Tn('d_more_mods', { n: mods.length - 60 }))}</div>`
          : '')
    : `<div style="color:var(--dim);font-size:12px">${esc(dt.error || T('d_no_mods'))}</div>`;

  const sv = sigView(p);
  const startT = p.create_time ? new Date(p.create_time * 1000).toLocaleString('zh-CN') : '—';

  $('#dBody').innerHTML = `
    <div class="dsec">
      <h4>${esc(Tn('d_sec_rules_n', { n: (p.findings || []).length }))}</h4>
      ${findHtml}
    </div>

    <div class="dsec">
      <h4>${esc(T('d_actions'))}</h4>
      <div class="dact">
        <button class="btn" data-act="open" data-path="${esc(p.exe)}">${esc(T('act_open'))}</button>
        <button class="btn" data-act="copy" data-path="${esc(p.exe)}">${esc(T('act_copy'))}</button>
        ${p.exe ? `<button class="btn" data-act="defender" data-path="${esc(p.exe)}">Defender 扫描</button>` : ''}
        <button class="btn" data-act="mute" data-name="${esc(p.name)}">静音 1 小时</button>
        ${(STATE.settings && STATE.settings.dev_mode) ? `<button class="btn" data-act="devtrust" data-pid="${p.pid}"
          data-name="${esc(p.name)}" data-exe="${esc(p.exe || '')}" data-cmd="${esc(p.cmdline_str || '')}">加入开发者白名单</button>` : ''}
        ${p.pid > 4 ? `<button class="btn danger" data-act="kill" data-pid="${p.pid}"
          data-name="${esc(p.name)}">${esc(T('act_kill'))}</button>` : ''}
      </div>
    </div>

    <div class="dsec">
      <h4>${esc(T('d_basic'))}</h4>
      <dl class="kv">
        <dt>${esc(T('kv_pid'))}</dt><dd>${p.pid} / ${p.ppid || '—'}</dd>
        <dt>${esc(T('kv_parent'))}</dt><dd>${esc(p.parent_name || '—')}</dd>
        <dt>${esc(T('kv_user'))}</dt><dd>${esc(p.username || '—')}</dd>
        <dt>${esc(T('kv_start'))}</dt><dd>${esc(startT)}</dd>
        <dt>${esc(T('kv_cpu'))}</dt><dd>${dt.error ? '—'
          : `${dt.cpu || 0}% / ${dt.rss_mb || 0} MB`}</dd>
        <dt>${esc(T('kv_threads'))}</dt><dd>${dt.threads || '—'} / ${esc(dt.status || '—')}</dd>
      </dl>
    </div>

    <div class="dsec">
      <h4>${esc(T('d_cmd'))}</h4>
      <div class="modrow" style="white-space:pre-wrap">${
        esc(p.cmdline_str || (p.cmdline_denied
          ? T('d_cmd_denied')
          : (p.cmdline_loaded ? T('d_cmd_unreadable') : T('d_cmd_pending'))))}</div>
    </div>

    <div class="dsec">
      <h4>${esc(T('d_chain'))}</h4>
      <div class="chain">${chainHtml || '<div style="color:var(--dim);font-size:12px">—</div>'}</div>
    </div>

    <div class="dsec">
      <h4>${esc(T('d_sig'))}</h4>
      <dl class="kv">
        <dt>${esc(T('kv_sigresult'))}</dt><dd><span class="sig ${sv.cls}">${sv.mark} ${esc(sv.txt)}</span></dd>
        <dt>${esc(T('kv_signer'))}</dt><dd>${esc(sv.cn || '—')}</dd>
        <dt>${esc(T('kv_cn'))}</dt><dd>${esc((p.signature || {}).signer || '—')}</dd>
        <dt>${esc(T('kv_notafter'))}</dt><dd>${esc((p.signature || {}).notafter || '—')}</dd>
      </dl>
    </div>

    <div class="dsec">
      <h4>${esc(T('d_file'))}</h4>
      <dl class="kv">
        <dt>${esc(T('kv_size'))}</dt><dd>${h.size ? (h.size / 1048576).toFixed(2) + ' MB' : '—'}</dd>
        <dt>${esc(T('kv_mtime'))}</dt><dd>${esc(h.mtime || '—')}</dd>
        <dt>${esc(T('kv_magic'))}</dt><dd>${esc(h.magic || '—')}</dd>
        <dt>MD5</dt><dd>${esc(h.md5 || '—')}</dd>
        <dt>SHA-256</dt><dd>${esc(h.sha256 || '—')}</dd>
      </dl>
    </div>

    <div class="dsec">
      <h4>${esc(Tn('d_sec_net_n', { n: conns.length }))}</h4>
      <div class="connlist">${connHtml}</div>
    </div>

    <div class="dsec">
      <h4>${esc(Tn('d_sec_mods_n', { n: mods.length }))}</h4>
      <div class="modlist">${modHtml}</div>
    </div>`;
}

function closeDetail() {
  $('#drawer').classList.remove('show');
  $('#mask').classList.remove('show');
}

/* ---------------------------- 弹窗 */
let modalResolve = null;
function confirmBox({ title, body, okText = '确认', cancelText = '取消', danger = true, hideCancel = false }) {
  $('#mTitle').textContent = title;
  $('#mBody').innerHTML = body;
  $('#mOk').textContent = okText;
  $('#mOk').className = 'btn ' + (danger ? 'danger' : 'primary');
  $('#mCancel').textContent = cancelText;
  $('#mCancel').style.display = hideCancel ? 'none' : '';
  $('#modalMask').classList.add('show');
  $('#modalMask').setAttribute('aria-hidden', 'false');
  setTimeout(() => { try { $('#mOk').focus(); } catch (e) {} }, 30);
  return new Promise((res) => { modalResolve = res; });
}
// 与 confirmBox 同款弹窗，但带一个文本输入框（用于让用户写备注）。
// 确定返回输入内容（可能是空串），取消返回 null。
function promptBox({ title, body, okText = '确定', defaultValue = '', placeholder = '' }) {
  $('#mTitle').textContent = title;
  $('#mBody').innerHTML = body + `<div style="margin-top:11px">
    <input id="mInput" type="text" placeholder="${esc(placeholder)}"
      value="${esc(defaultValue)}"
      style="width:100%;box-sizing:border-box;padding:7px 9px;border-radius:7px;
             border:1px solid var(--border);background:var(--panel);
             color:var(--fg);font-size:12.5px;outline:none">
  </div>`;
  $('#mOk').textContent = okText;
  $('#mOk').className = 'btn primary';
  $('#modalMask').classList.add('show');
  setTimeout(() => { const el = $('#mInput'); if (el) el.focus(); }, 50);
  return new Promise((res) => {
    modalResolve = (v) => {
      const el = $('#mInput');
      res(v ? (el ? el.value : '') : null);
    };
  });
}

function closeModal(v) {
  $('#modalMask').classList.remove('show');
  $('#modalMask').setAttribute('aria-hidden', 'true');
  if (modalResolve) { modalResolve(v); modalResolve = null; }
}

/* ---------------------------- 事件绑定 */
document.addEventListener('DOMContentLoaded', () => {

  /* 设置面板兜底：即使 features.js 没加载，齿轮也能打开/关闭 */
  const _gear = document.getElementById('btnSettings');
  const _setMask = document.getElementById('setMask');
  if (_gear && _setMask) {
    _gear.addEventListener('click', () => _setMask.classList.add('show'));
    const _sc = document.getElementById('setClose');
    if (_sc) _sc.addEventListener('click', () => _setMask.classList.remove('show'));
    _setMask.addEventListener('click', (e) => {
      if (e.target === _setMask) _setMask.classList.remove('show');
    });
  }

  /* 语言初始化：先把静态文案按当前语言填好，再开始渲染 */
  rebuildLevels();
  rebuildKinds();
  applyStaticLang();
  syncLangToggle();
  $$('#langSeg button').forEach((b) => b.addEventListener('click', () => {
    setLang(b.dataset.lang);
  }));

  // 「移除已知项」—— 委托给 #secBox（它在整个会话里不被替换）。
  // 卡片内容是每次 renderSecurity() 重新生成的，逐个绑监听必然被丢掉。
  $('#secBox').addEventListener('click', async (ev) => {
    const el = ev.target.closest('[data-wlrm]');
    if (!el) return;
    ev.stopPropagation();
    const ok = await confirmBox({
      title: T('wl_remove_title'),
      body: `<p>${esc(T('wl_remove_body'))}</p>`,
      okText: T('wl_remove_ok'),
    });
    if (!ok) return;
    const r = await api('/api/whitelist/remove', { id: el.dataset.wlrm });
    toast(r.msg, r.ok ? 'ok' : 'err');
    await refreshWhitelist();
  });

  // 「受监控文件 / 目录」面板同理：卡片内容是每次 renderWatch() 重新生成的，
  // 逐个绑监听会被 innerHTML 一起丢掉（红队 F-010 的同一个坑，别再踩一次）。
  // 委托目标 #watchBox 本身在整个会话里不被替换。
  const wb = $('#watchBox');
  if (wb) wb.addEventListener('click', onWatchClick);

  // 「开发者白名单」面板：事件委托（#devTrustBox 本身不被替换）
  const dtb = $('#devTrustBox');
  if (dtb) dtb.addEventListener('click', async (e) => {
    const rm = e.target.closest('[data-dtrm]');
    if (rm) {
      const ok = await confirmBox({
        title: '移出开发者白名单',
        body: '<p>移除后该程序会重新参与检测。</p>',
        okText: '移出',
      });
      if (!ok) return;
      const r = await api('/api/dev/trust/remove', { id: rm.dataset.dtrm });
      toast(r.msg || (r.ok ? '已移除' : '失败'), r.ok ? 'ok' : 'err');
      if (r.ok) poll();
      return;
    }
    if (e.target.closest('#btnDevTrustAdd')) {
      const mt = ($('#devTrustType') || {}).value || '';
      const val = (($('#devTrustValue') || {}).value || '').trim();
      const note = (($('#devTrustNote') || {}).value || '').trim();
      if (!val) { toast('请填写匹配内容', 'err'); return; }
      const r = await api('/api/dev/trust/add', { match_type: mt, value: val, note });
      toast(r.msg || (r.ok ? '已加入开发者白名单' : '加入失败'), r.ok ? 'ok' : 'err');
      if (r.ok) poll();
    }
  });

  $$('.tab').forEach((t) => t.addEventListener('click', () => {
    $$('.tab').forEach((x) => {
      const on = x === t;
      x.classList.toggle('active', on);
      if (on) x.setAttribute('aria-current', 'page'); else x.removeAttribute('aria-current');
    });
    $$('.tabpane').forEach((x) => x.classList.remove('active'));
    t.classList.add('active');
    $('#pane-' + t.dataset.tab).classList.add('active');
    // 切页回到顶部：否则从规则页滚到底再切回进程页，会停在中段，
    // 用户看到的是半截 KPI + 半截表格。
    const _main = document.querySelector('main');
    if (_main) _main.scrollTop = 0;
    setPageMeta(t.dataset.tab);
    // 切到规则页时刷新已知项，保证刚增删的条目立即可见
    if (t.dataset.tab === 'rules') refreshWhitelist();
  }));

  $('#q').addEventListener('input', (e) => { FILTER.q = e.target.value; renderProcTable(); });
  $('#chkConn').addEventListener('change', (e) => { FILTER.onlyConn = e.target.checked; renderProcTable(); });

  $$('#segLevel button').forEach((b) => b.addEventListener('click', () => {
    $$('#segLevel button').forEach((x) => x.classList.remove('on'));
    b.classList.add('on');
    FILTER.level = b.dataset.lv;
    renderProcTable();
  }));

  const segView = $('#segView');
  if (segView) {
    segView.querySelectorAll('button').forEach((b) => b.addEventListener('click', () => {
      segView.querySelectorAll('button').forEach((x) => x.classList.remove('on'));
      b.classList.add('on');
      VIEW.tree = b.dataset.view === 'tree';
      renderProcTable();
    }));
  }
  const chkMerge = $('#chkMerge');
  if (chkMerge) chkMerge.addEventListener('change', () => {
    VIEW.merge = chkMerge.checked;
    renderProcTable();
  });
  const chkNew = $('#chkNew');
  if (chkNew) chkNew.addEventListener('change', () => {
    VIEW.newOnly = chkNew.checked;
    renderProcTable();
  });

  $$('#segArtKind button').forEach((b) => b.addEventListener('click', () => {
    $$('#segArtKind button').forEach((x) => x.classList.remove('on'));
    b.classList.add('on');
    ART_FILTER = b.dataset.kind;
    renderArtifacts();
  }));

  /* ---------- 网络监控：时长滑块 ---------- */
  // 拖动时先本地更新显示（不卡顿），停手 550ms 后才提交 —— 否则每移动一格
  // 就打一次接口，既浪费又会让会话被反复重开。
  $('#netSlider').addEventListener('input', (e) => {
    NET.touched = true;
    const stops = (STATE.net && STATE.net.duration_stops) || [30, 60, 120, 180, 300, 600, 900, 1800];
    const i = Number(e.target.value) || 0;
    const d = stops[i] || 120;
    $('#netDurVal').textContent = durLabel(d);
    $('#netDurHint').textContent = durHint(d);
    e.target.style.setProperty('--fill',
      (stops.length > 1 ? (i / (stops.length - 1)) * 100 : 0) + '%');
    $$('#netTicks span').forEach((sp, k) => sp.classList.toggle('on', k === i));
    clearTimeout(NET.timer);
    NET.timer = setTimeout(async () => {
      const r = await api('/api/net/duration', { duration: d });
      if (r.msg) toast(r.msg, r.ok ? 'ok' : 'err');
      poll();
    }, 550);
  });

  $('#netStart').addEventListener('click', async () => {
    const stops = (STATE.net && STATE.net.duration_stops) || [30, 60, 120, 180, 300, 600, 900, 1800];
    const d = stops[Number($('#netSlider').value)] || 120;
    const r = await api('/api/net/start', { duration: d });
    toast(r.msg || '已开始', r.ok ? 'ok' : 'err');
    poll();
  });

  $('#netStop').addEventListener('click', async () => {
    const r = await api('/api/net/stop');
    toast(r.msg || '已停止', r.ok ? 'ok' : 'err');
    poll();
  });

  $$('#segNet button').forEach((b) => b.addEventListener('click', () => {
    $$('#segNet button').forEach((x) => x.classList.remove('on'));
    b.classList.add('on');
    NET.filter = b.dataset.nf;
    renderNet();
  }));

  $('#netQ').addEventListener('input', (e) => { NET.q = e.target.value; renderNetTable(STATE.net); });
  $('#chkNetBytes').addEventListener('change', (e) => {
    NET.onlyBytes = e.target.checked; renderNetTable(STATE.net);
  });

  $$('#netTable thead th').forEach((th) => th.addEventListener('click', () => {
    const k = th.dataset.nsort;
    if (!k) return;
    if (NET.sort.key === k) NET.sort.dir *= -1;
    else { NET.sort.key = k; NET.sort.dir = -1; }
    renderNetTable(STATE.net);
  }));

  $('#netBody').addEventListener('click', (e) => {
    const tr = e.target.closest('tr[data-nkey]');
    if (tr) openNetDetail(tr.dataset.nkey);
  });

  $('#netTicks').addEventListener('click', (e) => {
    const sp = e.target.closest('span[data-i]');
    if (!sp) return;
    const sl = $('#netSlider');
    sl.value = sp.dataset.i;
    sl.dispatchEvent(new Event('input'));
  });

  // 告警时间线里点网络告警 → 直接打开对应流量详情
  $('#alertList').addEventListener('click', (e) => {
    const it = e.target.closest('.alertitem');
    if (!it) return;
    const k = it.dataset.nkey;
    if (k) { $$('.tab').forEach((x) => { x.classList.remove('active'); x.removeAttribute('aria-current'); });
      $$('.tabpane').forEach((x) => x.classList.remove('active'));
      const netTab = $('.tab[data-tab="net"]');
      netTab.classList.add('active');
      netTab.setAttribute('aria-current', 'page');
      $('#pane-net').classList.add('active');
      setPageMeta('net');
      const _m = document.querySelector('main');
      if (_m) _m.scrollTop = 0;
      openNetDetail(k); }
  });

  $$('table.grid thead th').forEach((th) => th.addEventListener('click', () => {
    const k = th.dataset.sort;
    if (!k) return;
    if (SORT.key === k) SORT.dir *= -1;
    else { SORT.key = k; SORT.dir = -1; }
    renderProcTable();
  }));

  $('#procBody').addEventListener('click', (e) => {
    const tg = e.target.closest('[data-toggle],[data-group]');
    if (tg) {
      e.stopPropagation();
      if (tg.dataset.group) {
        const k = tg.dataset.group;
        if (MERGED_OPEN.has(k)) MERGED_OPEN.delete(k); else MERGED_OPEN.add(k);
      } else {
        const pid = Number(tg.dataset.toggle);
        if (TREE_COLLAPSED.has(pid)) TREE_COLLAPSED.delete(pid);
        else TREE_COLLAPSED.add(pid);
      }
      renderProcTable();
      return;
    }
    const tr = e.target.closest('tr[data-pid]');
    if (tr) openDetail(Number(tr.dataset.pid));
  });

  $('#artList').addEventListener('click', (e) => {
    const card = e.target.closest('.artcard');
    if (!card) return;
    const id = card.dataset.aid;
    if (openArt.has(id)) openArt.delete(id); else openArt.add(id);
    card.classList.toggle('open');
  });

  $('#dClose').addEventListener('click', closeDetail);
  $('#mask').addEventListener('click', closeDetail);

  $('#dBody').addEventListener('click', async (e) => {
    // 注意顺序：'标记为已知项' 按钮没有 data-act，
    // 若先做 closest('button[data-act]') 的判空返回，这段代码永远到不了。
    const kb = e.target.closest('[data-known]');
    if (kb) {
      const ruleId = kb.dataset.known;
      const pid = Number(kb.dataset.pid);
      const s = await api('/api/whitelist/suggest', { pid, rule_id: ruleId });
      if (!s.ok) { toast(s.msg || '无法生成已知项', 'err'); return; }
      const sg = s.suggest;
      const hasGuard = !!(sg.guard && sg.guard.file);
      const note = await promptBox({
        title: '标记为已知项',
        body: `<div class="danger-note">⚠️ 只在你<b>确认这条告警是预期的</b>时才这样做。
            若你不清楚它为什么出现，请先去查证 —— 把它标记掉会让真正的攻击也静默。</div>
          <p><b>规则</b>：<code>${esc(sg.rule_id)}</code></p>
          <p><b>匹配条件</b>：${esc(sg.match.type)} = <code>${esc(sg.match.value)}</code></p>
          <p><b>守卫文件</b>：${hasGuard
            ? `<code>${esc(sg.guard.file)}</code><br>
               <span style="font-size:11.5px;color:var(--dim)">已绑定当前哈希；
               该文件一旦被改动，这条忽略会立即失效、告警自动回来。</span>`
            : '<span style="color:var(--high)">未找到可绑定的文件 —— 忽略范围较大，请谨慎。</span>'}</p>`,
        okText: '确认标记',
        placeholder: '为什么它是正常的？（写一句备注，日后你能看懂）',
      });
      if (note === null) return;
      const r = await api('/api/whitelist/add', {
        // ⚠️ 必须带 pid：服务端要据此断言"这条已知项只命中这一个对象"，
        //    否则一条宽条件就能把某条规则对所有对象关掉（红队 F-001）。
        rule_id: sg.rule_id, match: sg.match, guard: sg.guard, note,
        pid,
      });
      toast(r.msg, r.ok ? 'ok' : 'err');
      await refreshWhitelist();
      closeDetail();
      return;
    }

    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const act = btn.dataset.act;

    if (act === 'open') {
      const r = await api('/api/open', { path: btn.dataset.path });
      toast(r.msg, r.ok ? 'ok' : 'err');
    } else if (act === 'copy') {
      try { await navigator.clipboard.writeText(btn.dataset.path); toast('路径已复制', 'ok'); }
      catch (err) { toast('复制失败，请手动选择', 'err'); }
    } else if (act === 'defender') {
      toast('正在调用 Defender 扫描，可能需要十几秒…');
      const r = await api('/api/defender', { path: btn.dataset.path });
      if (!r.ok) { toast(r.msg || '扫描失败', 'err'); return; }
      await confirmBox({
        title: r.found ? 'Defender：发现威胁' : 'Defender：未发现威胁',
        body: `<div class="${r.found ? 'danger-note' : ''}">${
          r.found ? 'Defender 报告发现了威胁，建议立即隔离该文件。'
                  : 'Defender 没有在这个文件里发现已知威胁（不代表一定安全）。'}</div>
          <pre style="white-space:pre-wrap;font-size:11px;max-height:300px;overflow:auto;background:rgba(120,120,128,.08);padding:8px;border-radius:8px">${esc(r.output || '')}</pre>`,
        okText: '知道了', danger: false,
      });
    } else if (act === 'mute') {
      const r = await api('/api/mute', { name: btn.dataset.name, minutes: 60 });
      toast(r.msg || (r.ok ? '已静音 1 小时' : '静音失败'), r.ok ? 'ok' : 'err');
    } else if (act === 'devtrust') {
      // 开发者模式：整程序加入开发者白名单
      const exe = btn.dataset.exe || '';
      const dir = exe.includes('\\') ? exe.slice(0, exe.lastIndexOf('\\')) : '';
      const boxP = confirmBox({
        title: '加入开发者白名单', okText: '加入白名单', danger: false,
        body: `<p>命中后该程序上的<b>全部发现都不再计分、不标记、不告警</b>。仅对你确认安全的程序使用。</p>
          <p><b>匹配方式</b><br>
          <select id="devMt" style="width:100%;padding:6px 8px;border-radius:7px;border:1px solid var(--border);background:var(--panel);color:var(--fg);font-size:12.5px">
            <option value="exe_path">完整路径（精确匹配）</option>
            <option value="exe_prefix">路径前缀（该程序所在文件夹）</option>
            <option value="proc_name">程序名（同名程序都信任）</option>
            <option value="cmdline_contains">命令行包含（文本）</option>
          </select></p>
          <p><b>匹配内容</b><br><input id="devVal" type="text" value="${esc(exe)}"
            style="width:100%;box-sizing:border-box;padding:7px 9px;border-radius:7px;border:1px solid var(--border);background:var(--panel);color:var(--fg);font-size:12.5px"></p>
          <p><b>备注（可选）</b><br><input id="devNote" type="text" placeholder="为什么信任它？"
            style="width:100%;box-sizing:border-box;padding:7px 9px;border-radius:7px;border:1px solid var(--border);background:var(--panel);color:var(--fg);font-size:12.5px"></p>`,
      });
      const sel = $('#devMt'), inp = $('#devVal');
      if (sel && inp) {
        const auto = { exe_path: exe, exe_prefix: dir, proc_name: btn.dataset.name || '', cmdline_contains: '' };
        sel.addEventListener('change', () => { inp.value = auto[sel.value] || ''; });
      }
      const ok = await boxP;
      if (!ok) return;
      const match_type = sel ? sel.value : 'exe_path';
      const value = (inp ? inp.value : '').trim();
      const note = (($('#devNote') || {}).value || '').trim();
      if (!value) { toast('请填写匹配内容', 'err'); return; }
      const r = await api('/api/dev/trust/add', { match_type, value, note, confirm: 'TRUST-DEV-PROGRAM' });
      toast(r.msg || (r.ok ? '已加入开发者白名单' : '加入失败'), r.ok ? 'ok' : 'err');
      if (r.ok) poll();
    } else if (act === 'kill') {
      const ok = await confirmBox({
        title: '确认结束进程',
        body: `<div class="danger-note">
            ⚠️ 强制结束进程可能导致程序崩溃或数据丢失。<br>
            仅在你确认该进程是恶意程序时执行。
          </div>
          <p>进程：<code>${esc(btn.dataset.name)}</code>　PID：<code>${btn.dataset.pid}</code></p>
          <p>银狐具备看门狗机制，结束单一进程后可能被其他组件重新拉起。
             建议同时检查「系统制品」页中的计划任务与注册表项。</p>`,
        okText: '确认结束',
      });
      if (!ok) return;
      const r = await api('/api/kill', { pid: Number(btn.dataset.pid) });
      toast(r.msg, r.ok ? 'ok' : 'err');
      closeDetail();
    }
  });

  $('#mCancel').addEventListener('click', () => closeModal(false));
  $('#mOk').addEventListener('click', () => closeModal(true));
  $('#modalMask').addEventListener('click', (e) => {
    if (e.target.id === 'modalMask') closeModal(false);
  });

  $('#btnScan').addEventListener('click', async () => {
    await api('/api/scan');
    toast('已触发全量重扫（含系统制品）', 'ok');
  });

  $('#btnExport').addEventListener('click', async () => {
    toast('正在生成报告…');
    const r = await api('/api/export');
    if (r.ok) {
      toast(r.msg, 'ok');
      const ok = await confirmBox({
        title: '报告已生成',
        body: `<p>排查报告已保存到：</p><p><code>${esc(r.path)}</code></p>
               <p>是否现在打开？</p>`,
        okText: '打开报告', danger: false,
      });
      if (ok) await api('/api/open', { path: r.path });
    } else toast(r.msg, 'err');
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { closeDetail(); closeModal(false); }
  });

  /* 轮询节奏 —— 2026-10-07 由 2 秒提到 1 秒（用户反馈"界面反应慢"）。
     用「自调度」而不是 setInterval：/api/state 单次约 450 KB，
     一旦某轮请求耗时超过间隔，setInterval 会让请求不断堆积、越滚越慢
     （表现为界面越用越卡，而服务端看起来一切正常）。
     自调度的语义是"上一轮结束之后再等 N 毫秒" —— 永远不会重叠。 */
  (function pollLoop() {
    poll().then(() => setTimeout(pollLoop, POLL_MS),
                () => setTimeout(pollLoop, POLL_MS));
  })();
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) poll();
  });
});

/* ------------------------------------------------------------
   Liquid Glass：指针跟随高光
   只更新 CSS 变量 --mx/--my，不触发布局；用 rAF 合并高频事件。
   ------------------------------------------------------------ */
(function () {
  function initLiquidGlass() {
    let raf = 0;
    let pending = null;
    document.addEventListener('pointermove', (e) => {
      const el = e.target && e.target.closest
        ? e.target.closest('.kpi,.seccard,.artcard,.netctl,.netverdict,.modal,.drawer')
        : null;
      if (!el) return;
      const r = el.getBoundingClientRect();
      pending = { el, x: e.clientX - r.left, y: e.clientY - r.top };
      if (raf) return;
      raf = requestAnimationFrame(() => {
        raf = 0;
        if (!pending) return;
        pending.el.style.setProperty('--mx', pending.x + 'px');
        pending.el.style.setProperty('--my', pending.y + 'px');
      });
    }, { passive: true });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initLiquidGlass);
  } else {
    initLiquidGlass();
  }
})();

/* ------------------------------------------------------------
   分段控件滑动指示块（参考 guanmo-ai/ui-moments 的 Tabs 手感）
   选中项不再硬切背景，白色胶囊滑过去，宽度随文字自适应。
   ------------------------------------------------------------ */
(function () {
  function moveThumb(seg, btn) {
    const thumb = seg.querySelector(':scope > .seg-thumb');
    if (!thumb || !btn) return;
    thumb.style.width = btn.offsetWidth + 'px';
    thumb.style.transform = 'translateX(' + btn.offsetLeft + 'px)';
  }
  function refresh(seg) {
    if (!seg.querySelector(':scope > .seg-thumb')) {
      const t = document.createElement('span');
      t.className = 'seg-thumb';
      seg.prepend(t);
      seg.classList.add('has-thumb');
    }
    const on = seg.querySelector('button.on');
    if (on) moveThumb(seg, on);
  }
  // 设置面板是 display:none，打开后要重算一次滑块宽度
  window.refreshSegThumbs = () => document.querySelectorAll('.seg').forEach(refresh);
  function init() {
    document.querySelectorAll('.seg').forEach(refresh);
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => document.querySelectorAll('.seg').forEach(refresh));
    }
  }
  document.addEventListener('click', (e) => {
    const btn = e.target.closest && e.target.closest('.seg > button');
    if (!btn) return;
    const seg = btn.parentElement;
    // 等业务代码切完 .on 再移动指示块
    setTimeout(() => refresh(seg), 0);
  });
  window.addEventListener('resize', () => {
    document.querySelectorAll('.seg').forEach(refresh);
  });
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();

/* ------------------------------------------------------------
   键盘操作：分段控件 ←/→，侧边导航 ↑/↓
   （ui-moments 的约定：交互必须能不用鼠标完成）
   ------------------------------------------------------------ */
(function () {
  document.addEventListener('keydown', (e) => {
    const horiz = ['ArrowLeft', 'ArrowRight'].includes(e.key);
    const vert = ['ArrowUp', 'ArrowDown'].includes(e.key);
    if (!horiz && !vert) return;
    const btn = e.target.closest && e.target.closest('.seg > button, .tabs > .tab');
    if (!btn) return;
    const group = btn.parentElement;
    if (group.classList.contains('seg') ? !horiz : !vert) return;
    const items = Array.from(group.children).filter((n) => n.tagName === 'BUTTON');
    const i = items.indexOf(btn);
    if (i < 0) return;
    e.preventDefault();
    const step = (horiz ? e.key === 'ArrowRight' : e.key === 'ArrowDown') ? 1 : -1;
    const next = items[(i + step + items.length) % items.length];
    next.focus();
    next.click();
  });
})();

/* ------------------------------------------------------------
   可拖拽收起的侧边栏（手势驱动 + 弹簧吸附 + 图标栏）
   - 拖动侧栏右缘：宽度跟手；拖过阈值（或快速左甩）→ 弹簧收成图标栏
   - 收起状态下向右拖回 → 弹开恢复；双击手柄 / 键盘 ← → Enter 也能切换
   - 记住收起状态与展开宽度（localStorage）
   - 尊重 prefers-reduced-motion：弹簧退化为即时吸附
   ------------------------------------------------------------ */
(function () {
  const sidebar = document.getElementById('sidebar');
  const resizer = document.getElementById('sideResizer');
  if (!sidebar || !resizer) return;
  const root = document.documentElement;
  const KEY_COLLAPSED = 'sf.sidebar.collapsed';
  const KEY_WIDTH = 'sf.sidebar.width';
  const RAIL = 64;        // 收起后的图标栏宽度（与窄屏断点一致）
  const MIN_OPEN = 168;   // 展开时允许的最小宽度
  const MAX_W = 300;      // 展开时允许的最大宽度
  const CLOSE_AT = 120;   // 展开态：拖到比这还窄 → 判定收起
  const OPEN_AT = 106;    // 收起态：拖到比这宽 → 判定展开
  const mqReduce = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : { matches: false };
  let collapsed = false;
  let openWidth = 210;
  let drag = null;
  let animRaf = 0;

  const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

  function updateAria(w) {
    resizer.setAttribute('aria-valuenow', String(Math.round(w)));
    resizer.setAttribute('aria-valuetext', collapsed
      ? '侧栏已收起为图标栏，向右拖动或按右方向键展开'
      : '侧栏宽度 ' + Math.round(w) + ' 像素，向左拖过阈值或按左方向键收起');
  }
  function placeHandle() {
    if (drag) return;
    const w = sidebar.getBoundingClientRect().width;
    resizer.style.left = w + 'px';
    updateAria(w);
  }
  function applyWidth(px) {
    sidebar.style.width = px + 'px';
    resizer.style.left = px + 'px';
  }
  function save() {
    try {
      localStorage.setItem(KEY_COLLAPSED, collapsed ? '1' : '0');
      localStorage.setItem(KEY_WIDTH, String(Math.round(openWidth)));
    } catch (e) {}
  }
  function cancelAnim() {
    if (animRaf) { cancelAnimationFrame(animRaf); animRaf = 0; }
  }
  function commitUI() {
    // 落定后把宽度交还给 CSS 变量，清掉内联宽度
    root.classList.add('sb-sized');
    root.style.setProperty('--sb-w', (collapsed ? RAIL : openWidth) + 'px');
    sidebar.classList.toggle('collapsed', collapsed);
    sidebar.style.width = '';
    placeHandle();
  }
  function animateTo(targetW, v0) {
    cancelAnim();
    const fromW = sidebar.getBoundingClientRect().width;
    root.classList.add('sb-sized');
    // 先用内联宽度锁住起点，再切 CSS 变量/收起类，避免起点闪跳（否则键盘/双击切换没有弹簧过程）
    sidebar.style.width = fromW + 'px';
    root.style.setProperty('--sb-w', targetW + 'px');
    sidebar.classList.toggle('collapsed', collapsed);
    if (mqReduce.matches || Math.abs(fromW - targetW) < 0.6) {
      commitUI();
      window.dispatchEvent(new Event('resize'));
      return;
    }
    // 弹簧：略欠阻尼，收尾带一点点回弹（mass = 1）
    const k = 300, c = 26;
    let x = fromW;
    let v = clamp(v0 || 0, -1300, 1300);
    let last = performance.now();
    function step(now) {
      const dt = Math.min(0.032, Math.max(0.001, (now - last) / 1000));
      last = now;
      const n = 2, h = dt / n;
      for (let i = 0; i < n; i++) {
        const a = -k * (x - targetW) - c * v;
        v += a * h;
        x += v * h;
      }
      if (Math.abs(x - targetW) < 0.4 && Math.abs(v) < 8) {
        animRaf = 0;
        sidebar.style.width = '';
        root.style.setProperty('--sb-w', targetW + 'px');
        placeHandle();
        window.dispatchEvent(new Event('resize'));
        return;
      }
      applyWidth(x);
      animRaf = requestAnimationFrame(step);
    }
    animRaf = requestAnimationFrame(step);
  }
  function setCollapsed(next, v0) {
    collapsed = !!next;
    save();
    animateTo(collapsed ? RAIL : openWidth, v0);
  }

  // ---- 拖动手柄（鼠标 / 触屏 / 笔统一走 Pointer Events）
  resizer.addEventListener('pointerdown', (e) => {
    if (e.button !== undefined && e.button !== 0) return;
    cancelAnim();
    const startW = sidebar.getBoundingClientRect().width;
    drag = {
      id: e.pointerId, startX: e.clientX, startW,
      lastX: e.clientX, lastT: performance.now(), vx: 0,
    };
    try { resizer.setPointerCapture(e.pointerId); } catch (err) {}
    root.classList.add('sb-dragging', 'sb-sized');
    // 拖动期间撤掉收起态布局，让内容随宽度自然裁切/展开
    sidebar.classList.remove('collapsed');
    sidebar.style.width = startW + 'px';
    resizer.style.left = startW + 'px';
    e.preventDefault();
  });
  resizer.addEventListener('pointermove', (e) => {
    if (!drag || e.pointerId !== drag.id) return;
    const now = performance.now();
    const dt = now - drag.lastT;
    if (dt > 0) drag.vx = (e.clientX - drag.lastX) / dt;   // px/ms
    drag.lastX = e.clientX; drag.lastT = now;
    const w = clamp(drag.startW + (e.clientX - drag.startX), 46, MAX_W);
    applyWidth(w);
    e.preventDefault();
  });
  function endDrag(e, cancelled) {
    if (!drag || (e && e.pointerId !== undefined && e.pointerId !== drag.id)) return;
    const d = drag;
    drag = null;
    try { resizer.releasePointerCapture(d.id); } catch (err) {}
    root.classList.remove('sb-dragging');
    const w = sidebar.getBoundingClientRect().width;
    const startedCollapsed = d.startW <= RAIL + 2;
    const v0 = clamp(d.vx, -1.4, 1.4) * 1000;   // px/ms → px/s
    let targetCollapsed;
    if (cancelled) targetCollapsed = startedCollapsed;
    else if (startedCollapsed) targetCollapsed = !(w > OPEN_AT || (v0 > 450 && w > RAIL + 14));
    else targetCollapsed = (w < CLOSE_AT || (v0 < -500 && w < d.startW - 6));
    if (!targetCollapsed && w >= MIN_OPEN) {
      // 展开后记住用户调过的宽度（从图标栏拖开也一样；拖得不够宽则回到上次宽度）
      openWidth = clamp(Math.round(w), MIN_OPEN, MAX_W);
    }
    collapsed = targetCollapsed;
    save();
    animateTo(collapsed ? RAIL : openWidth, v0);
  }
  resizer.addEventListener('pointerup', (e) => endDrag(e, false));
  resizer.addEventListener('pointercancel', (e) => endDrag(e, true));
  resizer.addEventListener('lostpointercapture', (e) => { if (drag) endDrag(e, true); });

  // ---- 双击 / 键盘
  resizer.addEventListener('dblclick', (e) => { e.preventDefault(); setCollapsed(!collapsed, 0); });
  resizer.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft' || e.key === 'Home') {
      if (!collapsed) setCollapsed(true, 0);
      e.preventDefault();
    } else if (e.key === 'ArrowRight' || e.key === 'End') {
      if (collapsed) setCollapsed(false, 0);
      e.preventDefault();
    } else if (e.key === 'Enter' || e.key === ' ') {
      setCollapsed(!collapsed, 0);
      e.preventDefault();
    }
  });

  // ---- 初始化：恢复记忆
  try {
    const savedC = localStorage.getItem(KEY_COLLAPSED);
    const savedW = parseFloat(localStorage.getItem(KEY_WIDTH) || '');
    if (isFinite(savedW)) openWidth = clamp(Math.round(savedW), MIN_OPEN, MAX_W);
    if (savedC !== null) {
      collapsed = savedC === '1';
      commitUI();
    }
  } catch (e) {}
  placeHandle();
  window.addEventListener('resize', placeHandle);
  window.addEventListener('load', placeHandle);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(placeHandle).catch(() => {});
})();
