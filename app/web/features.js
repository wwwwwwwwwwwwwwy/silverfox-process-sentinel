/* ============================================================
   设置 / 主题 / 健康分 / 命令面板
   与 app.js 共用一个全局作用域（普通 script，不是 module）。
   ============================================================ */
(function () {
  'use strict';
  const q = (s) => document.querySelector(s);
  const qa = (s) => Array.from(document.querySelectorAll(s));

  let S = null;          // settings
  let EFF = null;        // effective
  let healthTimer = 0;
  let elevating = false;

  /* ---------------------------------------------------- 主题 */
  function resolved(t) {
    if (t === 'dark' || t === 'light') return t;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
      ? 'dark' : 'light';
  }
  function applyTheme(t) {
    document.documentElement.dataset.theme = resolved(t);
  }
  if (window.matchMedia) {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const on = () => { if (S && S.theme === 'auto') applyTheme('auto'); };
    if (mq.addEventListener) mq.addEventListener('change', on);
  }

  /* ---------------------------------------------------- 设置读写 */
  async function loadSettings() {
    try {
      const r = await fetch('/api/settings').then((x) => x.json());
      S = r.settings; EFF = r.effective;
      applyTheme(S.theme);
      syncUI();
      return r;
    } catch (e) {
      return null;
    }
  }

  function syncUI() {
    if (!S) return;
    qa('#setMask [data-set]').forEach((el) => {
      const k = el.dataset.set;
      // 轻量模式下，从属开关显示“实际生效值”（关），避免看起来开着却不起作用；
      // lite / dev_mode / sensitive 是独立总开关，不受轻量模式禁用
      const selfKey = (k === 'lite' || k === 'dev_mode' || k === 'sensitive');
      el.checked = selfKey ? !!S[k] : !!(EFF ? EFF[k] : S[k]);
      let dis = false;
      if (k !== 'lite' && k !== 'dev_mode' && k !== 'sensitive') dis = !!S.lite;
      if (k === 'sensitive' && S.dev_mode) dis = true;
      el.disabled = dis;
      if (k === 'sensitive' && el.parentElement) {
        el.parentElement.title = S.dev_mode
          ? '开发者模式开启时不能同时开启超级敏感模式（请先关闭开发者模式）' : '';
      }
    });
    const t = q('#setDailyTime');
    if (t) t.value = S.daily_time || '20:00';
    qa('#segTheme button').forEach((b) => {
      b.classList.toggle('on', b.dataset.theme === (S.theme || 'auto'));
    });
    qa('#segPoll button').forEach((b) => {
      b.classList.toggle('on', Number(b.dataset.poll) === (S.poll_ms || 2000));
    });
    if (S.poll_ms) {
      try { POLL_MS = S.poll_ms; } catch (e) {}
    }
    const cn = q('#chkNew');
    if (cn && EFF) {
      cn.disabled = !EFF.history;
      cn.parentElement.title = EFF.history
        ? '' : '先在设置里打开「记录进程历史」';
    }
    syncElevate();
  }

  /* ---------------------------------------------------- 开发者：一键管理员权限 */
  function isAdmin() {
    return !!(typeof STATE !== 'undefined' && STATE && STATE.summary && STATE.summary.admin);
  }
  function syncElevate() {
    const row = q('#setRowElevate');
    const pa = q('#pillAdmin');
    const dev = !!(S && S.dev_mode);
    const admin = isAdmin();
    if (row) row.style.display = dev ? '' : 'none';
    const btn = q('#btnElevate');
    const desc = q('#setElevateDesc');
    if (btn) {
      btn.disabled = admin || elevating;
      btn.textContent = admin ? '已是管理员权限' : (elevating ? '正在提权…' : '以管理员权限重启');
      btn.title = admin ? '当前服务已以管理员权限运行' : '点击后弹出 UAC 确认，确认后服务以管理员权限重启';
    }
    if (desc) {
      desc.textContent = admin
        ? '当前已是管理员权限：可读取受保护进程的命令行、Defender 排除项与网络字节统计。'
        : '当前为普通权限。点右侧按钮并在 UAC 提示里点「是」，服务会以管理员权限重启：可读取受保护进程的命令行、Defender 排除项与网络字节统计。';
    }
    if (pa) pa.style.cursor = (dev && !admin) ? 'pointer' : '';
  }

  async function elevate() {
    if (elevating) return;
    if (!S || !S.dev_mode) {
      if (typeof toast === 'function') toast('请先在设置里打开「开发者模式」', 'err');
      return;
    }
    if (isAdmin()) {
      if (typeof toast === 'function') toast('当前已经是管理员权限', 'ok');
      return;
    }
    elevating = true;
    syncElevate();
    if (typeof toast === 'function') toast('已弹出管理员权限确认框，请点「是」…', 'ok');
    let ok = false;
    try {
      const r = await api('/api/elevate', {});
      if (!r || !r.ok) {
        if (typeof toast === 'function') toast((r && r.msg) || '请求管理员权限失败', 'err');
        elevating = false; syncElevate();
        return;
      }
      if (typeof toast === 'function') toast(r.msg || '已请求管理员权限，正在重启服务…', 'ok');
      ok = true;
    } catch (e) {
      if (typeof toast === 'function') toast('请求管理员权限失败', 'err');
      elevating = false; syncElevate();
      return;
    }
    if (!ok) return;
    // 旧服务退出 → 管理员服务起来；新服务会换一个新的会话令牌，所以成功后刷新页面
    for (let i = 0; i < 60; i++) {
      await new Promise((r) => setTimeout(r, 500));
      try {
        const p = await fetch('/api/ping', { cache: 'no-store' }).then((x) => x.json());
        if (p && p.app === 'yinhu-sentinel') {
          const st = await fetch('/api/state?slim=1', { cache: 'no-store' }).then((x) => x.json());
          if (st && st.summary && st.summary.admin) {
            if (typeof toast === 'function') toast('已切换到管理员权限，正在刷新界面…', 'ok');
            setTimeout(() => location.reload(), 400);
            return;
          }
        }
      } catch (e) {}
    }
    elevating = false; syncElevate();
    if (typeof toast === 'function') toast('服务重启超时，请查看 watchdog.log / elevate.log', 'err');
  }

  async function save(patch) {
    try {
      const r = await api('/api/settings', { settings: patch });
      if (!r || !r.ok) {
        if (typeof toast === 'function') toast((r && r.msg) || '设置保存失败', 'err');
        return null;
      }
      S = r.settings; EFF = r.effective;
      if (patch.theme) applyTheme(S.theme);
      syncUI();
      try { if (typeof poll === 'function') poll(); } catch (e) {}
      if (r.msg && typeof toast === 'function') toast(r.msg, 'ok');
      return r;
    } catch (e) {
      if (typeof toast === 'function') toast('设置保存失败', 'err');
      return null;
    }
  }

  /* ---------------------------------------------------- 设置面板 */
  function openSet() {
    const m = q('#setMask');
    if (!m) return;
    m.classList.add('show');
    loadSettings();
    // 面板在 display:none 时量不到宽度，显示后重算分段控件的滑块
    setTimeout(() => {
      try { if (window.refreshSegThumbs) window.refreshSegThumbs(); } catch (e) {}
    }, 30);
  }
  function closeSet() {
    const m = q('#setMask');
    if (m) m.classList.remove('show');
  }

  /* ---------------------------------------------------- 健康分 */
  function updateHealth() {
    const st = (typeof STATE !== 'undefined') ? STATE : null;
    if (!st || !st.summary) return;
    const s = st.summary;
    const lv = s.levels || {};
    let score = 100;
    score -= (lv.critical || 0) * 15;
    score -= (lv.high || 0) * 6;
    score -= (lv.medium || 0) * 2;
    score -= Math.min(10, Math.floor((s.sig_pending || 0) / 40));
    score -= ((s.artifact_levels || {}).critical || 0) * 10;
    score -= ((s.artifact_levels || {}).high || 0) * 5;
    score -= (s.watch_findings || 0) * 8;
    score = Math.max(0, Math.min(100, Math.round(score)));
    const el = q('#healthScore');
    if (!el) return;
    el.textContent = String(score);
    const p = q('#healthPill');
    if (p) {
      p.classList.remove('good', 'warn', 'bad');
      p.classList.add(score >= 85 ? 'good' : score >= 60 ? 'warn' : 'bad');
      p.title = '健康分 ' + score + '：严重 ' + (lv.critical || 0) +
        ' · 高危 ' + (lv.high || 0) + ' · 可疑 ' + (lv.medium || 0);
    }
  }

  /* ---------------------------------------------------- 命令面板 */
  const ACTIONS = [
    { t: '立即重扫', s: '重新扫描进程与系统痕迹', tag: '操作', run: () => api('/api/scan') },
    { t: '导出 HTML 报告', s: '生成完整排查报告', tag: '操作', run: () => api('/api/export') },
    { t: '打开设置', s: '开关、主题、自启、每日巡检', tag: '操作', run: () => openSet() },
    { t: '切换深色 / 浅色', s: '跟随系统或手动切换', tag: '操作', run: () => {
      const next = resolved(S && S.theme) === 'dark' ? 'light' : 'dark';
      save({ theme: next });
    } },
  ];
  let palItems = [], palIndex = 0;

  function palBuild(qtext) {
    const out = [];
    const needle = (qtext || '').trim().toLowerCase();
    const acts = ACTIONS.filter((a) =>
      !needle || (a.t + a.s).toLowerCase().includes(needle));
    acts.forEach((a) => out.push({ kind: 'action', a }));
    const st = (typeof STATE !== 'undefined') ? STATE : null;
    if (st && st.processes) {
      const procs = st.processes.filter((p) => {
        if (!needle) return true;
        return (p.name || '').toLowerCase().includes(needle) ||
          (p.exe || '').toLowerCase().includes(needle) ||
          String(p.pid).includes(needle);
      }).slice(0, 30);
      procs.forEach((p) => out.push({ kind: 'proc', p }));
    }
    return out.slice(0, 40);
  }

  function palRender() {
    const list = q('#palList');
    if (!list) return;
    list.innerHTML = palItems.map((it, i) => {
      if (it.kind === 'action') {
        return '<div class="pal-item' + (i === palIndex ? ' on' : '') +
          '" data-i="' + i + '"><div class="pi-main"><b>' + esc(it.a.t) +
          '</b><small>' + esc(it.a.s) + '</small></div><span class="pi-tag">操作</span></div>';
      }
      const p = it.p;
      const lv = LEVEL_ZH[p.level] || p.level || '';
      return '<div class="pal-item' + (i === palIndex ? ' on' : '') +
        '" data-i="' + i + '"><div class="pi-main"><b>' + esc(p.name || '') +
        ' <small style="display:inline">PID ' + p.pid + '</small></b><small>' +
        esc(p.exe || '') + '</small></div><span class="pi-tag">' + esc(lv) + '</span></div>';
    }).join('') || '<div class="pal-item"><div class="pi-main"><b>没有匹配项</b></div></div>';
    const on = list.querySelector('.pal-item.on');
    if (on) on.scrollIntoView({ block: 'nearest' });
  }

  function palOpen() {
    const m = q('#palMask');
    if (!m) return;
    m.classList.add('show');
    const inp = q('#palInput');
    inp.value = '';
    palItems = palBuild('');
    palIndex = 0;
    palRender();
    setTimeout(() => inp.focus(), 30);
  }
  function palClose() {
    const m = q('#palMask');
    if (m) m.classList.remove('show');
  }
  function palRun(i) {
    const it = palItems[i];
    if (!it) return;
    palClose();
    if (it.kind === 'action') {
      try { it.a.run(); } catch (e) {}
    } else {
      try { openDetail(it.p.pid); } catch (e) {}
    }
  }

  /* ---------------------------------------------------- 绑定 */
  function bind() {
    const btn = q('#btnSettings');
    if (btn) btn.addEventListener('click', openSet);
    const close = q('#setClose');
    if (close) close.addEventListener('click', closeSet);
    const mask = q('#setMask');
    if (mask) mask.addEventListener('click', (e) => { if (e.target === mask) closeSet(); });

    qa('#setMask [data-set]').forEach((el) => {
      el.addEventListener('change', () => save({ [el.dataset.set]: el.checked }));
    });

    const elv = q('#btnElevate');
    if (elv) elv.addEventListener('click', elevate);
    const pa = q('#pillAdmin');
    if (pa) pa.addEventListener('click', () => {
      if (S && S.dev_mode && !isAdmin()) elevate();
    });

    const tm = q('#setDailyTime');
    if (tm) tm.addEventListener('change', () => save({ daily_time: tm.value }));

    qa('#segTheme button').forEach((b) => {
      b.addEventListener('click', () => save({ theme: b.dataset.theme }));
    });
    qa('#segPoll button').forEach((b) => {
      b.addEventListener('click', async () => {
        const r = await save({ poll_ms: Number(b.dataset.poll) });
        if (r) {
          try { POLL_MS = Number(b.dataset.poll); } catch (e) {}
        }
      });
    });

    const csv = q('#btnExportCsv');
    if (csv) csv.addEventListener('click', async () => {
      const r = await fetch('/api/export?fmt=csv').then((x) => x.json()).catch(() => null);
      toast(r && r.ok ? '已导出 CSV：' + r.path : ((r && r.msg) || '导出失败'),
            r && r.ok ? 'ok' : 'err');
    });
    const js = q('#btnExportJson');
    if (js) js.addEventListener('click', async () => {
      const r = await fetch('/api/export?fmt=json').then((x) => x.json()).catch(() => null);
      toast(r && r.ok ? '已导出 JSON：' + r.path : ((r && r.msg) || '导出失败'),
            r && r.ok ? 'ok' : 'err');
    });
    const ex = q('#btnExitApp');
    if (ex) ex.addEventListener('click', async () => {
      if (!confirm('退出监视器？看门狗会同时暂停，下次双击再启动。')) return;
      try { await api('/api/shutdown'); } catch (e) {}
      toast('正在退出…');
    });

    // 命令面板
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault();
        if (q('#palMask').classList.contains('show')) palClose(); else palOpen();
        return;
      }
      const pal = q('#palMask');
      if (!pal || !pal.classList.contains('show')) return;
      if (e.key === 'Escape') { e.preventDefault(); palClose(); }
      else if (e.key === 'ArrowDown') {
        e.preventDefault(); palIndex = Math.min(palItems.length - 1, palIndex + 1); palRender();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault(); palIndex = Math.max(0, palIndex - 1); palRender();
      } else if (e.key === 'Enter') {
        e.preventDefault(); palRun(palIndex);
      }
    });

    const inp = q('#palInput');
    if (inp) {
      inp.addEventListener('input', () => {
        palItems = palBuild(inp.value);
        palIndex = 0;
        palRender();
      });
    }
    const pl = q('#palList');
    if (pl) {
      pl.addEventListener('click', (e) => {
        const it = e.target.closest('.pal-item');
        if (!it || it.dataset.i == null) return;
        palRun(Number(it.dataset.i));
      });
    }
    const pm = q('#palMask');
    if (pm) pm.addEventListener('click', (e) => { if (e.target === pm) palClose(); });

    // 设置面板里的 Esc
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && q('#setMask').classList.contains('show')) closeSet();
    });

    // 每次轮询后刷新健康分（包装 poll，不侵入原逻辑）
    if (typeof poll === 'function') {
      const orig = poll;
      poll = async function () {
        const r = await orig.apply(this, arguments);
        updateHealth();
        try { syncElevate(); } catch (e) {}
        return r;
      };
    }
  }

  function boot() {
    bind();
    loadSettings().then(() => {
      updateHealth();
      // 设置加载完再补一次，防止首屏 STATE 还没到
      setTimeout(updateHealth, 1200);
      setTimeout(updateHealth, 4000);
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
