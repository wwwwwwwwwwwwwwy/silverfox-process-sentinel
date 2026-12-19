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
  let enhancing = false;
  let restoringNet = false;
  let updating = false;
  let announcedUpdateVersion = '';
  let updateDoneShowing = false;
  let announcementOpening = false;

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
      // lite / dev_mode / sensitive / guard 是独立总开关，不受轻量模式禁用
      const selfKey = (k === 'lite' || k === 'dev_mode' || k === 'sensitive' || k === 'guard');
      el.checked = selfKey ? !!S[k] : !!(EFF ? EFF[k] : S[k]);
      let dis = false;
      if (k !== 'lite' && k !== 'dev_mode' && k !== 'sensitive' && k !== 'guard') dis = !!S.lite;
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
    syncEnhanced();
    syncResponse();
    syncUpdate();
  }

  /* ---------------------------------------------------- 增强检测（内核事件 + 内存注入扫描） */
  function syncEnhanced() {
    const row = q('#setRowEnhanced');
    if (!row) return;
    const btn = q('#btnEnhanced');
    const desc = q('#setEnhancedDesc');
    const enh = (typeof STATE !== 'undefined' && STATE && STATE.enhanced) ? STATE.enhanced : null;
    const admin = isAdmin();
    let state = '';
    let reason = '';
    if (enh && enh.etw) { state = enh.etw.state || ''; reason = enh.etw.reason || ''; }
    if (btn) {
      btn.disabled = admin || enhancing;
      btn.textContent = admin ? '已启用' : (enhancing ? '正在提权…' : '开启增强检测');
      btn.title = admin ? '当前已是管理员权限' : '点击后弹出 UAC 确认，确认后服务以管理员权限重启';
    }
    if (desc) {
      if (admin) {
        if (state === 'running') {
          const st = (enh.etw.stats || {});
          desc.textContent = '已启用：内核事件实时监控（进程 ' + (st.process_events || 0) +
            ' · 线程 ' + (st.thread_events || 0) + ' · 镜像 ' + (st.image_events || 0) +
            '）+ 内存/线程注入扫描。可实时发现短命进程、远程线程注入与反射加载的内存 PE。';
        } else {
          desc.textContent = '已以管理员权限运行，但内核事件未启用：' + (reason || '未知原因') +
            '。内存/线程注入扫描仍在运行（用户态）。';
        }
      } else {
        desc.textContent = '普通权限下仅做用户态内存/线程扫描。开启后服务会以管理员权限重启（UAC 点「是」），' +
          '启用内核事件实时采集（短命进程、线程注入、镜像加载）+ 完整内存注入扫描，发现反射加载的内存 PE。';
      }
    }
    const dg = (typeof STATE !== 'undefined' && STATE && STATE.enhanced && STATE.enhanced.defguard) ? STATE.enhanced.defguard : null;
    const dgDesc = q('#defguardDesc'), dgBtn = q('#btnDefguardEnforce');
    if (dgDesc) {
      if (!dg) {
        dgDesc.textContent = '等待 Defender 守护状态…';
      } else if (dg.admin === false) {
        dgDesc.textContent = '需要管理员权限：当前无法强制开启/守护 Microsoft Defender。' + (dg.status || '');
      } else {
        const parts = [];
        parts.push(dg.ok ? '防护正常' : (dg.status || '状态未知'));
        if (dg.realtime !== undefined) parts.push('实时保护 ' + (dg.realtime ? '开' : '关'));
        if (dg.asr_total !== undefined) parts.push('ASR 内核规则 ' + (dg.asr_count || 0) + '/' + dg.asr_total);
        if (dg.behavior !== undefined) parts.push('行为监控 ' + (dg.behavior ? '开' : '关'));
        if (dg.ioav !== undefined) parts.push('IOAV ' + (dg.ioav ? '开' : '关'));
        if (dg.tamper) parts.push('篡改防护开');
        if (dg.enforced) parts.push('已强制恢复 ' + dg.enforced + ' 次');
        const scan = dg.scan || {};
        if (scan.state === 'running') parts.push('快速扫描进行中');
        else if (scan.last_result) parts.push('上次扫描：' + scan.last_result);
        const ag = dg.agent || {};
        if (!ag || !Object.keys(ag).length) parts.push('独立守护进程未就绪');
        dgDesc.textContent = parts.join(' · ') + '。每 20 秒复查并强制恢复；扫描被终止会自动重启。';
      }
    }
    if (dgBtn) dgBtn.disabled = !!(dg && dg.admin === false);
  }

  async function enableEnhanced() {
    if (enhancing) return;
    if (isAdmin()) {
      if (typeof toast === 'function') toast('当前已经是管理员权限', 'ok');
      return;
    }
    enhancing = true;
    syncEnhanced();
    if (typeof toast === 'function') toast('已弹出管理员权限确认框，请点「是」', 'ok');
    let ok = false;
    try {
      const r = await api('/api/enhanced/enable', {});
      if (!r || !r.ok) {
        if (typeof toast === 'function') toast((r && r.msg) || '请求管理员权限失败', 'err');
        enhancing = false; syncEnhanced();
        return;
      }
      if (typeof toast === 'function') toast(r.msg || '已请求管理员权限，正在重启服务', 'ok');
      ok = true;
    } catch (e) {
      if (typeof toast === 'function') toast('请求管理员权限失败', 'err');
      enhancing = false; syncEnhanced();
      return;
    }
    if (!ok) return;
    for (let i = 0; i < 60; i++) {
      await new Promise((r) => setTimeout(r, 500));
      try {
        const p = await fetch('/api/ping', { cache: 'no-store' }).then((x) => x.json());
        if (p && p.app === 'yinhu-sentinel') {
          const st = await fetch('/api/state?slim=1', { cache: 'no-store' }).then((x) => x.json());
          if (st && st.summary && st.summary.admin) { location.reload(); return; }
        }
      } catch (e) {}
    }
    enhancing = false; syncEnhanced();
    if (typeof toast === 'function') toast('服务重启超时，请重新打开桌面快捷方式', 'err');
  }

  /* ---------------------------------------------------- 超级敏感模式开启提示 */
  function closeSensNotice() {
    const m = q('#sensMask');
    if (m) m.classList.remove('show');
  }

  function openSensNotice() {
    const m = q('#sensMask');
    if (!m) return;
    m.classList.add('show');
  }

  async function confirmSensOn() {
    closeSensNotice();
    const r = await save({ sensitive: true });
    if (!r) {
      try { syncUI(); } catch (e) {}
    }
  }

  /* ---------------------------------------------------- 应急隔离处置（超级敏感模式） */
  function syncResponse() {
    const row = q('#setRowResponse');
    if (!row) return;
    const desc = q('#setResponseDesc');
    const btn = q('#btnRestoreNet');
    const R = (typeof STATE !== 'undefined' && STATE && STATE.response) ? STATE.response : null;
    const active = !!(R && R.active);
    row.style.display = active ? '' : 'none';
    if (btn) {
      btn.disabled = restoringNet || !active;
      btn.textContent = restoringNet ? '正在恢复…' : '恢复网络与蓝牙';
    }
    if (desc && active) {
      const a = R.actions || {};
      const ad = a.adapters || {}, bt = a.bluetooth || {}, fw = a.firewall || {}, df = a.defender || {};
      const wl = a.whitelists || {};
      const sus = a.suspended || {};
      const tr = R.trigger || {};
      const t = R.started_at ? new Date(R.started_at * 1000).toLocaleTimeString() : '';
      const fwOk = (fw.profiles || []).filter((p) => p && p.ok).length;
      const ex = df.exclusions_removed || {};
      const exN = (ex.paths || []).length + (ex.processes || []).length +
                  (ex.extensions || []).length + (ex.ips || []).length;
      const prefsOk = (df.preferences || []).filter((x) => x && x.ok).length;
      desc.textContent = (t ? t + ' ' : '') + '已因异常流量自动处置：' +
        (tr.name || '?') + ' → ' + (tr.rip || '?') + ':' + (tr.rport || '?') +
        '（' + ((tr.rules || []).join(',') || tr.level || '') + '）。' +
        '已断开网卡 ' + (ad.disabled || []).length + ' 个、禁用蓝牙设备 ' + (bt.disabled || []).length +
        ' 个、防火墙开启 ' + fwOk + ' 个配置、Defender 防护 ' + prefsOk + ' 项' +
        (df.scan_started ? '、快速查杀已启动' : '') +
        (sus.ok ? '、已挂起触发进程 PID ' + (sus.pid || '?') + '（恢复时一并恢复运行）' : '') +
        '、清除 Defender 排除项 ' + exN + ' 条、本工具白名单 已知项 ' + (wl.known_removed || 0) +
        ' / 开发者 ' + (wl.dev_removed || 0) + ' 条' +
        ((fw.rules && fw.rules.length) ? '、已阻止 ' + fw.rules.join(',') : '') +
        '。确认安全后点右侧恢复网络与蓝牙（防火墙与 Defender 保持开启，已清除的白名单不会自动恢复）。';
    }
  }

  async function restoreNetwork() {
    if (restoringNet) return;
    restoringNet = true;
    syncResponse();
    let r = null;
    try {
      r = await api('/api/response/restore', {});
      if (typeof toast === 'function') {
        toast((r && r.msg) || (r && r.ok ? '已恢复网络与蓝牙' : '恢复失败'), (r && r.ok) ? 'ok' : 'err');
      }
    } catch (e) {
      if (typeof toast === 'function') toast('恢复请求失败', 'err');
    }
    restoringNet = false;
    try { if (typeof poll === 'function') poll(); } catch (e) {}
    syncResponse();
  }

  /* ---------------------------------------------------- 签名自动更新 */
  function fmtCheckTime(ts) {
    if (!ts) return '尚未检查';
    try { return new Date(ts * 1000).toLocaleString(); } catch (e) { return '已检查'; }
  }
  function updateData() {
    return (typeof STATE !== 'undefined' && STATE && STATE.update) ? STATE.update : null;
  }
  function formatUpdateNotes(text) {
    const lines = String(text || '').split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    if (!lines.length) return '';
    return lines.map((ln) => {
      const s = ln.replace(/^[·•\-*]\s*/, '').trim();
      return `<div class="upd-li"><span class="upd-dot"></span><span>${esc(s)}</span></div>`;
    }).join('');
  }
  function syncUpdate() {
    const U = updateData();
    const desc = q('#updateDesc'), note = q('#updateNote');
    const btnCheck = q('#btnUpdateCheck'), btnApply = q('#btnUpdateApply');
    if (!desc && !btnCheck) return;
    if (!U) {
      if (desc) desc.textContent = '更新模块尚未就绪';
      return;
    }
    const ver = U.current_version || '', ioc = U.ioc_version || '';
    const st = U.status || 'idle';
    let line = '当前版本 v' + ver + (ioc ? ' · IOC ' + ioc : '');
    if (st === 'checking') line += ' · 正在检查更新…';
    else if (st === 'available') line += ' · 发现新版本 v' + U.available_version;
    else if (st === 'manual') line += ' · ' + (U.message || '当前版本过旧，需手动安装新版');
    else if (st === 'applying') line += ' · ' + (U.message || '正在重启服务…');
    else if (st === 'updated' && U.last_applied_version) line += ' · ' + (U.message || ('已更新到 v' + U.last_applied_version));
    else if (U.last_check) line += ' · 上次检查 ' + fmtCheckTime(U.last_check);
    else line += ' · 尚未检查';
    if (desc) desc.textContent = line;
    if (btnCheck) {
      btnCheck.disabled = updating || st === 'checking' || st === 'applying';
      btnCheck.textContent = st === 'checking' ? '检查中…' : '检查更新';
    }
    const canApply = st === 'available' && !updating && !!U.available_version;
    if (btnApply) {
      btnApply.style.display = canApply ? '' : 'none';
      btnApply.disabled = !canApply;
      btnApply.textContent = updating ? '更新中…' : '立即更新';
    }
    if (note) {
      const bits = [];
      if (st === 'available' || st === 'manual') {
        if (U.available_version) bits.push('新版本 v' + U.available_version);
        if (U.changed_count) bits.push('待更新 ' + U.changed_count + ' 个文件');
        if (U.notes) bits.push(U.notes);
        if (st === 'available') {
          bits.push(U.data_only
            ? '仅特征库/版本数据更新：是否更新由你决定，点「立即更新」才会安装。'
            : '涉及规则/程序代码：是否更新由你决定，点「立即更新」确认后才会安装。');
        }
      } else if (st === 'error' && U.message) {
        bits.push(U.message);
      } else if (st === 'updated') {
        if (U.message) bits.push(U.message);
        if (U.notes) bits.push(U.notes);
      }
      note.style.display = bits.length ? '' : 'none';
      note.textContent = bits.join(' · ');
    }
    maybeShowUpdateDone(U);
    if (st === 'available' && U.available_version && !updating && !announcementOpening
        && announcedUpdateVersion !== U.available_version) {
      const mask = q('#modalMask');
      const sm = q('#setMask');
      if ((!mask || !mask.classList.contains('show'))
          && (!sm || !sm.classList.contains('show'))) {
        showUpdateAnnouncement(U);
      }
    }
  }
  async function maybeShowUpdateDone(U) {
    if (!U || U.status !== 'updated') return;
    const ver = String(U.last_applied_version || '');
    const notes = String(U.notes || '').trim();
    if (!ver || !notes || updating) return;
    if (ver !== String(U.current_version || '')) return;
    const seenKey = 'sf_update_done_' + ver;
    try { if (localStorage.getItem(seenKey)) return; } catch (e) {}
    if (updateDoneShowing) return;
    if (typeof confirmBox !== 'function') return;
    const mask = q('#modalMask');
    const sm = q('#setMask');
    if ((mask && mask.classList.contains('show'))
        || (sm && sm.classList.contains('show'))) return;
    updateDoneShowing = true;
    try { localStorage.setItem(seenKey, '1'); } catch (e) {}
    const body = `
      <p>已更新到 <b>v${esc(ver)}</b>，服务已自动重启，现在运行的就是新版本。</p>
      <div class="upd-label">本次更新说明</div>
      <div class="upd-notes">${formatUpdateNotes(notes) || esc(notes)}</div>
      <p style="margin-top:12px">更新包已通过内置公钥验签，文件完整性已重建；这次更新由你确认后才会安装。</p>`;
    try {
      await confirmBox({ title: '更新完成 · v' + ver, body, okText: '知道了', hideCancel: true, danger: false });
    } finally {
      updateDoneShowing = false;
    }
  }

  async function showUpdateAnnouncement(U) {
    if (!U || !U.available_version) return;
    if (announcedUpdateVersion === U.available_version) return;
    if (typeof confirmBox !== 'function') return;
    const mask = q('#modalMask');
    if (mask && mask.classList.contains('show')) return;
    announcementOpening = true;
    announcedUpdateVersion = U.available_version;
    const notes = String(U.notes || '').trim() || '（发布者没有填写更新说明）';
    const cur = U.current_version || '';
    const ver = U.available_version;
    const kind = U.data_only ? '特征库数据更新' : '规则/程序更新';
    const files = U.changed_count ? ('待更新 ' + U.changed_count + ' 个文件') : '';
    let pub = '';
    if (U.published_at) {
      pub = String(U.published_at).replace('T', ' ').replace('Z', ' UTC');
    }
    const body = `
      <p>当前版本 <b>v${esc(cur)}</b> → 新版本 <b>v${esc(ver)}</b>${pub ? '<br><span style="color:var(--dim)">发布时间：' + esc(pub) + '</span>' : ''}</p>
      <div class="upd-label">更新公告</div>
      <div class="upd-notes">${formatUpdateNotes(notes) || esc(notes)}</div>
      <p style="margin-top:10px">${esc(files)}${files ? ' · ' : ''}${esc(kind)}。更新包会先用内置公钥验证签名，再逐个核对文件；安装完成后服务自动重启，界面自动刷新。</p>
      <p style="color:var(--dim)">更新由你决定：点「立即更新」才会下载安装；点「暂不更新」会继续使用当前版本。</p>`;
    try {
      const ok = await confirmBox({
        title: '发现新版本 v' + ver,
        body,
        okText: '立即更新',
        cancelText: '暂不更新',
        danger: false,
      });
      if (ok) applyUpdate(true);
    } finally {
      announcementOpening = false;
    }
  }
  async function checkUpdate() {
    if (updating) return;
    if (typeof toast === 'function') toast('正在检查更新（需要联网）…', 'ok');
    let r = null;
    try {
      r = await api('/api/update/check', {});
    } catch (e) {}
    if (typeof toast === 'function') {
      toast((r && r.msg) || (r && r.ok ? '已是最新版本' : '检查更新失败'), (r && r.ok) ? 'ok' : 'err');
    }
    try { if (typeof poll === 'function') await poll(); } catch (e) {}
    syncUpdate();
  }
  async function applyUpdate(confirmed) {
    if (updating) return;
    const U = updateData();
    const ver = (U && U.available_version) || '';
    if (!ver) return;
    const what = U.data_only ? '特征库数据' : '规则/程序文件';
    if (confirmed !== true) {
      if (!confirm('更新到 v' + ver + '（' + what + '）？\n\n更新包必须通过内置公钥验签，完成后会自动重启服务。')) return;
    }
    updating = true;
    syncUpdate();
    if (typeof toast === 'function') toast('正在下载并校验签名…', 'ok');
    let r = null;
    try {
      r = await api('/api/update/apply', { version: ver });
    } catch (e) {}
    if (!r || !r.ok) {
      updating = false; syncUpdate();
      if (typeof toast === 'function') toast((r && r.msg) || '更新失败', 'err');
      return;
    }
    if (typeof toast === 'function') toast(r.msg || ('已更新到 v' + ver + '，正在重启服务…'), 'ok');
    // 旧服务退出 → 新版本起来（版本号变了才刷新，避免旧服务还在应答时提前 reload）
    for (let i = 0; i < 100; i++) {
      await new Promise((res) => setTimeout(res, 500));
      try {
        const st = await fetch('/api/state?slim=1', { cache: 'no-store' }).then((x) => x.json());
        if (st && st.security && st.security.app_version === ver) {
          setTimeout(() => location.reload(), 350);
          return;
        }
      } catch (e) {}
    }
    updating = false; syncUpdate();
    if (typeof toast === 'function') toast('服务重启超时，请重新打开桌面快捷方式', 'err');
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

  /* ---------------------------------------------------- 勒索解密指引 */
  let RANSOM_CAT = null;
  let RANSOM_ERR = '';

  function ransomTagClass(st) {
    if (st === 'yes' || st === 'listed') return 'ok';
    if (st === 'partial') return 'warn';
    if (st === 'no') return 'bad';
    return 'dim';
  }
  function ransomConfZh(c) {
    return c === 'high' ? '把握较高' : c === 'medium' ? '把握一般' : '把握较低';
  }
  function ransomConfCls(c) {
    return c === 'high' ? 'ok' : c === 'medium' ? 'warn' : 'dim';
  }
  function ransomCopyText(text) {
    if (!text) return;
    try {
      navigator.clipboard.writeText(text).then(
        () => toast('官方链接已复制', 'ok'),
        () => toast('复制失败，请手动选择链接', 'err')
      );
    } catch (e) {
      toast('复制失败，请手动选择链接', 'err');
    }
  }
  async function ransomOpenUrl(url) {
    if (!url) return;
    try {
      const r = await api('/api/ransom/open', { url });
      if (r && r.msg) toast(r.msg, r.ok ? 'ok' : 'err');
    } catch (e) {
      toast('打开失败，请复制链接手动打开', 'err');
    }
  }
  function ransomToolHtml(t) {
    const dl = t.download || '';
    const guide = t.guide || '';
    const name = (t.provider || '官方') + ' 官方解密器';
    return '<div class="ransom-tool"><div class="ransom-tool-main"><b>' + esc(name) + '</b>' +
      (t.desc ? '<small>' + esc(t.desc) + '</small>' : '') + '</div><div class="ransom-tool-acts">' +
      (dl ? '<button class="btn mini primary" data-open-url="' + esc(dl) + '">打开下载页</button>' +
            '<button class="btn mini" data-copy="' + esc(dl) + '">复制链接</button>' : '') +
      (guide ? '<button class="btn mini" data-open-url="' + esc(guide) + '">使用说明</button>' : '') +
      '</div></div>';
  }

  async function ransomLoadCatalog() {
    if (RANSOM_CAT && RANSOM_CAT.families) { ransomRenderCatalog(); return; }
    if (RANSOM_CAT && RANSOM_CAT.loading) return;
    RANSOM_CAT = { loading: true, families: [] };
    ransomRenderCatalog();
    try {
      const r = await fetch('/api/ransom/catalog').then((x) => x.json());
      if (r && r.ok) { RANSOM_CAT = r; RANSOM_ERR = ''; }
      else { RANSOM_CAT = { families: [], family_count: 0, tool_count: 0 }; RANSOM_ERR = (r && r.msg) || '读取解密器目录失败'; }
    } catch (e) {
      RANSOM_CAT = { families: [], family_count: 0, tool_count: 0 };
      RANSOM_ERR = '读取解密器目录失败（服务未响应）';
    }
    ransomRenderCatalog();
  }

  function ransomRenderCatalog() {
    const box = q('#ransomCatList');
    const meta = q('#ransomCatMeta');
    const noteMeta = q('#ransomNoteMeta');
    if (!box) return;
    if (!RANSOM_CAT || RANSOM_CAT.loading) {
      box.innerHTML = '<div class="ransom-cat-empty">正在读取解密器目录…</div>';
      return;
    }
    if (RANSOM_ERR) {
      box.innerHTML = '<div class="ransom-cat-empty">' + esc(RANSOM_ERR) + '</div>';
      return;
    }
    const all = RANSOM_CAT.families || [];
    const qv = ((q('#ransomCatQ') && q('#ransomCatQ').value) || '').trim().toLowerCase();
    const words = qv ? qv.split(/\s+/) : [];
    const list = words.length ? all.filter((f) => {
      const hay = [f.id, f.name, f.short, (f.notes || ''),
        (f.tools || []).map((t) => t.provider).join(' ')].join(' ').toLowerCase();
      return words.every((w) => hay.indexOf(w) >= 0);
    }) : all;
    if (noteMeta) noteMeta.textContent = (RANSOM_CAT.family_count || all.length) + ' 个家族 / ' +
      (RANSOM_CAT.tool_count || 0) + ' 个官方工具链接';
    if (meta) meta.textContent = (RANSOM_CAT.family_count || all.length) + ' 个家族 · ' +
      (RANSOM_CAT.tool_count || 0) + ' 个工具' + (qv ? ' · 筛出 ' + list.length + ' 个' : '');
    if (!list.length) {
      box.innerHTML = '<div class="ransom-cat-empty">没有匹配的家族。换个关键词，或用上方的 ID Ransomware 在线识别。</div>';
      return;
    }
    box.innerHTML = list.map((f) => {
      const tools = f.tools || [];
      const first = tools[0] || {};
      const provs = Array.from(new Set(tools.map((t) => t.provider).filter(Boolean))).join(' / ');
      const acts = [];
      if (first.download) acts.push('<button class="btn mini primary" data-open-url="' + esc(first.download) + '">打开下载页</button>');
      if (first.guide) acts.push('<button class="btn mini" data-open-url="' + esc(first.guide) + '">使用说明</button>');
      if (first.download) acts.push('<button class="btn mini" data-copy="' + esc(first.download) + '">复制链接</button>');
      const hasMore = tools.length > 1 || !!f.notes || (f.links && f.links.length) || (f.name && f.name !== f.short);
      let more = '';
      if (hasMore) {
        const bits = [];
        if (f.name && f.name !== f.short) bits.push('<p><b>官方名称：</b>' + esc(f.name) + '</p>');
        if (f.notes) bits.push('<p>' + esc(f.notes) + '</p>');
        tools.forEach((t, i) => {
          const extra = [];
          if (t.download) extra.push('<button class="btn mini" data-open-url="' + esc(t.download) + '">打开下载页</button>');
          if (t.guide) extra.push('<button class="btn mini" data-open-url="' + esc(t.guide) + '">使用说明</button>');
          if (t.download) extra.push('<button class="btn mini" data-copy="' + esc(t.download) + '">复制链接</button>');
          bits.push('<p><b>' + esc(t.provider || ('官方工具 ' + (i + 1))) + '</b>' +
            (t.desc ? '：' + esc(t.desc) : '') +
            (extra.length ? ' <span style="white-space:nowrap">' + extra.join(' ') + '</span>' : '') + '</p>');
        });
        (f.links || []).forEach((l) => {
          if (l && l.url) bits.push('<p><b>' + esc(l.provider || '来源') + '</b>：<button class="btn mini" data-open-url="' + esc(l.url) + '">打开链接</button></p>');
        });
        more = '<div class="ransom-cat-more" hidden>' + bits.join('') + '</div>';
      }
      return '<div class="ransom-cat-row"><div class="ransom-cat-row-main">' +
        '<span class="ransom-cat-name">' + esc(f.short || f.name || f.id) + '</span>' +
        '<span class="ransom-cat-prov">' + esc(provs || '官方工具') +
          (tools.length > 1 ? ' · ' + tools.length + ' 个工具' : '') + '</span>' +
        '<span class="ransom-cat-acts">' + acts.join('') +
          (hasMore ? '<button class="btn mini" data-more="1">详情</button>' : '') +
        '</span></div>' + more + '</div>';
    }).join('');
  }

  let RANSOM_DEC_TIMER = 0;
  let RANSOM_DEC_FOLDER = '';
  let RANSOM_DEC_OUT = '';
  try {
    RANSOM_DEC_FOLDER = localStorage.getItem('yinhu-ransom-folder') || '';
    RANSOM_DEC_OUT = localStorage.getItem('yinhu-ransom-out') || '';
  } catch (e) {}

  function ransomDecPanelHtml() {
    return '<div class="ransom-dec" id="ransomDec">' +
      '<div class="ransom-dec-head"><b>一键批量解密（STOP/Djvu · 离线密钥变体）</b>' +
      '<span class="ransom-tag warn">仅 ID 以 t1 结尾可解</span></div>' +
      '<div class="ransom-dec-desc">填好被加密的文件夹路径，点「一键批量解密」：工具会扫描其中所有带 STOP/Djvu 标记的文件，向 Emsisoft 官方密钥接口查询离线密钥（只发送 Personal ID，不上传文件），把解出的文件按原目录结构写到新文件夹，不改动原文件。在线密钥（ID 不是 t1 结尾）目前无法解密，会统计为跳过；没有免费密钥时不要付赎金。</div>' +
      '<div class="ransom-dec-row"><input type="text" id="ransomDecFolder" autocomplete="off" spellcheck="false" placeholder="被加密的文件夹路径，例如 D:\\照片" value="' + esc(RANSOM_DEC_FOLDER) + '">' +
      '<button class="btn primary" id="btnRansomDecrypt" type="button">一键批量解密</button></div>' +
      '<div class="ransom-dec-row"><input type="text" id="ransomDecOut" autocomplete="off" spellcheck="false" placeholder="输出文件夹（可留空，默认：原文件夹_decrypted）" value="' + esc(RANSOM_DEC_OUT) + '"></div>' +
      '<div id="ransomDecStatus" class="ransom-dec-status"></div></div>';
  }

  function ransomRenderDecStatus(st) {
    const box = q('#ransomDecStatus');
    if (!box) return;
    if (!st || st.phase === 'idle') { box.innerHTML = ''; return; }
    const phaseZh = { scan: '扫描中', decrypt: '解密中', done: '已完成', error: '出错', cancelled: '已取消' }[st.phase] || String(st.phase || '');
    const total = st.total || 0;
    const done = st.done || 0;
    const pct = st.phase === 'done' ? 100 : (st.phase === 'scan' ? 6 : (total ? Math.min(99, Math.round(done * 100 / total)) : 10));
    let html = '<div class="ransom-dec-line"><b>' + esc(phaseZh) + '</b><span>' + esc(st.message || '') + '</span></div>' +
      '<div class="ransom-prog"><i style="width:' + pct + '%"></i></div>' +
      '<div class="ransom-dec-meta">找到 ' + esc(String(total)) + ' 个加密文件 · 成功 ' + esc(String(st.ok || 0)) +
      ' · 跳过 ' + esc(String(st.skipped || 0)) + (st.online ? '（其中无离线密钥 ' + esc(String(st.online)) + '）' : '') +
      ' · 失败 ' + esc(String(st.failed || 0)) + '</div>';
    if (st.key_msg) html += '<div class="ransom-dec-meta">密钥：' + esc(st.key_msg) + '</div>';
    if (st.running) {
      if (st.current) html += '<div class="ransom-dec-cur">当前：' + esc(st.current) + '</div>';
      html += '<div class="ransom-dec-acts"><button class="btn mini" id="btnRansomCancel" type="button">取消任务</button></div>';
    } else if (st.phase === 'done') {
      if (st.out_dir && (st.ok || 0) > 0) {
        html += '<div class="ransom-dec-cur">输出目录：' + esc(st.out_dir) + '</div>' +
          '<div class="ransom-dec-acts"><button class="btn mini primary" data-open-path="' + esc(st.out_dir) + '">打开输出文件夹</button></div>';
      } else if (!(st.ok || 0)) {
        html += '<div class="ransom-dec-cur">没有解出文件，未写入输出目录（多为在线密钥/无离线密钥，见上方统计）。</div>';
      }
      if (st.failed_samples && st.failed_samples.length) {
        html += '<ul class="ransom-ev">' + st.failed_samples.map((f) => '<li>' + esc(f.file || '') + '：' + esc(f.why || '') + '</li>').join('') + '</ul>';
      }
    } else if (st.phase === 'error') {
      html += '<div class="ransom-dec-line"><span>' + esc(st.error || '任务异常') + '</span></div>';
    }
    box.innerHTML = html;
  }

  async function ransomPollDecrypt() {
    clearTimeout(RANSOM_DEC_TIMER);
    try {
      const st = await fetch('/api/ransom/stopdjvu/status').then((x) => x.json());
      ransomRenderDecStatus(st);
      if (st && st.running) RANSOM_DEC_TIMER = setTimeout(ransomPollDecrypt, 700);
    } catch (e) {
      RANSOM_DEC_TIMER = setTimeout(ransomPollDecrypt, 1500);
    }
  }

  async function ransomStartDecrypt() {
    const fEl = q('#ransomDecFolder');
    const oEl = q('#ransomDecOut');
    const folder = ((fEl && fEl.value) || '').trim();
    const out = ((oEl && oEl.value) || '').trim();
    if (!folder) {
      toast('请先填写被加密的文件夹路径', 'err');
      if (fEl) fEl.focus();
      return;
    }
    RANSOM_DEC_FOLDER = folder;
    RANSOM_DEC_OUT = out;
    try {
      localStorage.setItem('yinhu-ransom-folder', folder);
      if (out) localStorage.setItem('yinhu-ransom-out', out); else localStorage.removeItem('yinhu-ransom-out');
    } catch (e) {}
    const btn = q('#btnRansomDecrypt');
    if (btn) { btn.disabled = true; btn.textContent = '正在启动…'; }
    try {
      const r = await api('/api/ransom/stopdjvu/start', { folder: folder, out_dir: out });
      if (!r || !r.ok) {
        toast((r && r.msg) || '启动失败', 'err');
        if (btn) { btn.disabled = false; btn.textContent = '一键批量解密'; }
        return;
      }
      toast('已开始扫描并解密，正在查询 Emsisoft 离线密钥…', 'ok');
      if (btn) { btn.disabled = false; btn.textContent = '重新开始'; }
      ransomPollDecrypt();
    } catch (e) {
      toast('启动失败：' + (e && e.message ? e.message : e), 'err');
      if (btn) { btn.disabled = false; btn.textContent = '一键批量解密'; }
    }
  }

  /* ---------------------------------------------------- 勒索防护（受控文件夹访问 / 保险箱 / 回滚） */
  let GUARD_CFA = null;
  let GUARD_DATA = null;
  let GUARD_TIMER = 0;

  function guardFmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }
  function guardRenderCfa() {
    const c = GUARD_CFA;
    if (!c) return;
    const stEl = q('#cfaState'), msgEl = q('#cfaMsg'), btn = q('#btnCfaEnable');
    if (stEl) {
      stEl.textContent = c.state_zh || '未知';
      stEl.className = 'ransom-tag ' + (c.state === 'enabled' ? 'ok' : c.state === 'audit' ? 'warn' : c.state === 'disabled' ? 'dim' : 'bad');
    }
    if (msgEl) {
      const bits = [];
      if (c.error) bits.push('错误：' + c.error);
      if (c.folders && c.folders.length) {
        bits.push('受保护文件夹 ' + c.folders.length + ' 个：' + c.folders.slice(0, 6).join('、') + (c.folders.length > 6 ? ' …' : ''));
      } else if (c.ok) {
        bits.push('受保护文件夹：系统默认（文档 / 图片 / 视频 / 音乐 / 桌面等）');
      }
      if (c.allowed_count) bits.push('已允许程序 ' + c.allowed_count + ' 个');
      bits.push(c.admin ? '当前是管理员权限，可直接修改' : '当前是普通权限，只能查看；开启需要管理员');
      msgEl.textContent = bits.join(' · ');
    }
    if (btn) {
      if (c.state === 'enabled') { btn.textContent = '已开启'; btn.disabled = true; }
      else if (c.state === 'audit') { btn.textContent = '改为阻止模式（开启）'; btn.disabled = !c.admin; }
      else { btn.textContent = '开启受控文件夹访问'; btn.disabled = !c.admin; }
    }
  }
  async function guardLoadCfa(force) {
    const stEl = q('#cfaState');
    if (stEl && !GUARD_CFA) { stEl.textContent = '读取中…'; stEl.className = 'ransom-tag dim'; }
    try {
      const r = await fetch('/api/guard/cfa').then((x) => x.json());
      GUARD_CFA = r || null;
      guardRenderCfa();
    } catch (e) {
      const msgEl = q('#cfaMsg');
      if (stEl) { stEl.textContent = '查询失败'; stEl.className = 'ransom-tag bad'; }
      if (msgEl) msgEl.textContent = '读取受控文件夹访问状态失败：服务未响应';
    }
  }
  async function guardEnableCfa() {
    const btn = q('#btnCfaEnable');
    if (btn) btn.disabled = true;
    try {
      const r = await api('/api/guard/cfa', { mode: 'enabled' });
      toast((r && r.msg) || (r && r.ok ? '已开启' : '设置失败'), r && r.ok ? 'ok' : 'err');
      if (r && r.status) { GUARD_CFA = r.status; guardRenderCfa(); }
      else { await guardLoadCfa(true); }
    } catch (e) {
      toast('设置失败：' + (e && e.message ? e.message : e), 'err');
      if (btn) btn.disabled = false;
    }
  }
  function guardRenderJob(job) {
    const box = q('#guardJobStatus');
    if (!box) return;
    if (!job || job.phase === 'idle' || (!job.running && !job.phase)) { box.innerHTML = ''; return; }
    const busy = !!job.running;
    const isRestore = job.kind === 'restore';
    const phaseZh = { scan: '扫描中', copy: isRestore ? '恢复中' : '备份中', done: isRestore ? '恢复完成' : '备份完成', error: '出错', cancelled: '已取消' }[job.phase] || String(job.phase || '');
    const total = job.total || 0, done = job.done || 0;
    const pct = job.phase === 'done' ? 100 : (total ? Math.min(99, Math.round(done * 100 / total)) : 5);
    let h = '<div class="guard-job-line"><b>' + esc((isRestore ? '回滚' : '备份') + ' · ' + phaseZh) + '</b><span>' + esc(job.message || '') + '</span></div>' +
      '<div class="ransom-prog"><i style="width:' + pct + '%"></i></div>' +
      '<div class="guard-job-meta">' + (total ? esc(String(done)) + ' / ' + esc(String(total)) + ' 个文件' : '') + (job.current ? ' · 当前：' + esc(job.current) : '') + '</div>';
    if (busy) h += '<div class="guard-job-acts"><button class="btn mini" data-guard-cancel="1" type="button">取消任务</button></div>';
    if (job.phase === 'done' && job.result && job.result.dest && isRestore) {
      h += '<div class="guard-job-meta">恢复位置：' + esc(job.result.dest) + '</div>' +
        '<div class="guard-job-acts"><button class="btn mini primary" data-open-path="' + esc(job.result.dest) + '" type="button">打开恢复目录</button></div>';
    }
    if (job.phase === 'done' && !isRestore && job.result && job.result.snapshot_dir) {
      h += '<div class="guard-job-meta">快照位置：' + esc(job.result.snapshot_dir) + '</div>';
    }
    if (job.phase === 'error') h += '<div class="guard-job-meta">错误：' + esc(job.error || job.message || '') + '</div>';
    box.innerHTML = h;
  }
  function guardRenderVault() {
    const d = GUARD_DATA;
    if (!d) return;
    const cfg = d.config || {};
    const srcEl = q('#vaultSource'), vEl = q('#vaultPath'), autoEl = q('#vaultAutoHours');
    if (srcEl && document.activeElement !== srcEl) srcEl.value = cfg.source || '';
    if (vEl && document.activeElement !== vEl) vEl.value = cfg.vault || '';
    if (autoEl) autoEl.value = cfg.auto_enabled ? String(cfg.auto_hours || 6) : '0';
    guardRenderJob(d.job);
    const box = q('#vaultSnapshots');
    if (!box) return;
    const list = d.snapshots || [];
    if (!list.length) {
      box.innerHTML = '<div class="guard-snaps-empty">还没有备份快照。填好要保护的文件夹后点「立即备份」。</div>';
      return;
    }
    box.innerHTML = list.slice(0, 30).map((s) =>
      '<div class="guard-snap-row"><div class="guard-snap-main"><b>' + esc(s.time_zh || '') + '</b><span>' + esc(s.source || '') + '</span></div>' +
      '<div class="guard-snap-meta">' + esc(String(s.files || 0)) + ' 个文件 · ' + esc(guardFmtBytes(s.bytes_total)) +
      (s.reason === 'auto' ? ' · 自动' : '') + (s.failed ? ' · 失败 ' + esc(String(s.failed)) : '') + '</div>' +
      '<div class="guard-snap-acts"><button class="btn mini" data-restore-id="' + esc(s.id || '') + '" data-restore-vault="' + esc(cfg.vault || '') + '" type="button">回滚到新文件夹</button></div></div>'
    ).join('');
  }
  async function guardLoadVault() {
    try {
      const r = await fetch('/api/guard/vault').then((x) => x.json());
      if (r && r.ok) { GUARD_DATA = r; guardRenderVault(); }
    } catch (e) {}
  }
  async function guardPollJob() {
    clearTimeout(GUARD_TIMER);
    try {
      const st = await fetch('/api/guard/job').then((x) => x.json());
      guardRenderJob(st);
      if (st && st.running) {
        GUARD_TIMER = setTimeout(guardPollJob, 600);
      } else if (st && st.phase === 'done') {
        const r = await fetch('/api/guard/vault').then((x) => x.json());
        if (r && r.ok) { GUARD_DATA = r; guardRenderVault(); }
      }
    } catch (e) {
      GUARD_TIMER = setTimeout(guardPollJob, 1500);
    }
  }
  async function guardStartBackup() {
    const src = ((q('#vaultSource') || {}).value || '').trim();
    const v = ((q('#vaultPath') || {}).value || '').trim();
    if (!src) {
      toast('请先填写要保护的文件夹路径', 'err');
      const el = q('#vaultSource');
      if (el) el.focus();
      return;
    }
    const btn = q('#btnVaultBackup');
    if (btn) btn.disabled = true;
    try {
      const r = await api('/api/guard/backup', { source: src, vault: v });
      if (!r || !r.ok) { toast((r && r.msg) || '启动备份失败', 'err'); return; }
      toast(r.msg || '已开始备份', 'ok');
      guardPollJob();
    } catch (e) {
      toast('启动备份失败：' + (e && e.message ? e.message : e), 'err');
    } finally {
      if (btn) btn.disabled = false;
    }
  }
  async function guardSaveAuto() {
    const src = ((q('#vaultSource') || {}).value || '').trim();
    const v = ((q('#vaultPath') || {}).value || '').trim();
    const hv = Number((q('#vaultAutoHours') || {}).value || 0);
    if (hv > 0 && !src) { toast('开启自动备份前先填要保护的文件夹路径', 'err'); return; }
    try {
      const r = await api('/api/guard/config', { source: src, vault: v, auto_enabled: hv > 0, auto_hours: hv > 0 ? hv : 6 });
      if (r && r.ok) {
        toast(hv > 0 ? ('已开启自动备份：每 ' + hv + ' 小时一次（监视器运行时）') : '已关闭自动备份', 'ok');
        guardLoadVault();
      } else {
        toast((r && r.msg) || '保存失败', 'err');
      }
    } catch (e) {
      toast('保存失败：' + (e && e.message ? e.message : e), 'err');
    }
  }
  async function guardStartRestore(vault, sid) {
    if (!sid) return;
    if (!confirm('把快照 ' + sid + ' 恢复到新文件夹？\n\n不会覆盖原文件，会自动生成新目录；最后一次备份之后的改动无法找回。')) return;
    try {
      const r = await api('/api/guard/restore', { vault: vault, snapshot_id: sid });
      if (!r || !r.ok) { toast((r && r.msg) || '启动恢复失败', 'err'); return; }
      toast(r.msg || '已开始恢复', 'ok');
      guardPollJob();
    } catch (e) {
      toast('启动恢复失败：' + (e && e.message ? e.message : e), 'err');
    }
  }

  function ransomRenderResult(r) {
    const box = q('#ransomResult');
    if (!box) return;
    if (!r || !r.ok) {
      box.innerHTML = '<div class="ransom-cand"><div class="ransom-cand-head"><b>识别失败</b></div>' +
        '<div class="ransom-cand-sub">' + esc((r && r.msg) || '服务未响应') + '</div></div>';
      return;
    }
    const kind = [];
    if (r.is_text) kind.push('看起来是文本（可能是勒索信）');
    else if (r.looks_encrypted) kind.push('高熵二进制数据（' + r.entropy + ' / 8，像加密或压缩文件）');
    else kind.push('二进制文件');
    if (r.size_zh) kind.push(r.size_zh);
    const fileHtml = '<div class="ransom-file"><b>' + esc(r.filename || '') + '</b><span>' +
      esc(kind.join(' · ')) + '</span></div>';
    const matches = r.matches || [];
    if (!matches.length) {
      box.innerHTML = fileHtml + '<div class="ransom-cand"><div class="ransom-cand-head"><b>没有匹配到已收录的家族</b>' +
        '<span class="ransom-tag dim">无法判断</span></div>' +
        '<div class="ransom-cand-sub">这不代表一定不能解密：内置特征是粗匹配（扩展名 / 勒索信文件名 / 关键词），新家族或随机扩展名会漏掉。' +
        '建议用 ID Ransomware 上传勒索信或加密样本在线识别，或在 No More Ransom 目录按家族名搜索。</div>' +
        '<div class="ransom-block">先别删除勒索信和加密文件，也不要对唯一一份数据反复“试验”解密。</div></div>';
      return;
    }
    const cards = matches.map((m) => {
      const rec = m.recovery || {};
      const cats = m.catalog || [];
      const seen = {};
      const tools = [];
      cats.forEach((c) => {
        (c.tools || []).forEach((t) => {
          const key = (t.download || '') + '|' + (t.provider || '');
          if (!seen[key]) { seen[key] = 1; tools.push(t); }
        });
      });
      const notes = [];
      if (rec.notes) notes.push(rec.notes);
      cats.forEach((c) => { if (c.notes) notes.push(c.notes); });
      const uniqNotes = Array.from(new Set(notes));
      let body = '<div class="ransom-cand"><div class="ransom-cand-head"><b>' + esc(m.name) + '</b>' +
        '<span class="ransom-tag ' + ransomConfCls(m.confidence) + '">' +
        esc(ransomConfZh(m.confidence)) + '（' + esc(String(m.score)) + '/100）</span>' +
        (rec.status_zh ? '<span class="ransom-tag ' + ransomTagClass(rec.status) + '">' + esc(rec.status_zh) + '</span>' : '') +
        '</div>';
      if (m.aliases && m.aliases.length) body += '<div class="ransom-cand-sub">别名：' + esc(m.aliases.join(' / ')) + '</div>';
      if (m.evidence && m.evidence.length) {
        body += '<ul class="ransom-ev">' + m.evidence.map((e) => '<li>' + esc(e) + '</li>').join('') + '</ul>';
      }
      uniqNotes.forEach((n) => { body += '<div class="ransom-block">' + esc(n) + '</div>'; });
      if (tools.length) {
        body += '<div class="ransom-tools">' + tools.map(ransomToolHtml).join('') + '</div>';
      } else if (rec.official_tool) {
        body += '<div class="ransom-block">官方工具：<b>' + esc(rec.official_tool) + '</b>' +
          (rec.official_tool_url ? ' <button class="btn mini primary" data-open-url="' + esc(rec.official_tool_url) +
            '">打开官方页面</button> <button class="btn mini" data-copy="' + esc(rec.official_tool_url) + '">复制链接</button>' : '') + '</div>';
      } else {
        body += '<div class="ransom-block">No More Ransom 目录里没有查到该家族的免费解密器。若确认是此家族，' +
          '请保留加密文件、勒索信和系统状态；不要付赎金，可关注 No More Ransom 后续是否发布解密器。</div>';
      }
      if (m.id === 'stop_djvu') body += ransomDecPanelHtml();
      body += '<div class="ransom-block">下一步：先断网隔离这台机器，备份加密文件与勒索信原件；' +
        '官方工具下载后先查毒；解密输出到单独目录，不要覆盖原文件。</div></div>';
      return body;
    }).join('');
    box.innerHTML = fileHtml + cards;
  }

  async function ransomIdentify(file) {
    const box = q('#ransomResult');
    if (box) box.innerHTML = '<div class="ransom-cand"><div class="ransom-cand-sub">正在本地分析（不上传文件）…</div></div>';
    try {
      const buf = await file.slice(0, 4096).arrayBuffer();
      const bytes = new Uint8Array(buf);
      let bin = '';
      for (let i = 0; i < bytes.length; i += 0x8000) {
        bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      }
      let tail_b64 = '';
      if ((file.size || 0) >= 78) {
        try {
          const tbuf = await file.slice(file.size - 78, file.size).arrayBuffer();
          const tb = new Uint8Array(tbuf);
          let tbin = '';
          for (let i = 0; i < tb.length; i++) tbin += String.fromCharCode(tb[i]);
          tail_b64 = btoa(tbin);
        } catch (e) {}
      }
      const r = await api('/api/ransom/identify', { name: file.name, size: file.size, head_b64: btoa(bin), tail_b64: tail_b64 });
      ransomRenderResult(r);
    } catch (e) {
      ransomRenderResult({ ok: false, msg: '读取或识别失败：' + (e && e.message ? e.message : e) });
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
      el.addEventListener('change', () => {
        if (el.dataset.set === 'sensitive' && el.checked) {
          // 先回到未勾选，弹「提示与限制」确认框；确认后再保存开启
          el.checked = false;
          openSensNotice();
          return;
        }
        save({ [el.dataset.set]: el.checked });
      });
    });

    const sensClose = q('#sensClose');
    if (sensClose) sensClose.addEventListener('click', closeSensNotice);
    const sensCancel = q('#btnSensCancel');
    if (sensCancel) sensCancel.addEventListener('click', closeSensNotice);
    const sensOk = q('#btnSensConfirm');
    if (sensOk) sensOk.addEventListener('click', confirmSensOn);
    const sensMask = q('#sensMask');
    if (sensMask) sensMask.addEventListener('click', (e) => { if (e.target === sensMask) closeSensNotice(); });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        const m = q('#sensMask');
        if (m && m.classList.contains('show')) closeSensNotice();
      }
    });

    const elv = q('#btnElevate');
    if (elv) elv.addEventListener('click', elevate);
    const enhBtn = q('#btnEnhanced');
    if (enhBtn) enhBtn.addEventListener('click', enableEnhanced);
    const dgBtn = q('#btnDefguardEnforce');
    if (dgBtn) dgBtn.addEventListener('click', async () => {
      dgBtn.disabled = true;
      try {
        const r = await api('/api/defguard/enforce', {});
        if (typeof toast === 'function') toast((r && r.msg) || (r && r.ok ? '已强制开启' : '操作失败'), r && r.ok ? 'ok' : 'err');
        try { if (typeof poll === 'function') poll(); } catch (e) {}
      } catch (e) {
        if (typeof toast === 'function') toast('请求失败：' + (e && e.message ? e.message : e), 'err');
      }
      dgBtn.disabled = false;
    });
    const restoreBtn = q('#btnRestoreNet');
    if (restoreBtn) restoreBtn.addEventListener('click', restoreNetwork);
    const pa = q('#pillAdmin');
    if (pa) pa.addEventListener('click', () => {
      if (S && S.dev_mode && !isAdmin()) elevate();
    });

    const ucheck = q('#btnUpdateCheck');
    if (ucheck) ucheck.addEventListener('click', checkUpdate);
    const uapply = q('#btnUpdateApply');
    if (uapply) uapply.addEventListener('click', () => applyUpdate(false));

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
      if (!confirm('退出监视器？将立即停止监视器与全部守护进程，下次双击桌面快捷方式重新启动。')) return;
      let r = null;
      try { r = await api('/api/shutdown'); } catch (e) {}
      if (!r || !r.ok) {
        toast((r && r.msg) || '停止失败', 'err');
        return;
      }
      toast('已停止：监视器与守护进程全部退出', 'ok');
      setTimeout(() => { try { window.close(); } catch (e) {} }, 180);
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

    // 勒索解密页：拖放 / 选择文件 → 本地识别；目录搜索；官方链接打开与复制
    const rdrop = q('#ransomDrop');
    const rfile = q('#ransomFile');
    if (rdrop && rfile) {
      rdrop.addEventListener('click', () => rfile.click());
      rdrop.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); rfile.click(); }
      });
      rfile.addEventListener('change', () => {
        const f = rfile.files && rfile.files[0];
        if (f) ransomIdentify(f);
        rfile.value = '';
      });
      ['dragenter', 'dragover'].forEach((ev) => rdrop.addEventListener(ev, (e) => {
        e.preventDefault(); e.stopPropagation(); rdrop.classList.add('over');
      }));
      ['dragleave', 'dragend'].forEach((ev) => rdrop.addEventListener(ev, (e) => {
        e.preventDefault(); rdrop.classList.remove('over');
      }));
      rdrop.addEventListener('drop', (e) => {
        e.preventDefault(); e.stopPropagation(); rdrop.classList.remove('over');
        const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (f) ransomIdentify(f);
      });
      // 拖到页面其他位置时别让 WebView 直接打开文件
      window.addEventListener('dragover', (e) => {
        if (e.dataTransfer && Array.from(e.dataTransfer.types || []).indexOf('Files') >= 0) e.preventDefault();
      });
      window.addEventListener('drop', (e) => {
        if (e.dataTransfer && Array.from(e.dataTransfer.types || []).indexOf('Files') >= 0) e.preventDefault();
      });
    }
    const rq = q('#ransomCatQ');
    if (rq) rq.addEventListener('input', () => { try { ransomRenderCatalog(); } catch (e) {} });
    const rtab = q('.tab[data-tab="ransom"]');
    if (rtab) rtab.addEventListener('click', () => {
      try { ransomLoadCatalog(); } catch (e) {}
      try { ransomPollDecrypt(); } catch (e) {}
      try { guardLoadCfa(false); } catch (e) {}
      try { guardLoadVault(); } catch (e) {}
      try { guardPollJob(); } catch (e) {}
    });
    document.addEventListener('click', (e) => {
      if (e.target.closest('#btnCfaRefresh')) { e.preventDefault(); guardLoadCfa(true); return; }
      if (e.target.closest('#btnCfaEnable')) { e.preventDefault(); guardEnableCfa(); return; }
      if (e.target.closest('#btnVaultBackup')) { e.preventDefault(); guardStartBackup(); return; }
      if (e.target.closest('#btnVaultRefresh')) {
        e.preventDefault();
        guardLoadVault().then(() => toast('已刷新快照列表', 'ok'));
        return;
      }
      if (e.target.closest('#btnVaultAutoSave')) { e.preventDefault(); guardSaveAuto(); return; }
      const rs = e.target.closest('[data-restore-id]');
      if (rs) { e.preventDefault(); guardStartRestore(rs.getAttribute('data-restore-vault') || '', rs.getAttribute('data-restore-id')); return; }
      const gc = e.target.closest('[data-guard-cancel]');
      if (gc) {
        e.preventDefault();
        api('/api/guard/cancel', {}).then((r) => { if (r && r.msg) toast(r.msg, r.ok ? 'ok' : 'err'); });
        return;
      }
      if (e.target.closest('#btnRansomDecrypt')) { e.preventDefault(); ransomStartDecrypt(); return; }
      if (e.target.closest('#btnRansomCancel')) {
        e.preventDefault();
        api('/api/ransom/stopdjvu/cancel', {}).then((r) => { if (r && r.msg) toast(r.msg, r.ok ? 'ok' : 'err'); });
        return;
      }
      const op = e.target.closest('[data-open-path]');
      if (op) {
        e.preventDefault();
        api('/api/open', { path: op.getAttribute('data-open-path') }).then((r) => {
          if (r && r.msg) toast(r.msg, r.ok ? 'ok' : 'err');
        });
        return;
      }
      const o = e.target.closest('[data-open-url]');
      if (o) { e.preventDefault(); ransomOpenUrl(o.getAttribute('data-open-url')); return; }
      const c = e.target.closest('[data-copy]');
      if (c) { e.preventDefault(); ransomCopyText(c.getAttribute('data-copy')); return; }
      const m = e.target.closest('[data-more]');
      if (m) {
        const row = m.closest('.ransom-cat-row');
        const bx = row && row.querySelector('.ransom-cat-more');
        if (bx) { bx.hidden = !bx.hidden; m.textContent = bx.hidden ? '详情' : '收起'; }
      }
    });
    document.addEventListener('input', (e) => {
      if (!e.target) return;
      if (e.target.id === 'ransomDecFolder') RANSOM_DEC_FOLDER = e.target.value || '';
      else if (e.target.id === 'ransomDecOut') RANSOM_DEC_OUT = e.target.value || '';
    });

    // 每次轮询后刷新健康分（包装 poll，不侵入原逻辑）
    const fgBoxEl = q('#fgBox');
    if (fgBoxEl) fgBoxEl.addEventListener('click', async (e) => {
      const qb = e.target.closest('[data-fgq]');
      if (qb) {
        e.preventDefault();
        const p = qb.getAttribute('data-fgq') || '';
        if (!confirm('把该可疑文件移入管理员保护隔离区？\n\n' + p + '\n\n（不会删除，可在隔离区还原）')) return;
        qb.disabled = true;
        try {
          const r = await api('/api/fileguard/quarantine', { path: p });
          _fgToast((r && r.msg) || (r && r.ok ? '已隔离' : '隔离失败'), r && r.ok ? 'ok' : 'err');
        } catch (err) { _fgToast('隔离请求失败', 'err'); }
        try { await poll(); } catch (err) {}
        return;
      }
      const qr = e.target.closest('[data-qrestore]');
      if (qr) {
        e.preventDefault();
        if (!confirm('把隔离文件还原到原位置？还原前请确认它确实安全。')) return;
        try {
          const r = await api('/api/quarantine/restore', { id: qr.getAttribute('data-qrestore') || '' });
          _fgToast((r && r.msg) || (r && r.ok ? '已还原' : '还原失败'), r && r.ok ? 'ok' : 'err');
        } catch (err) { _fgToast('还原请求失败', 'err'); }
        try { await poll(); } catch (err) {}
        return;
      }
      const qd = e.target.closest('[data-qdelete]');
      if (qd) {
        e.preventDefault();
        if (!confirm('从隔离区彻底删除该文件？此操作不可恢复。')) return;
        try {
          const r = await api('/api/quarantine/delete', { id: qd.getAttribute('data-qdelete') || '' });
          _fgToast((r && r.msg) || (r && r.ok ? '已删除' : '删除失败'), r && r.ok ? 'ok' : 'err');
        } catch (err) { _fgToast('删除请求失败', 'err'); }
        try { await poll(); } catch (err) {}
        return;
      }
    });
    const saBoxEl = q('#saBox');
    if (saBoxEl) saBoxEl.addEventListener('click', async (e) => {
      if (e.target.closest('#btnSysAuditRun')) {
        e.preventDefault();
        if (_fgBusy) return;
        _fgBusy = true;
        _fgToast('正在安全体检...', 'ok');
        try {
          const r = await api('/api/sysaudit/run', {});
          _fgToast((r && r.msg) || '体检完成', r && r.ok ? 'ok' : 'err');
        } catch (err) { _fgToast('体检请求失败', 'err'); }
        _fgBusy = false;
        try { await poll(); } catch (err) {}
        return;
      }
      const fx = e.target.closest('[data-fix]');
      if (fx) {
        e.preventDefault();
        if (_fgBusy) return;
        const fid = fx.getAttribute('data-fix') || '';
        if (!confirm('执行安全修复项：' + fid + '？\n（仅修改白名单内的安全设置；可撤销项见提示）')) return;
        _fgBusy = true;
        try {
          const r = await api('/api/sysaudit/fix', { fix_id: fid });
          _fgToast((r && r.msg) || (r && r.ok ? '已修复' : '修复失败'), r && r.ok ? 'ok' : 'err');
        } catch (err) { _fgToast('修复请求失败', 'err'); }
        _fgBusy = false;
        try { await poll(); } catch (err) {}
        return;
      }
      if (e.target.closest('#btnSysmonInstall')) {
        e.preventDefault();
        if (_fgBusy) return;
        if (!confirm('将从 Microsoft Sysinternals 官方下载并安装 Sysmon（会校验 Microsoft 数字签名），用于深度遥测。是否继续？')) return;
        _fgBusy = true;
        _fgToast('正在下载、校验并安装 Sysmon（可能需要十几秒）...', 'ok');
        try {
          const r = await api('/api/sysmon/install', {});
          _fgToast((r && r.msg) || 'Sysmon 安装结果未知', r && r.ok ? 'ok' : 'err');
        } catch (err) { _fgToast('Sysmon 安装请求失败', 'err'); }
        _fgBusy = false;
        try { await poll(); } catch (err) {}
        return;
      }
      if (e.target.closest('#btnSysmonUninstall')) {
        e.preventDefault();
        if (_fgBusy) return;
        if (!confirm('卸载 Sysmon 服务？')) return;
        _fgBusy = true;
        try {
          const r = await api('/api/sysmon/uninstall', {});
          _fgToast((r && r.msg) || 'Sysmon 卸载结果未知', r && r.ok ? 'ok' : 'err');
        } catch (err) { _fgToast('Sysmon 卸载请求失败', 'err'); }
        _fgBusy = false;
        try { await poll(); } catch (err) {}
        return;
      }
      if (e.target.closest('#btnPersistScan')) {
        e.preventDefault();
        if (_fgBusy) return;
        _fgBusy = true;
        try {
          const r = await api('/api/persist/scan', {});
          _fgToast('持久化面已重扫', r && r.ok ? 'ok' : 'err');
        } catch (err) { _fgToast('持久化重扫失败', 'err'); }
        _fgBusy = false;
        try { await poll(); } catch (err) {}
        return;
      }
    });

    if (typeof poll === 'function') {
      const orig = poll;
      poll = async function () {
        const r = await orig.apply(this, arguments);
        updateHealth();
        try { syncElevate(); } catch (e) {}
        try { syncEnhanced(); } catch (e) {}
        try { syncResponse(); } catch (e) {}
        try { syncUpdate(); } catch (e) {}
        try { syncFreeGuard(); } catch (e) {}
        return r;
      };
    }
  }

  /* ---------------------------------------------------- 免费增强：落盘/隔离/体检/Sysmon/持久化/SYSTEM 兜底 */
  let _fgBusy = false;
  function _fgToast(msg, kind) {
    try { if (typeof toast === 'function') toast(String(msg || ''), kind || 'ok'); } catch (e) {}
  }
  function _fgEsc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[c]));
  }
  function syncFreeGuard() {
    if (typeof STATE === 'undefined' || !STATE || !STATE.enhanced) return;
    const en = STATE.enhanced;
    const fg = en.fileguard || {};
    const fgBox = q('#fgBox'), fgCnt = q('#fgCount');
    if (fgCnt) fgCnt.textContent = fg.ready
      ? ((fg.total_findings || 0) + ' 条 · 监控 ' + (fg.root_count || 0) + ' 个目录')
      : '初始化中...';
    if (fgBox) {
      const list = fg.findings || [];
      const ql = (en.quarantine && en.quarantine.items) || [];
      let h = `<div class="wcard"><div class="wsub">自动监控下载目录、桌面、微信/QQ 接收目录（基线 ${Number(fg.baseline_files || 0)} 个可执行/脚本/压缩包文件）。新文件静态预检签名/MOTW/PE/双扩展名/LNK/脚本/压缩包，可疑项可用 Microsoft Defender 定向扫描；只告警不自动删除。${fg.last_error ? ' 最近错误：' + _fgEsc(fg.last_error) : ''}</div>`;
      if (!list.length) h += `<div class="wnone">暂无中危及以上落盘告警。</div>`;
      else {
        h += `<table class="wtable"><thead><tr><th>来源 / 评分</th><th>文件与命中原因</th><th>校验 / Defender</th><th class="wact">操作</th></tr></thead><tbody>`;
        for (const f of list.slice(0, 12)) {
          const reasons = (f.reasons || []).slice(0, 4).map((r) =>
            `<div class="wsub">[${_fgEsc(r.rule_id || '')}] ${_fgEsc(r.title || '')}：${_fgEsc(r.evidence || '')}</div>`).join('');
          h += `<tr><td>${_fgEsc(f.source || '')}<div class="wsub">${_fgEsc(f.level || '')} · ${Number(f.score || 0)} 分</div></td>` +
            `<td><div class="wlabel">${_fgEsc(f.name || '')}</div><div class="wpathline" title="${_fgEsc(f.path || '')}">${_fgEsc(f.path || '')}</div>${reasons}</td>` +
            `<td><div class="wsub">SHA256: ${_fgEsc(String(f.sha256 || '').slice(0, 16))}…</div>${f.defender_scan && f.defender_scan.result ? '<div class="wsub">Defender: ' + _fgEsc(f.defender_scan.result) + '</div>' : ''}</td>` +
            `<td class="wact">${f.path ? `<button class="btn mini danger" data-fgq="${_fgEsc(f.path)}">隔离</button>` : ''}</td></tr>`;
        }
        h += `</tbody></table>`;
      }
      h += `<div class="wsub" style="margin-top:10px"><b>隔离区</b>（管理员保护，共 ${ql.length} 项）</div>`;
      if (!ql.length) h += `<div class="wnone">隔离区为空。</div>`;
      else {
        h += `<table class="wtable"><thead><tr><th>隔离时间</th><th>原文件 / 原因</th><th class="wact">操作</th></tr></thead><tbody>` +
          ql.slice(0, 12).map((e) => `<tr><td>${_fgEsc(e.quarantined_at || '')}</td><td><div class="wlabel">${_fgEsc(e.name || '')}</div><div class="wpathline" title="${_fgEsc(e.original_path || '')}">${_fgEsc(e.original_path || '')}</div><div class="wsub">${_fgEsc(String(e.sha256 || '').slice(0, 16))}… ${_fgEsc(e.reason || '')}</div></td><td class="wact"><button class="btn mini" data-qrestore="${_fgEsc(e.id || '')}">还原</button> <button class="btn mini danger" data-qdelete="${_fgEsc(e.id || '')}">删除</button></td></tr>`).join('') +
          `</tbody></table>`;
      }
      h += `</div>`;
      fgBox.innerHTML = h;
    }
    const saBox = q('#saBox'), saCnt = q('#saCount');
    const au = en.sysaudit || {}, ac = au.counts || {};
    const sy = en.sysmon || {}, ps = en.persist || {}, sg = en.system_guard || {};
    if (saCnt) saCnt.textContent = au.checked_at ? `风险 ${ac.risk || 0} · 提醒 ${ac.warn || 0}` : '';
    if (saBox) {
      let h = `<div class="wcard"><div class="wacts" style="margin-top:0"><button class="btn primary" id="btnSysAuditRun">重新体检</button> <span class="wsub">只读检查 Defender、SmartScreen、防火墙、RDP、445、UAC、Office 宏、WSH、HVCI、安全启动、更新与 Defender 排除项。${au.checked_at_str ? '上次：' + _fgEsc(au.checked_at_str) : ''}</span></div>`;
      const items = au.items || [];
      if (items.length) {
        h += `<table class="wtable"><thead><tr><th>检查项</th><th>状态</th><th>详情</th><th class="wact">修复</th></tr></thead><tbody>` +
          items.map((it) => `<tr><td><div class="wlabel">${_fgEsc(it.name || it.id || '')}</div></td><td class="wsub">${_fgEsc({ ok: '正常', warn: '提醒', risk: '风险', info: '信息', unknown: '未知' }[it.status] || it.status || '')}</td><td><div class="wsub">${_fgEsc(it.detail || '')}</div></td><td class="wact">${it.fix_id ? `<button class="btn mini" data-fix="${_fgEsc(it.fix_id)}">修复</button>` : ''}</td></tr>`).join('') +
          `</tbody></table>`;
      } else h += `<div class="wnone">尚未完成体检；点击「重新体检」。</div>`;
      h += `</div>`;
      h += `<div class="wcard"><div class="wsub"><b>Sysmon 增强（可选，微软签名）</b>：${sy.installed ? ('已安装 · ' + (sy.running ? '运行中' : '未运行') + (sy.service && sy.service.name ? ' · 服务 ' + _fgEsc(sy.service.name) : '')) : '未安装'}。补充短命进程、远程线程、WMI 持久化、驱动加载与 DNS 查询等高信号事件。${sy.last_error ? ' 错误：' + _fgEsc(sy.last_error) : ''}</div><div class="wacts">${sy.installed ? `<button class="btn" id="btnSysmonUninstall">卸载 Sysmon</button>` : `<button class="btn" id="btnSysmonInstall">安装 Sysmon（可选）</button>`}</div>${Object.keys(sy.event_counts || {}).length ? `<div class="wsub">事件计数：${_fgEsc(Object.entries(sy.event_counts).slice(0, 6).map(([k, v]) => k + '=' + v).join(' · '))}</div>` : ''}</div>`;
      const pc = ps.counts || {};
      h += `<div class="wcard"><div class="wsub"><b>持久化面扩展</b>：${ps.initialized ? '已建立基线' : '等待首次扫描'}。Run/RunOnce ${pc.run || 0} · 启动文件夹 ${pc.startup || 0} · HKCU COM 覆盖 ${pc.com || 0} · 浏览器扩展 ${pc.browser_ext || 0} · IFEO ${pc.ifeo || 0} · WMI 消费者 ${pc.wmi_consumers || 0} · BITS ${pc.bits || 0}${ps.last_error ? ' 错误：' + _fgEsc(ps.last_error) : ''}</div><div class="wacts"><button class="btn mini" id="btnPersistScan">立即重扫持久化</button></div>`;
      const pf = (ps.findings || []).slice(0, 8);
      if (pf.length) h += pf.map((f) => `<div class="wsub">[${_fgEsc(f.rule_id || '')}] ${_fgEsc(f.title || '')}：${_fgEsc(f.evidence || '')}</div>`).join('');
      h += `</div>`;
      h += `<div class="wcard"><div class="wsub"><b>SYSTEM 兜底自愈任务</b>：${sg.installed ? '已安装（开机 + 每分钟）' : '未安装'}${sg.config_ok ? '' : ' · 配置缺失'}${sg.last_log ? ' · 最近：' + _fgEsc(sg.last_log) : ''}</div><div class="wnote">用户级自愈任务被禁用/删除时，SYSTEM 任务会用备份 XML 重建并触发它；普通权限无法结束 SYSTEM 进程。</div></div>`;
      saBox.innerHTML = h;
    }
    const bBox = q('#boundaryBox'), bCnt = q('#boundaryCount');
    const disc = STATE.disclosure || {};
    if (bCnt) bCnt.textContent = disc.model ? '用户态工具 · 无内核驱动/PPL' : '';
    if (bBox) {
      const bd = disc.boundaries || [], cur = disc.current || {}, warns = disc.warnings || [];
      let h = `<div class="wcard"><div class="wsub"><b>当前模式：</b>${_fgEsc(disc.model || '')}</div>`;
      h += `<div class="wsub">管理员：${cur.admin ? '是' : '否'} · 开发者模式：${cur.dev_mode ? '已开启（会放宽检测，仅调试用）' : '关闭'} · 开发者白名单条目：${Number(cur.dev_trust_entries || 0)} · 同用户令牌可读：${cur.token_readable ? '是（边界）' : '否'} · 进程 DACL 加固：${_fgEsc(cur.dacl_hardening || '')}</div>`;
      if (warns.length) h += `<div class="wnote" style="color:#ffd666">当前提醒：${warns.map(_fgEsc).join('；')}</div>`;
      h += `<table class="wtable"><thead><tr><th>边界</th><th>说明（用户有权知道）</th></tr></thead><tbody>` +
        bd.map((b) => `<tr><td><div class="wlabel">${_fgEsc(b.title || '')}</div></td><td><div class="wsub">${_fgEsc(b.detail || '')}</div></td></tr>`).join('') +
        `</tbody></table></div>`;
      bBox.innerHTML = h;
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
