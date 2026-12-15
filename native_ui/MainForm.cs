using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace SilverFoxUI
{
    public class MainForm : Form
    {
        private readonly string _url;
        private readonly int _port;
        private readonly ApiClient _api;
        private readonly int _startView = 0;
        private bool _debugSelectFirst = false;

        // shell
        private Panel _header, _side, _content;
        private Label _lblTitle, _lblSub, _lblPerm, _lblFoot;
        private StatusPill _pill;
        private Button _btnExport, _btnRescan;
        private List<NavButton> _nav = new List<NavButton>();
        private Panel[] _views = new Panel[6];
        private StartingOverlay _overlay;

        // process view
        private KpiStrip _kpi;
        private Panel _toolbar, _body, _detail;
        private TextBox _txtSearch;
        private ChipButton[] _chips = new ChipButton[4];
        private CheckBox _chkLive;
        private Label _lblCount, _lblDetailTitle;
        private DataGridView _gridProc;
        private RichTextBox _rtfDetail;
        private Button _btnOpenDir, _btnKill, _btnMute, _btnDetailClose;

        // alerts view
        private DataGridView _gridAlert;
        private RichTextBox _rtfAlert;

        // net view
        private Label _lblNetInfo;
        private DataGridView _gridNet;

        // artifacts view
        private DataGridView _gridArt;

        // rules view
        private DataGridView _gridRules;
        private bool _rulesLoaded, _rulesLoading;
        private List<RuleRow> _rules = new List<RuleRow>();

        // settings view
        private readonly string[] _setKeys = { "lite", "lowfreq", "autostart", "history", "tray", "notify", "daily_report" };
        private readonly string[] _setLabels = {
            "轻量模式（只看进程基本信息；关掉托盘 / 通知 / 历史 / 自启 / 每日巡检）",
            "低频扫描（每 5 秒一轮，最省电）",
            "开机自启（登录后自动打开本程序）",
            "记录进程出现历史",
            "后台托盘图标",
            "桌面通知提醒",
            "每日巡检报告"
        };
        private Dictionary<string, CheckBox> _setChk = new Dictionary<string, CheckBox>();
        private Label _lblSetStatus;
        private Button _btnSetSave, _btnSetReload;

        // state
        private Snapshot _snap;
        private bool _loading = true, _fetching = false;
        private int _fail = 0, _viewIndex = 0, _filterMode = 0;
        private bool _onlyLive = false, _triedSpawn = false, _suppressSel = false, _rescanning = false;
        private int _selectedPid = -1;
        private string _search = "";
        private Proc _selProc;
        private AlertRow _selAlert;
        private string _procSig = "", _alertSig = "", _netSig = "", _artSig = "";
        private System.Windows.Forms.Timer _pollTimer;

        public MainForm(string url, int startView, bool debugSelectFirst)
        {
            _url = url;
            _startView = startView;
            _debugSelectFirst = debugSelectFirst;
            try { _port = new Uri(url).Port; } catch { _port = 8787; }
            _api = new ApiClient(url);
            Text = "银狐进程监视器";
            Width = 1520; Height = 960;
            MinimumSize = new Size(1080, 660);
            StartPosition = FormStartPosition.Manual;
            BackColor = T.Bg;
            Font = T.FontBase;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            Native.DoubleBuffer(this);
            BuildShell();
            BuildProcessView();
            BuildAlertsView();
            BuildNetView();
            BuildArtView();
            BuildRulesView();
            BuildSettingsView();
            _overlay = new StartingOverlay();
            Controls.Add(_overlay);
            _overlay.BringToFront();
            ActiveControl = null;
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            LayoutAll();
            // 居中到**主屏**工作区。不能用 CenterScreen：WinForms 会按鼠标所在显示器居中，
            // 双屏（副屏坐标带负偏移）时窗口会跑到屏幕外 —— 实测 Location=(1983,-362)。
            try
            {
                var wa = Screen.PrimaryScreen.WorkingArea;
                int x = wa.X + Math.Max(0, (wa.Width - Width) / 2);
                int y = wa.Y + Math.Max(0, (wa.Height - Height) / 2);
                Location = new Point(x, y);
            }
            catch { }
            // 从隐藏/最小化的启动环境（计划任务、后台 shell、pythonw）被拉起时，WinForms 的
            // 第一次 Show 可能被 STARTUPINFO 压制 —— 导致窗口以最小化/后台状态出现。
            // 这里显式还原并置前，保证双击/启动器拉起时窗口一定在眼前。
            try
            {
                Native.ShowWindow(Handle, 9);   // SW_RESTORE
                Native.ShowWindow(Handle, 5);   // SW_SHOW
                Native.BringWindowToTop(Handle);
                Native.SetForegroundWindow(Handle);
            }
            catch { }
            _overlay.Visible = true;
            _overlay.BringToFront();
            _pollTimer = new System.Windows.Forms.Timer();
            _pollTimer.Interval = 1000;
            _pollTimer.Tick += delegate { PollOnce(); };
            _pollTimer.Start();
            if (_startView > 0 && _startView < _views.Length) SwitchView(_startView);
            PollOnce();
        }

        protected override void OnResize(EventArgs e) { base.OnResize(e); LayoutAll(); }

        // ============================================================ shell
        private void BuildShell()
        {
            _header = new Panel(); _header.BackColor = Color.White;
            _header.Paint += delegate(object s, PaintEventArgs pe)
            {
                using (var pen = new Pen(T.Border, 1f)) pe.Graphics.DrawLine(pen, 0, _header.Height - 1, _header.Width, _header.Height - 1);
            };
            Controls.Add(_header);

            _lblTitle = new Label();
            _lblTitle.Text = "银狐进程监视器"; _lblTitle.Font = T.FontTitle; _lblTitle.ForeColor = T.TextMain;
            _lblTitle.AutoSize = false; _lblTitle.BackColor = Color.White; _lblTitle.UseMnemonic = false;
            _lblTitle.SetBounds(56, 11, 320, 26); _header.Controls.Add(_lblTitle);
            var logo = new PictureBox();
            logo.SizeMode = PictureBoxSizeMode.Zoom; logo.BackColor = Color.White;
            try { if (Icon != null) logo.Image = Icon.ToBitmap(); } catch { }
            logo.SetBounds(18, 14, 32, 32); _header.Controls.Add(logo);
            _lblSub = new Label();
            _lblSub.Text = "SILVERFOX PROCESS SENTINEL"; _lblSub.Font = T.FontSub; _lblSub.ForeColor = T.TextFaint;
            _lblSub.AutoSize = true; _lblSub.BackColor = Color.White; _lblSub.SetBounds(58, 36, 380, 18);
            _header.Controls.Add(_lblSub);

            _pill = new StatusPill(); _pill.Set("正在检查…", T.Accent, T.AccentSoft);
            _header.Controls.Add(_pill);

            _lblPerm = new Label();
            _lblPerm.AutoSize = false; _lblPerm.BackColor = Color.White; _lblPerm.Font = T.FontSmall;
            _lblPerm.ForeColor = T.Green; _lblPerm.TextAlign = ContentAlignment.MiddleRight;
            _lblPerm.SetBounds(0, 20, 110, 24); _lblPerm.Text = "";
            _header.Controls.Add(_lblPerm);

            _btnRescan = MakeBtn("重新检查", false, 92);
            _btnRescan.Click += delegate { DoScan(); };
            _header.Controls.Add(_btnRescan);
            _btnExport = MakeBtn("导出报告", true, 96);
            _btnExport.Click += delegate { DoExport(); };
            _header.Controls.Add(_btnExport);

            _side = new Panel(); _side.BackColor = T.SideBg;
            Controls.Add(_side);
            string[] names = { "运行中的程序", "联网行为", "系统里留下的东西", "发现的问题", "检查规则与特征库", "设置" };
            for (int i = 0; i < names.Length; i++)
            {
                var nb = new NavButton(names[i], i);
                int idx = i;
                nb.Click += delegate { SwitchView(idx); };
                _nav.Add(nb); _side.Controls.Add(nb);
            }
            _nav[0].Selected = true;
            _lblFoot = new Label();
            _lblFoot.AutoSize = false; _lblFoot.BackColor = T.SideBg; _lblFoot.Font = T.FontSmall; _lblFoot.ForeColor = T.TextFaint;
            _lblFoot.Text = "● 本地实时"; _lblFoot.SetBounds(18, 10, 160, 22);
            _side.Controls.Add(_lblFoot);

            _content = new Panel(); _content.BackColor = T.Bg;
            Controls.Add(_content);
            for (int i = 0; i < _views.Length; i++)
            {
                var v = new Panel(); v.BackColor = T.Bg; v.Visible = (i == 0);
                _views[i] = v; _content.Controls.Add(v);
            }
        }

        private Button MakeBtn(string text, bool primary, int w)
        {
            var b = new Button();
            b.Text = text; b.Width = w; b.Height = 32; b.TabStop = false;
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = primary ? 0 : 1;
            b.FlatAppearance.BorderColor = T.Border;
            b.BackColor = primary ? T.Accent : Color.White;
            b.ForeColor = primary ? Color.White : T.TextMain;
            b.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(29, 78, 216) : Color.FromArgb(241, 245, 252);
            b.FlatAppearance.MouseDownBackColor = primary ? Color.FromArgb(30, 64, 175) : Color.FromArgb(232, 238, 248);
            b.Font = T.FontSmall; b.Cursor = Cursors.Hand; b.UseVisualStyleBackColor = false;
            return b;
        }

        private void SwitchView(int idx)
        {
            _viewIndex = idx;
            for (int i = 0; i < _nav.Count; i++) { _nav[i].Selected = (i == idx); _nav[i].Invalidate(); }
            for (int i = 0; i < _views.Length; i++) _views[i].Visible = (i == idx);
            LayoutAll();
            if (idx == 4 && !_rulesLoaded && !_rulesLoading) LoadRulesAsync();
            if (idx == 5) LoadSettingsAsync();
            ApplyCurrentView();
        }

        // ============================================================ layout
        private void LayoutAll()
        {
            if (_header == null) return;
            int W = ClientSize.Width, H = ClientSize.Height;
            _header.SetBounds(0, 0, W, 64);
            _side.SetBounds(0, 64, 188, Math.Max(0, H - 64));
            _content.SetBounds(188, 64, Math.Max(0, W - 188), Math.Max(0, H - 64));
            if (_overlay != null) _overlay.Bounds = ClientRectangle;
            LayoutHeader();
            LayoutSide();
            LayoutCurrentView();
        }

        private void LayoutHeader()
        {
            int right = _header.Width - 20;
            _btnExport.Location = new Point(right - _btnExport.Width, 16);
            _btnRescan.Location = new Point(_btnExport.Left - 10 - _btnRescan.Width, 16);
            _pill.Location = new Point(_btnRescan.Left - 18 - _pill.Width, 18);
            _lblPerm.Location = new Point(_pill.Left - 6 - _lblPerm.Width, 20);
            _lblSub.Text = _snap != null && _snap.Version != "" ? "SILVERFOX PROCESS SENTINEL · v" + _snap.Version : "SILVERFOX PROCESS SENTINEL · 原生版";
        }

        private void LayoutSide()
        {
            for (int i = 0; i < _nav.Count; i++) _nav[i].SetBounds(0, 16 + i * 46, _side.Width, 42);
            _lblFoot.Location = new Point(16, Math.Max(6, _side.Height - 32));
        }

        private void LayoutCurrentView()
        {
            int W = _content.Width, H = _content.Height;
            for (int i = 0; i < _views.Length; i++) _views[i].SetBounds(0, 0, W, H);
            LayoutView0(W, H);
            _lblNetInfo.Location = new Point(0, 2); _lblNetInfo.Size = new Size(W, 26);
            _gridNet.SetBounds(0, 34, W, Math.Max(0, H - 34));
            _gridArt.SetBounds(0, 0, W, H);
            _gridAlert.SetBounds(0, 0, W, Math.Max(0, H - 172));
            _rtfAlert.SetBounds(0, Math.Max(0, H - 162), W, 162);
            _gridRules.SetBounds(0, 0, W, H);
        }

        private void LayoutView0(int W, int H)
        {
            _kpi.SetBounds(0, 0, W, 92);
            _toolbar.SetBounds(0, 96, W, 42);
            _body.SetBounds(0, 140, W, Math.Max(0, H - 140));
            LayoutToolbar();
            LayoutBody();
        }

        private void LayoutToolbar()
        {
            _txtSearch.SetBounds(0, 5, 250, 30);
            int x = 262;
            for (int i = 0; i < _chips.Length; i++) { _chips[i].Location = new Point(x, 6); x += _chips[i].Width + 8; }
            _chkLive.Location = new Point(x + 8, 10);
            _lblCount.SetBounds(_toolbar.Width - 230, 9, 230, 22);
        }

        private void LayoutBody()
        {
            int W = _body.Width, H = _body.Height;
            bool show = _detail.Visible;
            if (show)
            {
                _detail.SetBounds(W - 430, 0, 430, H);
                _gridProc.SetBounds(0, 0, Math.Max(100, W - 442), H);
                _lblDetailTitle.SetBounds(16, 10, _detail.Width - 70, 24);
                _btnDetailClose.SetBounds(_detail.Width - 46, 10, 30, 28);
                _rtfDetail.SetBounds(12, 44, _detail.Width - 24, Math.Max(50, H - 44 - 52));
                int by = Math.Max(4, H - 42);
                _btnMute.Location = new Point(_detail.Width - 16 - _btnMute.Width, by);
                _btnKill.Location = new Point(_btnMute.Left - 8 - _btnKill.Width, by);
                _btnOpenDir.Location = new Point(_btnKill.Left - 8 - _btnOpenDir.Width, by);
            }
            else
            {
                _gridProc.SetBounds(0, 0, W, H);
            }
        }

        // ============================================================ view 0: processes
        private void BuildProcessView()
        {
            var v = _views[0];
            _kpi = new KpiStrip(); v.Controls.Add(_kpi);

            _toolbar = new Panel(); _toolbar.BackColor = T.Bg; v.Controls.Add(_toolbar);
            _txtSearch = new TextBox();
            _txtSearch.Font = T.FontBase; _txtSearch.BorderStyle = BorderStyle.FixedSingle; _txtSearch.AutoSize = false;
            _txtSearch.BackColor = Color.White; _txtSearch.ForeColor = T.TextMain;
            _toolbar.Controls.Add(_txtSearch);
            _txtSearch.TextChanged += delegate { _search = _txtSearch.Text.Trim(); RefreshProcView(); };

            string[] cnames = { "全部", "只看有问题的", "严重", "可疑" };
            for (int i = 0; i < cnames.Length; i++)
            {
                var cb = new ChipButton(cnames[i]); cb.Fit();
                int idx = i;
                cb.Click += delegate { SetFilter(idx); };
                _chips[i] = cb; _toolbar.Controls.Add(cb);
            }
            _chips[0].Selected = true;
            _chkLive = new CheckBox();
            _chkLive.Text = "只看正在联网的"; _chkLive.AutoSize = true; _chkLive.Font = T.FontSmall;
            _chkLive.BackColor = T.Bg; _chkLive.ForeColor = T.TextMuted; _chkLive.FlatStyle = FlatStyle.Standard;
            _chkLive.CheckedChanged += delegate { _onlyLive = _chkLive.Checked; RefreshProcView(); };
            _toolbar.Controls.Add(_chkLive);
            _lblCount = new Label(); _lblCount.AutoSize = false; _lblCount.BackColor = T.Bg; _lblCount.ForeColor = T.TextMuted;
            _lblCount.Font = T.FontSmall; _lblCount.TextAlign = ContentAlignment.MiddleRight; _lblCount.Text = "";
            _toolbar.Controls.Add(_lblCount);

            _body = new Panel(); _body.BackColor = T.Bg; v.Controls.Add(_body);
            _body.Resize += delegate { LayoutBody(); };

            _gridProc = MakeGrid();
            string[] cols = { "风险", "程序", "PID", "文件位置", "官方签名", "联网", "为什么被标记" };
            int[] widths = { 92, 168, 62, 240, 150, 52, 240 };
            float[] weights = { 0, 0, 0, 90, 0, 0, 110 };
            for (int i = 0; i < cols.Length; i++)
            {
                var c = new DataGridViewTextBoxColumn();
                c.HeaderText = cols[i]; c.Name = "c" + i;
                c.SortMode = DataGridViewColumnSortMode.NotSortable;
                if (weights[i] > 0) { c.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill; c.FillWeight = weights[i]; }
                else { c.AutoSizeMode = DataGridViewAutoSizeColumnMode.None; c.Width = widths[i]; }
                _gridProc.Columns.Add(c);
            }
            _gridProc.Columns[3].MinimumWidth = 150;
            _gridProc.Columns[6].MinimumWidth = 200;
            _gridProc.CellPainting += GridProc_CellPainting;
            _gridProc.SelectionChanged += delegate { ProcSelectionChanged(); };
            _gridProc.DataError += delegate { };
            _body.Controls.Add(_gridProc);

            _detail = new Panel(); _detail.BackColor = Color.White; _detail.Visible = false;
            _detail.Paint += delegate(object s, PaintEventArgs pe)
            {
                using (var pen = new Pen(T.Border, 1f)) pe.Graphics.DrawLine(pen, 0, 0, 0, _detail.Height);
                using (var pen = new Pen(T.Border, 1f)) pe.Graphics.DrawLine(pen, 0, _detail.Height - 1, _detail.Width, _detail.Height - 1);
            };
            _body.Controls.Add(_detail);
            _lblDetailTitle = new Label();
            _lblDetailTitle.Text = "进程详情"; _lblDetailTitle.Font = T.FontH2; _lblDetailTitle.ForeColor = T.TextMain;
            _lblDetailTitle.BackColor = Color.White; _lblDetailTitle.AutoSize = false; _lblDetailTitle.TextAlign = ContentAlignment.MiddleLeft;
            _detail.Controls.Add(_lblDetailTitle);
            _btnDetailClose = MakeBtn("×", false, 30); _btnDetailClose.Font = new Font("Microsoft YaHei UI", 11f, FontStyle.Bold);
            _btnDetailClose.Click += delegate { CloseDetail(); };
            _detail.Controls.Add(_btnDetailClose);
            _rtfDetail = new RichTextBox();
            _rtfDetail.ReadOnly = true; _rtfDetail.BorderStyle = BorderStyle.None; _rtfDetail.BackColor = Color.White;
            _rtfDetail.Font = T.FontBase; _rtfDetail.ForeColor = T.TextMain; _rtfDetail.DetectUrls = false;
            _rtfDetail.ScrollBars = RichTextBoxScrollBars.Vertical; _rtfDetail.WordWrap = true;
            _detail.Controls.Add(_rtfDetail);
            _btnOpenDir = MakeBtn("打开所在位置", false, 104); _btnOpenDir.Click += delegate { DoOpenDir(); };
            _btnKill = MakeBtn("结束进程", false, 86); _btnKill.Click += delegate { DoKill(); };
            _btnMute = MakeBtn("静音 1 小时", false, 96); _btnMute.Click += delegate { DoMute(); };
            _detail.Controls.Add(_btnOpenDir); _detail.Controls.Add(_btnKill); _detail.Controls.Add(_btnMute);

            Native.Cue(_txtSearch, "搜索程序名、文件位置、PID…");
        }

        private void SetFilter(int idx)
        {
            _filterMode = idx;
            for (int i = 0; i < _chips.Length; i++) { _chips[i].Selected = (i == idx); _chips[i].Invalidate(); }
            RefreshProcView();
        }

        private bool PassFilter(Proc p)
        {
            if (_onlyLive && p.ConnCount <= 0) return false;
            if (_filterMode == 1 && p.Level != "critical" && p.Level != "high") return false;
            if (_filterMode == 2 && p.Level != "critical") return false;
            if (_filterMode == 3 && p.Level != "high") return false;
            return true;
        }

        private bool MatchSearch(Proc p)
        {
            if (string.IsNullOrEmpty(_search)) return true;
            string q = _search.ToLowerInvariant();
            if ((p.Name ?? "").ToLowerInvariant().Contains(q)) return true;
            if ((p.Exe ?? "").ToLowerInvariant().Contains(q)) return true;
            if (p.Pid.ToString() == q) return true;
            return false;
        }

        private void GridProc_CellPainting(object sender, DataGridViewCellPaintingEventArgs e)
        {
            if (e.RowIndex < 0 || e.ColumnIndex < 0) return;
            var row = _gridProc.Rows[e.RowIndex];
            var p = row.Tag as Proc;
            if (p == null) return;
            if (e.ColumnIndex == 0)
            {
                e.Paint(e.CellBounds, DataGridViewPaintParts.Background | DataGridViewPaintParts.Border);
                T.DrawBadge(e.Graphics, e.CellBounds, T.RiskBadge(p.Level, p.Score), T.BgFor(p.Level), T.Fg(p.Level), T.FontSmall, row.Height);
                e.Handled = true;
            }
            else if (e.ColumnIndex == 6)
            {
                e.Paint(e.CellBounds, DataGridViewPaintParts.Background | DataGridViewPaintParts.Border);
                var g = e.Graphics;
                int x = e.CellBounds.X + 6, right = e.CellBounds.Right - 4;
                int y = e.CellBounds.Y + (e.CellBounds.Height - 20) / 2;
                int total = p.Findings.Count, drawn = 0;
                foreach (var f in p.Findings)
                {
                    string title = f.Title ?? "";
                    Size sz = TextRenderer.MeasureText(title, T.FontSmall, Size.Empty, TextFormatFlags.NoPadding);
                    int w = sz.Width + 14;
                    int remain = total - drawn;
                    if (x + w + (remain > 1 ? 40 : 0) > right) break;
                    T.FillRound(g, new RectangleF(x, y, w, 20), 6, T.BgFor(f.Severity));
                    TextRenderer.DrawText(g, title, T.FontSmall, new Rectangle(x, y, w, 20), T.Fg(f.Severity), TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
                    x += w + 4; drawn++;
                }
                if (drawn < total)
                {
                    string more = "+" + (total - drawn);
                    TextRenderer.DrawText(g, more, T.FontSmall, new Point(x, y + 2), T.TextFaint, TextFormatFlags.NoPadding);
                }
                if (total == 0)
                    TextRenderer.DrawText(g, "—", T.FontSmall, new Rectangle(e.CellBounds.X + 8, e.CellBounds.Y, e.CellBounds.Width - 10, e.CellBounds.Height), T.TextFaint, TextFormatFlags.Left | TextFormatFlags.VerticalCenter);
                e.Handled = true;
            }
        }

        private void ProcSelectionChanged()
        {
            if (_suppressSel) return;
            if (_gridProc.SelectedRows.Count == 0) return;
            var p = _gridProc.SelectedRows[0].Tag as Proc;
            if (p == null) return;
            if (_selectedPid == p.Pid && _detail.Visible) { _selProc = p; FillDetail(p); return; }
            _selectedPid = p.Pid;
            ShowDetail(p);
        }

        private void ShowDetail(Proc p)
        {
            _selProc = p;
            _lblDetailTitle.Text = "进程详情 · " + p.Name;
            FillDetail(p);
            _btnKill.Enabled = p.Pid > 4;
            bool hasDir = !string.IsNullOrEmpty(p.Dir) && Directory.Exists(p.Dir);
            _btnOpenDir.Enabled = hasDir;
            _btnMute.Enabled = !string.IsNullOrEmpty(p.Name);
            if (!_detail.Visible) { _detail.Visible = true; LayoutBody(); }
        }

        private void CloseDetail()
        {
            _selectedPid = -1;
            _detail.Visible = false;
            _suppressSel = true;
            try { _gridProc.ClearSelection(); } finally { _suppressSel = false; }
            LayoutBody();
        }

        private static string SigZh(string kind)
        {
            switch (kind)
            {
                case "ok": return "签名有效";
                case "unsigned": return "未签名";
                case "forged": return "签名无效/被篡改";
                case "untrusted": return "不受信任的签名";
                case "packaged": return "MSIX 包签名";
                case "noimage": return "无镜像文件";
                default: return "未知";
            }
        }

        private void RtfAdd(RichTextBox r, string text, Font f, Color c)
        {
            r.SelectionStart = r.TextLength; r.SelectionLength = 0;
            r.SelectionFont = f; r.SelectionColor = c;
            r.AppendText(text);
        }

        private void FillDetail(Proc p)
        {
            var r = _rtfDetail;
            r.SuspendLayout();
            r.Clear();
            RtfAdd(r, p.Name + "    PID " + p.Pid, T.FontH2, T.TextMain);
            RtfAdd(r, "\n" + T.Zh(p.Level) + "  评分 " + p.Score.ToString("0.#") + "\n\n", T.FontBold, T.Fg(p.Level));
            RtfAdd(r, "文件位置\n", T.FontSmall, T.TextMuted);
            RtfAdd(r, (string.IsNullOrEmpty(p.Exe) ? "（无）" : p.Exe) + "\n\n", T.FontBase, T.TextMain);
            RtfAdd(r, "父进程：", T.FontSmall, T.TextMuted);
            RtfAdd(r, (string.IsNullOrEmpty(p.ParentName) ? "—" : p.ParentName) + "  (" + p.Ppid + ")\n", T.FontBase, T.TextMain);
            RtfAdd(r, "账户：", T.FontSmall, T.TextMuted);
            RtfAdd(r, (string.IsNullOrEmpty(p.Username) ? "—" : p.Username) + "\n", T.FontBase, T.TextMain);
            RtfAdd(r, "官方签名：", T.FontSmall, T.TextMuted);
            RtfAdd(r, SigZh(p.SigKind) + (string.IsNullOrEmpty(p.SigCn) ? "" : "  ·  " + p.SigCn) + "\n", T.FontBase, p.SigKind == "ok" ? T.Green : T.TextMain);
            RtfAdd(r, "联网：", T.FontSmall, T.TextMuted);
            RtfAdd(r, p.ConnCount + " 条连接\n", T.FontBase, T.TextMain);
            if (!string.IsNullOrEmpty(p.Cmdline))
            {
                RtfAdd(r, "命令行\n", T.FontSmall, T.TextMuted);
                RtfAdd(r, p.Cmdline + "\n", T.FontSmall, T.TextMuted);
            }
            RtfAdd(r, "\n为什么被标记\n", T.FontBold, T.TextMain);
            if (p.Findings.Count == 0)
            {
                RtfAdd(r, "未发现可疑特征。\n", T.FontBase, T.TextFaint);
            }
            else
            {
                foreach (var f in p.Findings)
                {
                    RtfAdd(r, "• [" + T.Zh(f.Severity) + "] " + f.Title + "\n", T.FontBold, T.Fg(f.Severity));
                    if (!string.IsNullOrEmpty(f.Evidence))
                        RtfAdd(r, "    证据：" + f.Evidence.Replace("\r", "").Replace("\n", "\n    ") + "\n", T.FontSmall, T.TextMuted);
                    if (!string.IsNullOrEmpty(f.Advice))
                        RtfAdd(r, "    建议：" + f.Advice.Replace("\r", "").Replace("\n", "\n    ") + "\n", T.FontSmall, T.TextMuted);
                    RtfAdd(r, "\n", T.FontSmall, T.TextMuted);
                }
            }
            r.SelectionStart = 0; r.ScrollToCaret();
            r.ResumeLayout();
        }

        private void RefreshProcView()
        {
            ApplyProcView();
        }

        private void ApplyProcView()
        {
            if (_snap == null) return;
            _kpi.SetData(_snap);
            var list = new List<Proc>();
            foreach (var p in _snap.Procs)
            {
                if (!PassFilter(p) || !MatchSearch(p)) continue;
                list.Add(p);
            }
            list.Sort(delegate(Proc a, Proc b)
            {
                int c = b.Score.CompareTo(a.Score);
                if (c != 0) return c;
                return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
            });
            _lblCount.Text = "显示 " + list.Count + " / " + _snap.Procs.Count + " 个进程 · 每轮约 " + _snap.ScanMs + " 毫秒";
            var sb = new System.Text.StringBuilder();
            foreach (var p in list)
            {
                sb.Append(p.Pid).Append('|').Append(p.Score.ToString("0.##")).Append('|').Append(p.Level).Append('|').Append(p.SigKind).Append('|').Append(p.ConnCount).Append('|').Append(p.Findings.Count).Append('|').Append(p.Whitelisted ? 1 : 0).Append(';');
            }
            sb.Append("#").Append(_selectedPid);
            string sig = sb.ToString();
            if (sig == _procSig) return;
            _procSig = sig;

            _suppressSel = true;
            Native.SetRedraw(_gridProc, false);
            _gridProc.SuspendLayout();
            try
            {
                _gridProc.Rows.Clear();
                foreach (var p in list)
                {
                    int ri = _gridProc.Rows.Add(
                        T.RiskBadge(p.Level, p.Score),
                        p.Name,
                        p.Pid.ToString(),
                        p.Exe,
                        (p.SigKind == "ok" ? "✓ " : "") + SigZh(p.SigKind) + (string.IsNullOrEmpty(p.SigCn) ? "" : "\n " + p.SigCn),
                        p.ConnCount > 0 ? p.ConnCount.ToString() : "",
                        "");
                    var row = _gridProc.Rows[ri];
                    row.Tag = p;
                    row.Height = 34;
                    row.Cells[0].ToolTipText = T.RiskBadge(p.Level, p.Score);
                    row.Cells[3].ToolTipText = p.Exe;
                    row.Cells[4].ToolTipText = SigZh(p.SigKind) + (string.IsNullOrEmpty(p.SigCn) ? "" : " · " + p.SigCn);
                    var tips = new List<string>();
                    foreach (var f in p.Findings) tips.Add("[" + T.Zh(f.Severity) + "] " + f.Title);
                    row.Cells[6].ToolTipText = string.Join("\n", tips.ToArray());
                }
                // 恢复选中
                _gridProc.ClearSelection();
                if (_selectedPid > 0)
                {
                    foreach (DataGridViewRow row in _gridProc.Rows)
                    {
                        var p = row.Tag as Proc;
                        if (p != null && p.Pid == _selectedPid)
                        {
                            row.Selected = true;
                            _gridProc.CurrentCell = row.Cells[1];
                            break;
                        }
                    }
                }
            }
            finally
            {
                _gridProc.ResumeLayout();
                Native.SetRedraw(_gridProc, true);
                _gridProc.Invalidate();
                _suppressSel = false;
            }
            // 选中项若还在列表里，用最新数据刷新详情
            if (_selectedPid < 0 && _debugSelectFirst && _gridProc.Rows.Count > 0)
            {
                _debugSelectFirst = false;
                var first = _gridProc.Rows[0].Tag as Proc;
                if (first != null)
                {
                    _selectedPid = first.Pid;
                    ShowDetail(first);
                }
            }
            if (_selectedPid > 0 && _detail.Visible)
            {
                var cur = list.FirstOrDefault(delegate(Proc x) { return x.Pid == _selectedPid; });
                if (cur != null) { _lblDetailTitle.Text = "进程详情 · " + cur.Name; FillDetail(cur); }
                else CloseDetail();
            }
        }

        // ============================================================ grids
        private DataGridView MakeGrid()
        {
            var g = new DataGridView();
            g.BackgroundColor = Color.White;
            g.BorderStyle = BorderStyle.None;
            g.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
            g.GridColor = Color.FromArgb(238, 241, 246);
            g.RowHeadersVisible = false;
            g.AllowUserToAddRows = false;
            g.AllowUserToDeleteRows = false;
            g.AllowUserToResizeRows = false;
            g.AllowUserToResizeColumns = false;
            g.AllowUserToOrderColumns = false;
            g.ReadOnly = true;
            g.MultiSelect = false;
            g.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            g.EnableHeadersVisualStyles = false;
            g.ColumnHeadersHeight = 34;
            g.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            g.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
            g.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(248, 250, 253);
            g.ColumnHeadersDefaultCellStyle.ForeColor = Color.FromArgb(107, 114, 128);
            g.ColumnHeadersDefaultCellStyle.Font = T.FontSmall;
            g.ColumnHeadersDefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft;
            g.ColumnHeadersDefaultCellStyle.Padding = new Padding(6, 0, 0, 0);
            g.ColumnHeadersDefaultCellStyle.SelectionBackColor = Color.FromArgb(248, 250, 253);
            g.ColumnHeadersDefaultCellStyle.SelectionForeColor = Color.FromArgb(107, 114, 128);
            g.DefaultCellStyle.Font = T.FontBase;
            g.DefaultCellStyle.ForeColor = T.TextMain;
            g.DefaultCellStyle.BackColor = Color.White;
            g.DefaultCellStyle.SelectionBackColor = Color.FromArgb(236, 243, 255);
            g.DefaultCellStyle.SelectionForeColor = T.TextMain;
            g.DefaultCellStyle.WrapMode = DataGridViewTriState.False;
            g.DefaultCellStyle.Padding = new Padding(6, 0, 4, 0);
            g.AdvancedCellBorderStyle.Left = DataGridViewAdvancedCellBorderStyle.None;
            g.AdvancedCellBorderStyle.Right = DataGridViewAdvancedCellBorderStyle.None;
            g.RowTemplate.Height = 34;
            g.ShowCellToolTips = true;
            g.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
            Native.DoubleBuffer(g);
            return g;
        }

        private DataGridViewTextBoxColumn AddCol(DataGridView g, string title, int width, bool fill, float weight)
        {
            var c = new DataGridViewTextBoxColumn();
            c.HeaderText = title; c.SortMode = DataGridViewColumnSortMode.NotSortable;
            if (fill) { c.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill; c.FillWeight = weight; }
            else { c.AutoSizeMode = DataGridViewAutoSizeColumnMode.None; c.Width = width; }
            g.Columns.Add(c);
            return c;
        }

        private void PaintBadge(DataGridViewCellPaintingEventArgs e, string level, string text)
        {
            e.Paint(e.CellBounds, DataGridViewPaintParts.Background | DataGridViewPaintParts.Border);
            T.DrawBadge(e.Graphics, e.CellBounds, text, T.BgFor(level), T.Fg(level), T.FontSmall, e.CellBounds.Height);
            e.Handled = true;
        }

        // ============================================================ view 3: alerts
        private void BuildAlertsView()
        {
            var v = _views[3];
            _gridAlert = MakeGrid();
            AddCol(_gridAlert, "时间", 76, false, 0);
            AddCol(_gridAlert, "级别", 86, false, 0);
            AddCol(_gridAlert, "说明", 100, true, 100);
            v.Controls.Add(_gridAlert);
            _gridAlert.CellPainting += delegate(object s, DataGridViewCellPaintingEventArgs e)
            {
                if (e.RowIndex < 0 || e.ColumnIndex != 1) return;
                var a = _gridAlert.Rows[e.RowIndex].Tag as AlertRow;
                if (a == null) return;
                PaintBadge(e, a.Level, T.RiskBadge(a.Level, a.Score));
            };
            _rtfAlert = new RichTextBox();
            _rtfAlert.ReadOnly = true; _rtfAlert.BorderStyle = BorderStyle.FixedSingle; _rtfAlert.BackColor = Color.White;
            _rtfAlert.Font = T.FontBase; _rtfAlert.ForeColor = T.TextMain; _rtfAlert.DetectUrls = false;
            v.Controls.Add(_rtfAlert);
            _gridAlert.SelectionChanged += delegate
            {
                if (_gridAlert.SelectedRows.Count == 0) return;
                var a = _gridAlert.SelectedRows[0].Tag as AlertRow;
                if (a == null) return;
                FillAlert(a);
            };
        }

        private void FillAlert(AlertRow a)
        {
            var r = _rtfAlert;
            r.Clear();
            RtfAdd(r, a.Time + "   " + T.Zh(a.Level) + "  " + a.Score.ToString("0.#") + "   " + a.Name + "  (PID " + a.Pid + ")\n", T.FontBold, T.Fg(a.Level));
            if (!string.IsNullOrEmpty(a.Exe)) RtfAdd(r, a.Exe + "\n", T.FontSmall, T.TextMuted);
            if (!string.IsNullOrEmpty(a.Text)) RtfAdd(r, a.Text + "\n", T.FontBase, T.TextMain);
            foreach (var f in a.Rules)
            {
                RtfAdd(r, "• [" + T.Zh(f.Severity) + "] " + f.Title + "\n", T.FontBold, T.Fg(f.Severity));
                if (!string.IsNullOrEmpty(f.Evidence)) RtfAdd(r, "    证据：" + f.Evidence.Replace("\r", "").Replace("\n", "\n    ") + "\n", T.FontSmall, T.TextMuted);
                if (!string.IsNullOrEmpty(f.Advice)) RtfAdd(r, "    建议：" + f.Advice.Replace("\r", "").Replace("\n", "\n    ") + "\n", T.FontSmall, T.TextMuted);
                RtfAdd(r, "\n", T.FontSmall, T.TextMuted);
            }
            r.SelectionStart = 0; r.ScrollToCaret();
        }

        private void ApplyAlertsView()
        {
            if (_snap == null) return;
            var sb = new System.Text.StringBuilder();
            foreach (var a in _snap.Alerts) sb.Append(a.Time).Append(a.Name).Append(a.Level).Append(a.Pid).Append(';');
            string sig = sb.ToString();
            if (sig == _alertSig) return;
            _alertSig = sig;
            Native.SetRedraw(_gridAlert, false);
            _gridAlert.SuspendLayout();
            try
            {
                _gridAlert.Rows.Clear();
                foreach (var a in _snap.Alerts)
                {
                    int ri = _gridAlert.Rows.Add(a.Time, T.RiskBadge(a.Level, a.Score), string.IsNullOrEmpty(a.Text) ? a.Name : a.Text);
                    var row = _gridAlert.Rows[ri];
                    row.Tag = a; row.Height = 34;
                    row.Cells[2].ToolTipText = a.Text;
                }
                _gridAlert.ClearSelection();
                if (_selAlert != null)
                {
                    foreach (DataGridViewRow row in _gridAlert.Rows)
                    {
                        var a = row.Tag as AlertRow;
                        if (a != null && a.Time == _selAlert.Time && a.Pid == _selAlert.Pid && a.Name == _selAlert.Name)
                        { row.Selected = true; break; }
                    }
                }
            }
            finally { _gridAlert.ResumeLayout(); Native.SetRedraw(_gridAlert, true); _gridAlert.Invalidate(); }
        }

        // ============================================================ view 1: network
        private void BuildNetView()
        {
            var v = _views[1];
            _lblNetInfo = new Label();
            _lblNetInfo.AutoSize = false; _lblNetInfo.BackColor = T.Bg; _lblNetInfo.ForeColor = T.TextMuted;
            _lblNetInfo.Font = T.FontSmall; _lblNetInfo.Text = "网络观测数据加载中…";
            v.Controls.Add(_lblNetInfo);
            _gridNet = MakeGrid();
            AddCol(_gridNet, "程序", 150, false, 0);
            AddCol(_gridNet, "PID", 56, false, 0);
            AddCol(_gridNet, "目标", 168, false, 0);
            AddCol(_gridNet, "范围", 56, false, 0);
            AddCol(_gridNet, "规律性", 66, false, 0);
            AddCol(_gridNet, "风险", 88, false, 0);
            AddCol(_gridNet, "结论", 100, true, 100);
            v.Controls.Add(_gridNet);
            _gridNet.CellPainting += delegate(object s, DataGridViewCellPaintingEventArgs e)
            {
                if (e.RowIndex < 0 || e.ColumnIndex != 5) return;
                var f = _gridNet.Rows[e.RowIndex].Tag as FlowRow;
                if (f == null) return;
                PaintBadge(e, f.Level, T.RiskBadge(f.Level, f.Score));
            };
        }

        private static string FmtBytes(double b)
        {
            if (b < 1024) return b.ToString("0") + " B";
            if (b < 1048576) return (b / 1024).ToString("0.0") + " KB";
            if (b < 1073741824) return (b / 1048576).ToString("0.0") + " MB";
            return (b / 1073741824).ToString("0.0") + " GB";
        }

        private void ApplyNetView()
        {
            if (_snap == null) return;
            _lblNetInfo.Text = "实时连接 " + _snap.NetLive + " 条  ·  数据出 " + FmtBytes(_snap.NetBytesOut) + " / 入 " + FmtBytes(_snap.NetBytesIn) + "  ·  已记录流程 " + _snap.Flows.Count + " 条（按风险排序）";
            var sb = new System.Text.StringBuilder();
            foreach (var f in _snap.Flows) sb.Append(f.Pid).Append(f.Rip).Append(f.Rport).Append(f.Score.ToString("0.##")).Append(f.Level).Append(';');
            string sig = sb.ToString();
            if (sig == _netSig) return;
            _netSig = sig;
            var list = new List<FlowRow>(_snap.Flows);
            list.Sort(delegate(FlowRow a, FlowRow b)
            {
                int c = b.Score.CompareTo(a.Score);
                if (c != 0) return c;
                return b.Regularity.CompareTo(a.Regularity);
            });
            Native.SetRedraw(_gridNet, false);
            _gridNet.SuspendLayout();
            try
            {
                _gridNet.Rows.Clear();
                foreach (var f in list)
                {
                    string target = string.IsNullOrEmpty(f.Rip) ? "—" : f.Rip + ":" + f.Rport + (f.Proto != "" ? " (" + f.Proto.ToUpperInvariant() + ")" : "");
                    string verdict = !string.IsNullOrEmpty(f.Verdict) ? f.Verdict : (!string.IsNullOrEmpty(f.Note) ? f.Note : "");
                    int ri = _gridNet.Rows.Add(f.Name, f.Pid.ToString(), target, f.IpScope, f.Regularity > 0 ? f.Regularity.ToString("0") : "—", "", verdict);
                    var row = _gridNet.Rows[ri];
                    row.Tag = f; row.Height = 34;
                    row.Cells[6].ToolTipText = verdict + (string.IsNullOrEmpty(f.Note) ? "" : "\n" + f.Note);
                }
                _gridNet.ClearSelection();
            }
            finally { _gridNet.ResumeLayout(); Native.SetRedraw(_gridNet, true); _gridNet.Invalidate(); }
        }

        // ============================================================ view 2: artifacts
        private void BuildArtView()
        {
            var v = _views[2];
            _gridArt = MakeGrid();
            AddCol(_gridArt, "风险", 88, false, 0);
            AddCol(_gridArt, "名称", 100, true, 60);
            AddCol(_gridArt, "详情", 380, true, 100);
            AddCol(_gridArt, "状态", 110, false, 0);
            v.Controls.Add(_gridArt);
            _gridArt.CellPainting += delegate(object s, DataGridViewCellPaintingEventArgs e)
            {
                if (e.RowIndex < 0 || e.ColumnIndex != 0) return;
                var a = _gridArt.Rows[e.RowIndex].Tag as ArtifactRow;
                if (a == null) return;
                PaintBadge(e, a.Level, T.RiskBadge(a.Level, a.Score));
            };
        }

        private void ApplyArtView()
        {
            if (_snap == null) return;
            var sb = new System.Text.StringBuilder();
            foreach (var a in _snap.Artifacts) sb.Append(a.Id).Append(a.Title).Append(a.Level).Append(a.Score.ToString("0.##")).Append(';');
            string sig = sb.ToString();
            if (sig == _artSig) return;
            _artSig = sig;
            Native.SetRedraw(_gridArt, false);
            _gridArt.SuspendLayout();
            try
            {
                _gridArt.Rows.Clear();
                foreach (var a in _snap.Artifacts)
                {
                    string sub = string.IsNullOrEmpty(a.Subtitle) ? a.Path : a.Subtitle;
                    int ri = _gridArt.Rows.Add("", a.Title, sub, a.State);
                    var row = _gridArt.Rows[ri];
                    row.Tag = a; row.Height = 34;
                    row.Cells[1].ToolTipText = a.Title;
                    row.Cells[2].ToolTipText = sub;
                }
                _gridArt.ClearSelection();
            }
            finally { _gridArt.ResumeLayout(); Native.SetRedraw(_gridArt, true); _gridArt.Invalidate(); }
        }

        // ============================================================ view 4: rules
        private void BuildRulesView()
        {
            var v = _views[4];
            _gridRules = MakeGrid();
            AddCol(_gridRules, "编号", 84, false, 0);
            AddCol(_gridRules, "级别", 78, false, 0);
            AddCol(_gridRules, "名称", 300, false, 0);
            AddCol(_gridRules, "说明", 100, true, 100);
            v.Controls.Add(_gridRules);
            _gridRules.CellPainting += delegate(object s, DataGridViewCellPaintingEventArgs e)
            {
                if (e.RowIndex < 0 || e.ColumnIndex != 1) return;
                var r = _gridRules.Rows[e.RowIndex].Tag as RuleRow;
                if (r == null) return;
                PaintBadge(e, r.Severity, r.SeverityZh);
            };
        }

        private void LoadRulesAsync()
        {
            _rulesLoading = true;
            ThreadPool.QueueUserWorkItem(delegate
            {
                List<RuleRow> list = null;
                try
                {
                    string txt = _api.Get("/api/rules", 6000);
                    var wrap = J.D(_api.Parse("{\"a\":" + txt + "}"));
                    var arr = J.L(wrap, "a");
                    list = new List<RuleRow>();
                    foreach (var o in arr)
                    {
                        var d = J.D(o); if (d == null) continue;
                        var r = new RuleRow();
                        r.RuleId = J.S(d, "rule_id"); r.Title = J.S(d, "title"); r.Severity = J.S(d, "severity");
                        r.SeverityZh = J.S(d, "severity_zh"); r.Desc = J.S(d, "desc");
                        list.Add(r);
                    }
                    list.Sort(delegate(RuleRow a, RuleRow b) { return string.CompareOrdinal(a.RuleId, b.RuleId); });
                }
                catch { }
                Ui(delegate
                {
                    _rulesLoading = false;
                    if (list == null) return;
                    _rules = list; _rulesLoaded = true;
                    Native.SetRedraw(_gridRules, false);
                    _gridRules.SuspendLayout();
                    try
                    {
                        _gridRules.Rows.Clear();
                        foreach (var r in _rules)
                        {
                            int ri = _gridRules.Rows.Add(r.RuleId, r.SeverityZh, r.Title, r.Desc);
                            _gridRules.Rows[ri].Tag = r; _gridRules.Rows[ri].Height = 34;
                        }
                        _gridRules.ClearSelection();
                    }
                    finally { _gridRules.ResumeLayout(); Native.SetRedraw(_gridRules, true); _gridRules.Invalidate(); }
                });
            });
        }

        // ============================================================ view 5: settings
        private void BuildSettingsView()
        {
            var v = _views[5];
            v.AutoScroll = true;
            var lbl = new Label();
            lbl.Text = "设置"; lbl.Font = T.FontTitle; lbl.ForeColor = T.TextMain; lbl.AutoSize = true;
            lbl.Location = new Point(24, 20); v.Controls.Add(lbl);
            var sub = new Label();
            sub.Text = "修改后点「保存设置」，立即生效。"; sub.Font = T.FontSmall; sub.ForeColor = T.TextMuted; sub.AutoSize = true;
            sub.Location = new Point(24, 52); v.Controls.Add(sub);
            for (int i = 0; i < _setKeys.Length; i++)
            {
                var cb = new CheckBox();
                cb.Text = _setLabels[i]; cb.AutoSize = true; cb.Font = T.FontBase; cb.ForeColor = T.TextMain;
                cb.BackColor = T.Bg; cb.Location = new Point(26, 88 + i * 36);
                _setChk[_setKeys[i]] = cb; v.Controls.Add(cb);
            }
            _btnSetSave = MakeBtn("保存设置", true, 100);
            _btnSetSave.Location = new Point(24, 88 + _setKeys.Length * 36 + 14);
            _btnSetSave.Click += delegate { SaveSettingsAsync(); };
            v.Controls.Add(_btnSetSave);
            _btnSetReload = MakeBtn("重新载入", false, 96);
            _btnSetReload.Location = new Point(24 + 110, 88 + _setKeys.Length * 36 + 14);
            _btnSetReload.Click += delegate { LoadSettingsAsync(); };
            v.Controls.Add(_btnSetReload);
            _lblSetStatus = new Label();
            _lblSetStatus.AutoSize = false; _lblSetStatus.Font = T.FontSmall; _lblSetStatus.ForeColor = T.TextMuted;
            _lblSetStatus.BackColor = T.Bg; _lblSetStatus.Location = new Point(24 + 220, 88 + _setKeys.Length * 36 + 20);
            _lblSetStatus.Size = new Size(760, 24); _lblSetStatus.Text = "";
            v.Controls.Add(_lblSetStatus);
        }

        private void LoadSettingsAsync()
        {
            _lblSetStatus.ForeColor = T.TextMuted; _lblSetStatus.Text = "正在读取设置…";
            ThreadPool.QueueUserWorkItem(delegate
            {
                string err = null;
                Dictionary<string, object> settings = null, effective = null;
                try
                {
                    string txt = _api.Get("/api/settings", 5000);
                    var root = J.D(_api.Parse(txt));
                    settings = J.D(root, "settings"); effective = J.D(root, "effective");
                }
                catch (Exception ex) { err = ex.Message; }
                Ui(delegate
                {
                    if (settings == null)
                    {
                        _lblSetStatus.ForeColor = T.Red; _lblSetStatus.Text = "读取设置失败：" + (err ?? "未知错误"); return;
                    }
                    foreach (var k in _setKeys) if (_setChk.ContainsKey(k)) _setChk[k].Checked = J.B(settings, k);
                    string eff = "当前生效：轻量=" + (J.B(effective, "lite") ? "是" : "否") + "  低频=" + (J.B(effective, "lowfreq") ? "是" : "否")
                        + "  自启=" + (J.B(effective, "autostart") ? "是" : "否") + "  历史=" + (J.B(effective, "history") ? "是" : "否")
                        + "  托盘=" + (J.B(effective, "tray") ? "是" : "否");
                    _lblSetStatus.ForeColor = T.TextMuted; _lblSetStatus.Text = eff;
                });
            });
        }

        private void SaveSettingsAsync()
        {
            var patch = new Dictionary<string, object>();
            foreach (var k in _setKeys) if (_setChk.ContainsKey(k)) patch[k] = _setChk[k].Checked;
            var body = new Dictionary<string, object>(); body["settings"] = patch;
            _lblSetStatus.ForeColor = T.TextMuted; _lblSetStatus.Text = "正在保存…";
            ThreadPool.QueueUserWorkItem(delegate
            {
                string msg = ""; bool ok = false;
                try
                {
                    var root = J.D(_api.Parse(_api.Post("/api/settings", body)));
                    ok = J.B(root, "ok"); msg = J.S(root, "msg");
                }
                catch (Exception ex) { msg = ex.Message; }
                Ui(delegate
                {
                    _lblSetStatus.ForeColor = ok ? T.Green : T.Red;
                    _lblSetStatus.Text = ok ? ("已保存。 " + msg) : ("保存失败：" + msg);
                    if (ok) LoadSettingsAsync();
                });
            });
        }

        // ============================================================ actions
        private void RunPost(string path, Dictionary<string, object> body, Action<bool, string> done)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                bool ok = false; string msg = "";
                try
                {
                    var root = J.D(_api.Parse(_api.Post(path, body)));
                    ok = J.B(root, "ok"); msg = J.S(root, "msg");
                }
                catch (Exception ex) { msg = ex.Message; }
                Ui(delegate { if (done != null) done(ok, msg); });
            });
        }

        private void DoScan()
        {
            RunPost("/api/scan", new Dictionary<string, object>(), delegate(bool ok, string msg)
            {
                if (!ok) MessageBox.Show(this, "重新检查失败：" + msg, "银狐进程监视器", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            });
        }

        private void DoExport()
        {
            RunPost("/api/export", new Dictionary<string, object>(), delegate(bool ok, string msg)
            {
                if (ok)
                {
                    string path = "";
                    MessageBox.Show(this, "报告已导出：\n" + (path == "" ? msg : msg), "银狐进程监视器", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                else MessageBox.Show(this, "导出失败：" + msg, "银狐进程监视器", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            });
        }

        private void DoOpenDir()
        {
            if (_selProc == null || string.IsNullOrEmpty(_selProc.Dir)) return;
            var b = new Dictionary<string, object>(); b["path"] = _selProc.Dir;
            RunPost("/api/open", b, delegate(bool ok, string msg)
            {
                if (!ok) MessageBox.Show(this, "打开失败：" + msg, "银狐进程监视器", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            });
        }

        private void DoKill()
        {
            if (_selProc == null) return;
            var p = _selProc;
            if (MessageBox.Show(this, "确定要结束 " + p.Name + " (PID " + p.Pid + ") 吗？", "银狐进程监视器", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            var b = new Dictionary<string, object>(); b["pid"] = p.Pid;
            RunPost("/api/kill", b, delegate(bool ok, string msg)
            {
                MessageBox.Show(this, msg, "银狐进程监视器", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            });
        }

        private void DoMute()
        {
            if (_selProc == null) return;
            var p = _selProc;
            var b = new Dictionary<string, object>(); b["name"] = p.Name; b["minutes"] = 60;
            RunPost("/api/mute", b, delegate(bool ok, string msg)
            {
                MessageBox.Show(this, msg, "银狐进程监视器", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            });
        }

        // ============================================================ polling
        private void Ui(Action a)
        {
            if (IsDisposed) return;
            try { if (InvokeRequired) BeginInvoke(a); else a(); } catch { }
        }

        private void PollOnce()
        {
            if (_fetching) return;
            _fetching = true;
            ThreadPool.QueueUserWorkItem(delegate
            {
                Snapshot snap = null; string err = null;
                try
                {
                    string txt = _api.Get("/api/state?slim=1", 4000);
                    snap = Snapshot.Parse(_api.Parse(txt));
                }
                catch (Exception ex) { err = ex.Message; }
                Ui(delegate
                {
                    _fetching = false;
                    if (snap != null) { _fail = 0; _snap = snap; ApplySnapshot(); }
                    else { _fail++; OnFetchFail(err); }
                });
            });
        }

        private void OnFetchFail(string err)
        {
            if (_snap == null)
            {
                // 服务还没起来：继续显示启动页；若 2 次失败且还没尝试拉起任务，替用户拉一次
                if (_fail >= 2 && !_triedSpawn)
                {
                    _triedSpawn = true;
                    try
                    {
                        var psi = new System.Diagnostics.ProcessStartInfo("schtasks.exe", "/run /tn SilverFoxSentinel");
                        psi.CreateNoWindow = true; psi.UseShellExecute = false;
                        psi.WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden;
                        System.Diagnostics.Process.Start(psi);
                    }
                    catch { }
                }
                _overlay.Visible = true;
                _overlay.BringToFront();
            }
            else
            {
                _pill.Set("服务未连接，等待恢复…", T.Orange, T.OrangeSoft);
                LayoutHeader();
            }
        }

        private void ApplySnapshot()
        {
            if (_loading)
            {
                _loading = false;
                _overlay.Visible = false;
            }
            if (_snap == null) return;
            LayoutHeader();
            if (_lblSub.Text.IndexOf("v" + _snap.Version) < 0)
                _lblSub.Text = "SILVERFOX PROCESS SENTINEL · v" + _snap.Version;
            if (!_snap.Admin) _pill.Set("权限不完整 · 部分监控不可用", T.Amber, T.AmberSoft);
            else if (_snap.Critical + _snap.High > 0) _pill.Set("发现 " + (_snap.Critical + _snap.High) + " 个严重/可疑问题", T.Red, T.RedSoft);
            else _pill.Set("正在盯着 · 目前没问题", T.Green, T.GreenSoft);
            _lblPerm.Text = _snap.Admin ? "管理员权限" : "普通权限";
            _lblPerm.ForeColor = _snap.Admin ? T.Green : T.Orange;
            if (!_snap.IntegrityOk) { _lblPerm.Text = "完整性异常"; _lblPerm.ForeColor = T.Red; }
            int up = (int)_snap.Uptime;
            _lblFoot.Text = "● 本地实时   已运行 " + (up / 3600).ToString("00") + ":" + ((up / 60) % 60).ToString("00") + ":" + (up % 60).ToString("00");
            ApplyCurrentView();
        }

        private void ApplyCurrentView()
        {
            if (_snap == null) return;
            switch (_viewIndex)
            {
                case 0: ApplyProcView(); break;
                case 1: ApplyNetView(); break;
                case 2: ApplyArtView(); break;
                case 3: ApplyAlertsView(); break;
                case 4: break;
                case 5: break;
            }
        }
    }
}
