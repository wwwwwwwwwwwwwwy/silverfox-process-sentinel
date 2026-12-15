using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace SilverFoxUI
{
    public static class T
    {
        public static readonly Color Bg = Color.FromArgb(244, 246, 251);
        public static readonly Color SideBg = Color.FromArgb(247, 249, 253);
        public static readonly Color Card = Color.White;
        public static readonly Color Border = Color.FromArgb(229, 233, 242);
        public static readonly Color TextMain = Color.FromArgb(17, 24, 39);
        public static readonly Color TextMuted = Color.FromArgb(107, 114, 128);
        public static readonly Color TextFaint = Color.FromArgb(156, 163, 175);
        public static readonly Color Accent = Color.FromArgb(37, 99, 235);
        public static readonly Color AccentSoft = Color.FromArgb(232, 240, 254);
        public static readonly Color Green = Color.FromArgb(22, 163, 74);
        public static readonly Color GreenSoft = Color.FromArgb(231, 247, 238);
        public static readonly Color Red = Color.FromArgb(185, 28, 28);
        public static readonly Color RedSoft = Color.FromArgb(254, 226, 226);
        public static readonly Color Orange = Color.FromArgb(194, 65, 12);
        public static readonly Color OrangeSoft = Color.FromArgb(255, 237, 213);
        public static readonly Color Amber = Color.FromArgb(180, 83, 9);
        public static readonly Color AmberSoft = Color.FromArgb(254, 243, 199);
        public static readonly Color GraySoft = Color.FromArgb(243, 244, 246);

        public static readonly Font FontTitle = new Font("Microsoft YaHei UI", 12f, FontStyle.Bold);
        public static readonly Font FontSub = new Font("Microsoft YaHei UI", 8f, FontStyle.Regular);
        public static readonly Font FontBase = new Font("Microsoft YaHei UI", 9f, FontStyle.Regular);
        public static readonly Font FontBold = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold);
        public static readonly Font FontSmall = new Font("Microsoft YaHei UI", 8.25f, FontStyle.Regular);
        public static readonly Font FontNum = new Font("Microsoft YaHei UI", 17f, FontStyle.Bold);
        public static readonly Font FontNav = new Font("Microsoft YaHei UI", 10f, FontStyle.Regular);
        public static readonly Font FontNavBold = new Font("Microsoft YaHei UI", 10f, FontStyle.Bold);
        public static readonly Font FontH2 = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Bold);

        public static Color Fg(string level)
        {
            switch (level)
            {
                case "critical": return Red;
                case "high": return Orange;
                case "medium": return Amber;
                case "low": return TextMuted;
                default: return Green;
            }
        }
        public static Color BgFor(string level)
        {
            switch (level)
            {
                case "critical": return RedSoft;
                case "high": return OrangeSoft;
                case "medium": return AmberSoft;
                case "low": return GraySoft;
                default: return GreenSoft;
            }
        }
        public static string Zh(string level)
        {
            switch (level)
            {
                case "critical": return "严重";
                case "high": return "可疑";
                case "medium": return "留意";
                case "low": return "留意";
                default: return "正常";
            }
        }
        public static string RiskBadge(string level, double score)
        {
            string n;
            if (score >= 10) n = Math.Round(score, 0).ToString("0");
            else if (score <= 0) n = "0";
            else n = score.ToString("0.#");
            return Zh(level) + " " + n;
        }

        public static GraphicsPath RoundRect(RectangleF r, float radius)
        {
            var p = new GraphicsPath();
            float d = radius * 2f;
            if (d <= 0) { p.AddRectangle(r); return p; }
            if (d > r.Width) d = r.Width;
            if (d > r.Height) d = r.Height;
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 211.111f);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        public static void FillRound(Graphics g, RectangleF r, float radius, Color c)
        {
            using (var p = RoundRect(r, radius))
            using (var b = new SolidBrush(c)) g.FillPath(b, p);
        }
        public static void StrokeRound(Graphics g, RectangleF r, float radius, Color c)
        {
            using (var p = RoundRect(r, radius))
            using (var pen = new Pen(c, 1f)) g.DrawPath(pen, p);
        }
        public static void DrawBadge(Graphics g, RectangleF cell, string text, Color bg, Color fg, Font font, int rowH)
        {
            Size sz = TextRenderer.MeasureText(text, font, Size.Empty, TextFormatFlags.NoPadding);
            float w = sz.Width + 14, h = 22;
            float x = cell.X + 6, y = cell.Y + (cell.Height - h) / 2f;
            if (x + w > cell.Right) w = Math.Max(20, cell.Right - x - 4);
            FillRound(g, new RectangleF(x, y, w, h), 7, bg);
            var tr = new Rectangle((int)x, (int)y, (int)w, (int)h);
            TextRenderer.DrawText(g, text, font, tr, fg, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
        }
    }

    public static class Native
    {
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, string lParam);
        [DllImport("user32.dll")]
        public static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
        [DllImport("user32.dll")]
        public static extern bool ShowWindow(IntPtr h, int n);
        [DllImport("user32.dll")]
        public static extern bool SetForegroundWindow(IntPtr h);
        [DllImport("user32.dll")]
        public static extern bool BringWindowToTop(IntPtr h);

        public const int EM_SETCUEBANNER = 0x1501;
        public const int WM_SETREDRAW = 0x000B;
        public const int LVM_SETEXTENDEDLISTVIEWSTYLE = 0x1000;

        public static void Cue(TextBox tb, string text)
        {
            try { SendMessage(tb.Handle, EM_SETCUEBANNER, new IntPtr(1), text); } catch { }
        }
        public static void SetRedraw(Control c, bool on)
        {
            try { SendMessage(c.Handle, WM_SETREDRAW, on ? new IntPtr(1) : IntPtr.Zero, IntPtr.Zero); } catch { }
        }
        public static void DoubleBuffer(Control c)
        {
            try
            {
                var pi = typeof(Control).GetProperty("DoubleBuffered", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                if (pi != null) pi.SetValue(c, true, null);
            }
            catch { }
        }
    }

    // 侧栏导航项
    public class NavButton : Control
    {
        private bool _hover;
        public bool Selected;
        public NavButton(string text, int index)
        {
            Text = text; Index = index; Height = 42; Cursor = Cursors.Hand;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = T.SideBg;
        }
        public int Index;
        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(T.SideBg);
            var r = new RectangleF(10, 4, Width - 20, Height - 8);
            if (Selected) T.FillRound(g, r, 10, T.AccentSoft);
            else if (_hover) T.FillRound(g, r, 10, Color.FromArgb(238, 242, 249));
            var tr = new Rectangle((int)r.X + 14, (int)r.Y, (int)r.Width - 20, (int)r.Height);
            TextRenderer.DrawText(g, Text, Selected ? T.FontNavBold : T.FontNav, tr, Selected ? T.Accent : Color.FromArgb(55, 65, 81), TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }
    }

    // 小圆角筛选按钮
    public class ChipButton : Control
    {
        private bool _hover;
        public bool Selected;
        public ChipButton(string text)
        {
            Text = text; Height = 28; Cursor = Cursors.Hand;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = Color.White;
        }
        public void Fit()
        {
            Size sz = TextRenderer.MeasureText(Text, T.FontSmall, Size.Empty, TextFormatFlags.NoPadding);
            Width = sz.Width + 22;
        }
        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Parent != null ? Parent.BackColor : Color.White);
            var r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            if (Selected) { T.FillRound(g, r, 13, T.Accent); }
            else { T.FillRound(g, r, 13, _hover ? Color.FromArgb(240, 244, 251) : Color.White); T.StrokeRound(g, r, 13, T.Border); }
            TextRenderer.DrawText(g, Text, Selected ? T.FontSmall : T.FontSmall, ClientRectangle, Selected ? Color.White : Color.FromArgb(55, 65, 81), TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
        }
    }

    // 状态胶囊
    public class StatusPill : Control
    {
        public Color Dot = T.Green;
        public Color BgCol = T.GreenSoft;
        public StatusPill()
        {
            Height = 28; Width = 190;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = Color.White;
        }
        public void Set(string text, Color fg, Color bg)
        {
            Text = text; Dot = fg; BgCol = bg;
            Size sz = TextRenderer.MeasureText(text, T.FontSmall, Size.Empty, TextFormatFlags.NoPadding);
            Width = sz.Width + 36;
            Invalidate();
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; g.Clear(BackColor);
            var r = new RectangleF(0.5f, 0.5f, Width - 1, Height - 1);
            T.FillRound(g, r, Height / 2f, BgCol);
            using (var b = new SolidBrush(Dot)) g.FillEllipse(b, 11, Height / 2f - 3.5f, 7, 7);
            var tr = new Rectangle(22, 0, Width - 28, Height);
            TextRenderer.DrawText(g, Text, T.FontSmall, tr, Dot, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
        }
    }

    // 顶部 KPI 卡片条
    public class KpiStrip : Control
    {
        private Snapshot _data;
        public KpiStrip()
        {
            Height = 92; BackColor = T.Bg;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }
        public void SetData(Snapshot s) { _data = s; Invalidate(); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(T.Bg);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int n = 6, gap = 12;
            float w = (Width - gap * (n - 1)) / (float)n;
            float h = Height - 10;
            Snapshot s = _data ?? new Snapshot();
            string[] titles = { "程序总数", "严重问题", "可疑问题", "需要留意", "系统里留下的异常", "网络连接" };
            string[] subs = {
                "每轮约 " + s.ScanMs + " 毫秒",
                "很可能是木马本体", "需要你自己确认一下", "没签名却在联网、名字乱等",
                "计划任务 / 服务 / 驱动 / 启动项", s.Connections + " 条连接"
            };
            string[] vals = {
                s.Total.ToString(), s.Critical.ToString(), s.High.ToString(), (s.Medium + s.Low).ToString(),
                s.ArtifactFindings.ToString(), s.Connections.ToString()
            };
            Color[] cols = { T.TextMain, T.Red, T.Orange, T.Amber, T.Accent, T.TextMain };
            for (int i = 0; i < n; i++)
            {
                var r = new RectangleF(i * (w + gap), 0.5f, w, h);
                T.FillRound(g, r, 12, T.Card);
                T.StrokeRound(g, r, 12, T.Border);
                TextRenderer.DrawText(g, titles[i], T.FontSmall, new Rectangle((int)r.X + 14, (int)r.Y + 9, (int)r.Width - 20, 18), T.TextMuted, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                TextRenderer.DrawText(g, vals[i], T.FontNum, new Rectangle((int)r.X + 13, (int)r.Y + 26, (int)r.Width - 20, 34), cols[i], TextFormatFlags.Left | TextFormatFlags.VerticalCenter);
                if (i == 0)
                    TextRenderer.DrawText(g, subs[i], T.FontSmall, new Rectangle((int)r.X + 14, (int)r.Y + (int)h - 22, (int)r.Width - 20, 18), T.TextFaint, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                else
                    TextRenderer.DrawText(g, subs[i], T.FontSmall, new Rectangle((int)r.X + 14, (int)r.Y + (int)h - 22, (int)r.Width - 20, 18), T.TextFaint, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            }
        }
    }

    // 启动中的覆盖层（原生绘制，无 WebView）
    public class StartingOverlay : Control
    {
        private float _angle;
        private readonly Timer _timer = new Timer();
        public string SubText = "银狐进程监视器正在启动后台服务，通常几秒钟就好";
        public StartingOverlay()
        {
            BackColor = T.Bg;
            Dock = DockStyle.Fill;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            _timer.Interval = 60;
            _timer.Tick += delegate { _angle = (_angle + 24f) % 360f; Invalidate(); };
        }
        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            if (Visible) _timer.Start(); else _timer.Stop();
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(T.Bg);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int cx = Width / 2, cy = Height / 2 - 30;
            using (var pen = new Pen(Color.FromArgb(217, 224, 238), 3f))
                g.DrawEllipse(pen, cx - 14, cy - 14, 28, 28);
            using (var pen = new Pen(T.Accent, 3f))
            {
                pen.StartCap = LineCap.Round; pen.EndCap = LineCap.Round;
                g.DrawArc(pen, cx - 14, cy - 14, 28, 28, _angle, 95f);
            }
            string t1 = "正在启动服务…";
            Size s1 = TextRenderer.MeasureText(t1, T.FontTitle);
            TextRenderer.DrawText(g, t1, T.FontTitle, new Rectangle(0, cy + 28, Width, 28), T.TextMain, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            TextRenderer.DrawText(g, SubText, T.FontBase, new Rectangle(0, cy + 58, Width, 24), T.TextMuted, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        }
    }

    // 浅色细边框容器
    public class CardPanel : Panel
    {
        public Color BorderColor = T.Border;
        public int Radius = 12;
        public CardPanel()
        {
            BackColor = T.Card;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.Clear(BackColor);
            base.OnPaint(e);
        }
        protected override void OnPaintBackground(PaintEventArgs e)
        {
            e.Graphics.Clear(BackColor);
        }
    }
}
