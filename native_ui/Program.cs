using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace SilverFoxUI
{
    static class Program
    {
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr FindWindow(string cls, string title);
        [DllImport("user32.dll")]
        static extern bool ShowWindow(IntPtr h, int n);
        [DllImport("user32.dll")]
        static extern bool SetForegroundWindow(IntPtr h);
        [DllImport("user32.dll")]
        static extern bool IsIconic(IntPtr h);

        [STAThread]
        static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string url = null;
            int startView = 0;
            bool debugSel = false;
            for (int i = 0; i < args.Length; i++)
            {
                if ((args[i] == "-Url" || args[i] == "--url") && i + 1 < args.Length) url = args[i + 1];
                if ((args[i] == "-View" || args[i] == "--view") && i + 1 < args.Length) int.TryParse(args[i + 1], out startView);
                if (args[i] == "-Sel" || args[i] == "--sel") debugSel = true;
            }
            if (string.IsNullOrEmpty(url))
            {
                int port = 8787;
                try
                {
                    string data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SilverFoxSentinel");
                    int.TryParse(File.ReadAllText(Path.Combine(data, "runtime_port.txt")).Trim(), out port);
                    if (port <= 0) port = 8787;
                }
                catch { port = 8787; }
                url = "http://127.0.0.1:" + port + "/";
            }
            bool created;
            using (var mutex = new Mutex(true, "Local\\SilverFoxSentinelWindow", out created))
            {
                if (!created)
                {
                    IntPtr h = FindWindow(null, "银狐进程监视器");
                    if (h != IntPtr.Zero)
                    {
                        if (IsIconic(h)) ShowWindow(h, 9);
                        ShowWindow(h, 5);
                        SetForegroundWindow(h);
                    }
                    return;
                }
                Application.Run(new MainForm(url, startView, debugSel));
            }
        }
    }
}
