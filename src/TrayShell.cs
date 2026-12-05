// DNS 广告净化器 - 托盘外壳（重写版）
// 设计要点：
//  1) 编译为 winexe（GUI 子系统），任何情况下都不会弹出控制台窗口；
//  2) 托盘自己不做 HTTP，面板由 dnsfilter.exe panel 后台隐藏进程提供；
//  3) 关闭浏览器面板、关闭任何窗口都不影响托盘与后端；
//  4) 每 3 秒自检一次：面板进程/端口、引擎进程，缺什么补什么。

using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DNSFilterShell
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
            bool created;
            using (var mutex = new Mutex(true, "Local\\DNSFilterTrayShell_9F2A", out created))
            {
                if (!created) return;
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new TrayContext());
            }
        }
    }

    class TrayContext : ApplicationContext
    {
        const string Root = @"D:\实用软件\DNSFilter-PC";
        static readonly string Exe = Path.Combine(Root, "dnsfilter.exe");
        static readonly string LogDir = Path.Combine(Root, "log");

        NotifyIcon _icon;
        ToolStripMenuItem _statusItem;
        System.Windows.Forms.Timer _timer;
        int _busy;
        DateTime _lastPanelTry = DateTime.MinValue;
        DateTime _lastEngineTry = DateTime.MinValue;

        public TrayContext()
        {
            var menu = new ContextMenuStrip();

            _statusItem = new ToolStripMenuItem("正在检查…") { Enabled = false };
            menu.Items.Add(_statusItem);
            menu.Items.Add(new ToolStripSeparator());

            var open = new ToolStripMenuItem("打开面板", null, (s, e) => OpenPanel());
            open.Font = new Font(open.Font, FontStyle.Bold);
            menu.Items.Add(open);

            menu.Items.Add(new ToolStripMenuItem("重启面板", null, (s, e) => RestartPanel()));
            menu.Items.Add(new ToolStripMenuItem("重启引擎", null, (s, e) => RestartEngine()));
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(new ToolStripMenuItem("打开日志目录", null, (s, e) => OpenLogs()));
            menu.Items.Add(new ToolStripMenuItem("重新加载托盘", null, (s, e) => { Check(); }));
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(new ToolStripMenuItem("退出托盘（后台保留）", null, (s, e) => ExitShell()));
            menu.Items.Add(new ToolStripMenuItem("完全退出（引擎+面板）", null, (s, e) => FullStop()));

            _icon = new NotifyIcon
            {
                Icon = LoadIcon(),
                Text = "DNS 广告净化器",
                Visible = true,
                ContextMenuStrip = menu
            };
            _icon.DoubleClick += (s, e) => OpenPanel();
            _icon.BalloonTipTitle = "DNS 广告净化器";
            _icon.BalloonTipText = "托盘已在后台运行，双击打开面板。";

            _timer = new System.Windows.Forms.Timer { Interval = 3000 };
            _timer.Tick += (s, e) => Check();
            _timer.Start();

            Task.Run(() => Check());
        }

        static Icon LoadIcon()
        {
            try
            {
                var p = Path.Combine(Root, @"bin\dnsfilter.ico");
                if (File.Exists(p)) return new Icon(p);
            }
            catch { }
            return SystemIcons.Shield;
        }

        // ---------- 自检 ----------
        void Check()
        {
            if (Interlocked.Exchange(ref _busy, 1) == 1) return;
            try
            {
                bool panelOk = PortAlive(8099);
                bool engineOk = ProcessExists("daemon");
                bool panelProc = ProcessExists("panel");

                if (!panelProc && !panelOk && (DateTime.Now - _lastPanelTry).TotalSeconds > 8)
                {
                    _lastPanelTry = DateTime.Now;
                    StartHidden("panel");
                }
                if (!engineOk && (DateTime.Now - _lastEngineTry).TotalSeconds > 20)
                {
                    _lastEngineTry = DateTime.Now;
                    // 引擎必须由 SYSTEM 计划任务启动，否则没有管理员权限、挂不上 DNS 劫持
                    RunTask("DNSFilter-PC");
                }

                UpdateUi(panelOk, engineOk);
            }
            catch { }
            finally { Interlocked.Exchange(ref _busy, 0); }
        }

        void UpdateUi(bool panelOk, bool engineOk)
        {
            try
            {
                if (_icon == null) return;
                _icon.Text = "DNS 广告净化器 · " + (panelOk ? "面板正常" : "面板异常")
                           + " · " + (engineOk ? "引擎运行" : "引擎停止");
                if (_statusItem != null)
                    _statusItem.Text = (_icon.Text.Length > 60 ? _icon.Text.Substring(0, 60) : _icon.Text);
                _icon.Icon = panelOk && engineOk ? LoadIcon() : SystemIcons.Warning;
            }
            catch { }
        }

        static bool PortAlive(int port)
        {
            try
            {
                using (var c = new System.Net.Sockets.TcpClient())
                {
                    var ar = c.BeginConnect("127.0.0.1", port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(700)) return false;
                    c.EndConnect(ar);
                    return true;
                }
            }
            catch { return false; }
        }

        static bool ProcessExists(string arg)
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name='dnsfilter.exe'"))
                {
                    foreach (ManagementObject mo in searcher.Get())
                    {
                        var cmd = Convert.ToString(mo["CommandLine"]);
                        if (string.IsNullOrEmpty(cmd)) continue;
                        if (cmd.EndsWith(" " + arg, StringComparison.OrdinalIgnoreCase)) return true;
                        if (cmd.IndexOf(" " + arg + " ", StringComparison.OrdinalIgnoreCase) >= 0) return true;
                    }
                }
            }
            catch { }
            return false;
        }

        static bool StartHidden(string arg)
        {
            try
            {
                var psi = new ProcessStartInfo(Exe, arg)
                {
                    WorkingDirectory = Root,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                Process.Start(psi);
                return true;
            }
            catch { return false; }
        }

        static void RunTask(string name)
        {
            try
            {
                var psi = new ProcessStartInfo("schtasks.exe", "/run /tn \"" + name + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                Process.Start(psi);
            }
            catch { }
        }

        static void KillByArg(string arg)
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name='dnsfilter.exe'"))
                {
                    foreach (ManagementObject mo in searcher.Get())
                    {
                        var cmd = Convert.ToString(mo["CommandLine"]);
                        if (string.IsNullOrEmpty(cmd)) continue;
                        if (cmd.IndexOf(arg, StringComparison.OrdinalIgnoreCase) < 0) continue;
                        try { Process.GetProcessById(Convert.ToInt32(mo["ProcessId"])).Kill(); } catch { }
                    }
                }
            }
            catch { }
        }

        // ---------- 菜单动作 ----------
        void OpenPanel()
        {
            if (!PortAlive(8099)) { StartHidden("panel"); Thread.Sleep(1500); }
            try { Process.Start(new ProcessStartInfo("http://127.0.0.1:8099/") { UseShellExecute = true }); }
            catch { }
        }

        void RestartPanel()
        {
            KillByArg("panel");
            Thread.Sleep(1200);
            StartHidden("panel");
            Thread.Sleep(1500);
            Check();
            _icon.ShowBalloonTip(2500, "DNS 广告净化器", "面板已重启", ToolTipIcon.Info);
        }

        void RestartEngine()
        {
            RunTask("DNSFilter-PC");
            Thread.Sleep(4000);
            Check();
            _icon.ShowBalloonTip(2500, "DNS 广告净化器", "已请求重启引擎", ToolTipIcon.Info);
        }

        void OpenLogs()
        {
            try { Process.Start("explorer.exe", LogDir); } catch { }
        }

        void ExitShell()
        {
            _icon.Visible = false;
            _timer.Stop();
            ExitThread();
        }

        void FullStop()
        {
            if (MessageBox.Show("将停止面板与 DNS 引擎，并把网卡 DNS 还原为自动。确定？",
                    "DNS 广告净化器", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;
            KillByArg("panel");
            try
            {
                var psi = new ProcessStartInfo(Exe, "stop")
                {
                    WorkingDirectory = Root,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                Process.Start(psi);
            }
            catch { }
            _icon.Visible = false;
            _timer.Stop();
            ExitThread();
        }
    }
}
