using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("DNS 广告净化器 安装程序")]
[assembly: AssemblyProduct("DNS 广告净化器")]
[assembly: AssemblyDescription("DNS 域名层广告拦截，内置 mosdns，无 VPN")]
[assembly: AssemblyCompany("Delete&")]
[assembly: AssemblyVersion("1.1.3.0")]
[assembly: AssemblyFileVersion("1.1.3.0")]
[assembly: AssemblyInformationalVersion("1.1.3")]

namespace DnsFilterSetup
{
    static class Program
    {
        public const string Target = @"D:\实用软件\DNSFilter-PC";
        public const string TaskName = "DNSFilter-PC";
        public const string TrayTaskName = "DNSFilter-PC-Tray";
        public const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DNSFilter-PC";
        public const string Ver = "1.1.3";
        public const string ShortcutName = "DNS 广告净化器.lnk";
        public const string PanelUrl = "http://127.0.0.1:8099/";

        [STAThread]
        static void Main(string[] args)
        {
            bool silentUninstall = false;
            bool silentInstall = false;
            bool quiet = false;
            foreach (string a in args)
            {
                if (a.Equals("/uninstall", StringComparison.OrdinalIgnoreCase)) silentUninstall = true;
                if (a.Equals("/s", StringComparison.OrdinalIgnoreCase)) { quiet = true; silentUninstall = true; }
                if (a.Equals("/install", StringComparison.OrdinalIgnoreCase) ||
                    a.Equals("/i", StringComparison.OrdinalIgnoreCase)) { silentInstall = true; quiet = true; }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (silentInstall)
            {
                string logFile = Path.Combine(Path.GetTempPath(), "dnsfilter-install.log");
                StringBuilder sb = new StringBuilder();
                string r = Core.Install(delegate(string s)
                {
                    sb.AppendLine(s);
                    try { File.WriteAllText(logFile, sb.ToString(), new UTF8Encoding(true)); } catch { }
                });
                Environment.ExitCode = (r != null && r.StartsWith("OK")) ? 0 : 1;
                return;
            }

            if (silentUninstall)
            {
                if (!quiet && MessageBox.Show("确定卸载 DNS 广告净化器？\n将收托盘、停服务、还原系统 DNS、删除安装文件。",
                        "卸载确认", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                    return;
                // 静默模式给一个空 sink，避免卸载完成后弹窗卡住自动化
                if (quiet) Core.Uninstall(delegate(string s) { });
                else Core.Uninstall(null);
                return;
            }

            Application.Run(new MainForm());
        }
    }

    static class Core
    {
        public static string PayloadPath = Path.Combine(Path.GetTempPath(), "dnsfilter-payload-" + Guid.NewGuid().ToString("N") + ".zip");

        public static void Log(Action<string> sink, string text)
        {
            if (sink != null) sink(text);
        }

        public static void ExtractPayload(Action<string> log)
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
            {
                if (s == null) throw new Exception("安装包内缺少 payload.zip，安装程序已损坏");
                using (FileStream fs = File.Create(PayloadPath)) s.CopyTo(fs);
            }
            Directory.CreateDirectory(Program.Target);
            int n = 0;
            using (ZipArchive z = ZipFile.OpenRead(PayloadPath))
            {
                foreach (ZipArchiveEntry e in z.Entries)
                {
                    if (e.FullName.EndsWith("/")) continue;
                    string dest = Path.Combine(Program.Target, e.FullName.Replace('/', '\\'));
                    Directory.CreateDirectory(Path.GetDirectoryName(dest));
                    for (int i = 0; ; i++)
                    {
                        try { e.ExtractToFile(dest, true); n++; break; }
                        catch (IOException)
                        {
                            if (i >= 5) throw;
                            Log(log, "文件被占用，重试：" + e.FullName);
                            Thread.Sleep(800);
                        }
                    }
                }
            }
            File.Delete(PayloadPath);
            Log(log, string.Format("释放 {0} 个文件到 {1}", n, Program.Target));
        }

        public static void StopExisting(Action<string> log)
        {
            Run("schtasks.exe", "/End /TN \"" + Program.TaskName + "\"", 8000);
            Run("schtasks.exe", "/End /TN \"" + Program.TrayTaskName + "\"", 8000);

            // 优雅停（会还原 DNS），再兜底清残留进程，避免安装中途断网
            string exe = Path.Combine(Program.Target, "dnsfilter.exe");
            if (File.Exists(exe))
            {
                Log(log, "停止已有服务（同时还原 DNS）…");
                Run(exe, "stop", 40000);
            }
            foreach (string name in new string[] { "DNSFilterTray", "dnsfilter", "mosdns" })
            {
                foreach (Process p in Process.GetProcessesByName(name))
                {
                    try { p.Kill(); p.WaitForExit(3000); } catch { }
                }
            }
            Thread.Sleep(800);
        }

        public static int Run(string file, string args, int timeoutMs)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(file, args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                using (Process p = Process.Start(psi))
                {
                    if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return -1; }
                    return p.ExitCode;
                }
            }
            catch { return -1; }
        }

        public static int RunLogged(string file, string args, Action<string> log, int timeoutMs)
        {
            ProcessStartInfo psi = new ProcessStartInfo(file, args);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.StandardOutputEncoding = Encoding.UTF8;
            psi.StandardErrorEncoding = Encoding.UTF8;
            psi.WorkingDirectory = Program.Target;

            using (Process p = new Process())
            {
                p.StartInfo = psi;
                p.OutputDataReceived += delegate(object o, DataReceivedEventArgs e)
                { if (e.Data != null && e.Data.Trim().Length > 0) Log(log, e.Data); };
                p.ErrorDataReceived += delegate(object o, DataReceivedEventArgs e)
                { if (e.Data != null && e.Data.Trim().Length > 0) Log(log, "[错误] " + e.Data); };
                p.Start();
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return -1; }
                return p.ExitCode;
            }
        }

        public static string SelfCheck(Action<string> log)
        {
            string state = Path.Combine(Program.Target, "run", "state.json");
            bool mos = false, hij = false;
            string js = "";

            // 守护进程起来到真正挂上 DNS 有十几秒，必须轮询等，不能一次判死
            for (int i = 0; i < 40; i++)
            {
                if (File.Exists(state))
                {
                    try { js = File.ReadAllText(state, Encoding.UTF8); } catch { }
                    mos = js.Contains("\"mosdns\":1");
                    hij = js.Contains("\"hijack\":1");
                    if (mos && hij) break;
                }
                if (i == 0) Log(log, "等待服务接管 DNS…");
                Thread.Sleep(800);
            }
            if (!File.Exists(state)) return "FAIL 没生成 run\\state.json，服务没有启动";

            bool tray = Process.GetProcessesByName("DNSFilterTray").Length > 0;

            int rules = 0;
            string block = Path.Combine(Program.Target, "rules", "block.txt");
            try { if (File.Exists(block)) rules = File.ReadAllLines(block).Length; } catch { }

            if (mos && hij && tray)
                return string.Format("OK 服务已运行，DNS 已接管，托盘已就位，规则 {0} 条", rules);
            if (mos && hij)
                return string.Format("OK 服务已运行，DNS 已接管，规则 {0} 条（托盘未拉起，可双击 托盘.bat）", rules);
            if (mos)
                return "FAIL 解析进程在跑，但 DNS 没接管（可能被别的程序占了 53）";
            return "FAIL 服务未启动，看安装日志或 log\\dns-filter.log";
        }

        public static string Install(Action<string> log)
        {
            try
            {
                Log(log, "安装目标：" + Program.Target);
                StopExisting(log);

                Log(log, "释放内置文件（mosdns 内核 + 托盘 + 面板）…");
                ExtractPayload(log);

                string self = Assembly.GetExecutingAssembly().Location;
                string copy = Path.Combine(Program.Target, "Uninstall.exe");
                if (!string.Equals(self, copy, StringComparison.OrdinalIgnoreCase))
                    File.Copy(self, copy, true);

                Log(log, "执行安装：接管 DNS、注册开机自启、拉起托盘…");
                int code = RunLogged(Path.Combine(Program.Target, "dnsfilter.exe"), "install", log, 120000);
                Log(log, "安装命令退出码：" + code);

                WriteUninstallEntry();
                if (CreateDesktopShortcut(log))
                    Log(log, "桌面快捷方式已创建：" + Program.ShortcutName);

                string result = SelfCheck(log);
                Log(log, "自检：" + result);
                return result;
            }
            catch (Exception ex)
            {
                Log(log, "异常：" + ex.ToString());
                return "FAIL " + ex.Message;
            }
        }

        public static bool CreateDesktopShortcut(Action<string> log)
        {
            try
            {
                string desk = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
                if (string.IsNullOrEmpty(desk))
                    desk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                if (string.IsNullOrEmpty(desk) || !Directory.Exists(desk)) return false;
                string lnk = Path.Combine(desk, Program.ShortcutName);
                string rundll = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "rundll32.exe");
                string ico = Path.Combine(Program.Target, "bin", "dnsfilter.ico");
                Type t = Type.GetTypeFromProgID("WScript.Shell");
                if (t == null) { Log(log, "创建快捷方式失败：WScript.Shell 不可用"); return false; }
                object sh = Activator.CreateInstance(t);
                object sc = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, sh, new object[] { lnk });
                Type st = sc.GetType();
                st.InvokeMember("TargetPath", BindingFlags.SetProperty, null, sc, new object[] { rundll });
                st.InvokeMember("Arguments", BindingFlags.SetProperty, null, sc, new object[] { "url.dll,FileProtocolHandler " + Program.PanelUrl });
                st.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, sc, new object[] { Program.Target });
                if (File.Exists(ico))
                    st.InvokeMember("IconLocation", BindingFlags.SetProperty, null, sc, new object[] { ico + ",0" });
                st.InvokeMember("Description", BindingFlags.SetProperty, null, sc, new object[] { "打开 DNS 广告净化器 面板（浏览器）" });
                st.InvokeMember("Save", BindingFlags.InvokeMethod, null, sc, null);
                return File.Exists(lnk);
            }
            catch (Exception ex)
            {
                Log(log, "创建快捷方式失败：" + ex.Message);
                return false;
            }
        }

        public static void DeleteDesktopShortcut(Action<string> log)
        {
            try
            {
                string desk = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
                if (string.IsNullOrEmpty(desk))
                    desk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                if (string.IsNullOrEmpty(desk)) return;
                string lnk = Path.Combine(desk, Program.ShortcutName);
                if (File.Exists(lnk))
                {
                    File.Delete(lnk);
                    Log(log, "已删除桌面快捷方式");
                }
            }
            catch { }
        }

        public static void WriteUninstallEntry()
        {
            using (RegistryKey k = Registry.LocalMachine.CreateSubKey(Program.UninstallKey))
            {
                string self = Path.Combine(Program.Target, "Uninstall.exe");
                k.SetValue("DisplayName", "DNS 广告净化器");
                k.SetValue("DisplayVersion", Program.Ver);
                k.SetValue("Publisher", "Delete&");
                k.SetValue("InstallLocation", Program.Target);
                k.SetValue("DisplayIcon", Path.Combine(Program.Target, "DNSFilterTray.exe"));
                k.SetValue("UninstallString", "\"" + self + "\" /uninstall");
                k.SetValue("QuietUninstallString", "\"" + self + "\" /uninstall /s");
                k.SetValue("NoModify", 1, RegistryValueKind.DWord);
                k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                k.SetValue("EstimatedSize", 26000, RegistryValueKind.DWord);
            }
        }

        public static void RemoveUninstallEntry()
        {
            Registry.LocalMachine.DeleteSubKeyTree(Program.UninstallKey, false);
        }

        public static bool IsInstalled()
        {
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(Program.UninstallKey))
                return k != null;
        }

        public static void Uninstall(Action<string> log)
        {
            try { StopExisting(log); } catch { }

            string exe = Path.Combine(Program.Target, "dnsfilter.exe");
            if (File.Exists(exe))
            {
                Log(log, "执行卸载：收托盘、停服务、还原系统 DNS、删计划任务…");
                int code = RunLogged(exe, "uninstall", log, 120000);
                Log(log, "卸载命令退出码：" + code);
            }

            RemoveUninstallEntry();
            DeleteDesktopShortcut(log);

            // 删运行时与程序文件，config 保留（重装可续用订阅与白名单）
            string[] files = { "dnsfilter.exe", "DNSFilterTray.exe", "install.bat", "uninstall.bat",
                               "panel.bat", "托盘.bat", "使用说明.txt" };
            foreach (string f in files)
            {
                try { File.Delete(Path.Combine(Program.Target, f)); } catch { }
            }
            string[] dirs = { "bin", "webroot", "run", "log", "rules", "data" };
            foreach (string d in dirs)
            {
                try
                {
                    string p = Path.Combine(Program.Target, d);
                    if (Directory.Exists(p))
                        foreach (string f in Directory.GetFiles(p, "*", SearchOption.AllDirectories))
                            try { File.Delete(f); } catch { }
                        foreach (string sd in Directory.GetDirectories(p, "*", SearchOption.AllDirectories))
                            try { Directory.Delete(sd, false); } catch { }
                        try { Directory.Delete(p, false); } catch { }
                }
                catch { }
            }

            string self = Assembly.GetExecutingAssembly().Location;
            string root = Path.GetDirectoryName(self);
            bool inTarget = string.Equals(root.TrimEnd('\\'), Program.Target.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
            if (inTarget)
            {
                // 自身句柄未释放，交给 cmd 延迟重试；目录里有 config/src 时 rmdir 会失败，属预期
                string args = "/c cd /d \"%TEMP%\" & ping 127.0.0.1 -n 3 >nul & "
                    + "for /l %i in (1,1,20) do @(del /f /q \"" + self + "\" 2>nul & "
                    + "if exist \"" + self + "\" (ping 127.0.0.1 -n 2 >nul) else exit)";
                try
                {
                    Process.Start(new ProcessStartInfo("cmd.exe", args)
                    {
                        WindowStyle = ProcessWindowStyle.Hidden,
                        WorkingDirectory = Path.GetTempPath(),
                        UseShellExecute = false,
                        CreateNoWindow = true
                    });
                }
                catch { }
            }

            Log(log, "卸载完成：DNS 已还原，服务与计划任务已清除；config 目录保留");
            if (log == null)
                MessageBox.Show("已卸载：托盘、服务、计划任务、系统 DNS 均已还原。\n\nconfig 目录已保留（订阅与白名单），需要彻底清除请手动删除安装目录。",
                    "卸载完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }

    class MainForm : Form
    {
        readonly TextBox _log = new TextBox();
        readonly Button _btnInstall = new Button();
        readonly Button _btnUninstall = new Button();
        readonly Label _status = new Label();

        public MainForm()
        {
            Text = "DNS 广告净化器 安装程序";
            ClientSize = new Size(620, 470);
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            Font = new Font("Microsoft YaHei UI", 9F);
            BackColor = Color.White;

            Label title = new Label();
            title.Text = "DNS 广告净化器";
            title.Font = new Font("Microsoft YaHei UI", 16F, FontStyle.Bold);
            title.SetBounds(24, 18, 460, 34);
            Controls.Add(title);

            Label ver = new Label();
            ver.Text = Program.Ver;
            ver.ForeColor = Color.FromArgb(120, 120, 120);
            ver.SetBounds(524, 30, 70, 18);
            ver.TextAlign = ContentAlignment.MiddleRight;
            Controls.Add(ver);

            Label sub = new Label();
            sub.Text = "订阅 + 手动双源 DNS 广告拦截，内置 mosdns 与 8099 面板，不走 VPN。";
            sub.ForeColor = Color.FromArgb(90, 90, 90);
            sub.SetBounds(26, 54, 560, 20);
            Controls.Add(sub);

            Label pathLabel = new Label();
            pathLabel.Text = "安装位置：" + Program.Target;
            pathLabel.SetBounds(26, 84, 560, 20);
            Controls.Add(pathLabel);

            _status.SetBounds(26, 110, 560, 20);
            _status.ForeColor = Color.FromArgb(0, 120, 60);
            Controls.Add(_status);

            _btnInstall.Text = "安装";
            _btnInstall.SetBounds(26, 136, 96, 32);
            _btnInstall.Click += OnInstall;
            Controls.Add(_btnInstall);

            _btnUninstall.Text = "卸载";
            _btnUninstall.SetBounds(132, 136, 96, 32);
            _btnUninstall.Click += OnUninstall;
            Controls.Add(_btnUninstall);

            Button panel = new Button();
            panel.Text = "打开面板";
            panel.SetBounds(238, 136, 96, 32);
            panel.Click += delegate { OpenPanel(); };
            Controls.Add(panel);

            Button close = new Button();
            close.Text = "关闭";
            close.SetBounds(344, 136, 96, 32);
            close.Click += delegate { Close(); };
            Controls.Add(close);

            _log.Multiline = true;
            _log.ReadOnly = true;
            _log.ScrollBars = ScrollBars.Vertical;
            _log.BackColor = Color.FromArgb(248, 248, 248);
            _log.Font = new Font("Consolas", 9F);
            _log.SetBounds(26, 180, 568, 266);
            Controls.Add(_log);

            RefreshState();
        }

        void OpenPanel()
        {
            try { Process.Start("http://127.0.0.1:8099/"); }
            catch (Exception ex) { Append("打开面板失败：" + ex.Message); }
        }

        void RefreshState()
        {
            bool installed = Core.IsInstalled();
            _status.Text = installed ? "状态：已安装（再点安装可修复 / 升级）" : "状态：未安装";
            _btnUninstall.Enabled = installed;
        }

        void Append(string s)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<string>(Append), s);
                return;
            }
            _log.AppendText(s + Environment.NewLine);
        }

        void Busy(bool busy)
        {
            _btnInstall.Enabled = !busy;
            _btnUninstall.Enabled = !busy && Core.IsInstalled();
            if (busy) _status.Text = "正在处理…";
        }

        void OnInstall(object sender, EventArgs e)
        {
            Busy(true);
            _log.Clear();
            Thread t = new Thread(delegate()
            {
                string result = Core.Install(Append);
                bool ok = result != null && result.StartsWith("OK");
                string message = ok ? result.Substring(2) : ("安装未通过自检：" + result);

                BeginInvoke(new Action(delegate()
                {
                    Busy(false);
                    RefreshState();
                    _status.Text = ok ? "状态：已安装，拦截生效" : "状态：安装未完成";
                    _status.ForeColor = ok ? Color.FromArgb(0, 120, 60) : Color.FromArgb(180, 40, 40);
                    Append(message);
                    MessageBox.Show(message, "DNS 广告净化器",
                        MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                }));
            });
            t.IsBackground = true;
            t.Start();
        }

        void OnUninstall(object sender, EventArgs e)
        {
            if (MessageBox.Show("确定卸载？将收托盘、停服务、把系统 DNS 还原成自动获取、删计划任务。\nconfig 目录（订阅与白名单）会保留。",
                    "卸载确认", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;

            Busy(true);
            _log.Clear();
            Thread t = new Thread(delegate()
            {
                Core.Uninstall(Append);
                BeginInvoke(new Action(delegate()
                {
                    Busy(false);
                    RefreshState();
                    _status.Text = "已卸载，DNS 已还原";
                    _status.ForeColor = Color.FromArgb(0, 120, 60);
                }));
            });
            t.IsBackground = true;
            t.Start();
        }
    }
}
