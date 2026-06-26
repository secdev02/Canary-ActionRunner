/*******************************************************************************
 * File: ProjFS-Service.cs
 * Author: Casey Smith
 * Date: 2025
 * Version: 1.1.0
 *
 * Description:
 *   Windows service that creates a virtual file system using the Windows
 *   Projected File System (ProjFS) API. On file access, fires three alerts:
 *     1. Windows Application Event Log  (always)
 *     2. DNS lookup to canarytokens.com (if AlertDomain is configured)
 *     3. HTTP POST to a webhook         (if HONEYPOT_WEBHOOK_URL env var is set)
 *
 * Dependencies:
 *   - .NET Framework 4.8 or higher
 *   - Windows 10 version 1809 (build 17763) or later / Windows Server 2019+
 *   - ProjectedFSLib.dll (Windows system library)
 *   - Windows Projected File System feature must be enabled
 *
 * Compilation:
 *   csc ProjFS-Service.cs
 *     /r:System.ServiceProcess.dll
 *     /r:System.Configuration.Install.dll
 *     /r:System.Configuration.dll
 *     /r:System.Core.dll
 *     /r:System.Xml.dll
 *
 * Installation:
 *   1. Enable ProjFS:
 *      Enable-WindowsOptionalFeature -Online -FeatureName "Client-ProjFS"
 *   2. Install (run as Administrator):
 *      C:\Windows\Microsoft.NET\Framework\v4.0.30319\InstallUtil.exe ProjFS-Service.exe
 *   3. Start:
 *      net start WindowsFakeFileSystem
 *
 * Uninstallation:
 *   net stop WindowsFakeFileSystem
 *   C:\Windows\Microsoft.NET\Framework\v4.0.30319\InstallUtil.exe /u ProjFS-Service.exe
 *
 * Configuration (ProjFS-Service.exe.config):
 *   RootPath    - Virtual file system mount path  (default: C:\Secrets)
 *   AlertDomain - canarytokens.com DNS token domain
 *   <fileList>  - CSV defining the virtual file tree
 *
 * Webhook credentials (environment variables -- set before starting the service):
 *   HONEYPOT_WEBHOOK_URL   - HTTP endpoint, e.g.
 *                            https://api.github.com/repos/{owner}/{repo}/dispatches
 *   HONEYPOT_WEBHOOK_AUTH  - Authorization header value, e.g.
 *                            Bearer github_pat_xxx  (fine-grained)
 *                            Bearer ghp_xxx         (classic)
 *
 * Console Mode (for testing):
 *   ProjFS-Service.exe /console
 *
 * License: MIT License
 ******************************************************************************/

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Configuration;
using System.Configuration.Install;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;

namespace WindowsFakeFileSystemService
{
    // ── Windows Service ──────────────────────────────────────────────────────

    public partial class WindowsFakeFileSystemService : ServiceBase
    {
        private ProjFSProvider provider;
        private Thread         serviceThread;
        private ManualResetEvent stopEvent;

        public WindowsFakeFileSystemService()
        {
            ServiceName        = "WindowsFakeFileSystem";
            CanStop            = true;
            CanPauseAndContinue = false;
            AutoLog            = true;
        }

        protected override void OnStart(string[] args)
        {
            stopEvent     = new ManualResetEvent(false);
            serviceThread = new Thread(ServiceWorkerThread);
            serviceThread.Start();
        }

        protected override void OnStop()
        {
            if (provider != null) provider.StopVirtualizing();
            stopEvent.Set();
            if (serviceThread != null) serviceThread.Join(5000);
        }

        private void ServiceWorkerThread()
        {
            try
            {
                // Force TLS 1.2 for webhook calls -- .NET 4.x defaults to TLS 1.0.
                ServicePointManager.SecurityProtocol =
                    (SecurityProtocolType)3072 | (SecurityProtocolType)12288;

                string rootPath    = ConfigurationManager.AppSettings["RootPath"]    ?? @"C:\Secrets";
                string alertDomain = ConfigurationManager.AppSettings["AlertDomain"] ?? "";
                string webhookUrl  = (ConfigurationManager.AppSettings["WebhookUrl"]  ?? "").Trim();
                string webhookAuth = (ConfigurationManager.AppSettings["WebhookAuth"] ?? "").Trim();

                // Log what was read so the EventLog tells us exactly what the
                // service sees -- essential for diagnosing silent DNS/webhook skips.
                // webhookUrl is not sensitive (it is a public API endpoint); only
                // webhookAuth is secret, so we only log SET/not set for that.
                EventLog.WriteEntry("WindowsFakeFileSystem",
                    string.Format("Startup: RootPath={0}  AlertDomain={1}  WebhookUrl={2}  WebhookAuth={3}",
                        rootPath,
                        string.IsNullOrEmpty(alertDomain) ? "(not set)" : alertDomain,
                        string.IsNullOrEmpty(webhookUrl)  ? "(not set)" : webhookUrl,
                        string.IsNullOrEmpty(webhookAuth) ? "(not set)" : "SET"),
                    EventLogEntryType.Information);

                if (!Directory.Exists(rootPath)) Directory.CreateDirectory(rootPath);

                Guid   guid    = Guid.NewGuid();
                string csvData = (string)ConfigurationManager.GetSection("fileList");

                provider = new ProjFSProvider(rootPath, csvData, alertDomain, webhookUrl, webhookAuth);
                ProjFSNative.PrjMarkDirectoryAsPlaceholder(rootPath, null, IntPtr.Zero, ref guid);
                provider.StartVirtualizing();

                stopEvent.WaitOne();
            }
            catch (Exception ex)
            {
                EventLog.WriteEntry("WindowsFakeFileSystem", "Error: " + ex.Message, EventLogEntryType.Error);
            }
        }
    }

    // ── Program Entry Point ──────────────────────────────────────────────────

    class Program
    {
        static void Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "/console")
            {
                RunInConsoleMode();
            }
            else
            {
                ServiceBase.Run(new ServiceBase[] { new WindowsFakeFileSystemService() });
            }
        }

        static void RunInConsoleMode()
        {
            ServicePointManager.SecurityProtocol =
                (SecurityProtocolType)3072 | (SecurityProtocolType)12288;

            string rootPath    = ConfigurationManager.AppSettings["RootPath"]    ?? @"C:\Secrets";
            string alertDomain = ConfigurationManager.AppSettings["AlertDomain"] ?? "";
            string webhookUrl  = (ConfigurationManager.AppSettings["WebhookUrl"]  ?? "").Trim();
            string webhookAuth = (ConfigurationManager.AppSettings["WebhookAuth"] ?? "").Trim();

            Console.WriteLine("Virtual Folder : " + rootPath);
            Console.WriteLine("Alert Domain   : " + alertDomain);
            Console.WriteLine("Webhook URL set: " + (!string.IsNullOrEmpty(webhookUrl)).ToString());

            try
            {
                if (!Directory.Exists(rootPath))
                {
                    Directory.CreateDirectory(rootPath);
                    Console.WriteLine("Created directory: " + rootPath);
                }

                DriveInfo drive = new DriveInfo(Path.GetPathRoot(rootPath));
                Console.WriteLine("Free space: " + drive.AvailableFreeSpace + " bytes");

                string csvData = (string)ConfigurationManager.GetSection("fileList");

                var  provider = new ProjFSProvider(rootPath, csvData, alertDomain, webhookUrl, webhookAuth);
                Guid guid     = Guid.NewGuid();
                ProjFSNative.PrjMarkDirectoryAsPlaceholder(rootPath, null, IntPtr.Zero, ref guid);

                provider.StartVirtualizing();

                Console.WriteLine("Honeypot running. Press any key to exit.");
                Console.ReadKey();

                provider.StopVirtualizing();
            }
            catch (Exception ex)
            {
                Console.WriteLine("Error: " + ex.Message);
                if (ex is Win32Exception)
                    Console.WriteLine("Win32 Error Code: " + ((Win32Exception)ex).NativeErrorCode);
            }
        }
    }

    // ── ProjFS Provider ──────────────────────────────────────────────────────

    class ProjFSProvider
    {
        private readonly string rootPath;
        private readonly Dictionary<string, List<FileEntry>> fileSystem =
            new Dictionary<string, List<FileEntry>>();
        private IntPtr instanceHandle;
        private Dictionary<Guid, int> enumerationIndices = new Dictionary<Guid, int>();

        private readonly string alertDomain;
        private readonly string webhookUrl;
        private readonly string webhookAuth;

        public ProjFSProvider(string rootPath, string csvStr,
                              string alertDomain, string webhookUrl, string webhookAuth)
        {
            this.rootPath    = rootPath;
            this.alertDomain = alertDomain;
            this.webhookUrl  = webhookUrl;
            this.webhookAuth = webhookAuth;
            LoadFileSystemFromCsvString(csvStr);
        }

        // ── Alert ─────────────────────────────────────────────────────────────

        private static string BytesToBase32(byte[] bytes)
        {
            const string alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            string output = "";
            for (int i = 0; i < bytes.Length * 8; i += 5)
            {
                int b = bytes[i / 8] << 8;
                if (i / 8 + 1 < bytes.Length) b |= bytes[i / 8 + 1];
                b = 0x1f & (b >> (16 - i % 8 - 5));
                output += alpha[b];
            }
            return output;
        }

        private void AlertOnFileAccess(string filePath, string imgFileName)
        {
            if (string.IsNullOrEmpty(filePath))    filePath    = "unknown";
            if (string.IsNullOrEmpty(imgFileName)) imgFileName = "unknown";

            // 1. Windows Application Event Log (always fires)
            string message = string.Format(
                "File accessed: {0}  Process: {1}  AlertDomain={2}  WebhookSet={3}",
                filePath, imgFileName,
                string.IsNullOrEmpty(alertDomain) ? "(not set)" : alertDomain,
                (!string.IsNullOrEmpty(webhookUrl)).ToString());
            try { EventLog.WriteEntry("WindowsFakeFileSystem", message, EventLogEntryType.Warning); }
            catch { /* EventLog unavailable */ }

            string fn  = filePath.Split('\\')[filePath.Split('\\').Length - 1];
            string img = imgFileName.Split('\\')[imgFileName.Split('\\').Length - 1];

            // 2. DNS canary (canarytokens.com)
            if (!string.IsNullOrEmpty(alertDomain))
            {
                try
                {
                    string rnd   = "u" + new Random().Next(1000, 10000).ToString() + ".";
                    string query = rnd
                        + "f" + BytesToBase32(Encoding.UTF8.GetBytes(fn))
                        + ".i" + BytesToBase32(Encoding.UTF8.GetBytes(img))
                        + "." + alertDomain;
                    EventLog.WriteEntry("WindowsFakeFileSystem",
                        "DNS query: " + query, EventLogEntryType.Information);
                    string capturedQuery = query;
                    Task.Run(() =>
                    {
                        try { Dns.GetHostEntry(capturedQuery); }
                        catch (Exception dex)
                        {
                            try { EventLog.WriteEntry("WindowsFakeFileSystem",
                                "DNS lookup error: " + dex.Message, EventLogEntryType.Warning); }
                            catch { }
                        }
                    });
                }
                catch (Exception ex)
                {
                    EventLog.WriteEntry("WindowsFakeFileSystem",
                        "DNS alert error: " + ex.Message, EventLogEntryType.Warning);
                }
            }

            // 3. Webhook (GitHub repo dispatch, Slack, Discord, etc.)
            if (!string.IsNullOrEmpty(webhookUrl))
            {
                try
                {
                    string host     = Dns.GetHostName();
                    string safeFile = filePath.Replace("\\", "\\\\").Replace("\"", "\\\"");
                    string safeProc = imgFileName.Replace("\\", "\\\\").Replace("\"", "\\\"");
                    string ts       = DateTime.UtcNow.ToString("o");
                    string payload  = string.Format(
                        "{{\"event_type\":\"canary-file-access\",\"client_payload\":{{\"file\":\"{0}\",\"process\":\"{1}\",\"hostname\":\"{2}\",\"timestamp\":\"{3}\"}}}}",
                        safeFile, safeProc, host, ts);

                    string capturedUrl  = webhookUrl;
                    string capturedAuth = webhookAuth;
                    Task.Run(() =>
                    {
                        try
                        {
                            using (var wc = new WebClient())
                            {
                                wc.Headers["User-Agent"]                      = "ProjFS-Service-Honeypot/1.1";
                                wc.Headers[HttpRequestHeader.ContentType]     = "application/json";
                                wc.Headers[HttpRequestHeader.Accept]          = "application/vnd.github.v3+json";
                                if (!string.IsNullOrEmpty(capturedAuth))
                                {
                                    // Accept either "Bearer <token>" / "token <token>" or
                                    // a raw token with no prefix -- normalise to Bearer.
                                    string authHeader = capturedAuth;
                                    if (!authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) &&
                                        !authHeader.StartsWith("token ",  StringComparison.OrdinalIgnoreCase))
                                        authHeader = "Bearer " + authHeader;
                                    wc.Headers[HttpRequestHeader.Authorization] = authHeader;
                                }
                                wc.UploadString(capturedUrl, "POST", payload);
                                EventLog.WriteEntry("WindowsFakeFileSystem",
                                    "Webhook delivered OK.", EventLogEntryType.Information);
                            }
                        }
                        catch (WebException wex)
                        {
                            // Extract the full HTTP response body so the EventLog entry
                            // shows the exact GitHub API error (e.g. 422, 404, 401).
                            string body = "";
                            if (wex.Response != null)
                            {
                                try
                                {
                                    using (var sr = new StreamReader(wex.Response.GetResponseStream()))
                                        body = sr.ReadToEnd();
                                }
                                catch { }
                            }
                            try { EventLog.WriteEntry("WindowsFakeFileSystem",
                                "Webhook error: " + wex.Message + " | URL=" + capturedUrl + " | " + body,
                                EventLogEntryType.Warning); }
                            catch { }
                        }
                        catch (Exception wex)
                        {
                            try { EventLog.WriteEntry("WindowsFakeFileSystem",
                                "Webhook error: " + wex.Message + " | URL=" + capturedUrl,
                                EventLogEntryType.Warning); }
                            catch { }
                        }
                    });
                }
                catch (Exception ex)
                {
                    try { EventLog.WriteEntry("WindowsFakeFileSystem",
                        "Webhook setup error: " + ex.Message, EventLogEntryType.Warning); }
                    catch { }
                }
            }
        }

        // ── CSV Loader ────────────────────────────────────────────────────────

        private void LoadFileSystemFromCsvString(string csvStr)
        {
            foreach (var line in csvStr.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None))
            {
                var parts = line.Split(',');
                if (parts.Length != 4) continue;

                string path       = parts[0].TrimStart('\\');
                string name       = Path.GetFileName(path);
                string parentPath = Path.GetDirectoryName(path);
                bool   isDir      = bool.Parse(parts[1]);
                long   fileSize   = long.Parse(parts[2]);
                long   unixTs     = long.Parse(parts[3]);
                var    modified   = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(unixTs);

                if (string.IsNullOrEmpty(parentPath)) parentPath = "\\";
                if (!fileSystem.ContainsKey(parentPath))
                    fileSystem[parentPath] = new List<FileEntry>();

                fileSystem[parentPath].Add(new FileEntry
                {
                    Name          = name,
                    IsDirectory   = isDir,
                    FileSize      = fileSize,
                    LastWriteTime = modified,
                    Opened        = false,
                    LastAlert     = 0
                });
            }
        }

        // ── ProjFS ────────────────────────────────────────────────────────────

        public void StartVirtualizing()
        {
            ProjFSNative.PrjCallbacks callbacks = new ProjFSNative.PrjCallbacks
            {
                StartDirectoryEnumerationCallback = StartDirectoryEnumeration,
                EndDirectoryEnumerationCallback   = EndDirectoryEnumeration,
                GetDirectoryEnumerationCallback   = GetDirectoryEnumeration,
                GetPlaceholderInfoCallback        = GetPlaceholderInfo,
                NotificationCallback              = NotificationCB,
                GetFileDataCallback               = GetFileData
            };

            Console.WriteLine("Starting virtualization...");
            int hr = ProjFSNative.PrjStartVirtualizing(
                rootPath, ref callbacks, IntPtr.Zero, IntPtr.Zero, ref instanceHandle);
            if (hr != 0)
            {
                Console.WriteLine("PrjStartVirtualizing failed. HRESULT: " + hr);
                throw new Win32Exception(hr);
            }
            Console.WriteLine("Virtualization started.");
        }

        public void StopVirtualizing()
        {
            if (instanceHandle == IntPtr.Zero) return;

            ProjFSNative.PrjStopVirtualizing(instanceHandle);
            instanceHandle = IntPtr.Zero;

            try
            {
                var di = new DirectoryInfo(rootPath);
                foreach (var f in di.GetFiles())       f.Delete();
                foreach (var d in di.GetDirectories()) d.Delete(true);
            }
            catch { /* best effort cleanup */ }
        }

        private long GetUnixTimeStamp()
        {
            return (DateTime.UtcNow.Ticks - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks)
                   / 10000000L;
        }

        // ── ProjFS Callbacks ─────────────────────────────────────────────────

        private int StartDirectoryEnumeration(ProjFSNative.PrjCallbackData cb, ref Guid id)
        {
            return ProjFSNative.S_OK;
        }

        private int EndDirectoryEnumeration(ProjFSNative.PrjCallbackData cb, ref Guid id)
        {
            if (enumerationIndices.ContainsKey(id)) enumerationIndices.Remove(id);
            return ProjFSNative.S_OK;
        }

        private int GetDirectoryEnumeration(ProjFSNative.PrjCallbackData cb, ref Guid id,
                                            string searchExpression, IntPtr bufHandle)
        {
            string dir = string.IsNullOrEmpty(cb.FilePathName) ? "\\" : cb.FilePathName;

            List<FileEntry> entries;
            if (!fileSystem.TryGetValue(dir, out entries)) return ProjFSNative.ERROR_FILE_NOT_FOUND;

            int idx;
            if (!enumerationIndices.TryGetValue(id, out idx)) idx = 0;

            bool single = false;
            if (cb.Flags == ProjFSNative.PrjCallbackDataFlags.RestartScan)
                { idx = 0; enumerationIndices[id] = 0; }
            else if (cb.Flags == ProjFSNative.PrjCallbackDataFlags.ReturnSingleEntry)
                single = true;

            entries.Sort(delegate(FileEntry a, FileEntry b) { return ProjFSNative.PrjFileNameCompare(a.Name, b.Name); });

            for (; idx < entries.Count; idx++)
            {
                var e = entries[idx];
                if (!ProjFSNative.PrjFileNameMatch(e.Name, searchExpression))
                    { enumerationIndices[id] = idx + 1; continue; }

                ProjFSNative.PrjFileBasicInfo fi = MakeFileInfo(e);
                if (ProjFSNative.PrjFillDirEntryBuffer(e.Name, ref fi, bufHandle) != ProjFSNative.S_OK)
                    return ProjFSNative.S_OK;

                enumerationIndices[id] = idx + 1;
                if (single) return ProjFSNative.S_OK;
            }
            return ProjFSNative.S_OK;
        }

        private int GetPlaceholderInfo(ProjFSNative.PrjCallbackData cb)
        {
            string fp = cb.FilePathName ?? "";
            if (string.IsNullOrEmpty(fp)) return ProjFSNative.ERROR_FILE_NOT_FOUND;

            string parent = Path.GetDirectoryName(fp);
            string name   = Path.GetFileName(fp);
            if (string.IsNullOrEmpty(parent)) parent = "\\";

            List<FileEntry> entries;
            if (!fileSystem.TryGetValue(parent, out entries)) return ProjFSNative.ERROR_FILE_NOT_FOUND;

            FileEntry entry = null;
            foreach (var e in entries)
                if (string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase)) { entry = e; break; }
            if (entry == null) return ProjFSNative.ERROR_FILE_NOT_FOUND;

            var pi = new ProjFSNative.PrjPlaceholderInfo
            {
                FileBasicInfo = MakeFileInfo(entry),
                VariableData  = new byte[1]
            };

            return ProjFSNative.PrjWritePlaceholderInfo(
                cb.NamespaceVirtualizationContext, fp,
                ref pi, (uint)Marshal.SizeOf(pi));
        }

        private int NotificationCB(ProjFSNative.PrjCallbackData cb, bool isDir,
                                   ProjFSNative.PrjNotification notification,
                                   string dest, ref ProjFSNative.PrjNotificationParameters p)
        {
            if (notification != ProjFSNative.PrjNotification.FileOpened || isDir)
                return ProjFSNative.S_OK;

            string parent = Path.GetDirectoryName(cb.FilePathName);
            if (string.IsNullOrEmpty(parent)) parent = "\\";
            string name = Path.GetFileName(cb.FilePathName);

            List<FileEntry> entries;
            if (!fileSystem.TryGetValue(parent, out entries)) return ProjFSNative.ERROR_FILE_NOT_FOUND;

            var entry = entries.Find(e => string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase));
            if (entry == null || entry.IsDirectory) return ProjFSNative.ERROR_FILE_NOT_FOUND;

            // Alert on every FileOpened notification, guarded only by the 5-second
            // debounce. The old guard (entry.Opened) meant alerts were silently
            // skipped after a service restart because entry.Opened resets to false
            // while hydrated files on disk never trigger GetFileData again.
            if (GetUnixTimeStamp() - entry.LastAlert > 5)
            {
                entry.Opened    = true;
                entry.LastAlert = GetUnixTimeStamp();
                AlertOnFileAccess(cb.FilePathName.ToLower(), cb.TriggeringProcessImageFileName);
            }
            return ProjFSNative.S_OK;
        }

        private int GetFileData(ProjFSNative.PrjCallbackData cb, ulong byteOffset, uint length)
        {
            string parent = Path.GetDirectoryName(cb.FilePathName);
            if (string.IsNullOrEmpty(parent)) parent = "\\";
            string name = Path.GetFileName(cb.FilePathName);

            AlertOnFileAccess(cb.FilePathName, cb.TriggeringProcessImageFileName);

            List<FileEntry> entries;
            if (!fileSystem.TryGetValue(parent, out entries)) return ProjFSNative.ERROR_FILE_NOT_FOUND;

            var entry = entries.Find(e => string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase));
            if (entry == null || entry.IsDirectory) return ProjFSNative.ERROR_FILE_NOT_FOUND;

            entry.Opened    = true;
            entry.LastAlert = GetUnixTimeStamp();

            byte[] bom   = { 0xEF, 0xBB, 0xBF };
            byte[] text  = Encoding.UTF8.GetBytes(string.Format("This is the content of {0}", name));
            byte[] data  = new byte[bom.Length + text.Length];
            Buffer.BlockCopy(bom,  0, data, 0,          bom.Length);
            Buffer.BlockCopy(text, 0, data, bom.Length, text.Length);

            if (byteOffset >= (ulong)data.Length) return ProjFSNative.S_OK;

            uint   toWrite = Math.Min(length, (uint)(data.Length - (int)byteOffset));
            IntPtr buf     = ProjFSNative.PrjAllocateAlignedBuffer(instanceHandle, toWrite);
            try
            {
                Marshal.Copy(data, (int)byteOffset, buf, (int)toWrite);
                return ProjFSNative.PrjWriteFileData(instanceHandle, ref cb.DataStreamId, buf, byteOffset, toWrite);
            }
            finally
            {
                ProjFSNative.PrjFreeAlignedBuffer(buf);
            }
        }

        private static ProjFSNative.PrjFileBasicInfo MakeFileInfo(FileEntry e)
        {
            long ft = e.LastWriteTime.ToFileTime();
            return new ProjFSNative.PrjFileBasicInfo
            {
                IsDirectory    = e.IsDirectory,
                FileSize       = e.FileSize,
                CreationTime   = ft,
                LastAccessTime = ft,
                LastWriteTime  = ft,
                ChangeTime     = ft,
                FileAttributes = e.IsDirectory ? FileAttributes.Directory : FileAttributes.Normal
            };
        }
    }

    // ── File Entry Model ─────────────────────────────────────────────────────

    class FileEntry
    {
        public string   Name          { get; set; }
        public bool     IsDirectory   { get; set; }
        public long     FileSize      { get; set; }
        public DateTime LastWriteTime { get; set; }
        public bool     Opened        { get; set; }
        public long     LastAlert     { get; set; }
    }

    // ── Native P/Invoke ──────────────────────────────────────────────────────

    static class ProjFSNative
    {
        public const int S_OK                      = 0;
        public const int ERROR_INSUFFICIENT_BUFFER = 122;
        public const int ERROR_FILE_NOT_FOUND      = 2;

        [DllImport("ProjectedFSLib.dll")]
        public static extern IntPtr PrjAllocateAlignedBuffer(IntPtr ctx, uint size);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern int PrjFileNameCompare(string a, string b);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern bool PrjFileNameMatch(string name, string pattern);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern int PrjFillDirEntryBuffer(string name, ref PrjFileBasicInfo info, IntPtr buf);

        [DllImport("ProjectedFSLib.dll")]
        public static extern void PrjFreeAlignedBuffer(IntPtr buf);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern int PrjMarkDirectoryAsPlaceholder(string root, string target,
            IntPtr versionInfo, ref Guid instanceId);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern int PrjStartVirtualizing(string root, ref PrjCallbacks cbs,
            IntPtr ctx, IntPtr opts, ref IntPtr handle);

        [DllImport("ProjectedFSLib.dll")]
        public static extern void PrjStopVirtualizing(IntPtr handle);

        [DllImport("ProjectedFSLib.dll")]
        public static extern int PrjWriteFileData(IntPtr handle, ref Guid streamId,
            IntPtr buf, ulong offset, uint length);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern int PrjWritePlaceholderInfo(IntPtr ctx, string dest,
            ref PrjPlaceholderInfo info, uint size);

        [StructLayout(LayoutKind.Sequential)]
        public struct PrjCallbacks
        {
            public PrjStartDirectoryEnumerationCb StartDirectoryEnumerationCallback;
            public PrjEndDirectoryEnumerationCb   EndDirectoryEnumerationCallback;
            public PrjGetDirectoryEnumerationCb   GetDirectoryEnumerationCallback;
            public PrjGetPlaceholderInfoCb        GetPlaceholderInfoCallback;
            public PrjGetFileDataCb               GetFileDataCallback;
            public PrjQueryFileNameCb             QueryFileNameCallback;
            public PrjNotificationCb              NotificationCallback;
            public PrjCancelCommandCb             CancelCommandCallback;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct PrjCallbackData
        {
            public uint                           Size;
            public PrjCallbackDataFlags           Flags;
            public IntPtr                         NamespaceVirtualizationContext;
            public int                            CommandId;
            public Guid                           FileId;
            public Guid                           DataStreamId;
            public string                         FilePathName;
            public IntPtr                         VersionInfo;
            public uint                           TriggeringProcessId;
            public string                         TriggeringProcessImageFileName;
            public IntPtr                         InstanceContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PrjFileBasicInfo
        {
            public bool           IsDirectory;
            public long           FileSize;
            public long           CreationTime;
            public long           LastAccessTime;
            public long           LastWriteTime;
            public long           ChangeTime;
            public FileAttributes FileAttributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PrjNotificationParameters
        {
            public PrjNotifyTypes PostCreateNotificationMask;
            public PrjNotifyTypes FileRenamedNotificationMask;
            public bool           FileDeletedOnHandleCloseIsFileModified;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PrjPlaceholderInfo
        {
            public PrjFileBasicInfo          FileBasicInfo;
            public uint                      EaBufferSize;
            public uint                      OffsetToFirstEa;
            public uint                      SecurityBufferSize;
            public uint                      OffsetToSecurityDescriptor;
            public uint                      StreamsInfoBufferSize;
            public uint                      OffsetToFirstStreamInfo;
            public PrjPlaceholderVersionInfo VersionInfo;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 1)] public byte[] VariableData;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PrjPlaceholderVersionInfo
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = (int)PrjPlaceholderID.Length)] public byte[] ProviderID;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = (int)PrjPlaceholderID.Length)] public byte[] ContentID;
        }

        [Flags]
        public enum PrjCallbackDataFlags : uint { RestartScan = 1, ReturnSingleEntry = 2 }

        public enum PrjNotification : uint
        {
            FileOpened = 0x2, NewFileCreated = 0x4, FileOverwritten = 0x8,
            PreDelete = 0x10, PreRename = 0x20, FileRename = 0x80,
            FileHandleClosedNoModification = 0x200, FileHandleClosedFileModified = 0x400,
            FileHandleClosedFileDeleted = 0x800
        }

        public enum PrjNotifyTypes : uint
        {
            None, SuppressNotifications, FileOpened, NewFileCreated, FileOverwritten,
            PreDelete, PreRename, PreSetHardlink, FileRenamed, HardlinkCreated,
            FileHandleClosedNoModification, FileHandleClosedFileModified,
            FileHandleClosedFileDeleted, FilePreConvertToFull, UseExistingMask
        }

        public enum PrjPlaceholderID : uint { Length = 128 }
        public enum PrjStartVirutalizingFlags : uint { PrjFlagNone, PrjFlagUseNegativePathCache }

        public delegate int PrjCancelCommandCb(IntPtr cb);
        public delegate int PrjEndDirectoryEnumerationCb(PrjCallbackData cb, ref Guid id);
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate int PrjGetDirectoryEnumerationCb(PrjCallbackData cb, ref Guid id, string expr, IntPtr buf);
        public delegate int PrjGetFileDataCb(PrjCallbackData cb, ulong offset, uint length);
        public delegate int PrjGetPlaceholderInfoCb(PrjCallbackData cb);
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate int PrjNotificationCb(PrjCallbackData cb, bool isDir, PrjNotification n,
                                              string dest, ref PrjNotificationParameters p);
        public delegate int PrjStartDirectoryEnumerationCb(PrjCallbackData cb, ref Guid id);
        public delegate int PrjQueryFileNameCb(IntPtr cb);
    }

    // ── Service Installer ────────────────────────────────────────────────────

    [RunInstaller(true)]
    public class ProjectInstaller : System.Configuration.Install.Installer
    {
        private ServiceProcessInstaller serviceProcessInstaller;
        private ServiceInstaller        serviceInstaller;

        public ProjectInstaller()
        {
            serviceProcessInstaller = new ServiceProcessInstaller();
            serviceInstaller        = new ServiceInstaller();

            serviceProcessInstaller.Account  = ServiceAccount.LocalSystem;
            serviceProcessInstaller.Username = null;
            serviceProcessInstaller.Password = null;

            serviceInstaller.ServiceName  = "WindowsFakeFileSystem";
            serviceInstaller.DisplayName  = "Windows Fake File System Service";
            serviceInstaller.Description  = "Monitors file system access using Windows Projected File System";
            serviceInstaller.StartType    = ServiceStartMode.Automatic;

            Installers.Add(serviceProcessInstaller);
            Installers.Add(serviceInstaller);
        }
    }

    // ── Config Section Handler ───────────────────────────────────────────────

    public class FileListConfigSection : IConfigurationSectionHandler
    {
        public object Create(object parent, object configContext, XmlNode section)
        {
            return section.InnerText;
        }
    }
}
