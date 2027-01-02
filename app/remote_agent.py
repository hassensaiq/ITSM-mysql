"""Generator for the zero-dependency native Windows Live Remote Screen Agent.

Produces:
  1. `NetTrack_Remote_Agent.ps1` — PowerShell wrapper embedding C# 5.0 (.NET Framework 4.x)
     that uses `ClientWebSocket`, `System.Drawing.Graphics.CopyFromScreen`, and `user32.dll`
     input injection. Requires ZERO third-party software (no VNC, no Python, no AnyDesk),
     ZERO admin passwords, and ZERO inbound firewall ports on target PCs.
  2. `Install_NetTrack_Remote_Agent.bat` — 1-click Windows installer that registers an
     auto-start logon Scheduled Task and launches the background agent immediately.
"""


import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import List, Optional, Tuple


def build_remote_agent_ps1(server_host: str, port: int, agent_token: str) -> str:
    ws_base = f"ws://{server_host}:{port}/ws/remote/agent"
    api_base = f"http://{server_host}:{port}"
    checkin_url = f"http://{server_host}:{port}/api/agent/checkin"
    script_url = f"http://{server_host}:{port}/settings/remote-agent-script?host={server_host}"

    # NOTE: Embedded C# strictly uses C# 5.0 syntax so Windows PowerShell 5.1 Add-Type
    # compiles it cleanly on every Windows 10/11/Server machine without extra runtimes.
    return f'''# NetTrack Native Live Remote Screen + Inventory Agent (Zero VNC / Zero Third-Party Apps)
# Deploy via AD GPO Logon Script or run with -Install for silent persistent auto-start.
# Add -Elevated from an Administrator PowerShell to register with Highest privileges for full playbooks.
param([switch]$Install, [switch]$Elevated, [switch]$ForceRestart)
$ErrorActionPreference = 'SilentlyContinue'

$WsBaseUrl  = '{ws_base}'
$ApiBaseUrl = '{api_base}'
$CheckinUrl = '{checkin_url}'
$AgentToken = '{agent_token}'
$ScriptUrl  = '{script_url}'

if ($Install) {{
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $useElevated = $Elevated -and $isAdmin
    if ($Elevated -and -not $isAdmin) {{
        Write-Warning 'NetTrack: Not running as Administrator; installing standard-user agent instead. Re-run with -Install -Elevated from an elevated PowerShell for full system playbooks.'
    }}
    $installDir = if ($useElevated) {{ Join-Path $env:ProgramData 'NetTrack' }} else {{ Join-Path $env:LOCALAPPDATA 'NetTrack' }}
    if (-not (Test-Path $installDir)) {{ New-Item -ItemType Directory -Path $installDir -Force | Out-Null }}
    $destPath = Join-Path $installDir 'NetTrack_Remote_Agent.ps1'
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {{
        Copy-Item -LiteralPath $PSCommandPath -Destination $destPath -Force
    }} else {{
        Invoke-WebRequest -Uri $ScriptUrl -OutFile $destPath -UseBasicParsing -TimeoutSec 12
    }}
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$destPath`""
    $trig = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\\$env:USERNAME"
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 2)
    if ($useElevated) {{
        $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\\$env:USERNAME" -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName 'NetTrack Live Remote Agent' -Action $act -Trigger $trig -Settings $set -Principal $principal -Force | Out-Null
        Stop-ScheduledTask -TaskName 'NetTrack Live Remote Agent' -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName 'NetTrack Live Remote Agent'
    }} else {{
        Register-ScheduledTask -TaskName 'NetTrack Live Remote Agent' -Action $act -Trigger $trig -Settings $set -Force | Out-Null
        Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',$destPath,'-ForceRestart')
    }}
    exit 0
}}

# Step 1: Send full hardware + installed software inventory check-in immediately (best-effort)
try {{
    $cs = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    $cpus = @(Get-CimInstance Win32_Processor)
    $bios = Get-CimInstance Win32_BIOS
    $disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")
    $nics = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True")
    $ipAddr = $null; $macAddr = $null
    foreach ($n in $nics) {{
        $v4 = @($n.IPAddress | Where-Object {{ $_ -match '^\\d+\\.\\d+\\.\\d+\\.\\d+$' -and $_ -notlike '127.*' -and $_ -notlike '169.254.*' }}) | Select-Object -First 1
        if ($v4) {{
            $ipAddr = $v4
            if ($n.MACAddress) {{ $macAddr = $n.MACAddress.Trim().Replace('-', ':').ToUpper() }}
            break
        }}
    }}
    $cpuName = ($cpus | Select-Object -First 1 -ExpandProperty Name)
    if ($cpuName) {{ $cpuName = $cpuName.Trim() }}
    $cores = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
    $ramGb = if ($cs.TotalPhysicalMemory) {{ [math]::Round($cs.TotalPhysicalMemory / 1GB, 2) }} else {{ $null }}
    $totDisk = ($disks | Measure-Object -Property Size -Sum).Sum
    $freeDisk = ($disks | Measure-Object -Property FreeSpace -Sum).Sum
    $swList = @(); $seenSw = @{{}}
    foreach ($rp in @('HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')) {{
        foreach ($item in (Get-ItemProperty $rp -ErrorAction SilentlyContinue)) {{
            if ($item.DisplayName -and -not $seenSw.ContainsKey($item.DisplayName)) {{
                $seenSw[$item.DisplayName] = $true
                $swList += [ordered]@{{ name = $item.DisplayName.Trim(); version = if ($item.DisplayVersion) {{ $item.DisplayVersion.Trim() }} else {{ '' }}; publisher = if ($item.Publisher) {{ $item.Publisher.Trim() }} else {{ '' }} }}
            }}
        }}
    }}
    $swList = @($swList | Sort-Object {{ $_.name }} | Select-Object -First 60)
    $loggedUser = if ($cs.UserName) {{ $cs.UserName }} else {{ "$env:USERDOMAIN\\$env:USERNAME" }}
    $payload = [ordered]@{{
        hostname = if ($cs.Name) {{ $cs.Name }} else {{ $env:COMPUTERNAME }}
        ip_address = $ipAddr
        mac_address = $macAddr
        domain_workgroup = if ($cs.PartOfDomain) {{ $cs.Domain }} else {{ $cs.Workgroup }}
        os_firmware = if ($os.Caption) {{ $os.Caption.Trim() }} else {{ $null }}
        os_build = $os.BuildNumber
        manufacturer = if ($cs.Manufacturer) {{ $cs.Manufacturer.Trim() }} else {{ $null }}
        model = if ($cs.Model) {{ $cs.Model.Trim() }} else {{ $null }}
        serial_number = if ($bios.SerialNumber) {{ $bios.SerialNumber.Trim() }} else {{ $null }}
        cpu_model = $cpuName
        cpu_cores = if ($cores) {{ [int]$cores }} else {{ $null }}
        ram_gb = $ramGb
        storage_total_gb = if ($totDisk) {{ [math]::Round($totDisk / 1GB, 2) }} else {{ $null }}
        storage_free_gb = if ($freeDisk) {{ [math]::Round($freeDisk / 1GB, 2) }} else {{ $null }}
        logged_in_user = $loggedUser
        installed_software = $swList
    }} | ConvertTo-Json -Depth 4 -Compress
    Invoke-RestMethod -Uri $CheckinUrl -Method Post -ContentType 'application/json; charset=utf-8' -Body $payload -TimeoutSec 8 | Out-Null
}} catch {{}}

# Step 2: Single-instance Mutex (cleanly replace older agent if ForceRestart / flag is set)
$flagPath = if ($PSScriptRoot) {{ Join-Path $PSScriptRoot 'restart_pending.flag' }} else {{ '' }}
if ($ForceRestart -or ($flagPath -and (Test-Path $flagPath))) {{
    if ($flagPath -and (Test-Path $flagPath)) {{ Remove-Item -LiteralPath $flagPath -Force -ErrorAction SilentlyContinue }}
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object {{ $_.ProcessId -ne $PID -and $_.CommandLine -like '*NetTrack_Remote_Agent.ps1*' }} |
        ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}
    Start-Sleep -Milliseconds 300
}}
$createdNew = $false
$mutexName = "Local\\NetTrackRemoteAgent_" + $env:USERNAME
$script:AgentMutex = New-Object System.Threading.Mutex($true, $mutexName, [ref]$createdNew)
if (-not $createdNew) {{ exit 0 }}

# Detect local LAN IPv4
$localIp = ''
try {{
    $nics2 = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True")
    foreach ($n in $nics2) {{
        $v4 = @($n.IPAddress | Where-Object {{ $_ -match '^\\d+\\.\\d+\\.\\d+\\.\\d+$' -and $_ -notlike '127.*' -and $_ -notlike '169.254.*' }}) | Select-Object -First 1
        if ($v4) {{ $localIp = $v4; break }}
    }}
}} catch {{}}

# Step 3: Native .NET Live Screen & Input Engine (zero external binaries)
$csharpCode = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Net;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

public static class NetTrackRemoteEngine
{{
    [DllImport("kernel32.dll")]
    private static extern bool FreeConsole();

    [DllImport("user32.dll")]
    private static extern bool SetProcessDPIAware();

    [DllImport("user32.dll")]
    private static extern bool SetCursorPos(int X, int Y);

    [DllImport("user32.dll")]
    private static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);

    [DllImport("user32.dll")]
    private static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

    [DllImport("user32.dll")]
    private static extern bool LockWorkStation();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

    [StructLayout(LayoutKind.Sequential)]
    private struct INPUT
    {{
        public uint type;
        public InputUnion u;
    }}

    [StructLayout(LayoutKind.Explicit)]
    private struct InputUnion
    {{
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
        [FieldOffset(0)] public HARDWAREINPUT hi;
    }}

    [StructLayout(LayoutKind.Sequential)]
    private struct MOUSEINPUT
    {{
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }}

    [StructLayout(LayoutKind.Sequential)]
    private struct KEYBDINPUT
    {{
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }}

    [StructLayout(LayoutKind.Sequential)]
    private struct HARDWAREINPUT
    {{
        public uint uMsg;
        public ushort wParamL;
        public ushort wParamH;
    }}

    private const uint INPUT_KEYBOARD = 1;
    private const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
    private const uint KEYEVENTF_KEYUP = 0x0002;
    private const uint KEYEVENTF_UNICODE = 0x0004;

    private const uint MOUSEEVENTF_LEFTDOWN   = 0x0002;
    private const uint MOUSEEVENTF_LEFTUP     = 0x0004;
    private const uint MOUSEEVENTF_RIGHTDOWN  = 0x0008;
    private const uint MOUSEEVENTF_RIGHTUP    = 0x0010;
    private const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
    private const uint MOUSEEVENTF_MIDDLEUP   = 0x0040;
    private const uint MOUSEEVENTF_WHEEL      = 0x0800;

    [DllImport("kernel32.dll")]
    private static extern ulong GetTickCount64();

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private class MEMORYSTATUSEX
    {{
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
        public MEMORYSTATUSEX()
        {{
            this.dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
        }}
    }}

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX lpBuffer);

    private static string _apiBaseUrl = "";
    private static string _localIp = "";
    private static string _agentToken = "";
    private static volatile bool _streaming = false;
    private static volatile int _fps = 10;
    private static volatile int _quality = 65;
    private static volatile int _scalePct = 75;
    private static volatile int _monitorIdx = 0;
    private static readonly SemaphoreSlim _sendLock = new SemaphoreSlim(1, 1);
    private static readonly JavaScriptSerializer _json = new JavaScriptSerializer();

    private static ImageCodecInfo GetJpegCodec()
    {{
        ImageCodecInfo[] codecs = ImageCodecInfo.GetImageEncoders();
        foreach (ImageCodecInfo c in codecs)
        {{
            if (c.FormatID == ImageFormat.Jpeg.Guid) return c;
        }}
        return null;
    }}

    private static Screen GetTargetScreen(out int totalMonitors, out int clampedIdx)
    {{
        Screen[] all = Screen.AllScreens;
        if (all == null || all.Length == 0)
        {{
            totalMonitors = 1;
            clampedIdx = 0;
            return Screen.PrimaryScreen;
        }}
        totalMonitors = all.Length;
        clampedIdx = _monitorIdx;
        if (clampedIdx < 0 || clampedIdx >= all.Length) clampedIdx = 0;
        return all[clampedIdx];
    }}

    private static byte[] CaptureFrameBytes(ImageCodecInfo jpegCodec)
    {{
        int totalMon;
        int idx;
        Screen scr = GetTargetScreen(out totalMon, out idx);
        Rectangle b = scr.Bounds;
        if (b.Width <= 0 || b.Height <= 0) return null;

        double sc = _scalePct / 100.0;
        if (sc < 0.35) sc = 0.35;
        if (sc > 1.0) sc = 1.0;

        int dstW = (int)Math.Round(b.Width * sc);
        int dstH = (int)Math.Round(b.Height * sc);
        if (dstW < 320) dstW = Math.Min(b.Width, 320);
        if (dstH < 200) dstH = Math.Min(b.Height, 200);

        using (Bitmap rawBmp = new Bitmap(b.Width, b.Height, PixelFormat.Format24bppRgb))
        {{
            using (Graphics g = Graphics.FromImage(rawBmp))
            {{
                g.CopyFromScreen(b.Left, b.Top, 0, 0, new Size(b.Width, b.Height), CopyPixelOperation.SourceCopy);
            }}

            Bitmap outBmp = rawBmp;
            Bitmap scaledBmp = null;
            try
            {{
                if (dstW != b.Width || dstH != b.Height)
                {{
                    scaledBmp = new Bitmap(dstW, dstH, PixelFormat.Format24bppRgb);
                    using (Graphics g2 = Graphics.FromImage(scaledBmp))
                    {{
                        g2.InterpolationMode = InterpolationMode.Bilinear;
                        g2.CompositingQuality = CompositingQuality.HighSpeed;
                        g2.DrawImage(rawBmp, 0, 0, dstW, dstH);
                    }}
                    outBmp = scaledBmp;
                }}

                using (MemoryStream ms = new MemoryStream(65536))
                {{
                    // 8-byte header: uint16 width, uint16 height, uint16 monitorIdx, uint16 totalMonitors
                    ms.WriteByte((byte)(dstW & 0xFF));
                    ms.WriteByte((byte)((dstW >> 8) & 0xFF));
                    ms.WriteByte((byte)(dstH & 0xFF));
                    ms.WriteByte((byte)((dstH >> 8) & 0xFF));
                    ms.WriteByte((byte)(idx & 0xFF));
                    ms.WriteByte((byte)((idx >> 8) & 0xFF));
                    ms.WriteByte((byte)(totalMon & 0xFF));
                    ms.WriteByte((byte)((totalMon >> 8) & 0xFF));

                    if (jpegCodec != null)
                    {{
                        using (EncoderParameters ep = new EncoderParameters(1))
                        {{
                            long q = _quality;
                            if (q < 30) q = 30;
                            if (q > 90) q = 90;
                            ep.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, q);
                            outBmp.Save(ms, jpegCodec, ep);
                        }}
                    }}
                    else
                    {{
                        outBmp.Save(ms, ImageFormat.Jpeg);
                    }}
                    return ms.ToArray();
                }}
            }}
            finally
            {{
                if (scaledBmp != null) scaledBmp.Dispose();
            }}
        }}
    }}

    private static bool IsExtendedKey(int vk)
    {{
        return (vk >= 0x21 && vk <= 0x2E) || vk == 0x5B || vk == 0x5C || vk == 0x6F || vk == 0xA3 || vk == 0xA5;
    }}

    private static void TypeUnicodeText(string text)
    {{
        if (string.IsNullOrEmpty(text)) return;
        foreach (char ch in text)
        {{
            if (ch == '\\r') continue;
            if (ch == '\\n')
            {{
                keybd_event(0x0D, 0, 0, UIntPtr.Zero);
                keybd_event(0x0D, 0, KEYEVENTF_KEYUP, UIntPtr.Zero);
                continue;
            }}
            INPUT[] inputs = new INPUT[2];
            inputs[0].type = INPUT_KEYBOARD;
            inputs[0].u.ki.wVk = 0;
            inputs[0].u.ki.wScan = (ushort)ch;
            inputs[0].u.ki.dwFlags = KEYEVENTF_UNICODE;
            inputs[1].type = INPUT_KEYBOARD;
            inputs[1].u.ki.wVk = 0;
            inputs[1].u.ki.wScan = (ushort)ch;
            inputs[1].u.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
            SendInput(2, inputs, Marshal.SizeOf(typeof(INPUT)));
        }}
    }}

    private static void SetClipboardSta(string text)
    {{
        if (text == null) return;
        Thread t = new Thread(delegate() {{
            try {{ Clipboard.SetText(text); }} catch {{}}
        }});
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join(1000);
    }}

    private static string GetClipboardSta()
    {{
        string result = "";
        Thread t = new Thread(delegate() {{
            try {{
                if (Clipboard.ContainsText()) result = Clipboard.GetText();
            }} catch {{}}
        }});
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join(1000);
        return result;
    }}

    private static void SendJsonAsync(ClientWebSocket ws, Dictionary<string, object> obj, CancellationToken ct)
    {{
        try
        {{
            string s = _json.Serialize(obj);
            byte[] buf = Encoding.UTF8.GetBytes(s);
            _sendLock.Wait(ct);
            try
            {{
                ws.SendAsync(new ArraySegment<byte>(buf), WebSocketMessageType.Text, true, ct).GetAwaiter().GetResult();
            }}
            finally
            {{
                _sendLock.Release();
            }}
        }}
        catch {{}}
    }}

    private static int GetInt(Dictionary<string, object> d, string key, int defVal)
    {{
        object v;
        if (d.TryGetValue(key, out v) && v != null)
        {{
            try {{ return Convert.ToInt32(v); }} catch {{}}
        }}
        return defVal;
    }}

    private static double GetDouble(Dictionary<string, object> d, string key, double defVal)
    {{
        object v;
        if (d.TryGetValue(key, out v) && v != null)
        {{
            try {{ return Convert.ToDouble(v); }} catch {{}}
        }}
        return defVal;
    }}

    private static bool GetBool(Dictionary<string, object> d, string key, bool defVal)
    {{
        object v;
        if (d.TryGetValue(key, out v) && v != null)
        {{
            try {{ return Convert.ToBoolean(v); }} catch {{}}
        }}
        return defVal;
    }}

    private static string GetStr(Dictionary<string, object> d, string key)
    {{
        object v;
        if (d.TryGetValue(key, out v) && v != null) return v.ToString();
        return "";
    }}

    private static int RunStaticProcess(string exeName, string args, int timeoutMs, out string combinedOut, out bool timedOut)
    {{
        combinedOut = "";
        timedOut = false;
        ProcessStartInfo psi = new ProcessStartInfo();
        psi.FileName = exeName;
        psi.Arguments = args;
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        using (Process p = Process.Start(psi))
        {{
            string stdOut = p.StandardOutput.ReadToEnd();
            string stdErr = p.StandardError.ReadToEnd();
            if (!p.WaitForExit(timeoutMs))
            {{
                timedOut = true;
                try {{ p.Kill(); }} catch {{}}
                combinedOut = (stdOut + "\\n" + stdErr).Trim();
                return -1;
            }}
            combinedOut = (stdOut + "\\n" + stdErr).Trim();
            return p.ExitCode;
        }}
    }}

    private static void PostJsonHttp(string postUrl, Dictionary<string, object> payload, string agentToken)
    {{
        string jsonBody = _json.Serialize(payload);
        byte[] bodyBytes = Encoding.UTF8.GetBytes(jsonBody);
        HttpWebRequest req = (HttpWebRequest)WebRequest.Create(postUrl);
        req.Method = "POST";
        req.ContentType = "application/json; charset=utf-8";
        req.Timeout = 10000;
        if (!string.IsNullOrEmpty(agentToken))
        {{
            req.Headers.Add("X-Agent-Token", agentToken);
        }}
        req.ContentLength = bodyBytes.Length;
        using (Stream reqStream = req.GetRequestStream())
        {{
            reqStream.Write(bodyBytes, 0, bodyBytes.Length);
        }}
        using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse()) {{}}
    }}

    private static void ExecuteAndPostPlaybook(int runId, string playbookKey, string apiBaseUrl, string agentToken)
    {{
        if (runId <= 0 || string.IsNullOrEmpty(apiBaseUrl)) return;
        Stopwatch sw = Stopwatch.StartNew();
        string status = "failed";
        string summary = "";
        int exitCode = 1;

        try
        {{
            string key = (playbookKey ?? "").Trim();
            if (key == "restart_print_spooler")
            {{
                string o1; bool to1;
                int rc1 = RunStaticProcess("net.exe", "stop Spooler", 15000, out o1, out to1);
                string o2; bool to2;
                int rc2 = RunStaticProcess("net.exe", "start Spooler", 15000, out o2, out to2);
                if (to1 || to2)
                {{
                    status = "timeout";
                    exitCode = -1;
                    summary = "Print Spooler restart timed out after 30 seconds.";
                }}
                else
                {{
                    exitCode = rc2;
                    status = (rc2 == 0) ? "success" : "failed";
                    summary = (o1 + "\\n" + o2).Trim();
                    if (string.IsNullOrEmpty(summary)) summary = (rc2 == 0) ? "Print Spooler service restarted successfully." : ("Exit code " + rc2 + " (stop=" + rc1 + ")");
                }}
            }}
            else if (key == "flush_dns")
            {{
                string o; bool to;
                int rc = RunStaticProcess("ipconfig.exe", "/flushdns", 30000, out o, out to);
                if (to)
                {{
                    status = "timeout"; exitCode = -1; summary = "ipconfig /flushdns timed out after 30 seconds.";
                }}
                else
                {{
                    exitCode = rc; status = (rc == 0) ? "success" : "failed";
                    summary = string.IsNullOrEmpty(o) ? ("ipconfig /flushdns exited with code " + rc) : o;
                }}
            }}
            else if (key == "renew_ip")
            {{
                string o1; bool to1;
                int rc1 = RunStaticProcess("ipconfig.exe", "/release", 15000, out o1, out to1);
                string o2; bool to2;
                int rc2 = RunStaticProcess("ipconfig.exe", "/renew", 15000, out o2, out to2);
                if (to1 || to2)
                {{
                    status = "timeout"; exitCode = -1; summary = "DHCP lease renewal timed out after 30 seconds.";
                }}
                else
                {{
                    exitCode = rc2;
                    status = (rc2 == 0) ? "success" : "failed";
                    summary = (o1 + "\\n" + o2).Trim();
                    if (string.IsNullOrEmpty(summary)) summary = (rc2 == 0) ? "DHCP lease renewed successfully." : ("Exit code " + rc2 + " (release=" + rc1 + ")");
                }}
            }}
            else if (key == "clear_temp_cache")
            {{
                string tempDir = Path.GetTempPath();
                DateTime cutoff = DateTime.UtcNow.AddDays(-1);
                int removed = 0; int skipped = 0; long freed = 0;
                if (Directory.Exists(tempDir))
                {{
                    string[] files = Directory.GetFiles(tempDir);
                    for (int i = 0; i < files.Length; i++)
                    {{
                        try
                        {{
                            FileInfo fi = new FileInfo(files[i]);
                            if (fi.LastWriteTimeUtc < cutoff)
                            {{
                                long sz = fi.Length;
                                fi.Delete();
                                removed++;
                                freed += sz;
                            }}
                        }}
                        catch {{ skipped++; }}
                    }}
                }}
                status = "success";
                exitCode = 0;
                summary = "Removed " + removed + " stale temp file(s) (" + Math.Round(freed / 1048576.0, 2) + " MB freed); skipped " + skipped + " locked item(s).";
            }}
            else if (key == "restart_windows_update")
            {{
                string o1; bool to1;
                RunStaticProcess("net.exe", "stop wuauserv", 7000, out o1, out to1);
                string o2; bool to2;
                RunStaticProcess("net.exe", "stop bits", 7000, out o2, out to2);
                string o3; bool to3;
                RunStaticProcess("net.exe", "start bits", 8000, out o3, out to3);
                string o4; bool to4;
                int rc4 = RunStaticProcess("net.exe", "start wuauserv", 8000, out o4, out to4);
                if (to1 || to2 || to3 || to4)
                {{
                    status = "timeout"; exitCode = -1; summary = "Windows Update service restart timed out after 30 seconds.";
                }}
                else
                {{
                    exitCode = rc4;
                    status = (rc4 == 0) ? "success" : "failed";
                    summary = (o1 + "\\n" + o2 + "\\n" + o3 + "\\n" + o4).Trim();
                    if (string.IsNullOrEmpty(summary)) summary = (rc4 == 0) ? "Restarted Windows Update (wuauserv) and BITS services." : ("net start wuauserv exited with code " + rc4);
                }}
            }}
            else if (key == "clear_browser_cache")
            {{
                string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string[] cacheDirs = new string[] {{
                    Path.Combine(new string[] {{ localApp, "Microsoft", "Edge", "User Data", "Default", "Cache" }}),
                    Path.Combine(new string[] {{ localApp, "Microsoft", "Edge", "User Data", "Default", "Code Cache" }}),
                    Path.Combine(new string[] {{ localApp, "Google", "Chrome", "User Data", "Default", "Cache" }}),
                    Path.Combine(new string[] {{ localApp, "Google", "Chrome", "User Data", "Default", "Code Cache" }})
                }};
                int removed = 0; int skipped = 0; long freed = 0;
                for (int d = 0; d < cacheDirs.Length; d++)
                {{
                    try
                    {{
                        if (!Directory.Exists(cacheDirs[d])) continue;
                        string[] files = Directory.GetFiles(cacheDirs[d], "*", SearchOption.AllDirectories);
                        for (int i = 0; i < files.Length; i++)
                        {{
                            try
                            {{
                                FileInfo fi = new FileInfo(files[i]);
                                long sz = fi.Length;
                                fi.Delete();
                                removed++;
                                freed += sz;
                            }}
                            catch {{ skipped++; }}
                        }}
                    }}
                    catch {{}}
                }}
                status = "success";
                exitCode = 0;
                summary = "Cleared " + removed + " Edge/Chrome cache file(s) (" + Math.Round(freed / 1048576.0, 2) + " MB freed); skipped " + skipped + " locked item(s).";
            }}
            else if (key == "disable_copilot")
            {{
                string o1, o2, o3;
                int rc1 = RunStaticCmd("reg.exe", "add \"HKCU\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot\" /v TurnOffWindowsCopilot /t REG_DWORD /d 1 /f", 10000, out o1);
                int rc2 = RunStaticCmd("reg.exe", "add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\" /v ShowCopilotButton /t REG_DWORD /d 0 /f", 10000, out o2);
                int rc3 = RunStaticCmd("reg.exe", "add \"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot\" /v TurnOffWindowsCopilot /t REG_DWORD /d 1 /f", 10000, out o3);
                if (rc1 == 0 && rc2 == 0)
                {{
                    status = "success";
                    exitCode = 0;
                    summary = "Windows Copilot disabled via policy (HKLM rc=" + rc3 + "). Sign out/in or restart Explorer to refresh taskbar.";
                }}
                else
                {{
                    status = "failed";
                    exitCode = (rc1 != 0) ? rc1 : rc2;
                    summary = (o1 + " " + o2 + " " + o3).Trim();
                }}
            }}
            else if (key == "clean_windows_update_cache")
            {{
                string o1, o2, o3, o4;
                int rc1 = RunStaticCmd("net.exe", "stop wuauserv", 15000, out o1);
                int rc2 = RunStaticCmd("net.exe", "stop bits", 15000, out o2);
                string sysRoot = Environment.GetEnvironmentVariable("SystemRoot");
                if (string.IsNullOrEmpty(sysRoot)) sysRoot = @"C:\\Windows";
                string dlDir = Path.Combine(new string[] {{ sysRoot, "SoftwareDistribution", "Download" }});
                int removed = 0; int skipped = 0; long freed = 0;
                try
                {{
                    if (Directory.Exists(dlDir))
                    {{
                        string[] files = Directory.GetFiles(dlDir, "*", SearchOption.AllDirectories);
                        for (int i = 0; i < files.Length; i++)
                        {{
                            try
                            {{
                                FileInfo fi = new FileInfo(files[i]);
                                long sz = fi.Length;
                                fi.Delete();
                                removed++;
                                freed += sz;
                            }}
                            catch {{ skipped++; }}
                        }}
                    }}
                }}
                catch {{}}
                int rc3 = RunStaticCmd("net.exe", "start bits", 15000, out o3);
                int rc4 = RunStaticCmd("net.exe", "start wuauserv", 15000, out o4);
                bool ok = (rc1 == 0 || rc4 == 0);
                exitCode = ok ? 0 : 1;
                status = ok ? "success" : "failed";
                summary = "Cleared " + removed + " Windows Update cache file(s) (" + Math.Round(freed / 1048576.0, 2) + " MB freed), skipped " + skipped + " locked item(s).";
                if (!ok) summary = summary + " " + (o1 + " " + o2 + " " + o4).Trim();
            }}
            else if (key == "optimize_windows_bloat")
            {{
                string[][] regOps = new string[][] {{
                    new string[] {{ "HKCU\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot", "TurnOffWindowsCopilot", "1" }},
                    new string[] {{ "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", "ShowCopilotButton", "0" }},
                    new string[] {{ "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot", "TurnOffWindowsCopilot", "1" }},
                    new string[] {{ "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", "TaskbarDa", "0" }},
                    new string[] {{ "HKLM\\Software\\Policies\\Microsoft\\Dsh", "AllowNewsAndInterests", "0" }},
                    new string[] {{ "HKCU\\Software\\Policies\\Microsoft\\Windows\\Explorer", "DisableSearchBoxSuggestions", "1" }},
                    new string[] {{ "HKLM\\Software\\Policies\\Microsoft\\Windows\\Windows Search", "AllowCortana", "0" }},
                    new string[] {{ "HKCU\\System\\GameConfigStore", "GameDVR_Enabled", "0" }},
                    new string[] {{ "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR", "AppCaptureEnabled", "0" }},
                    new string[] {{ "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications", "GlobalUserDisabled", "1" }},
                    new string[] {{ "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", "SoftLandingEnabled", "0" }},
                    new string[] {{ "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager", "SubscribedContent-338389Enabled", "0" }},
                    new string[] {{ "HKLM\\Software\\Policies\\Microsoft\\Windows\\CloudContent", "DisableWindowsConsumerFeatures", "1" }}
                }};
                int applied = 0; int skipped = 0;
                for (int i = 0; i < regOps.Length; i++)
                {{
                    string ro;
                    string argStr = "add \"" + regOps[i][0] + "\" /v " + regOps[i][1] + " /t REG_DWORD /d " + regOps[i][2] + " /f";
                    int rc = RunStaticCmd("reg.exe", argStr, 10000, out ro);
                    if (rc == 0) applied++; else skipped++;
                }}
                exitCode = (applied > 0) ? 0 : 1;
                status = (applied > 0) ? "success" : "failed";
                summary = "Applied " + applied + " Windows optimization policies (" + skipped + " skipped). Disabled Copilot, Widgets, Bing Start search, Cortana, Game Bar capture, tips/promos, and background apps.";
            }}
            else
            {{
                status = "failed";
                exitCode = 1;
                summary = "Unknown or disallowed playbook";
            }}
        }}
        catch (Exception ex)
        {{
            status = "failed";
            exitCode = 1;
            summary = "Playbook error: " + ex.Message;
        }}

        sw.Stop();
        if (summary != null && summary.Length > 2000) summary = summary.Substring(0, 2000);
        Dictionary<string, object> result = new Dictionary<string, object>();
        result["run_id"] = runId;
        result["status"] = status;
        result["output_summary"] = summary;
        result["exit_code"] = exitCode;
        result["duration_ms"] = (int)Math.Max(1, sw.ElapsedMilliseconds);

        try
        {{
            string postUrl = apiBaseUrl.TrimEnd('/') + "/api/remediations/" + runId + "/result";
            PostJsonHttp(postUrl, result, agentToken);
        }}
        catch {{}}
    }}

    private static void CaptureAndPostSnapshot(int ticketId, string apiBaseUrl, string localIp)
    {{
        if (ticketId <= 0 || string.IsNullOrEmpty(apiBaseUrl)) return;
        try
        {{
            double cpuPct = 0.0;
            try
            {{
                using (PerformanceCounter cpuCounter = new PerformanceCounter("Processor", "% Processor Time", "_Total"))
                {{
                    cpuCounter.NextValue();
                    Thread.Sleep(300);
                    cpuPct = Math.Round((double)cpuCounter.NextValue(), 1);
                }}
            }}
            catch {{}}

            double ramPct = 0.0;
            try
            {{
                MEMORYSTATUSEX mem = new MEMORYSTATUSEX();
                if (GlobalMemoryStatusEx(mem)) ramPct = (double)mem.dwMemoryLoad;
            }}
            catch {{}}

            double freeDiskGb = 0.0;
            try
            {{
                long freeBytes = 0;
                foreach (DriveInfo di in DriveInfo.GetDrives())
                {{
                    if (di.IsReady && di.DriveType == DriveType.Fixed)
                    {{
                        freeBytes += di.TotalFreeSpace;
                    }}
                }}
                freeDiskGb = Math.Round(freeBytes / 1073741824.0, 2);
            }}
            catch {{}}

            long uptimeSec = 0;
            try {{ uptimeSec = (long)(GetTickCount64() / 1000UL); }} catch {{}}

            List<Dictionary<string, object>> topProcs = new List<Dictionary<string, object>>();
            try
            {{
                Process[] procs = Process.GetProcesses();
                List<Process> list = new List<Process>(procs);
                list.Sort(delegate(Process a, Process b) {{
                    long ma = 0; long mb = 0;
                    try {{ ma = a.WorkingSet64; }} catch {{}}
                    try {{ mb = b.WorkingSet64; }} catch {{}}
                    return mb.CompareTo(ma);
                }});
                int limit = Math.Min(5, list.Count);
                for (int i = 0; i < limit; i++)
                {{
                    Process p = list[i];
                    try
                    {{
                        Dictionary<string, object> pd = new Dictionary<string, object>();
                        pd["pid"] = p.Id;
                        pd["name"] = p.ProcessName;
                        pd["memory_mb"] = Math.Round(p.WorkingSet64 / 1048576.0, 1);
                        topProcs.Add(pd);
                    }}
                    catch {{}}
                }}
                for (int i = 0; i < procs.Length; i++) {{ try {{ procs[i].Dispose(); }} catch {{}} }}
            }}
            catch {{}}

            List<Dictionary<string, object>> recentErrors = new List<Dictionary<string, object>>();
            try
            {{
                string[] logs = new string[] {{ "System", "Application" }};
                for (int li = 0; li < logs.Length && recentErrors.Count < 5; li++)
                {{
                    try
                    {{
                        using (EventLog el = new EventLog(logs[li]))
                        {{
                            int count = el.Entries.Count;
                            for (int idx = count - 1; idx >= 0 && idx >= count - 60 && recentErrors.Count < 5; idx--)
                            {{
                                EventLogEntry entry = el.Entries[idx];
                                if (entry.EntryType == EventLogEntryType.Error)
                                {{
                                    Dictionary<string, object> ed = new Dictionary<string, object>();
                                    ed["time"] = entry.TimeGenerated.ToUniversalTime().ToString("o");
                                    ed["level"] = "Error";
                                    ed["source"] = entry.Source;
                                    ed["event_id"] = entry.InstanceId;
                                    string msgText = entry.Message ?? "";
                                    if (msgText.Length > 260) msgText = msgText.Substring(0, 260);
                                    ed["message"] = msgText;
                                    recentErrors.Add(ed);
                                }}
                            }}
                        }}
                    }}
                    catch {{}}
                }}
            }}
            catch {{}}

            Dictionary<string, object> extra = new Dictionary<string, object>();
            extra["hostname"] = Environment.MachineName;

            Dictionary<string, object> payload = new Dictionary<string, object>();
            payload["captured_by"] = "agent_auto";
            payload["status"] = "completed";
            payload["cpu_percent"] = cpuPct;
            payload["ram_used_pct"] = ramPct;
            payload["disk_free_gb"] = freeDiskGb;
            payload["uptime_seconds"] = uptimeSec;
            payload["ip_address"] = localIp;
            payload["top_processes"] = topProcs;
            payload["recent_errors"] = recentErrors;
            payload["extra"] = extra;

            string jsonBody = _json.Serialize(payload);
            byte[] bodyBytes = Encoding.UTF8.GetBytes(jsonBody);
            string postUrl = apiBaseUrl.TrimEnd('/') + "/api/tickets/" + ticketId + "/snapshots";
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(postUrl);
            req.Method = "POST";
            req.ContentType = "application/json; charset=utf-8";
            req.Timeout = 10000;
            req.ContentLength = bodyBytes.Length;
            using (Stream reqStream = req.GetRequestStream())
            {{
                reqStream.Write(bodyBytes, 0, bodyBytes.Length);
            }}
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse()) {{}}
        }}
        catch {{}}
    }}

    private static void HandleControlMessage(ClientWebSocket ws, string jsonText, CancellationToken ct)
    {{
        Dictionary<string, object> msg = null;
        try {{ msg = _json.Deserialize<Dictionary<string, object>>(jsonText); }} catch {{ return; }}
        if (msg == null) return;

        string type = GetStr(msg, "type");
        if (type == "start")
        {{
            _fps = Math.Max(2, Math.Min(15, GetInt(msg, "fps", 10)));
            _quality = Math.Max(30, Math.Min(90, GetInt(msg, "quality", 65)));
            _scalePct = (int)Math.Round(Math.Max(0.35, Math.Min(1.0, GetDouble(msg, "scale", 0.75))) * 100.0);
            _monitorIdx = GetInt(msg, "monitor", 0);
            bool reqConsent = GetBool(msg, "require_consent", false);

            if (reqConsent && !_streaming)
            {{
                DialogResult dr = MessageBox.Show(
                    "IT Support is requesting to view and assist on your screen.\\n\\nClick YES to allow remote support, or NO to decline.",
                    "NetTrack IT Support Request",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button1,
                    MessageBoxOptions.DefaultDesktopOnly
                );
                if (dr != DialogResult.Yes)
                {{
                    _streaming = false;
                    Dictionary<string, object> deny = new Dictionary<string, object>();
                    deny["type"] = "consent_denied";
                    deny["message"] = "The user declined the remote support request.";
                    SendJsonAsync(ws, deny, ct);
                    return;
                }}
                Dictionary<string, object> ok = new Dictionary<string, object>();
                ok["type"] = "consent_granted";
                SendJsonAsync(ws, ok, ct);
            }}
            _streaming = true;
            return;
        }}
        if (type == "stop")
        {{
            _streaming = false;
            return;
        }}
        if (type == "set_quality")
        {{
            _fps = Math.Max(2, Math.Min(15, GetInt(msg, "fps", _fps)));
            _quality = Math.Max(30, Math.Min(90, GetInt(msg, "quality", _quality)));
            _scalePct = (int)Math.Round(Math.Max(0.35, Math.Min(1.0, GetDouble(msg, "scale", _scalePct / 100.0))) * 100.0);
            return;
        }}
        if (type == "switch_monitor")
        {{
            _monitorIdx = GetInt(msg, "monitor", 0);
            return;
        }}
        if (type == "CAPTURE_SNAPSHOT")
        {{
            int tid = GetInt(msg, "ticket_id", 0);
            if (tid > 0)
            {{
                Task.Run(delegate() {{ CaptureAndPostSnapshot(tid, _apiBaseUrl, _localIp); }});
            }}
            return;
        }}
        if (type == "RUN_PLAYBOOK")
        {{
            int rid = GetInt(msg, "run_id", 0);
            string pkey = GetStr(msg, "playbook_key");
            if (rid > 0)
            {{
                Task.Run(delegate() {{ ExecuteAndPostPlaybook(rid, pkey, _apiBaseUrl, _agentToken); }});
            }}
            return;
        }}

        int totalMon;
        int idx;
        Screen scr = GetTargetScreen(out totalMon, out idx);
        Rectangle b = scr.Bounds;

        if (type == "mouse_move" || type == "mouse_down" || type == "mouse_up")
        {{
            double nx = Math.Max(0.0, Math.Min(1.0, GetDouble(msg, "x", 0.0)));
            double ny = Math.Max(0.0, Math.Min(1.0, GetDouble(msg, "y", 0.0)));
            int px = b.Left + (int)Math.Round(nx * (b.Width - 1));
            int py = b.Top + (int)Math.Round(ny * (b.Height - 1));
            SetCursorPos(px, py);

            if (type == "mouse_down" || type == "mouse_up")
            {{
                string btn = GetStr(msg, "button");
                uint flag = 0;
                if (btn == "right") flag = (type == "mouse_down") ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
                else if (btn == "middle") flag = (type == "mouse_down") ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
                else flag = (type == "mouse_down") ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
                mouse_event(flag, 0, 0, 0, UIntPtr.Zero);
            }}
            return;
        }}
        if (type == "mouse_wheel")
        {{
            int delta = GetInt(msg, "delta", 0);
            mouse_event(MOUSEEVENTF_WHEEL, 0, 0, delta, UIntPtr.Zero);
            return;
        }}
        if (type == "key_down" || type == "key_up")
        {{
            int vk = GetInt(msg, "vk", 0);
            if (vk > 0 && vk < 256)
            {{
                uint flags = (type == "key_up") ? KEYEVENTF_KEYUP : 0;
                if (IsExtendedKey(vk)) flags |= KEYEVENTF_EXTENDEDKEY;
                keybd_event((byte)vk, 0, flags, UIntPtr.Zero);
            }}
            return;
        }}
        if (type == "type_text")
        {{
            TypeUnicodeText(GetStr(msg, "text"));
            return;
        }}
        if (type == "clipboard_set")
        {{
            SetClipboardSta(GetStr(msg, "text"));
            return;
        }}
        if (type == "clipboard_get")
        {{
            string clip = GetClipboardSta();
            Dictionary<string, object> resp = new Dictionary<string, object>();
            resp["type"] = "clipboard_data";
            resp["text"] = clip;
            SendJsonAsync(ws, resp, ct);
            return;
        }}
        if (type == "special_key")
        {{
            string action = GetStr(msg, "action");
            if (action == "win_r")
            {{
                keybd_event(0x5B, 0, KEYEVENTF_EXTENDEDKEY, UIntPtr.Zero);
                keybd_event(0x52, 0, 0, UIntPtr.Zero);
                keybd_event(0x52, 0, KEYEVENTF_KEYUP, UIntPtr.Zero);
                keybd_event(0x5B, 0, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP, UIntPtr.Zero);
            }}
            else if (action == "show_desktop")
            {{
                keybd_event(0x5B, 0, KEYEVENTF_EXTENDEDKEY, UIntPtr.Zero);
                keybd_event(0x44, 0, 0, UIntPtr.Zero);
                keybd_event(0x44, 0, KEYEVENTF_KEYUP, UIntPtr.Zero);
                keybd_event(0x5B, 0, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP, UIntPtr.Zero);
            }}
            else if (action == "alt_tab")
            {{
                keybd_event(0x12, 0, 0, UIntPtr.Zero);
                keybd_event(0x09, 0, 0, UIntPtr.Zero);
                keybd_event(0x09, 0, KEYEVENTF_KEYUP, UIntPtr.Zero);
                keybd_event(0x12, 0, KEYEVENTF_KEYUP, UIntPtr.Zero);
            }}
            else if (action == "task_mgr")
            {{
                try {{ Process.Start("taskmgr.exe"); }} catch {{}}
            }}
            else if (action == "lock_pc")
            {{
                try {{ LockWorkStation(); }} catch {{}}
            }}
        }}
    }}

    public static void RunForever(string wsUrl)
    {{
        RunForever(wsUrl, "", "", "");
    }}

    public static void RunForever(string wsUrl, string apiBaseUrl, string localIp)
    {{
        RunForever(wsUrl, apiBaseUrl, localIp, "");
    }}

    public static void RunForever(string wsUrl, string apiBaseUrl, string localIp, string agentToken)
    {{
        _apiBaseUrl = apiBaseUrl ?? "";
        _localIp = localIp ?? "";
        _agentToken = agentToken ?? "";
        // Detach from conhost.exe so Ctrl+C / console close events (0xC000013A) can never terminate the agent
        try {{ FreeConsole(); }} catch {{}}
        try {{ SetProcessDPIAware(); }} catch {{}}
        ImageCodecInfo jpegCodec = GetJpegCodec();

        while (true)
        {{
            _streaming = false;
            CancellationTokenSource cts = new CancellationTokenSource();
            try
            {{
                using (ClientWebSocket ws = new ClientWebSocket())
                {{
                    ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
                    ws.ConnectAsync(new Uri(wsUrl), cts.Token).GetAwaiter().GetResult();

                    // Send hello with monitor count
                    Dictionary<string, object> hello = new Dictionary<string, object>();
                    hello["type"] = "hello";
                    hello["monitors"] = Screen.AllScreens != null ? Screen.AllScreens.Length : 1;
                    SendJsonAsync(ws, hello, cts.Token);

                    // Background frame capture loop (sleeps idle when _streaming == false)
                    Task streamTask = Task.Run(delegate() {{
                        while (!cts.IsCancellationRequested && ws.State == WebSocketState.Open)
                        {{
                            if (!_streaming)
                            {{
                                Thread.Sleep(150);
                                continue;
                            }}
                            Stopwatch sw = Stopwatch.StartNew();
                            try
                            {{
                                byte[] frame = CaptureFrameBytes(jpegCodec);
                                if (frame != null && frame.Length > 8 && ws.State == WebSocketState.Open)
                                {{
                                    _sendLock.Wait(cts.Token);
                                    try
                                    {{
                                        ws.SendAsync(new ArraySegment<byte>(frame), WebSocketMessageType.Binary, true, cts.Token).GetAwaiter().GetResult();
                                    }}
                                    finally
                                    {{
                                        _sendLock.Release();
                                    }}
                                }}
                            }}
                            catch
                            {{
                                Thread.Sleep(250);
                            }}
                            int targetMs = Math.Max(60, 1000 / Math.Max(1, _fps));
                            int waitMs = targetMs - (int)sw.ElapsedMilliseconds;
                            if (waitMs > 10) Thread.Sleep(waitMs);
                        }}
                    }});

                    // Main WebSocket receive loop
                    byte[] recvBuf = new byte[65536];
                    MemoryStream msgBuf = new MemoryStream();
                    while (ws.State == WebSocketState.Open)
                    {{
                        WebSocketReceiveResult res = ws.ReceiveAsync(new ArraySegment<byte>(recvBuf), cts.Token).GetAwaiter().GetResult();
                        if (res.MessageType == WebSocketMessageType.Close) break;
                        msgBuf.Write(recvBuf, 0, res.Count);
                        if (res.EndOfMessage)
                        {{
                            if (res.MessageType == WebSocketMessageType.Text)
                            {{
                                string text = Encoding.UTF8.GetString(msgBuf.ToArray());
                                HandleControlMessage(ws, text, cts.Token);
                            }}
                            msgBuf.SetLength(0);
                        }}
                    }}

                    _streaming = false;
                    cts.Cancel();
                    try {{ streamTask.Wait(1500); }} catch {{}}
                }}
            }}
            catch
            {{
                _streaming = false;
                try {{ cts.Cancel(); }} catch {{}}
            }}
            Thread.Sleep(4000);
        }}
    }}
}}
'@

Add-Type -TypeDefinition $csharpCode -ReferencedAssemblies @('System.Drawing','System.Windows.Forms','System.Web.Extensions') -Language CSharp

$hostEsc = [Uri]::EscapeDataString($env:COMPUTERNAME)
$ipEsc   = [Uri]::EscapeDataString($localIp)
$userEsc = [Uri]::EscapeDataString("$env:USERDOMAIN\\$env:USERNAME")
$tokEsc  = [Uri]::EscapeDataString($AgentToken)
$fullWsUrl = "${{WsBaseUrl}}?hostname=${{hostEsc}}&ip=${{ipEsc}}&user=${{userEsc}}&token=${{tokEsc}}"

[NetTrackRemoteEngine]::RunForever($fullWsUrl, $ApiBaseUrl, $localIp, $AgentToken)
'''


def build_remote_agent_bat(server_host: str, port: int) -> str:
    script_url = f"http://{server_host}:{port}/settings/remote-agent-script?host={server_host}"
    return (
        "@echo off\r\n"
        "title NetTrack Live Remote Screen + Inventory Agent Setup\r\n"
        "echo Installing NetTrack Live Remote Screen + Inventory Agent (Zero VNC / Zero Admin Password)...\r\n"
        f'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$p = Join-Path $env:TEMP \'NetTrack_Remote_Agent.ps1\'; Invoke-WebRequest -Uri \'{script_url}\' -OutFile $p -UseBasicParsing; & $p -Install"\r\n'
        "echo Done! This PC is now live in NetTrack for hardware inventory and remote support.\r\n"
        "timeout /t 3 >nul\r\n"
    )


REMOTE_AGENT_TASK_NAME = "NetTrack Live Remote Agent"
REMOTE_AGENT_DEST_PATH = r"C:\ProgramData\NetTrack\NetTrack_Remote_Agent.ps1"


def build_interactive_task_xml(script_path: str = REMOTE_AGENT_DEST_PATH) -> str:
    """Build Task Scheduler XML targeting NT AUTHORITY\\INTERACTIVE (S-1-5-4) so the agent runs
    inside the currently logged-in user's desktop session without kicking them or needing their password."""
    safe_path = script_path.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\r\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\r\n'
        "  <RegistrationInfo>\r\n"
        "    <Description>NetTrack Zero-VNC Live Remote Screen and Inventory Agent</Description>\r\n"
        "  </RegistrationInfo>\r\n"
        "  <Triggers>\r\n"
        "    <LogonTrigger>\r\n"
        "      <Enabled>true</Enabled>\r\n"
        "      <Repetition>\r\n"
        "        <Interval>PT1M</Interval>\r\n"
        "        <StopAtDurationEnd>false</StopAtDurationEnd>\r\n"
        "      </Repetition>\r\n"
        "    </LogonTrigger>\r\n"
        "  </Triggers>\r\n"
        "  <Principals>\r\n"
        '    <Principal id="InteractiveUsers">\r\n'
        "      <GroupId>S-1-5-4</GroupId>\r\n"
        "      <RunLevel>LeastPrivilege</RunLevel>\r\n"
        "    </Principal>\r\n"
        "  </Principals>\r\n"
        "  <Settings>\r\n"
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
        "    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
        "    <StartWhenAvailable>true</StartWhenAvailable>\r\n"
        "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n"
        "    <IdleSettings>\r\n"
        "      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n"
        "      <RestartOnIdle>false</RestartOnIdle>\r\n"
        "    </IdleSettings>\r\n"
        "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n"
        "    <Enabled>true</Enabled>\r\n"
        "    <Hidden>true</Hidden>\r\n"
        "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n"
        "    <WakeToRun>false</WakeToRun>\r\n"
        "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
        "    <RestartOnFailure>\r\n"
        "      <Interval>PT1M</Interval>\r\n"
        "      <Count>999</Count>\r\n"
        "    </RestartOnFailure>\r\n"
        "    <Priority>7</Priority>\r\n"
        "  </Settings>\r\n"
        "  <Actions Context=\"InteractiveUsers\">\r\n"
        "    <Exec>\r\n"
        "      <Command>powershell.exe</Command>\r\n"
        f"      <Arguments>-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File &quot;{safe_path}&quot;</Arguments>\r\n"
        "    </Exec>\r\n"
        "  </Actions>\r\n"
        "</Task>\r\n"
    )


def _expand_win_usernames(
    username: str,
    ip: str,
    hostname_hint: Optional[str],
    domain_hint: Optional[str] = None,
) -> List[str]:
    candidates: List[str] = []
    if "\\" not in username and "@" not in username:
        domains: List[str] = []
        if domain_hint and domain_hint.strip() and domain_hint.strip().upper() != "WORKGROUP":
            domains.append(domain_hint.strip())
        if hostname_hint and "." in hostname_hint:
            fqdn = hostname_hint.split(".", 1)[1].strip()
            if fqdn and fqdn not in domains:
                domains.append(fqdn)
        for dom in domains:
            candidates.append(f"{username}@{dom}")
            candidates.append(f"{dom}\\{username}")
    candidates.append(username)
    if "\\" not in username and "@" not in username:
        candidates.append(f"{ip}\\{username}")
    # Deduplicate preserving order
    seen = set()
    ordered: List[str] = []
    for c in candidates:
        cl = c.lower()
        if cl not in seen:
            seen.add(cl)
            ordered.append(c)
    return ordered


def push_remote_agent_sync(
    ip: str,
    credentials: List[Tuple[str, str, str]],
    ps1_content: str,
    hostname_hint: Optional[str] = None,
    domain_hint: Optional[str] = None,
) -> Tuple[bool, str]:
    """Remotely copy NetTrack_Remote_Agent.ps1 over SMB (C$) and launch it in the active user desktop
    session via an INTERACTIVE (S-1-5-4) Scheduled Task — zero user interruption, zero Python needed."""
    if not sys.platform.startswith("win"):
        return False, "Remote Push requires NetTrack to run on a Windows host."
    if not credentials:
        return False, "No saved admin credentials in Vault for this PC or VLAN."

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    xml_text = build_interactive_task_xml(REMOTE_AGENT_DEST_PATH)
    tmp_xml: Optional[Path] = None
    last_err = "Could not connect to target PC over SMB/RPC."

    try:
        with tempfile.NamedTemporaryFile(mode="wb", suffix=".xml", delete=False) as tf:
            tf.write(xml_text.encode("utf-16"))
            tmp_xml = Path(tf.name)

        share_root = f"\\\\{ip}\\C$"
        if "\x00" in share_root:
            return False, f"Invalid target IP/hostname containing null byte."
        for raw_user, raw_pass, cred_src in credentials:
            if "switch / linux ssh" in cred_src.lower():
                continue
            if not raw_user or not raw_pass or "\x00" in str(raw_user) or "\x00" in str(raw_pass):
                continue
            for cand_user in _expand_win_usernames(raw_user, ip, hostname_hint, domain_hint=domain_hint):
                if not cand_user or "\x00" in cand_user:
                    continue
                mounted = False
                try:
                    subprocess.run(
                        ["net", "use", share_root, "/delete", "/y"],
                        capture_output=True,
                        timeout=8,
                        creationflags=creation_flags,
                        check=False,
                    )
                    mount = subprocess.run(
                        ["net", "use", share_root, raw_pass, f"/USER:{cand_user}", "/PERSISTENT:NO"],
                        capture_output=True,
                        text=True,
                        timeout=14,
                        creationflags=creation_flags,
                        check=False,
                    )
                    if mount.returncode != 0:
                        err_out = (mount.stderr or mount.stdout or "").strip()
                        last_err = f"SMB ({cred_src}): {err_out.splitlines()[0] if err_out else 'access denied'}"
                        continue
                    mounted = True

                    dest_dir = Path(share_root) / "ProgramData" / "NetTrack"
                    dest_dir.mkdir(parents=True, exist_ok=True)
                    dest_file = dest_dir / "NetTrack_Remote_Agent.ps1"
                    dest_file.write_text(ps1_content, encoding="utf-8")
                    (dest_dir / "restart_pending.flag").write_text("upgrade", encoding="utf-8")

                    create_res = subprocess.run(
                        [
                            "schtasks.exe",
                            "/Create",
                            "/S",
                            ip,
                            "/U",
                            cand_user,
                            "/P",
                            raw_pass,
                            "/TN",
                            REMOTE_AGENT_TASK_NAME,
                            "/XML",
                            str(tmp_xml),
                            "/F",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=20,
                        creationflags=creation_flags,
                        check=False,
                    )
                    if create_res.returncode != 0:
                        err_out = (create_res.stderr or create_res.stdout or "").strip()
                        last_err = f"Task Scheduler ({cred_src}): {err_out.splitlines()[0] if err_out else 'create failed'}"
                        continue

                    subprocess.run(
                        [
                            "schtasks.exe",
                            "/End",
                            "/S",
                            ip,
                            "/U",
                            cand_user,
                            "/P",
                            raw_pass,
                            "/TN",
                            REMOTE_AGENT_TASK_NAME,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=12,
                        creationflags=creation_flags,
                        check=False,
                    )
                    time.sleep(0.7)

                    run_res = subprocess.run(
                        [
                            "schtasks.exe",
                            "/Run",
                            "/S",
                            ip,
                            "/U",
                            cand_user,
                            "/P",
                            raw_pass,
                            "/TN",
                            REMOTE_AGENT_TASK_NAME,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                        creationflags=creation_flags,
                        check=False,
                    )
                    if run_res.returncode != 0:
                        err_out = (run_res.stderr or run_res.stdout or "").strip()
                        last_err = f"Task Run ({cred_src}): {err_out.splitlines()[0] if err_out else 'start failed'}"
                        continue

                    return (
                        True,
                        f"Pushed & launched Live Remote Agent on {ip} in the active user session ({cred_src}). Screen will appear in Live Screen within a few seconds.",
                    )
                except subprocess.TimeoutExpired:
                    last_err = f"Timed out connecting to {ip} over SMB/Task Scheduler."
                    break
                except OSError as exc:
                    last_err = f"SMB write error on {ip}: {exc}"
                finally:
                    if mounted:
                        subprocess.run(
                            ["net", "use", share_root, "/delete", "/y"],
                            capture_output=True,
                            timeout=8,
                            creationflags=creation_flags,
                            check=False,
                        )
    finally:
        if tmp_xml and tmp_xml.exists():
            try:
                tmp_xml.unlink()
            except OSError:
                pass

    return False, last_err
