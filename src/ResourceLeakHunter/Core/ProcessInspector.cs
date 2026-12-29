using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using ResourceLeakHunter.Models;

namespace ResourceLeakHunter.Core;

public sealed class ProcessDiagnostics
{
    public bool Alive { get; init; }
    public int Pid { get; init; }
    public string ExePath { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string Company { get; init; } = string.Empty;
    public DateTime? StartTimeLocal { get; init; }
    public int ThreadCount { get; init; }
    public string PriorityText { get; init; } = string.Empty;
    public bool IsBelowNormal { get; init; }
    public bool IsSystemProtected { get; init; }
    public List<(string Name, int Count)> TopChildren { get; init; } = [];
    public int TotalLiveChildren { get; init; }
}

public sealed record ActionResult(bool Ok, string Message);

public static class ProcessInspector
{
    private static readonly HashSet<string> ProtectedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
        "services.exe", "lsass.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe"
    };

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess,
        uint dwFlags,
        StringBuilder lpExeName,
        ref uint lpdwSize);

    public static bool IsProtectedProcess(string name) =>
        ProtectedNames.Contains(name ?? string.Empty);

    public static ProcessDiagnostics Inspect(int pid, string processName)
    {
        var (totalChildren, topChildren) = GetLiveChildren(pid);
        bool isProtected = IsProtectedProcess(processName);

        string exePath = string.Empty;
        string description = string.Empty;
        string company = string.Empty;
        DateTime? startTime = null;
        int threads = 0;
        string priorityText = string.Empty;
        bool isBelowNormal = false;
        bool alive = false;

        try
        {
            using var proc = Process.GetProcessById(pid);
            alive = !proc.HasExited;
            try { threads = proc.Threads.Count; } catch { }
            try { startTime = proc.StartTime; } catch { }
            try
            {
                var p = proc.PriorityClass;
                priorityText = p.ToString();
                isBelowNormal = p is ProcessPriorityClass.BelowNormal or ProcessPriorityClass.Idle;
            }
            catch { }
        }
        catch
        {
            // Process may have exited or denied access
        }

        // Query full executable path with minimal privileges
        var hProc = Win32Native.OpenProcess(Win32Native.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)Math.Max(0, pid));
        if (hProc != IntPtr.Zero)
        {
            try
            {
                alive = true;
                var sb = new StringBuilder(1024);
                uint size = (uint)sb.Capacity;
                if (QueryFullProcessImageNameW(hProc, 0, sb, ref size) && size > 0)
                    exePath = sb.ToString();
            }
            finally
            {
                Win32Native.CloseHandle(hProc);
            }
        }

        if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
        {
            try
            {
                var info = FileVersionInfo.GetVersionInfo(exePath);
                description = info.FileDescription?.Trim() ?? string.Empty;
                company = info.CompanyName?.Trim() ?? string.Empty;
            }
            catch { }
        }

        return new ProcessDiagnostics
        {
            Alive = alive,
            Pid = pid,
            ExePath = exePath,
            Description = description,
            Company = company,
            StartTimeLocal = startTime,
            ThreadCount = threads,
            PriorityText = priorityText,
            IsBelowNormal = isBelowNormal,
            IsSystemProtected = isProtected,
            TopChildren = topChildren,
            TotalLiveChildren = totalChildren
        };
    }

    private static (int Total, List<(string Name, int Count)> Top) GetLiveChildren(int parentPid)
    {
        if (parentPid <= 0)
            return (0, []);

        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        int total = 0;

        var snap = Win32Native.CreateToolhelp32Snapshot(Win32Native.TH32CS_SNAPPROCESS, 0);
        if (snap == Win32Native.InvalidHandleValue || snap == IntPtr.Zero)
            return (0, []);

        try
        {
            var entry = new Win32Native.PROCESSENTRY32W
            {
                dwSize = (uint)Marshal.SizeOf<Win32Native.PROCESSENTRY32W>()
            };
            if (Win32Native.Process32FirstW(snap, ref entry))
            {
                do
                {
                    if ((int)entry.th32ParentProcessID == parentPid)
                    {
                        total++;
                        var childName = string.IsNullOrEmpty(entry.szExeFile) ? $"pid_{entry.th32ProcessID}" : entry.szExeFile;
                        counts.TryGetValue(childName, out int c);
                        counts[childName] = c + 1;
                    }
                    entry.dwSize = (uint)Marshal.SizeOf<Win32Native.PROCESSENTRY32W>();
                }
                while (Win32Native.Process32NextW(snap, ref entry));
            }
        }
        finally
        {
            Win32Native.CloseHandle(snap);
        }

        var top = counts
            .OrderByDescending(kv => kv.Value)
            .ThenBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Take(6)
            .Select(kv => (kv.Key, kv.Value))
            .ToList();

        return (total, top);
    }

    public static ActionResult OpenFileLocation(string exePath, string lang)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return new ActionResult(false, Localization.T("act_no_path", lang));

        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{exePath}\"") { UseShellExecute = true });
            return new ActionResult(true, Localization.T("act_opened", lang));
        }
        catch (Exception ex)
        {
            return new ActionResult(false, ex.Message);
        }
    }

    public static ActionResult TrySetPriority(int pid, bool lower, string lang)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            proc.PriorityClass = lower ? ProcessPriorityClass.BelowNormal : ProcessPriorityClass.Normal;
            return new ActionResult(true, Localization.T(lower ? "act_prio_lowered" : "act_prio_normal", lang));
        }
        catch (Exception ex)
        {
            return new ActionResult(false, ex.Message);
        }
    }

    public static ActionResult TryKillProcess(int pid, bool entireTree, string lang)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            proc.Kill(entireProcessTree: entireTree);
            return new ActionResult(true, Localization.T(entireTree ? "act_tree_killed" : "act_killed", lang));
        }
        catch (Exception ex)
        {
            return new ActionResult(false, ex.Message);
        }
    }

    public static ActionResult TryRestartService(string serviceName, string lang)
    {
        if (string.IsNullOrWhiteSpace(serviceName))
            return new ActionResult(false, Localization.T("act_no_service", lang));

        // If process hosts multiple services ("SvcA, SvcB"), restart the first exact token
        var firstSvc = serviceName.Split(',')[0].Split('(')[0].Trim();
        if (string.IsNullOrWhiteSpace(firstSvc))
            return new ActionResult(false, Localization.T("act_no_service", lang));

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -WindowStyle Hidden -Command \"Restart-Service -Name '{firstSvc.Replace("'", "''")}' -Force\"",
                UseShellExecute = true,
                Verb = "runas"
            };
            Process.Start(psi);
            return new ActionResult(true, $"{Localization.T("act_svc_restarting", lang)} {firstSvc}");
        }
        catch (Exception ex)
        {
            return new ActionResult(false, ex.Message);
        }
    }

    public static string BuildClipboardReport(ProcessDetail detail, ProcessDiagnostics diag, string lang)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"ResourceLeakHunter — {detail.Name} (PID {detail.Pid})");
        if (!string.IsNullOrEmpty(detail.ServiceName))
            sb.AppendLine($"Service: {detail.ServiceName}");
        if (!string.IsNullOrEmpty(diag.Description))
            sb.AppendLine($"Description: {diag.Description}");
        if (!string.IsNullOrEmpty(diag.Company))
            sb.AppendLine($"Company: {diag.Company}");
        if (!string.IsNullOrEmpty(diag.ExePath))
            sb.AppendLine($"Path: {diag.ExePath}");
        if (diag.StartTimeLocal.HasValue)
            sb.AppendLine($"Started: {diag.StartTimeLocal.Value:yyyy-MM-dd HH:mm:ss}");
        if (diag.ThreadCount > 0)
            sb.AppendLine($"Threads: {diag.ThreadCount}");
        if (!string.IsNullOrEmpty(diag.PriorityText))
            sb.AppendLine($"Priority: {diag.PriorityText}");
        if (diag.TotalLiveChildren > 0)
        {
            var list = string.Join(", ", diag.TopChildren.Select(c => $"{c.Name}×{c.Count}"));
            sb.AppendLine($"Children ({diag.TotalLiveChildren}): {list}");
        }
        sb.AppendLine($"Observed: {Localization.FormatDuration(detail.DurationSeconds, lang)} ({detail.SampleCount} samples)");

        if (detail.Anomalies.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Anomalies:");
            foreach (var a in detail.Anomalies)
            {
                sb.AppendLine($"- [{a.Severity.ToString().ToUpperInvariant()}] {Localization.FormatAnomalyTitle(a.Kind, lang)}");
                sb.AppendLine($"  {Localization.FormatAnomalySummary(a, lang)}");
                sb.AppendLine($"  {Localization.FormatAnomalyCause(a, lang)}");
                sb.AppendLine($"  {Localization.FormatAnomalyAdvice(a, lang)}");
            }
        }
        return sb.ToString();
    }
}
