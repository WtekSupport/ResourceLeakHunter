using System.Runtime.InteropServices;
using ResourceLeakHunter.Models;

namespace ResourceLeakHunter.Core;

internal static class Win32Native
{
    internal const uint TH32CS_SNAPPROCESS = 0x00000002;
    internal const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    internal const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    internal const uint SERVICE_WIN32 = 0x00000030;
    internal const uint SERVICE_ACTIVE = 0x00000001;
    internal const int SC_ENUM_PROCESS_INFO = 0;

    internal static readonly IntPtr InvalidHandleValue = new(-1);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct PROCESS_MEMORY_COUNTERS_EX
    {
        public uint cb;
        public uint PageFaultCount;
        public UIntPtr PeakWorkingSetSize;
        public UIntPtr WorkingSetSize;
        public UIntPtr QuotaPeakPagedPoolUsage;
        public UIntPtr QuotaPagedPoolUsage;
        public UIntPtr QuotaPeakNonPagedPoolUsage;
        public UIntPtr QuotaNonPagedPoolUsage;
        public UIntPtr PagefileUsage;
        public UIntPtr PeakPagefileUsage;
        public UIntPtr PrivateUsage;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FILETIME
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
        public long ToInt64() => ((long)dwHighDateTime << 32) | dwLowDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ENUM_SERVICE_STATUS_PROCESSW
    {
        public IntPtr lpServiceName;
        public IntPtr lpDisplayName;
        public SERVICE_STATUS_PROCESS ServiceStatusProcess;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll")]
    internal static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool SetProcessWorkingSetSize(
        IntPtr hProcess,
        IntPtr dwMinimumWorkingSetSize,
        IntPtr dwMaximumWorkingSetSize);

    public static void TrimWorkingSet()
    {
        try
        {
            SetProcessWorkingSetSize(GetCurrentProcess(), new IntPtr(-1), new IntPtr(-1));
        }
        catch
        {
            // Best-effort memory trim
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool K32GetProcessMemoryInfo(
        IntPtr Process,
        ref PROCESS_MEMORY_COUNTERS_EX ppsmemCounters,
        uint cb);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool GetProcessHandleCount(IntPtr hProcess, out uint pdwHandleCount);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool GetProcessIoCounters(IntPtr hProcess, out IO_COUNTERS lpIoCounters);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool GetProcessTimes(
        IntPtr hProcess,
        out FILETIME lpCreationTime,
        out FILETIME lpExitTime,
        out FILETIME lpKernelTime,
        out FILETIME lpUserTime);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    internal static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern bool EnumServicesStatusExW(
        IntPtr hSCManager,
        int InfoLevel,
        uint dwServiceType,
        uint dwServiceState,
        IntPtr lpServices,
        uint cbBufSize,
        out uint pcbBytesNeeded,
        out uint lpServicesReturned,
        ref uint lpResumeHandle,
        string? pszGroupName);
}

public sealed class ProcessCollector
{
    private readonly double _serviceRefreshSeconds;
    private double _lastServiceRefresh;
    private Dictionary<int, string> _serviceMap = new();

    public ProcessCollector(double serviceRefreshSeconds = 30.0)
    {
        _serviceRefreshSeconds = serviceRefreshSeconds;
    }

    private void RefreshServiceMap(double now)
    {
        if (now - _lastServiceRefresh < _serviceRefreshSeconds && _serviceMap.Count > 0)
            return;

        var grouped = new Dictionary<int, List<string>>();
        var scm = Win32Native.OpenSCManagerW(null, null, Win32Native.SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero)
        {
            _lastServiceRefresh = now;
            return;
        }

        try
        {
            uint resume = 0;
            Win32Native.EnumServicesStatusExW(
                scm,
                Win32Native.SC_ENUM_PROCESS_INFO,
                Win32Native.SERVICE_WIN32,
                Win32Native.SERVICE_ACTIVE,
                IntPtr.Zero,
                0,
                out uint bytesNeeded,
                out _,
                ref resume,
                null);

            if (bytesNeeded == 0)
                return;

            var buffer = Marshal.AllocHGlobal((int)bytesNeeded);
            try
            {
                resume = 0;
                if (Win32Native.EnumServicesStatusExW(
                    scm,
                    Win32Native.SC_ENUM_PROCESS_INFO,
                    Win32Native.SERVICE_WIN32,
                    Win32Native.SERVICE_ACTIVE,
                    buffer,
                    bytesNeeded,
                    out _,
                    out uint count,
                    ref resume,
                    null))
                {
                    int entrySize = Marshal.SizeOf<Win32Native.ENUM_SERVICE_STATUS_PROCESSW>();
                    for (int i = 0; i < count; i++)
                    {
                        var ptr = IntPtr.Add(buffer, i * entrySize);
                        var entry = Marshal.PtrToStructure<Win32Native.ENUM_SERVICE_STATUS_PROCESSW>(ptr);
                        int pid = (int)entry.ServiceStatusProcess.dwProcessId;
                        if (pid <= 0) continue;
                        string? name = Marshal.PtrToStringUni(entry.lpServiceName);
                        if (string.IsNullOrWhiteSpace(name)) continue;

                        if (!grouped.TryGetValue(pid, out var list))
                        {
                            list = [];
                            grouped[pid] = list;
                        }
                        list.Add(name);
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            Win32Native.CloseServiceHandle(scm);
        }

        var result = new Dictionary<int, string>(grouped.Count);
        foreach (var (pid, names) in grouped)
        {
            names.Sort(StringComparer.OrdinalIgnoreCase);
            result[pid] = names.Count <= 3
                ? string.Join(", ", names)
                : $"{string.Join(", ", names.Take(3))} (+{names.Count - 3})";
        }
        _serviceMap = result;
        _lastServiceRefresh = now;
    }

    public List<ProcessSample> Collect(double? timestamp = null)
    {
        double ts = timestamp ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
        RefreshServiceMap(ts);

        var rawList = new List<(uint Pid, uint Ppid, string Name)>(256);
        var childCounts = new Dictionary<uint, int>(128);

        var snap = Win32Native.CreateToolhelp32Snapshot(Win32Native.TH32CS_SNAPPROCESS, 0);
        if (snap == Win32Native.InvalidHandleValue || snap == IntPtr.Zero)
            return [];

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
                    if (entry.th32ProcessID > 0)
                    {
                        rawList.Add((entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile ?? $"pid_{entry.th32ProcessID}"));
                        if (entry.th32ParentProcessID > 0)
                        {
                            childCounts.TryGetValue(entry.th32ParentProcessID, out int c);
                            childCounts[entry.th32ParentProcessID] = c + 1;
                        }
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

        var memSize = (uint)Marshal.SizeOf<Win32Native.PROCESS_MEMORY_COUNTERS_EX>();
        var samples = new List<ProcessSample>(rawList.Count);

        foreach (var (pid, ppid, name) in rawList)
        {
            var hProc = Win32Native.OpenProcess(Win32Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero)
                continue;

            try
            {
                long createTime = 0;
                if (Win32Native.GetProcessTimes(hProc, out var ct, out _, out _, out _))
                    createTime = ct.ToInt64();

                var mem = new Win32Native.PROCESS_MEMORY_COUNTERS_EX { cb = memSize };
                long rss = 0;
                long priv = 0;
                if (Win32Native.K32GetProcessMemoryInfo(hProc, ref mem, memSize))
                {
                    rss = (long)mem.WorkingSetSize.ToUInt64();
                    priv = (long)mem.PrivateUsage.ToUInt64();
                    if (priv <= 0) priv = rss;
                }

                int handles = 0;
                if (Win32Native.GetProcessHandleCount(hProc, out uint hCount))
                    handles = (int)hCount;

                long readBytes = 0;
                long writeBytes = 0;
                if (Win32Native.GetProcessIoCounters(hProc, out var io))
                {
                    readBytes = unchecked((long)io.ReadTransferCount);
                    writeBytes = unchecked((long)io.WriteTransferCount);
                }

                childCounts.TryGetValue(pid, out int children);
                _serviceMap.TryGetValue((int)pid, out var svcName);

                samples.Add(new ProcessSample
                {
                    Ts = ts,
                    Pid = (int)pid,
                    ParentPid = (int)ppid,
                    CreateTime = createTime,
                    Name = name,
                    ServiceName = svcName ?? string.Empty,
                    RssBytes = rss,
                    PrivateBytes = priv,
                    NumHandles = handles,
                    NumChildren = children,
                    IoReadBytes = readBytes,
                    IoWriteBytes = writeBytes
                });
            }
            finally
            {
                Win32Native.CloseHandle(hProc);
            }
        }

        return samples;
    }
}
