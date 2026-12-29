using System.Runtime.InteropServices;
using System.Text;

namespace ResourceLeakHunter.Core;

public sealed record HandleTypeStat(string TypeName, int Count, string Purpose);

public sealed record HandleItem(string TypeName, string Name, uint Access, string HandleHex);

public sealed class HandleInspectionResult
{
    public bool Ok { get; init; }
    public bool AccessDenied { get; init; }
    public string ErrorMessage { get; init; } = string.Empty;
    public int TotalHandles { get; init; }
    public int InspectedHandles { get; init; }
    public bool Truncated { get; init; }
    public List<HandleTypeStat> TypeBreakdown { get; init; } = [];
    public List<HandleItem> NamedItems { get; init; } = [];
}

public static class HandleInspector
{
    private const int SystemExtendedHandleInformation = 64;
    private const int ObjectNameInformation = 1;
    private const int ObjectTypeInformation = 2;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    private const uint ProcessDupHandle = 0x0040;
    private const uint DuplicateSameAccess = 0x00000002;
    private const uint DuplicateCloseSource = 0x00000001;

    private static readonly HashSet<uint> PipeHangAccessMasks =
    [
        0x0012019F, 0x00120189, 0x0016019F, 0x001A019F
    ];

    private static readonly Lazy<List<(string NtPrefix, string DosDrive)>> DriveMappings = new(BuildDriveMappings);

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemHandleTableEntryInfoEx
    {
        public IntPtr Object;
        public UIntPtr UniqueProcessId;
        public UIntPtr HandleValue;
        public uint GrantedAccess;
        public ushort CreatorBackTraceIndex;
        public ushort ObjectTypeIndex;
        public uint HandleAttributes;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int systemInformationClass,
        IntPtr systemInformation,
        int systemInformationLength,
        out int returnLength);

    [DllImport("ntdll.dll")]
    private static extern int NtDuplicateObject(
        IntPtr sourceProcessHandle,
        IntPtr sourceHandle,
        IntPtr targetProcessHandle,
        out IntPtr targetHandle,
        uint desiredAccess,
        uint handleAttributes,
        uint options);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryObject(
        IntPtr handle,
        int objectInformationClass,
        IntPtr objectInformation,
        int objectInformationLength,
        out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    public static string DescribeType(string typeName, string lang)
    {
        bool en = Localization.NormalizeLang(lang) == "en";
        return typeName switch
        {
            "File" => en ? "Files, folders, pipes, devices" : "Файлы, папки, каналы, устройства",
            "Key" => en ? "Windows Registry keys" : "Ключи реестра Windows",
            "Event" => en ? "Thread synchronization events" : "События синхронизации потоков",
            "Mutant" => en ? "Mutexes / locks" : "Мьютексы / блокировки",
            "Semaphore" => en ? "Semaphores / resource counters" : "Семафоры / счётчики ресурсов",
            "Section" => en ? "Shared memory / mapped files" : "Общая память / проекции файлов",
            "Thread" => en ? "References to threads" : "Ссылки на потоки",
            "Process" => en ? "References to other processes" : "Ссылки на другие процессы",
            "Directory" => en ? "Object namespace directories" : "Каталоги объектов ядра",
            "ALPC Port" => en ? "Windows IPC / RPC ports" : "Порты межпроцессного обмена (IPC/RPC)",
            "Token" => en ? "Security / access tokens" : "Токены безопасности / прав доступа",
            "Timer" => en ? "Waitable timers" : "Таймеры ожидания",
            "WaitCompletionPacket" => en ? "Async I/O completion packets" : "Пакеты завершения асинхронного ввода-вывода",
            "IoCompletion" => en ? "I/O completion ports" : "Порты завершения ввода-вывода",
            "TpWorkerFactory" => en ? "Windows thread pool factories" : "Пул потоков Windows",
            "IRTimer" => en ? "Kernel timer objects" : "Внутренние таймеры ядра",
            "Desktop" => en ? "UI desktop handles" : "Дескрипторы рабочих столов",
            "WindowStation" => en ? "Window stations" : "Оконные станции",
            "SymbolicLink" => en ? "Kernel symbolic links" : "Символические ссылки ядра",
            _ => en ? "System kernel object" : "Системный объект ядра"
        };
    }

    public static HandleInspectionResult Inspect(
        int pid,
        string lang = "ru",
        int maxHandlesToInspect = 350,
        int maxTimeMs = 1500)
    {
        var hSource = Win32Native.OpenProcess(ProcessDupHandle, false, (uint)Math.Max(0, pid));
        if (hSource == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            bool denied = err == 5;
            return new HandleInspectionResult
            {
                Ok = false,
                AccessDenied = denied,
                ErrorMessage = denied
                    ? Localization.T("h_access_denied", lang)
                    : $"{Localization.T("h_open_failed", lang)} (Win32 {err})"
            };
        }

        try
        {
            var entries = QueryProcessHandles(pid);
            int total = entries.Count;
            bool truncated = total > maxHandlesToInspect;

            var typeCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var namedItems = new List<HandleItem>();
            var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var hCurrent = Win32Native.GetCurrentProcess();
            var deadline = Environment.TickCount64 + maxTimeMs;
            int inspected = 0;

            foreach (var entry in entries)
            {
                if (inspected >= maxHandlesToInspect || Environment.TickCount64 >= deadline)
                {
                    truncated = true;
                    break;
                }
                inspected++;

                if (NtDuplicateObject(
                    hSource,
                    new IntPtr((long)entry.HandleValue.ToUInt64()),
                    hCurrent,
                    out var dup,
                    0,
                    0,
                    DuplicateSameAccess) != 0 || dup == IntPtr.Zero)
                {
                    continue;
                }

                try
                {
                    string typeName = QueryObjectTypeSafe(dup);
                    if (string.IsNullOrEmpty(typeName))
                        typeName = $"Type#{entry.ObjectTypeIndex}";

                    typeCounts.TryGetValue(typeName, out int c);
                    typeCounts[typeName] = c + 1;

                    // Skip querying name on known pipe-deadlock access masks
                    if (typeName == "File" && PipeHangAccessMasks.Contains(entry.GrantedAccess))
                        continue;

                    if (typeName is "File" or "Key" or "Directory" or "Section" or "Mutant" or "Event" or "Semaphore" or "ALPC Port" or "SymbolicLink")
                    {
                        string? objName = QueryObjectNameWithTimeout(dup, 35);
                        if (!string.IsNullOrWhiteSpace(objName))
                        {
                            string friendly = typeName == "File" ? ConvertDevicePath(objName) : objName;
                            string dedupKey = $"{typeName}|{friendly}";
                            if (seenNames.Add(dedupKey))
                            {
                                namedItems.Add(new HandleItem(
                                    typeName,
                                    friendly,
                                    entry.GrantedAccess,
                                    $"0x{entry.HandleValue.ToUInt64():X}"));
                            }
                        }
                    }
                }
                finally
                {
                    Win32Native.CloseHandle(dup);
                }
            }

            var breakdown = typeCounts
                .OrderByDescending(kv => kv.Value)
                .Select(kv => new HandleTypeStat(kv.Key, kv.Value, DescribeType(kv.Key, lang)))
                .ToList();

            // Prioritize File & Registry keys first so user sees what program actually touches
            var orderedNamed = namedItems
                .OrderBy(item => item.TypeName switch
                {
                    "File" => 0,
                    "Key" => 1,
                    "Section" => 2,
                    "Directory" => 3,
                    "Mutant" => 4,
                    _ => 5
                })
                .ThenBy(item => item.Name, StringComparer.OrdinalIgnoreCase)
                .Take(120)
                .ToList();

            return new HandleInspectionResult
            {
                Ok = true,
                TotalHandles = total,
                InspectedHandles = inspected,
                Truncated = truncated,
                TypeBreakdown = breakdown,
                NamedItems = orderedNamed
            };
        }
        finally
        {
            Win32Native.CloseHandle(hSource);
        }
    }

    private static List<SystemHandleTableEntryInfoEx> QueryProcessHandles(int pid)
    {
        int bufSize = 4 * 1024 * 1024;
        const int maxBufSize = 64 * 1024 * 1024;
        var targetPid = (ulong)pid;
        var result = new List<SystemHandleTableEntryInfoEx>(256);

        while (bufSize <= maxBufSize)
        {
            var buffer = Marshal.AllocHGlobal(bufSize);
            try
            {
                int status = NtQuerySystemInformation(SystemExtendedHandleInformation, buffer, bufSize, out int needed);
                if (status == StatusInfoLengthMismatch)
                {
                    bufSize = Math.Max(bufSize * 2, needed + 1024 * 1024);
                    continue;
                }
                if (status != 0)
                    return result;

                long count = Marshal.ReadIntPtr(buffer).ToInt64();
                int headerSize = IntPtr.Size * 2;
                int entrySize = Marshal.SizeOf<SystemHandleTableEntryInfoEx>();
                var current = IntPtr.Add(buffer, headerSize);

                for (long i = 0; i < count; i++)
                {
                    var entry = Marshal.PtrToStructure<SystemHandleTableEntryInfoEx>(current);
                    if (entry.UniqueProcessId.ToUInt64() == targetPid)
                        result.Add(entry);
                    current = IntPtr.Add(current, entrySize);
                }
                return result;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        return result;
    }

    private static string QueryObjectTypeSafe(IntPtr dupHandle)
    {
        int size = 512;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            int status = NtQueryObject(dupHandle, ObjectTypeInformation, buf, size, out int needed);
            if (status == StatusInfoLengthMismatch && needed > size && needed < 65536)
            {
                Marshal.FreeHGlobal(buf);
                buf = Marshal.AllocHGlobal(needed);
                status = NtQueryObject(dupHandle, ObjectTypeInformation, buf, needed, out _);
            }
            if (status != 0) return string.Empty;

            var us = Marshal.PtrToStructure<UnicodeString>(buf);
            if (us.Buffer == IntPtr.Zero || us.Length == 0)
                return string.Empty;
            return Marshal.PtrToStringUni(us.Buffer, us.Length / 2) ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static string? QueryObjectNameWithTimeout(IntPtr dupHandle, int timeoutMs)
    {
        string? name = null;
        var thread = new Thread(() =>
        {
            name = QueryObjectNameRaw(dupHandle);
        })
        {
            IsBackground = true
        };
        thread.Start();
        return thread.Join(timeoutMs) ? name : null;
    }

    private static string? QueryObjectNameRaw(IntPtr dupHandle)
    {
        int size = 1024;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            int status = NtQueryObject(dupHandle, ObjectNameInformation, buf, size, out int needed);
            if (status == StatusInfoLengthMismatch && needed > size && needed < 65536)
            {
                Marshal.FreeHGlobal(buf);
                buf = Marshal.AllocHGlobal(needed);
                status = NtQueryObject(dupHandle, ObjectNameInformation, buf, needed, out _);
            }
            if (status != 0) return null;

            var us = Marshal.PtrToStructure<UnicodeString>(buf);
            if (us.Buffer == IntPtr.Zero || us.Length == 0)
                return null;
            return Marshal.PtrToStringUni(us.Buffer, us.Length / 2);
        }
        catch
        {
            return null;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static List<(string NtPrefix, string DosDrive)> BuildDriveMappings()
    {
        var list = new List<(string, string)>();
        var sb = new StringBuilder(512);
        for (char c = 'A'; c <= 'Z'; c++)
        {
            string drive = $"{c}:";
            sb.Clear();
            uint len = QueryDosDeviceW(drive, sb, sb.Capacity);
            if (len > 0)
            {
                var target = sb.ToString();
                if (!string.IsNullOrEmpty(target))
                    list.Add((target, drive));
            }
        }
        return list.OrderByDescending(x => x.Item1.Length).ToList();
    }

    private static string ConvertDevicePath(string path)
    {
        foreach (var (ntPrefix, dosDrive) in DriveMappings.Value)
        {
            if (path.StartsWith(ntPrefix, StringComparison.OrdinalIgnoreCase))
                return dosDrive + path[ntPrefix.Length..];
        }
        return path;
    }
}
