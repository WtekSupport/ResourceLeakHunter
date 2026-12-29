using System.IO;
using System.Text.Json;
using ResourceLeakHunter.Core;
using ResourceLeakHunter.Models;

const long MB = 1024L * 1024L;
int passed = 0;

void Assert(bool cond, string msg)
{
    if (!cond) throw new Exception($"ASSERTION FAILED: {msg}");
}

void Run(string name, Action test)
{
    test();
    passed++;
    Console.WriteLine($"[PASS] {name}");
}

List<ProcessSample> MakeSeries(
    int pid = 1000,
    long createTime = 100,
    string name = "app.exe",
    string service = "",
    int count = 15,
    double step = 60.0,
    Func<int, double>? ram = null,
    Func<int, int>? handles = null,
    Func<int, int>? children = null,
    Func<int, long>? ioRead = null,
    Func<int, long>? ioWrite = null)
{
    double baseTs = 1_700_000_000.0;
    var list = new List<ProcessSample>(count);
    for (int i = 0; i < count; i++)
    {
        long mem = (long)((ram?.Invoke(i) ?? 50.0) * MB);
        list.Add(new ProcessSample
        {
            Ts = baseTs + i * step,
            Pid = pid,
            CreateTime = createTime,
            Name = name,
            ServiceName = service,
            RssBytes = mem,
            PrivateBytes = mem,
            NumHandles = handles?.Invoke(i) ?? 200,
            NumChildren = children?.Invoke(i) ?? 0,
            IoReadBytes = ioRead?.Invoke(i) ?? 0,
            IoWriteBytes = ioWrite?.Invoke(i) ?? 0
        });
    }
    return list;
}

Run("LinearRegression_PerfectLine", () =>
{
    var (slope, r2) = LeakDetector.LinearRegression([0, 10, 20, 30], [5, 25, 45, 65]);
    Assert(Math.Abs(slope - 2.0) < 1e-6, $"Expected slope 2.0, got {slope}");
    Assert(Math.Abs(r2 - 1.0) < 1e-6, $"Expected R2 1.0, got {r2}");
});

Run("MonotonicIncreaseRatio", () =>
{
    Assert(Math.Abs(LeakDetector.MonotonicIncreaseRatio([1, 2, 3, 4]) - 1.0) < 1e-6, "strictly rising");
    Assert(Math.Abs(LeakDetector.MonotonicIncreaseRatio([5, 5, 5]) - 0.0) < 1e-6, "flat");
    Assert(Math.Abs(LeakDetector.MonotonicIncreaseRatio([1, 3, 2, 4]) - (2.0 / 3.0)) < 1e-6, "mixed");
});

Run("HealthyNoisyProcess_NoAnomalies", () =>
{
    var s = MakeSeries(
        ram: i => 120 + (i % 2 == 0 ? 2 : -2),
        handles: i => 300 + (i % 3),
        children: _ => 1);
    Assert(LeakDetector.DetectForSeries(s).Count == 0, "Expected 0 anomalies");
});

Run("RamLeak_DetectedCritical", () =>
{
    var s = MakeSeries(ram: i => 100 + i * 2.5);
    var res = LeakDetector.DetectForSeries(s);
    Assert(res.Count == 1 && res[0].Kind == AnomalyKind.RamLeak && res[0].Severity == Severity.Critical, "RAM leak");
});

Run("ServiceRamLeak_DetectedWarn", () =>
{
    var s = MakeSeries(name: "svchost.exe", service: "DiagTrack", count: 25, ram: i => 60 + i * 0.4);
    var res = LeakDetector.DetectForSeries(s);
    Assert(res.Count == 1 && res[0].Kind == AnomalyKind.ServiceRamLeak && res[0].Severity == Severity.Warn, "Service RAM leak");
});

Run("HandleLeak_DetectedCritical", () =>
{
    var s = MakeSeries(handles: i => 200 + i * 8);
    var res = LeakDetector.DetectForSeries(s);
    Assert(res.Count == 1 && res[0].Kind == AnomalyKind.HandleLeak && res[0].Severity == Severity.Critical, "Handle leak");
});

Run("ChildExplosion_DetectedCritical", () =>
{
    var s = MakeSeries(children: i => 1 + i);
    var res = LeakDetector.DetectForSeries(s);
    Assert(res.Count == 1 && res[0].Kind == AnomalyKind.ChildExplosion && res[0].Severity == Severity.Critical, "Child explosion");
});

Run("SustainedDiskIo_DetectedCritical", () =>
{
    double step = 60.0;
    var s = MakeSeries(step: step, ioRead: i => (long)(i * 10 * step * MB), ioWrite: i => (long)(i * 8 * step * MB));
    var res = LeakDetector.DetectForSeries(s);
    Assert(res.Count == 1 && res[0].Kind == AnomalyKind.SustainedDiskIo && res[0].Severity == Severity.Critical, "Sustained disk");
});

Run("SingleDiskSpike_Ignored", () =>
{
    var s = MakeSeries(ioRead: i => i >= 5 ? 500 * MB : 0);
    Assert(LeakDetector.DetectForSeries(s).Count == 0, "One-time spike should be ignored");
});

Run("StaticManyChildren_ServicesExe_Ignored", () =>
{
    var s = MakeSeries(name: "services.exe", children: i => 70 - (i >= 10 ? 2 : 0));
    Assert(LeakDetector.DetectForSeries(s).Count == 0, "Static high child count with no growth must not trigger");
});

Run("ShortWindow_CapsSeverityAtWarn", () =>
{
    // 10 samples x 15s = 135s (>= MinDuration 120s, < CriticalMinDuration 300s)
    var s = MakeSeries(count: 10, step: 15.0, ram: i => 80 + i * 2.5);
    var res = LeakDetector.DetectForSeries(s);
    Assert(res.Count == 1 && res[0].Kind == AnomalyKind.RamLeak && res[0].Severity == Severity.Warn,
        "Short observation window should cap severity at WARN");
});

Run("Localization_RuAndEn", () =>
{
    Assert(Localization.FormatDuration(125, "ru") == "2м 5с", "RU duration");
    Assert(Localization.FormatDuration(125, "en") == "2m 5s", "EN duration");
    Assert(Localization.FormatAnomalyTitle(AnomalyKind.RamLeak, "ru") == "Утечка RAM", "RU RAM title");
    Assert(Localization.FormatAnomalyTitle(AnomalyKind.RamLeak, "en") == "RAM Leak", "EN RAM title");
    Assert(Localization.FormatAnomalyTitle(AnomalyKind.ServiceRamLeak, "en") == "Service Memory Leak", "EN svc title");
    Assert(Localization.FormatAnomalyTitle(AnomalyKind.HandleLeak, "en") == "Handle Leak", "EN handle title");
    Assert(Localization.FormatAnomalyTitle(AnomalyKind.ChildExplosion, "en") == "Child Process Growth", "EN child title");
    Assert(Localization.FormatAnomalyTitle(AnomalyKind.SustainedDiskIo, "en") == "Sustained Disk I/O", "EN disk title");
});

Run("HistoryStore_PidRecyclingAndRoundTrip", () =>
{
    var tmp = Path.Combine(Path.GetTempPath(), $"rlh_test_{Guid.NewGuid():N}");
    Directory.CreateDirectory(tmp);
    try
    {
        var path = Path.Combine(tmp, "history.gz");
        var store = new HistoryStore(path);
        var s1 = MakeSeries(pid: 500, createTime: 100, name: "old.exe", ram: i => 80 + i * 2.0);
        var s2 = MakeSeries(pid: 500, createTime: 9999, name: "new.exe", ram: _ => 20.0);
        store.AddSnapshot(s1);
        store.AddSnapshot(s2);

        var reloaded = new HistoryStore(path);
        reloaded.LoadFromDisk();
        var grouped = reloaded.GetGrouped();
        Assert(grouped.Count == 2, $"Expected 2 distinct processes, got {grouped.Count}");
        var gzBytes = new FileInfo(path).Length;
        Console.WriteLine($"       Packed 30 samples into {gzBytes} bytes ({gzBytes / 30.0:F1} bytes/sample)");
        Assert(gzBytes < 1024, $"Expected compact GZip file < 1 KB, got {gzBytes} bytes");

        var anomalies = LeakDetector.DetectAll(grouped);
        Assert(anomalies.Count == 1 && anomalies[0].Name == "old.exe", "Only old.exe should leak");

        var htmlPath = Path.Combine(tmp, "report_en.html");
        var jsonPath = Path.Combine(tmp, "report_ru.json");
        var stats = reloaded.GetStats();
        ReportExporter.ExportHtml(htmlPath, anomalies, stats, "en");
        ReportExporter.ExportJson(jsonPath, anomalies, stats, "ru");

        var html = File.ReadAllText(htmlPath);
        Assert(html.Contains("lang=\"en\"") && html.Contains("<svg") && html.Contains("old.exe"), "HTML export");

        var json = JsonSerializer.Deserialize<JsonElement>(File.ReadAllText(jsonPath));
        Assert(json.GetProperty("lang").GetString() == "ru", "JSON lang");
        Assert(json.GetProperty("anomalies").GetArrayLength() == 1, "JSON anomaly count");
    }
    finally
    {
        Directory.Delete(tmp, recursive: true);
    }
});

Run("MonitorController_SnapshotDetailAndClear", () =>
{
    var tmp = Path.Combine(Path.GetTempPath(), $"rlh_ctrl_{Guid.NewGuid():N}");
    Directory.CreateDirectory(tmp);
    try
    {
        using var ctrl = new MonitorController(tmp);
        ctrl.CollectNowAsync().GetAwaiter().GetResult();
        var snap = ctrl.GetSnapshot();
        Assert(snap.TickCount == 1, "Tick count incremented");
        Assert(snap.Processes.Count > 0, "Real processes collected");

        var detail = ctrl.GetProcessDetail(snap.Processes[0].ProcessKey);
        Assert(detail.Found && detail.RamSeries.Count == 1, "Process detail loaded");

        ctrl.ClearHistory();
        var cleared = ctrl.GetSnapshot();
        Assert(cleared.TickCount == 0 && cleared.Stats.TotalRows == 0, "History cleared");
    }
    finally
    {
        Directory.Delete(tmp, recursive: true);
    }
});

Run("ProcessInspector_InspectCurrentProcess", () =>
{
    var pid = Environment.ProcessId;
    var diag = ProcessInspector.Inspect(pid, "dotnet.exe");
    Assert(diag.Alive, "Current process should be alive");
    Assert(!string.IsNullOrEmpty(diag.ExePath), $"Expected ExePath, got empty");
    Assert(diag.ThreadCount > 0, "Expected non-zero thread count");
    Assert(!ProcessInspector.IsProtectedProcess("notepad.exe"), "notepad is not protected");
    Assert(ProcessInspector.IsProtectedProcess("services.exe"), "services.exe is protected");
});

Run("DiagnosticsText_CauseForecastAdvice_RuAndEn", () =>
{
    var s = MakeSeries(handles: i => 200 + i * 20);
    var a = LeakDetector.DetectForSeries(s)[0];
    foreach (var lang in new[] { "ru", "en" })
    {
        Assert(!string.IsNullOrWhiteSpace(Localization.FormatAnomalyCause(a, lang)), "Cause missing");
        Assert(!string.IsNullOrWhiteSpace(Localization.FormatAnomalyForecast(a, lang)), "Forecast missing");
        Assert(!string.IsNullOrWhiteSpace(Localization.FormatAnomalyAdvice(a, lang)), "Advice missing");
    }
});

Run("HandleInspector_CurrentProcess", () =>
{
    var res = HandleInspector.Inspect(Environment.ProcessId, "ru", maxHandlesToInspect: 150, maxTimeMs: 1500);
    Assert(res.Ok, $"Expected HandleInspector ok, got: {res.ErrorMessage}");
    Assert(res.TotalHandles > 0, "Expected total handles > 0");
    Assert(res.TypeBreakdown.Count > 0, "Expected handle type breakdown");
    Console.WriteLine($"       Inspected {res.InspectedHandles}/{res.TotalHandles} handles ({res.TypeBreakdown.Count} types, {res.NamedItems.Count} named)");
});

Run("LiveCollector_Win32PInvoke", () =>
{
    var collector = new ProcessCollector();
    var samples = collector.Collect();
    Assert(samples.Count > 10, $"Expected >10 live processes, got {samples.Count}");
    Assert(samples.Any(s => s.PrivateBytes > 0), "Non-zero PrivateBytes");
    Assert(samples.Any(s => s.NumHandles > 0), "Non-zero NumHandles");
    Assert(samples.Any(s => !string.IsNullOrEmpty(s.ServiceName)), "At least one Windows service mapped");
    Assert(samples.Any(s => s.ParentPid > 0), "ParentPid populated");
    Console.WriteLine($"       Collected {samples.Count} live processes ({samples.Count(s => !string.IsNullOrEmpty(s.ServiceName))} services)");
});

Console.WriteLine($"\nAll {passed} tests passed.");
