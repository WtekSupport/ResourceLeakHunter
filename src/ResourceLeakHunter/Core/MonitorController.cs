using System.IO;
using System.Text.Json;
using ResourceLeakHunter.Models;

namespace ResourceLeakHunter.Core;

public sealed record MonitorSnapshot(
    bool Paused,
    int TickCount,
    double LastTickTs,
    HistoryStats Stats,
    List<Anomaly> Anomalies,
    List<ProcessSummary> Processes,
    AppSettings Settings
);

public sealed class MonitorController : IDisposable
{
    private readonly object _lock = new();
    private readonly string _settingsPath;
    private readonly ProcessCollector _collector = new();
    private readonly HistoryStore _store;
    private AppSettings _settings;
    private CancellationTokenSource? _cts;
    private Task? _loopTask;
    private readonly SemaphoreSlim _wake = new(0, 1);

    private bool _paused;
    private int _tickCount;
    private double _lastTickTs;
    private HashSet<string> _activeKeys = new();
    private readonly Dictionary<string, double> _closedAt = new();

    public event Action? StateUpdated;

    public MonitorController(string? dataDir = null)
    {
        var dir = dataDir ?? AppContext.BaseDirectory;
        _settingsPath = Path.Combine(dir, "settings.json");
        _settings = LoadSettings();
        _store = new HistoryStore(Path.Combine(dir, "history.gz"));
        _store.LoadFromDisk();
    }

    public AppSettings Settings
    {
        get { lock (_lock) return _settings.Clone(); }
    }

    public bool IsPaused
    {
        get { lock (_lock) return _paused; }
    }

    private AppSettings LoadSettings()
    {
        try
        {
            if (File.Exists(_settingsPath))
            {
                var loaded = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(_settingsPath));
                if (loaded is not null)
                {
                    loaded.Lang = Localization.NormalizeLang(loaded.Lang);
                    loaded.IntervalSeconds = Math.Clamp(loaded.IntervalSeconds, 2, 120);
                    loaded.WindowHours = Math.Clamp(loaded.WindowHours, 1, 720);
                    loaded.RetainHours = Math.Clamp(loaded.RetainHours, 1, 2160);
                    loaded.IgnoredProcesses ??= [];
                    return loaded;
                }
            }
        }
        catch { }
        return new AppSettings();
    }

    private void SaveSettingsUnsafe()
    {
        try
        {
            var dir = Path.GetDirectoryName(_settingsPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            File.WriteAllText(_settingsPath, JsonSerializer.Serialize(_settings, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { }
    }

    public void Start()
    {
        lock (_lock)
        {
            if (_cts is not null) return;
            _cts = new CancellationTokenSource();
            var token = _cts.Token;
            _loopTask = Task.Run(() => RunLoopAsync(token), token);
        }
    }

    private async Task RunLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            bool shouldCollect;
            int intervalSec;
            lock (_lock)
            {
                shouldCollect = !_paused;
                intervalSec = Math.Max(2, _settings.IntervalSeconds);
            }

            if (shouldCollect)
            {
                CollectOnce();
                StateUpdated?.Invoke();
            }

            try
            {
                await _wake.WaitAsync(TimeSpan.FromSeconds(intervalSec), token);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private void CollectOnce()
    {
        try
        {
            var samples = _collector.Collect();
            double nowTs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
            var currentKeys = new HashSet<string>(samples.Count);
            foreach (var s in samples)
                currentKeys.Add(s.GetKey());

            bool shouldPersist;
            bool shouldPrune;
            double retainHours;
            lock (_lock)
            {
                if (_activeKeys.Count > 0)
                {
                    foreach (var prevKey in _activeKeys)
                    {
                        if (!currentKeys.Contains(prevKey) && !_closedAt.ContainsKey(prevKey))
                            _closedAt[prevKey] = nowTs;
                    }
                }
                foreach (var ck in currentKeys)
                    _closedAt.Remove(ck);
                _activeKeys = currentKeys;

                _tickCount++;
                _lastTickTs = nowTs;
                // Write packed GZip snapshot every 6 ticks (or on first tick)
                shouldPersist = _tickCount == 1 || _tickCount % 6 == 0;
                shouldPrune = _tickCount % 60 == 0;
                retainHours = _settings.RetainHours;
            }
            _store.AddSnapshot(samples, persist: shouldPersist);
            if (shouldPrune)
                _store.PruneOlderThan(retainHours);
        }
        catch
        {
            // Keep background monitor resilient
        }
    }

    public Task CollectNowAsync()
    {
        return Task.Run(() =>
        {
            CollectOnce();
            StateUpdated?.Invoke();
        });
    }

    public void TogglePause()
    {
        lock (_lock)
        {
            _paused = !_paused;
            if (!_paused && _wake.CurrentCount == 0)
                _wake.Release();
        }
        StateUpdated?.Invoke();
    }

    public void UpdateSettings(AppSettings updated)
    {
        lock (_lock)
        {
            _settings.Lang = Localization.NormalizeLang(updated.Lang);
            _settings.IntervalSeconds = Math.Clamp(updated.IntervalSeconds, 2, 120);
            _settings.WindowHours = Math.Clamp(updated.WindowHours, 1, 720);
            _settings.RetainHours = Math.Clamp(updated.RetainHours, 1, 2160);
            _settings.Sensitivity = updated.Sensitivity;
            _settings.IgnoredProcesses = updated.IgnoredProcesses?
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList() ?? [];
            SaveSettingsUnsafe();
            if (_wake.CurrentCount == 0)
                _wake.Release();
        }
        StateUpdated?.Invoke();
    }

    public void SetLanguage(string lang)
    {
        lock (_lock)
        {
            _settings.Lang = Localization.NormalizeLang(lang);
            SaveSettingsUnsafe();
        }
        StateUpdated?.Invoke();
    }

    public bool IsIgnored(string processName)
    {
        lock (_lock)
        {
            return _settings.IgnoredProcesses.Any(n => string.Equals(n, processName, StringComparison.OrdinalIgnoreCase));
        }
    }

    public bool ToggleIgnoreProcess(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        bool nowIgnored;
        lock (_lock)
        {
            int idx = _settings.IgnoredProcesses.FindIndex(n => string.Equals(n, processName, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
            {
                _settings.IgnoredProcesses.RemoveAt(idx);
                nowIgnored = false;
            }
            else
            {
                _settings.IgnoredProcesses.Add(processName);
                nowIgnored = true;
            }
            SaveSettingsUnsafe();
        }
        StateUpdated?.Invoke();
        return nowIgnored;
    }

    public void ClearIgnoredProcesses()
    {
        lock (_lock)
        {
            _settings.IgnoredProcesses.Clear();
            SaveSettingsUnsafe();
        }
        StateUpdated?.Invoke();
    }

    public void ClearHistory()
    {
        lock (_lock)
        {
            _store.ClearAll();
            _activeKeys.Clear();
            _closedAt.Clear();
            _tickCount = 0;
            _lastTickTs = 0;
        }
        StateUpdated?.Invoke();
    }

    public MonitorSnapshot GetSnapshot(int maxProcesses = 400)
    {
        bool paused;
        int tickCount;
        double lastTickTs;
        AppSettings settings;
        DetectionConfig cfg;

        lock (_lock)
        {
            paused = _paused;
            tickCount = _tickCount;
            lastTickTs = _lastTickTs;
            settings = _settings.Clone();
            cfg = DetectionConfig.FromPreset(_settings.Sensitivity);
        }

        var grouped = _store.GetGrouped(settings.WindowHours);
        var ignoredSet = new HashSet<string>(settings.IgnoredProcesses, StringComparer.OrdinalIgnoreCase);
        var stats = _store.GetStats();
        HashSet<string> activeCopy;
        Dictionary<string, double> closedCopy;
        lock (_lock)
        {
            activeCopy = [.. _activeKeys];
            closedCopy = new Dictionary<string, double>(_closedAt);
        }

        bool IsKeyRunning(string key, double lastTs) =>
            activeCopy.Count > 0 ? activeCopy.Contains(key) : (stats.LastTs <= 0 || Math.Abs(stats.LastTs - lastTs) < 1.0);

        var anomalies = LeakDetector.DetectAll(grouped, cfg)
            .Where(a => !ignoredSet.Contains(a.Name))
            .ToList();
        foreach (var a in anomalies)
        {
            double lastTs = a.Series.Count > 0 ? a.Series[^1].Ts : 0;
            a.IsRunning = IsKeyRunning(a.ProcessKey, lastTs);
            if (!a.IsRunning)
                a.ClosedAtTs = closedCopy.TryGetValue(a.ProcessKey, out var ct) ? ct : lastTs;
        }

        var anomCounts = new Dictionary<string, int>();
        foreach (var a in anomalies)
        {
            anomCounts.TryGetValue(a.ProcessKey, out int c);
            anomCounts[a.ProcessKey] = c + 1;
        }

        var processes = new List<ProcessSummary>(grouped.Count);
        foreach (var (key, series) in grouped)
        {
            anomCounts.TryGetValue(key, out int count);
            var summary = LeakDetector.SummarizeProcess(series, count);
            summary.IsRunning = IsKeyRunning(key, summary.LastTs);
            if (!summary.IsRunning)
                summary.ClosedAtTs = closedCopy.TryGetValue(key, out var ct) ? ct : summary.LastTs;
            processes.Add(summary);
        }

        processes = processes
            .OrderByDescending(p => p.IsRunning ? 1 : 0)
            .ThenByDescending(p => p.AnomalyCount > 0 ? 1 : 0)
            .ThenByDescending(p => p.AnomalyCount)
            .ThenByDescending(p => p.CurrentRamMb)
            .Take(maxProcesses)
            .ToList();

        return new MonitorSnapshot(paused, tickCount, lastTickTs, stats, anomalies, processes, settings);
    }

    public ProcessDetail GetProcessDetail(string processKey)
    {
        double windowHours;
        DetectionConfig cfg;

        lock (_lock)
        {
            windowHours = _settings.WindowHours;
            cfg = DetectionConfig.FromPreset(_settings.Sensitivity);
        }

        var series = _store.GetProcessSeries(processKey, windowHours);
        if (series.Count == 0)
            return new ProcessDetail { Found = false };

        var first = series[0];
        var latest = series[^1];
        bool isRunning;
        double? closedAtTs = null;
        lock (_lock)
        {
            isRunning = _activeKeys.Count == 0 || _activeKeys.Contains(processKey);
            if (!isRunning)
                closedAtTs = _closedAt.TryGetValue(processKey, out var ct) ? ct : latest.Ts;
        }
        var anomalies = LeakDetector.DetectForSeries(series, cfg);
        var (diskRates, totalDiskMb) = LeakDetector.ComputeDiskRates(series);

        return new ProcessDetail
        {
            Found = true,
            Pid = latest.Pid,
            CreateTime = latest.CreateTime,
            Name = latest.Name,
            ServiceName = !string.IsNullOrEmpty(latest.ServiceName) ? latest.ServiceName : first.ServiceName,
            DurationSeconds = Math.Max(0, latest.Ts - first.Ts),
            SampleCount = series.Count,
            TotalDiskMb = Math.Round(totalDiskMb, 1),
            IsRunning = isRunning,
            ClosedAtTs = closedAtTs,
            Anomalies = anomalies,
            RamSeries = LeakDetector.Downsample(series.Select(s => s.PrivateBytes / (1024.0 * 1024.0)).ToList(), 60),
            HandleSeries = LeakDetector.Downsample(series.Select(s => (double)s.NumHandles).ToList(), 60),
            ChildSeries = LeakDetector.Downsample(series.Select(s => (double)s.NumChildren).ToList(), 60),
            DiskSeries = LeakDetector.Downsample(diskRates.Select(r => r.MbPerSec).ToList(), 60)
        };
    }

    public void FlushHistory() => _store.Flush();

    public void Dispose()
    {
        lock (_lock)
        {
            _cts?.Cancel();
            _cts?.Dispose();
            _cts = null;
        }
        try { _loopTask?.Wait(1500); } catch { }
        _store.Flush();
        _wake.Dispose();
    }
}
