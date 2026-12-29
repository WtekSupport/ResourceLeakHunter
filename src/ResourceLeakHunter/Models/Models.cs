namespace ResourceLeakHunter.Models;

public enum AnomalyKind
{
    RamLeak,
    ServiceRamLeak,
    HandleLeak,
    ChildExplosion,
    SustainedDiskIo
}

public enum Severity
{
    Info,
    Warn,
    Critical
}

public sealed class ProcessSample
{
    public double Ts { get; set; }
    public int Pid { get; set; }
    public int ParentPid { get; set; }
    public long CreateTime { get; set; }
    public string Name { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public long RssBytes { get; set; }
    public long PrivateBytes { get; set; }
    public int NumHandles { get; set; }
    public int NumChildren { get; set; }
    public long IoReadBytes { get; set; }
    public long IoWriteBytes { get; set; }

    public string GetKey() => $"{Pid}:{CreateTime}";
}

public sealed class Anomaly
{
    public required AnomalyKind Kind { get; init; }
    public required Severity Severity { get; init; }
    public required int Pid { get; init; }
    public int ParentPid { get; init; }
    public required long CreateTime { get; init; }
    public required string Name { get; init; }
    public required string ServiceName { get; init; }
    public required double StartValue { get; init; }
    public required double CurrentValue { get; init; }
    public required double DeltaValue { get; init; }
    public required double SlopePerHour { get; init; }
    public required double RSquared { get; init; }
    public required double MonotonicRatio { get; init; }
    public required double DurationSeconds { get; init; }
    public required int SampleCount { get; init; }
    public required List<(double Ts, double Value)> Series { get; init; }
    public bool IsRunning { get; set; } = true;
    public double? ClosedAtTs { get; set; }

    public string ProcessKey => $"{Pid}:{CreateTime}";
    public bool IsService => !string.IsNullOrEmpty(ServiceName);
}

public sealed class DetectionConfig
{
    public int MinSamples { get; set; } = 8;
    public double MinDurationSeconds { get; set; } = 120.0;
    public double CriticalMinDurationSeconds { get; set; } = 300.0;

    // Memory leak (MB/hour)
    public double RamSlopeWarnMbH { get; set; } = 20.0;
    public double RamSlopeCritMbH { get; set; } = 100.0;
    public double RamMinDeltaMb { get; set; } = 10.0;
    public double RamMinR2 { get; set; } = 0.55;
    public double RamMinMonotonic { get; set; } = 0.60;

    // Service memory leak (more sensitive)
    public double ServiceRamSlopeWarnMbH { get; set; } = 10.0;
    public double ServiceRamSlopeCritMbH { get; set; } = 50.0;
    public double ServiceRamMinDeltaMb { get; set; } = 5.0;

    // Handle leak (handles/hour)
    public double HandleSlopeWarnH { get; set; } = 60.0;
    public double HandleSlopeCritH { get; set; } = 300.0;
    public int HandleMinDelta { get; set; } = 25;
    public double HandleMinR2 { get; set; } = 0.60;
    public double HandleMinMonotonic { get; set; } = 0.65;

    // Child process growth / explosion
    public int ChildCountWarn { get; set; } = 12;
    public int ChildCountCrit { get; set; } = 30;
    public int ChildMinDelta { get; set; } = 4;
    public double ChildSlopeWarnH { get; set; } = 20.0;

    // Sustained disk I/O (MB/s averaged per interval)
    public double DiskWarnMbS { get; set; } = 2.0;
    public double DiskCritMbS { get; set; } = 15.0;
    public double DiskMinDutyCycle { get; set; } = 0.65;
    public double DiskMinTotalMb { get; set; } = 20.0;

    public static DetectionConfig Balanced() => new();

    public static DetectionConfig Sensitive() => new()
    {
        MinSamples = 5,
        MinDurationSeconds = 45.0,
        CriticalMinDurationSeconds = 120.0,
        RamSlopeWarnMbH = 10.0,
        RamSlopeCritMbH = 50.0,
        RamMinDeltaMb = 5.0,
        RamMinR2 = 0.45,
        RamMinMonotonic = 0.55,
        ServiceRamSlopeWarnMbH = 5.0,
        ServiceRamSlopeCritMbH = 25.0,
        ServiceRamMinDeltaMb = 2.5,
        HandleSlopeWarnH = 30.0,
        HandleSlopeCritH = 150.0,
        HandleMinDelta = 12,
        HandleMinR2 = 0.50,
        HandleMinMonotonic = 0.55,
        ChildCountWarn = 8,
        ChildCountCrit = 20,
        ChildMinDelta = 2,
        ChildSlopeWarnH = 10.0,
        DiskWarnMbS = 1.0,
        DiskCritMbS = 8.0,
        DiskMinDutyCycle = 0.55,
        DiskMinTotalMb = 10.0
    };

    public static DetectionConfig Strict() => new()
    {
        MinSamples = 12,
        MinDurationSeconds = 240.0,
        CriticalMinDurationSeconds = 600.0,
        RamSlopeWarnMbH = 35.0,
        RamSlopeCritMbH = 150.0,
        RamMinDeltaMb = 20.0,
        RamMinR2 = 0.70,
        RamMinMonotonic = 0.70,
        ServiceRamSlopeWarnMbH = 20.0,
        ServiceRamSlopeCritMbH = 80.0,
        ServiceRamMinDeltaMb = 10.0,
        HandleSlopeWarnH = 100.0,
        HandleSlopeCritH = 450.0,
        HandleMinDelta = 40,
        HandleMinR2 = 0.72,
        HandleMinMonotonic = 0.72,
        ChildCountWarn = 18,
        ChildCountCrit = 40,
        ChildMinDelta = 6,
        ChildSlopeWarnH = 30.0,
        DiskWarnMbS = 4.0,
        DiskCritMbS = 25.0,
        DiskMinDutyCycle = 0.75,
        DiskMinTotalMb = 40.0
    };

    public static DetectionConfig FromPreset(string? preset) => (preset ?? "balanced").ToLowerInvariant() switch
    {
        "sensitive" => Sensitive(),
        "strict" => Strict(),
        _ => Balanced()
    };
}

public sealed class ProcessSummary
{
    public required int Pid { get; init; }
    public int ParentPid { get; init; }
    public required long CreateTime { get; init; }
    public required string Name { get; init; }
    public required string ServiceName { get; init; }
    public required int SampleCount { get; init; }
    public required double FirstTs { get; init; }
    public required double LastTs { get; init; }
    public required double CurrentRamMb { get; init; }
    public required double RamDeltaMb { get; init; }
    public required double RamSlopeMbH { get; init; }
    public required int CurrentHandles { get; init; }
    public required int HandlesDelta { get; init; }
    public required int CurrentChildren { get; init; }
    public required int ChildrenDelta { get; init; }
    public required double AvgDiskMbS { get; init; }
    public required List<double> RamPoints { get; init; }
    public required int AnomalyCount { get; init; }
    public bool IsRunning { get; set; } = true;
    public double? ClosedAtTs { get; set; }

    public string ProcessKey => $"{Pid}:{CreateTime}";
}

public sealed class HistoryStats
{
    public int TotalRows { get; init; }
    public int SnapshotCount { get; init; }
    public int ProcessCount { get; init; }
    public int ServiceCount { get; init; }
    public double FirstTs { get; init; }
    public double LastTs { get; init; }
    public double SizeKb { get; init; }
}

public sealed class AppSettings
{
    public string Lang { get; set; } = "ru";
    public int IntervalSeconds { get; set; } = 10;
    public int WindowHours { get; set; } = 24;
    public int RetainHours { get; set; } = 72;
    public string Sensitivity { get; set; } = "balanced";
    public List<string> IgnoredProcesses { get; set; } = [];

    public AppSettings Clone() => new()
    {
        Lang = Lang,
        IntervalSeconds = IntervalSeconds,
        WindowHours = WindowHours,
        RetainHours = RetainHours,
        Sensitivity = Sensitivity,
        IgnoredProcesses = [.. IgnoredProcesses]
    };
}

public sealed class ProcessDetail
{
    public required bool Found { get; init; }
    public int Pid { get; init; }
    public long CreateTime { get; init; }
    public string Name { get; init; } = string.Empty;
    public string ServiceName { get; init; } = string.Empty;
    public double DurationSeconds { get; init; }
    public int SampleCount { get; init; }
    public double TotalDiskMb { get; init; }
    public bool IsRunning { get; set; } = true;
    public double? ClosedAtTs { get; set; }
    public List<Anomaly> Anomalies { get; init; } = [];
    public List<double> RamSeries { get; init; } = [];
    public List<double> HandleSeries { get; init; } = [];
    public List<double> ChildSeries { get; init; } = [];
    public List<double> DiskSeries { get; init; } = [];
}
