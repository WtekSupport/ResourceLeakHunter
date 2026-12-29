using ResourceLeakHunter.Models;

namespace ResourceLeakHunter.Core;

public static class LeakDetector
{
    private const double Mb = 1024.0 * 1024.0;

    public static (double Slope, double RSquared) LinearRegression(IReadOnlyList<double> xs, IReadOnlyList<double> ys)
    {
        int n = xs.Count;
        if (n < 2 || ys.Count != n)
            return (0.0, 0.0);

        double x0 = xs[0];
        double sumX = 0, sumY = 0;
        for (int i = 0; i < n; i++)
        {
            sumX += xs[i] - x0;
            sumY += ys[i];
        }
        double meanX = sumX / n;
        double meanY = sumY / n;

        double ssXx = 0, ssXy = 0, ssTot = 0;
        for (int i = 0; i < n; i++)
        {
            double dx = (xs[i] - x0) - meanX;
            double dy = ys[i] - meanY;
            ssXx += dx * dx;
            ssXy += dx * dy;
            ssTot += dy * dy;
        }
        if (ssXx <= 1e-12 || ssTot <= 1e-12)
            return (0.0, 0.0);

        double slope = ssXy / ssXx;
        double intercept = meanY - slope * meanX;
        double ssRes = 0;
        for (int i = 0; i < n; i++)
        {
            double pred = intercept + slope * (xs[i] - x0);
            double err = ys[i] - pred;
            ssRes += err * err;
        }
        double r2 = Math.Clamp(1.0 - (ssRes / ssTot), 0.0, 1.0);
        return (slope, r2);
    }

    public static double MonotonicIncreaseRatio(IReadOnlyList<double> ys)
    {
        int inc = 0, dec = 0;
        for (int i = 1; i < ys.Count; i++)
        {
            double diff = ys[i] - ys[i - 1];
            if (diff > 1e-9) inc++;
            else if (diff < -1e-9) dec++;
        }
        int total = inc + dec;
        return total == 0 ? 0.0 : (double)inc / total;
    }

    public static (List<(double Ts, double MbPerSec)> Rates, double TotalMb) ComputeDiskRates(
        IReadOnlyList<ProcessSample> series)
    {
        var rates = new List<(double Ts, double MbPerSec)>(Math.Max(0, series.Count - 1));
        long totalBytes = 0;
        for (int i = 1; i < series.Count; i++)
        {
            var prev = series[i - 1];
            var curr = series[i];
            double dt = curr.Ts - prev.Ts;
            if (dt <= 0.05) continue;
            long dRead = curr.IoReadBytes - prev.IoReadBytes;
            long dWrite = curr.IoWriteBytes - prev.IoWriteBytes;
            if (dRead < 0 || dWrite < 0) continue;
            long delta = dRead + dWrite;
            totalBytes += delta;
            rates.Add((curr.Ts, (delta / dt) / Mb));
        }
        return (rates, totalBytes / Mb);
    }

    public static List<Anomaly> DetectForSeries(
        IReadOnlyList<ProcessSample> series,
        DetectionConfig? config = null)
    {
        var cfg = config ?? DetectionConfig.Balanced();
        var anomalies = new List<Anomaly>();
        if (series.Count < cfg.MinSamples)
            return anomalies;

        double duration = series[^1].Ts - series[0].Ts;
        if (duration < cfg.MinDurationSeconds)
            return anomalies;

        var first = series[0];
        var latest = series[^1];
        bool allowCritical = duration >= cfg.CriticalMinDurationSeconds;
        string serviceName = !string.IsNullOrEmpty(latest.ServiceName) ? latest.ServiceName : first.ServiceName;
        var xs = series.Select(s => s.Ts).ToList();

        // 1 & 2. Memory leak (service vs regular app)
        var ramMb = series.Select(s => s.PrivateBytes / Mb).ToList();
        var (ramSlopeS, ramR2) = LinearRegression(xs, ramMb);
        double ramSlopeH = ramSlopeS * 3600.0;
        double ramDelta = ramMb[^1] - ramMb[0];
        double ramMono = MonotonicIncreaseRatio(ramMb);

        bool isService = !string.IsNullOrEmpty(serviceName);
        double minDelta = isService ? cfg.ServiceRamMinDeltaMb : cfg.RamMinDeltaMb;
        double warnSlope = isService ? cfg.ServiceRamSlopeWarnMbH : cfg.RamSlopeWarnMbH;
        double critSlope = isService ? cfg.ServiceRamSlopeCritMbH : cfg.RamSlopeCritMbH;

        if (ramDelta >= minDelta && ramSlopeH >= warnSlope && ramR2 >= cfg.RamMinR2 && ramMono >= cfg.RamMinMonotonic)
        {
            anomalies.Add(new Anomaly
            {
                Kind = isService ? AnomalyKind.ServiceRamLeak : AnomalyKind.RamLeak,
                Severity = (allowCritical && ramSlopeH >= critSlope) ? Severity.Critical : Severity.Warn,
                Pid = latest.Pid,
                CreateTime = latest.CreateTime,
                Name = latest.Name,
                ServiceName = serviceName,
                StartValue = ramMb[0],
                CurrentValue = ramMb[^1],
                DeltaValue = ramDelta,
                SlopePerHour = ramSlopeH,
                RSquared = ramR2,
                MonotonicRatio = ramMono,
                DurationSeconds = duration,
                SampleCount = series.Count,
                Series = xs.Zip(ramMb, (t, v) => (t, v)).ToList()
            });
        }

        // 3. Handle leak
        var handles = series.Select(s => (double)s.NumHandles).ToList();
        if (handles.Max() > 0)
        {
            var (hSlopeS, hR2) = LinearRegression(xs, handles);
            double hSlopeH = hSlopeS * 3600.0;
            double hDelta = handles[^1] - handles[0];
            double hMono = MonotonicIncreaseRatio(handles);
            if (hDelta >= cfg.HandleMinDelta && hSlopeH >= cfg.HandleSlopeWarnH && hR2 >= cfg.HandleMinR2 && hMono >= cfg.HandleMinMonotonic)
            {
                anomalies.Add(new Anomaly
                {
                    Kind = AnomalyKind.HandleLeak,
                    Severity = (allowCritical && hSlopeH >= cfg.HandleSlopeCritH) ? Severity.Critical : Severity.Warn,
                    Pid = latest.Pid,
                    CreateTime = latest.CreateTime,
                    Name = latest.Name,
                    ServiceName = serviceName,
                    StartValue = handles[0],
                    CurrentValue = handles[^1],
                    DeltaValue = hDelta,
                    SlopePerHour = hSlopeH,
                    RSquared = hR2,
                    MonotonicRatio = hMono,
                    DurationSeconds = duration,
                    SampleCount = series.Count,
                    Series = xs.Zip(handles, (t, v) => (t, v)).ToList()
                });
            }
        }

        // 4. Child process growth / explosion
        var children = series.Select(s => (double)s.NumChildren).ToList();
        var (cSlopeS, cR2) = LinearRegression(xs, children);
        double cSlopeH = cSlopeS * 3600.0;
        double cDelta = children[^1] - children[0];
        double cMono = MonotonicIncreaseRatio(children);
        double cMax = children.Max();

        bool growingChildren = cDelta >= cfg.ChildMinDelta && cSlopeH >= cfg.ChildSlopeWarnH;
        bool excessiveChildren = children[^1] >= cfg.ChildCountWarn && cDelta >= 3 && cSlopeH >= 10.0;
        bool critChildren = allowCritical && growingChildren && (
            children[^1] >= cfg.ChildCountCrit ||
            (cMax >= cfg.ChildCountWarn && cR2 >= 0.7));

        if (growingChildren || excessiveChildren)
        {
            anomalies.Add(new Anomaly
            {
                Kind = AnomalyKind.ChildExplosion,
                Severity = critChildren ? Severity.Critical : Severity.Warn,
                Pid = latest.Pid,
                CreateTime = latest.CreateTime,
                Name = latest.Name,
                ServiceName = serviceName,
                StartValue = children[0],
                CurrentValue = children[^1],
                DeltaValue = cDelta,
                SlopePerHour = cSlopeH,
                RSquared = cR2,
                MonotonicRatio = cMono,
                DurationSeconds = duration,
                SampleCount = series.Count,
                Series = xs.Zip(children, (t, v) => (t, v)).ToList()
            });
        }

        // 5. Sustained background disk I/O
        var (diskRates, totalDiskMb) = ComputeDiskRates(series);
        if (diskRates.Count >= Math.Max(3, cfg.MinSamples - 1) && totalDiskMb >= cfg.DiskMinTotalMb)
        {
            var rateVals = diskRates.Select(r => r.MbPerSec).ToList();
            double avgRate = rateVals.Average();
            double busyFraction = (double)rateVals.Count(r => r >= cfg.DiskWarnMbS) / rateVals.Count;
            double critFraction = (double)rateVals.Count(r => r >= cfg.DiskCritMbS) / rateVals.Count;

            if (busyFraction >= cfg.DiskMinDutyCycle && avgRate >= cfg.DiskWarnMbS)
            {
                var (dSlopeS, dR2) = LinearRegression(diskRates.Select(r => r.Ts).ToList(), rateVals);
                anomalies.Add(new Anomaly
                {
                    Kind = AnomalyKind.SustainedDiskIo,
                    Severity = (allowCritical && (avgRate >= cfg.DiskCritMbS || critFraction >= 0.5)) ? Severity.Critical : Severity.Warn,
                    Pid = latest.Pid,
                    CreateTime = latest.CreateTime,
                    Name = latest.Name,
                    ServiceName = serviceName,
                    StartValue = rateVals[0],
                    CurrentValue = rateVals[^1],
                    DeltaValue = totalDiskMb,
                    SlopePerHour = dSlopeS * 3600.0,
                    RSquared = dR2,
                    MonotonicRatio = busyFraction,
                    DurationSeconds = duration,
                    SampleCount = diskRates.Count,
                    Series = diskRates
                });
            }
        }

        return anomalies;
    }

    public static List<Anomaly> DetectAll(
        Dictionary<string, List<ProcessSample>> grouped,
        DetectionConfig? config = null)
    {
        var cfg = config ?? DetectionConfig.Balanced();
        var results = new List<Anomaly>();
        foreach (var series in grouped.Values)
            results.AddRange(DetectForSeries(series, cfg));

        results.Sort((a, b) =>
        {
            int sev = b.Severity.CompareTo(a.Severity);
            if (sev != 0) return sev;
            double sa = a.Kind == AnomalyKind.SustainedDiskIo ? a.MonotonicRatio : a.RSquared;
            double sb = b.Kind == AnomalyKind.SustainedDiskIo ? b.MonotonicRatio : b.RSquared;
            int score = sb.CompareTo(sa);
            if (score != 0) return score;
            int slope = Math.Abs(b.SlopePerHour).CompareTo(Math.Abs(a.SlopePerHour));
            if (slope != 0) return slope;
            return Math.Abs(b.DeltaValue).CompareTo(Math.Abs(a.DeltaValue));
        });
        return results;
    }

    public static List<double> Downsample(IReadOnlyList<double> values, int maxPoints = 28)
    {
        if (values.Count <= maxPoints || maxPoints < 2)
            return values.ToList();
        var result = new List<double>(maxPoints);
        double step = (double)(values.Count - 1) / (maxPoints - 1);
        for (int i = 0; i < maxPoints; i++)
            result.Add(values[(int)Math.Round(i * step)]);
        return result;
    }

    public static ProcessSummary SummarizeProcess(IReadOnlyList<ProcessSample> series, int anomalyCount)
    {
        var first = series[0];
        var latest = series[^1];
        var xs = series.Select(s => s.Ts).ToList();
        var ramMb = series.Select(s => s.PrivateBytes / Mb).ToList();
        var (ramSlopeS, _) = LinearRegression(xs, ramMb);
        var (diskRates, _) = ComputeDiskRates(series);
        double avgDisk = diskRates.Count > 0 ? diskRates.Average(r => r.MbPerSec) : 0.0;

        return new ProcessSummary
        {
            Pid = latest.Pid,
            ParentPid = latest.ParentPid != 0 ? latest.ParentPid : first.ParentPid,
            CreateTime = latest.CreateTime,
            Name = latest.Name,
            ServiceName = !string.IsNullOrEmpty(latest.ServiceName) ? latest.ServiceName : first.ServiceName,
            SampleCount = series.Count,
            FirstTs = first.Ts,
            LastTs = latest.Ts,
            CurrentRamMb = Math.Round(ramMb[^1], 1),
            RamDeltaMb = Math.Round(ramMb[^1] - ramMb[0], 1),
            RamSlopeMbH = Math.Round(ramSlopeS * 3600.0, 1),
            CurrentHandles = latest.NumHandles,
            HandlesDelta = latest.NumHandles - first.NumHandles,
            CurrentChildren = latest.NumChildren,
            ChildrenDelta = latest.NumChildren - first.NumChildren,
            AvgDiskMbS = Math.Round(avgDisk, 2),
            RamPoints = Downsample(ramMb, 28),
            AnomalyCount = anomalyCount
        };
    }
}
