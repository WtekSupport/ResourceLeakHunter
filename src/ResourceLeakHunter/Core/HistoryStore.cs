using System.IO;
using System.IO.Compression;
using System.Text.Json;
using ResourceLeakHunter.Models;

namespace ResourceLeakHunter.Core;

/// <summary>
/// Thread-safe compact history store backed by a GZip-compressed binary dictionary format.
/// Stores process metadata once per process and packs samples as tight integer records.
/// </summary>
public sealed class HistoryStore
{
    private const uint Magic = 0x31484C52; // "RLH1"
    private const byte FormatVersion = 2;
    private const long Kb = 1024L;

    private readonly object _lock = new();
    private readonly string? _filePath;
    private readonly int _maxSamplesPerProcess;
    private readonly Dictionary<string, List<ProcessSample>> _series = new();
    private readonly HashSet<double> _timestamps = new();
    private int _totalRows;
    private bool _dirty;

    private static readonly JsonSerializerOptions LegacyJsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public HistoryStore(string? filePath = null, int maxSamplesPerProcess = 600)
    {
        _filePath = filePath;
        _maxSamplesPerProcess = Math.Max(30, maxSamplesPerProcess);
    }

    public void LoadFromDisk()
    {
        if (string.IsNullOrEmpty(_filePath))
            return;

        lock (_lock)
        {
            _series.Clear();
            _timestamps.Clear();
            _totalRows = 0;

            if (File.Exists(_filePath))
            {
                if (TryLoadBinaryGzipUnsafe(_filePath))
                {
                    _dirty = false;
                    return;
                }
                // Fallback if caller pointed directly at legacy JSONL file
                LoadLegacyJsonlUnsafe(_filePath);
                _dirty = _totalRows > 0;
                return;
            }

            // One-time migration from legacy history.jsonl in the same folder
            var legacyPath = Path.Combine(Path.GetDirectoryName(_filePath) ?? string.Empty, "history.jsonl");
            if (File.Exists(legacyPath))
            {
                LoadLegacyJsonlUnsafe(legacyPath);
                if (_totalRows > 0)
                {
                    SaveToDiskUnsafe();
                    try { File.Delete(legacyPath); } catch { }
                }
            }
        }
    }

    private bool TryLoadBinaryGzipUnsafe(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var gz = new GZipStream(fs, CompressionMode.Decompress);
            using var br = new BinaryReader(gz);

            uint magic = br.ReadUInt32();
            byte version = br.ReadByte();
            if (magic != Magic || (version != 1 && version != FormatVersion))
                return false;

            int procCount = br.ReadInt32();
            for (int p = 0; p < procCount; p++)
            {
                int pid = br.ReadInt32();
                int parentPid = version >= 2 ? br.ReadInt32() : 0;
                long createTime = br.ReadInt64();
                string name = br.ReadString();
                string serviceName = br.ReadString();
                int sampleCount = br.ReadInt32();

                long prevTsMs = 0;
                for (int i = 0; i < sampleCount; i++)
                {
                    long tsMs = i == 0 ? br.ReadInt64() : prevTsMs + ReadVarInt64(br);
                    prevTsMs = tsMs;

                    long rssBytes = ReadVarUInt64AsLong(br) * Kb;
                    long privBytes = ReadVarUInt64AsLong(br) * Kb;
                    int handles = (int)ReadVarUInt64AsLong(br);
                    int children = (int)ReadVarUInt64AsLong(br);
                    long ioReadBytes = ReadVarUInt64AsLong(br) * Kb;
                    long ioWriteBytes = ReadVarUInt64AsLong(br) * Kb;

                    AddSampleUnsafe(new ProcessSample
                    {
                        Ts = tsMs / 1000.0,
                        Pid = pid,
                        ParentPid = parentPid,
                        CreateTime = createTime,
                        Name = name,
                        ServiceName = serviceName,
                        RssBytes = rssBytes,
                        PrivateBytes = privBytes,
                        NumHandles = handles,
                        NumChildren = children,
                        IoReadBytes = ioReadBytes,
                        IoWriteBytes = ioWriteBytes
                    });
                }
            }
            return true;
        }
        catch
        {
            _series.Clear();
            _timestamps.Clear();
            _totalRows = 0;
            return false;
        }
    }

    private void LoadLegacyJsonlUnsafe(string path)
    {
        foreach (var line in File.ReadLines(path))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            try
            {
                var s = JsonSerializer.Deserialize<ProcessSample>(line, LegacyJsonOpts);
                if (s is not null)
                    AddSampleUnsafe(s);
            }
            catch
            {
                // Skip corrupted line
            }
        }
    }

    private void AddSampleUnsafe(ProcessSample sample)
    {
        var key = sample.GetKey();
        if (!_series.TryGetValue(key, out var list))
        {
            list = [];
            _series[key] = list;
        }
        list.Add(sample);
        _timestamps.Add(sample.Ts);
        _totalRows++;

        if (list.Count > _maxSamplesPerProcess)
        {
            int removeCount = list.Count - _maxSamplesPerProcess;
            list.RemoveRange(0, removeCount);
            _totalRows -= removeCount;
        }
    }

    public void AddSnapshot(IReadOnlyList<ProcessSample> samples, bool persist = true)
    {
        if (samples.Count == 0) return;

        lock (_lock)
        {
            foreach (var s in samples)
                AddSampleUnsafe(s);

            _dirty = true;
            if (persist && !string.IsNullOrEmpty(_filePath))
                SaveToDiskUnsafe();
        }
    }

    public void Flush()
    {
        lock (_lock)
        {
            if (_dirty && !string.IsNullOrEmpty(_filePath))
                SaveToDiskUnsafe();
        }
    }

    private void SaveToDiskUnsafe()
    {
        if (string.IsNullOrEmpty(_filePath))
            return;

        try
        {
            var dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            var tmp = _filePath + ".tmp";
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var gz = new GZipStream(fs, CompressionLevel.Optimal))
            using (var bw = new BinaryWriter(gz))
            {
                bw.Write(Magic);
                bw.Write(FormatVersion);
                bw.Write(_series.Count);

                foreach (var list in _series.Values)
                {
                    if (list.Count == 0)
                    {
                        bw.Write(0);
                        bw.Write(0);
                        bw.Write(0L);
                        bw.Write(string.Empty);
                        bw.Write(string.Empty);
                        bw.Write(0);
                        continue;
                    }

                    var meta = list[^1];
                    bw.Write(meta.Pid);
                    bw.Write(meta.ParentPid);
                    bw.Write(meta.CreateTime);
                    bw.Write(meta.Name);
                    bw.Write(meta.ServiceName);
                    bw.Write(list.Count);

                    long prevTsMs = 0;
                    for (int i = 0; i < list.Count; i++)
                    {
                        var s = list[i];
                        long tsMs = (long)Math.Round(s.Ts * 1000.0);
                        if (i == 0)
                            bw.Write(tsMs);
                        else
                            WriteVarInt64(bw, tsMs - prevTsMs);
                        prevTsMs = tsMs;

                        WriteVarUInt64(bw, (ulong)Math.Max(0L, s.RssBytes / Kb));
                        WriteVarUInt64(bw, (ulong)Math.Max(0L, s.PrivateBytes / Kb));
                        WriteVarUInt64(bw, (ulong)Math.Max(0, s.NumHandles));
                        WriteVarUInt64(bw, (ulong)Math.Max(0, s.NumChildren));
                        WriteVarUInt64(bw, (ulong)Math.Max(0L, s.IoReadBytes / Kb));
                        WriteVarUInt64(bw, (ulong)Math.Max(0L, s.IoWriteBytes / Kb));
                    }
                }
            }

            File.Move(tmp, _filePath, overwrite: true);
            _dirty = false;
        }
        catch
        {
            // Keep in-memory history intact if disk write fails
        }
    }

    private static void WriteVarUInt64(BinaryWriter bw, ulong value)
    {
        while (value >= 0x80)
        {
            bw.Write((byte)((value & 0x7F) | 0x80));
            value >>= 7;
        }
        bw.Write((byte)value);
    }

    private static long ReadVarUInt64AsLong(BinaryReader br)
    {
        ulong result = 0;
        int shift = 0;
        while (true)
        {
            byte b = br.ReadByte();
            result |= (ulong)(b & 0x7F) << shift;
            if ((b & 0x80) == 0)
                return unchecked((long)result);
            shift += 7;
        }
    }

    private static void WriteVarInt64(BinaryWriter bw, long value)
    {
        // ZigZag encode signed delta
        ulong zz = (ulong)((value << 1) ^ (value >> 63));
        WriteVarUInt64(bw, zz);
    }

    private static long ReadVarInt64(BinaryReader br)
    {
        ulong zz = (ulong)ReadVarUInt64AsLong(br);
        return (long)(zz >> 1) ^ -(long)(zz & 1);
    }

    public int PruneOlderThan(double hours)
    {
        double cutoff = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0 - (hours * 3600.0);
        int removed = 0;

        lock (_lock)
        {
            var emptyKeys = new List<string>();
            _timestamps.Clear();
            _totalRows = 0;

            foreach (var (key, list) in _series)
            {
                int before = list.Count;
                list.RemoveAll(s => s.Ts < cutoff);
                removed += before - list.Count;

                if (list.Count == 0)
                    emptyKeys.Add(key);
                else
                {
                    foreach (var s in list)
                    {
                        _timestamps.Add(s.Ts);
                        _totalRows++;
                    }
                }
            }

            foreach (var k in emptyKeys)
                _series.Remove(k);

            if (removed > 0 && !string.IsNullOrEmpty(_filePath))
                SaveToDiskUnsafe();
        }

        return removed;
    }

    public int ClearAll()
    {
        lock (_lock)
        {
            int deleted = _totalRows;
            _series.Clear();
            _timestamps.Clear();
            _totalRows = 0;
            _dirty = false;
            if (!string.IsNullOrEmpty(_filePath) && File.Exists(_filePath))
            {
                try { File.Delete(_filePath); } catch { }
            }
            return deleted;
        }
    }

    public Dictionary<string, List<ProcessSample>> GetGrouped(double? windowHours = null)
    {
        double? cutoff = windowHours.HasValue
            ? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0 - (windowHours.Value * 3600.0)
            : null;

        lock (_lock)
        {
            var result = new Dictionary<string, List<ProcessSample>>(_series.Count);
            foreach (var (key, list) in _series)
            {
                if (cutoff.HasValue)
                {
                    var filtered = list.Where(s => s.Ts >= cutoff.Value).ToList();
                    if (filtered.Count > 0)
                        result[key] = filtered;
                }
                else if (list.Count > 0)
                {
                    result[key] = [.. list];
                }
            }
            return result;
        }
    }

    public List<ProcessSample> GetProcessSeries(string key, double? windowHours = null)
    {
        double? cutoff = windowHours.HasValue
            ? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0 - (windowHours.Value * 3600.0)
            : null;

        lock (_lock)
        {
            if (!_series.TryGetValue(key, out var list))
                return [];
            return cutoff.HasValue
                ? list.Where(s => s.Ts >= cutoff.Value).ToList()
                : [.. list];
        }
    }

    public HistoryStats GetStats()
    {
        lock (_lock)
        {
            double first = _timestamps.Count > 0 ? _timestamps.Min() : 0;
            double last = _timestamps.Count > 0 ? _timestamps.Max() : 0;
            long sizeBytes = (!string.IsNullOrEmpty(_filePath) && File.Exists(_filePath))
                ? new FileInfo(_filePath).Length
                : 0;
            int svcCount = _series.Values.Count(list => list.Count > 0 && !string.IsNullOrEmpty(list[^1].ServiceName));

            return new HistoryStats
            {
                TotalRows = _totalRows,
                SnapshotCount = _timestamps.Count,
                ProcessCount = _series.Count,
                ServiceCount = svcCount,
                FirstTs = first,
                LastTs = last,
                SizeKb = Math.Round(sizeBytes / 1024.0, 1)
            };
        }
    }
}
