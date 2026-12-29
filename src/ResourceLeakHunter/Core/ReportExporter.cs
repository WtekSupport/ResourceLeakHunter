using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using ResourceLeakHunter.Models;

namespace ResourceLeakHunter.Core;

public static class ReportExporter
{
    private static string ColorFor(AnomalyKind kind) => kind switch
    {
        AnomalyKind.RamLeak => "#f87171",
        AnomalyKind.ServiceRamLeak => "#fb7185",
        AnomalyKind.HandleLeak => "#f59e0b",
        AnomalyKind.ChildExplosion => "#a78bfa",
        AnomalyKind.SustainedDiskIo => "#38bdf8",
        _ => "#38bdf8"
    };

    private static string BuildSvgSparkline(IReadOnlyList<(double Ts, double Value)> series, string color, int w = 220, int h = 40)
    {
        if (series.Count < 2) return string.Empty;
        double xMin = series.Min(p => p.Ts);
        double xMax = series.Max(p => p.Ts);
        double yMin = series.Min(p => p.Value);
        double yMax = series.Max(p => p.Value);
        double xSpan = Math.Max(1e-9, xMax - xMin);
        double ySpan = Math.Max(1e-9, yMax - yMin);
        const int pad = 4;

        var inv = CultureInfo.InvariantCulture;
        var pts = new StringBuilder();
        foreach (var (x, y) in series)
        {
            double px = pad + ((x - xMin) / xSpan) * (w - pad * 2);
            double py = (h - pad) - ((y - yMin) / ySpan) * (h - pad * 2);
            if (pts.Length > 0) pts.Append(' ');
            pts.Append(string.Format(inv, "{0:F1},{1:F1}", px, py));
        }
        var poly = pts.ToString();
        var area = string.Format(inv, "{0},{1} {2} {3},{1}", pad, h - pad, poly, w - pad);
        return $"<svg width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\" xmlns=\"http://www.w3.org/2000/svg\">" +
               $"<polygon points=\"{area}\" fill=\"{color}\" fill-opacity=\"0.16\" />" +
               $"<polyline points=\"{poly}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" /></svg>";
    }

    public static void ExportHtml(string path, IReadOnlyList<Anomaly> anomalies, HistoryStats stats, string lang)
    {
        lang = Localization.NormalizeLang(lang);
        double span = stats.FirstTs > 0 ? Math.Max(0, stats.LastTs - stats.FirstTs) : 0;
        var rows = new StringBuilder();

        foreach (var a in anomalies)
        {
            var title = WebUtility.HtmlEncode(Localization.FormatAnomalyTitle(a.Kind, lang));
            var summary = WebUtility.HtmlEncode(Localization.FormatAnomalySummary(a, lang));
            var sevCls = a.Severity == Severity.Critical ? "crit" : "warn";
            var sevTxt = a.Severity.ToString().ToUpperInvariant();
            var svcHtml = a.IsService ? $"<div class=\"svc\">svc: {WebUtility.HtmlEncode(a.ServiceName)}</div>" : "";
            var svg = BuildSvgSparkline(a.Series, ColorFor(a.Kind));
            rows.Append(
                $"<tr>" +
                $"<td><span class=\"badge {sevCls}\">{sevTxt}</span></td>" +
                $"<td><strong>{title}</strong></td>" +
                $"<td>{WebUtility.HtmlEncode(a.Name)} <span class=\"pid\">({a.Pid})</span>{svcHtml}</td>" +
                $"<td>{svg}<div class=\"meta\">{Localization.FormatDuration(a.DurationSeconds, lang)} · {a.SampleCount} {Localization.T("points_word", lang)}</div></td>" +
                $"<td>{summary}</td>" +
                $"</tr>");
        }

        string body = anomalies.Count > 0
            ? $"<table><thead><tr><th>{Localization.T("th_sev", lang)}</th><th>{Localization.T("th_type", lang)}</th><th>{Localization.T("th_proc", lang)}</th><th>{Localization.T("th_trend", lang)}</th><th>{Localization.T("th_details", lang)}</th></tr></thead><tbody>{rows}</tbody></table>"
            : $"<div class=\"empty\">{WebUtility.HtmlEncode(Localization.T("empty_anom_title", lang))}</div>";

        string doc = $@"<!doctype html>
<html lang=""{lang}"">
<head>
<meta charset=""utf-8"" />
<meta name=""viewport"" content=""width=device-width, initial-scale=1"" />
<title>{WebUtility.HtmlEncode(Localization.T("report_title", lang))}</title>
<style>
  :root {{ --bg:#0f1419; --card:#161d24; --border:#25303b; --text:#e6edf3; --muted:#8b98a5; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:28px; background:var(--bg); color:var(--text); font-family:'Segoe UI',system-ui,sans-serif; }}
  h1 {{ margin:0 0 6px; font-size:24px; }}
  .sub {{ color:var(--muted); font-size:13px; margin-bottom:20px; }}
  .stats {{ display:flex; flex-wrap:wrap; gap:12px; margin-bottom:20px; }}
  .stat {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px 16px; min-width:140px; }}
  .stat .k {{ color:var(--muted); font-size:12px; }}
  .stat .v {{ font-size:20px; font-weight:700; margin-top:2px; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; }}
  th, td {{ padding:12px 14px; border-bottom:1px solid var(--border); text-align:left; vertical-align:middle; font-size:14px; }}
  th {{ background:#1c252e; font-size:12px; text-transform:uppercase; color:var(--muted); }}
  tr:last-child td {{ border-bottom:none; }}
  .badge {{ display:inline-block; padding:3px 8px; border-radius:999px; font-size:11px; font-weight:700; }}
  .badge.crit {{ background:rgba(248,113,113,.18); color:#f87171; border:1px solid rgba(248,113,113,.5); }}
  .badge.warn {{ background:rgba(245,158,11,.18); color:#f59e0b; border:1px solid rgba(245,158,11,.5); }}
  .pid, .svc, .meta {{ color:var(--muted); font-size:12px; }}
  .empty {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:28px; text-align:center; color:#34d399; }}
</style>
</head>
<body>
  <h1>{WebUtility.HtmlEncode(Localization.T("report_title", lang))}</h1>
  <div class=""sub"">{Localization.T("report_generated", lang)}: {DateTime.Now:yyyy-MM-dd HH:mm:ss}</div>
  <div class=""stats"">
    <div class=""stat""><div class=""k"">{Localization.T("snapshots_word", lang)}</div><div class=""v"">{stats.SnapshotCount}</div></div>
    <div class=""stat""><div class=""k"">{Localization.T("kpi_proc", lang)}</div><div class=""v"">{stats.ProcessCount}</div></div>
    <div class=""stat""><div class=""k"">{Localization.T("kpi_hist", lang)}</div><div class=""v"">{Localization.FormatDuration(span, lang)}</div></div>
    <div class=""stat""><div class=""k"">{Localization.T("kpi_anom", lang)}</div><div class=""v"">{anomalies.Count}</div></div>
    <div class=""stat""><div class=""k"">{Localization.T("kpi_db", lang)}</div><div class=""v"">{stats.SizeKb:F1} {Localization.T("kb", lang)}</div></div>
  </div>
  {body}
</body>
</html>";

        File.WriteAllText(path, doc, Encoding.UTF8);
    }

    public static void ExportJson(string path, IReadOnlyList<Anomaly> anomalies, HistoryStats stats, string lang)
    {
        lang = Localization.NormalizeLang(lang);
        var payload = new
        {
            generatedAt = DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss"),
            lang,
            stats,
            anomalies = anomalies.Select(a => new
            {
                kind = a.Kind.ToString(),
                severity = a.Severity.ToString().ToUpperInvariant(),
                a.Pid,
                a.CreateTime,
                a.Name,
                a.ServiceName,
                title = Localization.FormatAnomalyTitle(a.Kind, lang),
                summary = Localization.FormatAnomalySummary(a, lang),
                a.StartValue,
                a.CurrentValue,
                a.DeltaValue,
                a.SlopePerHour,
                a.RSquared,
                a.MonotonicRatio,
                a.DurationSeconds,
                a.SampleCount
            }).ToList()
        };

        var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        });
        File.WriteAllText(path, json, Encoding.UTF8);
    }
}
