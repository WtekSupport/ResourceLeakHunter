using System.Runtime;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using ResourceLeakHunter.Core;
using ResourceLeakHunter.Models;
using ResourceLeakHunter.UI;
using Localization = ResourceLeakHunter.Core.Localization;

namespace ResourceLeakHunter;

public sealed class AnomalyRow
{
    public required string ProcessKey { get; init; }
    public required AnomalyKind Kind { get; init; }
    public required string SeverityText { get; init; }
    public required string Title { get; init; }
    public required string ProcessLabel { get; init; }
    public required string ServiceLabel { get; init; }
    public required Visibility ServiceVisibility { get; init; }
    public required string Summary { get; init; }
    public required string MetaText { get; init; }
    public required IReadOnlyList<double> SparkPoints { get; init; }
    public required Brush TrendBrush { get; init; }
    public required Brush SevBg { get; init; }
    public required Brush SevBorder { get; init; }
    public required Brush SevFg { get; init; }
}

public sealed class ProcessRow
{
    public required string ProcessKey { get; init; }
    public required string Name { get; init; }
    public required int Pid { get; init; }
    public required string ServiceName { get; init; }
    public required string ServiceDisplay { get; init; }
    public required double CurrentRamMb { get; init; }
    public required string RamDeltaDisplay { get; init; }
    public required int CurrentHandles { get; init; }
    public required string HandlesDeltaDisplay { get; init; }
    public required int CurrentChildren { get; init; }
    public required double AvgDiskMbS { get; init; }
    public required IReadOnlyList<double> RamPoints { get; init; }
    public required Brush TrendBrush { get; init; }
    public required string AlertText { get; init; }
    public required Brush AlertBg { get; init; }
    public required Brush AlertFg { get; init; }
    public required Thickness IndentMargin { get; init; }
    public required string ToggleGlyph { get; init; }
    public required Visibility ToggleVisibility { get; init; }
    public required Visibility LeafSpacerVisibility { get; init; }
    public required string BranchPrefix { get; init; }
    public required FontWeight NameWeight { get; init; }
}

public partial class MainWindow : Window
{
    private readonly MonitorController _controller;
    private readonly TrayIconService _tray;
    private MonitorSnapshot? _lastSnapshot;
    private string _activeTab = "anomalies";
    private string _anomFilter = "all";
    private string? _selectedKey;
    private ProcessDetail? _selectedDetail;
    private ProcessDiagnostics? _selectedDiag;
    private string? _lastInspectedHandlesKey;
    private bool _inTray;
    private bool _isExiting;
    private bool _trayHintShown;
    private readonly HashSet<string> _collapsedParents = new();

    private static readonly SolidColorBrush BrushCrit = FreezeBrush(Color.FromRgb(0xF8, 0x71, 0x71));
    private static readonly SolidColorBrush BrushServiceRam = FreezeBrush(Color.FromRgb(0xFB, 0x71, 0x85));
    private static readonly SolidColorBrush BrushCritBg = FreezeBrush(Color.FromArgb(0x28, 0xF8, 0x71, 0x71));
    private static readonly SolidColorBrush BrushCritBorder = FreezeBrush(Color.FromArgb(0x70, 0xF8, 0x71, 0x71));
    private static readonly SolidColorBrush BrushWarn = FreezeBrush(Color.FromRgb(0xF5, 0x9E, 0x0B));
    private static readonly SolidColorBrush BrushWarnBg = FreezeBrush(Color.FromArgb(0x28, 0xF5, 0x9E, 0x0B));
    private static readonly SolidColorBrush BrushWarnBorder = FreezeBrush(Color.FromArgb(0x70, 0xF5, 0x9E, 0x0B));
    private static readonly SolidColorBrush BrushGreen = FreezeBrush(Color.FromRgb(0x34, 0xD3, 0x99));
    private static readonly SolidColorBrush BrushGreenBg = FreezeBrush(Color.FromArgb(0x24, 0x34, 0xD3, 0x99));
    private static readonly SolidColorBrush BrushGreenBorder = FreezeBrush(Color.FromArgb(0x55, 0x34, 0xD3, 0x99));
    private static readonly SolidColorBrush BrushAccent = FreezeBrush(Color.FromRgb(0x38, 0xBD, 0xF8));
    private static readonly SolidColorBrush BrushAccentBg = FreezeBrush(Color.FromArgb(0x26, 0x38, 0xBD, 0xF8));
    private static readonly SolidColorBrush BrushPurple = FreezeBrush(Color.FromRgb(0xA7, 0x8B, 0xFA));
    private static readonly SolidColorBrush BrushMuted = FreezeBrush(Color.FromRgb(0x8B, 0x98, 0xA5));
    private static readonly SolidColorBrush BrushBorder = FreezeBrush(Color.FromRgb(0x25, 0x30, 0x3B));
    private static readonly SolidColorBrush BrushText = FreezeBrush(Color.FromRgb(0xE6, 0xED, 0xF3));
    private static readonly SolidColorBrush BrushCardBg = FreezeBrush(Color.FromRgb(0x14, 0x1B, 0x22));

    private static SolidColorBrush FreezeBrush(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }

    public MainWindow()
    {
        InitializeComponent();
        _controller = new MonitorController();
        _tray = new TrayIconService(
            onOpen: () => Dispatcher.InvokeAsync(RestoreFromTray),
            onTogglePause: () => Dispatcher.InvokeAsync(() => _controller.TogglePause()),
            onExit: () => Dispatcher.InvokeAsync(ExitApplication));
        _tray.UpdateState(_controller.Settings.Lang, _controller.IsPaused);

        _controller.StateUpdated += OnStateUpdated;
        StateChanged += (_, _) =>
        {
            if (WindowState == WindowState.Minimized && !_isExiting)
                HideToTray();
        };
        Closing += (_, e) =>
        {
            if (!_isExiting)
            {
                e.Cancel = true;
                HideToTray();
            }
        };
        Loaded += (_, _) =>
        {
            RefreshView();
            _controller.Start();
        };
        Closed += (_, _) =>
        {
            _controller.StateUpdated -= OnStateUpdated;
            _tray.Dispose();
            _controller.Dispose();
        };
    }

    private void OnStateUpdated()
    {
        Dispatcher.InvokeAsync(() =>
        {
            if (_inTray)
            {
                _tray.UpdateState(_controller.Settings.Lang, _controller.IsPaused);
                return;
            }
            RefreshView();
        });
    }

    private void HideToTray()
    {
        if (_inTray) return;
        _inTray = true;
        ShowInTaskbar = false;
        Hide();

        // Release UI visual/data buffers and compact managed + working-set memory
        GridAnomalies.ItemsSource = null;
        GridProcesses.ItemsSource = null;
        DetailAnomaliesHost.Children.Clear();
        ChartRam.Values = null;
        ChartHandles.Values = null;
        ChartChildren.Values = null;
        ChartDisk.Values = null;
        _lastSnapshot = null;

        _tray.UpdateState(Lang, _controller.IsPaused);
        if (!_trayHintShown)
        {
            _trayHintShown = true;
            _tray.ShowBalloon(Lang);
        }

        Task.Run(() =>
        {
            _controller.FlushHistory();
            GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
            GC.WaitForPendingFinalizers();
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
            Win32Native.TrimWorkingSet();
        });
    }

    private void RestoreFromTray()
    {
        _inTray = false;
        ShowInTaskbar = true;
        Show();
        WindowState = WindowState.Normal;
        Activate();
        RefreshView();
    }

    private void ExitApplication()
    {
        _isExiting = true;
        Close();
    }

    private string Lang => _controller.Settings.Lang;

    private static Brush ColorForKind(AnomalyKind kind) => kind switch
    {
        AnomalyKind.RamLeak => BrushCrit,
        AnomalyKind.ServiceRamLeak => BrushServiceRam,
        AnomalyKind.HandleLeak => BrushWarn,
        AnomalyKind.ChildExplosion => BrushPurple,
        _ => BrushAccent
    };

    private void RefreshView()
    {
        _lastSnapshot = _controller.GetSnapshot();
        var snap = _lastSnapshot;
        var lang = Localization.NormalizeLang(snap.Settings.Lang);

        // Top bar language pills
        BtnLangEn.Background = lang == "en" ? BrushAccentBg : Brushes.Transparent;
        BtnLangEn.Foreground = lang == "en" ? BrushAccent : BrushMuted;
        BtnLangRu.Background = lang == "ru" ? BrushAccentBg : Brushes.Transparent;
        BtnLangRu.Foreground = lang == "ru" ? BrushAccent : BrushMuted;

        TxtBrandSub.Text = Localization.T("brand_sub", lang);
        BtnPause.Content = Localization.T(snap.Paused ? "resume" : "pause", lang);
        BtnPause.IsEnabled = true;
        BtnScan.Content = Localization.T("scan_now", lang);
        BtnScan.IsEnabled = true;
        BtnSettings.Content = Localization.T("settings", lang);

        // Status pill
        if (snap.Paused)
        {
            StatusPill.Background = BrushWarnBg;
            StatusPill.BorderBrush = BrushWarnBorder;
            TxtStatus.Foreground = BrushWarn;
            TxtStatus.Text = Localization.T("status_paused", lang);
        }
        else
        {
            StatusPill.Background = BrushGreenBg;
            StatusPill.BorderBrush = BrushGreenBorder;
            TxtStatus.Foreground = BrushGreen;
            TxtStatus.Text = Localization.T("status_live", lang);
        }

        // KPIs
        int critCount = snap.Anomalies.Count(a => a.Severity == Severity.Critical);
        int warnCount = snap.Anomalies.Count - critCount;
        LblKpiAnom.Text = Localization.T("kpi_anom", lang);
        ValKpiAnom.Text = snap.Anomalies.Count.ToString();
        SubKpiAnom.Text = $"{critCount} {Localization.T("crit", lang)} · {warnCount} {Localization.T("warn", lang)}";

        LblKpiProc.Text = Localization.T("kpi_proc", lang);
        ValKpiProc.Text = snap.Stats.ProcessCount.ToString();
        SubKpiProc.Text = $"{snap.Stats.ServiceCount} {Localization.T("services_word", lang)}";

        double span = snap.Stats.FirstTs > 0 ? Math.Max(0, snap.Stats.LastTs - snap.Stats.FirstTs) : 0;
        LblKpiHist.Text = Localization.T("kpi_hist", lang);
        ValKpiHist.Text = Localization.FormatDuration(span, lang);
        SubKpiHist.Text = $"{snap.Stats.SnapshotCount} {Localization.T("snapshots_word", lang)}";

        LblKpiDb.Text = Localization.T("kpi_db", lang);
        ValKpiDb.Text = $"{snap.Stats.SizeKb:F1} {Localization.T("kb", lang)}";
        SubKpiDb.Text = Localization.T("disk_store", lang);

        // Tabs & headers
        TabBtnAnomalies.Content = $"{Localization.T("tab_anomalies", lang)} ({snap.Anomalies.Count})";
        TabBtnProcesses.Content = $"{Localization.T("tab_processes", lang)} ({snap.Processes.Count})";
        TabBtnAnomalies.Style = (Style)FindResource(_activeTab == "anomalies" ? "PrimaryButton" : "DarkButton");
        TabBtnProcesses.Style = (Style)FindResource(_activeTab == "processes" ? "PrimaryButton" : "DarkButton");

        AnomFiltersPanel.Visibility = _activeTab == "anomalies" ? Visibility.Visible : Visibility.Collapsed;
        ChkActiveOnly.Visibility = _activeTab == "processes" ? Visibility.Visible : Visibility.Collapsed;
        ChkActiveOnly.Content = Localization.T("active_only", lang);
        ChkServicesOnly.Visibility = _activeTab == "processes" ? Visibility.Visible : Visibility.Collapsed;
        ChkServicesOnly.Content = Localization.T("services_only", lang);

        ChipAll.Content = Localization.T("filter_all", lang);
        ChipRam.Content = Localization.T("filter_ram", lang);
        ChipSvc.Content = Localization.T("filter_svc", lang);
        ChipHandles.Content = Localization.T("filter_handles", lang);
        ChipChildren.Content = Localization.T("filter_children", lang);
        ChipDisk.Content = Localization.T("filter_disk", lang);
        UpdateChipHighlight();

        TxtSearch.ToolTip = Localization.T("search_hint", lang);

        // Column headers
        ColAnomSev.Header = Localization.T("th_sev", lang);
        ColAnomType.Header = Localization.T("th_type", lang);
        ColAnomProc.Header = Localization.T("th_proc", lang);
        ColAnomTrend.Header = Localization.T("th_trend", lang);
        ColAnomDetails.Header = Localization.T("th_details", lang);

        ColProcName.Header = Localization.T("th_proc", lang);
        ColProcPid.Header = Localization.T("th_pid", lang);
        ColProcSvc.Header = Localization.T("th_service", lang);
        ColProcRam.Header = Localization.T("th_ram", lang);
        ColProcRamD.Header = Localization.T("th_ram_delta", lang);
        ColProcH.Header = Localization.T("th_handles", lang);
        ColProcHD.Header = Localization.T("th_handles_delta", lang);
        ColProcC.Header = Localization.T("th_children", lang);
        ColProcDisk.Header = Localization.T("th_disk", lang);
        ColProcTrend.Header = Localization.T("th_trend", lang);
        ColProcAlerts.Header = Localization.T("th_alerts", lang);

        // Empty state
        TxtEmptyTitle.Text = Localization.T("empty_anom_title", lang);
        TxtEmptyDesc.Text = Localization.T("empty_anom_desc", lang);

        // Detail static labels
        BtnCloseDetail.Content = Localization.T("close", lang);
        LblActions.Text = Localization.T("lbl_actions", lang).ToUpperInvariant();
        LblActiveAnom.Text = Localization.T("active_anom", lang).ToUpperInvariant();
        LblHandlesSection.Text = Localization.T("lbl_handles_section", lang).ToUpperInvariant();
        BtnInspectHandles.Content = Localization.T("btn_inspect_handles", lang);
        BtnActFolder.Content = Localization.T("act_open_folder", lang);
        BtnActRestartSvc.Content = Localization.T("act_restart_svc", lang);
        BtnActKill.Content = Localization.T("act_kill", lang);
        BtnActKillTree.Content = Localization.T("act_kill_tree", lang);
        BtnActCopy.Content = Localization.T("act_copy", lang);
        LblChartRam.Text = Localization.T("chart_ram", lang);
        LblChartHandles.Text = Localization.T("chart_handles", lang);
        LblChartChildren.Text = Localization.T("chart_children", lang);
        LblChartDisk.Text = Localization.T("chart_disk", lang);

        // Bind only the active table to cut WPF visual tree & GC churn in half
        if (_activeTab == "anomalies")
            BindAnomalies(snap, lang);
        else
            BindProcesses(snap);

        // Footer
        if (snap.LastTickTs > 0)
        {
            var dt = DateTimeOffset.FromUnixTimeMilliseconds((long)(snap.LastTickTs * 1000)).LocalDateTime;
            TxtFooterLeft.Text = $"{Localization.T("last_tick", lang)} {dt:HH:mm:ss} · {snap.TickCount} {Localization.T("ticks", lang)}";
        }
        else
        {
            TxtFooterLeft.Text = Localization.T("waiting", lang);
        }

        if (_selectedKey is not null)
            RenderDetail(_selectedKey);

        _tray.UpdateState(lang, snap.Paused);
    }

    private void UpdateChipHighlight()
    {
        foreach (var btn in new[] { ChipAll, ChipRam, ChipSvc, ChipHandles, ChipChildren, ChipDisk })
        {
            bool active = string.Equals(btn.Tag?.ToString(), _anomFilter, StringComparison.OrdinalIgnoreCase);
            btn.Background = active ? BrushAccentBg : Brushes.Transparent;
            btn.BorderBrush = active ? BrushAccent : BrushBorder;
            btn.Foreground = active ? BrushAccent : BrushMuted;
        }
    }

    private void BindAnomalies(MonitorSnapshot snap, string lang)
    {
        string q = (TxtSearch.Text ?? string.Empty).Trim().ToLowerInvariant();
        var filtered = snap.Anomalies.Where(a =>
        {
            if (_anomFilter != "all" && !a.Kind.ToString().Equals(_anomFilter, StringComparison.OrdinalIgnoreCase))
                return false;
            if (!string.IsNullOrEmpty(q))
            {
                var title = Localization.FormatAnomalyTitle(a.Kind, lang).ToLowerInvariant();
                if (!a.Name.ToLowerInvariant().Contains(q) &&
                    !a.ServiceName.ToLowerInvariant().Contains(q) &&
                    !a.Pid.ToString().Contains(q) &&
                    !title.Contains(q))
                    return false;
            }
            return true;
        }).ToList();

        var rows = filtered.Select(a =>
        {
            bool isCrit = a.Severity == Severity.Critical;
            string procLabel = a.IsRunning
                ? $"{a.Name} ({a.Pid})"
                : $"{a.Name} ({a.Pid}) · {Localization.T("closed_badge", lang)}";
            string subLabel = a.IsService ? $"svc: {a.ServiceName}" : string.Empty;
            if (!a.IsRunning && a.ClosedAtTs.HasValue)
            {
                var closedDt = DateTimeOffset.FromUnixTimeMilliseconds((long)(a.ClosedAtTs.Value * 1000)).LocalDateTime;
                var closedText = $"{Localization.T("closed_at", lang)} {closedDt:HH:mm:ss}";
                subLabel = string.IsNullOrEmpty(subLabel) ? closedText : $"{subLabel} · {closedText}";
            }
            return new AnomalyRow
            {
                ProcessKey = a.ProcessKey,
                Kind = a.Kind,
                SeverityText = a.Severity.ToString().ToUpperInvariant(),
                Title = Localization.FormatAnomalyTitle(a.Kind, lang),
                ProcessLabel = procLabel,
                ServiceLabel = subLabel,
                ServiceVisibility = string.IsNullOrEmpty(subLabel) ? Visibility.Collapsed : Visibility.Visible,
                Summary = Localization.FormatAnomalySummary(a, lang),
                MetaText = $"{Localization.FormatDuration(a.DurationSeconds, lang)} · {a.SampleCount} {Localization.T("points_word", lang)}",
                SparkPoints = LeakDetector.Downsample(a.Series.Select(p => p.Value).ToList(), 28),
                TrendBrush = a.IsRunning ? ColorForKind(a.Kind) : BrushMuted,
                SevBg = isCrit ? BrushCritBg : BrushWarnBg,
                SevBorder = isCrit ? BrushCritBorder : BrushWarnBorder,
                SevFg = isCrit ? BrushCrit : BrushWarn
            };
        }).ToList();

        GridAnomalies.ItemsSource = rows;
        EmptyAnomalies.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        GridAnomalies.Visibility = rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void BindProcesses(MonitorSnapshot snap)
    {
        var lang = Lang;
        string q = (TxtSearch.Text ?? string.Empty).Trim().ToLowerInvariant();
        bool svcOnly = ChkServicesOnly.IsChecked == true;
        bool activeOnly = ChkActiveOnly.IsChecked == true;

        var baseList = snap.Processes
            .Where(p => !activeOnly || p.IsRunning)
            .ToList();

        // Map PID -> best candidate ProcessSummary (most recent/matching creation order)
        var byPid = new Dictionary<int, List<ProcessSummary>>();
        foreach (var p in baseList)
        {
            if (!byPid.TryGetValue(p.Pid, out var bucket))
            {
                bucket = [];
                byPid[p.Pid] = bucket;
            }
            bucket.Add(p);
        }

        // Resolve parent-child relationships safely (guard against PID reuse cycles)
        var childrenMap = new Dictionary<string, List<ProcessSummary>>();
        var hasParent = new HashSet<string>();
        foreach (var child in baseList)
        {
            if (child.ParentPid <= 0 || child.ParentPid == child.Pid) continue;
            if (!byPid.TryGetValue(child.ParentPid, out var candidates)) continue;
            var parent = candidates.FirstOrDefault(c => c.ProcessKey != child.ProcessKey && c.CreateTime <= child.CreateTime)
                ?? candidates.FirstOrDefault(c => c.ProcessKey != child.ProcessKey && c.FirstTs <= child.FirstTs);
            if (parent is null) continue;

            if (!childrenMap.TryGetValue(parent.ProcessKey, out var kids))
            {
                kids = [];
                childrenMap[parent.ProcessKey] = kids;
            }
            kids.Add(child);
            hasParent.Add(child.ProcessKey);
        }

        // When filtering by search or services-only, include ancestors of matched nodes
        bool isFiltering = !string.IsNullOrEmpty(q) || svcOnly;
        var visibleKeys = new HashSet<string>();
        if (isFiltering)
        {
            var matched = new HashSet<string>();
            var parentLookup = new Dictionary<string, string>();
            foreach (var (pk, kids) in childrenMap)
                foreach (var k in kids)
                    parentLookup[k.ProcessKey] = pk;

            foreach (var p in baseList)
            {
                bool ok = true;
                if (svcOnly && string.IsNullOrEmpty(p.ServiceName)) ok = false;
                if (ok && !string.IsNullOrEmpty(q) &&
                    !p.Name.ToLowerInvariant().Contains(q) &&
                    !p.ServiceName.ToLowerInvariant().Contains(q) &&
                    !p.Pid.ToString().Contains(q))
                    ok = false;

                if (ok)
                {
                    matched.Add(p.ProcessKey);
                    string cur = p.ProcessKey;
                    var guard = new HashSet<string>();
                    while (parentLookup.TryGetValue(cur, out var par) && guard.Add(par))
                        matched.Add(cur = par);
                }
            }
            visibleKeys = matched;
        }

        int CompareNodes(ProcessSummary a, ProcessSummary b)
        {
            int c = (b.IsRunning ? 1 : 0).CompareTo(a.IsRunning ? 1 : 0);
            if (c != 0) return c;
            c = (b.AnomalyCount > 0 ? 1 : 0).CompareTo(a.AnomalyCount > 0 ? 1 : 0);
            if (c != 0) return c;
            c = b.AnomalyCount.CompareTo(a.AnomalyCount);
            if (c != 0) return c;
            return b.CurrentRamMb.CompareTo(a.CurrentRamMb);
        }

        // Compute aggregate RAM/alert sorting priority for roots so heavy trees stay on top
        var rows = new List<ProcessRow>(baseList.Count);
        var visited = new HashSet<string>();

        void AddNode(ProcessSummary p, int depth)
        {
            if (isFiltering && !visibleKeys.Contains(p.ProcessKey)) return;
            if (!visited.Add(p.ProcessKey)) return;

            var kids = childrenMap.TryGetValue(p.ProcessKey, out var rawKids)
                ? rawKids.Where(k => !isFiltering || visibleKeys.Contains(k.ProcessKey)).ToList()
                : [];
            bool hasKids = kids.Count > 0;
            bool expanded = isFiltering || !_collapsedParents.Contains(p.ProcessKey);

            rows.Add(new ProcessRow
            {
                ProcessKey = p.ProcessKey,
                Name = p.IsRunning ? p.Name : $"{p.Name} [{Localization.T("closed_badge", lang)}]",
                Pid = p.Pid,
                ServiceName = p.ServiceName,
                ServiceDisplay = string.IsNullOrEmpty(p.ServiceName) ? "—" : p.ServiceName,
                CurrentRamMb = p.CurrentRamMb,
                RamDeltaDisplay = p.RamDeltaMb > 0 ? $"+{p.RamDeltaMb:F1}" : $"{p.RamDeltaMb:F1}",
                CurrentHandles = p.CurrentHandles,
                HandlesDeltaDisplay = p.HandlesDelta > 0 ? $"+{p.HandlesDelta}" : $"{p.HandlesDelta}",
                CurrentChildren = p.CurrentChildren,
                AvgDiskMbS = p.AvgDiskMbS,
                RamPoints = p.RamPoints,
                TrendBrush = !p.IsRunning ? BrushMuted : (p.AnomalyCount > 0 ? BrushCrit : BrushAccent),
                AlertText = !p.IsRunning ? Localization.T("closed_badge", lang) : (p.AnomalyCount > 0 ? p.AnomalyCount.ToString() : "OK"),
                AlertBg = !p.IsRunning ? BrushWarnBg : (p.AnomalyCount > 0 ? BrushCritBg : BrushGreenBg),
                AlertFg = !p.IsRunning ? BrushWarn : (p.AnomalyCount > 0 ? BrushCrit : BrushGreen),
                IndentMargin = new Thickness(Math.Min(depth, 8) * 14, 0, 0, 0),
                ToggleGlyph = expanded ? "▾" : "▸",
                ToggleVisibility = hasKids ? Visibility.Visible : Visibility.Collapsed,
                LeafSpacerVisibility = hasKids ? Visibility.Collapsed : Visibility.Visible,
                BranchPrefix = depth > 0 ? "└─" : string.Empty,
                NameWeight = depth == 0 ? FontWeights.SemiBold : FontWeights.Normal
            });

            if (hasKids && expanded)
            {
                kids.Sort(CompareNodes);
                foreach (var k in kids)
                    AddNode(k, depth + 1);
            }
        }

        var roots = baseList
            .Where(p => !hasParent.Contains(p.ProcessKey))
            .Where(p => !isFiltering || visibleKeys.Contains(p.ProcessKey))
            .ToList();
        roots.Sort(CompareNodes);

        foreach (var r in roots)
            AddNode(r, 0);

        // Fallback for any disconnected cycle nodes
        foreach (var p in baseList)
            if (!visited.Contains(p.ProcessKey))
                AddNode(p, 0);

        GridProcesses.ItemsSource = rows;
    }

    private void BtnToggleTree_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string key)
        {
            if (!_collapsedParents.Remove(key))
                _collapsedParents.Add(key);
            if (_lastSnapshot is not null)
                BindProcesses(_lastSnapshot);
            e.Handled = true;
        }
    }

    private void RenderDetail(string key)
    {
        var detail = _controller.GetProcessDetail(key);
        if (!detail.Found)
        {
            CloseDetail();
            return;
        }

        _selectedKey = key;
        var diag = ProcessInspector.Inspect(detail.Pid, detail.Name);
        _selectedDetail = detail;
        _selectedDiag = diag;

        var lang = Lang;
        DetailCol.Width = new GridLength(440);
        DetailPanel.Visibility = Visibility.Visible;

        TxtDetailTitle.Text = $"{detail.Name} (PID {detail.Pid})";
        var svcPrefix = string.IsNullOrEmpty(detail.ServiceName) ? "" : $"svc: {detail.ServiceName} · ";
        TxtDetailSub.Text = $"{svcPrefix}{Localization.FormatDuration(detail.DurationSeconds, lang)} · {detail.SampleCount} {Localization.T("snapshots_word", lang)}";

        // Populate process metadata card
        DetailInfoHost.Children.Clear();
        bool isLiveNow = detail.IsRunning && diag.Alive;
        if (!isLiveNow)
        {
            string closedText = Localization.T("proc_closed_msg", lang);
            if (detail.ClosedAtTs.HasValue)
            {
                var cdt = DateTimeOffset.FromUnixTimeMilliseconds((long)(detail.ClosedAtTs.Value * 1000)).LocalDateTime;
                closedText = $"{Localization.T("closed_at", lang)} {cdt:HH:mm:ss} — {closedText}";
            }
            DetailInfoHost.Children.Add(new TextBlock
            {
                Text = closedText,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = BrushWarn,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 5)
            });
        }
        if (!string.IsNullOrEmpty(diag.Description) || !string.IsNullOrEmpty(diag.Company))
        {
            var desc = string.Join(" — ", new[] { diag.Company, diag.Description }.Where(s => !string.IsNullOrEmpty(s)));
            AddInfoRow(Localization.T("info_company", lang), desc);
        }
        if (!string.IsNullOrEmpty(diag.ExePath))
            AddInfoRow(Localization.T("info_path", lang), diag.ExePath);
        if (diag.StartTimeLocal.HasValue)
        {
            var uptime = Math.Max(0, (DateTime.Now - diag.StartTimeLocal.Value).TotalSeconds);
            AddInfoRow(Localization.T("info_uptime", lang), $"{Localization.FormatDuration(uptime, lang)} ({diag.StartTimeLocal.Value:HH:mm:ss})");
        }
        var extraParts = new List<string>();
        if (diag.ThreadCount > 0) extraParts.Add($"{Localization.T("info_threads", lang)}: {diag.ThreadCount}");
        if (!string.IsNullOrEmpty(diag.PriorityText)) extraParts.Add($"{Localization.T("info_priority", lang)}: {diag.PriorityText}");
        if (extraParts.Count > 0)
            DetailInfoHost.Children.Add(new TextBlock
            {
                Text = string.Join("  ·  ", extraParts),
                FontSize = 11.5,
                Foreground = BrushMuted,
                Margin = new Thickness(0, 2, 0, 0)
            });
        if (diag.TotalLiveChildren > 0)
        {
            var list = string.Join(", ", diag.TopChildren.Select(c => $"{c.Name} ×{c.Count}"));
            AddInfoRow($"{Localization.T("info_children", lang)} ({diag.TotalLiveChildren})", list);
        }

        // Update contextual action buttons
        BtnActFolder.IsEnabled = !string.IsNullOrEmpty(diag.ExePath);
        BtnActRestartSvc.Visibility = string.IsNullOrEmpty(detail.ServiceName) ? Visibility.Collapsed : Visibility.Visible;
        BtnActPriority.IsEnabled = isLiveNow && !diag.IsSystemProtected;
        BtnActPriority.Content = Localization.T(diag.IsBelowNormal ? "act_normal_prio" : "act_lower_prio", lang);
        BtnActKill.IsEnabled = isLiveNow;
        BtnActKillTree.Visibility = (isLiveNow && diag.TotalLiveChildren > 0) ? Visibility.Visible : Visibility.Collapsed;
        BtnInspectHandles.IsEnabled = isLiveNow;
        if (_lastInspectedHandlesKey != key)
        {
            HandlesResultCard.Visibility = Visibility.Collapsed;
            HandlesResultHost.Children.Clear();
        }
        bool isIgnored = _controller.IsIgnored(detail.Name);
        BtnActIgnore.Content = Localization.T(isIgnored ? "act_unignore" : "act_ignore", lang);

        DetailAnomaliesHost.Children.Clear();
        if (detail.Anomalies.Count == 0)
        {
            DetailAnomaliesHost.Children.Add(new TextBlock
            {
                Text = Localization.T("no_active_anom", lang),
                Foreground = BrushGreen,
                FontSize = 12
            });
        }
        else
        {
            foreach (var a in detail.Anomalies)
            {
                bool isCrit = a.Severity == Severity.Critical;
                var panel = new StackPanel();
                panel.Children.Add(new TextBlock
                {
                    Text = $"{a.Severity.ToString().ToUpperInvariant()} · {Localization.FormatAnomalyTitle(a.Kind, lang)}",
                    Foreground = isCrit ? BrushCrit : BrushWarn,
                    FontWeight = FontWeights.SemiBold,
                    FontSize = 12
                });
                panel.Children.Add(new TextBlock
                {
                    Text = Localization.FormatAnomalySummary(a, lang),
                    Foreground = BrushText,
                    FontSize = 11.5,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 3, 0, 5)
                });
                AddDiagnosisLine(panel, Localization.T("lbl_cause", lang), Localization.FormatAnomalyCause(a, lang), BrushMuted);
                AddDiagnosisLine(panel, Localization.T("lbl_forecast", lang), Localization.FormatAnomalyForecast(a, lang), BrushAccent);
                AddDiagnosisLine(panel, Localization.T("lbl_advice", lang), Localization.FormatAnomalyAdvice(a, lang), BrushGreen);

                var card = new Border
                {
                    Background = BrushCardBg,
                    BorderBrush = isCrit ? BrushCritBorder : BrushWarnBorder,
                    BorderThickness = new Thickness(3, 1, 1, 1),
                    CornerRadius = new CornerRadius(6),
                    Padding = new Thickness(10, 8, 10, 8),
                    Margin = new Thickness(0, 0, 0, 8),
                    Child = panel
                };
                DetailAnomaliesHost.Children.Add(card);
            }
        }

        ChartRam.Values = detail.RamSeries;
        ChartHandles.Values = detail.HandleSeries;
        ChartChildren.Values = detail.ChildSeries;
        ChartDisk.Values = detail.DiskSeries;

        StatChartRam.Text = FormatSeriesStat(detail.RamSeries, Localization.T("mb", lang), "F1", lang);
        StatChartHandles.Text = FormatSeriesStat(detail.HandleSeries, "", "F0", lang);
        StatChartChildren.Text = FormatSeriesStat(detail.ChildSeries, "", "F0", lang);
        StatChartDisk.Text = FormatSeriesStat(detail.DiskSeries, Localization.T("mbs", lang), "F2", lang);
    }

    private static string FormatSeriesStat(IReadOnlyList<double> vals, string unit, string fmt, string lang)
    {
        if (vals.Count == 0) return "—";
        string u = string.IsNullOrEmpty(unit) ? "" : $" {unit}";
        return $"{Localization.T("cur", lang)}: {vals[^1].ToString(fmt)}{u} · {Localization.T("min", lang)}: {vals.Min().ToString(fmt)} · {Localization.T("max", lang)}: {vals.Max().ToString(fmt)}";
    }

    private void AddInfoRow(string label, string value)
    {
        DetailInfoHost.Children.Add(new TextBlock
        {
            Text = $"{label}: {value}",
            FontSize = 11.5,
            Foreground = BrushText,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 3)
        });
    }

    private static void AddDiagnosisLine(StackPanel parent, string label, string text, Brush accent)
    {
        if (string.IsNullOrEmpty(text)) return;
        parent.Children.Add(new TextBlock
        {
            Text = $"{label}: {text}",
            FontSize = 11.2,
            Foreground = accent,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 2, 0, 1)
        });
    }

    private void CloseDetail()
    {
        _selectedKey = null;
        _selectedDetail = null;
        _selectedDiag = null;
        _lastInspectedHandlesKey = null;
        HandlesResultCard.Visibility = Visibility.Collapsed;
        HandlesResultHost.Children.Clear();
        DetailPanel.Visibility = Visibility.Collapsed;
        DetailCol.Width = new GridLength(0);
    }

    private async void BtnInspectHandles_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedDetail is null) return;
        int pid = _selectedDetail.Pid;
        string key = _selectedKey ?? string.Empty;
        string lang = Lang;

        _lastInspectedHandlesKey = key;
        BtnInspectHandles.IsEnabled = false;
        HandlesResultCard.Visibility = Visibility.Visible;
        HandlesResultHost.Children.Clear();
        HandlesResultHost.Children.Add(new TextBlock
        {
            Text = Localization.T("h_loading", lang),
            Foreground = BrushMuted,
            FontSize = 11.5
        });

        var result = await Task.Run(() => HandleInspector.Inspect(pid, lang));
        if (_selectedKey != key) return;

        BtnInspectHandles.IsEnabled = true;
        HandlesResultHost.Children.Clear();

        if (!result.Ok)
        {
            HandlesResultHost.Children.Add(new TextBlock
            {
                Text = result.ErrorMessage,
                Foreground = BrushWarn,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap
            });
            return;
        }

        string summary = string.Format(Localization.T("h_summary", lang), result.InspectedHandles, result.TotalHandles);
        if (result.Truncated) summary += " " + Localization.T("h_truncated", lang);
        HandlesResultHost.Children.Add(new TextBlock
        {
            Text = summary,
            Foreground = BrushAccent,
            FontSize = 11.5,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 0, 0, 6)
        });

        if (result.TypeBreakdown.Count > 0)
        {
            HandlesResultHost.Children.Add(new TextBlock
            {
                Text = Localization.T("h_types_title", lang),
                Foreground = BrushMuted,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 0, 0, 3)
            });

            foreach (var stat in result.TypeBreakdown.Take(12))
            {
                HandlesResultHost.Children.Add(new TextBlock
                {
                    Text = $"• {stat.TypeName} ×{stat.Count} — {stat.Purpose}",
                    Foreground = BrushText,
                    FontSize = 11.2,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 1, 0, 1)
                });
            }
        }

        HandlesResultHost.Children.Add(new TextBlock
        {
            Text = Localization.T("h_objects_title", lang),
            Foreground = BrushMuted,
            FontSize = 11,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 8, 0, 4)
        });

        if (result.NamedItems.Count == 0)
        {
            HandlesResultHost.Children.Add(new TextBlock
            {
                Text = Localization.T("h_no_named", lang),
                Foreground = BrushMuted,
                FontSize = 11.2,
                TextWrapping = TextWrapping.Wrap
            });
        }
        else
        {
            var listPanel = new StackPanel();
            foreach (var item in result.NamedItems)
            {
                listPanel.Children.Add(new TextBlock
                {
                    Text = $"[{item.TypeName}] {item.Name}",
                    Foreground = item.TypeName is "File" or "Key" ? BrushText : BrushMuted,
                    FontSize = 10.8,
                    TextWrapping = TextWrapping.NoWrap,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    ToolTip = $"[{item.TypeName}] {item.Name}\nHandle: {item.HandleHex}  Access: 0x{item.Access:X}",
                    Margin = new Thickness(0, 1, 0, 1)
                });
            }
            HandlesResultHost.Children.Add(new ScrollViewer
            {
                MaxHeight = 200,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = listPanel
            });
        }
    }

    private void ShowActionStatus(ActionResult res)
    {
        TxtFooterLeft.Text = res.Message;
        if (!res.Ok)
            MessageBox.Show(this, res.Message, "ResourceLeakHunter", MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    private void BtnActFolder_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedDiag is null) return;
        ShowActionStatus(ProcessInspector.OpenFileLocation(_selectedDiag.ExePath, Lang));
    }

    private void BtnActRestartSvc_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedDetail is null || string.IsNullOrEmpty(_selectedDetail.ServiceName)) return;
        var lang = Lang;
        var answer = MessageBox.Show(
            this,
            string.Format(Localization.T("confirm_restart_svc", lang), _selectedDetail.ServiceName),
            Localization.T("act_restart_svc", lang),
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (answer != MessageBoxResult.Yes) return;
        ShowActionStatus(ProcessInspector.TryRestartService(_selectedDetail.ServiceName, lang));
    }

    private void BtnActPriority_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedDetail is null || _selectedDiag is null) return;
        bool lower = !_selectedDiag.IsBelowNormal;
        var res = ProcessInspector.TrySetPriority(_selectedDetail.Pid, lower, Lang);
        ShowActionStatus(res);
        if (res.Ok && _selectedKey is not null)
            RenderDetail(_selectedKey);
    }

    private void BtnActKill_Click(object sender, RoutedEventArgs e) => KillSelected(entireTree: false);
    private void BtnActKillTree_Click(object sender, RoutedEventArgs e) => KillSelected(entireTree: true);

    private void KillSelected(bool entireTree)
    {
        if (_selectedDetail is null || _selectedDiag is null) return;
        var lang = Lang;
        string msg = _selectedDiag.IsSystemProtected
            ? string.Format(Localization.T("confirm_kill_protected", lang), _selectedDetail.Name)
            : string.Format(Localization.T("confirm_kill", lang), _selectedDetail.Name, _selectedDetail.Pid);
        var answer = MessageBox.Show(
            this,
            msg,
            Localization.T(entireTree ? "act_kill_tree" : "act_kill", lang),
            MessageBoxButton.YesNo,
            _selectedDiag.IsSystemProtected ? MessageBoxImage.Error : MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;
        var res = ProcessInspector.TryKillProcess(_selectedDetail.Pid, entireTree, lang);
        ShowActionStatus(res);
        if (res.Ok)
            CloseDetail();
    }

    private void BtnActCopy_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedDetail is null || _selectedDiag is null) return;
        try
        {
            var text = ProcessInspector.BuildClipboardReport(_selectedDetail, _selectedDiag, Lang);
            Clipboard.SetText(text);
            TxtFooterLeft.Text = Localization.T("act_copied", Lang);
        }
        catch (Exception ex)
        {
            ShowActionStatus(new ActionResult(false, ex.Message));
        }
    }

    private void BtnActIgnore_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedDetail is null) return;
        bool nowIgnored = _controller.ToggleIgnoreProcess(_selectedDetail.Name);
        var lang = Lang;
        TxtFooterLeft.Text = $"{Localization.T(nowIgnored ? "act_ignored" : "act_unignored", lang)} {_selectedDetail.Name}";
        BtnActIgnore.Content = Localization.T(nowIgnored ? "act_unignore" : "act_ignore", lang);
    }

    private void BtnLangEn_Click(object sender, RoutedEventArgs e) => _controller.SetLanguage("en");
    private void BtnLangRu_Click(object sender, RoutedEventArgs e) => _controller.SetLanguage("ru");
    private void BtnPause_Click(object sender, RoutedEventArgs e) => _controller.TogglePause();

    private async void BtnScan_Click(object sender, RoutedEventArgs e)
    {
        BtnScan.IsEnabled = false;
        await _controller.CollectNowAsync();
        BtnScan.IsEnabled = true;
    }

    private void TabAnomalies_Click(object sender, RoutedEventArgs e)
    {
        _activeTab = "anomalies";
        AnomaliesView.Visibility = Visibility.Visible;
        ProcessesView.Visibility = Visibility.Collapsed;
        RefreshView();
    }

    private void TabProcesses_Click(object sender, RoutedEventArgs e)
    {
        _activeTab = "processes";
        AnomaliesView.Visibility = Visibility.Collapsed;
        ProcessesView.Visibility = Visibility.Visible;
        RefreshView();
    }

    private void FilterChip_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string tag)
        {
            _anomFilter = tag;
            RefreshView();
        }
    }

    private void TxtSearch_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_lastSnapshot is null) return;
        BindAnomalies(_lastSnapshot, Lang);
        BindProcesses(_lastSnapshot);
    }

    private void ChkServicesOnly_Changed(object sender, RoutedEventArgs e)
    {
        if (_lastSnapshot is null) return;
        BindProcesses(_lastSnapshot);
    }

    private void GridAnomalies_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (GridAnomalies.SelectedItem is AnomalyRow row)
            RenderDetail(row.ProcessKey);
    }

    private void GridProcesses_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (GridProcesses.SelectedItem is ProcessRow row)
            RenderDetail(row.ProcessKey);
    }

    private void BtnCloseDetail_Click(object sender, RoutedEventArgs e) => CloseDetail();

    private void BtnExportHtml_Click(object sender, RoutedEventArgs e) => ExportReport("html");
    private void BtnExportJson_Click(object sender, RoutedEventArgs e) => ExportReport("json");

    private void ExportReport(string fmt)
    {
        var snap = _controller.GetSnapshot();
        var lang = Localization.NormalizeLang(snap.Settings.Lang);
        var dlg = new SaveFileDialog
        {
            FileName = $"leakhunter_report.{fmt}",
            Filter = fmt == "json" ? "JSON files (*.json)|*.json" : "HTML files (*.html)|*.html"
        };
        if (dlg.ShowDialog(this) != true) return;

        try
        {
            if (fmt == "json")
                ReportExporter.ExportJson(dlg.FileName, snap.Anomalies, snap.Stats, lang);
            else
                ReportExporter.ExportHtml(dlg.FileName, snap.Anomalies, snap.Stats, lang);
            TxtFooterLeft.Text = $"{Localization.T("export_ok", lang)}{dlg.FileName}";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"{Localization.T("export_err", lang)}{ex.Message}", "ResourceLeakHunter", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void BtnSettings_Click(object sender, RoutedEventArgs e)
    {
        var win = new SettingsWindow(_controller.Settings, () => _controller.ClearHistory(), () => _controller.ClearIgnoredProcesses())
        {
            Owner = this
        };
        if (win.ShowDialog() == true)
        {
            _controller.UpdateSettings(win.ResultSettings);
            TxtFooterLeft.Text = Localization.T("saved_msg", Lang);
        }
    }
}
