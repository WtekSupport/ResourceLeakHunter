using System.Windows;
using ResourceLeakHunter.Core;
using ResourceLeakHunter.Models;
using Localization = ResourceLeakHunter.Core.Localization;

namespace ResourceLeakHunter;

public partial class SettingsWindow : Window
{
    private readonly AppSettings _settings;
    private readonly Action _onClearHistory;
    private readonly Action _onClearIgnored;
    private readonly string _lang;

    private static readonly int[] Intervals = [2, 5, 10, 30];
    private static readonly int[] Windows = [1, 6, 24, 72];
    private static readonly string[] Sensitivities = ["sensitive", "balanced", "strict"];

    public AppSettings ResultSettings => _settings;

    public SettingsWindow(AppSettings current, Action onClearHistory, Action onClearIgnored)
    {
        InitializeComponent();
        _settings = current.Clone();
        _onClearHistory = onClearHistory;
        _onClearIgnored = onClearIgnored;
        _lang = Localization.NormalizeLang(_settings.Lang);

        Title = Localization.T("settings_title", _lang);
        TxtTitle.Text = Localization.T("settings_title", _lang);
        LblInterval.Text = Localization.T("lbl_interval", _lang);
        LblWindow.Text = Localization.T("lbl_window", _lang);
        LblSensitivity.Text = Localization.T("lbl_sensitivity", _lang);
        LblIgnoredTitle.Text = Localization.T("lbl_ignored_title", _lang);
        LblIgnoredCount.Text = _settings.IgnoredProcesses.Count > 0
            ? string.Join(", ", _settings.IgnoredProcesses)
            : "—";
        BtnClearIgnored.Content = Localization.T("clear_ignored", _lang);
        BtnClearIgnored.IsEnabled = _settings.IgnoredProcesses.Count > 0;
        LblClearTitle.Text = Localization.T("lbl_clear_title", _lang);
        LblClearDesc.Text = Localization.T("lbl_clear_desc", _lang);
        BtnClear.Content = Localization.T("clear_db", _lang);
        BtnCancel.Content = Localization.T("cancel", _lang);
        BtnSave.Content = Localization.T("save", _lang);

        var secUnit = _lang == "en" ? "sec" : "сек";
        var hourUnit = _lang == "en" ? "h" : "ч";

        CmbInterval.ItemsSource = Intervals.Select(v => $"{v} {secUnit}").ToList();
        int intIdx = Array.IndexOf(Intervals, _settings.IntervalSeconds);
        CmbInterval.SelectedIndex = intIdx >= 0 ? intIdx : 1;

        CmbWindow.ItemsSource = Windows.Select(v => $"{v} {hourUnit}").ToList();
        int winIdx = Array.IndexOf(Windows, _settings.WindowHours);
        CmbWindow.SelectedIndex = winIdx >= 0 ? winIdx : 2;

        CmbSensitivity.ItemsSource = new[]
        {
            Localization.T("sens_sensitive", _lang),
            Localization.T("sens_balanced", _lang),
            Localization.T("sens_strict", _lang)
        };
        int sensIdx = Array.IndexOf(Sensitivities, _settings.Sensitivity);
        CmbSensitivity.SelectedIndex = sensIdx >= 0 ? sensIdx : 1;
    }

    private void BtnClearIgnored_Click(object sender, RoutedEventArgs e)
    {
        _onClearIgnored();
        _settings.IgnoredProcesses.Clear();
        LblIgnoredCount.Text = "—";
        BtnClearIgnored.IsEnabled = false;
        MessageBox.Show(this, Localization.T("ignored_cleared", _lang), "ResourceLeakHunter", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void BtnClear_Click(object sender, RoutedEventArgs e)
    {
        var answer = MessageBox.Show(
            this,
            Localization.T("clear_confirm", _lang),
            Localization.T("lbl_clear_title", _lang),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (answer == MessageBoxResult.Yes)
        {
            _onClearHistory();
            MessageBox.Show(this, Localization.T("cleared_msg", _lang), "ResourceLeakHunter", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void BtnSave_Click(object sender, RoutedEventArgs e)
    {
        _settings.IntervalSeconds = Intervals[Math.Clamp(CmbInterval.SelectedIndex, 0, Intervals.Length - 1)];
        _settings.WindowHours = Windows[Math.Clamp(CmbWindow.SelectedIndex, 0, Windows.Length - 1)];
        _settings.Sensitivity = Sensitivities[Math.Clamp(CmbSensitivity.SelectedIndex, 0, Sensitivities.Length - 1)];
        DialogResult = true;
        Close();
    }
}
