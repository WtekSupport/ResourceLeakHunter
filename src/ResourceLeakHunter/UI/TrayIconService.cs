using Drawing = System.Drawing;
using Drawing2D = System.Drawing.Drawing2D;
using Forms = System.Windows.Forms;
using ResourceLeakHunter.Core;

namespace ResourceLeakHunter.UI;

public sealed class TrayIconService : IDisposable
{
    private readonly Forms.NotifyIcon _notifyIcon;
    private readonly Forms.ContextMenuStrip _menu;
    private readonly Forms.ToolStripMenuItem _openItem;
    private readonly Forms.ToolStripMenuItem _pauseItem;
    private readonly Forms.ToolStripMenuItem _exitItem;
    private readonly Drawing.Icon _icon;
    private bool _disposed;

    public TrayIconService(Action onOpen, Action onTogglePause, Action onExit)
    {
        _icon = LoadAppIcon();

        _openItem = new Forms.ToolStripMenuItem("Открыть", null, (_, _) => onOpen())
        {
            Font = new Drawing.Font("Segoe UI", 9f, Drawing.FontStyle.Bold)
        };
        _pauseItem = new Forms.ToolStripMenuItem("Пауза", null, (_, _) => onTogglePause());
        _exitItem = new Forms.ToolStripMenuItem("Выход", null, (_, _) => onExit());

        _menu = new Forms.ContextMenuStrip();
        _menu.Items.Add(_openItem);
        _menu.Items.Add(_pauseItem);
        _menu.Items.Add(new Forms.ToolStripSeparator());
        _menu.Items.Add(_exitItem);

        _notifyIcon = new Forms.NotifyIcon
        {
            Icon = _icon,
            Text = "ResourceLeakHunter",
            ContextMenuStrip = _menu,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => onOpen();
    }

    public void UpdateState(string lang, bool isPaused)
    {
        if (_disposed) return;

        _openItem.Text = Localization.T("tray_open", lang);
        _pauseItem.Text = Localization.T(isPaused ? "resume" : "pause", lang);
        _pauseItem.Enabled = true;
        _exitItem.Text = Localization.T("tray_exit", lang);

        string status = Localization.T(isPaused ? "status_paused" : "status_live", lang);
        string tip = $"ResourceLeakHunter — {status}";
        _notifyIcon.Text = tip.Length > 63 ? tip[..63] : tip;
    }

    public void ShowBalloon(string lang)
    {
        if (_disposed) return;
        _notifyIcon.ShowBalloonTip(
            2000,
            "ResourceLeakHunter",
            Localization.T("tray_hint", lang),
            Forms.ToolTipIcon.Info);
    }

    private static Drawing.Icon LoadAppIcon()
    {
        try
        {
            var uri = new Uri("pack://application:,,,/Assets/app.ico", UriKind.Absolute);
            var info = System.Windows.Application.GetResourceStream(uri);
            if (info?.Stream is not null)
            {
                using var s = info.Stream;
                return new Drawing.Icon(s);
            }
        }
        catch { }

        try
        {
            var exePath = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(exePath))
            {
                var extracted = Drawing.Icon.ExtractAssociatedIcon(exePath);
                if (extracted is not null) return extracted;
            }
        }
        catch { }

        return (Drawing.Icon)Drawing.SystemIcons.Application.Clone();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _menu.Dispose();
        _openItem.Dispose();
        _pauseItem.Dispose();
        _exitItem.Dispose();
        _icon.Dispose();
    }
}
