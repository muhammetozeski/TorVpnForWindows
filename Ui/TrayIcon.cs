using System.Drawing;
using System.Windows.Forms;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// The notification area icon and its menu. Kept separate from the window so closing to the tray
/// does not have to keep any window state alive.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    const bool IsLogEnabled = true;
    public const int MaxTooltipLength = 62;
    private readonly NotifyIcon _icon;
    private readonly ToolStripMenuItem _showItem;
    private readonly ToolStripMenuItem _connectItem;
    private readonly ToolStripMenuItem _disconnectItem;
    private readonly ToolStripMenuItem _exitItem;
    private bool _disposed;

    public event Action? ShowRequested;
    public event Action? ConnectRequested;
    public event Action? DisconnectRequested;
    public event Action? ExitRequested;

    public TrayIcon()
    {
        _showItem = new ToolStripMenuItem(Strings.TrayShow);
        _showItem.Click += (_, _) => { if (_disposed) return; Log("Tray action: Show clicked", isRun: IsLogEnabled); ShowRequested?.Invoke(); };

        _connectItem = new ToolStripMenuItem(Strings.TrayConnect);
        _connectItem.Click += (_, _) => { if (_disposed) return; Log("Tray action: Connect clicked", isRun: IsLogEnabled); ConnectRequested?.Invoke(); };

        _disconnectItem = new ToolStripMenuItem(Strings.TrayDisconnect);
        _disconnectItem.Click += (_, _) => { if (_disposed) return; Log("Tray action: Disconnect clicked", isRun: IsLogEnabled); DisconnectRequested?.Invoke(); };

        _exitItem = new ToolStripMenuItem(Strings.TrayExit);
        _exitItem.Click += (_, _) => { if (_disposed) return; Log("Tray action: Exit clicked", isRun: IsLogEnabled); ExitRequested?.Invoke(); };

        var menu = new ContextMenuStrip();
        menu.Items.Add(_showItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_connectItem);
        menu.Items.Add(_disconnectItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_exitItem);

        _icon = new NotifyIcon
        {
            Icon = StateIcons.ForTray(VpnState.Disconnected),
            Text = TruncateTooltip(Strings.TrayTipDisconnected),
            Visible = true,
            ContextMenuStrip = menu
        };

        _icon.DoubleClick += (_, _) => { if (!_disposed) ShowRequested?.Invoke(); };
    }

    public void ApplyStrings()
    {
        if (_disposed) return;
        _showItem.Text = Strings.TrayShow;
        _connectItem.Text = Strings.TrayConnect;
        _disconnectItem.Text = Strings.TrayDisconnect;
        _exitItem.Text = Strings.TrayExit;
    }

    public void Update(bool connected, VpnState state)
    {
        if (_disposed) return;
        // The tooltip is capped at 63 characters by the shell, so keep it to the essentials.
        var text = connected ? Strings.TrayTipConnected : Strings.TrayTipDisconnected;
        _icon.Text = TruncateTooltip(text);

        try
        {
            _icon.Icon = StateIcons.ForTray(state);
        }
        catch (Exception ex)
        {
            Log("Could not change the notification area icon", ex, isRun: IsLogEnabled);
        }

        // While reconnecting or waiting for a network the connection is already being worked on, so
        // only disconnect makes sense.
        _connectItem.Enabled = state is VpnState.Disconnected or VpnState.Failed;
        _disconnectItem.Enabled = state is not (VpnState.Disconnected or VpnState.Disconnecting);
    }

    public static string TruncateTooltip(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return AppConstants.DisplayName;
        }

        return text.Length > MaxTooltipLength ? text[..MaxTooltipLength] : text;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            _icon.Visible = false;
            _icon.ContextMenuStrip?.Dispose();
            _icon.Dispose();
        }
        catch (Exception ex)
        {
            Log("Disposing the notification area icon failed", ex, isRun: IsLogEnabled);
        }
    }
}
