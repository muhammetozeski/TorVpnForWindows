using System.Windows.Forms;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Manages the Windows notification-area icon and context menu independently of the main window
/// so closing to the tray keeps connection controls reachable.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    const bool IsLogEnabled = true;

    /// <summary>Maximum tooltip length safely below the Windows <see cref="NotifyIcon.Text"/> 63-character limit.</summary>
    public const int MaxTooltipLength = 62;

    readonly NotifyIcon Icon;
    readonly ToolStripMenuItem ShowItem;
    readonly ToolStripMenuItem ConnectItem;
    readonly ToolStripMenuItem DisconnectItem;
    readonly ToolStripMenuItem ExitItem;
    bool Disposed;

    /// <summary>Creates the tray icon, builds its context menu, and displays it in the notification area.</summary>
    public TrayIcon()
    {
        ShowItem = new ToolStripMenuItem(Strings.TrayShow);
        ShowItem.Click += (_, _) => DispatchTrayAction("Show", ShowRequested);

        ConnectItem = new ToolStripMenuItem(Strings.TrayConnect);
        ConnectItem.Click += (_, _) => DispatchTrayAction("Connect", ConnectRequested);

        DisconnectItem = new ToolStripMenuItem(Strings.TrayDisconnect);
        DisconnectItem.Click += (_, _) => DispatchTrayAction("Disconnect", DisconnectRequested);

        ExitItem = new ToolStripMenuItem(Strings.TrayExit);
        ExitItem.Click += (_, _) => DispatchTrayAction("Exit", ExitRequested);

        var menu = new ContextMenuStrip();
        menu.Items.Add(ShowItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(ConnectItem);
        menu.Items.Add(DisconnectItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(ExitItem);

        Icon = new NotifyIcon
        {
            Icon = StateIcons.ForTray(VpnState.Disconnected),
            Text = TruncateTooltip(Strings.TrayTipDisconnected),
            Visible = true,
            ContextMenuStrip = menu
        };

        Icon.DoubleClick += (_, _) => DispatchTrayAction("DoubleClickShow", ShowRequested);
    }

    /// <summary>Raised when the user asks to restore or focus the main window from the tray.</summary>
    public event Action? ShowRequested;

    /// <summary>Raised when the user selects Connect from the tray menu.</summary>
    public event Action? ConnectRequested;

    /// <summary>Raised when the user selects Disconnect from the tray menu.</summary>
    public event Action? DisconnectRequested;

    /// <summary>Raised when the user selects Exit from the tray menu.</summary>
    public event Action? ExitRequested;

    #region Public Operations

    /// <summary>Reapplies localized labels to every tray context-menu item.</summary>
    public void ApplyStrings()
    {
        if (Disposed)
        {
            return;
        }

        ShowItem.Text = Strings.TrayShow;
        ConnectItem.Text = Strings.TrayConnect;
        DisconnectItem.Text = Strings.TrayDisconnect;
        ExitItem.Text = Strings.TrayExit;
    }

    /// <summary>Updates the tray tooltip, state artwork, and enabled state of connect/disconnect items.</summary>
    /// <param name="connected">Whether the VPN tunnel is currently connected.</param>
    /// <param name="state">Current VPN lifecycle state.</param>
    public void Update(bool connected, VpnState state)
    {
        if (Disposed)
        {
            return;
        }

        string tooltipText = connected ? Strings.TrayTipConnected : Strings.TrayTipDisconnected;
        Icon.Text = TruncateTooltip(tooltipText);

        try
        {
            Icon.Icon = StateIcons.ForTray(state);
        }
        catch (Exception exception)
        {
            Log("Could not change the notification area icon", exception, isRun: IsLogEnabled);
        }

        // While reconnecting or waiting for a network, only disconnect makes sense.
        ConnectItem.Enabled = state is VpnState.Disconnected or VpnState.Failed;
        DisconnectItem.Enabled = state is not (VpnState.Disconnected or VpnState.Disconnecting);
    }

    /// <summary>Truncates <paramref name="text"/> so it never overflows the Windows tray tooltip limit.</summary>
    /// <param name="text">Candidate tooltip text.</param>
    /// <returns>Safe non-empty tooltip text at most <see cref="MaxTooltipLength"/> characters long.</returns>
    public static string TruncateTooltip(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return AppConstants.DisplayName;
        }

        return text.Length > MaxTooltipLength ? text[..MaxTooltipLength] : text;
    }

    /// <summary>Hides and disposes the notification-area icon and its context menu.</summary>
    public void Dispose()
    {
        if (Disposed)
        {
            return;
        }

        Disposed = true;
        try
        {
            Icon.Visible = false;
            Icon.ContextMenuStrip?.Dispose();
            Icon.Dispose();
        }
        catch (Exception exception)
        {
            Log("Disposing the notification area icon failed", exception, isRun: IsLogEnabled);
        }
    }

    #endregion

    /// <summary>Invokes a tray menu or double-click event callback inside <c>RunSafely</c> when not disposed.</summary>
    /// <param name="actionName">Short diagnostic name logged for the tray gesture.</param>
    /// <param name="handler">Event delegate to invoke.</param>
    void DispatchTrayAction(string actionName, Action? handler)
    {
        if (Disposed)
        {
            return;
        }

        RunSafely(() =>
        {
            Log($"Tray action: {actionName} triggered", isRun: IsLogEnabled);
            handler?.Invoke();
        }, operationName: $"Tray{actionName}");
    }
}
