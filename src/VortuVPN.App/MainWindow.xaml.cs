using System.ComponentModel;
using System.Drawing;
using System.Windows;
using System.Windows.Forms;
using VortuVPN.App.ViewModels;

namespace VortuVPN.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly NotifyIcon? _trayIcon;
    private bool _exitingExplicitly;
    private bool _exitInProgress;
    private bool _allowWindowClose;

    public MainWindow() : this(enableTray: true) { }

    public MainWindow(bool enableTray)
    {
        InitializeComponent();
        _vm = new MainViewModel();
        DataContext = _vm;

        if (enableTray)
        {
            try
            {
                Icon appIcon = SystemIcons.Shield;
                try
                {
                    var uri = new Uri("pack://application:,,,/Resources/vortuvpn.ico", UriKind.Absolute);
                    var streamInfo = System.Windows.Application.GetResourceStream(uri);
                    if (streamInfo is not null)
                    {
                        appIcon = new Icon(streamInfo.Stream);
                    }
                }
                catch
                {
                    // Fallback to system shield
                }

                _trayIcon = new NotifyIcon
                {
                    Icon = appIcon,
                    Visible = true,
                    Text = "VortuVPN"
                };

                var menu = new ContextMenuStrip();
                menu.Items.Add("Open VortuVPN", null, (_, _) => Dispatcher.Invoke(RestoreFromTray));
                menu.Items.Add("Connect / Disconnect", null, (_, _) => Dispatcher.Invoke(() => _ = _vm.ToggleConnectAsync()));
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add("Exit VortuVPN", null, (_, _) => Dispatcher.Invoke(() => _ = ExitApplicationAsync()));
                _trayIcon.ContextMenuStrip = menu;
                _trayIcon.DoubleClick += (_, _) => Dispatcher.Invoke(RestoreFromTray);
            }
            catch
            {
                _trayIcon = null;
            }
        }

        _vm.StatusNotificationRequested += (title, msg) =>
        {
            if (_trayIcon is null) return;
            Dispatcher.BeginInvoke(() =>
            {
                try
                {
                    _trayIcon?.ShowBalloonTip(2500, title, msg, ToolTipIcon.Info);
                }
                catch
                {
                    // Ignore balloon notification errors on restricted shells
                }
            });
        };

        if (System.Windows.Application.Current is not null)
        {
            System.Windows.Application.Current.SessionEnding += (_, _) =>
            {
                _exitingExplicitly = true;
                _allowWindowClose = true;
                CleanupTray();
                try { Task.Run(() => _vm.DisposeAsync().AsTask()).Wait(2000); } catch { }
            };
        }
    }

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.RadioButton rb || rb.Tag is not string tag) return;
        TabHome.Visibility = tag == "Home" ? Visibility.Visible : Visibility.Collapsed;
        TabServers.Visibility = tag == "Servers" ? Visibility.Visible : Visibility.Collapsed;
        TabSpeed.Visibility = tag == "Speed" ? Visibility.Visible : Visibility.Collapsed;
        TabSettings.Visibility = tag == "Settings" ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RestoreFromTray()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    private void CleanupTray()
    {
        try
        {
            if (_trayIcon is not null)
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
            }
        }
        catch
        {
            // Ignore tray cleanup errors
        }
    }

    private async Task ExitApplicationAsync()
    {
        if (_exitInProgress) return;
        _exitInProgress = true;
        _exitingExplicitly = true;
        CleanupTray();
        try
        {
            await _vm.DisposeAsync();
        }
        catch
        {
            // Ignore disposal exceptions on shutdown
        }
        finally
        {
            _allowWindowClose = true;
            _exitInProgress = false;
            System.Windows.Application.Current?.Shutdown();
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (_allowWindowClose)
        {
            base.OnClosing(e);
            return;
        }
        if (_exitInProgress)
        {
            e.Cancel = true;
            return;
        }
        if (!_exitingExplicitly && (_vm.IsConnected || _vm.IsConnecting))
        {
            e.Cancel = true;
            Hide();
            try
            {
                _trayIcon?.ShowBalloonTip(1800, "VortuVPN", "Tunnel active in background tray. Disconnect or right-click tray icon to exit.", ToolTipIcon.None);
            }
            catch
            {
                // Ignore
            }
            return;
        }
        if (!_exitingExplicitly)
        {
            e.Cancel = true;
            _ = ExitApplicationAsync();
            return;
        }
        base.OnClosing(e);
    }
}
