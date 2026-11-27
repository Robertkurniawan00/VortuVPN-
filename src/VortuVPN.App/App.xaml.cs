using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace VortuVPN.App;

public partial class App : System.Windows.Application
{
    private static Mutex? _singleInstanceMutex;
    private static bool _ownsSingleInstanceMutex;

    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += (_, args) =>
        {
            System.Windows.MessageBox.Show(
                $"VortuVPN encountered an unexpected error:\n\n{args.Exception.Message}",
                "VortuVPN",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            args.Handled = true;
        };

        var cmdArgs = System.Environment.GetCommandLineArgs();
        for (int i = 0; i < cmdArgs.Length; i++)
        {
            if (cmdArgs[i].Equals("--screenshot", StringComparison.OrdinalIgnoreCase) || cmdArgs[i].Equals("/screenshot", StringComparison.OrdinalIgnoreCase))
            {
                string outPath = (i + 1 < cmdArgs.Length) ? cmdArgs[i + 1] : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "screenshot.png");
                MainWindow? win = null;
                try
                {
                    win = new MainWindow(enableTray: false);
                    var dc = win.DataContext;
                    var content = (FrameworkElement)win.Content;
                    win.Content = null;

                    var container = new Border
                    {
                        Width = 940,
                        Height = 620,
                        Background = (System.Windows.Media.Brush)Current.FindResource("BgRoot"),
                        DataContext = dc,
                        Child = content
                    };

                    container.Measure(new System.Windows.Size(940, 620));
                    container.Arrange(new System.Windows.Rect(0, 0, 940, 620));
                    container.UpdateLayout();
                    Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.Render);

                    var rtb = new RenderTargetBitmap(940, 620, 96, 96, PixelFormats.Pbgra32);
                    rtb.Render(container);

                    var encoder = new PngBitmapEncoder();
                    encoder.Frames.Add(BitmapFrame.Create(rtb));
                    var dir = Path.GetDirectoryName(outPath);
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    using var fs = File.Create(outPath);
                    encoder.Save(fs);
                }
                catch (Exception ex)
                {
                    File.WriteAllText(outPath + ".err.txt", ex.ToString());
                }
                finally
                {
                    if (win?.DataContext is IAsyncDisposable disp)
                    {
                        try { disp.DisposeAsync().AsTask().Wait(500); } catch { }
                    }
                }
                System.Environment.Exit(0);
                return;
            }
        }

        _singleInstanceMutex = new Mutex(true, @"Local\VortuVPNDesktopUI", out bool createdNew);
        _ownsSingleInstanceMutex = createdNew;
        if (!createdNew)
        {
            System.Windows.MessageBox.Show(
                "VortuVPN is already running (check the Windows System Tray near the clock).",
                "VortuVPN",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            Shutdown();
            return;
        }

        base.OnStartup(e);
        new MainWindow().Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        if (_ownsSingleInstanceMutex)
        {
            try { _singleInstanceMutex?.ReleaseMutex(); } catch { }
            _ownsSingleInstanceMutex = false;
        }
        _singleInstanceMutex?.Dispose();
        _singleInstanceMutex = null;
        base.OnExit(e);
    }
}
