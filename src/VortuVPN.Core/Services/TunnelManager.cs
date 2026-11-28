using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using VortuVPN.Core.Models;
using VortuVPN.Core.Native;

namespace VortuVPN.Core.Services;

public sealed class TunnelManager : IAsyncDisposable
{
    private readonly CoreIpcClient _ipc = new();
    private readonly Win32JobObject _job = new();
    private readonly string _coreExePath;

    private Process? _coreProcess;
    private bool _launchedOwnedProcess;
    private bool _firewallFallbackArmed;

    public event Action<string>? LogReceived;
    public CoreIpcClient Ipc => _ipc;
    public bool DesiredConnected { get; private set; }
    public VpnProfile? ActiveProfile { get; private set; }

    public void ClearDesiredConnected()
    {
        DesiredConnected = false;
        ActiveProfile = null;
    }

    public TunnelManager(string? coreExePath = null)
    {
        _coreExePath = coreExePath ?? Path.Combine(AppContext.BaseDirectory, "vortuvpn-core.exe");
    }

    public async Task<string> GetServiceStatusAsync(CancellationToken ct = default)
    {
        if (!File.Exists(_coreExePath)) return "BinaryMissing";
        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = _coreExePath,
                    Arguments = "service status",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            proc.Start();
            string stdout = (await proc.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false)).Trim();
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            return string.IsNullOrWhiteSpace(stdout) ? "NotInstalled" : stdout;
        }
        catch
        {
            return "Unknown";
        }
    }

    public async Task InstallServiceAsync(CancellationToken ct = default)
    {
        if (!File.Exists(_coreExePath))
            throw new FileNotFoundException("vortuvpn-core.exe not found.", _coreExePath);

        Log("Installing VortuVPNCore Windows Service (LocalSystem)...");
        await RunElevatedCoreCommandAsync("service install", ct).ConfigureAwait(false);
        for (int i = 0; i < 20; i++)
        {
            if (await IsPipeReachableAsync(ct).ConfigureAwait(false))
            {
                Log("VortuVPNCore Windows Service is active and ready (zero UAC from now on).");
                return;
            }
            await Task.Delay(200, ct).ConfigureAwait(false);
        }
    }

    public async Task UninstallServiceAsync(CancellationToken ct = default)
    {
        if (!File.Exists(_coreExePath)) return;
        Log("Uninstalling VortuVPNCore Windows Service...");
        await RunElevatedCoreCommandAsync("service uninstall", ct).ConfigureAwait(false);
        Log("VortuVPNCore Windows Service removed.");
    }

    public async Task EnsureCoreRunningAsync(bool requireTunnelPrivileges = false, CancellationToken ct = default)
    {
        if (await IsPipeReachableAsync(ct).ConfigureAwait(false))
        {
            if (!requireTunnelPrivileges)
            {
                return;
            }

            try
            {
                var st = await _ipc.GetStatusAsync(ct).ConfigureAwait(false);
                if (st.IsElevated || st.RunningAsService || Win32Network.IsRunningElevated())
                {
                    return;
                }

                // Non-elevated helper core is running (e.g. spawned earlier for keygen/proxy).
                // Shut it down cleanly so we can launch an elevated core/service capable of creating Wintun.
                Log("Restarting vortuvpn-core with administrator privileges for Wintun tunnel...");
                try { await _ipc.ShutdownCoreAsync(ct).ConfigureAwait(false); } catch { }

                if (_coreProcess is { HasExited: false })
                {
                    try { _coreProcess.Kill(entireProcessTree: true); } catch { }
                    _coreProcess.Dispose();
                    _coreProcess = null;
                }

                for (int i = 0; i < 20; i++)
                {
                    if (!await IsPipeReachableAsync(ct).ConfigureAwait(false)) break;
                    await Task.Delay(120, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                Log($"[warn] Existing IPC helper pipe reset: {ex.Message}");
            }
        }

        if (!File.Exists(_coreExePath))
        {
            throw new FileNotFoundException(
                $"Tunnel engine binary not found at '{_coreExePath}'. Run build.ps1 to compile Go core.",
                _coreExePath);
        }

        // If the Windows Service is already installed, start/wait for it instead of spawning a duplicate process
        string svcStatus = await GetServiceStatusAsync(ct).ConfigureAwait(false);
        if (string.Equals(svcStatus, "Running", StringComparison.OrdinalIgnoreCase))
        {
            if (await WaitForPipeAsync(ct).ConfigureAwait(false)) return;
            throw new TimeoutException("VortuVPNCore service is Running but Named Pipe IPC did not respond.");
        }
        if (string.Equals(svcStatus, "Stopped", StringComparison.OrdinalIgnoreCase))
        {
            Log("Starting installed VortuVPNCore background service...");
            await RunElevatedCoreCommandAsync("service start", ct).ConfigureAwait(false);
            if (await WaitForPipeAsync(ct).ConfigureAwait(false)) return;
            throw new TimeoutException("Timed out waiting for VortuVPNCore Windows Service Named Pipe IPC.");
        }

        bool isAdmin = Win32Network.IsRunningElevated();
        if (requireTunnelPrivileges && !isAdmin)
        {
            Log("Requesting UAC elevation to ensure VortuVPNCore background service (LocalSystem) is active...");
            try
            {
                var psiInstall = new ProcessStartInfo
                {
                    FileName = _coreExePath,
                    Arguments = "service install",
                    WorkingDirectory = Path.GetDirectoryName(_coreExePath) ?? AppContext.BaseDirectory,
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using var pInstall = Process.Start(psiInstall);
                pInstall?.WaitForExit(6000);

                var psiStart = new ProcessStartInfo
                {
                    FileName = _coreExePath,
                    Arguments = "service start",
                    WorkingDirectory = Path.GetDirectoryName(_coreExePath) ?? AppContext.BaseDirectory,
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using var pStart = Process.Start(psiStart);
                pStart?.WaitForExit(6000);

                if (await WaitForPipeAsync(ct).ConfigureAwait(false))
                {
                    Log("VortuVPNCore Windows Service (LocalSystem) active and connected.");
                    return;
                }
            }
            catch (Exception ex)
            {
                Log($"[notice] Service auto-elevation: {ex.Message}, falling back to elevated process...");
            }

            // Fallback: portable elevated process
            Log("Launching elevated portable core process...");
            _coreProcess = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = _coreExePath,
                    WorkingDirectory = Path.GetDirectoryName(_coreExePath) ?? AppContext.BaseDirectory,
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                }
            };
            _coreProcess.Start();
            _launchedOwnedProcess = true;
        }
        else
        {
            Log($"Starting Go Wintun core: {_coreExePath}");
            _coreProcess = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = _coreExePath,
                    WorkingDirectory = Path.GetDirectoryName(_coreExePath) ?? AppContext.BaseDirectory,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                },
                EnableRaisingEvents = true
            };
            _coreProcess.OutputDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data)) Log($"[core] {e.Data}");
            };
            _coreProcess.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data)) Log($"[core:err] {e.Data}");
            };
            _coreProcess.Start();
            _coreProcess.BeginOutputReadLine();
            _coreProcess.BeginErrorReadLine();
            _job.TryAttach(_coreProcess);
            _launchedOwnedProcess = true;
        }

        if (!await WaitForPipeAsync(ct).ConfigureAwait(false))
        {
            throw new TimeoutException("Timed out waiting for vortuvpn-core Named Pipe IPC to become ready.");
        }
        Log("Connected to vortuvpn-core Named Pipe IPC.");
    }

    public async Task<TunnelStatus> ConnectAsync(
        VpnProfile profile,
        bool enableKillSwitch,
        bool threatShieldEnabled = true,
        IEnumerable<string>? blockedApps = null,
        IEnumerable<string>? vpnOnlyApps = null,
        IEnumerable<string>? customBlockedDomains = null,
        CancellationToken ct = default)
    {
        await EnsureCoreRunningAsync(requireTunnelPrivileges: true, ct).ConfigureAwait(false);
        Log($"Connecting profile '{profile.Name}' -> {profile.Endpoint} (MTU {profile.Mtu}, Obfs={!string.IsNullOrWhiteSpace(profile.ObfsKey)})...");

        try
        {
            await _ipc.SetShieldAsync(threatShieldEnabled, customBlockedDomains ?? [], ct).ConfigureAwait(false);
            if (blockedApps is not null || vpnOnlyApps is not null)
            {
                await _ipc.SetAppGuardAsync(blockedApps ?? [], vpnOnlyApps ?? [], ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            Log($"[warn] Pre-connect protection sync note: {ex.Message}");
        }

        var status = await _ipc.ConnectAsync(profile, enableKillSwitch, "VortuVPN0", threatShieldEnabled, ct).ConfigureAwait(false);
        if (string.Equals(status.State, "Connected", StringComparison.OrdinalIgnoreCase))
        {
            ActiveProfile = profile;
            DesiredConnected = true;
        }
        else
        {
            ActiveProfile = null;
            DesiredConnected = false;
        }

        if (enableKillSwitch && status.WfpKillSwitchActive)
        {
            Log("Kernel WFP Kill-Switch armed by vortuvpn-core (IPv4 + IPv6 leak protection active).");
        }
        else if (enableKillSwitch && !status.WfpKillSwitchActive && Win32Network.IsRunningElevated() && !string.IsNullOrWhiteSpace(status.EndpointResolvedIp))
        {
            int fallbackPort = profile.IsOpenVpn ? 1194 : 51820;
            int port = ParsePort(profile.Endpoint, fallbackPort);
            string proto = (profile.IsOpenVpn && OpenVpnConfigParser.IsTcp(profile.OvpnConfig)) ? "TCP" : "UDP";
            string effectiveCidr = string.IsNullOrWhiteSpace(status.TunnelIpv4) ? profile.AddressCidr : status.TunnelIpv4;
            await Win32Network.EnableFirewallFallbackAsync(status.EndpointResolvedIp, port, ToHostCidr(effectiveCidr), proto, ct).ConfigureAwait(false);
            _firewallFallbackArmed = true;
            Log($"Firewall fallback Kill-Switch armed ({status.EndpointResolvedIp}:{port}/{proto}).");
        }
        else if (enableKillSwitch && !status.WfpKillSwitchActive)
        {
            Log("[warn] WFP Kill-Switch could not be armed on this session; ensure VortuVPN.Wfp.dll is present and core runs elevated/service.");
        }

        return status;
    }

    public async Task<TunnelStatus> DisconnectAsync(CancellationToken ct = default)
    {
        DesiredConnected = false;
        ActiveProfile = null;
        Log("Disconnecting tunnel...");

        try
        {
            return await _ipc.DisconnectAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            if (_firewallFallbackArmed)
            {
                await Win32Network.DisableFirewallFallbackAsync(ct).ConfigureAwait(false);
                _firewallFallbackArmed = false;
            }
        }
    }

    public async Task<TunnelStatus?> TryPollTelemetryAsync(CancellationToken ct = default)
    {
        if (!await IsPipeReachableAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        var status = await _ipc.GetStatusAsync(ct).ConfigureAwait(false);
        if (string.Equals(status.State, "Connected", StringComparison.OrdinalIgnoreCase) &&
            Win32Network.TryGetInterfaceCounters(status.AdapterName, out var counters))
        {
            if (counters.RxBytes > status.RxBytes) status.RxBytes = counters.RxBytes;
            if (counters.TxBytes > status.TxBytes) status.TxBytes = counters.TxBytes;
        }
        return status;
    }

    public async Task<VpnProfile?> RaceFastestProfileAsync(IEnumerable<VpnProfile> profiles, CancellationToken ct = default)
    {
        var list = profiles.ToList();
        if (list.Count == 0) return null;

        bool canHandshakeProbe = await IsPipeReachableAsync(ct).ConfigureAwait(false);
        if (!canHandshakeProbe)
        {
            try
            {
                await EnsureCoreRunningAsync(requireTunnelPrivileges: false, ct).ConfigureAwait(false);
                canHandshakeProbe = true;
            }
            catch
            {
                canHandshakeProbe = false;
            }
        }

        async Task<double?> ProbeProfileOnceAsync(VpnProfile p)
        {
            try
            {
                if (!p.IsOpenVpn && canHandshakeProbe && !string.IsNullOrWhiteSpace(p.PrivateKey) && !string.IsNullOrWhiteSpace(p.PeerPublicKey))
                {
                    var hs = await _ipc.ProbeHandshakeAsync(p, ct).ConfigureAwait(false);
                    return hs.Reachable ? Math.Max(1.0, Math.Round(hs.LatencyMs, 0)) : null;
                }
                if (p.IsOpenVpn)
                {
                    bool isTcpOvpn = OpenVpnConfigParser.IsTcp(p.OvpnConfig);
                    return isTcpOvpn
                        ? await VpnGateDirectoryService.ProbeOpenVpnTcpDaemonAsync(p.Endpoint, p.OvpnConfig, 2600, ct).ConfigureAwait(false)
                        : await VpnGateDirectoryService.ProbeOpenVpnUdpDaemonAsync(p.Endpoint, p.OvpnConfig, 2200, ct).ConfigureAwait(false);
                }
                return await MeasureEndpointLatencyAsync(p.Endpoint, preferTcpPort: false, ct).ConfigureAwait(false);
            }
            catch
            {
                return null;
            }
        }

        using var sem = new SemaphoreSlim(8, 8);
        var tasks = list.Select(async p =>
        {
            await sem.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                p.LastLatencyMs = await ProbeProfileOnceAsync(p).ConfigureAwait(false);
                return p;
            }
            finally
            {
                sem.Release();
            }
        });
        var measured = await Task.WhenAll(tasks).ConfigureAwait(false);
        var candidates = measured
            .Where(p => p.LastLatencyMs.HasValue)
            .OrderBy(p => p.LastLatencyMs!.Value)
            .ToList();

        if (candidates.Count == 0) return null;

        // Multi-sample verification on top finalists: eliminates lucky 1-packet spikes and high-jitter relays.
        var finalists = candidates.Take(5).ToList();
        var finalistTasks = finalists.Select(async p =>
        {
            double first = p.LastLatencyMs!.Value;
            double? second = await ProbeProfileOnceAsync(p).ConfigureAwait(false);
            if (second.HasValue)
            {
                double avg = (first + second.Value) * 0.5;
                double jitterPenalty = Math.Abs(second.Value - first) * 0.25;
                p.LastLatencyMs = Math.Max(1.0, Math.Round(avg, 0));
                return (Profile: p, ScoreMs: avg + jitterPenalty, Confirmed: true);
            }
            p.LastLatencyMs = null; // Dropped on 2nd probe -> unstable/dead
            return (Profile: p, ScoreMs: double.MaxValue, Confirmed: false);
        });

        var verified = await Task.WhenAll(finalistTasks).ConfigureAwait(false);
        var bestVerified = verified
            .Where(x => x.Confirmed)
            .OrderBy(x => x.ScoreMs)
            .Select(x => x.Profile)
            .FirstOrDefault();

        return bestVerified ?? candidates.FirstOrDefault(p => p.LastLatencyMs.HasValue);
    }

    public static async Task<double?> MeasureEndpointLatencyAsync(string endpoint, bool preferTcpPort = false, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(endpoint)) return null;
        int colon = endpoint.LastIndexOf(':');
        string host = colon > 0 ? endpoint[..colon].Trim('[', ']') : endpoint;
        int port = colon > 0 && int.TryParse(endpoint[(colon + 1)..], out int parsedPort) ? parsedPort : 443;

        try
        {
            var addrs = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
            var ip = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
            if (ip is null) return null;

            if (preferTcpPort)
            {
                // Strict TCP probe to the EXACT destination port.
                // If the VPN port is closed, firewalled, or drops SYN, the server is NOT reachable.
                // Never fall through to ICMP ping or arbitrary port 443 — no fake reachability.
                var swTcp = Stopwatch.StartNew();
                using var tcpDirect = new TcpClient();
                using var linkedTcp = CancellationTokenSource.CreateLinkedTokenSource(ct);
                linkedTcp.CancelAfter(1500);
                await tcpDirect.ConnectAsync(ip, port, linkedTcp.Token).ConfigureAwait(false);
                swTcp.Stop();
                return Math.Round(Math.Max(1.0, swTcp.Elapsed.TotalMilliseconds), 0);
            }

            // UDP (WireGuard): probe host reachability via ICMP ping.
            using var ping = new System.Net.NetworkInformation.Ping();
            for (int attempt = 0; attempt < 2; attempt++)
            {
                ct.ThrowIfCancellationRequested();
                using var reg = ct.Register(() => ping.SendAsyncCancel());
                var reply = await ping.SendPingAsync(ip, 1200).ConfigureAwait(false);
                if (reply.Status == System.Net.NetworkInformation.IPStatus.Success)
                    return Math.Max(1.0, reply.RoundtripTime);
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private async Task<bool> WaitForPipeAsync(CancellationToken ct)
    {
        for (int i = 0; i < 35; i++)
        {
            if (await IsPipeReachableAsync(ct).ConfigureAwait(false)) return true;
            await Task.Delay(150, ct).ConfigureAwait(false);
        }
        return false;
    }

    private async Task RunElevatedCoreCommandAsync(string args, CancellationToken ct)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = _coreExePath,
                Arguments = args,
                WorkingDirectory = Path.GetDirectoryName(_coreExePath) ?? AppContext.BaseDirectory,
                UseShellExecute = true,
                Verb = Win32Network.IsRunningElevated() ? string.Empty : "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            }
        };
        proc.Start();
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        if (proc.ExitCode != 0)
        {
            throw new InvalidOperationException($"Command 'vortuvpn-core {args}' exited with code {proc.ExitCode}.");
        }
    }

    public static async Task<bool> IsPipeReachableAsync(CancellationToken ct)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", "VortuVPNCore", PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(250, ct).ConfigureAwait(false);
            return pipe.IsConnected;
        }
        catch
        {
            return false;
        }
    }

    private static int ParsePort(string endpoint, int fallback)
    {
        int idx = endpoint.LastIndexOf(':');
        return (idx > 0 && int.TryParse(endpoint[(idx + 1)..], out int port)) ? port : fallback;
    }

    private static string ToHostCidr(string cidr)
    {
        string ipOnly = cidr.Split('/')[0];
        return IPAddress.TryParse(ipOnly, out var ip) ? $"{ip}/32" : "10.66.66.0/24";
    }

    private void Log(string msg) => LogReceived?.Invoke($"[{DateTime.Now:HH:mm:ss}] {msg}");

    public async ValueTask DisposeAsync()
    {
        DesiredConnected = false;
        using var disposeCts = new CancellationTokenSource(TimeSpan.FromSeconds(1.8));
        try
        {
            if (_firewallFallbackArmed)
            {
                await Win32Network.DisableFirewallFallbackAsync(disposeCts.Token).ConfigureAwait(false);
                _firewallFallbackArmed = false;
            }
            if (await IsPipeReachableAsync(disposeCts.Token).ConfigureAwait(false))
            {
                var st = await _ipc.GetStatusAsync(disposeCts.Token).ConfigureAwait(false);
                if (_launchedOwnedProcess)
                {
                    await _ipc.ShutdownCoreAsync(disposeCts.Token).ConfigureAwait(false);
                }
                else if (string.Equals(st.State, "Connected", StringComparison.OrdinalIgnoreCase))
                {
                    await _ipc.DisconnectAsync(disposeCts.Token).ConfigureAwait(false);
                }
            }
        }
        catch
        {
            // Best-effort cleanup on shutdown
        }

        if (_launchedOwnedProcess && _coreProcess is { HasExited: false })
        {
            try
            {
                _coreProcess.Kill(entireProcessTree: true);
            }
            catch
            {
                // Ignore if elevated process cannot be killed directly; shutdown IPC above handles it
            }
        }
        _coreProcess?.Dispose();
        _ipc.Dispose();
        _job.Dispose();
    }
}
