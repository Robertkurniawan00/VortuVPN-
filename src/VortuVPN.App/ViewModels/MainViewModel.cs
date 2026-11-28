using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using VortuVPN.Core.Models;
using VortuVPN.Core.Native;
using VortuVPN.Core.Services;

namespace VortuVPN.App.ViewModels;

public sealed class MainViewModel : ObservableObject, IAsyncDisposable
{
    private readonly ProfileStore _store = new();
    private readonly ProtectionStore _protectionStore = new();
    private readonly SmartProtectionSettings _protection;
    private readonly TunnelManager _tunnel = new();
    private readonly CancellationTokenSource _cts = new();

    private string _tunnelState = "Disconnected";
    private string _publicIp = "-";
    private string _publicGeo = "-";
    private string _warpBadge = "Direct";
    private string _adapterInfo = "Wintun Layer-3 (Standby)";
    private string _serviceStatusText = "Checking...";
    private string _rxRateText = "0.00 Mbps";
    private string _txRateText = "0.00 Mbps";
    private string _totalTrafficText = "0.0 MB ↓ / 0.0 MB ↑";
    private string _uptimeText = "00:00:00";
    private string _rttText = "- ms";
    private string _proxyBridgeText = "Ext Proxy: Standby (:10808)";
    private string _lastErrorText = string.Empty;
    private int _probeTickCounter;
    private int _reconnectAttempts;
    private DateTime _nextReconnectUtc = DateTime.MinValue;
    private bool _killSwitchEnabled = true;
    private bool _autoReconnectEnabled = true;
    private bool _threatShieldEnabled = true;
    private bool _appGuardEnabled = true;
    private int _busyCount;
    private VpnProfile? _selectedProfile;
    private CancellationTokenSource? _ipRefreshCts;
    private CancellationTokenSource? _connectAttemptCts;
    private bool _disposed;

    // Smart App Control & WFP App Guard / Threat Shield state
    private string _smartAppAuditText = "Auditing Windows Smart App Control & binary signatures...";
    private string _appGuardSummary = "Standby (0 kernel filters)";
    private string _appGuardRulesText = "No apps configured. Add a .exe below to block or lock to VPN.";
    private string _shieldSummary = "Standby";
    private string _shieldRecentText = "No blocked threat/tracker hits recorded yet.";
    private string _customBlockedDomainsText = string.Empty;

    // Speedtest & Diagnostics
    private string _speedDownText = "- Mbps";
    private string _speedUpText = "- Mbps";
    private string _speedPingText = "- ms";
    private string _speedProgressText = "Measure download, upload, and latency via Cloudflare Edge.";
    private string _streamingAuditText = "Run audit to verify Netflix, YouTube 4K, Disney+ & Twitch reachability.";
    private string _routeTableText = string.Empty;
    private string _dnsSummaryText = "Click 'Check DNS Resolvers' to inspect active DNS servers.";

    // Self-hosted Wizard
    private string _serverPublicIp = "203.0.113.10";
    private string _serverPortText = "51820";
    private string _serverWanIface = "eth0";
    private string _serverObfsKey = string.Empty;
    private string _generatedServerJson = string.Empty;
    private string _generatedDeployCmds = string.Empty;

    // Import & Online Auto-Discovery
    private string _importProfileName = string.Empty;
    private string _importSubscriptionUrl = string.Empty;
    private string _importConfText = string.Empty;
    private string _importOvpnUsername = string.Empty;
    private string _importOvpnPassword = string.Empty;
    private string _discoveryQuery = string.Empty;
    private string _discoveryStatusText = "Search public relays by country, protocol, or URL.";

    public event Action<string, string>? StatusNotificationRequested;

    public ObservableCollection<VpnProfile> Profiles { get; } = [];
    public ObservableCollection<string> Logs { get; } = [];

    public MainViewModel()
    {
        _tunnel.LogReceived += AppendLog;
        _protection = _protectionStore.Load();
        _threatShieldEnabled = _protection.ThreatShieldEnabled;
        _appGuardEnabled = _protection.AppGuardEnabled;
        _customBlockedDomainsText = string.Join(", ", _protection.CustomBlockedDomains);

        foreach (var p in _store.LoadAll())
        {
            if (string.IsNullOrWhiteSpace(p.CountryCode))
            {
                p.CountryCode = p.ResolveCountryCode();
            }
            Profiles.Add(p);
        }
        Profiles.CollectionChanged += (_, _) =>
        {
            _catalogSyncedToCore = false;
            OnPropertyChanged(nameof(HasNoProfiles));
            OnPropertyChanged(nameof(HeroSubText));
        };

        Action<Exception> onErr = ex => AppendLog($"[error] {ex.Message}");

        ConnectToggleCommand = new AsyncRelayCommand(ToggleConnectAsync, () => !IsBusy || IsConnected || IsConnecting, onErr);
        RefreshIpCommand = new AsyncRelayCommand(RefreshPublicIpAsync, null, onErr);
        ProvisionFleetCommand = new AsyncRelayCommand(ProvisionFleetAsync, () => !IsBusy, onErr);
        ProvisionOpenVpnFleetCommand = new AsyncRelayCommand(ProvisionOpenVpnFleetAsync, () => !IsBusy, onErr);
        DiscoverOnlineConfigsCommand = new AsyncRelayCommand(DiscoverOnlineConfigsAsync, () => !IsBusy, onErr);
        RaceNodesCommand = new AsyncRelayCommand(RaceNodesAsync, () => !IsBusy && Profiles.Count > 0, onErr);
        ImportUrlCommand = new AsyncRelayCommand(ImportFromUrlAsync, () => !IsBusy, onErr);
        BrowseConfigFileCommand = new RelayCommand(BrowseConfigFile);
        ImportConfCommand = new RelayCommand(ImportConf);
        ExportConfCommand = new RelayCommand(ExportSelectedConf, () => SelectedProfile is not null);
        DeleteProfileCommand = new RelayCommand(DeleteSelectedProfile, () => SelectedProfile is not null && !IsConnected);
        RunSpeedTestCommand = new AsyncRelayCommand(RunSpeedTestAsync, () => !IsBusy, onErr);
        RunStreamingAuditCommand = new AsyncRelayCommand(RunStreamingAuditAsync, () => !IsBusy, onErr);
        CheckDnsCommand = new RelayCommand(CheckDnsResolvers);
        RefreshRoutesCommand = new AsyncRelayCommand(RefreshRoutesAsync, null, onErr);
        GenerateServerBundleCommand = new AsyncRelayCommand(GenerateServerBundleAsync, () => !IsBusy, onErr);
        InstallServiceCommand = new AsyncRelayCommand(InstallServiceAsync, () => !IsBusy, onErr);
        UninstallServiceCommand = new AsyncRelayCommand(UninstallServiceAsync, () => !IsBusy, onErr);
        ApplyIdBypassPresetCommand = new RelayCommand(ApplyIndonesiaBypassPreset, () => SelectedProfile is not null);
        ApplyStreamingBypassPresetCommand = new RelayCommand(ApplyStreamingBypassPreset, () => SelectedProfile is not null);
        ClearBypassDomainsCommand = new RelayCommand(ClearBypassDomains, () => SelectedProfile is not null);

        AddBlockedAppCommand = new AsyncRelayCommand(() => AddAppGuardExeAsync(vpnOnly: false), null, onErr);
        AddVpnOnlyAppCommand = new AsyncRelayCommand(() => AddAppGuardExeAsync(vpnOnly: true), null, onErr);
        ClearAppGuardCommand = new AsyncRelayCommand(ClearAppGuardAsync, null, onErr);
        ApplyShieldDomainsCommand = new AsyncRelayCommand(SyncShieldToCoreAsync, null, onErr);
        AuditSmartAppCommand = new RelayCommand(RunSmartAppAudit);
        UnblockMotwCommand = new RelayCommand(ClearMotwFromBinaries);

        SelectedProfile = Profiles.FirstOrDefault();
        RefreshAppGuardText();
        RunSmartAppAudit();

        AppendLog($"[{DateTime.Now:HH:mm:ss}] VortuVPN initialized (Admin={Win32Network.IsRunningElevated()}, Profiles={Profiles.Count}).");
        CheckDnsResolvers();
        _ = RefreshServiceStatusAsync();
        _ = SyncProtectionOnStartupAsync();
        _ = StartTelemetryLoopAsync(_cts.Token);
        _ = RefreshPublicIpAsync();
        _ = VerifySavedNodesOnStartupAsync(_cts.Token);
    }

    public AsyncRelayCommand ConnectToggleCommand { get; }
    public AsyncRelayCommand RefreshIpCommand { get; }
    public AsyncRelayCommand ProvisionFleetCommand { get; }
    public AsyncRelayCommand ProvisionOpenVpnFleetCommand { get; }
    public AsyncRelayCommand DiscoverOnlineConfigsCommand { get; }
    public AsyncRelayCommand RaceNodesCommand { get; }
    public AsyncRelayCommand ImportUrlCommand { get; }
    public RelayCommand BrowseConfigFileCommand { get; }
    public RelayCommand ImportConfCommand { get; }
    public RelayCommand ExportConfCommand { get; }
    public RelayCommand DeleteProfileCommand { get; }
    public AsyncRelayCommand RunSpeedTestCommand { get; }
    public AsyncRelayCommand RunStreamingAuditCommand { get; }
    public RelayCommand CheckDnsCommand { get; }
    public AsyncRelayCommand RefreshRoutesCommand { get; }
    public AsyncRelayCommand GenerateServerBundleCommand { get; }
    public AsyncRelayCommand InstallServiceCommand { get; }
    public AsyncRelayCommand UninstallServiceCommand { get; }
    public RelayCommand ApplyIdBypassPresetCommand { get; }
    public RelayCommand ApplyStreamingBypassPresetCommand { get; }
    public RelayCommand ClearBypassDomainsCommand { get; }
    public AsyncRelayCommand AddBlockedAppCommand { get; }
    public AsyncRelayCommand AddVpnOnlyAppCommand { get; }
    public AsyncRelayCommand ClearAppGuardCommand { get; }
    public AsyncRelayCommand ApplyShieldDomainsCommand { get; }
    public RelayCommand AuditSmartAppCommand { get; }
    public RelayCommand UnblockMotwCommand { get; }

    public string TunnelState
    {
        get => _tunnelState;
        set
        {
            if (SetProperty(ref _tunnelState, value))
            {
                OnPropertyChanged(nameof(IsConnected));
                OnPropertyChanged(nameof(IsConnecting));
                OnPropertyChanged(nameof(IsError));
                OnPropertyChanged(nameof(ConnectButtonLabel));
                OnPropertyChanged(nameof(HeroTitleText));
                OnPropertyChanged(nameof(HeroSubText));
                ConnectToggleCommand?.RaiseCanExecuteChanged();
                DeleteProfileCommand?.RaiseCanExecuteChanged();
            }
        }
    }

    public bool HasNoProfiles => Profiles.Count == 0;
    public bool IsConnected => string.Equals(TunnelState, "Connected", StringComparison.OrdinalIgnoreCase);
    public bool IsConnecting => string.Equals(TunnelState, "Connecting", StringComparison.OrdinalIgnoreCase);
    public bool IsError => string.Equals(TunnelState, "Error", StringComparison.OrdinalIgnoreCase);
    public string ConnectButtonLabel => IsConnected ? "Disconnect" : (IsConnecting ? "Connecting..." : "Connect");
    public string HeroTitleText => IsConnected ? "Protected" : (IsConnecting ? "Connecting..." : (IsError ? "Connection Failed" : "Not Connected"));
    public string HeroSubText => IsError && !string.IsNullOrWhiteSpace(_lastErrorText)
        ? _lastErrorText
        : (IsConnected
            ? $"{_tunnel.ActiveProfile?.Name ?? SelectedProfile?.Name ?? "VPN Active"}"
            : (SelectedProfile is null ? "Add a server to start" : $"Ready · {SelectedProfile.Name}"));
    public string PublicIp { get => _publicIp; set { if (SetProperty(ref _publicIp, value)) OnPropertyChanged(nameof(IpSummaryPill)); } }
    public string PublicGeo { get => _publicGeo; set { if (SetProperty(ref _publicGeo, value)) OnPropertyChanged(nameof(IpSummaryPill)); } }
    public string IpSummaryPill => PublicIp == "-" ? "Checking IP..." : $"{PublicIp}  ·  {PublicGeo}";
    public string WarpBadge { get => _warpBadge; set => SetProperty(ref _warpBadge, value); }
    public string AdapterInfo { get => _adapterInfo; set => SetProperty(ref _adapterInfo, value); }
    public string ServiceStatusText { get => _serviceStatusText; set => SetProperty(ref _serviceStatusText, value); }
    public string RxRateText { get => _rxRateText; set => SetProperty(ref _rxRateText, value); }
    public string TxRateText { get => _txRateText; set => SetProperty(ref _txRateText, value); }
    public string TotalTrafficText { get => _totalTrafficText; set => SetProperty(ref _totalTrafficText, value); }
    public string UptimeText { get => _uptimeText; set => SetProperty(ref _uptimeText, value); }
    public string RttText { get => _rttText; set => SetProperty(ref _rttText, value); }
    public string ProxyBridgeText { get => _proxyBridgeText; set => SetProperty(ref _proxyBridgeText, value); }
    public bool AutoReconnectEnabled { get => _autoReconnectEnabled; set => SetProperty(ref _autoReconnectEnabled, value); }

    public bool ThreatShieldEnabled
    {
        get => _threatShieldEnabled;
        set
        {
            if (SetProperty(ref _threatShieldEnabled, value))
            {
                _protection.ThreatShieldEnabled = value;
                _protectionStore.Save(_protection);
                _ = SyncShieldToCoreAsync();
            }
        }
    }

    public bool AppGuardEnabled
    {
        get => _appGuardEnabled;
        set
        {
            if (SetProperty(ref _appGuardEnabled, value))
            {
                _protection.AppGuardEnabled = value;
                _protectionStore.Save(_protection);
                _ = SyncAppGuardToCoreAsync();
            }
        }
    }

    public string SmartAppAuditText { get => _smartAppAuditText; set => SetProperty(ref _smartAppAuditText, value); }
    public string AppGuardSummary { get => _appGuardSummary; set => SetProperty(ref _appGuardSummary, value); }
    public string AppGuardRulesText { get => _appGuardRulesText; set => SetProperty(ref _appGuardRulesText, value); }
    public string ShieldSummary { get => _shieldSummary; set => SetProperty(ref _shieldSummary, value); }
    public string ShieldRecentText { get => _shieldRecentText; set => SetProperty(ref _shieldRecentText, value); }
    public string CustomBlockedDomainsText
    {
        get => _customBlockedDomainsText;
        set => SetProperty(ref _customBlockedDomainsText, value);
    }

    public bool KillSwitchEnabled
    {
        get => _killSwitchEnabled;
        set
        {
            if (SetProperty(ref _killSwitchEnabled, value) && IsConnected)
            {
                _ = ApplyLiveKillSwitchAsync(value);
            }
        }
    }

    public bool IsBusy => _busyCount > 0;

    private void EnterBusy()
    {
        bool wasBusy = IsBusy;
        _busyCount++;
        if (!wasBusy) RaiseBusyChanged();
    }

    private void ExitBusy()
    {
        if (_busyCount > 0) _busyCount--;
        if (!IsBusy) RaiseBusyChanged();
    }

    private void RaiseBusyChanged()
    {
        OnPropertyChanged(nameof(IsBusy));
        ConnectToggleCommand.RaiseCanExecuteChanged();
        ProvisionFleetCommand.RaiseCanExecuteChanged();
        ProvisionOpenVpnFleetCommand.RaiseCanExecuteChanged();
        DiscoverOnlineConfigsCommand.RaiseCanExecuteChanged();
        RaceNodesCommand.RaiseCanExecuteChanged();
        ImportUrlCommand.RaiseCanExecuteChanged();
        RunSpeedTestCommand.RaiseCanExecuteChanged();
        RunStreamingAuditCommand.RaiseCanExecuteChanged();
        GenerateServerBundleCommand.RaiseCanExecuteChanged();
        InstallServiceCommand.RaiseCanExecuteChanged();
        UninstallServiceCommand.RaiseCanExecuteChanged();
    }

    public VpnProfile? SelectedProfile
    {
        get => _selectedProfile;
        set
        {
            if (SetProperty(ref _selectedProfile, value))
            {
                DeleteProfileCommand?.RaiseCanExecuteChanged();
                ExportConfCommand?.RaiseCanExecuteChanged();
                ApplyIdBypassPresetCommand?.RaiseCanExecuteChanged();
                ApplyStreamingBypassPresetCommand?.RaiseCanExecuteChanged();
                ClearBypassDomainsCommand?.RaiseCanExecuteChanged();
                OnPropertyChanged(nameof(SelectedBypassLan));
                OnPropertyChanged(nameof(SelectedObfsKey));
                OnPropertyChanged(nameof(SelectedBypassDomainsText));
                OnPropertyChanged(nameof(SelectedDnsPreset));
                OnPropertyChanged(nameof(SelectedMtuPreset));
                OnPropertyChanged(nameof(HeroSubText));
            }
        }
    }

    public bool SelectedBypassLan
    {
        get => SelectedProfile?.BypassLan ?? true;
        set
        {
            if (SelectedProfile is null)
            {
                OnPropertyChanged();
                return;
            }
            if (SelectedProfile.BypassLan == value) return;
            SelectedProfile.BypassLan = value;
            _store.SaveAll(Profiles);
            OnPropertyChanged();
            _ = ApplyLiveBypassLanAsync(value);
        }
    }

    private async Task ApplyLiveBypassLanAsync(bool allowLan)
    {
        try
        {
            if (!await TunnelManager.IsPipeReachableAsync(_cts.Token)) return;
            var st = await _tunnel.Ipc.SetBypassLanAsync(allowLan, _cts.Token);
            ApplyTunnelStatus(st);
            AppendLog($"LAN bypass {(allowLan ? "enabled" : "strictly blocked")} across proxy & WFP.");
        }
        catch (Exception ex)
        {
            AppendLog($"[warn] Could not update live LAN policy: {ex.Message}");
        }
    }

    public string SelectedObfsKey
    {
        get => SelectedProfile?.ObfsKey ?? string.Empty;
        set
        {
            if (SelectedProfile is null || SelectedProfile.ObfsKey == value) return;
            SelectedProfile.ObfsKey = value.Trim();
            _store.SaveAll(Profiles);
            OnPropertyChanged();
        }
    }

    public string SelectedBypassDomainsText
    {
        get => SelectedProfile is null ? string.Empty : string.Join(", ", SelectedProfile.BypassDomains);
        set
        {
            if (SelectedProfile is null) return;
            var parsed = value
                .Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            SelectedProfile.BypassDomains = parsed;
            _store.SaveAll(Profiles);
            OnPropertyChanged();
        }
    }

    public IReadOnlyList<string> DnsPresetOptions { get; } =
    [
        "Cloudflare 1.1.1.1 (Fastest)",
        "Streaming DNS (ControlD Unblock)",
        "AdGuard AdBlock (94.140.14.14)",
        "Quad9 Security (9.9.9.9)",
        "Google Public (8.8.8.8)"
    ];

    public string SelectedDnsPreset
    {
        get
        {
            var primary = SelectedProfile?.DnsServers.FirstOrDefault() ?? "1.1.1.1";
            return primary switch
            {
                "76.76.2.11" => DnsPresetOptions[1],
                "94.140.14.14" => DnsPresetOptions[2],
                "9.9.9.9" => DnsPresetOptions[3],
                "8.8.8.8" => DnsPresetOptions[4],
                _ => DnsPresetOptions[0]
            };
        }
        set
        {
            if (SelectedProfile is null) return;
            SelectedProfile.DnsServers = value switch
            {
                "Streaming DNS (ControlD Unblock)" => ["76.76.2.11", "76.76.10.11"],
                "AdGuard AdBlock (94.140.14.14)" => ["94.140.14.14", "94.140.15.15"],
                "Quad9 Security (9.9.9.9)" => ["9.9.9.9", "149.112.112.112"],
                "Google Public (8.8.8.8)" => ["8.8.8.8", "8.8.4.4"],
                _ => ["1.1.1.1", "1.0.0.1"]
            };
            _store.SaveAll(Profiles);
            OnPropertyChanged();
            AppendLog($"Updated DNS resolver for '{SelectedProfile.Name}' -> {string.Join(", ", SelectedProfile.DnsServers)}");
        }
    }

    public IReadOnlyList<string> MtuPresetOptions { get; } =
    [
        "1420 (Max Fiber Speed)",
        "1380 (Balanced WARP / PPPoE)",
        "1280 (Safe Mobile / LTE)"
    ];

    public string SelectedMtuPreset
    {
        get
        {
            int mtu = SelectedProfile?.Mtu ?? 1420;
            return mtu switch
            {
                <= 1280 => MtuPresetOptions[2],
                <= 1380 => MtuPresetOptions[1],
                _ => MtuPresetOptions[0]
            };
        }
        set
        {
            if (SelectedProfile is null) return;
            SelectedProfile.Mtu = value.StartsWith("1280", StringComparison.Ordinal) ? 1280
                : value.StartsWith("1380", StringComparison.Ordinal) ? 1380
                : 1420;
            _store.SaveAll(Profiles);
            OnPropertyChanged();
            AppendLog($"Updated MTU for '{SelectedProfile.Name}' -> {SelectedProfile.Mtu}");
        }
    }

    public string SpeedDownText { get => _speedDownText; set => SetProperty(ref _speedDownText, value); }
    public string SpeedUpText { get => _speedUpText; set => SetProperty(ref _speedUpText, value); }
    public string SpeedPingText { get => _speedPingText; set => SetProperty(ref _speedPingText, value); }
    public string SpeedProgressText { get => _speedProgressText; set => SetProperty(ref _speedProgressText, value); }
    public string StreamingAuditText { get => _streamingAuditText; set => SetProperty(ref _streamingAuditText, value); }
    public string RouteTableText { get => _routeTableText; set => SetProperty(ref _routeTableText, value); }
    public string DnsSummaryText { get => _dnsSummaryText; set => SetProperty(ref _dnsSummaryText, value); }

    public string ServerPublicIp { get => _serverPublicIp; set => SetProperty(ref _serverPublicIp, value); }
    public string ServerPortText { get => _serverPortText; set => SetProperty(ref _serverPortText, value); }
    public string ServerWanIface { get => _serverWanIface; set => SetProperty(ref _serverWanIface, value); }
    public string ServerObfsKey { get => _serverObfsKey; set => SetProperty(ref _serverObfsKey, value); }
    public string GeneratedServerJson { get => _generatedServerJson; set => SetProperty(ref _generatedServerJson, value); }
    public string GeneratedDeployCmds { get => _generatedDeployCmds; set => SetProperty(ref _generatedDeployCmds, value); }

    public string ImportProfileName { get => _importProfileName; set => SetProperty(ref _importProfileName, value); }
    public string ImportSubscriptionUrl { get => _importSubscriptionUrl; set => SetProperty(ref _importSubscriptionUrl, value); }
    public string ImportConfText { get => _importConfText; set => SetProperty(ref _importConfText, value); }
    public string ImportOvpnUsername { get => _importOvpnUsername; set => SetProperty(ref _importOvpnUsername, value); }
    public string ImportOvpnPassword { get => _importOvpnPassword; set => SetProperty(ref _importOvpnPassword, value); }
    public string DiscoveryQuery { get => _discoveryQuery; set => SetProperty(ref _discoveryQuery, value); }
    public string DiscoveryStatusText { get => _discoveryStatusText; set => SetProperty(ref _discoveryStatusText, value); }

    private readonly ConcurrentDictionary<string, DateTime> _deadEndpointCooldown = new(StringComparer.OrdinalIgnoreCase);
    private int _replenishInFlight;
    private int _connectFailoverHops;

    private void MarkEndpointDead(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint)) return;
        _deadEndpointCooldown[endpoint.Trim()] = DateTime.UtcNow.AddMinutes(20);
    }

    private bool IsEndpointCoolingDown(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint)) return false;
        string key = endpoint.Trim();
        if (!_deadEndpointCooldown.TryGetValue(key, out var until)) return false;
        if (DateTime.UtcNow > until)
        {
            _deadEndpointCooldown.TryRemove(key, out _);
            return false;
        }
        return true;
    }

    private static bool IsRelayFailureFatal(string msg) =>
        msg.Contains("unreachable", StringComparison.OrdinalIgnoreCase) ||
        msg.Contains("timed out", StringComparison.OrdinalIgnoreCase) ||
        msg.Contains("AUTH_FAILED", StringComparison.OrdinalIgnoreCase) ||
        msg.Contains("Authentication failed", StringComparison.OrdinalIgnoreCase) ||
        msg.Contains("dropped internet traffic", StringComparison.OrdinalIgnoreCase) ||
        msg.Contains("data-plane", StringComparison.OrdinalIgnoreCase) ||
        msg.Contains("terminated early", StringComparison.OrdinalIgnoreCase) ||
        msg.Contains("OpenVPN exiting", StringComparison.OrdinalIgnoreCase);

    private bool HandleConnectFailure(VpnProfile? attemptedProfile, string errMsg, bool allowAutoFailover)
    {
        _lastErrorText = errMsg;

        if (attemptedProfile is not null && IsPublicAutoRelay(attemptedProfile) && IsRelayFailureFatal(errMsg))
        {
            MarkEndpointDead(attemptedProfile.Endpoint);
            Profiles.Remove(attemptedProfile);
            _store.SaveAll(Profiles);
            var nextCandidate = Profiles.FirstOrDefault(p => p.LastLatencyMs.HasValue) ?? Profiles.FirstOrDefault();
            SelectedProfile = nextCandidate;
            AppendLog($"[health] Removed dead/broken relay '{attemptedProfile.Name}' ({attemptedProfile.Endpoint}).");

            int verifiedLeft = Profiles.Count(p => p.LastLatencyMs.HasValue);
            if (verifiedLeft < 6)
            {
                _ = ReplenishLiveRelaysAsync(10, _cts.Token);
            }

            if (allowAutoFailover && AutoReconnectEnabled && nextCandidate is not null && _connectFailoverHops < 2)
            {
                _connectFailoverHops++;
                AppendLog($"[failover] Auto-failover attempt #{_connectFailoverHops} switching to '{nextCandidate.Name}'...");
                _ = Task.Run(async () =>
                {
                    await Task.Delay(600).ConfigureAwait(false);
                    if (!IsConnected && !IsConnecting && !_disposed)
                    {
                        var disp = System.Windows.Application.Current?.Dispatcher;
                        if (disp is not null)
                        {
                            await disp.InvokeAsync(() =>
                            {
                                if (ConnectToggleCommand.CanExecute(null))
                                {
                                    ConnectToggleCommand.Execute(null);
                                }
                            });
                        }
                    }
                });
                return true;
            }
        }

        _connectFailoverHops = 0;
        TunnelState = "Error";
        WarpBadge = "Direct ISP";
        OnPropertyChanged(nameof(HeroSubText));
        AppendLog($"[error] {_lastErrorText}");
        return false;
    }

    public Task ToggleConnectAsync() => ToggleConnectCoreAsync();

    private async Task ToggleConnectCoreAsync()
    {
        bool shouldDisconnect = IsConnected || IsConnecting;
        if (IsBusy && !shouldDisconnect) return;
        EnterBusy();
        VpnProfile? attemptedProfile = null;
        try
        {
            if (shouldDisconnect)
            {
                _connectFailoverHops = 0;
                _connectAttemptCts?.Cancel();
                _reconnectAttempts = 0;
                _nextReconnectUtc = DateTime.MinValue;
                await _tunnel.DisconnectAsync();
                ResetDisconnectedUi();
                CheckDnsResolvers();
                _ = RefreshRoutesAsync();
                StatusNotificationRequested?.Invoke("VortuVPN Disconnected", "Tunnel closed and WFP Kill-Switch disarmed.");
                _ = RefreshPublicIpAsync();
            }
            else
            {
                if (SelectedProfile is null)
                {
                    _connectFailoverHops = 0;
                    AppendLog("[warn] No VPN profile selected. Provision Cloudflare WARP or import a .conf first.");
                    return;
                }

                _connectAttemptCts?.Cancel();
                _connectAttemptCts?.Dispose();
                var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                _connectAttemptCts = attemptCts;

                _reconnectAttempts = 0;
                _nextReconnectUtc = DateTime.MinValue;
                _lastErrorText = string.Empty;
                attemptedProfile = SelectedProfile;
                TunnelState = "Connecting";
                WarpBadge = "Connecting...";
                var st = await _tunnel.ConnectAsync(
                    attemptedProfile,
                    KillSwitchEnabled,
                    ThreatShieldEnabled,
                    AppGuardEnabled ? _protection.BlockedApps : [],
                    AppGuardEnabled ? _protection.VpnOnlyApps : [],
                    ParseCustomDomains(CustomBlockedDomainsText),
                    attemptCts.Token);
                if (attemptCts.IsCancellationRequested)
                {
                    return;
                }
                _connectFailoverHops = 0;
                if (!string.IsNullOrWhiteSpace(st.Endpoint) &&
                    !string.Equals(st.Endpoint, attemptedProfile.Endpoint, StringComparison.OrdinalIgnoreCase))
                {
                    attemptedProfile.Endpoint = st.Endpoint;
                    _store.SaveAll(Profiles);
                    AppendLog($"Auto-failover switched to verified WireGuard endpoint: {st.Endpoint}");
                }
                ApplyTunnelStatus(st);
                CheckDnsResolvers();
                _ = RefreshRoutesAsync();
                StatusNotificationRequested?.Invoke("VortuVPN Connected", $"Active: {attemptedProfile.Name} ({attemptedProfile.Endpoint})");
                _ = RefreshPublicIpAsync();
            }
        }
        catch (OperationCanceledException) when (_connectAttemptCts?.IsCancellationRequested == true || _disposed)
        {
            // Cancelled cleanly by disconnect or shutdown
        }
        catch (Exception ex)
        {
            if (_connectAttemptCts?.IsCancellationRequested == true || _disposed) return;
            string msg = ex is OperationCanceledException
                ? "Connection timed out waiting for tunnel core response."
                : ex.Message;
            if (HandleConnectFailure(attemptedProfile, msg, allowAutoFailover: true))
            {
                return;
            }
        }
        finally
        {
            ExitBusy();
        }
    }

    private async Task ApplyLiveKillSwitchAsync(bool enable)
    {
        try
        {
            var st = await _tunnel.Ipc.SetKillSwitchAsync(enable);
            ApplyTunnelStatus(st);
            AppendLog($"Kernel WFP Kill-Switch {(enable ? "armed" : "disarmed")} live.");
        }
        catch (Exception ex)
        {
            _killSwitchEnabled = !enable;
            OnPropertyChanged(nameof(KillSwitchEnabled));
            AppendLog($"[warn] Could not toggle live Kill-Switch: {ex.Message}");
        }
    }

    private static List<string> ParseCustomDomains(string raw) =>
        raw.Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
           .Distinct(StringComparer.OrdinalIgnoreCase)
           .ToList();

    private bool _catalogSyncedToCore;

    private async Task SyncProtectionOnStartupAsync()
    {
        try
        {
            if (!await TunnelManager.IsPipeReachableAsync(_cts.Token)) return;
            await SyncShieldToCoreAsync();
            await SyncAppGuardToCoreAsync();
            await SyncCatalogToCoreAsync();
        }
        catch
        {
            // Ignore when daemon not started yet
        }
    }

    private async Task SyncCatalogToCoreAsync()
    {
        try
        {
            if (!await TunnelManager.IsPipeReachableAsync(_cts.Token)) return;
            List<VpnProfile> snapshot = [];
            var disp = System.Windows.Application.Current?.Dispatcher;
            if (disp is not null)
            {
                await disp.InvokeAsync(() => snapshot = Profiles.ToList());
            }
            else
            {
                snapshot = Profiles.ToList();
            }
            await _tunnel.Ipc.SyncCatalogAsync(snapshot, KillSwitchEnabled, ThreatShieldEnabled, _cts.Token);
            _catalogSyncedToCore = true;
        }
        catch
        {
            // Non-fatal when core is offline
        }
    }

    private async Task SyncShieldToCoreAsync()
    {
        var custom = ParseCustomDomains(CustomBlockedDomainsText);
        _protection.ThreatShieldEnabled = ThreatShieldEnabled;
        _protection.CustomBlockedDomains = custom;
        _protectionStore.Save(_protection);

        try
        {
            if (!await TunnelManager.IsPipeReachableAsync(_cts.Token))
            {
                ShieldSummary = ThreatShieldEnabled ? "Armed on connect (Standby)" : "Disabled";
                return;
            }
            var res = await _tunnel.Ipc.SetShieldAsync(ThreatShieldEnabled, custom, _cts.Token);
            ApplyShieldStats(res);
            AppendLog($"Threat & Tracker Shield {(res.Enabled ? "enabled" : "disabled")} ({res.BuiltInRuleCount + res.CustomRuleCount} rules, {res.BlockedHits} hits).");
        }
        catch (Exception ex)
        {
            AppendLog($"[warn] Threat Shield sync failed: {ex.Message}");
        }
    }

    private async Task SyncAppGuardToCoreAsync()
    {
        try
        {
            bool pipeUp = await TunnelManager.IsPipeReachableAsync(_cts.Token);
            if (!pipeUp)
            {
                RefreshAppGuardText();
                return;
            }
            var blocked = AppGuardEnabled ? _protection.BlockedApps : [];
            var vpnOnly = AppGuardEnabled ? _protection.VpnOnlyApps : [];
            var st = await _tunnel.Ipc.SetAppGuardAsync(blocked, vpnOnly, _cts.Token);
            ApplyTunnelStatus(st);
            RefreshAppGuardText();
            if (!st.IsElevated && (blocked.Count > 0 || vpnOnly.Count > 0))
            {
                AppendLog("[warn] Per-App WFP Guard requires administrator/service privileges to install kernel filters.");
            }
            else
            {
                AppendLog($"WFP App Guard synced: {st.AppGuardFilterCount} active kernel filter(s).");
            }
        }
        catch (Exception ex)
        {
            AppendLog($"[warn] App Guard WFP sync failed: {ex.Message}");
        }
    }

    private async Task AddAppGuardExeAsync(bool vpnOnly)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = vpnOnly ? "Select .exe to Lock to VPN Tunnel Only" : "Select .exe to Block from Network (WFP)",
            Filter = "Executable (*.exe)|*.exe"
        };
        if (dlg.ShowDialog() != true) return;

        string path = dlg.FileName.Trim();
        string fileName = System.IO.Path.GetFileName(path);
        string[] protectedBins = ["vortuvpn.exe", "vortuvpn-core.exe", "openvpn.exe", "svchost.exe", "lsass.exe", "services.exe", "csrss.exe"];
        if (protectedBins.Contains(fileName, StringComparer.OrdinalIgnoreCase))
        {
            AppendLog($"[warn] Protected system/core binary '{fileName}' cannot be added to App Guard.");
            return;
        }

        _protection.BlockedApps.RemoveAll(x => string.Equals(x, path, StringComparison.OrdinalIgnoreCase));
        _protection.VpnOnlyApps.RemoveAll(x => string.Equals(x, path, StringComparison.OrdinalIgnoreCase));
        if (vpnOnly)
            _protection.VpnOnlyApps.Add(path);
        else
            _protection.BlockedApps.Add(path);

        _protectionStore.Save(_protection);
        RefreshAppGuardText();
        await SyncAppGuardToCoreAsync();
    }

    private async Task ClearAppGuardAsync()
    {
        _protection.BlockedApps.Clear();
        _protection.VpnOnlyApps.Clear();
        _protectionStore.Save(_protection);
        RefreshAppGuardText();
        await SyncAppGuardToCoreAsync();
    }

    private void RefreshAppGuardText()
    {
        var lines = new List<string>();
        foreach (var b in _protection.BlockedApps) lines.Add($"[BLOCK ALL] {b}");
        foreach (var v in _protection.VpnOnlyApps) lines.Add($"[VPN-ONLY]  {v}");
        AppGuardRulesText = lines.Count == 0
            ? "No apps configured. Add a .exe below to block internet or lock to VPN."
            : string.Join(Environment.NewLine, lines);
    }

    private void RunSmartAppAudit()
    {
        var report = SmartAppInspector.AuditDirectory();
        SmartAppAuditText = SmartAppInspector.FormatReportSummary(report);
    }

    private void ClearMotwFromBinaries()
    {
        int removed = SmartAppInspector.ClearMarkOfTheWeb();
        RunSmartAppAudit();
        AppendLog(removed > 0
            ? $"Cleared Zone.Identifier Mark-of-the-Web stream from {removed} local binary file(s)."
            : "No Zone.Identifier Mark-of-the-Web flags present on local binaries.");
    }

    private void ApplyShieldStats(ShieldStatsResult res)
    {
        int totalRules = res.BuiltInRuleCount + res.CustomRuleCount;
        ShieldSummary = res.Enabled
            ? $"Active · {totalRules} rules · {res.BlockedHits} blocked"
            : $"Paused · {totalRules} rules";
        if (res.RecentBlocked is { Count: > 0 })
        {
            ShieldRecentText = string.Join(Environment.NewLine,
                res.RecentBlocked.Select(e => $"[{e.Source} · {e.Category}] {e.Domain}"));
        }
        else
        {
            ShieldRecentText = "No blocked threat/tracker hits recorded yet.";
        }
    }

    private void ResetDisconnectedUi()
    {
        TunnelState = "Disconnected";
        WarpBadge = "Direct ISP";
        RttText = "- ms";
        AdapterInfo = "Wintun Layer-3 (Standby)";
        RxRateText = "0.00 Mbps";
        TxRateText = "0.00 Mbps";
        TotalTrafficText = "0.0 MB ↓ / 0.0 MB ↑";
        UptimeText = "00:00:00";
    }

    private async Task InstallServiceAsync()
    {
        EnterBusy();
        try
        {
            await _tunnel.InstallServiceAsync();
            await RefreshServiceStatusAsync();
        }
        catch (Exception ex)
        {
            AppendLog($"[error] Service install failed: {ex.Message}");
        }
        finally
        {
            ExitBusy();
        }
    }

    private async Task UninstallServiceAsync()
    {
        EnterBusy();
        try
        {
            if (IsConnected || IsConnecting)
            {
                await _tunnel.DisconnectAsync();
                ResetDisconnectedUi();
            }
            await _tunnel.UninstallServiceAsync();
            await RefreshServiceStatusAsync();
        }
        catch (Exception ex)
        {
            AppendLog($"[error] Service uninstall failed: {ex.Message}");
        }
        finally
        {
            ExitBusy();
        }
    }

    private async Task RefreshServiceStatusAsync()
    {
        string svcState = await _tunnel.GetServiceStatusAsync();
        ServiceStatusText = svcState switch
        {
            "Running" => "Service: Active (Zero-UAC)",
            "Stopped" => "Service: Installed (Stopped)",
            "NotInstalled" => "Service: Not Installed (Portable)",
            _ => $"Service: {svcState}"
        };
    }

    private int UpsertDiscoveredProfiles(IEnumerable<VpnProfile> incoming)
    {
        var seen = new HashSet<string>(
            Profiles.Select(p => $"{p.IsOpenVpn}|{p.Endpoint}"),
            StringComparer.OrdinalIgnoreCase);

        int added = 0;
        foreach (var p in incoming.Reverse())
        {
            if (IsEndpointCoolingDown(p.Endpoint)) continue;
            string key = $"{p.IsOpenVpn}|{p.Endpoint}";
            if (!seen.Add(key))
            {
                var existing = Profiles.FirstOrDefault(x =>
                    string.Equals($"{x.IsOpenVpn}|{x.Endpoint}", key, StringComparison.OrdinalIgnoreCase));
                if (existing is not null && p.LastLatencyMs.HasValue)
                {
                    existing.LastLatencyMs = p.LastLatencyMs;
                }
                continue;
            }
            Profiles.Insert(0, p);
            added++;
        }

        var sorted = Profiles.OrderBy(x => x.LastLatencyMs ?? double.MaxValue).ToList();
        for (int targetIdx = 0; targetIdx < sorted.Count; targetIdx++)
        {
            int curIdx = Profiles.IndexOf(sorted[targetIdx]);
            if (curIdx >= 0 && curIdx != targetIdx)
            {
                Profiles.Move(curIdx, targetIdx);
            }
        }

        if (!IsConnected && !IsConnecting && (SelectedProfile is null || !Profiles.Contains(SelectedProfile) || !SelectedProfile.LastLatencyMs.HasValue))
        {
            SelectedProfile = Profiles.FirstOrDefault(p => p.LastLatencyMs.HasValue) ?? Profiles.FirstOrDefault();
        }
        _store.SaveAll(Profiles);
        _ = SyncCatalogToCoreAsync();
        RaceNodesCommand.RaiseCanExecuteChanged();
        return added;
    }

    private async Task ProvisionFleetAsync()
    {
        EnterBusy();
        try
        {
            AppendLog("Registering Cloudflare WARP multi-edge fleet (verified ingress nodes)...");
            await _tunnel.EnsureCoreRunningAsync(requireTunnelPrivileges: false);
            var fleet = await WarpProvisioner.ProvisionFleetAsync(_tunnel.Ipc);
            int added = UpsertDiscoveredProfiles(fleet);
            AppendLog($"Provisioned {fleet.Count} WARP endpoints ({added} new). Click 'Fastest' to rank by latency.");
        }
        catch (Exception ex)
        {
            AppendLog($"[error] WARP Fleet provisioning failed: {ex.Message}");
        }
        finally
        {
            ExitBusy();
        }
    }

    private static bool IsPublicAutoRelay(VpnProfile p) =>
        p.IsOpenVpn &&
        (p.OvpnConfig.Contains("opengw", StringComparison.OrdinalIgnoreCase) ||
         p.OvpnConfig.Contains("vpngate", StringComparison.OrdinalIgnoreCase) ||
         p.OvpnConfig.Contains("softether", StringComparison.OrdinalIgnoreCase) ||
         p.Endpoint.Contains("opengw.net", StringComparison.OrdinalIgnoreCase) ||
         p.Name.Contains('·') ||
         p.Name.StartsWith("server_", StringComparison.OrdinalIgnoreCase) ||
         (p.Username == "vpn" && p.Password == "vpn"));

    private int PruneDeadPublicRelays(VpnProfile? preserve = null)
    {
        var toRemove = Profiles
            .Where(p => IsPublicAutoRelay(p) && !p.LastLatencyMs.HasValue && !ReferenceEquals(p, _tunnel.ActiveProfile) && !ReferenceEquals(p, preserve))
            .ToList();
        foreach (var dead in toRemove)
        {
            MarkEndpointDead(dead.Endpoint);
            Profiles.Remove(dead);
        }
        if (SelectedProfile is not null && !Profiles.Contains(SelectedProfile))
        {
            SelectedProfile = Profiles.FirstOrDefault(p => p.LastLatencyMs.HasValue) ?? Profiles.FirstOrDefault();
        }
        return toRemove.Count;
    }

    private async Task VerifySavedNodesOnStartupAsync(CancellationToken ct)
    {
        try
        {
            await Task.Delay(500, ct).ConfigureAwait(false);
            if (_disposed || IsConnected || IsConnecting || IsBusy) return;

            if (Profiles.Count == 0)
            {
                await ReplenishLiveRelaysAsync(10, ct).ConfigureAwait(false);
                return;
            }

            var snapshot = Profiles.ToList();
            var best = await _tunnel.RaceFastestProfileAsync(snapshot, ct).ConfigureAwait(false);
            if (_disposed || ct.IsCancellationRequested) return;

            int pruned = 0;
            int verifiedCount = 0;
            var disp = System.Windows.Application.Current?.Dispatcher;
            if (disp is null) return;
            await disp.InvokeAsync(() =>
            {
                if (_disposed) return;
                bool activeAttempt = IsConnected || IsConnecting;
                pruned = PruneDeadPublicRelays(activeAttempt ? SelectedProfile : null);
                var sorted = Profiles.OrderBy(x => x.LastLatencyMs ?? double.MaxValue).ToList();
                for (int targetIdx = 0; targetIdx < sorted.Count; targetIdx++)
                {
                    int curIdx = Profiles.IndexOf(sorted[targetIdx]);
                    if (curIdx >= 0 && curIdx != targetIdx)
                    {
                        Profiles.Move(curIdx, targetIdx);
                    }
                }
                if (!activeAttempt)
                {
                    if (best is not null && Profiles.Contains(best))
                    {
                        SelectedProfile = best;
                    }
                    else
                    {
                        SelectedProfile = Profiles.FirstOrDefault(p => p.LastLatencyMs.HasValue) ?? Profiles.FirstOrDefault();
                    }
                }
                _store.SaveAll(Profiles);
                _ = SyncCatalogToCoreAsync();
                verifiedCount = Profiles.Count(p => p.LastLatencyMs.HasValue);
                if (pruned > 0)
                {
                    AppendLog($"[health] Auto-pruned {pruned} offline/unreachable public relay(s); {verifiedCount} verified node(s) ready.");
                }
            });

            if (pruned > 0 || verifiedCount < 6)
            {
                await ReplenishLiveRelaysAsync(10, ct).ConfigureAwait(false);
            }
        }
        catch
        {
            // Non-fatal background check
        }
    }

    private async Task ReplenishLiveRelaysAsync(int targetMinVerified = 10, CancellationToken ct = default)
    {
        if (_disposed || ct.IsCancellationRequested) return;
        if (Interlocked.CompareExchange(ref _replenishInFlight, 1, 0) != 0) return;

        try
        {
            var freshRelays = await VpnGateDirectoryService.FetchTopMultiCountryAsync(18, ct: ct).ConfigureAwait(false);
            var filtered = freshRelays.Where(r => !IsEndpointCoolingDown(r.Endpoint)).ToList();

            if (filtered.Count == 0 && await TunnelManager.IsPipeReachableAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    var warp = await WarpProvisioner.ProvisionFleetAsync(_tunnel.Ipc, ct).ConfigureAwait(false);
                    filtered.AddRange(warp.Where(w => w.LastLatencyMs.HasValue));
                }
                catch
                {
                    // Ignore WARP replenish errors when directory returns nothing
                }
            }

            if (filtered.Count == 0 || _disposed || ct.IsCancellationRequested) return;

            var disp = System.Windows.Application.Current?.Dispatcher;
            if (disp is null) return;
            await disp.InvokeAsync(() =>
            {
                if (_disposed) return;
                int needed = Math.Max(1, targetMinVerified - Profiles.Count(p => p.LastLatencyMs.HasValue));
                var batch = filtered.Take(Math.Max(needed, 6)).ToList();
                int added = UpsertDiscoveredProfiles(batch);
                if (added > 0)
                {
                    AppendLog($"[health] Auto-replenished {added} verified live relay(s) ({Profiles.Count} total active nodes).");
                }
            });
        }
        catch
        {
            // Non-fatal background replenish
        }
        finally
        {
            Interlocked.Exchange(ref _replenishInFlight, 0);
        }
    }

    private async Task ProvisionOpenVpnFleetAsync()
    {
        EnterBusy();
        try
        {
            AppendLog("Scanning live multi-country OpenVPN relays (control-channel verified across regions)...");
            var relays = await VpnGateDirectoryService.FetchTopMultiCountryAsync(24);
            var liveSet = new HashSet<string>(relays.Select(r => r.Endpoint), StringComparer.OrdinalIgnoreCase);

            // Clear stale public OpenVPN relays that are no longer live before upserting verified relays
            int removedStale = 0;
            if (relays.Count > 0)
            {
                var stale = Profiles
                    .Where(p => IsPublicAutoRelay(p) && !liveSet.Contains(p.Endpoint) && !ReferenceEquals(p, _tunnel.ActiveProfile))
                    .ToList();
                foreach (var s in stale)
                {
                    Profiles.Remove(s);
                    removedStale++;
                }
            }

            int added = UpsertDiscoveredProfiles(relays);
            AppendLog($"Fetched {relays.Count} verified multi-country OpenVPN relay(s) ({added} new, {removedStale} stale removed).");
            DiscoveryStatusText = $"Loaded {relays.Count} verified OpenVPN servers ({added} added, {removedStale} stale removed).";
        }
        catch (Exception ex)
        {
            AppendLog($"[error] OpenVPN directory fetch failed: {ex.Message}");
            DiscoveryStatusText = $"OpenVPN fetch failed: {ex.Message}";
        }
        finally
        {
            ExitBusy();
        }
    }

    private async Task DiscoverOnlineConfigsAsync()
    {
        EnterBusy();
        DiscoveryStatusText = "Searching & verifying live VPN configs over the internet...";
        try
        {
            bool coreReachable = await TunnelManager.IsPipeReachableAsync(_cts.Token);
            var result = await InternetConfigDiscoveryService.DiscoverAsync(
                DiscoveryQuery,
                _tunnel.Ipc,
                coreReachable,
                maxResults: 24,
                ct: _cts.Token);

            int added = UpsertDiscoveredProfiles(result.Profiles);
            string summary = $"Found {result.Profiles.Count} reachable server(s) from {result.SourcesScanned} internet source(s) ({added} new, {result.FilteredDeadCount} dead/offline skipped).";
            DiscoveryStatusText = summary;
            AppendLog($"[discovery] {summary}");
        }
        catch (Exception ex)
        {
            DiscoveryStatusText = $"Online config search failed: {ex.Message}";
            AppendLog($"[error] Online config discovery failed: {ex.Message}");
        }
        finally
        {
            ExitBusy();
        }
    }

    private async Task RaceNodesAsync()
    {
        if (Profiles.Count == 0) return;
        EnterBusy();
        try
        {
            string? previousId = SelectedProfile?.Id;
            AppendLog($"Racing {Profiles.Count} saved profile endpoint(s) for lowest latency...");
            var best = await _tunnel.RaceFastestProfileAsync(Profiles);

            int pruned = PruneDeadPublicRelays();

            var sorted = Profiles
                .OrderBy(x => x.LastLatencyMs ?? double.MaxValue)
                .ToList();
            for (int targetIdx = 0; targetIdx < sorted.Count; targetIdx++)
            {
                int curIdx = Profiles.IndexOf(sorted[targetIdx]);
                if (curIdx >= 0 && curIdx != targetIdx)
                {
                    Profiles.Move(curIdx, targetIdx);
                }
            }

            if (best is not null && !IsConnected && !IsConnecting)
            {
                SelectedProfile = Profiles.FirstOrDefault(p => p.Id == best.Id) ?? Profiles.FirstOrDefault(p => p.LastLatencyMs.HasValue) ?? Profiles.FirstOrDefault();
                AppendLog($"Fastest node selected: '{best.Name}' ({best.LatencyLabel}) -> {best.Endpoint}" +
                          (pruned > 0 ? $" ({pruned} dead relay removed)." : string.Empty));
            }
            else if (best is null)
            {
                SelectedProfile = Profiles.FirstOrDefault(p => p.LastLatencyMs.HasValue) ?? Profiles.FirstOrDefault();
                AppendLog($"[warn] No reachable nodes responded ({pruned} dead relay removed). Try 'Fetch OpenVPN' or 'WARP'.");
            }
            else if (previousId is not null)
            {
                SelectedProfile = Profiles.FirstOrDefault(p => p.Id == previousId);
            }
            _store.SaveAll(Profiles);
            _ = SyncCatalogToCoreAsync();
            if (pruned > 0 || Profiles.Count(p => p.LastLatencyMs.HasValue) < 6)
            {
                _ = ReplenishLiveRelaysAsync(10, _cts.Token);
            }
        }
        catch (Exception ex)
        {
            AppendLog($"[warn] Node race failed: {ex.Message}");
        }
        finally
        {
            ExitBusy();
        }
    }

    private async Task ImportFromUrlAsync()
    {
        if (string.IsNullOrWhiteSpace(ImportSubscriptionUrl))
        {
            AppendLog("[warn] Enter an https:// URL containing WireGuard .conf data first.");
            return;
        }
        EnterBusy();
        try
        {
            string raw = await NetworkDiagnostics.FetchSubscriptionTextAsync(ImportSubscriptionUrl);
            string baseName = string.IsNullOrWhiteSpace(ImportProfileName) ? "Subscribed Node" : ImportProfileName.Trim();
            List<VpnProfile> imported = OpenVpnConfigParser.LooksLikeOpenVpn(raw)
                ? [OpenVpnConfigParser.Parse(raw, baseName, "", ImportOvpnUsername, ImportOvpnPassword)]
                : WireGuardConfigParser.ParseBatch(raw, baseName);

            foreach (var p in imported.AsEnumerable().Reverse())
            {
                Profiles.Insert(0, p);
            }
            if (!IsConnected && !IsConnecting)
            {
                SelectedProfile = Profiles.FirstOrDefault();
            }
            _store.SaveAll(Profiles);
            RaceNodesCommand.RaiseCanExecuteChanged();
            ImportSubscriptionUrl = string.Empty;
            AppendLog($"Imported {imported.Count} profile(s) from URL.");
        }
        catch (Exception ex)
        {
            AppendLog($"[error] URL import failed: {ex.Message}");
        }
        finally
        {
            ExitBusy();
        }
    }

    private void BrowseConfigFile()
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Filter = "VPN Config (*.ovpn;*.conf)|*.ovpn;*.conf|OpenVPN (*.ovpn)|*.ovpn|WireGuard (*.conf)|*.conf|All Files (*.*)|*.*"
        };
        if (dlg.ShowDialog() == true)
        {
            ImportConfText = System.IO.File.ReadAllText(dlg.FileName);
            ImportProfileName = System.IO.Path.GetFileNameWithoutExtension(dlg.FileName);
            AppendLog($"Loaded config file '{dlg.FileName}'. Click 'Import Config' to add.");
        }
    }

    private void ImportConf()
    {
        if (string.IsNullOrWhiteSpace(ImportConfText))
        {
            AppendLog("[warn] Paste or browse a WireGuard .conf / OpenVPN .ovpn configuration first.");
            return;
        }
        try
        {
            string baseName = string.IsNullOrWhiteSpace(ImportProfileName) ? "Custom VPN" : ImportProfileName.Trim();
            List<VpnProfile> imported = OpenVpnConfigParser.LooksLikeOpenVpn(ImportConfText)
                ? [OpenVpnConfigParser.Parse(ImportConfText, baseName, "", ImportOvpnUsername, ImportOvpnPassword)]
                : WireGuardConfigParser.ParseBatch(ImportConfText, baseName);
            if (imported.Count == 0)
            {
                AppendLog("[warn] No valid WireGuard or OpenVPN configuration found.");
                return;
            }

            foreach (var profile in imported.AsEnumerable().Reverse())
            {
                Profiles.Insert(0, profile);
            }
            if (!IsConnected && !IsConnecting)
            {
                SelectedProfile = Profiles.FirstOrDefault();
            }
            _store.SaveAll(Profiles);
            RaceNodesCommand.RaiseCanExecuteChanged();
            ImportConfText = string.Empty;
            ImportOvpnPassword = string.Empty;
            AppendLog($"Imported {imported.Count} {(imported[0].IsOpenVpn ? "OpenVPN" : "WireGuard")} profile(s).");
        }
        catch (Exception ex)
        {
            AppendLog($"[error] Config import failed: {ex.Message}");
        }
    }

    private void ExportSelectedConf()
    {
        if (SelectedProfile is null) return;
        bool isOvpn = SelectedProfile.IsOpenVpn;
        string content = isOvpn ? SelectedProfile.OvpnConfig : WireGuardConfigParser.Serialize(SelectedProfile);
        string ext = isOvpn ? ".ovpn" : ".conf";
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            FileName = string.Concat(SelectedProfile.Name.Split(System.IO.Path.GetInvalidFileNameChars())) + ext,
            Filter = isOvpn ? "OpenVPN Config (*.ovpn)|*.ovpn" : "WireGuard Config (*.conf)|*.conf"
        };
        if (dlg.ShowDialog() == true)
        {
            System.IO.File.WriteAllText(dlg.FileName, content);
            AppendLog($"Exported profile '{SelectedProfile.Name}' to {dlg.FileName}");
        }
    }

    private void ApplyStreamingBypassPreset()
    {
        if (SelectedProfile is null) return;
        string[] streamDomains =
        [
            "netflix.com",
            "nflxvideo.net",
            "nflximg.net",
            "nflxext.com",
            "nflxso.net",
            "disneyplus.com",
            "bamgrid.com",
            "primevideo.com",
            "hotstar.com",
            "vidio.com",
            "youtube.com",
            "googlevideo.com",
            "twitch.tv"
        ];
        var merged = SelectedProfile.BypassDomains
            .Concat(streamDomains)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        SelectedProfile.BypassDomains = merged;
        _store.SaveAll(Profiles);
        OnPropertyChanged(nameof(SelectedBypassDomainsText));
        AppendLog($"Applied Streaming Direct Bypass ({streamDomains.Length} Netflix/YT/Disney+/Vidio domains) to '{SelectedProfile.Name}'.");
    }

    private void ClearBypassDomains()
    {
        if (SelectedProfile is null) return;
        SelectedProfile.BypassDomains = [];
        _store.SaveAll(Profiles);
        OnPropertyChanged(nameof(SelectedBypassDomainsText));
        AppendLog($"Cleared split-tunnel bypass on '{SelectedProfile.Name}' (100% traffic routed via VPN).");
    }

    private void ApplyIndonesiaBypassPreset()
    {
        if (SelectedProfile is null) return;
        string[] presets =
        [
            "klikbca.com",
            "ibank.klikbca.com",
            "ib.bri.co.id",
            "livin.mandiri.co.id",
            "shopee.co.id",
            "tokopedia.com"
        ];
        var merged = SelectedProfile.BypassDomains
            .Concat(presets)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        SelectedProfile.BypassDomains = merged;
        _store.SaveAll(Profiles);
        OnPropertyChanged(nameof(SelectedBypassDomainsText));
        AppendLog($"Applied Indonesia Banking & E-Commerce split-tunnel bypass ({merged.Count} domains) to '{SelectedProfile.Name}'.");
    }

    private void DeleteSelectedProfile()
    {
        if (SelectedProfile is null) return;
        var target = SelectedProfile;
        Profiles.Remove(target);
        SelectedProfile = Profiles.FirstOrDefault();
        _store.SaveAll(Profiles);
        RaceNodesCommand.RaiseCanExecuteChanged();
        AppendLog($"Deleted profile '{target.Name}'.");
    }

    private async Task GenerateServerBundleAsync()
    {
        if (!int.TryParse(ServerPortText, out int port) || port < 1 || port > 65535)
        {
            AppendLog("[error] UDP Port must be a number between 1 and 65535.");
            return;
        }
        EnterBusy();
        try
        {
            await _tunnel.EnsureCoreRunningAsync(requireTunnelPrivileges: false);
            var srvKeys = await _tunnel.Ipc.GenerateKeyPairAsync();
            var cliKeys = await _tunnel.Ipc.GenerateKeyPairAsync();

            var bundle = SelfHostedDeployer.GenerateDeployment(
                srvKeys, cliKeys, ServerPublicIp, port, "10.66.66.1/24", "10.66.66.2/32", ServerWanIface, ServerObfsKey);

            GeneratedServerJson = bundle.ServerJson;
            GeneratedDeployCmds = bundle.DeployCommands;

            Profiles.Insert(0, bundle.ClientProfile);
            if (!IsConnected && !IsConnecting)
            {
                SelectedProfile = bundle.ClientProfile;
            }
            _store.SaveAll(Profiles);
            RaceNodesCommand.RaiseCanExecuteChanged();

            AppendLog($"Generated self-hosted server bundle for {ServerPublicIp}:{port} (Obfs={!string.IsNullOrWhiteSpace(ServerObfsKey)}).");
        }
        catch (Exception ex)
        {
            AppendLog($"[error] Server bundle generation failed: {ex.Message}");
        }
        finally
        {
            ExitBusy();
        }
    }

    private async Task RefreshPublicIpAsync()
    {
        if (_disposed || _cts.IsCancellationRequested) return;
        _ipRefreshCts?.Cancel();
        _ipRefreshCts?.Dispose();
        CancellationTokenSource localCts;
        try
        {
            localCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        _ipRefreshCts = localCts;
        try
        {
            var info = await NetworkDiagnostics.GetPublicIpTraceAsync(localCts.Token);
            if (localCts.IsCancellationRequested) return;
            PublicIp = info.Ip;
            bool isWarp = info.WarpState.Equals("on", StringComparison.OrdinalIgnoreCase);
            PublicGeo = isWarp
                ? $"{info.Country} · PoP {info.Colo}"
                : $"{info.Country} · Colo {info.Colo}";
            WarpBadge = isWarp
                ? $"WARP ({info.Country} Local Geo)"
                : (IsConnected ? $"VPN Exit ({info.Country})" : "Direct ISP");
            RttText = $"{info.TraceLatencyMs:0.0} ms";
        }
        catch (OperationCanceledException)
        {
            // Superseded by newer IP refresh or shutdown
        }
        catch (Exception ex)
        {
            if (localCts.IsCancellationRequested) return;
            RttText = "- ms";
            if (IsConnected)
            {
                WarpBadge = "Tunnel (Trace Timeout)";
            }
            AppendLog($"[warn] Public IP trace failed: {ex.Message}");
        }
    }

    private async Task RunSpeedTestAsync()
    {
        EnterBusy();
        try
        {
            var progress = new Progress<string>(msg => SpeedProgressText = msg);
            var res = await NetworkDiagnostics.RunRealSpeedTestAsync(progress);
            SpeedDownText = $"{res.DownloadMbps:0.00} Mbps";
            SpeedUpText = $"{res.UploadMbps:0.00} Mbps";
            SpeedPingText = $"{res.PingMs:0.0} ms (±{res.JitterMs:0.0})";
            SpeedProgressText = $"Completed via {res.EgressIp} [{res.Colo}] at {res.TimestampUtc.ToLocalTime():HH:mm:ss}";
            AppendLog($"SpeedTest: ↓ {res.DownloadMbps:0.00} Mbps | ↑ {res.UploadMbps:0.00} Mbps | Ping {res.PingMs:0.0} ms | IP {res.EgressIp}");
        }
        catch (Exception ex)
        {
            SpeedProgressText = $"Speed test failed: {ex.Message}";
            AppendLog($"[error] Speed test failed: {ex.Message}");
        }
        finally
        {
            ExitBusy();
        }
    }

    private async Task RunStreamingAuditAsync()
    {
        EnterBusy();
        StreamingAuditText = "Checking Netflix, YouTube 4K, Disney+ & Twitch CDN readiness...";
        try
        {
            var res = await NetworkDiagnostics.RunStreamingReadinessTestAsync();
            var sb = new System.Text.StringBuilder();
            sb.AppendLine($"Egress IP: {res.EgressIp}  |  Country: {res.Country} ({res.Colo})  |  Tunnel: {(res.IsWarpOrTunnel ? "WARP/Encrypted" : (IsConnected ? "VPN" : "Direct ISP"))}");
            foreach (var p in res.Platforms)
            {
                sb.AppendLine($"  • {p.Service,-22}: {(p.Reachable ? $"READY ({p.LatencyMs:0} ms, {p.Note})" : $"BLOCKED / TIMEOUT ({p.Note})")}");
            }
            StreamingAuditText = sb.ToString().TrimEnd();
            AppendLog($"Streaming Audit completed ({res.Country} · {res.EgressIp}).");
        }
        catch (Exception ex)
        {
            StreamingAuditText = $"Streaming audit failed: {ex.Message}";
        }
        finally
        {
            ExitBusy();
        }
    }

    private void CheckDnsResolvers()
    {
        DnsSummaryText = NetworkDiagnostics.GetActiveDnsSummary();
    }

    private async Task RefreshRoutesAsync()
    {
        try
        {
            RouteTableText = await Win32Network.GetActiveRoutingSummaryAsync();
        }
        catch (Exception ex)
        {
            RouteTableText = ex.Message;
        }
    }

    private async Task StartTelemetryLoopAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
            while (await timer.WaitForNextTickAsync(ct))
            {
                try
                {
                    var st = await _tunnel.TryPollTelemetryAsync(ct);
                    if (st is null)
                    {
                        continue;
                    }

                    if (!_catalogSyncedToCore)
                    {
                        await SyncCatalogToCoreAsync();
                    }

                    if (!string.IsNullOrWhiteSpace(st.RequestedProfileId) && !IsBusy)
                    {
                        string reqId = st.RequestedProfileId;
                        try { await _tunnel.Ipc.ClearRequestedProfileAsync(ct); } catch { }
                        var dispReq = System.Windows.Application.Current?.Dispatcher;
                        if (dispReq is not null)
                        {
                            await dispReq.InvokeAsync(() =>
                            {
                                var target = Profiles.FirstOrDefault(p => string.Equals(p.Id, reqId, StringComparison.OrdinalIgnoreCase));
                                if (target is not null)
                                {
                                    SelectedProfile = target;
                                    AppendLog($"[bridge] Extension requested server switch: '{target.Name}' ({target.Endpoint})");
                                    if (!IsConnected && !IsConnecting && ConnectToggleCommand.CanExecute(null))
                                    {
                                        ConnectToggleCommand.Execute(null);
                                    }
                                    else if (IsConnected)
                                    {
                                        _ = SwitchTunnelFromExtensionAsync(target);
                                    }
                                }
                            });
                        }
                        continue;
                    }

                    bool wasConnectedBefore = IsConnected;
                    if (st.ExternalDisconnect &&
                        string.Equals(st.State, "Disconnected", StringComparison.OrdinalIgnoreCase))
                    {
                        bool wasDesired = _tunnel.DesiredConnected || IsConnected || IsConnecting;
                        _tunnel.ClearDesiredConnected();
                        if (wasDesired)
                        {
                            AppendLog("[bridge] Tunnel disconnected via browser extension.");
                            ApplyTunnelStatus(st);
                            ResetDisconnectedUi();
                            CheckDnsResolvers();
                            _ = RefreshRoutesAsync();
                            _ = RefreshPublicIpAsync();
                            StatusNotificationRequested?.Invoke("VortuVPN Disconnected", "Tunnel closed via browser extension.");
                            continue;
                        }
                    }

                    if (AutoReconnectEnabled && _tunnel.DesiredConnected &&
                        string.Equals(st.State, "Disconnected", StringComparison.OrdinalIgnoreCase) &&
                        _tunnel.ActiveProfile is not null && !IsBusy &&
                        DateTime.UtcNow >= _nextReconnectUtc)
                    {
                        _reconnectAttempts++;
                        int backoffSec = Math.Min(60, 5 * (1 << Math.Min(3, _reconnectAttempts - 1)));
                        _nextReconnectUtc = DateTime.UtcNow.AddSeconds(backoffSec);
                        AppendLog($"[watchdog] Unexpected disconnect detected; auto-reconnect attempt #{_reconnectAttempts} (next retry >= {backoffSec}s)...");
                        EnterBusy();
                        try
                        {
                            await _tunnel.ConnectAsync(
                                _tunnel.ActiveProfile,
                                KillSwitchEnabled,
                                ThreatShieldEnabled,
                                AppGuardEnabled ? _protection.BlockedApps : [],
                                AppGuardEnabled ? _protection.VpnOnlyApps : [],
                                ParseCustomDomains(CustomBlockedDomainsText),
                                ct);
                        }
                        catch (Exception ex) when (!ct.IsCancellationRequested)
                        {
                            AppendLog($"[watchdog] Auto-reconnect failed: {ex.Message}");
                        }
                        finally
                        {
                            ExitBusy();
                        }
                        continue;
                    }

                    ShieldStatsResult? shieldStats = null;
                    if (++_probeTickCounter % 5 == 0)
                    {
                        if (string.Equals(st.State, "Connected", StringComparison.OrdinalIgnoreCase))
                        {
                            var probe = await _tunnel.Ipc.ProbeAsync("1.1.1.1", 443, ct);
                            if (probe.Reachable)
                            {
                                RttText = $"{probe.LatencyMs:0.0} ms";
                            }
                        }
                        try
                        {
                            shieldStats = await _tunnel.Ipc.GetShieldStatsAsync(ct);
                        }
                        catch
                        {
                            // Ignore transient
                        }
                    }

                    ApplyTunnelStatus(st);
                    if (!wasConnectedBefore && IsConnected && _tunnel.ActiveProfile is null)
                    {
                        var dispExt = System.Windows.Application.Current?.Dispatcher;
                        if (dispExt is not null)
                        {
                            await dispExt.InvokeAsync(() =>
                            {
                                var matched = Profiles.FirstOrDefault(p =>
                                    string.Equals(p.Endpoint, st.Endpoint, StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(p.Name, st.ProfileName, StringComparison.OrdinalIgnoreCase));
                                if (matched is not null) SelectedProfile = matched;
                            });
                        }
                        AppendLog($"[bridge] Tunnel connected via browser extension: {st.ProfileName} ({st.Endpoint})");
                        CheckDnsResolvers();
                        _ = RefreshRoutesAsync();
                        _ = RefreshPublicIpAsync();
                    }
                    if (shieldStats is not null) ApplyShieldStats(shieldStats);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                    // Keep last UI state on transient pipe error
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown
        }
    }

    private async Task SwitchTunnelFromExtensionAsync(VpnProfile target)
    {
        if (IsBusy) return;
        EnterBusy();
        try
        {
            TunnelState = "Connecting";
            var st = await _tunnel.ConnectAsync(
                target,
                KillSwitchEnabled,
                ThreatShieldEnabled,
                AppGuardEnabled ? _protection.BlockedApps : [],
                AppGuardEnabled ? _protection.VpnOnlyApps : [],
                ParseCustomDomains(CustomBlockedDomainsText),
                _cts.Token);
            ApplyTunnelStatus(st);
            CheckDnsResolvers();
            _ = RefreshRoutesAsync();
            _ = RefreshPublicIpAsync();
        }
        catch (Exception ex)
        {
            HandleConnectFailure(target, ex.Message, allowAutoFailover: false);
        }
        finally
        {
            ExitBusy();
        }
    }

    private void ApplyTunnelStatus(TunnelStatus st)
    {
        bool suppressStaleState = IsBusy && IsConnecting &&
            (string.Equals(st.State, "Disconnected", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(st.State, "Error", StringComparison.OrdinalIgnoreCase));
        if (!suppressStaleState)
        {
            if (!string.IsNullOrWhiteSpace(st.LastError))
            {
                _lastErrorText = st.LastError;
            }
            else if (string.Equals(st.State, "Connected", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(st.State, "Disconnected", StringComparison.OrdinalIgnoreCase))
            {
                _lastErrorText = string.Empty;
            }
            TunnelState = st.State;
            OnPropertyChanged(nameof(HeroSubText));
        }
        if (st.RunningAsService)
        {
            ServiceStatusText = "Service: Active (Zero-UAC)";
        }
        AppGuardSummary = st.AppGuardActive
            ? $"Active · {st.AppGuardFilterCount} WFP kernel filters"
            : ((_protection.BlockedApps.Count > 0 || _protection.VpnOnlyApps.Count > 0) && AppGuardEnabled
                ? (st.IsElevated ? "Applying rules..." : "Needs Admin/Service for WFP")
                : "Standby (0 kernel filters)");
        ShieldSummary = st.ShieldEnabled
            ? $"Active · {st.ShieldRuleCount} rules · {st.ShieldBlockedHits} blocked"
            : $"Paused · {st.ShieldRuleCount} rules";
        if (st.ProxyPort > 0)
        {
            string pBytes = FormatBytes(st.ProxyRxBytes + st.ProxyTxBytes);
            ProxyBridgeText = $"Ext Proxy :{st.ProxyPort} ({st.ProxyActiveConns} active · {pBytes})";
        }
        else
        {
            ProxyBridgeText = "Ext Proxy: Standby (:10808)";
        }

        if (IsConnected)
        {
            _reconnectAttempts = 0;
            _nextReconnectUtc = DateTime.MinValue;
            string flags = st.WfpKillSwitchActive ? "WFP" : "Std";
            if (st.ObfsActive) flags += "+Obfs";
            AdapterInfo = $"{st.AdapterName} (L3 · MTU {st.Mtu} · {flags})";

            double rxMbps = (st.RxBps * 8.0) / 1_000_000.0;
            double txMbps = (st.TxBps * 8.0) / 1_000_000.0;
            RxRateText = $"{rxMbps:0.00} Mbps";
            TxRateText = $"{txMbps:0.00} Mbps";
            TotalTrafficText = $"{FormatBytes(st.RxBytes)} ↓ / {FormatBytes(st.TxBytes)} ↑";

            if (st.ConnectedSinceUnix > 0)
            {
                var span = TimeSpan.FromSeconds(Math.Max(0, DateTimeOffset.UtcNow.ToUnixTimeSeconds() - st.ConnectedSinceUnix));
                UptimeText = span.ToString(@"hh\:mm\:ss");
            }
        }
        else
        {
            if (!IsConnecting && !IsError)
            {
                AdapterInfo = "Wintun Layer-3 (Standby)";
                UptimeText = "00:00:00";
                TotalTrafficText = "0.0 MB ↓ / 0.0 MB ↑";
            }
            RxRateText = "0.00 Mbps";
            TxRateText = "0.00 Mbps";
        }
    }

    private static string FormatBytes(ulong bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double val = bytes;
        int u = 0;
        while (val >= 1024 && u < units.Length - 1)
        {
            val /= 1024;
            u++;
        }
        return $"{val:0.0} {units[u]}";
    }

    private void AppendLog(string line)
    {
        var disp = System.Windows.Application.Current?.Dispatcher;
        if (disp is null) return;
        disp.BeginInvoke(() =>
        {
            Logs.Insert(0, line);
            while (Logs.Count > 250) Logs.RemoveAt(Logs.Count - 1);
        });
    }

    public async ValueTask DisposeAsync()
    {
        _disposed = true;
        _connectAttemptCts?.Cancel();
        _connectAttemptCts?.Dispose();
        _connectAttemptCts = null;
        _cts.Cancel();
        _ipRefreshCts?.Cancel();
        _ipRefreshCts?.Dispose();
        await _tunnel.DisposeAsync();
        _cts.Dispose();
    }
}
