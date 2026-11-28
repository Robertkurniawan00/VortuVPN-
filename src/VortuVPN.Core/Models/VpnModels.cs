using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;

namespace VortuVPN.Core.Models;

public sealed class VpnProfile : INotifyPropertyChanged
{
    private string _name = "Default Tunnel";
    private string _countryCode = string.Empty;
    private string _endpoint = string.Empty;
    private double? _lastLatencyMs;

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? prop = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(prop));

    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    public string Name
    {
        get => _name;
        set
        {
            if (_name != value)
            {
                _name = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(FlagUri));
            }
        }
    }

    public string ProviderType { get; set; } = "WireGuard"; // WireGuard | SelfHosted | CloudflareWARP
    public string Region { get; set; } = "Custom";

    public string CountryCode
    {
        get => _countryCode;
        set
        {
            if (_countryCode != value)
            {
                _countryCode = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(FlagUri));
            }
        }
    }

    public string PrivateKey { get; set; } = string.Empty;
    public string PublicKey { get; set; } = string.Empty;
    public string AddressCidr { get; set; } = "10.66.66.2/32";
    public string AddressV6Cidr { get; set; } = string.Empty;
    public List<string> DnsServers { get; set; } = ["1.1.1.1", "1.0.0.1"];
    public int Mtu { get; set; } = 1380;
    public string PeerPublicKey { get; set; } = string.Empty;
    public string PresharedKey { get; set; } = string.Empty;

    public string Endpoint
    {
        get => _endpoint;
        set
        {
            if (_endpoint != value)
            {
                _endpoint = value;
                OnPropertyChanged();
            }
        }
    }

    public List<string> AllowedIps { get; set; } = ["0.0.0.0/0"];
    public List<string> BypassCidrs { get; set; } = [];
    public List<string> BypassDomains { get; set; } = [];
    public int PersistentKeepalive { get; set; } = 25;
    public bool BlockIpv6Leaks { get; set; } = true;
    public bool BypassLan { get; set; } = true;
    public string ObfsKey { get; set; } = string.Empty;
    public string OvpnConfig { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;

    [JsonIgnore]
    public bool IsOpenVpn => string.Equals(ProviderType, "OpenVPN", StringComparison.OrdinalIgnoreCase)
                             || !string.IsNullOrWhiteSpace(OvpnConfig);

    [JsonIgnore]
    public string ProtocolBadge => IsOpenVpn ? "OVPN" : "WG";

    public double? LastLatencyMs
    {
        get => _lastLatencyMs;
        set
        {
            if (_lastLatencyMs != value)
            {
                _lastLatencyMs = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(LatencyLabel));
            }
        }
    }

    [JsonIgnore]
    public string LatencyLabel => LastLatencyMs.HasValue ? $"{LastLatencyMs.Value:0} ms" : "-";

    [JsonIgnore]
    public string FlagUri => $"pack://application:,,,/Resources/Flags/{ResolveCountryCode()}.png";

    private static readonly (string Code, string[] Tokens)[] CountryKeywordRules =
    [
        ("sg", ["singapore", " sin", "-sg", "_sg", "sg-", "sg_"]),
        ("id", ["indonesia", "jakarta", " cgk", "-id", "_id", "id_", "vortuvpn"]),
        ("jp", ["japan", "tokyo", "osaka", " nrt", "-jp", "_jp", "jp-", "jp_"]),
        ("kr", ["korea", "seoul", " icn", "-kr", "_kr", "kr-", "kr_"]),
        ("ru", ["russia", "moscow", "russian", " pskov", "-ru", "_ru", "ru-", "ru_"]),
        ("th", ["thailand", "bangkok", " bkk", "-th", "_th", "th-", "th_"]),
        ("us", ["united states", "usa", "los angeles", "new york", "san jose", "dallas", "miami", " lax", "-us", "_us", "us-", "us_"]),
        ("de", ["germany", "frankfurt", "berlin", "munich", " fra", "-de", "_de", "de-", "de_"]),
        ("nl", ["netherlands", "amsterdam", " ams", "-nl", "_nl", "nl-", "nl_"]),
        ("gb", ["united kingdom", "london", "manchester", " lhr", "-uk", "_uk", "-gb", "_gb", "uk-", "gb-"]),
        ("au", ["australia", "sydney", "melbourne", " mel", " syd", "-au", "_au", "au-"]),
        ("hk", ["hong kong", " hkg", "-hk", "_hk", "hk-"]),
        ("fr", ["france", "paris", " cdg", "-fr", "_fr", "fr-"]),
        ("ca", ["canada", "toronto", "montreal", "vancouver", " yyz", "-ca", "_ca", "ca-"]),
        ("in", ["india", "mumbai", "delhi", "bangalore", " bom", "-in", "_in", "in_"]),
        ("vn", ["vietnam", "hanoi", "ho chi minh", " sgn", "-vn", "_vn", "vn-"]),
        ("tw", ["taiwan", "taipei", " tpe", "-tw", "_tw", "tw-"]),
        ("my", ["malaysia", "kuala lumpur", " kul", "-my", "_my", "my-"]),
        ("pl", ["poland", "warsaw", " waw", "-pl", "_pl", "pl-"]),
        ("ro", ["romania", "bucharest", " otp", "-ro", "_ro", "ro-"]),
        ("br", ["brazil", "sao paulo", " gru", "-br", "_br", "br-"]),
        ("ch", ["switzerland", "zurich", " zrh", "-ch", "_ch", "ch-"]),
        ("se", ["sweden", "stockholm", " arn", "-se", "_se", "se-"]),
        ("fi", ["finland", "helsinki", " hel", "-fi", "_fi", "fi-"]),
        ("tr", ["turkey", "istanbul", " ist", "-tr", "_tr", "tr-"]),
        ("ua", ["ukraine", "kyiv", "kiev", "-ua", "_ua", "ua-"]),
    ];

    private static readonly HashSet<string> SupportedCountryCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "id", "sg", "jp", "us", "de", "nl", "gb", "au", "hk", "kr", "fr", "ca",
        "ru", "th", "in", "vn", "tw", "my", "pl", "ro", "br", "ch", "se", "fi", "tr", "ua", "globe"
    };

    public string ResolveCountryCode()
    {
        if (!string.IsNullOrWhiteSpace(CountryCode))
        {
            return NormalizeKnownCode(CountryCode);
        }

        string haystack = $"{Name} {Region}".ToLowerInvariant();
        foreach (var (code, tokens) in CountryKeywordRules)
        {
            foreach (var token in tokens)
            {
                if (haystack.Contains(token, StringComparison.Ordinal))
                    return code;
            }
        }
        if (haystack.Contains("warp", StringComparison.Ordinal)) return "globe";
        return "globe";
    }

    public static string NormalizeKnownCode(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "globe";
        string c = raw.Trim().ToLowerInvariant();
        if (c == "uk") return "gb";
        return SupportedCountryCodes.Contains(c) ? c : "globe";
    }
}

public sealed class TunnelStatus
{
    [JsonPropertyName("state")]
    public string State { get; set; } = "Disconnected";

    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = string.Empty;

    [JsonPropertyName("profile_name")]
    public string ProfileName { get; set; } = string.Empty;

    [JsonPropertyName("adapter_name")]
    public string AdapterName { get; set; } = "VortuVPN0";

    [JsonPropertyName("tunnel_ipv4")]
    public string TunnelIpv4 { get; set; } = string.Empty;

    [JsonPropertyName("endpoint")]
    public string Endpoint { get; set; } = string.Empty;

    [JsonPropertyName("endpoint_resolved_ip")]
    public string EndpointResolvedIp { get; set; } = string.Empty;

    [JsonPropertyName("mtu")]
    public int Mtu { get; set; }

    [JsonPropertyName("rx_bytes")]
    public ulong RxBytes { get; set; }

    [JsonPropertyName("tx_bytes")]
    public ulong TxBytes { get; set; }

    [JsonPropertyName("rx_bps")]
    public double RxBps { get; set; }

    [JsonPropertyName("tx_bps")]
    public double TxBps { get; set; }

    [JsonPropertyName("last_handshake_unix")]
    public long LastHandshakeUnix { get; set; }

    [JsonPropertyName("connected_since_unix")]
    public long ConnectedSinceUnix { get; set; }

    [JsonPropertyName("wfp_killswitch_active")]
    public bool WfpKillSwitchActive { get; set; }

    [JsonPropertyName("allow_lan")]
    public bool AllowLan { get; set; } = true;

    [JsonPropertyName("app_guard_active")]
    public bool AppGuardActive { get; set; }

    [JsonPropertyName("app_guard_filter_count")]
    public int AppGuardFilterCount { get; set; }

    [JsonPropertyName("shield_enabled")]
    public bool ShieldEnabled { get; set; } = true;

    [JsonPropertyName("shield_blocked_hits")]
    public ulong ShieldBlockedHits { get; set; }

    [JsonPropertyName("shield_rule_count")]
    public int ShieldRuleCount { get; set; }

    [JsonPropertyName("obfs_active")]
    public bool ObfsActive { get; set; }

    [JsonPropertyName("running_as_service")]
    public bool RunningAsService { get; set; }

    [JsonPropertyName("is_elevated")]
    public bool IsElevated { get; set; }

    [JsonPropertyName("external_disconnect")]
    public bool ExternalDisconnect { get; set; }

    [JsonPropertyName("requested_profile_id")]
    public string? RequestedProfileId { get; set; }

    [JsonPropertyName("proxy_port")]
    public int ProxyPort { get; set; }

    [JsonPropertyName("proxy_active_conns")]
    public long ProxyActiveConns { get; set; }

    [JsonPropertyName("proxy_rx_bytes")]
    public ulong ProxyRxBytes { get; set; }

    [JsonPropertyName("proxy_tx_bytes")]
    public ulong ProxyTxBytes { get; set; }

    [JsonPropertyName("bypass_domains")]
    public List<string>? BypassDomains { get; set; }

    [JsonPropertyName("last_error")]
    public string? LastError { get; set; }
}

public sealed class KeyPairResult
{
    [JsonPropertyName("private_key")]
    public string PrivateKey { get; set; } = string.Empty;

    [JsonPropertyName("public_key")]
    public string PublicKey { get; set; } = string.Empty;

    [JsonPropertyName("preshared_key")]
    public string PresharedKey { get; set; } = string.Empty;
}

public sealed class ProbeResult
{
    [JsonPropertyName("target_host")]
    public string TargetHost { get; set; } = string.Empty;

    [JsonPropertyName("latency_ms")]
    public double LatencyMs { get; set; }

    [JsonPropertyName("reachable")]
    public bool Reachable { get; set; }

    [JsonPropertyName("error")]
    public string? Error { get; set; }
}

public sealed class PublicIpInfo
{
    public string Ip { get; set; } = "-";
    public string Colo { get; set; } = "-";
    public string Country { get; set; } = "-";
    public string WarpState { get; set; } = "off";
    public double TraceLatencyMs { get; set; }
}

public sealed class SpeedTestResult
{
    public double DownloadMbps { get; set; }
    public double UploadMbps { get; set; }
    public double PingMs { get; set; }
    public double JitterMs { get; set; }
    public string EgressIp { get; set; } = "-";
    public string Colo { get; set; } = "-";
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}

public sealed class StreamingProbeItem
{
    public string Service { get; set; } = string.Empty;
    public bool Reachable { get; set; }
    public double LatencyMs { get; set; }
    public string Note { get; set; } = string.Empty;
}

public sealed class StreamingAuditResult
{
    public string EgressIp { get; set; } = "-";
    public string Country { get; set; } = "-";
    public string Colo { get; set; } = "-";
    public bool IsWarpOrTunnel { get; set; }
    public List<StreamingProbeItem> Platforms { get; set; } = [];
}

public sealed class BlockedEventItem
{
    [JsonPropertyName("domain")]
    public string Domain { get; set; } = string.Empty;

    [JsonPropertyName("category")]
    public string Category { get; set; } = string.Empty;

    [JsonPropertyName("source")]
    public string Source { get; set; } = string.Empty;

    [JsonPropertyName("timestamp_unix")]
    public long TimestampUnix { get; set; }
}

public sealed class ShieldStatsResult
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; } = true;

    [JsonPropertyName("built_in_rule_count")]
    public int BuiltInRuleCount { get; set; }

    [JsonPropertyName("custom_rule_count")]
    public int CustomRuleCount { get; set; }

    [JsonPropertyName("blocked_hits")]
    public ulong BlockedHits { get; set; }

    [JsonPropertyName("custom_domains")]
    public List<string>? CustomDomains { get; set; }

    [JsonPropertyName("recent_blocked")]
    public List<BlockedEventItem>? RecentBlocked { get; set; }
}
