using System.Net.Http;
using System.Text;
using System.Text.Json;
using VortuVPN.Core.Models;

namespace VortuVPN.Core.Services;

/// <summary>
/// Provisions genuine Cloudflare WARP WireGuard profiles using freshly generated
/// Curve25519 keypairs from vortuvpn-core and Cloudflare's client registration endpoint.
/// </summary>
public static class WarpProvisioner
{
    private const string WarpRegUrl = "https://api.cloudflareclient.com/v0a2158/reg";
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };

    private static readonly (string Label, string Endpoint)[] WarpFleetEndpoints =
    [
        ("WARP Ingress-97.3 (UDP 2408)", "188.114.97.3:2408"),
        ("WARP Ingress-96.7 (UDP 2408)", "188.114.96.7:2408"),
        ("WARP Ingress-97.7 (UDP 2408)", "188.114.97.7:2408"),
        ("WARP Ingress-195.8 (UDP 2408)", "162.159.195.8:2408"),
        ("WARP Ingress-99.7 (UDP 2408)", "188.114.99.7:2408"),
        ("WARP Primary-192.4 (UDP 2408)", "162.159.192.4:2408"),
        ("WARP NAT-T Bypass (UDP 4500)", "162.159.192.4:4500"),
        ("WARP IKE-Bypass (UDP 500)", "188.114.96.7:500"),
    ];

    private sealed record WarpRegistration(
        KeyPairResult Keys,
        string AddressV4,
        string AddressV6,
        string PeerPublicKey,
        string DefaultEndpoint,
        string RegionLabel,
        string CountryCode);

    public static async Task<List<VpnProfile>> ProvisionFleetAsync(
        CoreIpcClient ipc,
        CancellationToken ct = default)
    {
        var reg = await RegisterDeviceAsync(ipc, ct).ConfigureAwait(false);
        try
        {
            var live = await ipc.ScanWarpAsync(reg.Keys.PrivateKey, reg.PeerPublicKey, reg.DefaultEndpoint, ct).ConfigureAwait(false);
            if (live.Count > 0)
            {
                var verifiedList = new List<VpnProfile>(live.Count);
                for (int i = 0; i < live.Count; i++)
                {
                    var cand = live[i];
                    var port = cand.endpoint.Contains(':') ? cand.endpoint.Split(':').Last() : "2408";
                    var p = BuildProfile($"{reg.RegionLabel} #{i + 1} (UDP {port})", reg.RegionLabel, reg.CountryCode, cand.endpoint, reg);
                    p.LastLatencyMs = Math.Round(cand.latency_ms, 0);
                    verifiedList.Add(p);
                }
                return verifiedList;
            }
        }
        catch
        {
            // Fall back to curated endpoints if handshake scan fails
        }

        var list = new List<VpnProfile>(WarpFleetEndpoints.Length);
        foreach (var (label, ep) in WarpFleetEndpoints)
        {
            list.Add(BuildProfile($"{reg.RegionLabel} · {label}", reg.RegionLabel, reg.CountryCode, ep, reg));
        }
        return list;
    }

    private static VpnProfile BuildProfile(string name, string region, string countryCode, string endpoint, WarpRegistration reg) => new()
    {
        Name = name,
        ProviderType = "CloudflareWARP",
        Region = region,
        CountryCode = countryCode,
        PrivateKey = reg.Keys.PrivateKey,
        PublicKey = reg.Keys.PublicKey,
        AddressCidr = reg.AddressV4,
        AddressV6Cidr = reg.AddressV6,
        DnsServers = ["1.1.1.1", "1.0.0.1"],
        Mtu = 1380,
        PeerPublicKey = reg.PeerPublicKey,
        PresharedKey = string.Empty,
        Endpoint = endpoint,
        AllowedIps = ["0.0.0.0/0"],
        PersistentKeepalive = 25,
        BlockIpv6Leaks = true,
        BypassLan = true
    };

    private static async Task<WarpRegistration> RegisterDeviceAsync(CoreIpcClient ipc, CancellationToken ct)
    {
        var keys = await ipc.GenerateKeyPairAsync(ct).ConfigureAwait(false);

        string regionLabel = "WARP Anycast (Local Geo)";
        string countryCode = "globe";
        try
        {
            var trace = await NetworkDiagnostics.GetPublicIpTraceAsync(ct).ConfigureAwait(false);
            string colo = string.IsNullOrWhiteSpace(trace.Colo) ? "Edge" : trace.Colo.Trim().ToUpperInvariant();
            string geo = string.IsNullOrWhiteSpace(trace.Country) ? "Local" : trace.Country.Trim().ToUpperInvariant();
            regionLabel = $"WARP Anycast ({geo} · {colo})";
            countryCode = VpnProfile.NormalizeKnownCode(trace.Country);
        }
        catch
        {
            // Keep default Anycast edge metadata if offline trace fails
        }

        var body = new
        {
            key = keys.PublicKey,
            install_id = string.Empty,
            fcm_token = string.Empty,
            tos = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.000Z"),
            model = "PC",
            serial_number = string.Empty,
            locale = "en_US"
        };

        using var req = new HttpRequestMessage(HttpMethod.Post, WarpRegUrl)
        {
            Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json")
        };
        req.Headers.UserAgent.ParseAdd("okhttp/3.12.1");
        req.Headers.TryAddWithoutValidation("CF-Client-Version", "a-6.10-2158");

        using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

        using var doc = JsonDocument.Parse(json);
        var cfg = doc.RootElement.GetProperty("config");
        var peer = cfg.GetProperty("peers")[0];
        var iface = cfg.GetProperty("interface");
        var addrs = iface.GetProperty("addresses");

        string v4 = addrs.GetProperty("v4").GetString() ?? "172.16.0.2";
        string v6 = addrs.TryGetProperty("v6", out var v6El) ? (v6El.GetString() ?? "") : "";
        string peerPub = peer.GetProperty("public_key").GetString()
                         ?? throw new InvalidDataException("WARP response missing peer public_key.");
        string endpointV4 = "162.159.193.1:2408";
        if (peer.TryGetProperty("endpoint", out var epEl) && epEl.TryGetProperty("v4", out var epV4))
        {
            string? rawEp = epV4.GetString();
            if (!string.IsNullOrWhiteSpace(rawEp))
            {
                endpointV4 = rawEp.Contains(':') ? rawEp : $"{rawEp}:2408";
                if (endpointV4.EndsWith(":0", StringComparison.Ordinal))
                {
                    endpointV4 = endpointV4[..^2] + ":2408";
                }
            }
        }

        return new WarpRegistration(
            keys,
            v4.Contains('/') ? v4 : $"{v4}/32",
            string.IsNullOrWhiteSpace(v6) ? "" : (v6.Contains('/') ? v6 : $"{v6}/128"),
            peerPub,
            endpointV4,
            regionLabel,
            countryCode);
    }
}
