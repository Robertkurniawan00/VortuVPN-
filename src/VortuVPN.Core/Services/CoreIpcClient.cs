using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using VortuVPN.Core.Models;

namespace VortuVPN.Core.Services;

public sealed class CoreIpcClient : IDisposable
{
    private const string PipeName = "VortuVPNCore";
    private readonly SemaphoreSlim _mutex = new(1, 1);

    private sealed class RpcResponse
    {
        public string id { get; set; } = string.Empty;
        public bool ok { get; set; }
        public string? error { get; set; }
        public JsonElement data { get; set; }
    }

    public async Task<T> CallAsync<T>(string method, object? parameters = null, int timeoutMs = 12000, CancellationToken ct = default)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeoutMs);
        var tok = timeoutCts.Token;

        await _mutex.WaitAsync(tok).ConfigureAwait(false);
        try
        {
            using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(2500, tok).ConfigureAwait(false);

            string reqId = Guid.NewGuid().ToString("N");
            var payload = new Dictionary<string, object?>
            {
                ["id"] = reqId,
                ["method"] = method
            };
            if (parameters is not null)
            {
                payload["params"] = parameters;
            }

            string jsonLine = JsonSerializer.Serialize(payload) + "\n";
            byte[] reqBytes = Encoding.UTF8.GetBytes(jsonLine);
            await client.WriteAsync(reqBytes, tok).ConfigureAwait(false);
            await client.FlushAsync(tok).ConfigureAwait(false);

            using var reader = new StreamReader(client, Encoding.UTF8, leaveOpen: true);
            string? respLine = await reader.ReadLineAsync(tok).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(respLine))
            {
                throw new IOException("Empty IPC response from vortuvpn-core.");
            }

            var resp = JsonSerializer.Deserialize<RpcResponse>(respLine)
                       ?? throw new InvalidDataException("Malformed IPC JSON response.");
            if (!string.IsNullOrEmpty(resp.id) && !string.Equals(resp.id, reqId, StringComparison.Ordinal))
            {
                throw new InvalidDataException($"Mismatched IPC response ID (expected {reqId}, got {resp.id}).");
            }
            if (!resp.ok)
            {
                throw new InvalidOperationException(resp.error ?? $"IPC method '{method}' failed.");
            }

            if (typeof(T) == typeof(bool))
            {
                if (resp.data.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    return (T)(object)resp.data.GetBoolean();
                }
                return (T)(object)true;
            }

            return resp.data.Deserialize<T>() ?? throw new InvalidDataException($"Could not deserialize {typeof(T).Name}.");
        }
        finally
        {
            _mutex.Release();
        }
    }

    public void Dispose() => _mutex.Dispose();

    public Task<TunnelStatus> GetStatusAsync(CancellationToken ct = default)
        => CallAsync<TunnelStatus>("status", null, 3000, ct);

    public Task<KeyPairResult> GenerateKeyPairAsync(CancellationToken ct = default)
        => CallAsync<KeyPairResult>("genkey", null, 5000, ct);

    public Task<ProbeResult> ProbeAsync(string host, int port = 443, CancellationToken ct = default)
        => CallAsync<ProbeResult>("probe", new { host, port }, 6000, ct);

    public Task<ProbeResult> ProbeHandshakeAsync(VpnProfile profile, CancellationToken ct = default)
        => CallAsync<ProbeResult>("probe_handshake", new
        {
            private_key = profile.PrivateKey,
            peer_public_key = profile.PeerPublicKey,
            preshared_key = profile.PresharedKey,
            endpoint = profile.Endpoint,
            obfs_key = profile.ObfsKey
        }, 5000, ct);

    public sealed class WarpCandidate
    {
        public string endpoint { get; set; } = string.Empty;
        public double latency_ms { get; set; }
    }

    private sealed class ScanWarpResponse
    {
        public List<WarpCandidate> candidates { get; set; } = [];
    }

    public async Task<List<WarpCandidate>> ScanWarpAsync(
        string privateKey,
        string peerPublicKey,
        string defaultEndpoint = "",
        CancellationToken ct = default)
    {
        var res = await CallAsync<ScanWarpResponse>("scan_warp", new
        {
            private_key = privateKey,
            peer_public_key = peerPublicKey,
            default_endpoint = defaultEndpoint
        }, 18000, ct).ConfigureAwait(false);
        return res.candidates ?? [];
    }

    public Task<TunnelStatus> SetKillSwitchAsync(bool enable, CancellationToken ct = default)
        => CallAsync<TunnelStatus>("killswitch", new { enable }, 5000, ct);

    public Task<TunnelStatus> SetBypassLanAsync(bool enable, CancellationToken ct = default)
        => CallAsync<TunnelStatus>("set_bypass_lan", new { enable }, 5000, ct);

    public Task<TunnelStatus> SetAppGuardAsync(IEnumerable<string> blockedExes, IEnumerable<string> vpnOnlyExes, CancellationToken ct = default)
        => CallAsync<TunnelStatus>("set_app_guard", new
        {
            blocked_exes = blockedExes.ToArray(),
            vpn_only_exes = vpnOnlyExes.ToArray()
        }, 8000, ct);

    public Task<ShieldStatsResult> SetShieldAsync(bool enabled, IEnumerable<string> customDomains, CancellationToken ct = default)
        => CallAsync<ShieldStatsResult>("set_shield", new
        {
            enabled,
            custom_domains = customDomains.ToArray()
        }, 5000, ct);

    public Task<ShieldStatsResult> GetShieldStatsAsync(CancellationToken ct = default)
        => CallAsync<ShieldStatsResult>("get_shield", null, 3000, ct);

    private static object BuildConnectParams(
        VpnProfile profile,
        bool enableKillSwitch,
        string adapterName,
        bool shieldEnabled)
    {
        var bypass = new List<string>(profile.BypassCidrs);
        if (profile.BypassLan)
        {
            foreach (var lan in new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16" })
            {
                if (!bypass.Contains(lan)) bypass.Add(lan);
            }
        }

        return new
        {
            protocol = profile.IsOpenVpn ? "openvpn" : "wireguard",
            profile_name = profile.Name,
            adapter_name = adapterName,
            private_key = profile.PrivateKey,
            address_cidr = profile.AddressCidr,
            address_v6_cidr = profile.AddressV6Cidr,
            dns = profile.DnsServers,
            mtu = profile.Mtu,
            peer_public_key = profile.PeerPublicKey,
            preshared_key = profile.PresharedKey,
            endpoint = profile.Endpoint,
            allowed_ips = profile.AllowedIps,
            bypass_cidrs = bypass,
            bypass_domains = profile.BypassDomains,
            persistent_keepalive = profile.PersistentKeepalive,
            block_ipv6_leaks = profile.BlockIpv6Leaks,
            kill_switch = enableKillSwitch,
            bypass_lan = profile.BypassLan,
            shield_enabled = shieldEnabled,
            obfs_key = profile.ObfsKey,
            ovpn_config = profile.OvpnConfig,
            ovpn_username = profile.Username,
            ovpn_password = profile.Password
        };
    }

    public Task<int> SyncCatalogAsync(
        IEnumerable<VpnProfile> profiles,
        bool enableKillSwitch,
        bool shieldEnabled,
        CancellationToken ct = default)
    {
        var entries = profiles.Select(p => new
        {
            id = p.Id,
            name = p.Name,
            protocol = p.IsOpenVpn ? "OpenVPN" : "WireGuard",
            region = p.Region,
            country_code = string.IsNullOrWhiteSpace(p.CountryCode) ? p.ResolveCountryCode() : p.CountryCode,
            endpoint = p.Endpoint,
            latency_ms = p.LastLatencyMs,
            config = BuildConnectParams(p, enableKillSwitch, p.IsOpenVpn ? "VortuVPN-OVPN" : "VortuVPN0", shieldEnabled)
        }).ToArray();

        return CallAsync<int>("sync_catalog", new { entries }, 6000, ct);
    }

    public Task<bool> ClearRequestedProfileAsync(CancellationToken ct = default)
        => CallAsync<bool>("clear_requested_profile", null, 3000, ct);

    public Task<TunnelStatus> ConnectAsync(
        VpnProfile profile,
        bool enableKillSwitch,
        string adapterName = "VortuVPN0",
        bool shieldEnabled = true,
        CancellationToken ct = default)
        => CallAsync<TunnelStatus>("connect", BuildConnectParams(profile, enableKillSwitch, adapterName, shieldEnabled), 45000, ct);

    public Task<TunnelStatus> DisconnectAsync(CancellationToken ct = default)
        => CallAsync<TunnelStatus>("disconnect", null, 8000, ct);

    public Task<bool> ShutdownCoreAsync(CancellationToken ct = default)
        => CallAsync<bool>("shutdown", null, 3000, ct);
}
