using System.Diagnostics;
using System.Globalization;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using VortuVPN.Core.Models;

namespace VortuVPN.Core.Services;

/// <summary>
/// Fetches and TCP-verifies live multi-country OpenVPN relays from VPNGate
/// so dead or firewalled volunteer relays are filtered out before adding to profiles.
/// </summary>
public static class VpnGateDirectoryService
{
    private const string ApiUrl = "https://www.vpngate.net/api/iphone/";

    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(25)
    };

    public static async Task<List<VpnProfile>> FetchTopMultiCountryAsync(
        int maxNodes = 24,
        string? countryOrKeywordFilter = null,
        CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, ApiUrl);
        req.Headers.UserAgent.ParseAdd("VortuVPN/1.0");
        using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        string csv = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

        string filter = (countryOrKeywordFilter ?? string.Empty).Trim().ToLowerInvariant();
        var parsed = new List<(VpnProfile Profile, long Score, double SpeedMbps, bool IsTcp)>();

        foreach (var rawLine in csv.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (rawLine.StartsWith('*') || rawLine.StartsWith('#')) continue;
            var cols = ParseCsvRow(rawLine);
            if (cols.Count < 15) continue;

            string ip = cols[1].Trim();
            long.TryParse(cols[2].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long score);
            double.TryParse(cols[4].Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out double speedBps);
            string countryLong = cols[5].Trim();
            string countryShort = cols[6].Trim().ToLowerInvariant();
            string ovpnB64 = cols[14].Trim();

            if (string.IsNullOrWhiteSpace(ovpnB64) || speedBps < 2_000_000) continue;

            if (!string.IsNullOrEmpty(filter) &&
                !countryLong.Contains(filter, StringComparison.OrdinalIgnoreCase) &&
                !countryShort.Equals(filter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                string ovpnText = Encoding.UTF8.GetString(Convert.FromBase64String(ovpnB64));
                double mbps = Math.Round(speedBps / 1_000_000.0, 0);
                string flagCode = VpnProfile.NormalizeKnownCode(countryShort);
                string label = $"{countryLong} · {mbps:0}M ({ip})";

                var profile = OpenVpnConfigParser.Parse(ovpnText, label, flagCode);
                bool isTcp = OpenVpnConfigParser.IsTcp(ovpnText);
                profile.Region = countryLong;
                if (HasActiveAuthUserPass(ovpnText))
                {
                    profile.Username = "vpn";
                    profile.Password = "vpn";
                }
                profile.LastLatencyMs = null;
                parsed.Add((profile, score, mbps, isTcp));
            }
            catch
            {
                // Skip malformed entry
            }
        }

        // Probe top candidates per country concurrently via real TCP/UDP handshake so dead relays are skipped.
        var probePool = new List<(VpnProfile Profile, long Score, double SpeedMbps, bool IsTcp)>();
        var perCountryPool = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in parsed
                     .OrderByDescending(c => c.SpeedMbps)
                     .ThenByDescending(c => c.Score))
        {
            string cKey = string.IsNullOrWhiteSpace(item.Profile.CountryCode) ? "globe" : item.Profile.CountryCode;
            perCountryPool.TryGetValue(cKey, out int cnt);
            if (cnt >= 8) continue;
            perCountryPool[cKey] = cnt + 1;
            probePool.Add(item);
            if (probePool.Count >= 72) break;
        }

        using var sem = new SemaphoreSlim(18, 18);
        var verified = await Task.WhenAll(probePool.Select(async item =>
        {
            await sem.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (item.IsTcp)
                {
                    double? rtt = await ProbeOpenVpnTcpDaemonAsync(item.Profile.Endpoint, item.Profile.OvpnConfig, 2800, ct).ConfigureAwait(false);
                    if (!rtt.HasValue) return (Keep: false, Item: item);
                    item.Profile.LastLatencyMs = rtt.Value;
                    return (Keep: true, Item: item);
                }
                else
                {
                    double? rtt = await ProbeOpenVpnUdpDaemonAsync(item.Profile.Endpoint, 2200, ct).ConfigureAwait(false);
                    if (!rtt.HasValue) return (Keep: false, Item: item);
                    item.Profile.LastLatencyMs = rtt.Value;
                    return (Keep: true, Item: item);
                }
            }
            finally
            {
                sem.Release();
            }
        })).ConfigureAwait(false);

        var selected = new List<VpnProfile>();
        var perCountrySelected = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in verified
                     .Where(v => v.Keep)
                     .OrderBy(v => v.Item.Profile.LastLatencyMs ?? double.MaxValue)
                     .ThenByDescending(v => v.Item.SpeedMbps)
                     .ThenByDescending(v => v.Item.Score))
        {
            string cKey = string.IsNullOrWhiteSpace(entry.Item.Profile.CountryCode) ? "globe" : entry.Item.Profile.CountryCode;
            perCountrySelected.TryGetValue(cKey, out int cnt);
            if (cnt >= 4) continue;
            perCountrySelected[cKey] = cnt + 1;
            selected.Add(entry.Item.Profile);
            if (selected.Count >= maxNodes) break;
        }

        return selected;
    }

    public static async Task<double?> ProbeOpenVpnTcpDaemonAsync(
        string endpoint,
        string ovpnConfig = "",
        int timeoutMs = 2800,
        CancellationToken ct = default)
    {
        var remotes = new List<string> { endpoint };
        if (!string.IsNullOrEmpty(ovpnConfig))
        {
            var parsedRemotes = OpenVpnConfigParser.ExtractRemotes(ovpnConfig);
            foreach (var r in parsedRemotes)
            {
                if (!remotes.Contains(r, StringComparer.OrdinalIgnoreCase))
                {
                    remotes.Add(r);
                }
            }
        }

        bool isTlsAuth = !string.IsNullOrEmpty(ovpnConfig) &&
            (ovpnConfig.Contains("tls-auth", StringComparison.OrdinalIgnoreCase) ||
             ovpnConfig.Contains("tls-crypt", StringComparison.OrdinalIgnoreCase));

        foreach (var ep in remotes)
        {
            double? rtt = isTlsAuth
                ? await ProbeTcpEndpointAsync(ep, timeoutMs, ct).ConfigureAwait(false)
                : await ProbeSingleOpenVpnTcpDaemonAsync(ep, timeoutMs, ct).ConfigureAwait(false);

            if (rtt.HasValue) return rtt;
        }

        return null;
    }

    private static async Task<double?> ProbeSingleOpenVpnTcpDaemonAsync(string endpoint, int timeoutMs, CancellationToken ct)
    {
        int colon = endpoint.LastIndexOf(':');
        if (colon <= 0) return null;
        string host = endpoint[..colon].Trim('[', ']');
        if (!int.TryParse(endpoint[(colon + 1)..], out int port) || port <= 0) return null;

        try
        {
            var addrs = await System.Net.Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
            var ip = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
            if (ip is null) return null;

            using var tcp = new TcpClient { NoDelay = true };
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linked.CancelAfter(timeoutMs);

            await tcp.ConnectAsync(ip, port, linked.Token).ConfigureAwait(false);

            // Send OpenVPN TCP P_CONTROL_HARD_RESET_CLIENT_V2 (opcode 7 = 0x38) and measure true daemon RTT
            // until server replies with SERVER_V2 (opcode 8) or SERVER_V1 (opcode 1).
            // Filters out non-OpenVPN port 443 services (e.g. nginx/HTTPS) and overloaded/stalled daemons.
            byte[] frame = new byte[16];
            frame[0] = 0x00;
            frame[1] = 0x0E; // 14-byte OpenVPN payload
            frame[2] = 0x38; // P_CONTROL_HARD_RESET_CLIENT_V2 (7 << 3)
            RandomNumberGenerator.Fill(frame.AsSpan(3, 8));

            var stream = tcp.GetStream();
            var daemonSw = Stopwatch.StartNew();
            await stream.WriteAsync(frame, linked.Token).ConfigureAwait(false);
            await stream.FlushAsync(linked.Token).ConfigureAwait(false);

            byte[] hdr = new byte[2];
            int readHdr = 0;
            while (readHdr < 2)
            {
                int n = await stream.ReadAsync(hdr.AsMemory(readHdr, 2 - readHdr), linked.Token).ConfigureAwait(false);
                if (n <= 0) return null;
                readHdr += n;
            }
            int pktLen = (hdr[0] << 8) | hdr[1];
            if (pktLen < 1 || pktLen > 4096) return null;

            byte[] firstByte = new byte[1];
            int got = await stream.ReadAsync(firstByte, linked.Token).ConfigureAwait(false);
            daemonSw.Stop();
            if (got <= 0) return null;

            int opcode = firstByte[0] >> 3;
            return (opcode == 8 || opcode == 1) ? Math.Max(1.0, Math.Round(daemonSw.Elapsed.TotalMilliseconds, 0)) : null; // P_CONTROL_HARD_RESET_SERVER_V2 or V1
        }
        catch
        {
            return null;
        }
    }

    public static async Task<double?> ProbeTcpEndpointAsync(string endpoint, int timeoutMs = 1500, CancellationToken ct = default)
    {
        int colon = endpoint.LastIndexOf(':');
        if (colon <= 0) return null;
        string host = endpoint[..colon].Trim('[', ']');
        if (!int.TryParse(endpoint[(colon + 1)..], out int port) || port <= 0) return null;

        try
        {
            var addrs = await System.Net.Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
            var ip = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
            if (ip is null) return null;

            using var tcp = new TcpClient { NoDelay = true };
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linked.CancelAfter(timeoutMs);
            var sw = Stopwatch.StartNew();
            await tcp.ConnectAsync(ip, port, linked.Token).ConfigureAwait(false);
            sw.Stop();
            return Math.Max(1.0, Math.Round(sw.Elapsed.TotalMilliseconds, 0));
        }
        catch
        {
            return null;
        }
    }

    public static async Task<double?> ProbeOpenVpnUdpDaemonAsync(string endpoint, string ovpnConfig, int timeoutMs = 2200, CancellationToken ct = default)
    {
        var remotes = new List<string> { endpoint };
        if (!string.IsNullOrEmpty(ovpnConfig))
        {
            foreach (var r in OpenVpnConfigParser.ExtractRemotes(ovpnConfig))
            {
                if (!remotes.Contains(r, StringComparer.OrdinalIgnoreCase))
                    remotes.Add(r);
            }
        }
        foreach (var ep in remotes)
        {
            var rtt = await ProbeOpenVpnUdpDaemonAsync(ep, timeoutMs, ct).ConfigureAwait(false);
            if (rtt.HasValue) return rtt;
        }
        return null;
    }

    public static async Task<double?> ProbeOpenVpnUdpDaemonAsync(string endpoint, int timeoutMs = 2200, CancellationToken ct = default)
    {
        int colon = endpoint.LastIndexOf(':');
        if (colon <= 0) return null;
        string host = endpoint[..colon].Trim('[', ']');
        if (!int.TryParse(endpoint[(colon + 1)..], out int port) || port <= 0) return null;

        try
        {
            var addrs = await System.Net.Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
            var ip = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
            if (ip is null) return null;

            using var udp = new UdpClient();
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linked.CancelAfter(timeoutMs);

            byte[] frame = new byte[14];
            frame[0] = 0x38; // P_CONTROL_HARD_RESET_CLIENT_V2 (opcode 7 << 3)
            RandomNumberGenerator.Fill(frame.AsSpan(1, 8));

            var sw = Stopwatch.StartNew();
            await udp.SendAsync(frame, frame.Length, new System.Net.IPEndPoint(ip, port)).ConfigureAwait(false);

            var res = await udp.ReceiveAsync(linked.Token).ConfigureAwait(false);
            sw.Stop();

            if (res.Buffer.Length > 0)
            {
                int opcode = res.Buffer[0] >> 3;
                if (opcode == 8 || opcode == 1) // P_CONTROL_HARD_RESET_SERVER_V2 or V1
                {
                    return Math.Max(1.0, Math.Round(sw.Elapsed.TotalMilliseconds, 0));
                }
            }
            return null;
        }
        catch
        {
            return null;
        }
    }

    private static List<string> ParseCsvRow(string line)
    {
        var cols = new List<string>(16);
        var cur = new StringBuilder();
        bool inQuotes = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    cur.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (c == ',' && !inQuotes)
            {
                cols.Add(cur.ToString());
                cur.Clear();
            }
            else
            {
                cur.Append(c);
            }
        }
        cols.Add(cur.ToString());
        return cols;
    }

    public static bool HasActiveAuthUserPass(string ovpnText)
    {
        if (string.IsNullOrWhiteSpace(ovpnText)) return false;
        using var reader = new StringReader(ovpnText);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            var trimmed = line.Trim();
            if (trimmed.StartsWith('#') || trimmed.StartsWith(';')) continue;
            var parts = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length > 0 && parts[0].Equals("auth-user-pass", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }
}
