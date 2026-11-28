using System.Diagnostics;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using VortuVPN.Core.Models;

namespace VortuVPN.Core.Services;

public static class NetworkDiagnostics
{
    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(25)
    };

    private static readonly HttpClient SpeedTestHttp = new()
    {
        Timeout = TimeSpan.FromSeconds(120)
    };

    public static async Task<PublicIpInfo> GetPublicIpTraceAsync(CancellationToken ct = default)
    {
        try
        {
            using var cfCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cfCts.CancelAfter(TimeSpan.FromSeconds(5));
            var sw = Stopwatch.StartNew();
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://1.1.1.1/cdn-cgi/trace");
            req.Headers.UserAgent.ParseAdd("VortuVPN/1.0");
            using var resp = await Http.SendAsync(req, cfCts.Token).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            string body = await resp.Content.ReadAsStringAsync(cfCts.Token).ConfigureAwait(false);
            sw.Stop();

            var info = new PublicIpInfo
            {
                TraceLatencyMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };

            foreach (var line in body.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                int idx = line.IndexOf('=');
                if (idx <= 0) continue;
                string k = line[..idx].Trim();
                string v = line[(idx + 1)..].Trim();
                switch (k)
                {
                    case "ip": info.Ip = v; break;
                    case "colo": info.Colo = v; break;
                    case "loc": info.Country = v; break;
                    case "warp": info.WarpState = v; break;
                }
            }
            if (!string.IsNullOrWhiteSpace(info.Ip)) return info;
        }
        catch when (!ct.IsCancellationRequested)
        {
            // Fall through to multi-provider IP lookup when 1.1.1.1 is throttled/unreachable over relay
        }

        try
        {
            using var geoCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            geoCts.CancelAfter(TimeSpan.FromSeconds(5));
            var sw = Stopwatch.StartNew();
            using var req = new HttpRequestMessage(HttpMethod.Get, "http://ip-api.com/json/?fields=query,countryCode,isp");
            req.Headers.UserAgent.ParseAdd("VortuVPN/1.0");
            using var resp = await Http.SendAsync(req, geoCts.Token).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            string json = await resp.Content.ReadAsStringAsync(geoCts.Token).ConfigureAwait(false);
            sw.Stop();
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("query", out var ipProp) && !string.IsNullOrWhiteSpace(ipProp.GetString()))
            {
                string cc = doc.RootElement.TryGetProperty("countryCode", out var ccProp) ? (ccProp.GetString() ?? "Relay") : "Relay";
                string isp = doc.RootElement.TryGetProperty("isp", out var ispProp) ? (ispProp.GetString() ?? "VPN") : "VPN";
                return new PublicIpInfo
                {
                    Ip = ipProp.GetString()!,
                    Country = cc,
                    Colo = isp.Length > 18 ? isp[..18] : isp,
                    WarpState = "off",
                    TraceLatencyMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
                };
            }
        }
        catch when (!ct.IsCancellationRequested)
        {
            // Fall through to ipify
        }

        using var ipifyCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        ipifyCts.CancelAfter(TimeSpan.FromSeconds(5));
        var sw3 = Stopwatch.StartNew();
        using var req3 = new HttpRequestMessage(HttpMethod.Get, "https://api.ipify.org?format=json");
        req3.Headers.UserAgent.ParseAdd("VortuVPN/1.0");
        using var resp3 = await Http.SendAsync(req3, ipifyCts.Token).ConfigureAwait(false);
        resp3.EnsureSuccessStatusCode();
        string j3 = await resp3.Content.ReadAsStringAsync(ipifyCts.Token).ConfigureAwait(false);
        sw3.Stop();
        using var d3 = System.Text.Json.JsonDocument.Parse(j3);
        string ip3 = d3.RootElement.TryGetProperty("ip", out var p3) ? (p3.GetString() ?? "-") : "-";
        return new PublicIpInfo
        {
            Ip = ip3,
            Country = "Verified",
            Colo = "Exit",
            WarpState = "off",
            TraceLatencyMs = Math.Round(sw3.Elapsed.TotalMilliseconds, 1)
        };
    }

    public static async Task<string> FetchSubscriptionTextAsync(string url, CancellationToken ct = default)
    {
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            throw new ArgumentException("Invalid subscription URL (http/https required).", nameof(url));
        }

        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("VortuVPN/1.0");
        using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (body.Length > 2_000_000)
        {
            throw new InvalidDataException("Subscription payload exceeds 2 MB limit.");
        }
        return body;
    }

    public static string GetActiveDnsSummary()
    {
        var sb = new StringBuilder();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            var dns = nic.GetIPProperties().DnsAddresses
                .Select(a => a.ToString())
                .ToArray();
            if (dns.Length == 0) continue;
            sb.AppendLine($"• {nic.Name} ({nic.Description}): {string.Join(", ", dns)}");
        }
        return sb.Length == 0 ? "No active DNS resolvers detected." : sb.ToString().TrimEnd();
    }

    public static async Task<(double avgMs, double jitterMs)> MeasureTcpLatencyAsync(
        string host = "1.1.1.1", int port = 443, int samples = 5, CancellationToken ct = default)
    {
        var rtts = new List<double>(samples);
        for (int i = 0; i < samples; i++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var sw = Stopwatch.StartNew();
                using var tcp = new TcpClient();
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
                linked.CancelAfter(TimeSpan.FromSeconds(4));
                await tcp.ConnectAsync(host, port, linked.Token).ConfigureAwait(false);
                sw.Stop();
                rtts.Add(sw.Elapsed.TotalMilliseconds);
            }
            catch when (!ct.IsCancellationRequested)
            {
                // Ignore isolated transient timeout unless all samples fail
            }
            await Task.Delay(40, ct).ConfigureAwait(false);
        }
        if (rtts.Count == 0)
        {
            throw new TimeoutException($"TCP latency probe to {host}:{port} timed out on all {samples} sample(s).");
        }

        double avg = rtts.Average();
        double variance = rtts.Count > 1
            ? rtts.Sum(x => Math.Pow(x - avg, 2)) / (rtts.Count - 1)
            : 0;
        return (Math.Round(avg, 2), Math.Round(Math.Sqrt(variance), 2));
    }

    public static async Task<SpeedTestResult> RunRealSpeedTestAsync(
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        progress?.Report("Checking egress IP & latency...");
        var trace = await GetPublicIpTraceAsync(ct).ConfigureAwait(false);
        var (pingMs, jitterMs) = await MeasureTcpLatencyAsync("1.1.1.1", 443, 5, ct).ConfigureAwait(false);

        progress?.Report("Measuring multi-stream download throughput...");
        const int downStreams = 4;
        const int downBytesPerStream = 8_000_000;
        var downSw = Stopwatch.StartNew();
        var downTasks = Enumerable.Range(0, downStreams).Select(async _ =>
        {
            using var resp = await SpeedTestHttp.GetAsync(
                $"https://speed.cloudflare.com/__down?bytes={downBytesPerStream}",
                HttpCompletionOption.ResponseHeadersRead,
                ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            byte[] buf = new byte[65536];
            long total = 0;
            while (true)
            {
                int n = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
                if (n <= 0) break;
                total += n;
            }
            return total;
        });
        long[] downCounts = await Task.WhenAll(downTasks).ConfigureAwait(false);
        downSw.Stop();
        double downMbps = (downCounts.Sum() * 8.0) / (Math.Max(downSw.Elapsed.TotalSeconds, 0.001) * 1_000_000.0);

        progress?.Report("Measuring multi-stream upload throughput...");
        const int upStreams = 2;
        const int upBytesPerStream = 4_000_000;
        byte[] uploadPayload = new byte[upBytesPerStream];
        Random.Shared.NextBytes(uploadPayload);

        var upSw = Stopwatch.StartNew();
        var upTasks = Enumerable.Range(0, upStreams).Select(async _ =>
        {
            using var content = new ByteArrayContent(uploadPayload);
            using var resp = await SpeedTestHttp.PostAsync("https://speed.cloudflare.com/__up", content, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            return (long)upBytesPerStream;
        });
        long[] upCounts = await Task.WhenAll(upTasks).ConfigureAwait(false);
        upSw.Stop();
        double upMbps = (upCounts.Sum() * 8.0) / (Math.Max(upSw.Elapsed.TotalSeconds, 0.001) * 1_000_000.0);

        return new SpeedTestResult
        {
            DownloadMbps = Math.Round(downMbps, 2),
            UploadMbps = Math.Round(upMbps, 2),
            PingMs = pingMs,
            JitterMs = jitterMs,
            EgressIp = trace.Ip,
            Colo = $"{trace.Country} ({trace.Colo})",
            TimestampUtc = DateTime.UtcNow
        };
    }

    public static async Task<StreamingAuditResult> RunStreamingReadinessTestAsync(CancellationToken ct = default)
    {
        PublicIpInfo trace;
        try
        {
            trace = await GetPublicIpTraceAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            trace = new PublicIpInfo();
        }

        var targets = new (string Name, string Url)[]
        {
            ("Netflix (Fast CDN)", "https://www.netflix.com/title/80018499"),
            ("YouTube 4K Edge", "https://www.youtube.com/generate_204"),
            ("Disney+ / Hotstar", "https://www.disneyplus.com/"),
            ("Twitch Live CDN", "https://gql.twitch.tv/gql")
        };

        var tasks = targets.Select(async t =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Head, t.Url);
                req.Headers.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0");
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
                linked.CancelAfter(TimeSpan.FromSeconds(6));
                using var resp = await Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, linked.Token).ConfigureAwait(false);
                sw.Stop();
                int code = (int)resp.StatusCode;
                bool ok = (code is >= 200 and < 400) || code == 405;
                return new StreamingProbeItem
                {
                    Service = t.Name,
                    Reachable = ok,
                    LatencyMs = Math.Round(sw.Elapsed.TotalMilliseconds, 0),
                    Note = $"HTTP {code}"
                };
            }
            catch (Exception ex)
            {
                sw.Stop();
                return new StreamingProbeItem
                {
                    Service = t.Name,
                    Reachable = false,
                    LatencyMs = 0,
                    Note = ex.GetType().Name
                };
            }
        });

        var probes = await Task.WhenAll(tasks).ConfigureAwait(false);
        return new StreamingAuditResult
        {
            EgressIp = trace.Ip,
            Country = trace.Country,
            Colo = trace.Colo,
            IsWarpOrTunnel = trace.WarpState.Equals("on", StringComparison.OrdinalIgnoreCase),
            Platforms = [.. probes]
        };
    }
}
