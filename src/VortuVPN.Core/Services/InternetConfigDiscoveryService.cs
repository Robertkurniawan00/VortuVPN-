using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using VortuVPN.Core.Models;

namespace VortuVPN.Core.Services;

public sealed record DiscoveryResult(
    List<VpnProfile> Profiles,
    int SourcesScanned,
    int FilteredDeadCount);

/// <summary>
/// Automatically discovers, extracts, and reachability-verifies public WireGuard (.conf)
/// and OpenVPN (.ovpn) server configurations over the internet from multi-country directories,
/// public GitHub config mirrors, or direct subscription/repository URLs.
/// </summary>
public static partial class InternetConfigDiscoveryService
{
    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(15)
    };

    [GeneratedRegex(@"https?://[^\s""'<>]+\.(?:ovpn|conf)\b", RegexOptions.IgnoreCase)]
    private static partial Regex ConfigLinkRegex();

    [GeneratedRegex(@"\[Interface\][\s\S]*?(?=\n\[Interface\]|\z)", RegexOptions.IgnoreCase)]
    private static partial Regex WireGuardBlockRegex();

    public static async Task<DiscoveryResult> DiscoverAsync(
        string? query,
        CoreIpcClient? ipc = null,
        bool coreReachable = false,
        int maxResults = 24,
        CancellationToken ct = default)
    {
        string trimmed = (query ?? string.Empty).Trim();
        var discovered = new List<VpnProfile>();
        int sources = 0;

        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var directUri) &&
            (directUri.Scheme == Uri.UriSchemeHttps || directUri.Scheme == Uri.UriSchemeHttp))
        {
            if (!IsPublicRemoteHttpUrl(directUri.ToString()))
            {
                throw new ArgumentException("Only public http/https URLs are allowed (localhost/private ranges blocked).");
            }
            sources++;
            var fromUrl = await FetchAndExtractFromUrlAsync(directUri.ToString(), ct).ConfigureAwait(false);
            discovered.AddRange(fromUrl);
        }
        else
        {
            var tasks = new List<Task<List<VpnProfile>>>
            {
                SafeCallAsync(() => VpnGateDirectoryService.FetchTopMultiCountryAsync(maxResults, FilterForDirectory(trimmed), ct))
            };
            sources++;

            tasks.Add(SafeCallAsync(() => SearchGitHubPublicConfigsAsync(trimmed, maxFiles: 12, ct)));
            sources++;

            var results = await Task.WhenAll(tasks).ConfigureAwait(false);
            foreach (var list in results)
            {
                discovered.AddRange(list);
            }
        }

        // Deduplicate by endpoint + protocol, then verify live reachability.
        var deduped = discovered
            .Where(p => !string.IsNullOrWhiteSpace(p.Endpoint))
            .GroupBy(p => $"{p.IsOpenVpn}|{p.Endpoint}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .Take(maxResults * 2)
            .ToList();

        var verified = new List<VpnProfile>();
        int filteredDead = 0;
        using var sem = new SemaphoreSlim(12, 12);

        var checkedItems = await Task.WhenAll(deduped.Select(async profile =>
        {
            await sem.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (!profile.IsOpenVpn && coreReachable && ipc is not null)
                {
                    var hs = await ipc.ProbeHandshakeAsync(profile, ct).ConfigureAwait(false);
                    if (!hs.Reachable) return (Keep: false, Profile: profile);
                    profile.LastLatencyMs = Math.Max(1.0, Math.Round(hs.LatencyMs, 0));
                    return (Keep: true, Profile: profile);
                }

                if (profile.IsOpenVpn)
                {
                    bool isTcpOvpn = profile.OvpnConfig.Contains("proto tcp", StringComparison.OrdinalIgnoreCase);
                    if (isTcpOvpn)
                    {
                        double? rtt = await VpnGateDirectoryService.ProbeOpenVpnTcpDaemonAsync(profile.Endpoint, profile.OvpnConfig, 1800, ct).ConfigureAwait(false);
                        if (!rtt.HasValue) return (Keep: false, Profile: profile);
                        profile.LastLatencyMs = rtt.Value;
                        return (Keep: true, Profile: profile);
                    }
                    else
                    {
                        double? rtt = await TunnelManager.MeasureEndpointLatencyAsync(profile.Endpoint, preferTcpPort: false, ct).ConfigureAwait(false);
                        if (!rtt.HasValue) return (Keep: false, Profile: profile);
                        profile.LastLatencyMs = rtt.Value;
                        return (Keep: true, Profile: profile);
                    }
                }

                return (Keep: false, Profile: profile);
            }
            catch
            {
                return (Keep: false, Profile: profile);
            }
            finally
            {
                sem.Release();
            }
        })).ConfigureAwait(false);

        foreach (var item in checkedItems.OrderBy(c => c.Profile.LastLatencyMs ?? double.MaxValue))
        {
            if (item.Keep)
            {
                if (verified.Count < maxResults)
                {
                    verified.Add(item.Profile);
                }
            }
            else
            {
                filteredDead++;
            }
        }

        return new DiscoveryResult(verified, sources, filteredDead);
    }

    public static async Task<List<VpnProfile>> FetchAndExtractFromUrlAsync(string url, CancellationToken ct = default)
    {
        string body = await HttpGetStringAsync(url, ct).ConfigureAwait(false);
        string sourceHost = Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : "Web";
        var found = ExtractInlineConfigs(body, sourceHost);

        // Crawl direct .ovpn/.conf links if page is an index/HTML/Markdown directory.
        var links = ConfigLinkRegex().Matches(body)
            .Select(m => m.Value)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(8)
            .ToList();

        foreach (var link in links)
        {
            try
            {
                if (!IsPublicRemoteHttpUrl(link)) continue;
                string rawCfg = await HttpGetStringAsync(link, ct).ConfigureAwait(false);
                string fileName = Path.GetFileNameWithoutExtension(new Uri(link).AbsolutePath);
                found.AddRange(ExtractInlineConfigs(rawCfg, string.IsNullOrWhiteSpace(fileName) ? sourceHost : fileName));
            }
            catch
            {
                // Skip unreachable or unsafe child links
            }
        }
        return found;
    }

    private static bool IsPublicRemoteHttpUrl(string rawUrl)
    {
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var u)) return false;
        if (u.Scheme != Uri.UriSchemeHttps && u.Scheme != Uri.UriSchemeHttp) return false;
        string host = u.DnsSafeHost.Trim('[', ']', ' ').ToLowerInvariant();
        if (string.IsNullOrEmpty(host) || host == "localhost" || host.EndsWith(".local", StringComparison.Ordinal)) return false;
        if (System.Net.IPAddress.TryParse(host, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (System.Net.IPAddress.IsLoopback(ip) || System.Net.IPAddress.Any.Equals(ip) || System.Net.IPAddress.IPv6Any.Equals(ip))
                return false;

            byte[] b = ip.GetAddressBytes();
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                (b[0] == 0 || b[0] == 10 || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) ||
                 (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                 (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)))
            {
                return false;
            }
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 &&
                ((b[0] & 0xFE) == 0xFC || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal))
            {
                return false;
            }
        }
        return true;
    }

    public static List<VpnProfile> ExtractInlineConfigs(string rawText, string sourceLabel = "Internet")
    {
        var list = new List<VpnProfile>();
        if (string.IsNullOrWhiteSpace(rawText)) return list;

        // 1. Try WireGuard multi/single blocks ([Interface] ... [Peer])
        if (rawText.Contains("[Interface]", StringComparison.OrdinalIgnoreCase) &&
            rawText.Contains("[Peer]", StringComparison.OrdinalIgnoreCase))
        {
            var matches = WireGuardBlockRegex().Matches(rawText);
            int idx = 1;
            foreach (Match m in matches)
            {
                try
                {
                    var p = WireGuardConfigParser.Parse(m.Value, $"{sourceLabel} WG #{idx}");
                    p.CountryCode = p.ResolveCountryCode();
                    list.Add(p);
                    idx++;
                }
                catch
                {
                    // Skip incomplete block
                }
            }
        }

        // 2. Try OpenVPN config text
        if (list.Count == 0 && OpenVpnConfigParser.LooksLikeOpenVpn(rawText))
        {
            try
            {
                var p = OpenVpnConfigParser.Parse(rawText, $"{sourceLabel} (OVPN)");
                p.CountryCode = p.ResolveCountryCode();
                list.Add(p);
            }
            catch
            {
                // Skip malformed .ovpn
            }
        }

        return list;
    }

    private static async Task<List<VpnProfile>> SearchGitHubPublicConfigsAsync(string query, int maxFiles, CancellationToken ct)
    {
        var results = new List<VpnProfile>();
        string qTerm = string.IsNullOrWhiteSpace(query)
            ? "vpngate+ovpn"
            : $"{Uri.EscapeDataString(query)}+openvpn+OR+wireguard";
        string searchUrl = $"https://api.github.com/search/repositories?q={qTerm}&sort=updated&per_page=4";

        string json = await HttpGetStringAsync(searchUrl, ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("items", out var items)) return results;

        var rawCandidateUrls = new List<(string Url, string Label)>();
        foreach (var repo in items.EnumerateArray())
        {
            if (!repo.TryGetProperty("full_name", out var fnProp)) continue;
            string? fullName = fnProp.GetString();
            string branch = repo.TryGetProperty("default_branch", out var brProp) ? (brProp.GetString() ?? "main") : "main";
            if (string.IsNullOrWhiteSpace(fullName)) continue;

            try
            {
                string treeUrl = $"https://api.github.com/repos/{fullName}/git/trees/{branch}?recursive=1";
                string treeJson = await HttpGetStringAsync(treeUrl, ct).ConfigureAwait(false);
                using var treeDoc = JsonDocument.Parse(treeJson);
                if (!treeDoc.RootElement.TryGetProperty("tree", out var treeArr)) continue;

                foreach (var node in treeArr.EnumerateArray())
                {
                    string path = node.TryGetProperty("path", out var pProp) ? (pProp.GetString() ?? string.Empty) : string.Empty;
                    if (!path.EndsWith(".ovpn", StringComparison.OrdinalIgnoreCase) &&
                        !path.EndsWith(".conf", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    if (!string.IsNullOrWhiteSpace(query) &&
                        !query.Equals("wireguard", StringComparison.OrdinalIgnoreCase) &&
                        !query.Equals("openvpn", StringComparison.OrdinalIgnoreCase) &&
                        !path.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                        !fullName.Contains(query, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string escapedPath = string.Join("/", path.Split('/').Select(Uri.EscapeDataString));
                    string rawUrl = $"https://raw.githubusercontent.com/{fullName}/{Uri.EscapeDataString(branch)}/{escapedPath}";
                    string label = Path.GetFileNameWithoutExtension(path);
                    rawCandidateUrls.Add((rawUrl, label));
                    if (rawCandidateUrls.Count >= maxFiles) break;
                }
            }
            catch
            {
                // Skip private/empty tree
            }
            if (rawCandidateUrls.Count >= maxFiles) break;
        }

        using var sem = new SemaphoreSlim(6, 6);
        var fetched = await Task.WhenAll(rawCandidateUrls.Select(async item =>
        {
            await sem.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                string text = await HttpGetStringAsync(item.Url, ct).ConfigureAwait(false);
                return ExtractInlineConfigs(text, item.Label);
            }
            catch
            {
                return [];
            }
            finally
            {
                sem.Release();
            }
        })).ConfigureAwait(false);

        foreach (var batch in fetched)
        {
            results.AddRange(batch);
        }
        return results;
    }

    private static string? FilterForDirectory(string trimmedQuery)
    {
        if (string.IsNullOrWhiteSpace(trimmedQuery)) return null;
        if (trimmedQuery.Equals("wireguard", StringComparison.OrdinalIgnoreCase) ||
            trimmedQuery.Equals("wg", StringComparison.OrdinalIgnoreCase) ||
            trimmedQuery.Equals("openvpn", StringComparison.OrdinalIgnoreCase) ||
            trimmedQuery.Equals("ovpn", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        return trimmedQuery;
    }

    private static async Task<string> HttpGetStringAsync(string url, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.UserAgent.ParseAdd("VortuVPN/1.1");
        req.Headers.Accept.ParseAdd("application/vnd.github+json, text/plain, */*");
        using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (body.Length > 4_000_000)
        {
            throw new InvalidDataException("Downloaded content exceeds 4 MB limit.");
        }
        return body;
    }

    private static async Task<List<VpnProfile>> SafeCallAsync(Func<Task<List<VpnProfile>>> fn)
    {
        try
        {
            return await fn().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return [];
        }
    }
}
