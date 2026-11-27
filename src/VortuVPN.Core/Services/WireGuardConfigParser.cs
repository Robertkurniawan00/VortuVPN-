using System.Text;
using VortuVPN.Core.Models;

namespace VortuVPN.Core.Services;

public static class WireGuardConfigParser
{
    public static VpnProfile Parse(string confContent, string profileName = "Imported Tunnel")
    {
        var profile = new VpnProfile
        {
            Name = profileName,
            ProviderType = "WireGuard",
            DnsServers = [],
            AllowedIps = []
        };

        string section = string.Empty;
        foreach (var rawLine in confContent.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(line)) continue;

            // Parse optional VortuVPN Anti-DPI ObfsKey metadata comment (plus legacy tag compatibility)
            if (line.StartsWith("# VortuVPN-ObfsKey", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("# NusaWire-ObfsKey", StringComparison.OrdinalIgnoreCase))
            {
                int idx = line.IndexOf('=');
                if (idx > 0) profile.ObfsKey = line[(idx + 1)..].Trim();
                continue;
            }

            if (line.StartsWith('#') || line.StartsWith(';')) continue;

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                section = line[1..^1].Trim().ToLowerInvariant();
                continue;
            }
            int eq = line.IndexOf('=');
            if (eq <= 0) continue;

            string key = line[..eq].Trim().ToLowerInvariant();
            string val = line[(eq + 1)..].Trim();
            int commentIdx = val.IndexOfAny(['#', ';']);
            if (commentIdx >= 0) val = val[..commentIdx].Trim();

            if (section == "interface")
            {
                switch (key)
                {
                    case "privatekey":
                        profile.PrivateKey = val;
                        break;
                    case "address":
                        foreach (var item in val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        {
                            if (item.Contains(':'))
                                profile.AddressV6Cidr = item;
                            else
                                profile.AddressCidr = item.Contains('/') ? item : $"{item}/32";
                        }
                        break;
                    case "dns":
                        foreach (var dns in val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        {
                            if (!dns.Contains(':'))
                                profile.DnsServers.Add(dns);
                        }
                        break;
                    case "mtu":
                        if (int.TryParse(val, out int mtu) && mtu >= 576 && mtu <= 9000)
                            profile.Mtu = mtu;
                        break;
                }
            }
            else if (section == "peer")
            {
                switch (key)
                {
                    case "publickey":
                        profile.PeerPublicKey = val;
                        break;
                    case "presharedkey":
                        profile.PresharedKey = val;
                        break;
                    case "endpoint":
                        profile.Endpoint = val;
                        break;
                    case "allowedips":
                        foreach (var cidr in val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        {
                            if (!cidr.Contains(':'))
                                profile.AllowedIps.Add(cidr);
                        }
                        break;
                    case "persistentkeepalive":
                        if (int.TryParse(val, out int ka) && ka >= 0)
                            profile.PersistentKeepalive = ka;
                        break;
                }
            }
        }

        if (profile.DnsServers.Count == 0)
            profile.DnsServers.Add("1.1.1.1");
        if (profile.AllowedIps.Count == 0)
            profile.AllowedIps.Add("0.0.0.0/0");

        if (string.IsNullOrWhiteSpace(profile.PrivateKey) ||
            string.IsNullOrWhiteSpace(profile.PeerPublicKey) ||
            string.IsNullOrWhiteSpace(profile.Endpoint))
        {
            throw new FormatException("Invalid WireGuard .conf: PrivateKey, Peer PublicKey, and Endpoint are required.");
        }

        string resolvedCode = profile.ResolveCountryCode();
        if (resolvedCode != "globe") profile.CountryCode = resolvedCode;
        return profile;
    }

    public static List<VpnProfile> ParseBatch(string multiConfText, string namePrefix = "Node")
    {
        if (string.IsNullOrWhiteSpace(multiConfText))
            throw new FormatException("Configuration text is empty.");

        var matches = System.Text.RegularExpressions.Regex.Matches(
            multiConfText,
            @"\[Interface\][\s\S]*?(?=\r?\n\[Interface\]|\z)",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        var results = new List<VpnProfile>();
        int idx = 1;
        foreach (System.Text.RegularExpressions.Match m in matches)
        {
            string name = matches.Count == 1 ? namePrefix : $"{namePrefix} #{idx++}";
            results.Add(Parse(m.Value, name));
        }
        if (results.Count == 0)
        {
            results.Add(Parse(multiConfText, namePrefix));
        }
        return results;
    }

    public static string Serialize(VpnProfile profile)
    {
        var sb = new StringBuilder();
        sb.AppendLine("[Interface]");
        sb.AppendLine($"PrivateKey = {profile.PrivateKey}");
        var addrs = new List<string> { profile.AddressCidr };
        if (!string.IsNullOrWhiteSpace(profile.AddressV6Cidr))
            addrs.Add(profile.AddressV6Cidr);
        sb.AppendLine($"Address = {string.Join(", ", addrs)}");
        if (profile.DnsServers.Count > 0)
            sb.AppendLine($"DNS = {string.Join(", ", profile.DnsServers)}");
        sb.AppendLine($"MTU = {profile.Mtu}");
        if (!string.IsNullOrWhiteSpace(profile.ObfsKey))
            sb.AppendLine($"# VortuVPN-ObfsKey = {profile.ObfsKey}");
        sb.AppendLine();
        sb.AppendLine("[Peer]");
        sb.AppendLine($"PublicKey = {profile.PeerPublicKey}");
        if (!string.IsNullOrWhiteSpace(profile.PresharedKey))
            sb.AppendLine($"PresharedKey = {profile.PresharedKey}");
        sb.AppendLine($"AllowedIPs = {string.Join(", ", profile.AllowedIps)}");
        sb.AppendLine($"Endpoint = {profile.Endpoint}");
        if (profile.PersistentKeepalive > 0)
            sb.AppendLine($"PersistentKeepalive = {profile.PersistentKeepalive}");
        return sb.ToString();
    }
}
