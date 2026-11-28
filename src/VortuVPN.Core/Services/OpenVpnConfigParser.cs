using VortuVPN.Core.Models;

namespace VortuVPN.Core.Services;

public static class OpenVpnConfigParser
{
    public static VpnProfile Parse(
        string ovpnContent,
        string profileName = "Imported OpenVPN",
        string countryCode = "",
        string username = "",
        string password = "")
    {
        if (string.IsNullOrWhiteSpace(ovpnContent))
            throw new FormatException("Empty OpenVPN (.ovpn) configuration.");

        string? firstRemote = null;
        string proto = "udp";
        int mtu = 1500;
        bool hasRemote = false;

        foreach (var rawLine in ovpnContent.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            int hashIdx = line.IndexOf('#');
            if (hashIdx >= 0) line = line[..hashIdx].Trim();
            int semiIdx = line.IndexOf(';');
            if (semiIdx >= 0) line = line[..semiIdx].Trim();
            if (string.IsNullOrEmpty(line)) continue;

            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) continue;

            string directive = parts[0].ToLowerInvariant();
            switch (directive)
            {
                case "remote" when parts.Length >= 2 && firstRemote is null:
                    string host = parts[1].Trim();
                    string port = parts.Length >= 3 ? parts[2].Trim() : "1194";
                    firstRemote = $"{host}:{port}";
                    hasRemote = true;
                    if (parts.Length >= 4 && parts[3].Contains("tcp", StringComparison.OrdinalIgnoreCase))
                    {
                        proto = "tcp";
                    }
                    break;
                case "proto" when parts.Length >= 2:
                    proto = parts[1].Trim().ToLowerInvariant();
                    break;
                case "tun-mtu" when parts.Length >= 2 && int.TryParse(parts[1], out int parsedMtu) && parsedMtu >= 576:
                    mtu = parsedMtu;
                    break;
            }
        }

        if (!hasRemote || string.IsNullOrWhiteSpace(firstRemote))
            throw new FormatException("Invalid .ovpn config: missing 'remote <host> <port>' directive.");

        bool isTcp = proto.Contains("tcp", StringComparison.OrdinalIgnoreCase) || IsTcp(ovpnContent);

        var profile = new VpnProfile
        {
            Name = profileName,
            ProviderType = "OpenVPN",
            Region = isTcp ? "OpenVPN TCP" : "OpenVPN UDP",
            Endpoint = firstRemote,
            Mtu = mtu,
            OvpnConfig = ovpnContent,
            Username = username.Trim(),
            Password = password,
            DnsServers = ["1.1.1.1", "1.0.0.1"],
            CountryCode = countryCode
        };
        string resolvedCode = profile.ResolveCountryCode();
        if (resolvedCode != "globe") profile.CountryCode = resolvedCode;
        return profile;
    }

    public static bool IsTcp(string ovpnContent)
    {
        if (string.IsNullOrWhiteSpace(ovpnContent)) return false;
        foreach (var rawLine in ovpnContent.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            int hashIdx = line.IndexOf('#');
            if (hashIdx >= 0) line = line[..hashIdx].Trim();
            int semiIdx = line.IndexOf(';');
            if (semiIdx >= 0) line = line[..semiIdx].Trim();
            if (string.IsNullOrEmpty(line)) continue;

            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) continue;

            string directive = parts[0].ToLowerInvariant();
            if (directive == "proto" && parts.Length >= 2 && parts[1].Contains("tcp", StringComparison.OrdinalIgnoreCase))
                return true;
            if (directive == "remote" && parts.Length >= 4 && parts[3].Contains("tcp", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return ovpnContent.Contains("proto tcp", StringComparison.OrdinalIgnoreCase);
    }

    public static List<string> ExtractRemotes(string ovpnContent)
    {
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(ovpnContent)) return list;
        foreach (var rawLine in ovpnContent.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            int hashIdx = line.IndexOf('#');
            if (hashIdx >= 0) line = line[..hashIdx].Trim();
            int semiIdx = line.IndexOf(';');
            if (semiIdx >= 0) line = line[..semiIdx].Trim();
            if (string.IsNullOrEmpty(line)) continue;

            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 && parts[0].Equals("remote", StringComparison.OrdinalIgnoreCase))
            {
                string host = parts[1].Trim();
                string port = parts.Length >= 3 ? parts[2].Trim() : "1194";
                string endpoint = $"{host}:{port}";
                if (!list.Contains(endpoint, StringComparer.OrdinalIgnoreCase))
                {
                    list.Add(endpoint);
                }
            }
        }
        return list;
    }

    public static bool LooksLikeOpenVpn(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        return text.Contains("remote ", StringComparison.OrdinalIgnoreCase) &&
               (text.Contains("dev tun", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("dev tap", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("<ca>", StringComparison.OrdinalIgnoreCase));
    }
}
