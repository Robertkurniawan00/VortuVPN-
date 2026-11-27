using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using VortuVPN.Core.Models;

namespace VortuVPN.Core.Services;

public static partial class SelfHostedDeployer
{
    public sealed record GeneratedDeployment(
        string ServerJson,
        string ClientConf,
        VpnProfile ClientProfile,
        string DeployCommands);

    [GeneratedRegex(@"^[A-Za-z0-9.\-:\[\]]+$")]
    private static partial Regex SafeHostRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_.\-]+$")]
    private static partial Regex SafeIfaceRegex();

    public static GeneratedDeployment GenerateDeployment(
        KeyPairResult serverKeys,
        KeyPairResult clientKeys,
        string serverPublicHost,
        int listenPort = 51820,
        string tunnelSubnet = "10.66.66.1/24",
        string clientIp = "10.66.66.2/32",
        string wanInterface = "eth0",
        string obfsKey = "",
        string profileName = "Self-Hosted VortuVPN Node")
    {
        string cleanHost = serverPublicHost.Trim();
        if (string.IsNullOrWhiteSpace(cleanHost) || !SafeHostRegex().IsMatch(cleanHost))
            throw new ArgumentException("Server host contains invalid characters.", nameof(serverPublicHost));
        if (listenPort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(listenPort), "Listen port must be 1..65535.");

        string cleanIface = wanInterface.Trim();
        if (string.IsNullOrWhiteSpace(cleanIface) || !SafeIfaceRegex().IsMatch(cleanIface))
            throw new ArgumentException("WAN interface contains invalid characters.", nameof(wanInterface));

        string cleanObfs = obfsKey.Trim();
        var serverConfigObj = new
        {
            @interface = "vortuvpn0",
            address = tunnelSubnet.Trim(),
            listen_port = listenPort,
            mtu = 1420,
            wan = cleanIface,
            obfs_key = cleanObfs,
            private_key = serverKeys.PrivateKey,
            public_key = serverKeys.PublicKey,
            peers = new[]
            {
                new
                {
                    name = "desktop-client",
                    public_key = clientKeys.PublicKey,
                    preshared_key = clientKeys.PresharedKey,
                    allowed_ip = clientIp.Trim(),
                    created_at = DateTime.UtcNow.ToString("O")
                }
            }
        };

        string serverJson = JsonSerializer.Serialize(serverConfigObj, new JsonSerializerOptions { WriteIndented = true });
        string endpoint = $"{cleanHost}:{listenPort}";

        var profile = new VpnProfile
        {
            Name = profileName,
            ProviderType = "SelfHosted",
            Region = cleanHost,
            PrivateKey = clientKeys.PrivateKey,
            PublicKey = clientKeys.PublicKey,
            AddressCidr = clientIp.Trim(),
            DnsServers = ["1.1.1.1", "9.9.9.9"],
            Mtu = 1420,
            PeerPublicKey = serverKeys.PublicKey,
            PresharedKey = clientKeys.PresharedKey,
            Endpoint = endpoint,
            AllowedIps = ["0.0.0.0/0"],
            PersistentKeepalive = 25,
            BlockIpv6Leaks = true,
            BypassLan = true,
            ObfsKey = cleanObfs
        };

        string clientConf = WireGuardConfigParser.Serialize(profile);

        var cmds = new StringBuilder();
        cmds.AppendLine("# 1. Copy linux binary 'vortuvpn-server' + 'install-server.sh' + 'server.json' to your VPS");
        cmds.AppendLine($"scp dist/linux-amd64/vortuvpn-server deploy/install-server.sh root@{cleanHost}:/tmp/");
        cmds.AppendLine("# 2. On the VPS, install and start systemd service:");
        cmds.AppendLine($"ssh root@{cleanHost} \"mkdir -p /etc/vortuvpn && mv /tmp/server.json /etc/vortuvpn/server.json && cd /tmp && sudo VORTUVPN_PORT={listenPort} bash install-server.sh\"");
        cmds.AppendLine("# 3. Open UDP firewall port on VPS if UFW/iptables is active:");
        cmds.AppendLine($"sudo ufw allow {listenPort}/udp");

        return new GeneratedDeployment(serverJson, clientConf, profile, cmds.ToString());
    }
}
