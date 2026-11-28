using System.Diagnostics;
using VortuVPN.Core.Models;
using VortuVPN.Core.Native;
using VortuVPN.Core.Services;

static void Assert(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException($"ASSERTION FAILED: {message}");
}

int passed = 0;

// 1. WireGuardConfigParser Parse + Serialize + ObfsKey round-trip
{
    const string sample = """
        [Interface]
        PrivateKey = qGqnMJGU+i7Lf2W5Llv5+1oz17pPIyF4A3FeX2oP7HU=
        Address = 10.66.66.2/32
        DNS = 1.1.1.1, 9.9.9.9
        MTU = 1380
        # VortuVPN-ObfsKey = SuperSecretObfs

        [Peer]
        PublicKey = 4SgsEiChxo0sIlr3Jau1oOBfxGjernEKOSQSovovOS8=
        PresharedKey = VL4pDBRwGSz285r/goPcrgL1dCePB0WbgNa0y/fh9KU=
        AllowedIPs = 0.0.0.0/0
        Endpoint = 203.0.113.10:51820
        PersistentKeepalive = 25
        """;

    var profile = WireGuardConfigParser.Parse(sample, "TestProfile");
    Assert(profile.Name == "TestProfile", "Profile name mismatch");
    Assert(profile.Mtu == 1380, "MTU mismatch");
    Assert(profile.ObfsKey == "SuperSecretObfs", "ObfsKey mismatch");
    Assert(profile.DnsServers.Count == 2, "DNS count mismatch");
    Assert(profile.Endpoint == "203.0.113.10:51820", "Endpoint mismatch");

    string serialized = WireGuardConfigParser.Serialize(profile);
    var reparsed = WireGuardConfigParser.Parse(serialized, "TestProfile");
    Assert(reparsed.PrivateKey == profile.PrivateKey, "Roundtrip PrivateKey mismatch");
    Assert(reparsed.ObfsKey == profile.ObfsKey, "Roundtrip ObfsKey mismatch");
    Console.WriteLine("[PASS] WireGuardConfigParser Parse & Serialize round-trip");
    passed++;
}

// 2. Batch config parsing
{
    const string batch = """
        [Interface]
        PrivateKey = qGqnMJGU+i7Lf2W5Llv5+1oz17pPIyF4A3FeX2oP7HU=
        Address = 10.66.66.2/32
        [Peer]
        PublicKey = 4SgsEiChxo0sIlr3Jau1oOBfxGjernEKOSQSovovOS8=
        Endpoint = 162.159.192.1:2408

        [Interface]
        PrivateKey = mFcr60QaZwnwiBd27GB9PSFM6aV30xD60LgGNB1AO3Y=
        Address = 10.66.66.3/32
        [Peer]
        PublicKey = MPYLMYdEZAJGJbZiim0DbBj7aycaLbixXPHx1JTYVWI=
        Endpoint = 162.159.193.1:500
        """;
    var list = WireGuardConfigParser.ParseBatch(batch, "Batch");
    Assert(list.Count == 2, $"Expected 2 batch profiles, got {list.Count}");
    Assert(list[1].Endpoint == "162.159.193.1:500", "Second batch endpoint mismatch");
    Console.WriteLine("[PASS] WireGuardConfigParser ParseBatch");
    passed++;
}

// 3. DPAPI ProfileStore encrypt/decrypt round-trip
{
    string tmpDir = Path.Combine(Path.GetTempPath(), "vortuvpn-dpapi-test-" + Guid.NewGuid().ToString("N"));
    try
    {
        var store = new ProfileStore(tmpDir);
        var p = new VpnProfile
        {
            Name = "DPAPI Test",
            PrivateKey = "secret-priv-key",
            PeerPublicKey = "peer-pub-key",
            Endpoint = "1.1.1.1:51820",
            ObfsKey = "obfs-123"
        };
        store.SaveAll([p]);

        byte[] raw = File.ReadAllBytes(Path.Combine(tmpDir, "profiles.dat"));
        string rawAscii = System.Text.Encoding.UTF8.GetString(raw);
        Assert(!rawAscii.Contains("secret-priv-key"), "Private key must NOT be stored in plaintext");

        var loaded = store.LoadAll();
        Assert(loaded.Count == 1 && loaded[0].PrivateKey == "secret-priv-key" && loaded[0].ObfsKey == "obfs-123",
            "DPAPI loaded profile mismatch");
        Console.WriteLine("[PASS] ProfileStore DPAPI encryption at rest");
        passed++;
    }
    finally
    {
        if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true);
    }
}

// 4. SelfHostedDeployer bundle generation
{
    var srvKeys = new KeyPairResult { PrivateKey = "sPriv", PublicKey = "sPub" };
    var cliKeys = new KeyPairResult { PrivateKey = "cPriv", PublicKey = "cPub", PresharedKey = "psk" };
    var bundle = SelfHostedDeployer.GenerateDeployment(
        srvKeys, cliKeys, "198.51.100.5", 51820, "10.66.66.1/24", "10.66.66.2/32", "eth0", "MyObfs");
    Assert(bundle.ServerJson.Contains("\"obfs_key\": \"MyObfs\""), "ServerJson missing obfs_key");
    Assert(bundle.ClientConf.Contains("# VortuVPN-ObfsKey = MyObfs"), "ClientConf missing ObfsKey");
    Assert(bundle.ClientProfile.Endpoint == "198.51.100.5:51820", "ClientProfile endpoint mismatch");
    Console.WriteLine("[PASS] SelfHostedDeployer bundle generation");
    passed++;
}

// 5. Win32JobObject construction & disposal + NetworkDiagnostics DNS summary
{
    using var job = new Win32JobObject();
    string dns = NetworkDiagnostics.GetActiveDnsSummary();
    Assert(!string.IsNullOrWhiteSpace(dns), "DNS summary should not be empty");
    Console.WriteLine("[PASS] Win32JobObject & NetworkDiagnostics.GetActiveDnsSummary");
    passed++;
}

// 6. OpenVpnConfigParser parsing, protocol detection & country flag mapping
{
    const string ovpn = """
        client
        dev tun
        proto tcp
        remote 219.100.37.209 443
        cipher AES-128-CBC
        <ca>
        -----BEGIN CERTIFICATE-----
        MIIB
        -----END CERTIFICATE-----
        </ca>
        """;
    Assert(OpenVpnConfigParser.LooksLikeOpenVpn(ovpn), "Should detect .ovpn format");
    var prof = OpenVpnConfigParser.Parse(ovpn, "Tokyo Stream Node", "jp", "user1", "pass1");
    Assert(prof.IsOpenVpn, "Profile should be marked OpenVPN");
    Assert(prof.ProtocolBadge == "OVPN", "ProtocolBadge mismatch");
    Assert(prof.Endpoint == "219.100.37.209:443", "OpenVPN Endpoint mismatch");
    Assert(prof.CountryCode == "jp", "OpenVPN CountryCode mismatch");
    Assert(prof.FlagUri.EndsWith("/Flags/jp.png"), "OpenVPN FlagUri mismatch");
    Console.WriteLine("[PASS] OpenVpnConfigParser & multi-protocol badge/flag mapping");
    passed++;
}

// 7. InternetConfigDiscoveryService inline extraction & 26-country flag mapping
{
    const string mixedPayload = """
        [Interface]
        PrivateKey = YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=
        Address = 10.77.0.2/32
        DNS = 1.1.1.1

        [Peer]
        PublicKey = YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=
        Endpoint = 188.114.98.5:2408
        AllowedIPs = 0.0.0.0/0
        """;
    var extracted = InternetConfigDiscoveryService.ExtractInlineConfigs(mixedPayload, "Moscow-RU");
    Assert(extracted.Count == 1, "Expected 1 WireGuard config extracted");
    Assert(extracted[0].Endpoint == "188.114.98.5:2408", "Extracted WG endpoint mismatch");
    Assert(extracted[0].CountryCode == "ru", $"Expected Moscow-RU -> ru, got {extracted[0].CountryCode}");
    var jpUnderscore = InternetConfigDiscoveryService.ExtractInlineConfigs(mixedPayload, "server_0_JP");
    Assert(jpUnderscore[0].CountryCode == "jp", $"Expected server_0_JP -> jp, got {jpUnderscore[0].CountryCode}");
    Assert(VpnProfile.NormalizeKnownCode("th") == "th", "Thailand code normalization failed");
    Assert(VpnProfile.NormalizeKnownCode("ru") == "ru", "Russia code normalization failed");
    Assert(VpnProfile.NormalizeKnownCode("uk") == "gb", "UK alias normalization failed");
    Console.WriteLine("[PASS] InternetConfigDiscoveryService extraction & 26-country flag mapping");
    passed++;
}

// 8. Security audit regressions (SelfHostedDeployer injection & port bounds)
{
    var sk = new KeyPairResult { PrivateKey = "sp", PublicKey = "sPub" };
    var ck = new KeyPairResult { PrivateKey = "cp", PublicKey = "cPub", PresharedKey = "psk" };
    bool threwHost = false;
    try { SelfHostedDeployer.GenerateDeployment(sk, ck, "1.2.3.4; rm -rf /", 51820); } catch (ArgumentException) { threwHost = true; }
    Assert(threwHost, "SelfHostedDeployer should reject shell injection host");

    bool threwPort = false;
    try { SelfHostedDeployer.GenerateDeployment(sk, ck, "1.2.3.4", 70000); } catch (ArgumentOutOfRangeException) { threwPort = true; }
    Assert(threwPort, "SelfHostedDeployer should reject port > 65535");

    var safeJson = SelfHostedDeployer.GenerateDeployment(sk, ck, "198.51.100.5", 51820, obfsKey: "bad\"quote\\key").ServerJson;
    using var parsed = System.Text.Json.JsonDocument.Parse(safeJson);
    Assert(parsed.RootElement.GetProperty("obfs_key").GetString() == "bad\"quote\\key", "ServerJson must safely escape quotes");
    Console.WriteLine("[PASS] SelfHostedDeployer security sanitization & bounds check");
    passed++;
}

// 9. ProtectionStore round-trip persistence
{
    string tmpDir = Path.Combine(Path.GetTempPath(), "vortuvpn-prot-test-" + Guid.NewGuid().ToString("N"));
    try
    {
        var pStore = new ProtectionStore(tmpDir);
        pStore.Save(new SmartProtectionSettings
        {
            ThreatShieldEnabled = true,
            AppGuardEnabled = true,
            CustomBlockedDomains = ["tracker.test", "ads.example"],
            BlockedApps = [@"C:\Apps\Telemetry\agent.exe"],
            VpnOnlyApps = [@"C:\Apps\Browser\app.exe"]
        });
        var loaded = pStore.Load();
        Assert(loaded.ThreatShieldEnabled && loaded.AppGuardEnabled, "Protection booleans mismatch");
        Assert(loaded.CustomBlockedDomains.Count == 2, "CustomBlockedDomains count mismatch");
        Assert(loaded.BlockedApps.Count == 1 && loaded.VpnOnlyApps.Count == 1, "AppGuard app lists mismatch");
        Console.WriteLine("[PASS] ProtectionStore persistence round-trip");
        passed++;
    }
    finally
    {
        if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true);
    }
}

// 10. SmartAppInspector real OS audit & Authenticode verification on dist binaries
{
    string distDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "dist", "VortuVPN"));
    var report = SmartAppInspector.AuditDirectory(Directory.Exists(distDir) ? distDir : null);
    Assert(!string.IsNullOrWhiteSpace(report.SmartAppControlMode), "SmartAppControlMode must be populated");
    string text = SmartAppInspector.FormatReportSummary(report);
    Assert(text.Contains("Windows Smart App Control:", StringComparison.Ordinal), "Formatted audit header missing");
    Console.WriteLine($"[PASS] SmartAppInspector audit ({report.SmartAppControlMode}, signed {report.SignedCount}/{report.TotalCount})");
    passed++;
}

// 11. ProbeOpenVpnTcpDaemonAsync measures real OpenVPN daemon round-trip (not TCP SYN-ACK alone)
{
    var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
    listener.Start();
    int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
    var serverTask = Task.Run(async () =>
    {
        using var client = await listener.AcceptTcpClientAsync();
        using var stream = client.GetStream();
        byte[] req = new byte[16];
        int got = 0;
        while (got < 16)
        {
            int n = await stream.ReadAsync(req.AsMemory(got, 16 - got));
            if (n <= 0) return;
            got += n;
        }
        await Task.Delay(75);
        byte[] reply = [0x00, 0x0E, 0x40, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0];
        await stream.WriteAsync(reply);
        await stream.FlushAsync();
    });

    double? rtt = await VpnGateDirectoryService.ProbeOpenVpnTcpDaemonAsync($"127.0.0.1:{port}", "", 2500);
    await serverTask;
    listener.Stop();
    Assert(rtt.HasValue && rtt.Value >= 55.0, $"Expected OpenVPN daemon RTT >= 55 ms reflecting server reply delay, got {rtt}");
    Console.WriteLine($"[PASS] ProbeOpenVpnTcpDaemonAsync measures full daemon RTT ({rtt.Value:0} ms)");
    passed++;
}

Console.WriteLine($"All {passed} C# Core tests passed.");

if (args.Contains("--live", StringComparer.OrdinalIgnoreCase))
{
    Console.WriteLine("Running live InternetConfigDiscoveryService verification...");
    var live = await InternetConfigDiscoveryService.DiscoverAsync("", null, false, maxResults: 24);
    Console.WriteLine($"Live discovery: {live.Profiles.Count} verified servers from {live.SourcesScanned} sources ({live.FilteredDeadCount} dead filtered).");
    foreach (var p in live.Profiles)
    {
        Console.WriteLine($"  [{p.CountryCode}] {p.ProtocolBadge,-4} {p.Name,-34} {p.Endpoint,-24} {p.LatencyLabel}");
    }
    Assert(live.Profiles.Count >= 5, $"Expected at least 5 live verified multi-country servers, got {live.Profiles.Count}");
}
