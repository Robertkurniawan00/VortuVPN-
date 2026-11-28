# VortuVPN

<p align="center">
  <img src="assets/vortuvpn_logo.png" alt="VortuVPN Logo" width="120" />
</p>

VortuVPN is an open-source Layer-3 VPN client and self-hosted server solution for Windows, built using C, Go, C# (.NET 8), and JavaScript. It provides full-tunnel WireGuard and OpenVPN connectivity, kernel-level leak protection via the Windows Filtering Platform (WFP), local DNS ad/tracker filtering, and an optional browser companion extension.

---

## Features

- **Dual Protocol Support**: Native Layer-3 WireGuard via Wintun (`Noise_IKpsk2`) and portable OpenVPN 2.6.14.
- **Hardware & Kernel Leak Protection**: Dynamic Windows Filtering Platform (WFP) sessions for zero-leak IPv4/IPv6 kill-switch and per-process application blocking.
- **Background Core Service**: Windows service (`VortuVPNCore`) running with ACL-secured Named Pipe IPC (`\\.\pipe\VortuVPNCore`), allowing client operations without requiring elevation prompts on every launch.
- **Local Proxy & DNS Shield**: Embedded SOCKS5/HTTP CONNECT proxy and DNS resolver blocking malware, ads, and telemetry domains.
- **Clean WPF Client**: Built on .NET 8 with DPAPI-encrypted credential storage, real-time bandwidth metrics, ping/latency testing, and system tray integration.
- **Chromium Extension Companion**: Manifest V3 extension providing WebRTC leak prevention, Declarative Net Request rules, and one-click desktop synchronization.
- **Self-Hosted Server**: Standalone cross-platform WireGuard server (Linux and Windows) with automated `iptables` NAT configuration and Docker support.

---

## Architecture Overview

```
+-------------------------------------------------------------+
|                      VortuVPN.App                           |
|        .NET 8 WPF Desktop Client & System Tray UI           |
+------------------------------+------------------------------+
                               | Named Pipe IPC (ACL-secured)
+------------------------------v------------------------------+
|                    vortuvpn-core (Go)                       |
|   Windows Service, Protocol Engine, Local Proxy & DNS Shield|
+---------------+------------------------------+---------------+
                |                              |
+---------------v---------------+ +------------v---------------+
|     VortuVPN.Wfp.dll (C)      | |   Wintun / OpenVPN Tunnel  |
|  Kernel-level WFP Killswitch  | |   Layer-3 Virtual Adapter  |
+-------------------------------+ +----------------------------+
```

| Component | Language / Framework | Role |
| :--- | :--- | :--- |
| **`src/VortuVPN.App`** | C# (.NET 8 WPF) | Desktop application, profile management, diagnostics, and system tray. |
| **`src/VortuVPN.Core`** | C# (.NET 8) | Shared business logic, Win32 P/Invoke, DPAPI encryption, and IPC client. |
| **`engine/cmd/vortuvpn-core`** | Go | Background service managing network interfaces, DNS proxy, and tunnels. |
| **`engine/cmd/vortuvpn-server`** | Go | Standalone WireGuard server for Linux and Windows hosts. |
| **`native/VortuVPN.Wfp`** | C (Win32 WFP) | Low-level WFP sublayer driver for dynamic firewall filtering and app locks. |
| **`extension/`** | JavaScript (MV3) | Browser extension companion for PAC routing and WebRTC protection. |
| **`deploy/`** | Shell / Docker / Inno | Linux deployment scripts, Docker container definitions, and Windows installer. |

---

## Building from Source

### Prerequisites

- Windows 10/11 (64-bit)
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
- [Go 1.22+](https://go.dev/)
- [Zig](https://ziglang.org/) (used as a cross-compiler for native C WFP components) or MSVC
- PowerShell 5.1 or PowerShell 7+

### Build Steps

Run the automated build script to restore dependencies, compile native libraries, build Go binaries, and publish the WPF application:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

To sign the resulting binaries with an Authenticode certificate:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -CertPfxPath .\cert.pfx -CertPassword "YOUR_PASSWORD"
```

All build artifacts will be placed in the `dist/` directory:
- `dist/VortuVPN/VortuVPN.exe` — Desktop Client
- `dist/VortuVPN/vortuvpn-core.exe` — Core Background Service
- `dist/VortuVPN/VortuVPN.Wfp.dll` — Native WFP Library
- `dist/VortuVPN/wintun.dll` — Layer-3 TUN Driver
- `dist/server-win-x64/` & `dist/linux-amd64/` — Server Binaries
- `dist/VortuVPN-win-x64.zip` — Portable Release Archive

---

## Deploying the Server

A Debian/Ubuntu host can be configured as a WireGuard gateway using the included deployment script:

```bash
sudo bash deploy/install-server.sh
```

Or deploy via Docker:

```bash
docker build -f deploy/Dockerfile.server -t vortuvpn-server .
docker run -d --privileged --net=host --name vortuvpn-server vortuvpn-server
```

---

## License

This project is licensed under the MIT License.
