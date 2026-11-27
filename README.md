# VortuVPN — Multi-Language High-Speed Layer-3 Desktop VPN & Self-Hosted Server

<p align="center">
  <img src="assets/vortuvpn_logo.png" alt="VortuVPN Logo" width="128" />
</p>

VortuVPN is a Windows desktop VPN client, Chromium extension shield, and self-hosted VPN server built across C, Go, C#, JavaScript, and Python:

## Architecture

- **C (`native/VortuVPN.Wfp/`)**: Native **Windows Filtering Platform (WFP)** library (`VortuVPN.Wfp.dll`, compiled with `zig cc`) using dynamic `FWPM_SESSION_FLAG_DYNAMIC` BFE sessions for atomic Kill-Switch (IPv4/IPv6 + live LAN policy) and **Per-App WFP Guard** (block `.exe` or lock to Wintun tunnel only).
- **Go (`engine/`)**:
  - `vortuvpn-core.exe`: Layer-3 **Wintun** (`wintun.dll`) + **WireGuard** (`Noise_IKpsk2`) + **OpenVPN 2.7** controller, **Windows Service (`VortuVPNCore`)** (`LocalSystem`) with ACL-secured Named Pipe IPC (`\\.\pipe\VortuVPNCore`), **Local SOCKS5/HTTP CONNECT Proxy** (`:10808`), **Threat/Ad/Tracker Shield & Loopback DNS Proxy** (`127.0.0.53:53`), and optional **Anti-DPI `ObfsBind`**.
  - `vortuvpn-server`: Cross-platform (Linux `amd64` / Windows `amd64`) self-hosted WireGuard server with `ObfsBind` support and automated Linux `iptables` NAT/forwarding.
- **C# .NET 8 + Win32 P/Invoke (`src/`)**:
  - Self-contained WPF Desktop App (`VortuVPN.exe` — zero UAC when `VortuVPNCore` service is installed), System Tray, Win32 Job Object safety, `iphlpapi.dll` byte counters, `crypt32.dll` DPAPI encrypted profile storage, **Smart App Control / Authenticode (`WinVerifyTrust`) / MOTW Audit**, Multi-Country OpenVPN + Internet Config Auto-Discovery, Latency Racer, and Real Speedtest.
- **Browser Extension (`extension/`)**: Manifest V3 companion (`chrome.proxy` PAC split-tunneling, WebRTC leak shield, 19-rule DNR + core Threat Shield sync, and one-click Desktop L3 disconnect bridge on `:10809`).
- **Tooling & Deploy (`tools/`, `deploy/`)**: Crypto/WARP/benchmark Python utilities, Linux `systemd` installer (`deploy/install-server.sh`), Docker image (`deploy/Dockerfile.server`), and Inno Setup script (`deploy/VortuVPN.iss`).

## Build Everything

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Optional Authenticode code-signing (recommended for Windows 11 Smart App Control Enforced hosts):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -CertPfxPath .\cert.pfx -CertPassword "..."
```

Outputs:
- `dist\VortuVPN\VortuVPN.exe` (self-contained .NET 8 WPF client)
- `dist\VortuVPN\vortuvpn-core.exe` (Wintun WireGuard / OpenVPN core & Windows Service)
- `dist\VortuVPN\VortuVPN.Wfp.dll` (native C WFP Kernel Kill-Switch & App Guard)
- `dist\VortuVPN\wintun.dll` & `dist\VortuVPN\openvpn\` (Layer-3 Wintun & portable OpenVPN 2.7)
- `dist\server-win-x64\vortuvpn-server.exe` & `dist\linux-amd64\vortuvpn-server`
- `dist\VortuVPN-win-x64.zip` & `dist\VortuVPN-Extension.zip`
