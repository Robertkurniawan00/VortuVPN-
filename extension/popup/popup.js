// VortuVPN Extension - Popup Controller (v1.1)

document.addEventListener("DOMContentLoaded", async () => {
  const btnToggleConnect = document.getElementById("btnToggleConnect");
  const statusBadge = document.getElementById("statusBadge");
  const headline = document.getElementById("connectionHeadline");
  const subtext = document.getElementById("connectionSub");
  const txtPublicIP = document.getElementById("txtPublicIP");
  const txtPing = document.getElementById("txtPing");
  const serverSelect = document.getElementById("serverSelect");
  const customProxySection = document.getElementById("customProxySection");
  const customScheme = document.getElementById("customScheme");
  const customHost = document.getElementById("customHost");
  const customPort = document.getElementById("customPort");
  const btnSaveCustomProxy = document.getElementById("btnSaveCustomProxy");
  const chkWebRtcShield = document.getElementById("chkWebRtcShield");
  const chkTrackerShield = document.getElementById("chkTrackerShield");
  const chkBypassLan = document.getElementById("chkBypassLan");
  const chkStreamBypass = document.getElementById("chkStreamBypass");
  const btnRefreshPing = document.getElementById("btnRefreshPing");

  const coreOnlineBadge = document.getElementById("coreOnlineBadge");
  const coreDetailText = document.getElementById("coreDetailText");
  const btnDisconnectCoreL3 = document.getElementById("btnDisconnectCoreL3");
  const lblTrackerShield = document.getElementById("lblTrackerShield");

  const siteBypassCard = document.getElementById("siteBypassCard");
  const txtCurrentDomain = document.getElementById("txtCurrentDomain");
  const btnToggleSiteBypass = document.getElementById("btnToggleSiteBypass");

  let activeDomain = "";
  let cachedBypassDomains = [];

  function sendMsg(payload, onSuccess) {
    chrome.runtime.sendMessage(payload, (resp) => {
      if (chrome.runtime.lastError || !resp || !resp.success) return;
      if (onSuccess) onSuccess(resp);
    });
  }

  function formatSpeedMbps(bps) {
    return ((bps || 0) * 8 / 1_000_000).toFixed(2);
  }

  function syncCoreUI(coreStatus) {
    if (!coreStatus) {
      coreOnlineBadge.textContent = "Offline";
      coreOnlineBadge.className = "mini-pill offline";
      coreDetailText.textContent = "Open VortuVPN.exe to connect";
      btnDisconnectCoreL3.classList.add("hidden");
      if (lblTrackerShield) lblTrackerShield.textContent = "Threat & Ad Shield";
      return;
    }

    if (lblTrackerShield) {
      const hits = coreStatus.shield_blocked_hits || 0;
      lblTrackerShield.textContent = hits > 0 ? `Threat & Ad Shield (${hits} blocked)` : "Threat & Ad Shield";
    }

    coreOnlineBadge.textContent = coreStatus.state === "Connected" ? "VPN On" : "Ready";
    coreOnlineBadge.className = "mini-pill online";

    if (coreStatus.state === "Connected") {
      const rx = formatSpeedMbps(coreStatus.rx_bps);
      const tx = formatSpeedMbps(coreStatus.tx_bps);
      const proto = coreStatus.protocol ? `${coreStatus.protocol} · ` : "";
      const profName = coreStatus.profile_name || "VPN Active";
      coreDetailText.textContent = `${proto}${profName} · ↓ ${rx} ↑ ${tx} Mbps`;
      btnDisconnectCoreL3.classList.remove("hidden");
    } else {
      coreDetailText.textContent = `Local proxy :${coreStatus.proxy_port || 10808} active`;
      btnDisconnectCoreL3.classList.add("hidden");
    }
  }

  function syncBypassButton() {
    if (!activeDomain) return;
    const isBypassed = cachedBypassDomains.includes(activeDomain);
    btnToggleSiteBypass.textContent = isBypassed ? "Bypassed" : "Bypass";
    btnToggleSiteBypass.classList.toggle("active", isBypassed);
  }

  function syncUI(state, presetServers, coreStatus) {
    cachedBypassDomains = Array.isArray(state.bypassDomains) ? state.bypassDomains : [];

    if (state.connected) {
      btnToggleConnect.classList.add("connected");
      statusBadge.textContent = "On";
      statusBadge.className = "status-badge connected";
      headline.textContent = "Protected";
      headline.style.color = "#2DD4BF";

      if (state.selectedServer === "custom" && state.customProxy) {
        const sc = (state.customProxy.scheme || "socks5").toUpperCase();
        subtext.textContent = `${sc} ${state.customProxy.host || "127.0.0.1"}:${state.customProxy.port || 10808}`;
      } else {
        const s = presetServers && presetServers[state.selectedServer];
        subtext.textContent = s ? s.name : "Proxy active";
      }
    } else {
      btnToggleConnect.classList.remove("connected");
      statusBadge.textContent = "Off";
      statusBadge.className = "status-badge disconnected";
      headline.textContent = "Not Connected";
      headline.style.color = "#F3F6FA";
      subtext.textContent = "Browser proxy is off";
    }

    if (state.selectedServer) {
      serverSelect.value = state.selectedServer;
    }
    customProxySection.classList.toggle("hidden", state.selectedServer !== "custom");

    if (state.customProxy) {
      customScheme.value = state.customProxy.scheme || "socks5";
      customHost.value = state.customProxy.host || "127.0.0.1";
      customPort.value = state.customProxy.port || 10808;
    }

    chkWebRtcShield.checked = !!state.webrtcShield;
    chkTrackerShield.checked = !!state.trackerShield;
    chkBypassLan.checked = !!state.bypassLan;
    if (chkStreamBypass) chkStreamBypass.checked = !!state.streamBypass;

    syncCoreUI(coreStatus);
    syncBypassButton();
  }

  // Detect active tab domain for Per-Site Split-Tunneling
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tabs && tabs[0] && tabs[0].url && tabs[0].url.startsWith("http")) {
      const urlObj = new URL(tabs[0].url);
      activeDomain = urlObj.hostname.toLowerCase();
      txtCurrentDomain.textContent = activeDomain;
      siteBypassCard.classList.remove("hidden");
    }
  } catch {
    // Ignore restricted chrome:// or edge:// tabs
  }

  sendMsg({ type: "GET_STATE" }, (resp) => {
    syncUI(resp.state, resp.presetServers, resp.coreStatus);
  });

  async function fetchPublicIP() {
    txtPublicIP.textContent = "...";
    const imgFlag = document.getElementById("imgCountryFlag");
    const supportedFlags = new Set([
      "id", "sg", "jp", "us", "de", "nl", "fr", "gb", "au", "hk", "kr", "ca",
      "ru", "th", "in", "vn", "tw", "my", "pl", "ro", "br", "ch", "se", "fi", "tr", "ua"
    ]);
    try {
      const res = await fetch("https://1.1.1.1/cdn-cgi/trace", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      const match = text.match(/^ip=(.+)$/m);
      const locMatch = text.match(/^loc=(.+)$/m);
      const warpMatch = text.match(/^warp=(.+)$/m);
      const ip = match ? match[1].trim() : "Unknown";
      const loc = locMatch ? locMatch[1].trim().toLowerCase() : "globe";
      const warpTag = warpMatch && warpMatch[1].trim() === "on" ? " (WARP)" : "";
      txtPublicIP.textContent = ip + warpTag;
      if (imgFlag) {
        imgFlag.src = supportedFlags.has(loc) ? `../flags/${loc}.png` : "../flags/globe.png";
      }
    } catch {
      txtPublicIP.textContent = "Direct / Hidden";
      if (imgFlag) imgFlag.src = "../flags/globe.png";
    }
  }

  async function measurePing() {
    txtPing.textContent = "...";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1500);
    try {
      const bridgeRes = await fetch("http://127.0.0.1:10809/api/probe?host=1.1.1.1", {
        cache: "no-store",
        signal: controller.signal
      });
      if (bridgeRes.ok) {
        const probe = await bridgeRes.json();
        if (probe && probe.reachable) {
          txtPing.textContent = `${probe.latency_ms.toFixed(1)} ms`;
          return;
        }
      }
    } catch {
      // Fallback to browser timing if Core HTTP bridge isn't running
    } finally {
      clearTimeout(timer);
    }

    const start = performance.now();
    try {
      await fetch("https://www.cloudflare.com/cdn-cgi/trace", { mode: "no-cors", cache: "no-store" });
      txtPing.textContent = `${Math.round(performance.now() - start)} ms`;
    } catch {
      txtPing.textContent = "-- ms";
    }
  }

  fetchPublicIP();
  measurePing();

  btnToggleConnect.addEventListener("click", () => {
    sendMsg({ type: "TOGGLE_CONNECT" }, () => {
      sendMsg({ type: "GET_STATE" }, (sResp) => {
        syncUI(sResp.state, sResp.presetServers, sResp.coreStatus);
        setTimeout(() => {
          fetchPublicIP();
          measurePing();
        }, 400);
      });
    });
  });

  serverSelect.addEventListener("change", () => {
    const serverId = serverSelect.value;
    customProxySection.classList.toggle("hidden", serverId !== "custom");
    sendMsg({ type: "SET_SERVER", serverId }, () => {
      sendMsg({ type: "GET_STATE" }, (sResp) => {
        syncUI(sResp.state, sResp.presetServers, sResp.coreStatus);
      });
    });
  });

  btnSaveCustomProxy.addEventListener("click", () => {
    const rawHost = customHost.value.trim();
    const safeHost = /^[a-zA-Z0-9.\-:\[\]]+$/.test(rawHost) ? rawHost : "127.0.0.1";
    const parsedPort = parseInt(customPort.value, 10);
    const safePort = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : 10808;
    const safeScheme = ["socks5", "http", "https"].includes(customScheme.value) ? customScheme.value : "socks5";
    customHost.value = safeHost;
    customPort.value = safePort;
    customScheme.value = safeScheme;
    const proxy = { scheme: safeScheme, host: safeHost, port: safePort };
    sendMsg({ type: "SET_CUSTOM_PROXY", proxy }, () => {
      btnSaveCustomProxy.textContent = "Saved";
      setTimeout(() => { btnSaveCustomProxy.textContent = "Save"; }, 1400);
    });
  });

  btnToggleSiteBypass.addEventListener("click", () => {
    if (!activeDomain) return;
    sendMsg({ type: "TOGGLE_DOMAIN_BYPASS", domain: activeDomain }, (resp) => {
      cachedBypassDomains = resp.bypassDomains || [];
      syncBypassButton();
    });
  });

  btnDisconnectCoreL3.addEventListener("click", () => {
    sendMsg({ type: "DISCONNECT_CORE_L3" }, (resp) => {
      syncCoreUI(resp.coreStatus);
      setTimeout(fetchPublicIP, 400);
    });
  });

  chkWebRtcShield.addEventListener("change", () => {
    sendMsg({ type: "SET_OPTION", key: "webrtcShield", value: chkWebRtcShield.checked });
  });

  chkTrackerShield.addEventListener("change", () => {
    sendMsg({ type: "SET_OPTION", key: "trackerShield", value: chkTrackerShield.checked }, (resp) => {
      if (resp.coreStatus) syncCoreUI(resp.coreStatus);
    });
  });

  chkBypassLan.addEventListener("change", () => {
    sendMsg({ type: "SET_OPTION", key: "bypassLan", value: chkBypassLan.checked });
  });

  if (chkStreamBypass) {
    chkStreamBypass.addEventListener("change", () => {
      sendMsg({ type: "SET_OPTION", key: "streamBypass", value: chkStreamBypass.checked });
    });
  }

  btnRefreshPing.addEventListener("click", () => {
    measurePing();
    fetchPublicIP();
  });
});
