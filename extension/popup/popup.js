// VortuVPN Extension - Popup Controller (v1.2 · 2-Mode Desktop & Extension-Only)

document.addEventListener("DOMContentLoaded", async () => {
  const btnToggleConnect = document.getElementById("btnToggleConnect");
  const statusBadge = document.getElementById("statusBadge");
  const headline = document.getElementById("connectionHeadline");
  const subtext = document.getElementById("connectionSub");
  const txtPublicIP = document.getElementById("txtPublicIP");
  const txtPing = document.getElementById("txtPing");

  const btnModeDesktop = document.getElementById("btnModeDesktop");
  const btnModeExtension = document.getElementById("btnModeExtension");
  const desktopSyncCard = document.getElementById("desktopSyncCard");
  const extStandaloneCard = document.getElementById("extStandaloneCard");
  const extRelayText = document.getElementById("extRelayText");
  const btnSwitchExtNode = document.getElementById("btnSwitchExtNode");
  const lblServerSelect = document.getElementById("lblServerSelect");
  const btnRefreshServers = document.getElementById("btnRefreshServers");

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
  let cachedDesktopServers = [];
  let cachedExtCountries = [];
  let lastDropdownSignature = "";
  let localErrorOverride = "";
  let latestStateSnapshot = null;
  let autoRepairedThisOpen = false;

  function sendMsg(payload, onSuccess, onError) {
    chrome.runtime.sendMessage(payload, (resp) => {
      if (chrome.runtime.lastError) {
        if (onError) onError(chrome.runtime.lastError.message);
        return;
      }
      if (!resp || !resp.success) {
        if (onError) onError((resp && resp.error) || "Action failed");
        return;
      }
      if (onSuccess) onSuccess(resp);
    });
  }

  async function fetchWithTimeout(url, opts = {}, timeoutMs = 3000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await fetch(url, { ...opts, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  }

  function formatSpeedMbps(bps) {
    return ((bps || 0) * 8 / 1_000_000).toFixed(2);
  }

  function renderServerOptions(state, desktopServers, extCountries) {
    const mode = state.mode === "extension" ? "extension" : "desktop";
    const srvList = Array.isArray(desktopServers) ? desktopServers : [];
    const cntList = Array.isArray(extCountries) ? extCountries : [];

    const sig = mode === "extension"
      ? `ext|${cntList.length}`
      : `desk|${srvList.map((s) => `${s.id}:${s.latency_ms || ""}`).join(",")}`;

    if (sig !== lastDropdownSignature) {
      lastDropdownSignature = sig;
      while (serverSelect.firstChild) {
        serverSelect.removeChild(serverSelect.firstChild);
      }

      if (mode === "extension") {
        const optAuto = document.createElement("option");
        optAuto.value = "auto";
        optAuto.textContent = "⚡ Auto Fastest (Global)";
        serverSelect.appendChild(optAuto);

        const grp = document.createElement("optgroup");
        grp.label = "Country Proxies (Extension Only)";
        for (const c of cntList) {
          if (c.code === "auto") continue;
          const opt = document.createElement("option");
          opt.value = c.code;
          opt.textContent = `[${c.code.toUpperCase()}] ${c.name}`;
          grp.appendChild(opt);
        }
        serverSelect.appendChild(grp);

        const optCustom = document.createElement("option");
        optCustom.value = "custom";
        optCustom.textContent = "Custom SOCKS5 / HTTP Proxy";
        serverSelect.appendChild(optCustom);
      } else {
        const optS5 = document.createElement("option");
        optS5.value = "desktop_socks5";
        optS5.textContent = "Shield Proxy Only · SOCKS5 (:10808)";
        serverSelect.appendChild(optS5);

        const optHttp = document.createElement("option");
        optHttp.value = "desktop_http";
        optHttp.textContent = "Shield Proxy Only · HTTP (:10808)";
        serverSelect.appendChild(optHttp);

        if (srvList.length > 0) {
          const grp = document.createElement("optgroup");
          grp.label = "Desktop VPN Country Servers";
          for (const s of srvList) {
            const opt = document.createElement("option");
            opt.value = `desktop_srv:${s.id}`;
            const cc = (s.country_code || "globe").toLowerCase();
            const tag = cc === "globe" ? "[GL]" : `[${cc.toUpperCase()}]`;
            const lat = typeof s.latency_ms === "number" ? ` · ${Math.round(s.latency_ms)} ms` : "";
            const proto = s.protocol === "OpenVPN" ? "OVPN" : "WG";
            opt.textContent = `${tag} ${s.name} (${proto}${lat})`;
            grp.appendChild(opt);
          }
          serverSelect.appendChild(grp);
        }
      }
    }

    const desiredVal = mode === "extension"
      ? (state.selectedExtCountry || "auto")
      : (state.selectedServer || "desktop_socks5");

    const hasOption = Array.from(serverSelect.options).some((o) => o.value === desiredVal);
    if (hasOption) {
      serverSelect.value = desiredVal;
    }
  }

  function syncCoreUI(coreStatus) {
    if (!coreStatus) {
      coreOnlineBadge.textContent = "Offline";
      coreOnlineBadge.className = "mini-pill offline";
      coreDetailText.textContent = "Open VortuVPN.exe or use Extension Only";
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

  function syncUI(state, coreStatus, desktopServers, extCountries) {
    latestStateSnapshot = state;
    if (Array.isArray(desktopServers)) cachedDesktopServers = desktopServers;
    if (Array.isArray(extCountries)) cachedExtCountries = extCountries;
    cachedBypassDomains = Array.isArray(state.bypassDomains) ? state.bypassDomains : [];

    const isExtMode = state.mode === "extension";
    btnModeDesktop.classList.toggle("active", !isExtMode);
    btnModeExtension.classList.toggle("active", isExtMode);
    desktopSyncCard.classList.toggle("hidden", isExtMode);
    extStandaloneCard.classList.toggle("hidden", !isExtMode);
    lblServerSelect.textContent = isExtMode ? "Country Proxy (Standalone)" : "Desktop VPN Country / Proxy";
    btnRefreshServers.classList.toggle("hidden", isExtMode);

    renderServerOptions(state, cachedDesktopServers, cachedExtCountries);

    btnToggleConnect.classList.remove("connected", "connecting");

    if (isExtMode) {
      customProxySection.classList.toggle("hidden", state.selectedExtCountry !== "custom");
      btnSwitchExtNode.classList.toggle("hidden", !state.connected || state.selectedExtCountry === "custom");

      if (state.extBusy) {
        btnToggleConnect.classList.add("connecting");
        statusBadge.textContent = "...";
        statusBadge.className = "status-badge disconnected";
        headline.textContent = "Connecting...";
        headline.style.color = "#F59E0B";
        subtext.textContent = state.extStatusText || "Probing country relay...";
        extRelayText.textContent = state.extStatusText || "Searching verified node...";
      } else if (state.connected) {
        btnToggleConnect.classList.add("connected");
        statusBadge.textContent = "On";
        statusBadge.className = "status-badge connected";
        headline.style.color = "#2DD4BF";

        if (state.selectedExtCountry === "custom" && state.customProxy) {
          headline.textContent = "Protected · Custom";
          const sc = (state.customProxy.scheme || "socks5").toUpperCase();
          subtext.textContent = `${sc} ${state.customProxy.host}:${state.customProxy.port}`;
          extRelayText.textContent = `Custom ${sc} ${state.customProxy.host}:${state.customProxy.port}`;
        } else if (state.activeExtProxy) {
          const p = state.activeExtProxy;
          const cc = (p.country || state.selectedExtCountry || "auto").toUpperCase();
          headline.textContent = `Protected · ${cc}`;
          subtext.textContent = `${(p.scheme || "socks5").toUpperCase()} ${p.ip || p.host} (${p.latencyMs || "--"} ms)`;
          extRelayText.textContent = `Active node: ${p.host}:${p.port}`;
        } else {
          headline.textContent = "Protected";
          subtext.textContent = "Extension proxy active";
        }
      } else {
        statusBadge.textContent = "Off";
        statusBadge.className = "status-badge disconnected";
        if (localErrorOverride) {
          headline.textContent = "Relay Unavailable";
          headline.style.color = "#F59E0B";
          subtext.textContent = localErrorOverride;
        } else {
          headline.textContent = "Not Connected";
          headline.style.color = "#F3F6FA";
          subtext.textContent = "Extension-Only proxy is off";
        }
        extRelayText.textContent = "Standalone · No Desktop App needed";
      }
    } else {
      // Desktop Mode
      customProxySection.classList.add("hidden");
      if (state.connected) {
        if (!coreStatus) {
          statusBadge.textContent = "Wait";
          statusBadge.className = "status-badge disconnected";
          headline.textContent = "Proxy Paused";
          headline.style.color = "#F59E0B";
          subtext.textContent = "Desktop Core offline — try Extension Only";
        } else {
          btnToggleConnect.classList.add("connected");
          statusBadge.textContent = "On";
          statusBadge.className = "status-badge connected";
          headline.style.color = "#2DD4BF";

          if (coreStatus.state === "Connected") {
            headline.textContent = "Protected · VPN";
            subtext.textContent = coreStatus.profile_name || "VPN Tunnel Active";
          } else if (coreStatus.state === "Connecting") {
            btnToggleConnect.classList.remove("connected");
            btnToggleConnect.classList.add("connecting");
            headline.textContent = "Connecting VPN...";
            headline.style.color = "#F59E0B";
            subtext.textContent = "Establishing Layer-3 tunnel...";
          } else {
            headline.textContent = "Shield Proxy On";
            const port = coreStatus.proxy_port || 10808;
            subtext.textContent = `Local proxy :${port} · L3 VPN Off`;
          }
        }
      } else {
        statusBadge.textContent = "Off";
        statusBadge.className = "status-badge disconnected";
        if (localErrorOverride) {
          headline.textContent = "Connection Error";
          headline.style.color = "#F59E0B";
          subtext.textContent = localErrorOverride;
        } else {
          headline.textContent = "Not Connected";
          headline.style.color = "#F3F6FA";
          subtext.textContent = "Browser proxy is off";
        }
      }
      syncCoreUI(coreStatus);
    }

    if (state.customProxy) {
      customScheme.value = state.customProxy.scheme || "socks5";
      customHost.value = state.customProxy.host || "127.0.0.1";
      customPort.value = state.customProxy.port || 10808;
    }

    chkWebRtcShield.checked = !!state.webrtcShield;
    chkTrackerShield.checked = !!state.trackerShield;
    chkBypassLan.checked = !!state.bypassLan;
    if (chkStreamBypass) chkStreamBypass.checked = !!state.streamBypass;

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

  sendMsg({ type: "GET_STATE", includeServers: true }, (resp) => {
    syncUI(resp.state, resp.coreStatus, resp.desktopServers, resp.extCountries);
  });

  async function fetchPublicIP() {
    txtPublicIP.textContent = "...";
    const imgFlag = document.getElementById("imgCountryFlag");
    const supportedFlags = new Set([
      "id", "sg", "jp", "us", "de", "nl", "fr", "gb", "au", "hk", "kr", "ca",
      "ru", "th", "in", "vn", "tw", "my", "pl", "ro", "br", "ch", "se", "fi", "tr", "ua"
    ]);
    const applyIp = (ip, locCode, extraTag = "") => {
      txtPublicIP.textContent = (ip || "Unknown") + extraTag;
      if (imgFlag) {
        const loc = (locCode || "globe").toLowerCase();
        imgFlag.src = supportedFlags.has(loc) ? `../flags/${loc}.png` : "../flags/globe.png";
      }
    };

    try {
      const res = await fetchWithTimeout("https://1.1.1.1/cdn-cgi/trace", { cache: "no-store" }, 2500);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      const match = text.match(/^ip=(.+)$/m);
      const locMatch = text.match(/^loc=(.+)$/m);
      const warpMatch = text.match(/^warp=(.+)$/m);
      if (match) {
        const warpTag = warpMatch && warpMatch[1].trim() === "on" ? " (WARP)" : "";
        applyIp(match[1].trim(), locMatch ? locMatch[1].trim() : "globe", warpTag);
        return;
      }
    } catch {
      // Fallback
    }

    try {
      const res2 = await fetchWithTimeout("http://ip-api.com/json/?fields=query,countryCode", { cache: "no-store" }, 3000);
      if (res2.ok) {
        const data = await res2.json();
        if (data && data.query) {
          applyIp(data.query, data.countryCode || "globe");
          return;
        }
      }
    } catch {
      // Fallback
    }

    try {
      const res3 = await fetchWithTimeout("https://api.ipify.org?format=json", { cache: "no-store" }, 3000);
      if (res3.ok) {
        const data = await res3.json();
        if (data && data.ip) {
          applyIp(data.ip, "globe");
          return;
        }
      }
    } catch {
      // Offline
    }

    txtPublicIP.textContent = "Direct / Offline";
    if (imgFlag) imgFlag.src = "../flags/globe.png";

    if (!autoRepairedThisOpen && latestStateSnapshot &&
        latestStateSnapshot.mode === "extension" &&
        latestStateSnapshot.connected &&
        !latestStateSnapshot.extBusy &&
        latestStateSnapshot.selectedExtCountry !== "custom") {
      autoRepairedThisOpen = true;
      sendMsg({ type: "SWITCH_EXT_NODE" }, () => {
        sendMsg({ type: "GET_STATE" }, (sResp) => {
          syncUI(sResp.state, sResp.coreStatus, sResp.desktopServers, sResp.extCountries);
          fetchPublicIP();
          measurePing();
        });
      });
    }
  }

  async function measurePing() {
    txtPing.textContent = "...";
    const probes = [];
    const probeUrl = "https://www.gstatic.com/generate_204";
    try {
      // Request 1 warms TCP/TLS/proxy path; requests 2 & 3 measure true warm browser-path RTT
      await fetchWithTimeout(probeUrl, { mode: "no-cors", cache: "no-store" }, 3200);
      for (let i = 0; i < 2; i++) {
        const start = performance.now();
        await fetchWithTimeout(`${probeUrl}?_t=${Date.now()}_${i}`, { mode: "no-cors", cache: "no-store" }, 2800);
        probes.push(Math.max(1, Math.round(performance.now() - start)));
      }
      txtPing.textContent = `${Math.min(...probes)} ms`;
      return;
    } catch {
      // Try secondary Cloudflare edge trace before reporting Timeout
    }

    try {
      await fetchWithTimeout("https://1.1.1.1/cdn-cgi/trace", { cache: "no-store" }, 3000);
      const start = performance.now();
      await fetchWithTimeout("https://1.1.1.1/cdn-cgi/trace", { cache: "no-store" }, 2800);
      txtPing.textContent = `${Math.max(1, Math.round(performance.now() - start))} ms`;
    } catch {
      const isProxyActive = !!(latestStateSnapshot && latestStateSnapshot.connected);
      txtPing.textContent = isProxyActive ? "Timeout" : "-- ms";
    }
  }

  fetchPublicIP();
  measurePing();

  const pollTimer = setInterval(() => {
    sendMsg({ type: "GET_STATE" }, (sResp) => {
      syncUI(sResp.state, sResp.coreStatus, sResp.desktopServers, sResp.extCountries);
    });
  }, 1500);
  window.addEventListener("unload", () => clearInterval(pollTimer));

  function handleModeSwitch(mode) {
    localErrorOverride = "";
    lastDropdownSignature = "";
    sendMsg({ type: "SET_MODE", mode }, () => {
      sendMsg({ type: "GET_STATE", includeServers: true }, (sResp) => {
        syncUI(sResp.state, sResp.coreStatus, sResp.desktopServers, sResp.extCountries);
        fetchPublicIP();
        measurePing();
      });
    });
  }

  btnModeDesktop.addEventListener("click", () => handleModeSwitch("desktop"));
  btnModeExtension.addEventListener("click", () => handleModeSwitch("extension"));

  btnToggleConnect.addEventListener("click", () => {
    localErrorOverride = "";
    btnToggleConnect.classList.add("connecting");
    headline.textContent = "Connecting...";
    headline.style.color = "#F59E0B";
    subtext.textContent = btnModeExtension.classList.contains("active")
      ? "Verifying country relay..."
      : "Starting tunnel...";

    sendMsg(
      { type: "TOGGLE_CONNECT" },
      () => {
        sendMsg({ type: "GET_STATE", includeServers: true }, (sResp) => {
          syncUI(sResp.state, sResp.coreStatus, sResp.desktopServers, sResp.extCountries);
          setTimeout(() => {
            fetchPublicIP();
            measurePing();
          }, 400);
        });
      },
      (errMsg) => {
        localErrorOverride = errMsg;
        sendMsg({ type: "GET_STATE" }, (sResp) => {
          syncUI(sResp.state, sResp.coreStatus, sResp.desktopServers, sResp.extCountries);
          setTimeout(() => {
            fetchPublicIP();
            measurePing();
          }, 350);
        });
      }
    );
  });

  btnSwitchExtNode.addEventListener("click", () => {
    localErrorOverride = "";
    btnSwitchExtNode.textContent = "Switching...";
    btnSwitchExtNode.disabled = true;
    sendMsg(
      { type: "SWITCH_EXT_NODE" },
      () => {
        btnSwitchExtNode.textContent = "Switch Node";
        btnSwitchExtNode.disabled = false;
        sendMsg({ type: "GET_STATE" }, (sResp) => {
          syncUI(sResp.state, sResp.coreStatus, sResp.desktopServers, sResp.extCountries);
          fetchPublicIP();
          measurePing();
        });
      },
      (errMsg) => {
        btnSwitchExtNode.textContent = "Switch Node";
        btnSwitchExtNode.disabled = false;
        localErrorOverride = errMsg;
        sendMsg({ type: "GET_STATE" }, (sResp) => {
          syncUI(sResp.state, sResp.coreStatus, sResp.desktopServers, sResp.extCountries);
        });
      }
    );
  });

  btnRefreshServers.addEventListener("click", () => {
    btnRefreshServers.textContent = "...";
    btnRefreshServers.disabled = true;
    sendMsg(
      { type: "REFRESH_DESKTOP_SERVERS" },
      (resp) => {
        btnRefreshServers.textContent = "↻ Refresh";
        btnRefreshServers.disabled = false;
        cachedDesktopServers = resp.desktopServers || [];
        lastDropdownSignature = "";
        sendMsg({ type: "GET_STATE" }, (sResp) => {
          syncUI(sResp.state, sResp.coreStatus, cachedDesktopServers, sResp.extCountries);
        });
      },
      () => {
        btnRefreshServers.textContent = "↻ Refresh";
        btnRefreshServers.disabled = false;
      }
    );
  });

  serverSelect.addEventListener("change", () => {
    localErrorOverride = "";
    const serverId = serverSelect.value;
    if (btnModeExtension.classList.contains("active")) {
      customProxySection.classList.toggle("hidden", serverId !== "custom");
    }
    sendMsg(
      { type: "SET_SERVER", serverId },
      () => {
        sendMsg({ type: "GET_STATE" }, (sResp) => {
          syncUI(sResp.state, sResp.coreStatus, sResp.desktopServers, sResp.extCountries);
          if (sResp.state && sResp.state.connected) {
            setTimeout(() => {
              fetchPublicIP();
              measurePing();
            }, 400);
          }
        });
      },
      (errMsg) => {
        localErrorOverride = errMsg;
        sendMsg({ type: "GET_STATE" }, (sResp) => {
          syncUI(sResp.state, sResp.coreStatus, sResp.desktopServers, sResp.extCountries);
          setTimeout(() => {
            fetchPublicIP();
            measurePing();
          }, 350);
        });
      }
    );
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
    sendMsg({ type: "GET_STATE", includeServers: true }, (sResp) => {
      syncUI(sResp.state, sResp.coreStatus, sResp.desktopServers, sResp.extCountries);
    });
    measurePing();
    fetchPublicIP();
  });
});
