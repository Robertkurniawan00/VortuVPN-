// VortuVPN Extension - Background Service Worker (Manifest V3)

const BRIDGE_URL = "http://127.0.0.1:10809";

const DEFAULT_STATE = {
  connected: false,
  selectedServer: "desktop_socks5",
  webrtcShield: true,
  trackerShield: true,
  bypassLan: true,
  streamBypass: false,
  bypassDomains: [],
  customProxy: {
    scheme: "socks5",
    host: "127.0.0.1",
    port: 10808
  }
};

const STREAMING_DOMAINS = [
  "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net",
  "disneyplus.com", "bamgrid.com", "primevideo.com", "hotstar.com",
  "vidio.com", "youtube.com", "googlevideo.com", "twitch.tv"
];

const PRESET_SERVERS = {
  desktop_socks5: {
    id: "desktop_socks5",
    name: "VortuVPN Core SOCKS5 (127.0.0.1:10808)",
    scheme: "socks5",
    host: "127.0.0.1",
    port: 10808
  },
  desktop_http: {
    id: "desktop_http",
    name: "VortuVPN Core HTTP/CONNECT (127.0.0.1:10808)",
    scheme: "http",
    host: "127.0.0.1",
    port: 10808
  },
  custom: {
    id: "custom",
    name: "Custom SOCKS5 / HTTP Proxy",
    scheme: "socks5",
    host: "127.0.0.1",
    port: 10808
  }
};

async function getState() {
  return await chrome.storage.local.get(DEFAULT_STATE);
}

async function saveState(patch) {
  await chrome.storage.local.set(patch);
}

async function fetchCoreStatus() {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1200);
  try {
    const res = await fetch(`${BRIDGE_URL}/api/status`, {
      cache: "no-store",
      signal: controller.signal
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function normalizeCustomProxy(raw) {
  const rawHost = String((raw && raw.host) || "").trim();
  const safeHost = /^[a-zA-Z0-9.\-:\[\]]+$/.test(rawHost) ? rawHost : "127.0.0.1";
  const parsedPort = parseInt(raw && raw.port, 10);
  const safePort = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : 10808;
  const rawScheme = String((raw && raw.scheme) || "socks5").toLowerCase();
  const safeScheme = ["socks5", "http", "https"].includes(rawScheme) ? rawScheme : "socks5";
  return { scheme: safeScheme, host: safeHost, port: safePort };
}

function buildPacScript(server, bypassLan, bypassDomains) {
  const host = server.host || "127.0.0.1";
  const port = parseInt(server.port, 10) || 10808;
  const scheme = (server.scheme || "socks5").toLowerCase();

  let proxyDirective = `SOCKS5 ${host}:${port}; SOCKS ${host}:${port}`;
  if (scheme === "http") {
    proxyDirective = `PROXY ${host}:${port}`;
  } else if (scheme === "https") {
    proxyDirective = `HTTPS ${host}:${port}`;
  }

  const sanitizedDomains = (Array.isArray(bypassDomains) ? bypassDomains : [])
    .map((d) => String(d).trim().toLowerCase().replace(/^\.+/, ""))
    .filter((d) => d.length > 0);

  return `
function FindProxyForURL(url, host) {
  var h = host.toLowerCase();
  // Always keep loopback direct so Desktop bridge (:10809) & proxy never self-loop
  if (h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]" || h.indexOf("127.") === 0) {
    return "DIRECT";
  }
  ${bypassLan ? `
  if (isPlainHostName(h) || shExpMatch(h, "*.local") ||
      h.indexOf("fe80:") === 0 || h.indexOf("[fe80:") === 0 ||
      h.indexOf("fc") === 0 || h.indexOf("[fc") === 0 ||
      h.indexOf("fd") === 0 || h.indexOf("[fd") === 0) {
    return "DIRECT";
  }
  // Only test IP subnets for literal IPv4 hosts so PAC never invokes local DNS resolution for domains
  if (/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(h)) {
    if (isInNet(h, "127.0.0.0", "255.0.0.0") ||
        isInNet(h, "10.0.0.0", "255.0.0.0") ||
        isInNet(h, "172.16.0.0", "255.240.0.0") ||
        isInNet(h, "192.168.0.0", "255.255.0.0") ||
        isInNet(h, "169.254.0.0", "255.255.0.0") ||
        isInNet(h, "100.64.0.0", "255.192.0.0")) {
      return "DIRECT";
    }
  }` : ""}
  var bypass = ${JSON.stringify(sanitizedDomains)};
  for (var i = 0; i < bypass.length; i++) {
    var d = bypass[i];
    if (h === d || dnsDomainIs(h, "." + d) || shExpMatch(h, d)) {
      return "DIRECT";
    }
  }
  return ${JSON.stringify(proxyDirective)};
}
`;
}

function setProxyConfigAsync(value) {
  return new Promise((resolve) => {
    chrome.proxy.settings.set({ value, scope: "regular" }, () => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
      } else {
        resolve({ ok: true });
      }
    });
  });
}

async function applyProxySettings(state, coreStatus) {
  if (!state.connected) {
    await setProxyConfigAsync({ mode: "direct" });
    chrome.action.setBadgeText({ text: "" });
    chrome.action.setTitle({ title: "VortuVPN (Disconnected)" });
    return true;
  }

  const isDesktopPreset = state.selectedServer !== "custom";
  if (isDesktopPreset && !coreStatus) {
    // Prevent dead-socket browser hang when Desktop Core (vortuvpn-core.exe) is offline
    await setProxyConfigAsync({ mode: "direct" });
    chrome.action.setBadgeText({ text: "OFF" });
    chrome.action.setBadgeBackgroundColor({ color: "#F59E0B" });
    chrome.action.setTitle({ title: "VortuVPN Core Offline — Proxy Paused" });
    return false;
  }

  let server = PRESET_SERVERS[state.selectedServer] || PRESET_SERVERS.desktop_socks5;
  if (isDesktopPreset && coreStatus && coreStatus.proxy_port > 0) {
    server = { ...server, port: coreStatus.proxy_port };
  }
  if (state.selectedServer === "custom" && state.customProxy) {
    const clean = normalizeCustomProxy(state.customProxy);
    server = {
      name: `Custom ${clean.host}:${clean.port}`,
      scheme: clean.scheme,
      host: clean.host,
      port: clean.port
    };
  }

  const coreBypassDomains = coreStatus && Array.isArray(coreStatus.bypass_domains) ? coreStatus.bypass_domains : [];
  const combinedBypass = Array.from(new Set([
    ...(state.bypassDomains || []),
    ...(state.streamBypass ? STREAMING_DOMAINS : []),
    ...coreBypassDomains
  ]));

  const pacSource = buildPacScript(server, !!state.bypassLan, combinedBypass);
  const res = await setProxyConfigAsync({
    mode: "pac_script",
    pacScript: { data: pacSource }
  });
  if (!res.ok) {
    chrome.action.setBadgeText({ text: "ERR" });
    chrome.action.setBadgeBackgroundColor({ color: "#EF4444" });
    chrome.action.setTitle({ title: `VortuVPN Proxy Blocked: ${res.error}` });
    return false;
  }

  chrome.action.setBadgeText({ text: "ON" });
  chrome.action.setBadgeBackgroundColor({ color: "#10b981" });
  chrome.action.setTitle({ title: `VortuVPN Shield Active (${server.name})` });
  return true;
}

async function syncShieldToCore(enabled) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1500);
  try {
    await fetch(`${BRIDGE_URL}/api/shield`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-VortuVPN-Extension": "1"
      },
      body: JSON.stringify({ enabled: !!enabled }),
      signal: controller.signal
    });
  } catch {
    // Ignore when Desktop Core is offline
  } finally {
    clearTimeout(timer);
  }
}

async function applyPrivacySettings(state, pushShieldToCore = false) {
  if (chrome.privacy && chrome.privacy.network && chrome.privacy.network.webRTCIPHandlingPolicy) {
    try {
      if (state.webrtcShield && state.connected) {
        await chrome.privacy.network.webRTCIPHandlingPolicy.set({
          value: "disable_non_proxied_udp"
        });
      } else {
        await chrome.privacy.network.webRTCIPHandlingPolicy.clear({});
      }
    } catch {
      // Ignore if browser policy locks privacy API
    }
  }

  if (chrome.declarativeNetRequest && chrome.declarativeNetRequest.updateEnabledRulesets) {
    const enableTrackers = !!(state.trackerShield && state.connected);
    try {
      await chrome.declarativeNetRequest.updateEnabledRulesets({
        enableRulesetIds: enableTrackers ? ["tracker_rules"] : [],
        disableRulesetIds: enableTrackers ? [] : ["tracker_rules"]
      });
    } catch {
      // Ignore if ruleset API is restricted
    }
  }

  if (pushShieldToCore) {
    await syncShieldToCore(state.trackerShield);
  }
}

async function syncAllWithCore(state, pushShieldToCore = false) {
  const coreStatus = await fetchCoreStatus();
  const proxyActive = await applyProxySettings(state, coreStatus);
  await applyPrivacySettings({ ...state, connected: state.connected && proxyActive }, pushShieldToCore);
  return coreStatus;
}

chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
  (async () => {
    try {
      const state = await getState();

      if (request.type === "GET_STATE") {
        const coreStatus = await syncAllWithCore(state);
        sendResponse({ success: true, state, presetServers: PRESET_SERVERS, coreStatus });
        return;
      }

      if (request.type === "TOGGLE_CONNECT") {
        const nextConnected = !state.connected;
        if (nextConnected && state.selectedServer !== "custom") {
          const preCheck = await fetchCoreStatus();
          if (!preCheck) {
            state.connected = false;
            await saveState({ connected: false });
            await syncAllWithCore(state);
            sendResponse({
              success: false,
              error: "Desktop Core offline. Open VortuVPN.exe first (or pick Custom Proxy).",
              coreStatus: null
            });
            return;
          }
        }
        state.connected = nextConnected;
        await saveState({ connected: state.connected });
        const coreStatus = await syncAllWithCore(state);
        sendResponse({ success: true, connected: state.connected, coreStatus });
        return;
      }

      if (request.type === "SET_SERVER") {
        state.selectedServer = request.serverId;
        await saveState({ selectedServer: state.selectedServer });
        if (state.connected) {
          await syncAllWithCore(state);
        }
        sendResponse({ success: true, selectedServer: state.selectedServer });
        return;
      }

      if (request.type === "SET_CUSTOM_PROXY") {
        state.customProxy = normalizeCustomProxy(request.proxy);
        await saveState({ customProxy: state.customProxy });
        if (state.connected && state.selectedServer === "custom") {
          await syncAllWithCore(state);
        }
        sendResponse({ success: true, customProxy: state.customProxy });
        return;
      }

      if (request.type === "TOGGLE_DOMAIN_BYPASS") {
        const domain = String(request.domain || "").trim().toLowerCase();
        if (!domain) {
          sendResponse({ success: false, error: "Invalid domain" });
          return;
        }
        const list = Array.isArray(state.bypassDomains) ? [...state.bypassDomains] : [];
        const idx = list.indexOf(domain);
        let bypassed;
        if (idx >= 0) {
          list.splice(idx, 1);
          bypassed = false;
        } else {
          list.push(domain);
          bypassed = true;
        }
        state.bypassDomains = list;
        await saveState({ bypassDomains: list });
        if (state.connected) {
          await syncAllWithCore(state);
        }
        sendResponse({ success: true, bypassed, bypassDomains: list });
        return;
      }

      if (request.type === "SET_OPTION") {
        const ALLOWED_OPTION_KEYS = ["webrtcShield", "trackerShield", "bypassLan", "streamBypass"];
        if (!ALLOWED_OPTION_KEYS.includes(request.key)) {
          sendResponse({ success: false, error: "Unsupported option key" });
          return;
        }
        const patch = {};
        patch[request.key] = !!request.value;
        await saveState(patch);
        Object.assign(state, patch);
        const coreStatus = await syncAllWithCore(state, request.key === "trackerShield");
        sendResponse({ success: true, coreStatus });
        return;
      }

      if (request.type === "DISCONNECT_CORE_L3") {
        try {
          const res = await fetch(`${BRIDGE_URL}/api/disconnect`, {
            method: "POST",
            headers: { "X-VortuVPN-Extension": "1" }
          });
          const data = await res.json();
          sendResponse({ success: res.ok, coreStatus: data });
        } catch (err) {
          sendResponse({ success: false, error: err.message });
        }
        return;
      }

      sendResponse({ success: false, error: "Unknown action" });
    } catch (err) {
      sendResponse({ success: false, error: err.message });
    }
  })();
  return true;
});

chrome.runtime.onStartup.addListener(async () => {
  const state = await getState();
  await syncAllWithCore(state);
});

chrome.runtime.onInstalled.addListener(async () => {
  const state = await getState();
  await syncAllWithCore(state);
});
