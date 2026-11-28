// VortuVPN Extension - Background Service Worker (Manifest V3)
// Supports 2 modes:
//   1. "desktop"   - Full L3 VPN / Local Proxy Bridge (:10808 / :10809) + Country Server Switching
//   2. "extension" - Standalone Browser Proxy (Country SOCKS5/HTTPS Relays + Custom Proxy) without Desktop App

const BRIDGE_URL = "http://127.0.0.1:10809";

const DEFAULT_STATE = {
  mode: "desktop",
  connected: false,
  selectedServer: "desktop_socks5",
  selectedExtCountry: "auto",
  activeExtProxy: null,
  extBusy: false,
  extStatusText: "",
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

const EXT_COUNTRIES = [
  { code: "auto", name: "Auto Fastest (Global)" },
  { code: "sg", name: "Singapore" },
  { code: "jp", name: "Japan" },
  { code: "kr", name: "South Korea" },
  { code: "us", name: "United States" },
  { code: "gb", name: "United Kingdom" },
  { code: "de", name: "Germany" },
  { code: "nl", name: "Netherlands" },
  { code: "fr", name: "France" },
  { code: "ca", name: "Canada" },
  { code: "au", name: "Australia" },
  { code: "hk", name: "Hong Kong" },
  { code: "tw", name: "Taiwan" },
  { code: "in", name: "India" },
  { code: "th", name: "Thailand" },
  { code: "vn", name: "Vietnam" },
  { code: "my", name: "Malaysia" },
  { code: "ru", name: "Russia" },
  { code: "id", name: "Indonesia" },
  { code: "ch", name: "Switzerland" },
  { code: "se", name: "Sweden" }
];

const STREAMING_DOMAINS = [
  "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net",
  "disneyplus.com", "bamgrid.com", "primevideo.com", "hotstar.com",
  "vidio.com", "youtube.com", "googlevideo.com", "twitch.tv"
];

const PRESET_SERVERS = {
  desktop_socks5: {
    id: "desktop_socks5",
    name: "Shield Proxy Only · SOCKS5 (:10808)",
    scheme: "socks5",
    host: "127.0.0.1",
    port: 10808
  },
  desktop_http: {
    id: "desktop_http",
    name: "Shield Proxy Only · HTTP (:10808)",
    scheme: "http",
    host: "127.0.0.1",
    port: 10808
  }
};

// Session caches (service worker memory)
let extConnectSeq = 0;
const deadProxyCache = new Map(); // "ip:port" -> expiresAtMs
let cachedDesktopServers = [];

function markProxyDead(host, port) {
  deadProxyCache.set(`${host}:${port}`, Date.now() + 10 * 60 * 1000);
}

function isProxyRecentlyDead(host, port) {
  const exp = deadProxyCache.get(`${host}:${port}`);
  if (!exp) return false;
  if (Date.now() > exp) {
    deadProxyCache.delete(`${host}:${port}`);
    return false;
  }
  return true;
}

async function getState() {
  return await chrome.storage.local.get(DEFAULT_STATE);
}

async function saveState(patch) {
  await chrome.storage.local.set(patch);
}

async function fetchTextWithTimeout(url, opts = {}, timeoutMs = 7000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { cache: "no-store", ...opts, signal: controller.signal });
    if (!res.ok) return { ok: false, status: res.status, text: "", error: `HTTP ${res.status}` };
    const text = await res.text();
    return { ok: true, status: res.status, text };
  } catch (err) {
    return { ok: false, status: 0, error: err && err.message ? err.message : "Network error", text: "" };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJsonWithTimeout(url, opts = {}, timeoutMs = 7000) {
  const r = await fetchTextWithTimeout(url, opts, timeoutMs);
  if (!r.ok) return { ok: false, status: r.status, error: r.error, data: null };
  try {
    const data = JSON.parse(r.text);
    return { ok: true, status: r.status, data };
  } catch (err) {
    return { ok: false, status: r.status, error: err && err.message ? err.message : "Invalid JSON", data: null };
  }
}

async function fetchCoreStatus() {
  const r = await fetchJsonWithTimeout(`${BRIDGE_URL}/api/status`, {}, 1200);
  return r.ok ? r.data : null;
}

async function fetchCoreServers(refresh = false) {
  const url = refresh ? `${BRIDGE_URL}/api/servers?refresh=1` : `${BRIDGE_URL}/api/servers`;
  const timeout = refresh ? 20000 : 8000;
  const r = await fetchJsonWithTimeout(url, {}, timeout);
  if (r.ok && r.data && Array.isArray(r.data.servers)) {
    cachedDesktopServers = r.data.servers;
    return r.data;
  }
  return null;
}

async function connectCoreServer(serverId) {
  return await fetchJsonWithTimeout(
    `${BRIDGE_URL}/api/connect`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-VortuVPN-Extension": "1"
      },
      body: JSON.stringify({ server_id: serverId })
    },
    32000
  );
}

async function disconnectCoreServer() {
  return await fetchJsonWithTimeout(
    `${BRIDGE_URL}/api/disconnect`,
    {
      method: "POST",
      headers: { "X-VortuVPN-Extension": "1" }
    },
    5000
  );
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

function getCombinedBypass(state, coreStatus) {
  const coreBypassDomains = coreStatus && Array.isArray(coreStatus.bypass_domains) ? coreStatus.bypass_domains : [];
  return Array.from(new Set([
    ...(state.bypassDomains || []),
    ...(state.streamBypass ? STREAMING_DOMAINS : []),
    ...coreBypassDomains
  ]));
}

async function applyProxySettings(state, coreStatus) {
  if (!state.connected) {
    await setProxyConfigAsync({ mode: "direct" });
    chrome.action.setBadgeText({ text: "" });
    chrome.action.setTitle({ title: "VortuVPN (Disconnected)" });
    return true;
  }

  let server;
  if (state.mode === "extension") {
    if (state.selectedExtCountry === "custom") {
      const clean = normalizeCustomProxy(state.customProxy);
      server = {
        name: `Custom ${clean.host}:${clean.port}`,
        scheme: clean.scheme,
        host: clean.host,
        port: clean.port
      };
    } else if (state.activeExtProxy && state.activeExtProxy.host && state.activeExtProxy.port) {
      server = {
        name: `${(state.activeExtProxy.country || "PROXY").toUpperCase()} (${state.activeExtProxy.host}:${state.activeExtProxy.port})`,
        scheme: state.activeExtProxy.scheme || "socks5",
        host: state.activeExtProxy.host,
        port: state.activeExtProxy.port
      };
    } else {
      await setProxyConfigAsync({ mode: "direct" });
      chrome.action.setBadgeText({ text: "" });
      return false;
    }
  } else {
    // Desktop mode
    if (!coreStatus) {
      await setProxyConfigAsync({ mode: "direct" });
      chrome.action.setBadgeText({ text: "OFF" });
      chrome.action.setBadgeBackgroundColor({ color: "#F59E0B" });
      chrome.action.setTitle({ title: "VortuVPN Core Offline — Proxy Paused" });
      return false;
    }
    const basePreset = state.selectedServer === "desktop_http" ? PRESET_SERVERS.desktop_http : PRESET_SERVERS.desktop_socks5;
    server = {
      ...basePreset,
      port: coreStatus.proxy_port > 0 ? coreStatus.proxy_port : 10808
    };
  }

  const combinedBypass = getCombinedBypass(state, state.mode === "desktop" ? coreStatus : null);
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
  chrome.action.setTitle({ title: `VortuVPN Active (${server.name})` });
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

  if (pushShieldToCore && state.mode === "desktop") {
    await syncShieldToCore(state.trackerShield);
  }
}

async function syncAllWithCore(state, pushShieldToCore = false) {
  const coreStatus = await fetchCoreStatus();
  const proxyActive = await applyProxySettings(state, coreStatus);
  await applyPrivacySettings({ ...state, connected: state.connected && proxyActive }, pushShieldToCore);
  return coreStatus;
}

// Fetch live public proxy candidates for Extension-Only mode
async function fetchExtCountryCandidates(countryCode) {
  const cc = String(countryCode || "auto").toLowerCase();
  const rawList = [];
  let hadSuccessfulSource = false;
  let lastError = "";

  if (cc === "auto") {
    const topCountries = ["SG", "JP", "US", "DE", "NL", "KR"];
    const fetches = topCountries.map((c) =>
      fetchJsonWithTimeout(`https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/${c}/data.json`, {}, 7000)
    );
    const settled = await Promise.all(fetches);
    const countryBuckets = [];
    for (let i = 0; i < settled.length; i++) {
      const r = settled[i];
      if (r.ok && Array.isArray(r.data)) {
        hadSuccessfulSource = true;
        const s5 = r.data.filter((x) => x.protocol === "socks5").slice(0, 4);
        const httpsList = r.data.filter((x) => x.protocol === "https").slice(0, 2);
        countryBuckets.push([...s5, ...httpsList]);
      } else if (r.error) {
        lastError = r.error;
      }
    }
    // Round-robin interleave across countries so global fastest race tests multiple regions first
    for (let slot = 0; slot < 6; slot++) {
      for (const bucket of countryBuckets) {
        if (slot < bucket.length) {
          rawList.push(bucket[slot]);
        }
      }
    }
    if (rawList.length === 0) {
      const geoAuto = await fetchJsonWithTimeout(
        "https://proxylist.geonode.com/api/proxy-list?limit=30&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5%2Chttps%2Chttp",
        {},
        7000
      );
      if (geoAuto.ok && geoAuto.data && Array.isArray(geoAuto.data.data)) {
        hadSuccessfulSource = true;
        for (const item of geoAuto.data.data) {
          const proto = Array.isArray(item.protocols) && item.protocols.length > 0 ? item.protocols[0] : "socks5";
          rawList.push({
            protocol: proto,
            ip: item.ip,
            port: parseInt(item.port, 10),
            geolocation: { country: (item.country || "auto").toUpperCase(), city: item.city || "" }
          });
        }
      } else if (geoAuto.error) {
        lastError = geoAuto.error;
      }
    }
  } else {
    const upper = cc.toUpperCase();
    const [primary, ghMirror, geo, psSocks, psHttps] = await Promise.all([
      fetchJsonWithTimeout(`https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/${upper}/data.json`, {}, 7500),
      fetchJsonWithTimeout(`https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/${upper}/data.json`, {}, 7500),
      fetchJsonWithTimeout(`https://proxylist.geonode.com/api/proxy-list?country=${upper}&limit=30&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5%2Chttps%2Chttp`, {}, 6500),
      fetchTextWithTimeout(`https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&country=${upper}&timeout=5000`, {}, 6500),
      fetchTextWithTimeout(`https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&country=${upper}&ssl=yes&timeout=5000`, {}, 6500)
    ]);

    for (const src of [primary, ghMirror]) {
      if (src.ok && Array.isArray(src.data)) {
        hadSuccessfulSource = true;
        rawList.push(...src.data);
      } else if (src.error) {
        lastError = src.error;
      }
    }
    if (geo.ok && geo.data && Array.isArray(geo.data.data)) {
      hadSuccessfulSource = true;
      for (const item of geo.data.data) {
        const proto = Array.isArray(item.protocols) && item.protocols.length > 0 ? item.protocols[0] : "socks5";
        rawList.push({
          protocol: proto,
          ip: item.ip,
          port: parseInt(item.port, 10),
          geolocation: { country: upper, city: item.city || "" }
        });
      }
    } else if (geo.error) {
      lastError = geo.error;
    }
    const parsePlainProxies = (resObj, proto) => {
      if (!resObj.ok || !resObj.text) {
        if (resObj.error) lastError = resObj.error;
        return;
      }
      hadSuccessfulSource = true;
      for (const line of resObj.text.split(/\r?\n/)) {
        const tr = line.trim();
        const colon = tr.lastIndexOf(":");
        if (colon <= 0) continue;
        const ip = tr.slice(0, colon);
        const port = parseInt(tr.slice(colon + 1), 10);
        if (ip && Number.isInteger(port)) {
          rawList.push({ protocol: proto, ip, port, geolocation: { country: upper, city: "" } });
        }
      }
    };
    parsePlainProxies(psSocks, "socks5");
    parsePlainProxies(psHttps, "https");
  }

  // Normalize, deduplicate, skip dead cache, prioritize socks5 > https > http
  const seen = new Set();
  const normalized = [];
  for (const item of rawList) {
    const ip = String(item.ip || "").trim();
    const port = parseInt(item.port, 10);
    const scheme = String(item.protocol || "").toLowerCase();
    if (!ip || !Number.isInteger(port) || port < 1 || port > 65535) continue;
    if (!["socks5", "https", "http"].includes(scheme)) continue;
    if (isProxyRecentlyDead(ip, port)) continue;
    const key = `${ip}:${port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    normalized.push({
      scheme,
      host: ip,
      port,
      country: ((item.geolocation && item.geolocation.country) || cc).toLowerCase(),
      city: (item.geolocation && item.geolocation.city) || ""
    });
  }

  const tierScore = (s) => (s === "socks5" ? 0 : s === "https" ? 1 : 2);
  normalized.sort((a, b) => tierScore(a.scheme) - tierScore(b.scheme));
  return { candidates: normalized, hadSuccessfulSource, lastError };
}

// Probe active chrome.proxy configuration through real multi-CDN HTTPS traffic & DNS resolution
async function probeCurrentProxyEgress(timeoutMs = 2800) {
  let detectedIp = "";
  let detectedCountry = "";

  const ctrl1 = new AbortController();
  const timer1 = setTimeout(() => ctrl1.abort(), timeoutMs);
  try {
    const res = await fetch("https://1.1.1.1/cdn-cgi/trace", { cache: "no-store", signal: ctrl1.signal });
    if (res.ok) {
      const txt = await res.text();
      const ipMatch = txt.match(/^ip=(.+)$/m);
      const locMatch = txt.match(/^loc=(.+)$/m);
      if (ipMatch) {
        detectedIp = ipMatch[1].trim();
        detectedCountry = locMatch ? locMatch[1].trim().toLowerCase() : "";
      }
    }
  } catch {
    // Try ipify fallback below
  } finally {
    clearTimeout(timer1);
  }

  if (!detectedIp) {
    const ctrl2 = new AbortController();
    const timer2 = setTimeout(() => ctrl2.abort(), timeoutMs);
    try {
      const res2 = await fetch("https://api.ipify.org?format=json", { cache: "no-store", signal: ctrl2.signal });
      if (res2.ok) {
        const d = await res2.json();
        if (d && d.ip) {
          detectedIp = String(d.ip).trim();
        }
      }
    } catch {
      // Dead or blocked
    } finally {
      clearTimeout(timer2);
    }
  }

  if (!detectedIp) {
    return { ok: false };
  }

  // Verify real domain DNS resolution + TLS SNI + CDN reachability (rejects broken/1-packet-only relays)
  // and measure true warm HTTPS round-trip latency.
  const ctrlCdn = new AbortController();
  const timerCdn = setTimeout(() => ctrlCdn.abort(), Math.min(timeoutMs, 2600));
  const tWarm = Date.now();
  try {
    await fetch("https://www.gstatic.com/generate_204", {
      mode: "no-cors",
      cache: "no-store",
      signal: ctrlCdn.signal
    });
    const warmLatencyMs = Math.max(1, Date.now() - tWarm);
    return {
      ok: true,
      ip: detectedIp,
      country: detectedCountry,
      latencyMs: warmLatencyMs
    };
  } catch {
    return { ok: false };
  } finally {
    clearTimeout(timerCdn);
  }
}

async function connectExtensionOnlyCountry(countryCode, excludeCurrent = false) {
  const mySeq = ++extConnectSeq;
  const state = await getState();
  const countryMeta = EXT_COUNTRIES.find((c) => c.code === countryCode) || { code: countryCode, name: countryCode.toUpperCase() };

  if (excludeCurrent && state.activeExtProxy && state.activeExtProxy.host) {
    markProxyDead(state.activeExtProxy.host, state.activeExtProxy.port);
  }

  await saveState({
    mode: "extension",
    selectedExtCountry: countryCode,
    extBusy: true,
    extStatusText: `Finding ${countryMeta.name} relays...`
  });

  // Always clear proxy to DIRECT and let Chrome settle before downloading candidate lists
  await setProxyConfigAsync({ mode: "direct" });
  await new Promise((r) => setTimeout(r, 150));

  const fetchRes = await fetchExtCountryCandidates(countryCode);
  if (mySeq !== extConnectSeq) {
    return { success: false, cancelled: true };
  }

  const candidates = fetchRes.candidates || [];
  if (candidates.length === 0) {
    await saveState({ connected: false, extBusy: false, extStatusText: "", activeExtProxy: null });
    await applyPrivacySettings({ ...state, connected: false }, false);
    const errMsg = !fetchRes.hadSuccessfulSource
      ? `Cannot reach proxy directory (${fetchRes.lastError || "internet offline or Desktop VPN blocking"}).`
      : `No live proxy relays currently listed for ${countryMeta.name}. Try another country or Custom Proxy.`;
    return { success: false, error: errMsg };
  }

  const maxTry = Math.min(candidates.length, 15);
  const benchTarget = countryCode === "auto" ? 4 : 3;
  const reachable = [];
  let lastAppliedKey = "";

  for (let i = 0; i < maxTry; i++) {
    if (mySeq !== extConnectSeq) {
      return { success: false, cancelled: true };
    }
    const cand = candidates[i];
    const progressTag = reachable.length > 0 ? ` · ${reachable.length} live` : "";
    await saveState({ extStatusText: `Benchmarking ${countryMeta.name} (${i + 1}/${maxTry}${progressTag})...` });

    const pac = buildPacScript(cand, !!state.bypassLan, getCombinedBypass(state, null));
    const setRes = await setProxyConfigAsync({ mode: "pac_script", pacScript: { data: pac } });
    if (!setRes.ok) continue;
    lastAppliedKey = `${cand.scheme}://${cand.host}:${cand.port}`;

    const probe = await probeCurrentProxyEgress(2600);
    if (mySeq !== extConnectSeq) {
      return { success: false, cancelled: true };
    }

    if (probe.ok) {
      reachable.push({ cand, probe });
      if (reachable.length >= benchTarget) {
        break;
      }
      // Fast-path once we compared >= 2 working nodes and already found a sub-180ms relay
      if (reachable.length >= 2 && reachable.some((r) => r.probe.latencyMs <= 180)) {
        break;
      }
    } else {
      markProxyDead(cand.host, cand.port);
    }
  }

  if (reachable.length > 0) {
    reachable.sort((a, b) => a.probe.latencyMs - b.probe.latencyMs);
    const best = reachable[0];
    const winnerKey = `${best.cand.scheme}://${best.cand.host}:${best.cand.port}`;
    if (winnerKey !== lastAppliedKey) {
      const winnerPac = buildPacScript(best.cand, !!state.bypassLan, getCombinedBypass(state, null));
      await setProxyConfigAsync({ mode: "pac_script", pacScript: { data: winnerPac } });
    }

    const activeExtProxy = {
      scheme: best.cand.scheme,
      host: best.cand.host,
      port: best.cand.port,
      country: (best.probe.country || best.cand.country || countryCode).toLowerCase(),
      ip: best.probe.ip || best.cand.host,
      latencyMs: best.probe.latencyMs
    };
    const nextState = {
      ...state,
      mode: "extension",
      connected: true,
      selectedExtCountry: countryCode,
      activeExtProxy,
      extBusy: false,
      extStatusText: ""
    };
    await saveState(nextState);
    await applyProxySettings(nextState, null);
    await applyPrivacySettings(nextState, false);
    return { success: true, activeExtProxy };
  }

  await setProxyConfigAsync({ mode: "direct" });
  await saveState({ connected: false, extBusy: false, extStatusText: "", activeExtProxy: null });
  chrome.action.setBadgeText({ text: "" });
  await applyPrivacySettings({ ...state, connected: false }, false);
  return {
    success: false,
    error: `No reachable ${countryMeta.name} proxy right now. Try another country, Custom Proxy, or Desktop VPN.`
  };
}

chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
  (async () => {
    try {
      const state = await getState();

      if (request.type === "GET_STATE") {
        const coreStatus = await syncAllWithCore(state);
        let desktopServers = cachedDesktopServers;
        if (state.mode === "desktop" && coreStatus && (request.includeServers || cachedDesktopServers.length === 0)) {
          const srvResp = await fetchCoreServers(!!request.refreshServers);
          if (srvResp && Array.isArray(srvResp.servers)) {
            desktopServers = srvResp.servers;
          }
        }
        sendResponse({
          success: true,
          state,
          presetServers: PRESET_SERVERS,
          extCountries: EXT_COUNTRIES,
          desktopServers,
          coreStatus
        });
        return;
      }

      if (request.type === "REFRESH_DESKTOP_SERVERS") {
        const srvResp = await fetchCoreServers(true);
        if (!srvResp) {
          sendResponse({ success: false, error: "Desktop Core offline" });
          return;
        }
        sendResponse({ success: true, desktopServers: srvResp.servers || [] });
        return;
      }

      if (request.type === "SET_MODE") {
        const nextMode = request.mode === "extension" ? "extension" : "desktop";
        if (nextMode !== state.mode) {
          extConnectSeq++; // abort any active extension probe loop
          const updated = {
            ...state,
            mode: nextMode,
            connected: false,
            extBusy: false,
            extStatusText: "",
            activeExtProxy: null
          };
          await saveState(updated);
          const coreStatus = await syncAllWithCore(updated);
          sendResponse({ success: true, state: updated, coreStatus });
          return;
        }
        sendResponse({ success: true, state });
        return;
      }

      if (request.type === "TOGGLE_CONNECT") {
        if (state.mode === "extension") {
          if (state.connected || state.extBusy) {
            extConnectSeq++;
            const next = { ...state, connected: false, extBusy: false, extStatusText: "", activeExtProxy: null };
            await saveState(next);
            const coreStatus = await syncAllWithCore(next);
            sendResponse({ success: true, connected: false, state: next, coreStatus });
            return;
          }
          if (state.selectedExtCountry === "custom") {
            const next = { ...state, connected: true, extBusy: false, extStatusText: "" };
            await saveState(next);
            const coreStatus = await syncAllWithCore(next);
            sendResponse({ success: true, connected: true, state: next, coreStatus });
            return;
          }
          const connRes = await connectExtensionOnlyCountry(state.selectedExtCountry || "auto", false);
          if (!connRes.success) {
            sendResponse({ success: false, error: connRes.error || "Connection failed" });
            return;
          }
          const updated = await getState();
          sendResponse({ success: true, connected: true, state: updated });
          return;
        }

        // Desktop mode
        const nextConnected = !state.connected;
        if (nextConnected) {
          const preCheck = await fetchCoreStatus();
          if (!preCheck) {
            state.connected = false;
            await saveState({ connected: false });
            await syncAllWithCore(state);
            sendResponse({
              success: false,
              error: "Desktop Core offline. Open VortuVPN.exe or switch to Extension Only mode.",
              coreStatus: null
            });
            return;
          }
          if (String(state.selectedServer || "").startsWith("desktop_srv:")) {
            const srvId = state.selectedServer.slice("desktop_srv:".length);
            const connRes = await connectCoreServer(srvId);
            if (!connRes.ok) {
              await fetchCoreServers(false);
              const errMsg = (connRes.data && connRes.data.error) || connRes.error || "Failed to connect Desktop VPN server.";
              sendResponse({ success: false, error: errMsg, desktopServers: cachedDesktopServers });
              return;
            }
          }
        } else if (String(state.selectedServer || "").startsWith("desktop_srv:")) {
          await disconnectCoreServer();
        }

        state.connected = nextConnected;
        await saveState({ connected: state.connected });
        const coreStatus = await syncAllWithCore(state);
        sendResponse({ success: true, connected: state.connected, coreStatus });
        return;
      }

      if (request.type === "SWITCH_EXT_NODE") {
        if (state.mode !== "extension" || state.selectedExtCountry === "custom") {
          sendResponse({ success: false, error: "Switch node applies to Extension Only country mode." });
          return;
        }
        const connRes = await connectExtensionOnlyCountry(state.selectedExtCountry || "auto", true);
        if (!connRes.success) {
          sendResponse({ success: false, error: connRes.error || "No alternate node available." });
          return;
        }
        const updated = await getState();
        sendResponse({ success: true, state: updated });
        return;
      }

      if (request.type === "SET_SERVER") {
        if (state.mode === "extension") {
          const nextCountry = request.serverId || "auto";
          await saveState({ selectedExtCountry: nextCountry, activeExtProxy: null });
          if (state.connected) {
            if (nextCountry === "custom") {
              const updated = { ...state, selectedExtCountry: "custom", connected: true, activeExtProxy: null };
              await saveState(updated);
              await syncAllWithCore(updated);
              sendResponse({ success: true, selectedExtCountry: nextCountry, state: updated });
              return;
            }
            const connRes = await connectExtensionOnlyCountry(nextCountry, false);
            if (!connRes.success) {
              sendResponse({ success: false, error: connRes.error || "Failed to switch country proxy." });
              return;
            }
            const updated = await getState();
            sendResponse({ success: true, selectedExtCountry: nextCountry, state: updated });
            return;
          }
          sendResponse({ success: true, selectedExtCountry: nextCountry });
          return;
        }

        // Desktop mode
        state.selectedServer = request.serverId;
        await saveState({ selectedServer: state.selectedServer });
        if (state.connected) {
          if (String(state.selectedServer || "").startsWith("desktop_srv:")) {
            const srvId = state.selectedServer.slice("desktop_srv:".length);
            const connRes = await connectCoreServer(srvId);
            if (!connRes.ok) {
              const errMsg = (connRes.data && connRes.data.error) || connRes.error || "Failed to switch VPN server.";
              sendResponse({ success: false, error: errMsg });
              return;
            }
          }
          await syncAllWithCore(state);
        }
        sendResponse({ success: true, selectedServer: state.selectedServer });
        return;
      }

      if (request.type === "SET_CUSTOM_PROXY") {
        state.customProxy = normalizeCustomProxy(request.proxy);
        await saveState({ customProxy: state.customProxy });
        if (state.connected && state.mode === "extension" && state.selectedExtCountry === "custom") {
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
        const res = await disconnectCoreServer();
        sendResponse({ success: res.ok, coreStatus: res.data, error: res.error });
        return;
      }

      sendResponse({ success: false, error: "Unknown action" });
    } catch (err) {
      sendResponse({ success: false, error: err && err.message ? err.message : "Error" });
    }
  })();
  return true;
});

chrome.runtime.onStartup.addListener(async () => {
  const state = await getState();
  await saveState({ extBusy: false, extStatusText: "" });
  await syncAllWithCore({ ...state, extBusy: false, extStatusText: "" });
});

chrome.runtime.onInstalled.addListener(async () => {
  const state = await getState();
  await saveState({ extBusy: false, extStatusText: "" });
  await syncAllWithCore({ ...state, extBusy: false, extStatusText: "" });
});
