#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <stdint.h>
#include <wchar.h>

/* Official Windows Filtering Platform layer & condition GUIDs */
DEFINE_GUID(VV_FWPM_LAYER_ALE_AUTH_CONNECT_V4,      0xc38d57d1, 0x05a7, 0x4c33, 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82);
DEFINE_GUID(VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,  0xe1cd9fe7, 0xf4b5, 0x4273, 0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50);
DEFINE_GUID(VV_FWPM_LAYER_ALE_AUTH_CONNECT_V6,      0x4a72393b, 0x319f, 0x44bc, 0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4);
DEFINE_GUID(VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,  0xa3b42c97, 0x9f04, 0x4672, 0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f);

DEFINE_GUID(VV_FWPM_CONDITION_IP_LOCAL_INTERFACE,   0x4cd62a49, 0x59c3, 0x4969, 0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4);
DEFINE_GUID(VV_FWPM_CONDITION_IP_REMOTE_ADDRESS,    0xb235ae9a, 0x1d64, 0x49b8, 0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45);
DEFINE_GUID(VV_FWPM_CONDITION_IP_PROTOCOL,          0x3971ef2b, 0x623e, 0x4f9a, 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7);
DEFINE_GUID(VV_FWPM_CONDITION_IP_REMOTE_PORT,       0xc35a604d, 0xd22b, 0x4e1a, 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b);
DEFINE_GUID(VV_FWPM_CONDITION_ALE_APP_ID,           0xd78e1e87, 0x8644, 0x4ea5, 0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71);
DEFINE_GUID(VV_FWPM_CONDITION_FLAGS,                0x632ce23b, 0x5167, 0x435c, 0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c);

/* Deterministic VortuVPN Provider & Sublayer GUIDs for clean atomic cleanup */
DEFINE_GUID(VV_WFP_PROVIDER_GUID,          0x9c8b42a1, 0x71e4, 0x4b2f, 0x9a, 0x31, 0x56, 0x6f, 0x72, 0x74, 0x56, 0x01);
DEFINE_GUID(VV_WFP_SUBLAYER_GUID,          0x9c8b42a1, 0x71e4, 0x4b2f, 0x9a, 0x31, 0x56, 0x6f, 0x72, 0x74, 0x56, 0x02);
DEFINE_GUID(VV_WFP_APPGUARD_PROVIDER_GUID, 0x9c8b42a1, 0x71e4, 0x4b2f, 0x9a, 0x31, 0x56, 0x6f, 0x72, 0x74, 0x56, 0x03);
DEFINE_GUID(VV_WFP_APPGUARD_SUBLAYER_GUID, 0x9c8b42a1, 0x71e4, 0x4b2f, 0x9a, 0x31, 0x56, 0x6f, 0x72, 0x74, 0x56, 0x04);

#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif
#ifndef FWPM_SESSION_FLAG_DYNAMIC
#define FWPM_SESSION_FLAG_DYNAMIC 0x00000001
#endif

/* Dynamic WFP session handles & synchronization lock */
static INIT_ONCE g_lock_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_wfp_lock;
static HANDLE g_wfp_session = NULL;
static HANDLE g_appguard_session = NULL;

static BOOL CALLBACK init_wfp_lock_cb(PINIT_ONCE InitOnce, PVOID Parameter, PVOID *Context) {
    (void)InitOnce;
    (void)Parameter;
    (void)Context;
    InitializeCriticalSection(&g_wfp_lock);
    return TRUE;
}

static void lock_wfp(void) {
    InitOnceExecuteOnce(&g_lock_once, init_wfp_lock_cb, NULL, NULL);
    EnterCriticalSection(&g_wfp_lock);
}

static void unlock_wfp(void) {
    LeaveCriticalSection(&g_wfp_lock);
}

static DWORD delete_sublayer_and_provider(HANDLE engine, const GUID *sublayerGuid, const GUID *providerGuid) {
    HANDLE enumHandle = NULL;
    FWPM_FILTER_ENUM_TEMPLATE0 tmpl;
    ZeroMemory(&tmpl, sizeof(tmpl));
    tmpl.actionMask = 0xFFFFFFFF;

    DWORD status = FwpmFilterCreateEnumHandle0(engine, &tmpl, &enumHandle);
    if (status != ERROR_SUCCESS) {
        return status;
    }

    FWPM_FILTER0 **filters = NULL;
    UINT32 numEntries = 0;
    while (FwpmFilterEnum0(engine, enumHandle, 128, &filters, &numEntries) == ERROR_SUCCESS && numEntries > 0) {
        for (UINT32 i = 0; i < numEntries; i++) {
            if (IsEqualGUID(&filters[i]->subLayerKey, sublayerGuid)) {
                FwpmFilterDeleteById0(engine, filters[i]->filterId);
            }
        }
        FwpmFreeMemory0((void **)&filters);
        filters = NULL;
        numEntries = 0;
    }

    FwpmFilterDestroyEnumHandle0(engine, enumHandle);
    FwpmSubLayerDeleteByKey0(engine, sublayerGuid);
    FwpmProviderDeleteByKey0(engine, providerGuid);
    return ERROR_SUCCESS;
}

static int is_protected_system_exe(const wchar_t *exePath) {
    if (exePath == NULL || exePath[0] == L'\0') return 1;
    const wchar_t *base = wcsrchr(exePath, L'\\');
    base = (base != NULL) ? base + 1 : exePath;

    const wchar_t *protectedNames[] = {
        L"vortuvpn.exe",
        L"vortuvpn-core.exe",
        L"openvpn.exe",
        L"svchost.exe",
        L"services.exe",
        L"lsass.exe",
        L"csrss.exe",
        L"wininit.exe",
        L"smss.exe"
    };
    for (size_t i = 0; i < sizeof(protectedNames) / sizeof(protectedNames[0]); i++) {
        if (_wcsicmp(base, protectedNames[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static DWORD add_filter_on_layers_sublayer(
    HANDLE engine,
    const GUID *providerGuid,
    const GUID *sublayerGuid,
    const wchar_t *name,
    const GUID *layers,
    size_t layerCount,
    FWP_ACTION_TYPE actionType,
    uint8_t weight,
    FWPM_FILTER_CONDITION0 *conds,
    UINT32 condCount
) {
    for (size_t i = 0; i < layerCount; i++) {
        FWPM_FILTER0 filter;
        ZeroMemory(&filter, sizeof(filter));
        filter.displayData.name = (wchar_t *)name;
        filter.providerKey = (GUID *)providerGuid;
        filter.layerKey = layers[i];
        filter.subLayerKey = *sublayerGuid;
        filter.weight.type = FWP_UINT8;
        filter.weight.uint8 = weight;
        filter.action.type = actionType;
        filter.numFilterConditions = condCount;
        filter.filterCondition = conds;

        DWORD st = FwpmFilterAdd0(engine, &filter, NULL, NULL);
        if (st != ERROR_SUCCESS) {
            return st;
        }
    }
    return ERROR_SUCCESS;
}

static DWORD add_filter_on_layers(
    HANDLE engine,
    const wchar_t *name,
    const GUID *layers,
    size_t layerCount,
    FWP_ACTION_TYPE actionType,
    uint8_t weight,
    FWPM_FILTER_CONDITION0 *conds,
    UINT32 condCount
) {
    return add_filter_on_layers_sublayer(
        engine, &VV_WFP_PROVIDER_GUID, &VV_WFP_SUBLAYER_GUID,
        name, layers, layerCount, actionType, weight, conds, condCount
    );
}

static DWORD add_v4_cidr_permit(HANDLE engine, const wchar_t *name, uint32_t addrHost, uint32_t maskHost, uint8_t weight) {
    FWP_V4_ADDR_AND_MASK addrMask;
    addrMask.addr = addrHost;
    addrMask.mask = maskHost;

    FWPM_FILTER_CONDITION0 cond;
    ZeroMemory(&cond, sizeof(cond));
    cond.fieldKey = VV_FWPM_CONDITION_IP_REMOTE_ADDRESS;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_V4_ADDR_MASK;
    cond.conditionValue.v4AddrMask = &addrMask;

    const GUID layers[2] = { VV_FWPM_LAYER_ALE_AUTH_CONNECT_V4, VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 };
    return add_filter_on_layers(engine, name, layers, 2, FWP_ACTION_PERMIT, weight, &cond, 1);
}

static DWORD permit_app_exe_v4_udp(HANDLE engine, const wchar_t *name, const wchar_t *exePath, uint8_t weight) {
    FWP_BYTE_BLOB *appBlob = NULL;
    DWORD st = FwpmGetAppIdFromFileName0(exePath, &appBlob);
    if (st != ERROR_SUCCESS || appBlob == NULL) {
        return ERROR_SUCCESS;
    }

    FWPM_FILTER_CONDITION0 conds[2];
    ZeroMemory(conds, sizeof(conds));
    conds[0].fieldKey = VV_FWPM_CONDITION_ALE_APP_ID;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    conds[0].conditionValue.byteBlob = appBlob;

    conds[1].fieldKey = VV_FWPM_CONDITION_IP_PROTOCOL;
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_UINT8;
    conds[1].conditionValue.uint8 = IPPROTO_UDP;

    const GUID layers[2] = {
        VV_FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
    };
    st = add_filter_on_layers(engine, name, layers, 2, FWP_ACTION_PERMIT, weight, conds, 2);
    FwpmFreeMemory0((void **)&appBlob);
    return st;
}

static DWORD permit_app_exe_v4_transport(HANDLE engine, const wchar_t *name, const wchar_t *exePath, uint8_t weight) {
    FWP_BYTE_BLOB *appBlob = NULL;
    DWORD st = FwpmGetAppIdFromFileName0(exePath, &appBlob);
    if (st != ERROR_SUCCESS || appBlob == NULL) {
        return ERROR_SUCCESS;
    }

    FWPM_FILTER_CONDITION0 cond;
    ZeroMemory(&cond, sizeof(cond));
    cond.fieldKey = VV_FWPM_CONDITION_ALE_APP_ID;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    cond.conditionValue.byteBlob = appBlob;

    const GUID layers[2] = {
        VV_FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
    };
    st = add_filter_on_layers(engine, name, layers, 2, FWP_ACTION_PERMIT, weight, &cond, 1);
    FwpmFreeMemory0((void **)&appBlob);
    return st;
}

static int disable_killswitch_locked(void) {
    if (g_wfp_session != NULL) {
        FwpmEngineClose0(g_wfp_session);
        g_wfp_session = NULL;
    }

    /* Also sweep any leftover non-dynamic filters if an earlier build crashed */
    HANDLE engine = NULL;
    DWORD status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &engine);
    if (status != ERROR_SUCCESS) {
        return (int)status;
    }

    status = FwpmTransactionBegin0(engine, 0);
    if (status == ERROR_SUCCESS) {
        DWORD delSt = delete_sublayer_and_provider(engine, &VV_WFP_SUBLAYER_GUID, &VV_WFP_PROVIDER_GUID);
        status = FwpmTransactionCommit0(engine);
        if (status != ERROR_SUCCESS) {
            FwpmTransactionAbort0(engine);
        } else if (delSt != ERROR_SUCCESS) {
            status = delSt;
        }
    }

    FwpmEngineClose0(engine);
    return (int)status;
}

__declspec(dllexport) int __stdcall vv_wfp_disable_killswitch(void) {
    lock_wfp();
    int rc = disable_killswitch_locked();
    unlock_wfp();
    return rc;
}

static int clear_app_guard_locked(void) {
    if (g_appguard_session != NULL) {
        FwpmEngineClose0(g_appguard_session);
        g_appguard_session = NULL;
    }

    HANDLE engine = NULL;
    DWORD status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &engine);
    if (status != ERROR_SUCCESS) {
        return (int)status;
    }

    status = FwpmTransactionBegin0(engine, 0);
    if (status == ERROR_SUCCESS) {
        DWORD delSt = delete_sublayer_and_provider(engine, &VV_WFP_APPGUARD_SUBLAYER_GUID, &VV_WFP_APPGUARD_PROVIDER_GUID);
        status = FwpmTransactionCommit0(engine);
        if (status != ERROR_SUCCESS) {
            FwpmTransactionAbort0(engine);
        } else if (delSt != ERROR_SUCCESS) {
            status = delSt;
        }
    }

    FwpmEngineClose0(engine);
    return (int)status;
}

__declspec(dllexport) int __stdcall vv_wfp_clear_app_guard(void) {
    lock_wfp();
    int rc = clear_app_guard_locked();
    unlock_wfp();
    return rc;
}

__declspec(dllexport) int __stdcall vv_wfp_get_app_guard_count(void) {
    lock_wfp();
    HANDLE engine = NULL;
    if (FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &engine) != ERROR_SUCCESS) {
        unlock_wfp();
        return 0;
    }

    HANDLE enumHandle = NULL;
    FWPM_FILTER_ENUM_TEMPLATE0 tmpl;
    ZeroMemory(&tmpl, sizeof(tmpl));
    tmpl.actionMask = 0xFFFFFFFF;

    int count = 0;
    if (FwpmFilterCreateEnumHandle0(engine, &tmpl, &enumHandle) == ERROR_SUCCESS) {
        FWPM_FILTER0 **filters = NULL;
        UINT32 numEntries = 0;
        while (FwpmFilterEnum0(engine, enumHandle, 128, &filters, &numEntries) == ERROR_SUCCESS && numEntries > 0) {
            for (UINT32 i = 0; i < numEntries; i++) {
                if (IsEqualGUID(&filters[i]->subLayerKey, &VV_WFP_APPGUARD_SUBLAYER_GUID)) {
                    count++;
                }
            }
            FwpmFreeMemory0((void **)&filters);
            filters = NULL;
            numEntries = 0;
        }
        FwpmFilterDestroyEnumHandle0(engine, enumHandle);
    }

    FwpmEngineClose0(engine);
    unlock_wfp();
    return count;
}

__declspec(dllexport) int __stdcall vv_wfp_is_active(void) {
    lock_wfp();
    if (g_wfp_session != NULL) {
        unlock_wfp();
        return 1;
    }
    HANDLE engine = NULL;
    if (FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &engine) != ERROR_SUCCESS) {
        unlock_wfp();
        return 0;
    }
    FWPM_SUBLAYER0 *sublayer = NULL;
    DWORD st = FwpmSubLayerGetByKey0(engine, &VV_WFP_SUBLAYER_GUID, &sublayer);
    if (st == ERROR_SUCCESS && sublayer != NULL) {
        FwpmFreeMemory0((void **)&sublayer);
    }
    FwpmEngineClose0(engine);
    unlock_wfp();
    return (st == ERROR_SUCCESS) ? 1 : 0;
}

__declspec(dllexport) int __stdcall vv_wfp_enable_killswitch(
    uint32_t endpointIpv4HostOrder,
    uint16_t endpointPort,
    uint64_t tunLuid,
    int allowLan
) {
    lock_wfp();
    /* Close prior dynamic session + clean any orphaned static filters first */
    disable_killswitch_locked();

    FWPM_SESSION0 sessionCfg;
    ZeroMemory(&sessionCfg, sizeof(sessionCfg));
    sessionCfg.displayData.name = L"VortuVPN Dynamic Kill-Switch";
    sessionCfg.displayData.description = L"Auto-cleaned by BFE on disconnect or process exit.";
    sessionCfg.flags = FWPM_SESSION_FLAG_DYNAMIC;
    sessionCfg.txnWaitTimeoutInMSec = 5000;

    HANDLE engine = NULL;
    DWORD status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &sessionCfg, &engine);
    if (status != ERROR_SUCCESS) {
        unlock_wfp();
        return (int)status;
    }

    status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        unlock_wfp();
        return (int)status;
    }

    FWPM_PROVIDER0 provider;
    ZeroMemory(&provider, sizeof(provider));
    provider.providerKey = VV_WFP_PROVIDER_GUID;
    provider.displayData.name = L"VortuVPN Kernel Kill-Switch";
    provider.displayData.description = L"Prevents traffic leaks outside the VortuVPN tunnel.";
    status = FwpmProviderAdd0(engine, &provider, NULL);
    if (status != ERROR_SUCCESS) goto abort_tx;

    FWPM_SUBLAYER0 sublayer;
    ZeroMemory(&sublayer, sizeof(sublayer));
    sublayer.subLayerKey = VV_WFP_SUBLAYER_GUID;
    sublayer.displayData.name = L"VortuVPN Kill-Switch Sublayer";
    sublayer.providerKey = (GUID *)&VV_WFP_PROVIDER_GUID;
    sublayer.weight = 0xFFFF;
    status = FwpmSubLayerAdd0(engine, &sublayer, NULL);
    if (status != ERROR_SUCCESS) goto abort_tx;

    /* 0. Permit core daemon IPv4 UDP (WireGuard/WARP probes) and OpenVPN IPv4 transport paths */
    {
        wchar_t selfPath[MAX_PATH];
        DWORD nLen = GetModuleFileNameW(NULL, selfPath, MAX_PATH);
        if (nLen > 0 && nLen < MAX_PATH) {
            status = permit_app_exe_v4_udp(engine, L"VortuVPN Allow Core Daemon UDP", selfPath, 15);
            if (status != ERROR_SUCCESS) goto abort_tx;

            wchar_t *slash = wcsrchr(selfPath, L'\\');
            if (slash != NULL && (size_t)(slash - selfPath + 24) < MAX_PATH) {
                wcscpy(slash + 1, L"openvpn\\openvpn.exe");
                status = permit_app_exe_v4_transport(engine, L"VortuVPN Allow OpenVPN Engine", selfPath, 15);
                if (status != ERROR_SUCCESS) goto abort_tx;

                wcscpy(slash + 1, L"openvpn.exe");
                status = permit_app_exe_v4_transport(engine, L"VortuVPN Allow OpenVPN Sibling", selfPath, 15);
                if (status != ERROR_SUCCESS) goto abort_tx;
            }
        }
        status = permit_app_exe_v4_transport(engine, L"VortuVPN Allow System OpenVPN", L"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe", 15);
        if (status != ERROR_SUCCESS) goto abort_tx;
    }

    /* 1. Permit true Loopback flag on all ALE layers plus 127/8, Link-Local, DHCP (and RFC1918 LAN if allowLan != 0) */
    {
        FWPM_FILTER_CONDITION0 lbCond;
        ZeroMemory(&lbCond, sizeof(lbCond));
        lbCond.fieldKey = VV_FWPM_CONDITION_FLAGS;
        lbCond.matchType = FWP_MATCH_FLAGS_ALL_SET;
        lbCond.conditionValue.type = FWP_UINT32;
        lbCond.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

        const GUID allLayers[4] = {
            VV_FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            VV_FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
        };
        status = add_filter_on_layers(engine, L"VortuVPN Allow Loopback Flag", allLayers, 4, FWP_ACTION_PERMIT, 14, &lbCond, 1);
        if (status != ERROR_SUCCESS) goto abort_tx;
    }

    status = add_v4_cidr_permit(engine, L"VortuVPN Allow Loopback 127/8", 0x7F000000u, 0xFF000000u, 14);
    if (status != ERROR_SUCCESS) goto abort_tx;
    if (allowLan != 0) {
        status = add_v4_cidr_permit(engine, L"VortuVPN Allow LAN 10/8", 0x0A000000u, 0xFF000000u, 14);
        if (status != ERROR_SUCCESS) goto abort_tx;
        status = add_v4_cidr_permit(engine, L"VortuVPN Allow LAN 172.16/12", 0xAC100000u, 0xFFF00000u, 14);
        if (status != ERROR_SUCCESS) goto abort_tx;
        status = add_v4_cidr_permit(engine, L"VortuVPN Allow LAN 192.168/16", 0xC0A80000u, 0xFFFF0000u, 14);
        if (status != ERROR_SUCCESS) goto abort_tx;
        status = add_v4_cidr_permit(engine, L"VortuVPN Allow Multicast 224/4", 0xE0000000u, 0xF0000000u, 14);
        if (status != ERROR_SUCCESS) goto abort_tx;
    }
    status = add_v4_cidr_permit(engine, L"VortuVPN Allow LinkLocal 169.254/16", 0xA9FE0000u, 0xFFFF0000u, 14);
    if (status != ERROR_SUCCESS) goto abort_tx;
    status = add_v4_cidr_permit(engine, L"VortuVPN Allow DHCP Broadcast", 0xFFFFFFFFu, 0xFFFFFFFFu, 14);
    if (status != ERROR_SUCCESS) goto abort_tx;

    /* 2. Permit all traffic routed through the Wintun interface LUID (IPv4+IPv6 outbound & inbound) */
    if (tunLuid != 0) {
        UINT64 luidVal = tunLuid;
        FWPM_FILTER_CONDITION0 tunCond;
        ZeroMemory(&tunCond, sizeof(tunCond));
        tunCond.fieldKey = VV_FWPM_CONDITION_IP_LOCAL_INTERFACE;
        tunCond.matchType = FWP_MATCH_EQUAL;
        tunCond.conditionValue.type = FWP_UINT64;
        tunCond.conditionValue.uint64 = &luidVal;

        const GUID allLayers[4] = {
            VV_FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            VV_FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
        };
        status = add_filter_on_layers(engine, L"VortuVPN Allow Wintun LUID", allLayers, 4, FWP_ACTION_PERMIT, 13, &tunCond, 1);
        if (status != ERROR_SUCCESS) goto abort_tx;
    }

    /* 3. Permit encrypted VPN transport packets (UDP/TCP) to active server endpoint */
    if (endpointIpv4HostOrder != 0 && endpointPort != 0) {
        FWP_V4_ADDR_AND_MASK epAddr = { endpointIpv4HostOrder, 0xFFFFFFFFu };
        UINT8 protos[2] = { IPPROTO_UDP, IPPROTO_TCP };
        const wchar_t *names[2] = { L"VortuVPN Allow VPN Endpoint UDP", L"VortuVPN Allow VPN Endpoint TCP" };
        const GUID v4Layers[2] = { VV_FWPM_LAYER_ALE_AUTH_CONNECT_V4, VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 };

        for (int pIdx = 0; pIdx < 2; pIdx++) {
            FWPM_FILTER_CONDITION0 epConds[3];
            ZeroMemory(epConds, sizeof(epConds));

            epConds[0].fieldKey = VV_FWPM_CONDITION_IP_REMOTE_ADDRESS;
            epConds[0].matchType = FWP_MATCH_EQUAL;
            epConds[0].conditionValue.type = FWP_V4_ADDR_MASK;
            epConds[0].conditionValue.v4AddrMask = &epAddr;

            epConds[1].fieldKey = VV_FWPM_CONDITION_IP_PROTOCOL;
            epConds[1].matchType = FWP_MATCH_EQUAL;
            epConds[1].conditionValue.type = FWP_UINT8;
            epConds[1].conditionValue.uint8 = protos[pIdx];

            epConds[2].fieldKey = VV_FWPM_CONDITION_IP_REMOTE_PORT;
            epConds[2].matchType = FWP_MATCH_EQUAL;
            epConds[2].conditionValue.type = FWP_UINT16;
            epConds[2].conditionValue.uint16 = endpointPort;

            status = add_filter_on_layers(engine, names[pIdx], v4Layers, 2, FWP_ACTION_PERMIT, 12, epConds, 3);
            if (status != ERROR_SUCCESS) goto abort_tx;
        }
    }

    /* 4. Block all other outbound IPv4 traffic */
    {
        const GUID l4 = VV_FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        status = add_filter_on_layers(engine, L"VortuVPN Block Non-Tunnel IPv4", &l4, 1, FWP_ACTION_BLOCK, 0, NULL, 0);
        if (status != ERROR_SUCCESS) goto abort_tx;
    }

    /* 5. Permit IPv6 Loopback (::1) and block all external IPv6 leaks */
    {
        FWP_V6_ADDR_AND_MASK v6Loop;
        ZeroMemory(&v6Loop, sizeof(v6Loop));
        v6Loop.addr[15] = 1;
        v6Loop.prefixLength = 128;

        FWPM_FILTER_CONDITION0 v6Cond;
        ZeroMemory(&v6Cond, sizeof(v6Cond));
        v6Cond.fieldKey = VV_FWPM_CONDITION_IP_REMOTE_ADDRESS;
        v6Cond.matchType = FWP_MATCH_EQUAL;
        v6Cond.conditionValue.type = FWP_V6_ADDR_MASK;
        v6Cond.conditionValue.v6AddrMask = &v6Loop;

        const GUID l6a = VV_FWPM_LAYER_ALE_AUTH_CONNECT_V6;
        status = add_filter_on_layers(engine, L"VortuVPN Allow IPv6 Loopback", &l6a, 1, FWP_ACTION_PERMIT, 14, &v6Cond, 1);
        if (status != ERROR_SUCCESS) goto abort_tx;

        status = add_filter_on_layers(engine, L"VortuVPN Block Non-Tunnel IPv6", &l6a, 1, FWP_ACTION_BLOCK, 0, NULL, 0);
        if (status != ERROR_SUCCESS) goto abort_tx;
    }

    status = FwpmTransactionCommit0(engine);
    if (status != ERROR_SUCCESS) goto abort_tx;

    g_wfp_session = engine;
    unlock_wfp();
    return ERROR_SUCCESS;

abort_tx:
    FwpmTransactionAbort0(engine);
    FwpmEngineClose0(engine);
    unlock_wfp();
    return (int)status;
}

static DWORD apply_app_list_blocked(HANDLE engine, const wchar_t *semiPaths, int *appliedCount) {
    if (semiPaths == NULL || semiPaths[0] == L'\0') return ERROR_SUCCESS;
    const GUID allLayers[4] = {
        VV_FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        VV_FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
    };
    const wchar_t *cur = semiPaths;
    while (*cur != L'\0') {
        const wchar_t *sep = wcschr(cur, L';');
        size_t len = (sep != NULL) ? (size_t)(sep - cur) : wcslen(cur);
        if (len > 0 && len < MAX_PATH) {
            wchar_t pathBuf[MAX_PATH];
            wmemcpy(pathBuf, cur, len);
            pathBuf[len] = L'\0';
            if (!is_protected_system_exe(pathBuf)) {
                FWP_BYTE_BLOB *appBlob = NULL;
                if (FwpmGetAppIdFromFileName0(pathBuf, &appBlob) == ERROR_SUCCESS && appBlob != NULL) {
                    FWPM_FILTER_CONDITION0 cond;
                    ZeroMemory(&cond, sizeof(cond));
                    cond.fieldKey = VV_FWPM_CONDITION_ALE_APP_ID;
                    cond.matchType = FWP_MATCH_EQUAL;
                    cond.conditionValue.type = FWP_BYTE_BLOB_TYPE;
                    cond.conditionValue.byteBlob = appBlob;

                    DWORD st = add_filter_on_layers_sublayer(
                        engine,
                        &VV_WFP_APPGUARD_PROVIDER_GUID,
                        &VV_WFP_APPGUARD_SUBLAYER_GUID,
                        L"VortuVPN AppGuard Block Exe",
                        allLayers, 4,
                        FWP_ACTION_BLOCK,
                        15,
                        &cond, 1
                    );
                    FwpmFreeMemory0((void **)&appBlob);
                    if (st != ERROR_SUCCESS) return st;
                    (*appliedCount)++;
                }
            }
        }
        if (sep == NULL) break;
        cur = sep + 1;
    }
    return ERROR_SUCCESS;
}

static DWORD apply_app_list_vpn_only(
    HANDLE engine,
    const wchar_t *semiPaths,
    uint64_t tunLuid,
    int vpnConnected,
    int *appliedCount
) {
    if (semiPaths == NULL || semiPaths[0] == L'\0') return ERROR_SUCCESS;
    const GUID allLayers[4] = {
        VV_FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        VV_FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        VV_FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
    };
    const wchar_t *cur = semiPaths;
    while (*cur != L'\0') {
        const wchar_t *sep = wcschr(cur, L';');
        size_t len = (sep != NULL) ? (size_t)(sep - cur) : wcslen(cur);
        if (len > 0 && len < MAX_PATH) {
            wchar_t pathBuf[MAX_PATH];
            wmemcpy(pathBuf, cur, len);
            pathBuf[len] = L'\0';
            if (!is_protected_system_exe(pathBuf)) {
                FWP_BYTE_BLOB *appBlob = NULL;
                if (FwpmGetAppIdFromFileName0(pathBuf, &appBlob) == ERROR_SUCCESS && appBlob != NULL) {
                    /* Permit loopback so local browser-to-127.0.0.1 proxy still functions cleanly */
                    FWPM_FILTER_CONDITION0 lbConds[2];
                    ZeroMemory(lbConds, sizeof(lbConds));
                    lbConds[0].fieldKey = VV_FWPM_CONDITION_ALE_APP_ID;
                    lbConds[0].matchType = FWP_MATCH_EQUAL;
                    lbConds[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
                    lbConds[0].conditionValue.byteBlob = appBlob;

                    lbConds[1].fieldKey = VV_FWPM_CONDITION_FLAGS;
                    lbConds[1].matchType = FWP_MATCH_FLAGS_ALL_SET;
                    lbConds[1].conditionValue.type = FWP_UINT32;
                    lbConds[1].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

                    DWORD st = add_filter_on_layers_sublayer(
                        engine,
                        &VV_WFP_APPGUARD_PROVIDER_GUID,
                        &VV_WFP_APPGUARD_SUBLAYER_GUID,
                        L"VortuVPN AppGuard VPN-Only Allow Loopback",
                        allLayers, 4,
                        FWP_ACTION_PERMIT,
                        14,
                        lbConds, 2
                    );
                    if (st != ERROR_SUCCESS) {
                        FwpmFreeMemory0((void **)&appBlob);
                        return st;
                    }

                    if (vpnConnected != 0 && tunLuid != 0) {
                        UINT64 luidVal = tunLuid;
                        FWPM_FILTER_CONDITION0 tunConds[2];
                        ZeroMemory(tunConds, sizeof(tunConds));
                        tunConds[0].fieldKey = VV_FWPM_CONDITION_ALE_APP_ID;
                        tunConds[0].matchType = FWP_MATCH_EQUAL;
                        tunConds[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
                        tunConds[0].conditionValue.byteBlob = appBlob;

                        tunConds[1].fieldKey = VV_FWPM_CONDITION_IP_LOCAL_INTERFACE;
                        tunConds[1].matchType = FWP_MATCH_EQUAL;
                        tunConds[1].conditionValue.type = FWP_UINT64;
                        tunConds[1].conditionValue.uint64 = &luidVal;

                        st = add_filter_on_layers_sublayer(
                            engine,
                            &VV_WFP_APPGUARD_PROVIDER_GUID,
                            &VV_WFP_APPGUARD_SUBLAYER_GUID,
                            L"VortuVPN AppGuard VPN-Only Allow Tunnel",
                            allLayers, 4,
                            FWP_ACTION_PERMIT,
                            14,
                            tunConds, 2
                        );
                        if (st != ERROR_SUCCESS) {
                            FwpmFreeMemory0((void **)&appBlob);
                            return st;
                        }
                    }

                    FWPM_FILTER_CONDITION0 blkCond;
                    ZeroMemory(&blkCond, sizeof(blkCond));
                    blkCond.fieldKey = VV_FWPM_CONDITION_ALE_APP_ID;
                    blkCond.matchType = FWP_MATCH_EQUAL;
                    blkCond.conditionValue.type = FWP_BYTE_BLOB_TYPE;
                    blkCond.conditionValue.byteBlob = appBlob;

                    st = add_filter_on_layers_sublayer(
                        engine,
                        &VV_WFP_APPGUARD_PROVIDER_GUID,
                        &VV_WFP_APPGUARD_SUBLAYER_GUID,
                        L"VortuVPN AppGuard VPN-Only Block Non-Tunnel",
                        allLayers, 4,
                        FWP_ACTION_BLOCK,
                        12,
                        &blkCond, 1
                    );
                    FwpmFreeMemory0((void **)&appBlob);
                    if (st != ERROR_SUCCESS) return st;
                    (*appliedCount)++;
                }
            }
        }
        if (sep == NULL) break;
        cur = sep + 1;
    }
    return ERROR_SUCCESS;
}

__declspec(dllexport) int __stdcall vv_wfp_apply_app_guard(
    const wchar_t *blockedPathsSemi,
    const wchar_t *vpnOnlyPathsSemi,
    uint64_t tunLuid,
    int vpnConnected
) {
    lock_wfp();
    clear_app_guard_locked();

    BOOL hasBlocked = (blockedPathsSemi != NULL && blockedPathsSemi[0] != L'\0');
    BOOL hasVpnOnly = (vpnOnlyPathsSemi != NULL && vpnOnlyPathsSemi[0] != L'\0');
    if (!hasBlocked && !hasVpnOnly) {
        unlock_wfp();
        return ERROR_SUCCESS;
    }

    FWPM_SESSION0 sessionCfg;
    ZeroMemory(&sessionCfg, sizeof(sessionCfg));
    sessionCfg.displayData.name = L"VortuVPN Smart App Guard";
    sessionCfg.displayData.description = L"Kernel WFP per-application block and VPN-lock rules.";
    sessionCfg.flags = FWPM_SESSION_FLAG_DYNAMIC;
    sessionCfg.txnWaitTimeoutInMSec = 5000;

    HANDLE engine = NULL;
    DWORD status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &sessionCfg, &engine);
    if (status != ERROR_SUCCESS) {
        unlock_wfp();
        return (int)status;
    }

    status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        unlock_wfp();
        return (int)status;
    }

    FWPM_PROVIDER0 provider;
    ZeroMemory(&provider, sizeof(provider));
    provider.providerKey = VV_WFP_APPGUARD_PROVIDER_GUID;
    provider.displayData.name = L"VortuVPN App Guard Provider";
    provider.displayData.description = L"Per-application WFP firewall & anti-leak guard.";
    status = FwpmProviderAdd0(engine, &provider, NULL);
    if (status != ERROR_SUCCESS) goto abort_ag;

    FWPM_SUBLAYER0 sublayer;
    ZeroMemory(&sublayer, sizeof(sublayer));
    sublayer.subLayerKey = VV_WFP_APPGUARD_SUBLAYER_GUID;
    sublayer.displayData.name = L"VortuVPN App Guard Sublayer";
    sublayer.providerKey = (GUID *)&VV_WFP_APPGUARD_PROVIDER_GUID;
    sublayer.weight = 0xFFFE;
    status = FwpmSubLayerAdd0(engine, &sublayer, NULL);
    if (status != ERROR_SUCCESS) goto abort_ag;

    int appliedCount = 0;
    status = apply_app_list_blocked(engine, blockedPathsSemi, &appliedCount);
    if (status != ERROR_SUCCESS) goto abort_ag;

    status = apply_app_list_vpn_only(engine, vpnOnlyPathsSemi, tunLuid, vpnConnected, &appliedCount);
    if (status != ERROR_SUCCESS) goto abort_ag;

    if (appliedCount == 0) {
        FwpmTransactionAbort0(engine);
        FwpmEngineClose0(engine);
        unlock_wfp();
        return ERROR_SUCCESS;
    }

    status = FwpmTransactionCommit0(engine);
    if (status != ERROR_SUCCESS) goto abort_ag;

    g_appguard_session = engine;
    unlock_wfp();
    return ERROR_SUCCESS;

abort_ag:
    FwpmTransactionAbort0(engine);
    FwpmEngineClose0(engine);
    unlock_wfp();
    return (int)status;
}
