/* yggdrasil-c: Wintun layer-3 TUN backend (Windows 7+), see wintun.h.
 *
 * Everything Vista+ is resolved through GetProcAddress so the binary keeps
 * loading on Windows XP (where wintun.dll is not used and the node falls
 * back to the TAP-Windows backend). The observable configuration matches
 * yggdrasil-go 0.5.16 src/tun/tun_windows.go: adapter name from IfName
 * (default "Yggdrasil"), tunnel type "WireGuard", requested GUID
 * {8f59971a-7872-4aa6-b2eb-061fc4e9d0a7}, session ring capacity 8 MiB,
 * IPv6 address with prefix /7, interface MTU via the NetIO API with
 * automatic metric off, metric 0, DAD off and router discovery disabled. */
#include "yggdrasil/wintun.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "yggdrasil/addr.h"

/* ---- pure helpers (every platform) ---- */

int ygg_wintun_normalize_ifname(const char *in, char *out, size_t cap)
{
    if (out == NULL || cap == 0)
        return -1;
    if (in == NULL || in[0] == '\0' || strcmp(in, "auto") == 0) {
        if (cap < sizeof "Yggdrasil")
            return -1;
        memcpy(out, "Yggdrasil", sizeof "Yggdrasil");
        return 1;
    }
    if (strcmp(in, "none") == 0 || strcmp(in, "dummy") == 0)
        return 0;
    if (strlen(in) + 1u > cap)
        return -1;
    memcpy(out, in, strlen(in) + 1u);
    return 1;
}

uint32_t ygg_wintun_clamp_mtu(uint64_t requested)
{
    if (requested == 0u)
        return 65535u; /* DefaultIfMTU (Windows) */
    if (requested < 1280u)
        return 1280u;
    if (requested > 65535u)
        return 65535u; /* MaximumIfMTU (Windows) */
    return (uint32_t)requested;
}

int ygg_wintun_format_address(const uint8_t address[16], unsigned prefix_len,
                              char *out, size_t cap)
{
    char text[46];
    int written;
    if (address == NULL || out == NULL || cap == 0 || prefix_len > 128u)
        return -1;
    ygg_addr_format(address, text);
    written = snprintf(out, cap, "%s/%u", text, prefix_len);
    if (written < 0 || (size_t)written >= cap)
        return -1;
    return 0;
}

void ygg_wintun_requested_guid(uint8_t out[16])
{
    /* {8f59971a-7872-4aa6-b2eb-061fc4e9d0a7} as GUID:
     * Data1 = 0x8f59971a (LE), Data2 = 0x7872 (LE), Data3 = 0x4aa6 (LE),
     * Data4 = b2 eb 06 1f c4 e9 d0 a7. */
    static const uint8_t guid[16] = {
        0x1a, 0x97, 0x59, 0x8f, 0x72, 0x78, 0xa6, 0x4a,
        0xb2, 0xeb, 0x06, 0x1f, 0xc4, 0xe9, 0xd0, 0xa7};
    memcpy(out, guid, sizeof guid);
}

#ifndef _WIN32

/* ---- non-Windows stubs ---- */

struct ygg_wintun {
    int unused;
};

int ygg_wintun_available(void)
{
    return 0;
}

int ygg_wintun_open(ygg_wintun **out, const char *ifname,
                    const uint8_t address[16], unsigned prefix_len,
                    uint64_t mtu, char *errbuf, size_t errcap)
{
    (void)out;
    (void)ifname;
    (void)address;
    (void)prefix_len;
    (void)mtu;
    if (errbuf != NULL && errcap > 0)
        snprintf(errbuf, errcap, "wintun is only available on Windows 7+");
    return -1;
}

void ygg_wintun_close(ygg_wintun *t)
{
    (void)t;
}

int ygg_wintun_read(ygg_wintun *t, uint8_t *packet, size_t capacity,
                    size_t *length)
{
    (void)t;
    (void)packet;
    (void)capacity;
    (void)length;
    return -1;
}

int ygg_wintun_write(ygg_wintun *t, const uint8_t *packet, size_t length)
{
    (void)t;
    (void)packet;
    (void)length;
    return -1;
}

const char *ygg_wintun_os_name(const ygg_wintun *t)
{
    (void)t;
    return "";
}

uint16_t ygg_wintun_mtu(const ygg_wintun *t)
{
    (void)t;
    return 0;
}

#else /* _WIN32 */

/* The NetIO API declarations (MIB_UNICASTIPADDRESS_ROW and friends) need
 * the Vista+ view of the headers; every function used here is resolved
 * dynamically below, so this does not add any static import that would
 * break loading on Windows XP. */
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600

#include <winsock2.h>
#include <windows.h>
#include <ipexport.h>
#include <ifdef.h>
#include <ws2ipdef.h>
#include <netioapi.h>

/* Third-party header; silence its MSVC pragmas under GCC. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunknown-pragmas"
#include "../../third_party/wintun/include/wintun.h"
#pragma GCC diagnostic pop
/* GetProcAddress returns FARPROC; the documented cast to the real function
 * type is required — silence the cast warning for the whole file. */
#pragma GCC diagnostic ignored "-Wcast-function-type"

/* ---- dynamically loaded entry points ---- */

typedef WINTUN_ADAPTER_HANDLE(WINAPI *PFN_WintunCreateAdapter)(
    LPCWSTR Name, LPCWSTR TunnelType, const GUID *RequestedGUID);
typedef WINTUN_ADAPTER_HANDLE(WINAPI *PFN_WintunOpenAdapter)(LPCWSTR Name);
typedef VOID(WINAPI *PFN_WintunCloseAdapter)(WINTUN_ADAPTER_HANDLE Adapter);
typedef VOID(WINAPI *PFN_WintunGetAdapterLUID)(WINTUN_ADAPTER_HANDLE Adapter,
                                                NET_LUID *Luid);
typedef DWORD(WINAPI *PFN_WintunGetRunningDriverVersion)(VOID);
typedef VOID(WINAPI *PFN_WintunSetLogger)(WINTUN_LOGGER_CALLBACK NewLogger);
typedef WINTUN_SESSION_HANDLE(WINAPI *PFN_WintunStartSession)(
    WINTUN_ADAPTER_HANDLE Adapter, DWORD Capacity);
typedef VOID(WINAPI *PFN_WintunEndSession)(WINTUN_SESSION_HANDLE Session);
typedef HANDLE(WINAPI *PFN_WintunGetReadWaitEvent)(
    WINTUN_SESSION_HANDLE Session);
typedef BYTE *(WINAPI *PFN_WintunReceivePacket)(WINTUN_SESSION_HANDLE Session,
                                                DWORD *PacketSize);
typedef VOID(WINAPI *PFN_WintunReleaseReceivePacket)(
    WINTUN_SESSION_HANDLE Session, const BYTE *Packet);
typedef BYTE *(WINAPI *PFN_WintunAllocateSendPacket)(
    WINTUN_SESSION_HANDLE Session, DWORD PacketSize);
typedef VOID(WINAPI *PFN_WintunSendPacket)(WINTUN_SESSION_HANDLE Session,
                                            const BYTE *Packet);

typedef NETIO_STATUS(WINAPI *PFN_CreateUnicastIpAddressEntry)(
    const MIB_UNICASTIPADDRESS_ROW *Row);
typedef NETIO_STATUS(WINAPI *PFN_DeleteUnicastIpAddressEntry)(
    const MIB_UNICASTIPADDRESS_ROW *Row);
typedef NETIO_STATUS(WINAPI *PFN_GetIpInterfaceEntry)(
    PMIB_IPINTERFACE_ROW Row);
typedef NETIO_STATUS(WINAPI *PFN_SetIpInterfaceEntry)(
    PMIB_IPINTERFACE_ROW Row);

static struct {
    int probed;         /* 0 = never tried, 1 = load attempted */
    int ready;          /* 1 = every entry point resolved */
    HMODULE dll;
    PFN_WintunCreateAdapter CreateAdapter;
    PFN_WintunOpenAdapter OpenAdapter;
    PFN_WintunCloseAdapter CloseAdapter;
    PFN_WintunGetAdapterLUID GetAdapterLUID;
    PFN_WintunGetRunningDriverVersion GetRunningDriverVersion;
    PFN_WintunSetLogger SetLogger;
    PFN_WintunStartSession StartSession;
    PFN_WintunEndSession EndSession;
    PFN_WintunGetReadWaitEvent GetReadWaitEvent;
    PFN_WintunReceivePacket ReceivePacket;
    PFN_WintunReleaseReceivePacket ReleaseReceivePacket;
    PFN_WintunAllocateSendPacket AllocateSendPacket;
    PFN_WintunSendPacket SendPacket;
    int ipapi_ready;
    PFN_CreateUnicastIpAddressEntry CreateUnicastIpAddressEntry;
    PFN_DeleteUnicastIpAddressEntry DeleteUnicastIpAddressEntry;
    PFN_GetIpInterfaceEntry GetIpInterfaceEntry;
    PFN_SetIpInterfaceEntry SetIpInterfaceEntry;
} g_wintun;

/* Wintun diagnostics on stderr, mirroring the node's tun: log lines. */
static VOID CALLBACK wintun_log(WINTUN_LOGGER_LEVEL level, DWORD64 timestamp,
                                LPCWSTR message)
{
    char text[256];
    int written;
    (void)timestamp;
    if (message == NULL)
        return;
    written = WideCharToMultiByte(CP_ACP, 0, message, -1, text,
                                  (int)sizeof text - 1, NULL, NULL);
    if (written <= 0)
        return;
    text[sizeof text - 1] = '\0';
    fprintf(stderr, "wintun: %s%s\n",
            level == WINTUN_LOG_ERR ? "error: " :
            level == WINTUN_LOG_WARN ? "warning: " : "",
            text);
    (void)fflush(stderr);
}

static void wintun_probe(void)
{
    HMODULE iphlpapi;
    if (g_wintun.probed)
        return;
    g_wintun.probed = 1;
    /* LoadLibraryW resolves next to the executable first (the documented
     * deployment for wintun.dll). On Windows XP the DLL either fails to
     * load or its driver refuses to install — both are handled by the
     * caller falling back to TAP. */
    g_wintun.dll = LoadLibraryW(L"wintun.dll");
    if (g_wintun.dll == NULL)
        return;
#define RESOLVE(field, type, name)                                            \
    do {                                                                      \
        /* The FARPROC cast is the documented GetProcAddress pattern. */      \
        g_wintun.field = (type)GetProcAddress(g_wintun.dll, name);           \
        if (g_wintun.field == NULL)                                           \
            return;                                                           \
    } while (0)
    RESOLVE(CreateAdapter, PFN_WintunCreateAdapter, "WintunCreateAdapter");
    RESOLVE(OpenAdapter, PFN_WintunOpenAdapter, "WintunOpenAdapter");
    RESOLVE(CloseAdapter, PFN_WintunCloseAdapter, "WintunCloseAdapter");
    RESOLVE(GetAdapterLUID, PFN_WintunGetAdapterLUID, "WintunGetAdapterLUID");
    RESOLVE(GetRunningDriverVersion, PFN_WintunGetRunningDriverVersion,
            "WintunGetRunningDriverVersion");
    RESOLVE(SetLogger, PFN_WintunSetLogger, "WintunSetLogger");
    RESOLVE(StartSession, PFN_WintunStartSession, "WintunStartSession");
    RESOLVE(EndSession, PFN_WintunEndSession, "WintunEndSession");
    RESOLVE(GetReadWaitEvent, PFN_WintunGetReadWaitEvent,
            "WintunGetReadWaitEvent");
    RESOLVE(ReceivePacket, PFN_WintunReceivePacket, "WintunReceivePacket");
    RESOLVE(ReleaseReceivePacket, PFN_WintunReleaseReceivePacket,
            "WintunReleaseReceivePacket");
    RESOLVE(AllocateSendPacket, PFN_WintunAllocateSendPacket,
            "WintunAllocateSendPacket");
    RESOLVE(SendPacket, PFN_WintunSendPacket, "WintunSendPacket");
#undef RESOLVE
    g_wintun.ready = 1;
    /* The NetIO API lives in iphlpapi.dll (already linked for other
     * reasons, hence loaded); Vista+ exports, resolved dynamically. */
    iphlpapi = GetModuleHandleW(L"iphlpapi.dll");
    if (iphlpapi == NULL)
        iphlpapi = LoadLibraryW(L"iphlpapi.dll");
    if (iphlpapi != NULL) {
        g_wintun.CreateUnicastIpAddressEntry =
            (PFN_CreateUnicastIpAddressEntry)GetProcAddress(
                iphlpapi, "CreateUnicastIpAddressEntry");
        g_wintun.DeleteUnicastIpAddressEntry =
            (PFN_DeleteUnicastIpAddressEntry)GetProcAddress(
                iphlpapi, "DeleteUnicastIpAddressEntry");
        g_wintun.GetIpInterfaceEntry =
            (PFN_GetIpInterfaceEntry)GetProcAddress(
                iphlpapi, "GetIpInterfaceEntry");
        g_wintun.SetIpInterfaceEntry =
            (PFN_SetIpInterfaceEntry)GetProcAddress(
                iphlpapi, "SetIpInterfaceEntry");
        g_wintun.ipapi_ready =
            g_wintun.CreateUnicastIpAddressEntry != NULL &&
            g_wintun.DeleteUnicastIpAddressEntry != NULL &&
            g_wintun.GetIpInterfaceEntry != NULL &&
            g_wintun.SetIpInterfaceEntry != NULL;
    }
    g_wintun.SetLogger(wintun_log);
}

int ygg_wintun_available(void)
{
    wintun_probe();
    return g_wintun.ready;
}

struct ygg_wintun {
    WINTUN_ADAPTER_HANDLE adapter;
    WINTUN_SESSION_HANDLE session;
    int created; /* 1 = adapter created by us (removed on close) */
    NET_LUID luid;
    uint16_t mtu;
    uint8_t address[16]; /* assigned IPv6 address, removed on reuse close */
    unsigned prefix_len;
    char os_name[128];
};

static void wintun_set_error(char *errbuf, size_t errcap, const char *message,
                             DWORD code)
{
    if (errbuf == NULL || errcap == 0)
        return;
    if (code != 0)
        snprintf(errbuf, errcap, "%s (error %lu)", message,
                 (unsigned long)code);
    else
        snprintf(errbuf, errcap, "%s", message);
}

static int wintun_utf8_to_wide(const char *in, wchar_t *out, size_t cap)
{
    int written;
    if (in == NULL || out == NULL || cap == 0)
        return -1;
    written = MultiByteToWideChar(CP_UTF8, 0, in, -1, out, (int)cap);
    if (written <= 0)
        return -1;
    out[cap - 1] = L'\0';
    return 0;
}

/* Assign address/prefix (Go: setupAddress) and the interface MTU (Go:
 * setupMTU) through the NetIO API. Returns 0 when the address is in place. */
static int wintun_configure(ygg_wintun *t, const uint8_t address[16],
                            unsigned prefix_len, uint32_t mtu,
                            char *errbuf, size_t errcap)
{
    MIB_UNICASTIPADDRESS_ROW row;
    MIB_IPINTERFACE_ROW iface;
    NETIO_STATUS status;
    int attempt;

    if (!g_wintun.ipapi_ready) {
        wintun_set_error(errbuf, errcap,
                         "NetIO API unavailable (Windows Vista+ required)", 0);
        return -1;
    }

    /* InitializeUnicastIpAddressEntry is an inline in the Windows SDK but
     * a dllimport in mingw-w64 whose export XP's iphlpapi.dll lacks, so the
     * initialization is done by hand (memset + the SDK's default fields). */
    memset(&row, 0, sizeof row);
    row.PrefixOrigin = IpPrefixOriginUnchanged;
    row.SuffixOrigin = IpSuffixOriginUnchanged;
    row.InterfaceLuid = t->luid;
    row.Address.Ipv6.sin6_family = AF_INET6;
    memcpy(&row.Address.Ipv6.sin6_addr, address, 16);
    row.OnLinkPrefixLength = (UINT8)prefix_len;
    row.SkipAsSource = 0;
    row.ValidLifetime = 0xffffffffu;     /* infinite, as winipcfg does */
    row.PreferredLifetime = 0xffffffffu;
    /* Go retries once after cleaning stale addresses from disconnected
     * interfaces; here: delete a possibly existing identical entry and
     * retry, then accept "already exists" as the desired state. */
    for (attempt = 0; attempt < 2; attempt++) {
        status = g_wintun.CreateUnicastIpAddressEntry(&row);
        if (status == NO_ERROR)
            break;
        if (status == ERROR_OBJECT_ALREADY_EXISTS && attempt == 0) {
            (void)g_wintun.DeleteUnicastIpAddressEntry(&row);
            continue;
        }
        if (status == ERROR_OBJECT_ALREADY_EXISTS)
            break; /* already configured = desired state */
        wintun_set_error(errbuf, errcap,
                         "could not assign the IPv6 address", (DWORD)status);
        return -1;
    }

    /* Interface parameters (Go setupMTU): NLMTU, automatic metric off,
     * metric 0, DAD transmits 0, router discovery disabled. */
    memset(&iface, 0, sizeof iface); /* GetIpInterfaceEntry fills the row */
    iface.Family = AF_INET6;
    iface.InterfaceLuid = t->luid;
    status = g_wintun.GetIpInterfaceEntry(&iface);
    if (status == NO_ERROR) {
        iface.NlMtu = mtu; /* mingw-w64 spelling of NLMTU */
        iface.UseAutomaticMetric = 0;
        iface.Metric = 0;
        iface.DadTransmits = 0;
        iface.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        status = g_wintun.SetIpInterfaceEntry(&iface);
        if (status != NO_ERROR && errbuf != NULL && errcap > 0) {
            /* Non-fatal: the adapter still passes packets. */
            fprintf(stderr, "wintun: could not set interface MTU %lu "
                            "(error %lu), continuing\n",
                    (unsigned long)mtu, (unsigned long)status);
            (void)fflush(stderr);
        }
    }
    return 0;
}

int ygg_wintun_open(ygg_wintun **out, const char *ifname,
                    const uint8_t address[16], unsigned prefix_len,
                    uint64_t mtu, char *errbuf, size_t errcap)
{
    wchar_t wide_name[128];
    wchar_t wide_type[] = L"WireGuard"; /* wireguard-go WintunTunnelType */
    GUID guid;
    ygg_wintun *t;
    DWORD capacity = 0x800000u; /* 8 MiB, wireguard-go NativeTun parity */
    uint32_t effective_mtu;
    DWORD driver_version;

    if (out == NULL || ifname == NULL || address == NULL || prefix_len > 128u) {
        wintun_set_error(errbuf, errcap, "invalid arguments", 0);
        return -1;
    }
    *out = NULL;
    wintun_probe();
    if (!g_wintun.ready) {
        wintun_set_error(errbuf, errcap,
                         "wintun.dll not loadable (Windows 7+ required, DLL "
                         "next to the executable)",
                         0);
        return -1;
    }
    if (wintun_utf8_to_wide(ifname, wide_name,
                            sizeof wide_name / sizeof wide_name[0]) != 0) {
        wintun_set_error(errbuf, errcap, "interface name conversion failed", 0);
        return -1;
    }
    effective_mtu = ygg_wintun_clamp_mtu(mtu);
    t = (ygg_wintun *)calloc(1, sizeof *t);
    if (t == NULL) {
        wintun_set_error(errbuf, errcap, "out of memory", 0);
        return -1;
    }
    snprintf(t->os_name, sizeof t->os_name, "%s", ifname);
    t->mtu = (uint16_t)effective_mtu;
    ygg_wintun_requested_guid((uint8_t *)&guid);

    driver_version = g_wintun.GetRunningDriverVersion();
    if (driver_version != 0)
        fprintf(stderr, "wintun: driver version %lu.%lu\n",
                (unsigned long)(driver_version >> 16),
                (unsigned long)(driver_version & 0xffffu));

    /* Same requested GUID as yggdrasil-go 0.5.16 on Windows, so a node
     * started after the Go daemon reuses the very same adapter. */
    t->adapter = g_wintun.CreateAdapter(wide_name, wide_type, &guid);
    if (t->adapter != NULL) {
        t->created = 1;
    } else {
        t->adapter = g_wintun.OpenAdapter(wide_name);
        if (t->adapter == NULL) {
            wintun_set_error(errbuf, errcap,
                             "could not create or open the wintun adapter",
                             GetLastError());
            free(t);
            return -1;
        }
        t->created = 0; /* reused: close must not remove it */
    }
    /* Go: "Waiting for TUN to come up" — one second after adapter
     * creation before the address is assigned. */
    Sleep(1000);
    t->session = g_wintun.StartSession(t->adapter, capacity);
    if (t->session == NULL) {
        wintun_set_error(errbuf, errcap, "could not start the wintun session",
                         GetLastError());
        g_wintun.CloseAdapter(t->adapter);
        free(t);
        return -1;
    }
    g_wintun.GetAdapterLUID(t->adapter, &t->luid);
    memcpy(t->address, address, sizeof t->address);
    t->prefix_len = prefix_len;
    if (wintun_configure(t, address, prefix_len, effective_mtu, errbuf,
                         errcap) != 0) {
        g_wintun.EndSession(t->session);
        g_wintun.CloseAdapter(t->adapter);
        free(t);
        return -1;
    }
    *out = t;
    return 0;
}

void ygg_wintun_close(ygg_wintun *t)
{
    if (t == NULL)
        return;
    if (t->session != NULL)
        g_wintun.EndSession(t->session);
    if (t->adapter != NULL) {
        if (!t->created && g_wintun.ipapi_ready) {
            /* Reused adapter: drop the address we assigned (the created
             * case removes the whole adapter, which drops its addresses). */
            MIB_UNICASTIPADDRESS_ROW row;
            memset(&row, 0, sizeof row);
            row.InterfaceLuid = t->luid;
            row.Address.Ipv6.sin6_family = AF_INET6;
            memcpy(&row.Address.Ipv6.sin6_addr, t->address, 16);
            row.OnLinkPrefixLength = (UINT8)t->prefix_len;
            (void)g_wintun.DeleteUnicastIpAddressEntry(&row);
        }
        g_wintun.CloseAdapter(t->adapter); /* removes it when created */
    }
    free(t);
}

int ygg_wintun_read(ygg_wintun *t, uint8_t *packet, size_t capacity,
                    size_t *length)
{
    BYTE *data;
    DWORD size = 0;
    if (t == NULL || t->session == NULL || packet == NULL || length == NULL)
        return -1;
    data = g_wintun.ReceivePacket(t->session, &size);
    if (data == NULL) {
        DWORD error = GetLastError();
        if (error == ERROR_NO_MORE_ITEMS)
            return 1;
        return -1; /* ERROR_HANDLE_EOF: adapter terminating */
    }
    if ((size_t)size > capacity) {
        g_wintun.ReleaseReceivePacket(t->session, data);
        return 1; /* too large for the caller's buffer; dropped */
    }
    memcpy(packet, data, size);
    *length = size;
    g_wintun.ReleaseReceivePacket(t->session, data);
    return 0;
}

int ygg_wintun_write(ygg_wintun *t, const uint8_t *packet, size_t length)
{
    BYTE *slot;
    if (t == NULL || t->session == NULL || packet == NULL || length == 0 ||
        length > 0xffffu)
        return -1;
    slot = g_wintun.AllocateSendPacket(t->session, (DWORD)length);
    if (slot == NULL)
        return -1; /* ring full or terminating; packet dropped (Go parity) */
    memcpy(slot, packet, length);
    g_wintun.SendPacket(t->session, slot);
    return 0;
}

const char *ygg_wintun_os_name(const ygg_wintun *t)
{
    return t != NULL ? t->os_name : "";
}

uint16_t ygg_wintun_mtu(const ygg_wintun *t)
{
    return t != NULL ? t->mtu : 0;
}

#endif /* _WIN32 */
