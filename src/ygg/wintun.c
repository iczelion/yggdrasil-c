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

static int wintun_char_lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

static int wintun_is_digit(int c)
{
    return c >= '0' && c <= '9';
}

/* 1 when profile_name is a NetworkList profile name generated for an adapter
 * named ifname: the exact name, or the name Windows produces for duplicate
 * network profiles — "Name 2" (one or more spaces, then digits) or
 * "Name (8)" (the netbird "wt0 (8)" form). Case-insensitive. This is the
 * pure part of the NLA profile hygiene below and is unit-tested on every
 * platform. */
int ygg_wintun_profile_name_matches(const char *ifname,
                                    const char *profile_name)
{
    const char *a = ifname;
    const char *b = profile_name;
    if (ifname == NULL || profile_name == NULL || ifname[0] == '\0')
        return 0;
    while (*a != '\0' && *b != '\0') {
        if (wintun_char_lower((unsigned char)*a) !=
            wintun_char_lower((unsigned char)*b))
            return 0;
        a++;
        b++;
    }
    if (*a != '\0')
        return 0; /* profile name shorter than the adapter name */
    if (*b == '\0')
        return 1; /* exact match */
    if (*b != ' ')
        return 0;
    while (*b == ' ')
        b++;
    if (*b == '(') {
        b++;
        if (!wintun_is_digit((unsigned char)*b))
            return 0;
        while (wintun_is_digit((unsigned char)*b))
            b++;
        return *b == ')' && b[1] == '\0';
    }
    if (!wintun_is_digit((unsigned char)*b))
        return 0;
    while (wintun_is_digit((unsigned char)*b))
        b++;
    return *b == '\0';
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
#include <wchar.h>
#ifdef _WIN64
#include <setupapi.h>
#include <devpropdef.h>

/* SetupDiSetDevicePropertyW is not declared by mingw-w64's setupapi.h at
 * every _WIN32_WINNT; declare it here (the property type is a plain ULONG
 * in the ABI). The 64-bit daemon sets the Win7 pin directly; the 32-bit
 * daemon cannot (SetupDi fails under WOW64) and spawns wintunpin64.exe. */
BOOL WINAPI SetupDiSetDevicePropertyW(HDEVINFO, PSP_DEVINFO_DATA,
                                      const DEVPROPKEY *, ULONG,
                                      const BYTE *, DWORD, DWORD);
static const DEVPROPKEY DEVPKEY_Wintun_OwningProcess = {
    { 0x3361c968, 0x2f2e, 0x4660,
      { 0xb4, 0x7e, 0x69, 0x9c, 0xdc, 0x4c, 0x32, 0xb9 } },
    DEVPROPID_FIRST_USABLE + 3 };
#endif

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
    int persist; /* Win7: keep the adapter across runs (pinned, re-opened) */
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

/* ---- NLA network profile hygiene (Windows 7 wintun bug) ----
 *
 * Measured on DEV-PC (Windows 7 SP1 x64): WintunCreateAdapter is called
 * with the fixed requested GUID {8f59971a-7872-4aa6-b2eb-061fc4e9d0a7}
 * (same as yggdrasil-go 0.5.16), yet every created adapter gets a NEW
 * NetCfgInstanceId — Windows 7 ignores the requested GUID. NLA therefore
 * sees a "new network" after every service start and adds a numbered
 * profile "Yggdrasil 2", "Yggdrasil 3", ... under
 * NetworkList\Profiles (the user-visible network name!). This is the known
 * wintun bug on Windows 7: Mullvad — "This is due to a bug in Wintun
 * adapter and the developers for Wintun have decided not to fix it for
 * Win7"; in yggdrasil-go PR #618 a Windows 7 user reported the very same
 * "Yggrasil 8" numbering and the author answered that his GUID-reuse fix
 * was "only tested ... on Windows 10 and Windows Server 2016". Windows 7
 * NLA has behaved like this since 2009 (new adapter identity = new network
 * profile); it is not caused by any Windows update.
 *
 * Minimal, deliberate deviation from yggdrasil-go 0.5.16 (which leaves the
 * numbered profiles behind and re-asks for the network location each run):
 * before the adapter is created, remove the stale profiles and their NLA
 * signatures so the freed name makes NLA create one profile named plain
 * "Yggdrasil" again, and afterwards restore the network category the user
 * chose (Windows defaults new networks to Public and asks for a location). */

#define WINTUN_REG_PROFILES                                                   \
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles"
#define WINTUN_REG_SIGS                                                       \
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged"
#define WINTUN_REG_OURKEY L"SOFTWARE\\YggdrasilC"

static int wintun_wide_to_utf8(const wchar_t *in, char *out, size_t cap)
{
    int written;
    if (in == NULL || out == NULL || cap == 0)
        return -1;
    written = WideCharToMultiByte(CP_UTF8, 0, in, -1, out, (int)cap, NULL, NULL);
    if (written <= 0)
        return -1;
    out[cap - 1] = '\0';
    return 0;
}

/* Query a REG_SZ value as UTF-8. Returns 0 on success. */
static int wintun_reg_query_sz(HKEY key, const wchar_t *name, char *out,
                               size_t cap)
{
    wchar_t buf[192];
    DWORD type = 0;
    DWORD size = (DWORD)sizeof buf;
    LONG rc = RegQueryValueExW(key, name, NULL, &type, (LPBYTE)buf, &size);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ))
        return -1;
    buf[sizeof buf / sizeof buf[0] - 1] = L'\0';
    return wintun_wide_to_utf8(buf, out, cap);
}

/* Query a REG_DWORD value. Returns 0 on success. */
static int wintun_reg_query_dword(HKEY key, const wchar_t *name, DWORD *out)
{
    DWORD type = 0;
    DWORD size = sizeof *out;
    LONG rc = RegQueryValueExW(key, name, NULL, &type, (LPBYTE)out, &size);
    if (rc != ERROR_SUCCESS || type != REG_DWORD)
        return -1;
    return 0;
}

/* Query a 16-byte REG_BINARY SYSTEMTIME. Returns 0 on success. */
static int wintun_reg_query_systemtime(HKEY key, const wchar_t *name,
                                       SYSTEMTIME *out)
{
    DWORD type = 0;
    DWORD size = sizeof *out;
    LONG rc = RegQueryValueExW(key, name, NULL, &type, (LPBYTE)out, &size);
    if (rc != ERROR_SUCCESS || type != REG_BINARY || size != sizeof *out)
        return -1;
    return 0;
}

/* Lexicographic compare of two SYSTEMTIMEs (only to pick the newest). */
static int wintun_systemtime_cmp(const SYSTEMTIME *a, const SYSTEMTIME *b)
{
    if (a->wYear != b->wYear)
        return a->wYear < b->wYear ? -1 : 1;
    if (a->wMonth != b->wMonth)
        return a->wMonth < b->wMonth ? -1 : 1;
    if (a->wDay != b->wDay)
        return a->wDay < b->wDay ? -1 : 1;
    if (a->wHour != b->wHour)
        return a->wHour < b->wHour ? -1 : 1;
    if (a->wMinute != b->wMinute)
        return a->wMinute < b->wMinute ? -1 : 1;
    if (a->wSecond != b->wSecond)
        return a->wSecond < b->wSecond ? -1 : 1;
    return 0;
}

/* Remove every NetworkList profile and every unmanaged NLA signature whose
 * name was generated for this adapter ("Yggdrasil", "Yggdrasil 2", ...).
 * Returns the network category (1 = private) to restore on the fresh
 * profile NLA is about to create. */
static DWORD wintun_cleanup_network_profiles(const char *ifname)
{
    HKEY profiles = NULL;
    HKEY sigs = NULL;
    HKEY our = NULL;
    HKEY sub = NULL;
    DWORD saved_cat = 0;
    int exact_cat_found = 0;
    SYSTEMTIME best_when;
    int have_best = 0;
    DWORD i;
    DWORD removed_profiles = 0;
    DWORD removed_sigs = 0;
    LONG rc;

    memset(&best_when, 0, sizeof best_when);

    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, WINTUN_REG_PROFILES, 0,
                       KEY_READ | KEY_WRITE | DELETE | KEY_WOW64_64KEY, &profiles);
    if (rc == ERROR_SUCCESS) {
        /* Pass 1: scan the matching profiles and pick the category to
         * restore — the exact "Yggdrasil" profile with a user-chosen
         * (non-zero) category wins, else the newest numbered one with a
         * non-zero category (0 is the NLA default for new networks, not a
         * user choice), else the value remembered below, else private. */
        for (i = 0;; i++) {
            wchar_t subname[192];
            DWORD sublen = (DWORD)(sizeof subname / sizeof subname[0]);
            char name[192];
            rc = RegEnumKeyExW(profiles, i, subname, &sublen, NULL, NULL, NULL,
                               NULL);
            if (rc != ERROR_SUCCESS)
                break;
            if (RegOpenKeyExW(profiles, subname, 0, KEY_READ | KEY_WOW64_64KEY, &sub) !=
                ERROR_SUCCESS)
                continue;
            if (wintun_reg_query_sz(sub, L"ProfileName", name, sizeof name) ==
                    0 &&
                ygg_wintun_profile_name_matches(ifname, name)) {
                DWORD cat = 0;
                SYSTEMTIME when;
                int have_cat = (wintun_reg_query_dword(sub, L"Category",
                                                        &cat) == 0);
                int have_when = (wintun_reg_query_systemtime(
                                     sub, L"DateCreated", &when) == 0);
                if (have_cat && cat != 0) {
                    if (strcmp(name, ifname) == 0) {
                        saved_cat = cat;
                        exact_cat_found = 1;
                    } else if (!exact_cat_found &&
                               (!have_best ||
                                (have_when && wintun_systemtime_cmp(
                                                  &when, &best_when) >= 0))) {
                        saved_cat = cat;
                        if (have_when) {
                            best_when = when;
                            have_best = 1;
                        }
                    }
                }
            }
            RegCloseKey(sub);
            sub = NULL;
        }
        /* Pass 2: delete the matches (restart the scan after every delete,
         * RegEnumKeyEx indices shift). */
        for (;;) {
            int changed = 0;
            for (i = 0;; i++) {
                wchar_t subname[192];
                DWORD sublen = (DWORD)(sizeof subname / sizeof subname[0]);
                char name[192];
                rc = RegEnumKeyExW(profiles, i, subname, &sublen, NULL, NULL,
                                   NULL, NULL);
                if (rc != ERROR_SUCCESS)
                    break;
                if (RegOpenKeyExW(profiles, subname, 0, KEY_READ | KEY_WOW64_64KEY, &sub) !=
                    ERROR_SUCCESS)
                    continue;
                if (wintun_reg_query_sz(sub, L"ProfileName", name,
                                        sizeof name) == 0 &&
                    ygg_wintun_profile_name_matches(ifname, name)) {
                    RegCloseKey(sub);
                    sub = NULL;
                    if (RegDeleteKeyW(profiles, subname) == ERROR_SUCCESS)
                        removed_profiles++;
                    changed = 1;
                    break;
                }
                RegCloseKey(sub);
                sub = NULL;
            }
            if (!changed)
                break;
        }
        RegCloseKey(profiles);
    }

    /* The unmanaged NLA signatures reference the deleted profiles and would
     * pile up as well; remove the ones carrying our names. */
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, WINTUN_REG_SIGS, 0,
                       KEY_READ | KEY_WRITE | DELETE | KEY_WOW64_64KEY, &sigs);
    if (rc == ERROR_SUCCESS) {
        for (;;) {
            int changed = 0;
            for (i = 0;; i++) {
                wchar_t subname[192];
                DWORD sublen = (DWORD)(sizeof subname / sizeof subname[0]);
                char desc[192];
                char first[192];
                int match = 0;
                rc = RegEnumKeyExW(sigs, i, subname, &sublen, NULL, NULL, NULL,
                                   NULL);
                if (rc != ERROR_SUCCESS)
                    break;
                if (RegOpenKeyExW(sigs, subname, 0, KEY_READ | KEY_WOW64_64KEY, &sub) !=
                    ERROR_SUCCESS)
                    continue;
                if (wintun_reg_query_sz(sub, L"Description", desc,
                                        sizeof desc) == 0 &&
                    ygg_wintun_profile_name_matches(ifname, desc))
                    match = 1;
                if (!match &&
                    wintun_reg_query_sz(sub, L"FirstNetwork", first,
                                        sizeof first) == 0 &&
                    ygg_wintun_profile_name_matches(ifname, first))
                    match = 1;
                RegCloseKey(sub);
                sub = NULL;
                if (match) {
                    if (RegDeleteKeyW(sigs, subname) == ERROR_SUCCESS)
                        removed_sigs++;
                    changed = 1;
                    break;
                }
            }
            if (!changed)
                break;
        }
        RegCloseKey(sigs);
    }

    /* Remember the chosen category for the next run (survives when all
     * profiles are Public defaults) and fall back to it, then to private. */
    if (saved_cat != 0) {
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, WINTUN_REG_OURKEY, 0, NULL, 0,
                            KEY_WRITE | KEY_WOW64_64KEY, NULL, &our, NULL) == ERROR_SUCCESS) {
            RegSetValueExW(our, L"ProfileCategory", 0, REG_DWORD,
                           (const BYTE *)&saved_cat, sizeof saved_cat);
            RegCloseKey(our);
        }
    } else if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, WINTUN_REG_OURKEY, 0,
                             KEY_READ | KEY_WOW64_64KEY, &our) == ERROR_SUCCESS) {
        DWORD v = 0;
        if (wintun_reg_query_dword(our, L"ProfileCategory", &v) == 0 && v != 0)
            saved_cat = v;
        RegCloseKey(our);
    }
    if (saved_cat == 0)
        saved_cat = 1; /* private, as configured on this machine */

    if (removed_profiles != 0 || removed_sigs != 0) {
        fprintf(stderr,
                "wintun: network profile cleanup for \"%s\": removed %lu "
                "stale profile(s) and %lu signature(s)\n",
                ifname, (unsigned long)removed_profiles,
                (unsigned long)removed_sigs);
        (void)fflush(stderr);
    }
    return saved_cat;
}

/* NLA creates the fresh network profile a few seconds after the adapter
 * comes up; its name is plain "Yggdrasil" again because the stale profiles
 * were removed first. Poll for it and pin the category, so Windows does
 * not ask the user to choose a network location on every start. */
static void wintun_fixup_network_profile(const char *ifname, DWORD category)
{
    HKEY profiles = NULL;
    HKEY sub = NULL;
    int attempt;
    DWORD i;
    LONG rc;

    /* The 32-bit build (kept for Windows XP compatibility) must open the
     * 64-bit registry view explicitly on x64 Windows — without
     * KEY_WOW64_64KEY WOW64 would redirect it to an empty Wow6432Node copy
     * and the real NetworkList profiles would stay invisible. */
    for (attempt = 0; attempt < 15; attempt++) {
        Sleep(1000);
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, WINTUN_REG_PROFILES, 0,
                          KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &profiles) != ERROR_SUCCESS)
            return;
        for (i = 0;; i++) {
            wchar_t subname[192];
            DWORD sublen = (DWORD)(sizeof subname / sizeof subname[0]);
            char name[192];
            rc = RegEnumKeyExW(profiles, i, subname, &sublen, NULL, NULL, NULL,
                               NULL);
            if (rc != ERROR_SUCCESS)
                break;
            if (RegOpenKeyExW(profiles, subname, 0,
                              KEY_READ | KEY_WRITE | KEY_WOW64_64KEY,
                              &sub) != ERROR_SUCCESS)
                continue;
            if (wintun_reg_query_sz(sub, L"ProfileName", name, sizeof name) ==
                    0 &&
                strcmp(name, ifname) == 0) {
                DWORD cat = category;
                RegSetValueExW(sub, L"Category", 0, REG_DWORD,
                               (const BYTE *)&cat, sizeof cat);
                RegCloseKey(sub);
                RegCloseKey(profiles);
                fprintf(stderr,
                        "wintun: network profile \"%s\" category set to "
                        "%s\n",
                        ifname, category == 1 ? "private" : "public");
                (void)fflush(stderr);
                return;
            }
            RegCloseKey(sub);
            sub = NULL;
        }
        RegCloseKey(profiles);
        profiles = NULL;
    }
    fprintf(stderr,
            "wintun: network profile \"%s\" not created yet, it will be fixed "
            "on the next start\n",
            ifname);
    (void)fflush(stderr);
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

/* ---- Windows 7 persistent adapter (NLA profile stability) ----
 *
 * Measured on DEV-PC (Win7 SP1 x64, 2026-12-25): no registry value makes
 * Win7 netsetup honour a chosen NetCfgInstanceId. NetSetupAnticipatedInstanceId
 * and SuggestedInstanceId are ignored (they are Win8/10 netsetupsvc
 * mechanisms); pre-writing NetCfgInstanceId does register the GUID, but the
 * device then fails to start (CM_PROB_FAILED_START, code 31) and neither the
 * wintun session nor IP assignment works; rewriting it after install
 * desynchronises the stack (the GUID stays unknown to ConvertInterfaceGuidToLuid).
 * The only stable identity on Win7 is therefore the adapter itself: create it
 * once, pin its OwningProcess property to the System process (PID 4) so
 * wintun's AdapterCleanupOrphanedDevicesWin7 never treats it as orphaned
 * while this boot lasts, and on later starts re-open it with
 * WintunOpenAdapter instead of creating a new one. Same NetCfgInstanceId =>
 * NLA reuses the single existing profile => no numbered "Yggdrasil N"
 * profiles and nothing to clean up. After a reboot the PID 4 creation time
 * changes, the pin goes stale and the profile hygiene below takes over for
 * that one start.
 *
 * The pin cannot be set with SetupDi property APIs from this 32-bit daemon:
 * under WOW64 on x64 Windows SetupDiGetClassDevsExW fails with
 * ERROR_INVALID_DATA, which is exactly why wintun itself spawns a native
 * rundll32 for instance creation. So the instance is located through the
 * registry (Enum -> class key -> connection name, all plain registry reads)
 * and the property is set by the tiny native helper wintunpin64.exe
 * (tools/windows/wintunpin64.c) spawned directly — a plain x64 executable
 * next to the daemon, mirroring wintun's own native-process workaround
 * without rundll32 (which silently refuses mingw DLLs here). The 64-bit
 * daemon (WIN64=1) needs no helper: at native bitness SetupDi device
 * properties work, so it sets the pin directly in wintun_pin_adapter().
 * Without the helper (32-bit daemon) or on 32-bit Windows, pinning
 * silently degrades to the pre-persistence behaviour: fresh adapter + profile cleanup on every start. */

typedef void (WINAPI *PFN_RtlGetNtVersionNumbers)(LPDWORD, LPDWORD, LPDWORD);

static int wintun_is_windows7(void)
{
    static int cached = -1;
    HMODULE ntdll;
    PFN_RtlGetNtVersionNumbers fn;
    DWORD major = 0, minor = 0, build = 0;
    if (cached >= 0)
        return cached;
    cached = 0;
    ntdll = GetModuleHandleW(L"ntdll.dll");
    fn = ntdll ? (PFN_RtlGetNtVersionNumbers)GetProcAddress(
                     ntdll, "RtlGetNtVersionNumbers")
               : NULL;
    if (fn != NULL) {
        fn(&major, &minor, &build);
        cached = (major == 6 && minor == 1) ? 1 : 0;
    }
    return cached;
}

/* Read a REG_SZ value into a wide buffer. Returns 1 on success. */
static int wintun_reg_query_wsz(HKEY key, const wchar_t *name,
                                wchar_t *out, size_t cap)
{
    DWORD type = 0, size = (DWORD)(cap * sizeof *out);
    if (RegQueryValueExW(key, name, NULL, &type, (BYTE *)out, &size) !=
        ERROR_SUCCESS)
        return 0;
    if (type != REG_SZ || size < sizeof(WCHAR))
        return 0;
    out[cap - 1] = L'\0';
    return 1;
}

/* Find the wintun adapter instance ("ROOT\Wintun\0000") whose connection
 * name equals wide_name, purely through registry reads:
 * Enum\ROOT\Wintun\<n>\Driver -> Control\Class\<driver>\NetCfgInstanceId ->
 * Control\Network\{4D36E972-...}\<NetCfgInstanceId>\Connection\Name.
 * Returns 1 and fills instance on success. */
static int wintun_find_adapter_instance(const wchar_t *wide_name,
                                        wchar_t *instance, size_t cap)
{
    static const wchar_t *enum_root =
        L"SYSTEM\\CurrentControlSet\\Enum\\ROOT\\Wintun";
    HKEY root = NULL;
    DWORD index;
    int found = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, enum_root, 0,
                      KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS)
        return 0;
    for (index = 0; !found; index++) {
        wchar_t sub[128];
        DWORD sublen = (DWORD)(sizeof sub / sizeof sub[0]);
        HKEY dev = NULL, cls = NULL, conn = NULL;
        wchar_t driver[256], cfgid[64], connname[128], path[800];
        if (RegEnumKeyExW(root, index, sub, &sublen, NULL, NULL, NULL,
                          NULL) != ERROR_SUCCESS)
            break;
        if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &dev) !=
            ERROR_SUCCESS)
            continue;
        if (wintun_reg_query_wsz(dev, L"Driver", driver,
                                 sizeof driver / sizeof driver[0])) {
            _snwprintf_s(path, sizeof path / sizeof path[0], _TRUNCATE,
                         L"SYSTEM\\CurrentControlSet\\Control\\Class\\%s",
                         driver);
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                              KEY_READ | KEY_WOW64_64KEY, &cls) ==
                    ERROR_SUCCESS &&
                wintun_reg_query_wsz(cls, L"NetCfgInstanceId", cfgid,
                                     sizeof cfgid / sizeof cfgid[0])) {
                _snwprintf_s(path, sizeof path / sizeof path[0], _TRUNCATE,
                             L"SYSTEM\\CurrentControlSet\\Control\\Network\\"
                             L"{4D36E972-E325-11CE-BFC1-08002BE10318}\\%s\\"
                             L"Connection",
                             cfgid);
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                                  KEY_READ | KEY_WOW64_64KEY, &conn) ==
                        ERROR_SUCCESS &&
                    wintun_reg_query_wsz(conn, L"Name", connname,
                                         sizeof connname /
                                             sizeof connname[0]) &&
                    _wcsicmp(connname, wide_name) == 0) {
                    _snwprintf_s(instance, cap, _TRUNCATE,
                                 L"ROOT\\Wintun\\%s", sub);
                    found = 1;
                }
                if (conn != NULL)
                    RegCloseKey(conn);
            }
            if (cls != NULL)
                RegCloseKey(cls);
        }
        RegCloseKey(dev);
    }
    RegCloseKey(root);
    return found;
}

/* Pin the wintun adapter named wide_name (if present) to the System process
 * so wintun's orphan cleanup keeps it across our restarts (see above).
 * Best effort: returns 1 on success (directly on x64, via the helper
 * on the 32-bit daemon). */
static int wintun_pin_adapter(const wchar_t *wide_name)
{
    struct {
        DWORD pid;
        FILETIME ft;
    } pin;
    HANDLE proc;
    FILETIME unused;
    wchar_t instance[256];
#ifndef _WIN64
    char exedir[MAX_PATH], helper[MAX_PATH], result[MAX_PATH];
    char inst_a[MAX_PATH], cmdline[MAX_PATH * 2];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    FILE *f;
    char buf[64];
    size_t got;
    int spawned;
#endif

    memset(&pin, 0, sizeof pin);
    proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 4);
    if (proc != NULL &&
        GetProcessTimes(proc, &pin.ft, &unused, &unused, &unused)) {
        pin.pid = 4; /* System: alive for the whole boot */
    } else {
        pin.pid = GetCurrentProcessId(); /* fallback: own process */
        GetProcessTimes(GetCurrentProcess(), &pin.ft, &unused, &unused,
                        &unused);
    }
    if (proc != NULL)
        CloseHandle(proc);
    if (!wintun_find_adapter_instance(wide_name, instance,
                                     sizeof instance / sizeof instance[0])) {
        fprintf(stderr, "wintun: pin: adapter instance not found\n");
        return 0;
    }
#ifdef _WIN64
    {
        HDEVINFO devinfo =
            SetupDiCreateDeviceInfoListExW(NULL, NULL, NULL, NULL);
        SP_DEVINFO_DATA data;
        int ok = 0;
        if (devinfo == INVALID_HANDLE_VALUE) {
            fprintf(stderr,
                    "wintun: pin: SetupDiCreateDeviceInfoListExW failed "
                    "(error %lu)\n",
                    (unsigned long)GetLastError());
            return 0;
        }
        memset(&data, 0, sizeof data);
        data.cbSize = sizeof data;
        if (SetupDiOpenDeviceInfoW(devinfo, instance, NULL,
                                   DIOD_INHERIT_CLASSDRVS, &data) &&
            SetupDiSetDevicePropertyW(devinfo, &data,
                                      &DEVPKEY_Wintun_OwningProcess,
                                      DEVPROP_TYPE_BINARY,
                                      (const BYTE *)&pin, sizeof pin, 0)) {
            ok = 1;
        } else {
            fprintf(stderr,
                    "wintun: pin: SetupDiSetDevicePropertyW failed "
                    "(error %lu)\n",
                    (unsigned long)GetLastError());
        }
        SetupDiDestroyDeviceInfoList(devinfo);
        if (!ok)
            return 0;
        fprintf(stderr,
                "wintun: adapter pinned for persistent reuse (owner pid %lu)\n",
                (unsigned long)pin.pid);
        return 1;
    }
#else
    if (GetModuleFileNameA(NULL, exedir, MAX_PATH) == 0)
        return 0;
    {
        char *slash = strrchr(exedir, '\\');
        if (slash == NULL)
            return 0;
        slash[1] = '\0';
    }
    snprintf(helper, sizeof helper, "%swintunpin64.exe", exedir);
    snprintf(result, sizeof result, "%swintunpin64.result", exedir);
    DeleteFileA(result);
    WideCharToMultiByte(CP_ACP, 0, instance, -1, inst_a, sizeof inst_a,
                        NULL, NULL);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    snprintf(cmdline, sizeof cmdline, "\"%s\" %s %lu %lu %lu", helper,
             inst_a, (unsigned long)pin.pid,
             (unsigned long)pin.ft.dwLowDateTime,
             (unsigned long)pin.ft.dwHighDateTime);
    spawned = CreateProcessA(NULL, cmdline, NULL, NULL, FALSE, 0, NULL,
                             NULL, &si, &pi) != FALSE;
    if (!spawned) {
        fprintf(stderr, "wintun: pin: cannot spawn helper %s (error %lu)\n",
                helper, (unsigned long)GetLastError());
        return 0;
    }
    WaitForSingleObject(pi.hProcess, 10000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    memset(buf, 0, sizeof buf);
    f = fopen(result, "r");
    if (f != NULL) {
        got = fread(buf, 1, sizeof buf - 1, f);
        (void)got;
        fclose(f);
        DeleteFileA(result);
    }
    if (strcmp(buf, "OK") == 0) {
        fprintf(stderr,
                "wintun: adapter pinned for persistent reuse (owner pid %lu)\n",
                (unsigned long)pin.pid);
        return 1;
    }
    fprintf(stderr, "wintun: pin helper failed: %s\n",
            buf[0] != '\0' ? buf : "(no result, helper missing?)");
    return 0;
#endif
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
    DWORD profile_category;
    int win7 = 0;
    int fresh_profile = 0;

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

    /* Windows 7: reuse a persistent adapter when one is already there.
     * Same NetCfgInstanceId => NLA reuses the single existing profile, so
     * no profile cleanup is needed at all on this path. */
    win7 = wintun_is_windows7();
    t->persist = win7 ? 1 : 0;
    profile_category = 0;
    if (win7) {
        wintun_pin_adapter(wide_name);
        t->adapter = g_wintun.OpenAdapter(wide_name);
        if (t->adapter != NULL) {
            t->created = 0;
            fprintf(stderr,
                    "wintun: reusing persistent adapter \"%s\"\n", ifname);
        }
    }

    driver_version = g_wintun.GetRunningDriverVersion();
    if (driver_version != 0)
        fprintf(stderr, "wintun: driver version %lu.%lu\n",
                (unsigned long)(driver_version >> 16),
                (unsigned long)(driver_version & 0xffffu));

    if (t->adapter == NULL) {
        /* NLA profile hygiene: drop the numbered "Yggdrasil N" profiles left by
         * previous runs BEFORE the adapter is created, so NLA names the fresh
         * profile plain "Yggdrasil" again (see the block comment above). */
        fresh_profile = 1;
        profile_category = wintun_cleanup_network_profiles(ifname);

        /* Same requested GUID as yggdrasil-go 0.5.16 on Windows, so a node
         * started after the Go daemon reuses the very same adapter. */
        t->adapter = g_wintun.CreateAdapter(wide_name, wide_type, &guid);
        if (t->adapter != NULL) {
            t->created = 1;
            if (win7)
                wintun_pin_adapter(wide_name);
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
    }
    /* Go: "Waiting for TUN to come up" — one second after adapter
     * creation before the address is assigned. */
    Sleep(1000);
    t->session = g_wintun.StartSession(t->adapter, capacity);
    if (t->session == NULL && t->persist && !t->created) {
        /* The reused adapter vanished under us (its orphan cleanup won the
         * race against the pin): fall back to a fresh adapter. */
        fprintf(stderr,
                "wintun: persistent adapter unavailable, creating a fresh one\n");
        fresh_profile = 1;
        profile_category = wintun_cleanup_network_profiles(ifname);
        g_wintun.CloseAdapter(t->adapter);
        t->adapter = g_wintun.CreateAdapter(wide_name, wide_type, &guid);
        if (t->adapter != NULL) {
            t->created = 1;
            wintun_pin_adapter(wide_name);
            t->session = g_wintun.StartSession(t->adapter, capacity);
        }
    }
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
        if (!(t->persist && t->created))
            g_wintun.CloseAdapter(t->adapter); /* persistent: leave in place */
        free(t);
        return -1;
    }
    /* NLA creates the network profile for the new adapter asynchronously;
     * wait for it and restore the category, so Windows does not ask for a
     * network location again on every start. A reused persistent adapter
     * already has its profile with the right category — leave it alone. */
    if (fresh_profile)
        wintun_fixup_network_profile(ifname, profile_category);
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
        if ((!t->created || t->persist) && g_wintun.ipapi_ready) {
            /* Reused (or persistent) adapter: drop the address we assigned
             * (the plain created case removes the whole adapter, which
             * drops its addresses by itself). */
            MIB_UNICASTIPADDRESS_ROW row;
            memset(&row, 0, sizeof row);
            row.InterfaceLuid = t->luid;
            row.Address.Ipv6.sin6_family = AF_INET6;
            memcpy(&row.Address.Ipv6.sin6_addr, t->address, 16);
            row.OnLinkPrefixLength = (UINT8)t->prefix_len;
            (void)g_wintun.DeleteUnicastIpAddressEntry(&row);
        }
        if (t->persist && t->created) {
            /* Persistent adapter: intentionally leak the handle instead of
             * calling WintunCloseAdapter, which would remove the device
             * and strand its NLA profile. The OS reclaims the handle at
             * process exit; the device stays for the next start. */
            fprintf(stderr,
                    "wintun: leaving adapter \"%s\" in place for reuse\n",
                    t->os_name);
        } else {
            g_wintun.CloseAdapter(t->adapter); /* removes it when created */
        }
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
