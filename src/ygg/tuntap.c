/* yggdrasil-c: TAP-Windows (OpenVPN NDIS5) device backend.
 *
 * The OpenVPN TAP-Win32 driver exposes \\.\Global\{GUID}.tap as a character
 * device that exchanges raw Ethernet frames. This module finds the adapter
 * through the network adapter class registry key, connects the media, and
 * provides frame I/O plus the netsh address/route configuration that makes
 * the operating system own the node's yggdrasil address.
 *
 * On non-Windows platforms the device functions return "not supported"; the
 * pure Ethernet helpers work everywhere. */
#include "yggdrasil/tuntap.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>

#include "yggdrasil/addr.h"

/* Device control codes from the OpenVPN tap-windows.h (stable ABI). */
#define TAP_WIN_CTL(request) \
    CTL_CODE(FILE_DEVICE_UNKNOWN, (request), METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TAP_WIN_IOCTL_GET_MAC          TAP_WIN_CTL(1)
#define TAP_WIN_IOCTL_GET_VERSION      TAP_WIN_CTL(2)
#define TAP_WIN_IOCTL_GET_MTU          TAP_WIN_CTL(3)
#define TAP_WIN_IOCTL_SET_MEDIA_STATUS TAP_WIN_CTL(6)

/* Network adapter class key holding every NDIS miniport driver instance. */
#define ADAPTER_CLASS_KEY \
    "SYSTEM\\CurrentControlSet\\Control\\Class\\" \
    "{4D36E972-E325-11CE-BFC1-08002BE10318}"
#define CONNECTIONS_KEY \
    "SYSTEM\\CurrentControlSet\\Control\\Network\\" \
    "{4D36E972-E325-11CE-BFC1-08002BE10318}"

#define TAP_FRAME_CAPACITY 2048u

struct ygg_tuntap {
    HANDLE handle;
    HANDLE read_event;
    OVERLAPPED read_overlapped;
    int read_pending;
    uint8_t read_buffer[TAP_FRAME_CAPACITY];
    size_t read_length;
    CRITICAL_SECTION write_lock;
    int lock_ready;
    int closed;
    uint8_t mac[6];
    uint16_t mtu;
    char os_name[128];
};

static void tap_set_error(char *errbuf, size_t errcap, const char *message)
{
    if (errbuf != NULL && errcap > 0)
        snprintf(errbuf, errcap, "%s", message);
}

/* Find the first TAP-Windows adapter instance: copies its NetCfgInstanceId
 * GUID and its connection name. Returns 0 on success. */
static int tap_find_adapter(char *guid, size_t guidcap, char *name,
                            size_t namecap)
{
    HKEY klass;
    LONG rc;
    DWORD index;

    rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, ADAPTER_CLASS_KEY, 0,
                       KEY_READ, &klass);
    if (rc != ERROR_SUCCESS)
        return -1;
    for (index = 0;; index++) {
        char subkey[16];
        char component[64];
        char instance[64];
        DWORD component_size;
        DWORD instance_size;
        DWORD type;
        HKEY entry;

        snprintf(subkey, sizeof subkey, "%04lu", (unsigned long)index);
        rc = RegOpenKeyExA(klass, subkey, 0, KEY_READ, &entry);
        if (rc != ERROR_SUCCESS)
            break; /* end of enumeration */
        component_size = sizeof component;
        type = 0;
        rc = RegQueryValueExA(entry, "ComponentId", NULL, &type,
                              (LPBYTE)component, &component_size);
        if (rc != ERROR_SUCCESS || type != REG_SZ ||
            _strnicmp(component, "tap", 3) != 0) {
            RegCloseKey(entry);
            continue;
        }
        instance_size = sizeof instance;
        rc = RegQueryValueExA(entry, "NetCfgInstanceId", NULL, &type,
                              (LPBYTE)instance, &instance_size);
        RegCloseKey(entry);
        if (rc != ERROR_SUCCESS || type != REG_SZ || instance[0] != '{')
            continue;
        snprintf(guid, guidcap, "%s", instance);
        snprintf(name, namecap, "%s", "TAP-Windows Adapter");
        {
            /* The human readable connection name lives under the network
             * connections key for this instance. */
            char path[256];
            HKEY connection;
            snprintf(path, sizeof path, "%s\\%s\\Connection", CONNECTIONS_KEY,
                     instance);
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ,
                              &connection) == ERROR_SUCCESS) {
                char value[128];
                DWORD value_size = sizeof value;
                if (RegQueryValueExA(connection, "Name", NULL, &type,
                                     (LPBYTE)value,
                                     &value_size) == ERROR_SUCCESS &&
                    type == REG_SZ && value[0] != '\0')
                    snprintf(name, namecap, "%s", value);
                RegCloseKey(connection);
            }
        }
        RegCloseKey(klass);
        return 0;
    }
    RegCloseKey(klass);
    return -1;
}

static void tap_rename_adapter(ygg_tuntap *t, const char *new_name)
{
    char command[320];
    int rc;
    if (new_name == NULL || new_name[0] == '\0' ||
        strcmp(t->os_name, new_name) == 0)
        return;
    /* Windows XP: "netsh interface set interface" renames connections. */
    snprintf(command, sizeof command,
             "netsh interface set interface name=\"%s\" newname=\"%s\" >nul 2>&1",
             t->os_name, new_name);
    rc = system(command);
    if (rc == 0)
        snprintf(t->os_name, sizeof t->os_name, "%s", new_name);
}

int ygg_tuntap_open(ygg_tuntap **out, const char *preferred_name, uint16_t mtu,
                    char *errbuf, size_t errcap)
{
    ygg_tuntap *t;
    char guid[64];
    char path[128];
    ULONG status = TRUE;
    DWORD bytes = 0;

    if (out == NULL) {
        tap_set_error(errbuf, errcap, "invalid arguments");
        return -1;
    }
    *out = NULL;
    t = (ygg_tuntap *)calloc(1, sizeof *t);
    if (t == NULL) {
        tap_set_error(errbuf, errcap, "out of memory");
        return -1;
    }
    t->handle = INVALID_HANDLE_VALUE;
    if (tap_find_adapter(guid, sizeof guid, t->os_name,
                         sizeof t->os_name) != 0) {
        tap_set_error(errbuf, errcap,
                      "no TAP-Windows adapter found (is the OpenVPN TAP "
                      "driver installed?)");
        free(t);
        return -1;
    }
    snprintf(path, sizeof path, "\\\\.\\Global\\%s.tap", guid);
    t->handle = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            OPEN_EXISTING,
                            FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED,
                            NULL);
    if (t->handle == INVALID_HANDLE_VALUE) {
        tap_set_error(errbuf, errcap,
                      "could not open the TAP device (adapter busy?)");
        free(t);
        return -1;
    }
    InitializeCriticalSection(&t->write_lock);
    t->lock_ready = 1;
    t->read_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (t->read_event == NULL) {
        tap_set_error(errbuf, errcap, "could not create the read event");
        ygg_tuntap_close(t);
        return -1;
    }
    if (!DeviceIoControl(t->handle, TAP_WIN_IOCTL_GET_MAC, NULL, 0, t->mac,
                         sizeof t->mac, &bytes, NULL)) {
        tap_set_error(errbuf, errcap, "TAP ioctl GET_MAC failed");
        ygg_tuntap_close(t);
        return -1;
    }
    {
        ULONG driver_mtu = 0;
        if (DeviceIoControl(t->handle, TAP_WIN_IOCTL_GET_MTU, NULL, 0,
                            &driver_mtu, sizeof driver_mtu, &bytes, NULL) &&
            driver_mtu >= 1280u && driver_mtu <= 65535u)
            t->mtu = (uint16_t)driver_mtu;
        else
            t->mtu = 1500u;
        if (mtu != 0 && mtu < t->mtu)
            t->mtu = mtu;
    }
    if (!DeviceIoControl(t->handle, TAP_WIN_IOCTL_SET_MEDIA_STATUS, &status,
                         sizeof status, &status, sizeof status, &bytes,
                         NULL)) {
        tap_set_error(errbuf, errcap, "TAP ioctl SET_MEDIA_STATUS failed");
        ygg_tuntap_close(t);
        return -1;
    }
    tap_rename_adapter(t, preferred_name);
    *out = t;
    return 0;
}

void ygg_tuntap_close(ygg_tuntap *t)
{
    ULONG status = FALSE;
    DWORD bytes = 0;
    if (t == NULL)
        return;
    if (t->lock_ready)
        EnterCriticalSection(&t->write_lock);
    t->closed = 1;
    if (t->handle != INVALID_HANDLE_VALUE) {
        (void)DeviceIoControl(t->handle, TAP_WIN_IOCTL_SET_MEDIA_STATUS,
                              &status, sizeof status, &status, sizeof status,
                              &bytes, NULL);
        CancelIo(t->handle);
        CloseHandle(t->handle);
        t->handle = INVALID_HANDLE_VALUE;
    }
    if (t->lock_ready) {
        LeaveCriticalSection(&t->write_lock);
        DeleteCriticalSection(&t->write_lock);
        t->lock_ready = 0;
    }
    if (t->read_event != NULL) {
        CloseHandle(t->read_event);
        t->read_event = NULL;
    }
    free(t);
}

int ygg_tuntap_read(ygg_tuntap *t, uint8_t *frame, size_t capacity,
                    size_t *length)
{
    DWORD transferred = 0;
    if (t == NULL || frame == NULL || length == NULL)
        return -1;
    if (t->closed)
        return -1;
    if (!t->read_pending) {
        memset(&t->read_overlapped, 0, sizeof t->read_overlapped);
        t->read_overlapped.hEvent = t->read_event;
        ResetEvent(t->read_event);
        if (!ReadFile(t->handle, t->read_buffer, sizeof t->read_buffer, NULL,
                      &t->read_overlapped) &&
            GetLastError() != ERROR_IO_PENDING)
            return -1;
        t->read_pending = 1;
    }
    if (WaitForSingleObject(t->read_event, 0) != WAIT_OBJECT_0)
        return 1; /* nothing pending */
    if (!GetOverlappedResult(t->handle, &t->read_overlapped, &transferred,
                             FALSE)) {
        DWORD error = GetLastError();
        t->read_pending = 0;
        if (error == ERROR_OPERATION_ABORTED || error == ERROR_INVALID_HANDLE)
            return -1;
        return 1; /* transient error, e.g. reset: try again later */
    }
    t->read_pending = 0;
    if (transferred == 0)
        return 1;
    t->read_length = transferred;
    if ((size_t)transferred > capacity)
        return 1; /* caller's buffer too small; drop the frame */
    memcpy(frame, t->read_buffer, transferred);
    *length = transferred;
    return 0;
}

int ygg_tuntap_write(ygg_tuntap *t, const uint8_t *frame, size_t length)
{
    OVERLAPPED ov;
    DWORD transferred = 0;
    int ok;
    if (t == NULL || frame == NULL || length == 0)
        return -1;
    if (!t->lock_ready)
        return -1;
    EnterCriticalSection(&t->write_lock);
    if (t->closed || t->handle == INVALID_HANDLE_VALUE) {
        LeaveCriticalSection(&t->write_lock);
        return -1;
    }
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (ov.hEvent == NULL) {
        LeaveCriticalSection(&t->write_lock);
        return -1;
    }
    ok = WriteFile(t->handle, frame, (DWORD)length, NULL, &ov) ||
         GetLastError() == ERROR_IO_PENDING;
    if (ok)
        ok = GetOverlappedResult(t->handle, &ov, &transferred, TRUE) &&
             transferred == (DWORD)length;
    CloseHandle(ov.hEvent);
    LeaveCriticalSection(&t->write_lock);
    return ok ? 0 : -1;
}

int ygg_tuntap_mac(const ygg_tuntap *t, uint8_t mac_out[6])
{
    if (t == NULL || mac_out == NULL)
        return -1;
    memcpy(mac_out, t->mac, 6);
    return 0;
}

uint16_t ygg_tuntap_mtu(const ygg_tuntap *t)
{
    return t == NULL ? 0 : t->mtu;
}

const char *ygg_tuntap_os_name(const ygg_tuntap *t)
{
    return t == NULL ? "" : t->os_name;
}

int ygg_tuntap_configure(ygg_tuntap *t, const uint8_t address[16],
                         const uint8_t subnet[8])
{
    char text[46];
    char command[320];
    uint8_t subnet_address[16];
    int rc;
    if (t == NULL || address == NULL)
        return -1;
    ygg_addr_format(address, text);
    /* Windows XP rejects a "/64" suffix in "add address"; the default prefix
     * for a manual global unicast address is /64. Delete first so that the
     * configuration is idempotent after crashes or manual leftovers. */
    snprintf(command, sizeof command,
             "netsh interface ipv6 delete address interface=\"%s\" address=%s "
             ">nul 2>&1",
             t->os_name, text);
    (void)system(command);
    snprintf(command, sizeof command,
             "netsh interface ipv6 add address interface=\"%s\" address=%s "
             ">nul 2>&1",
             t->os_name, text);
    rc = system(command);
    if (rc != 0)
        return -1;
    snprintf(command, sizeof command,
             "netsh interface ipv6 delete route prefix=200::/7 interface=\"%s\" "
             ">nul 2>&1",
             t->os_name);
    (void)system(command);
    snprintf(command, sizeof command,
             "netsh interface ipv6 add route prefix=200::/7 interface=\"%s\" "
             ">nul 2>&1",
             t->os_name);
    (void)system(command);
    if (subnet != NULL) {
        memset(subnet_address, 0, sizeof subnet_address);
        memcpy(subnet_address, subnet, 8);
        ygg_addr_format(subnet_address, text);
        snprintf(command, sizeof command,
                 "netsh interface ipv6 delete route prefix=%s/64 interface=\"%s\" "
                 ">nul 2>&1",
                 text, t->os_name);
        (void)system(command);
        snprintf(command, sizeof command,
                 "netsh interface ipv6 add route prefix=%s/64 interface=\"%s\" "
                 ">nul 2>&1",
                 text, t->os_name);
        (void)system(command);
    }
    return 0;
}

void ygg_tuntap_deconfigure(ygg_tuntap *t, const uint8_t address[16])
{
    char text[46];
    char command[320];
    if (t == NULL || address == NULL)
        return;
    ygg_addr_format(address, text);
    snprintf(command, sizeof command,
             "netsh interface ipv6 delete address interface=\"%s\" address=%s "
             ">nul 2>&1",
             t->os_name, text);
    (void)system(command);
    snprintf(command, sizeof command,
             "netsh interface ipv6 delete route prefix=200::/7 "
             "interface=\"%s\" >nul 2>&1",
             t->os_name);
    (void)system(command);
}

#else /* !_WIN32 */

struct ygg_tuntap {
    int unused;
};

int ygg_tuntap_open(ygg_tuntap **out, const char *preferred_name, uint16_t mtu,
                    char *errbuf, size_t errcap)
{
    (void)out;
    (void)preferred_name;
    (void)mtu;
    if (errbuf != NULL && errcap > 0)
        snprintf(errbuf, errcap, "TAP-Windows is only available on Windows");
    return -1;
}

void ygg_tuntap_close(ygg_tuntap *t) { (void)t; }
int ygg_tuntap_read(ygg_tuntap *t, uint8_t *frame, size_t capacity,
                    size_t *length)
{
    (void)t; (void)frame; (void)capacity; (void)length;
    return -1;
}
int ygg_tuntap_write(ygg_tuntap *t, const uint8_t *frame, size_t length)
{
    (void)t; (void)frame; (void)length;
    return -1;
}
int ygg_tuntap_mac(const ygg_tuntap *t, uint8_t mac_out[6])
{
    (void)t; (void)mac_out;
    return -1;
}
uint16_t ygg_tuntap_mtu(const ygg_tuntap *t) { (void)t; return 0; }
const char *ygg_tuntap_os_name(const ygg_tuntap *t) { (void)t; return ""; }
int ygg_tuntap_configure(ygg_tuntap *t, const uint8_t address[16],
                         const uint8_t subnet[8])
{
    (void)t; (void)address; (void)subnet;
    return -1;
}
void ygg_tuntap_deconfigure(ygg_tuntap *t, const uint8_t address[16])
{
    (void)t; (void)address;
}

#endif /* _WIN32 */

/* ---- pure Ethernet helpers (all platforms) ---- */

int ygg_tuntap_wrap_ethernet(uint8_t *out, size_t capacity,
                             const uint8_t dst_mac[6],
                             const uint8_t src_mac[6],
                             const uint8_t *payload, size_t payload_length,
                             size_t *written)
{
    if (out == NULL || dst_mac == NULL || src_mac == NULL || payload == NULL ||
        written == NULL || payload_length == 0 || payload_length > 65535u)
        return -1;
    if (capacity < 14u + payload_length)
        return -1;
    memcpy(out, dst_mac, 6);
    memcpy(out + 6, src_mac, 6);
    out[12] = 0x86u; /* EtherType IPv6 */
    out[13] = 0xDDu;
    memcpy(out + 14, payload, payload_length);
    *written = 14u + payload_length;
    return 0;
}

int ygg_tuntap_unwrap_ethernet(const uint8_t *frame, size_t frame_length,
                               uint16_t *ethertype, size_t *payload_offset)
{
    if (frame == NULL || ethertype == NULL || payload_offset == NULL ||
        frame_length < 14u)
        return -1;
    *ethertype = (uint16_t)(((uint16_t)frame[12] << 8) | frame[13]);
    *payload_offset = 14u;
    return 0;
}
