/* yggdrasil-c: TAP-Windows (OpenVPN NDIS5) device backend.
 *
 * The OpenVPN TAP-Win32 driver exposes \\.\Global\{GUID}.tap as a character
 * device that exchanges raw Ethernet frames. This module finds the adapter
 * through the network adapter class registry key, connects the media, and
 * provides frame I/O plus the netsh address/route configuration that makes
 * the operating system own the node's yggdrasil address.
 *
 * On Linux the backend is a TAP device from /dev/net/tun; on other
 * platforms the device functions return "not supported"; the
 * pure Ethernet helpers work everywhere. */
#include "yggdrasil/tuntap.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <setupapi.h>

#ifndef INSTALLFLAG_FORCE /* newdev.h constant, not in every mingw header */
#define INSTALLFLAG_FORCE 0x00000001
#endif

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

#define TAP_FRAME_CAPACITY (65535u + 14u) /* max IPv6 packet + Ethernet header (panel-set TAP MTU above 1500 must not truncate) */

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
    int owned;      /* 1 = remove the adapter from the system on close */
    uint8_t mac[6];
    uint16_t mtu;
    char guid[40];  /* NetCfgInstanceId "{...}" of the adapter */
    char os_name[128];
};

static void tap_set_error(char *errbuf, size_t errcap, const char *message)
{
    if (errbuf != NULL && errcap > 0)
        snprintf(errbuf, errcap, "%s", message);
}

/* Find a TAP-Windows adapter instance. When want_name is non-NULL the
 * adapter's connection name must match it exactly (case-insensitive);
 * otherwise the first adapter found is returned. Copies the adapter's
 * NetCfgInstanceId GUID, its connection name and (optionally) the driver
 * ComponentId. Returns 0 on success. */
static int tap_find_adapter_named(const char *want_name, char *guid,
                                  size_t guidcap, char *name, size_t namecap,
                                  char *component_out, size_t component_cap)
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
        char conn_name[128];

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
        snprintf(conn_name, sizeof conn_name, "%s", "TAP-Windows Adapter");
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
                    snprintf(conn_name, sizeof conn_name, "%s", value);
                RegCloseKey(connection);
            }
        }
        if (want_name != NULL && _stricmp(conn_name, want_name) != 0)
            continue;
        snprintf(guid, guidcap, "%s", instance);
        snprintf(name, namecap, "%s", conn_name);
        if (component_out != NULL && component_cap > 0)
            snprintf(component_out, component_cap, "%s", component);
        RegCloseKey(klass);
        return 0;
    }
    RegCloseKey(klass);
    return -1;
}

/* Find the first TAP-Windows adapter instance: copies its NetCfgInstanceId
 * GUID and its connection name. Returns 0 on success. */
static int tap_find_adapter(char *guid, size_t guidcap, char *name,
                            size_t namecap)
{
    return tap_find_adapter_named(NULL, guid, guidcap, name, namecap,
                                  NULL, 0);
}

/* Find a TAP-Windows adapter instance by its NetCfgInstanceId GUID and copy
 * its connection name. Returns 0 on success. */
static int tap_find_adapter_by_guid(const char *guid, char *name, size_t cap)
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
            break;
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
        if (rc != ERROR_SUCCESS || type != REG_SZ ||
            _stricmp(instance, guid) != 0)
            continue;
        snprintf(name, cap, "%s", "TAP-Windows Adapter");
        {
            char path[256];
            HKEY connection;
            int have_name = 0;
            snprintf(path, sizeof path, "%s\\%s\\Connection", CONNECTIONS_KEY,
                     instance);
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ,
                              &connection) == ERROR_SUCCESS) {
                char value[128];
                DWORD value_size = sizeof value;
                if (RegQueryValueExA(connection, "Name", NULL, &type,
                                     (LPBYTE)value,
                                     &value_size) == ERROR_SUCCESS &&
                    type == REG_SZ && value[0] != '\0') {
                    snprintf(name, cap, "%s", value);
                    have_name = 1;
                }
                RegCloseKey(connection);
            }
            RegCloseKey(klass);
            return have_name ? 0 : -1;
        }
    }
    RegCloseKey(klass);
    return -1;
}

/* A freshly created adapter gets its connection name (the "Local Area
 * Connection N" text) only after the network stack has bound the driver.
 * Wait up to attempts seconds for the name to appear. Returns 0 on
 * success with the name copied. */
static int tap_wait_connection_name(const char *guid, char *name, size_t cap,
                                    int attempts)
{
    for (;;) {
        if (tap_find_adapter_by_guid(guid, name, cap) == 0)
            return 0;
        if (--attempts <= 0)
            return -1;
        Sleep(1000);
    }
}

/* ---- TAP-Windows adapter device lifecycle (SetupAPI) ----
 * Create/remove sequences follow the OpenVPN tapctl implementation
 * (src/tapctl/tap.c in the openvpn tree): the device node is registered
 * with the PnP manager (DIF_REGISTERDEVICE) and the driver that is already
 * installed on the system is attached to it (DiInstallDevice /
 * UpdateDriverForPlugAndPlayDevices); removal is DIF_REMOVE on the exact
 * device instance. No driver files are shipped by this project. */

/* Network adapter device class {4D36E972-E325-11CE-BFC1-08002BE10318}. */
static const GUID TAP_GUID_DEVCLASS_NET = {
    0x4D36E972, 0xE325, 0x11CE,
    {0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18}
};

/* Parse "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" (NetCfgInstanceId) into a
 * GUID. Returns 0 on success. */
static int tap_parse_guid(const char *text, GUID *out)
{
    unsigned long d0;
    unsigned int d1, d2, d3[8];
    int i;
    if (text == NULL || out == NULL)
        return -1;
    if (text[0] == '{')
        text++;
    if (sscanf(text, "%8lx-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
               &d0, &d1, &d2, &d3[0], &d3[1], &d3[2], &d3[3], &d3[4],
               &d3[5], &d3[6], &d3[7]) != 11)
        return -1;
    out->Data1 = (unsigned long)d0;
    out->Data2 = (unsigned short)d1;
    out->Data3 = (unsigned short)d2;
    for (i = 0; i < 8; i++)
        out->Data4[i] = (unsigned char)d3[i];
    return 0;
}

/* Read the NetCfgInstanceId of a device info element (tapctl
 * get_net_adapter_guid, ANSI). Retries once per second up to attempts
 * times while the registry key is still being populated. Returns 0 on
 * success. */
static int tap_devnode_netcfgid(HDEVINFO set, SP_DEVINFO_DATA *dev,
                                int attempts, char *guid, size_t guidcap)
{
    HKEY key;
    DWORD type;
    DWORD size;
    LONG rc;
    if (attempts < 1)
        return -1;
    key = SetupDiOpenDevRegKey(set, dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV,
                               KEY_READ);
    if (key == NULL || key == INVALID_HANDLE_VALUE)
        return -1;
    for (;;) {
        char value[64];
        size = sizeof value;
        type = 0;
        rc = RegQueryValueExA(key, "NetCfgInstanceId", NULL, &type,
                              (LPBYTE)value, &size);
        if (rc == ERROR_SUCCESS && type == REG_SZ && value[0] == '{') {
            snprintf(guid, guidcap, "%s", value);
            RegCloseKey(key);
            return 0;
        }
        if (rc != ERROR_FILE_NOT_FOUND || --attempts <= 0)
            break;
        Sleep(1000); /* registry still being populated; tapctl parity */
    }
    RegCloseKey(key);
    return -1;
}

/* Remove a device info element from the system (tapctl delete_device:
 * DIF_REMOVE with global scope). Returns 0 on success. */
static int tap_remove_devnode(HDEVINFO set, SP_DEVINFO_DATA *dev)
{
    SP_REMOVEDEVICE_PARAMS params;
    memset(&params, 0, sizeof params);
    params.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
    params.ClassInstallHeader.InstallFunction = DIF_REMOVE;
    params.Scope = DI_REMOVEDEVICE_GLOBAL;
    params.HwProfile = 0;
    if (!SetupDiSetClassInstallParamsA(set, dev,
                                       &params.ClassInstallHeader,
                                       sizeof params))
        return -1;
    if (!SetupDiCallClassInstaller(DIF_REMOVE, set, dev))
        return -1;
    return 0;
}

/* Case-insensitive substring search (no shlwapi dependency). */
static int tap_contains_nocase(const char *haystack, size_t length,
                               const char *needle)
{
    size_t needle_length = strlen(needle);
    size_t i;
    if (needle_length == 0 || length < needle_length)
        return 0;
    for (i = 0; i + needle_length <= length; i++) {
        size_t j = 0;
        while (j < needle_length &&
               tolower((unsigned char)haystack[i + j]) ==
                   tolower((unsigned char)needle[j]))
            j++;
        if (j == needle_length)
            return 1;
    }
    return 0;
}

/* Find the INF of an already installed driver in the Windows INF directory
 * whose content mentions the given hardware ID (e.g. tap0901). Windows XP
 * needs an explicit INF path for UpdateDriverForPlugAndPlayDevices (the
 * classic "tapinstall install OemWin2k.inf TAP0901" sequence). Returns 0
 * and the full path on success. */
static int tap_find_driver_inf(const char *hwid, char *path, size_t pathcap)
{
    char inf_dir[MAX_PATH];
    char pattern[MAX_PATH];
    WIN32_FIND_DATAA find_data;
    HANDLE find;
    UINT length;

    length = GetWindowsDirectoryA(inf_dir, sizeof inf_dir);
    if (length == 0 || length >= sizeof inf_dir - 8)
        return -1;
    snprintf(pattern, sizeof pattern, "%s\\INF\\*.inf", inf_dir);
    find = FindFirstFileA(pattern, &find_data);
    if (find == INVALID_HANDLE_VALUE)
        return -1;
    do {
        char full[MAX_PATH];
        FILE *file;
        char *buffer;
        long size;
        snprintf(full, sizeof full, "%s\\INF\\%s", inf_dir,
                 find_data.cFileName);
        file = fopen(full, "rb");
        if (file == NULL)
            continue;
        if (fseek(file, 0, SEEK_END) != 0 || (size = ftell(file)) <= 0 ||
            size > 4L * 1024 * 1024 || fseek(file, 0, SEEK_SET) != 0) {
            fclose(file);
            continue;
        }
        buffer = (char *)malloc((size_t)size);
        if (buffer == NULL) {
            fclose(file);
            continue;
        }
        if (fread(buffer, 1, (size_t)size, file) == (size_t)size &&
            tap_contains_nocase(buffer, (size_t)size, hwid)) {
            snprintf(path, pathcap, "%s", full);
            free(buffer);
            fclose(file);
            FindClose(find);
            return 0;
        }
        free(buffer);
        fclose(file);
    } while (FindNextFileA(find, &find_data));
    FindClose(find);
    return -1;
}

/* Remove half-created TAP-Windows device nodes (hardware ID tap*, no driver
 * key) left behind by an interrupted adapter creation. Installed adapters
 * always have a driver key and are never touched. */
static void tap_cleanup_orphan_devnodes(void)
{
    HDEVINFO set;
    DWORD index;
    int removed = 0;

    set = SetupDiGetClassDevsA(&TAP_GUID_DEVCLASS_NET, NULL, NULL, 0);
    if (set == INVALID_HANDLE_VALUE)
        return;
    for (index = 0;; index++) {
        if (removed >= 16)
            break; /* hard bound: never spin here */
        SP_DEVINFO_DATA dev;
        char hwid[256];
        DWORD type = 0;
        DWORD size = sizeof hwid;
        int is_tap = 0;
        const char *p;
        HKEY key;

        memset(&dev, 0, sizeof dev);
        dev.cbSize = sizeof dev;
        if (!SetupDiEnumDeviceInfo(set, index, &dev))
            break;
        if (!SetupDiGetDeviceRegistryPropertyA(set, &dev, SPDRP_HARDWAREID,
                                              &type, (LPBYTE)hwid,
                                              sizeof hwid, &size) ||
            (type != REG_SZ && type != REG_MULTI_SZ))
            continue;
        p = hwid;
        while (*p != '\0') {
            if (_strnicmp(p, "tap", 3) == 0 &&
                (_stricmp(p, "tap0901") == 0 ||
                 _stricmp(p, "root\\tap0901") == 0 ||
                 _stricmp(p, "tap0801") == 0))
                is_tap = 1;
            p += strlen(p) + 1;
        }
        if (!is_tap)
            continue;
        key = SetupDiOpenDevRegKey(set, &dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV,
                                   KEY_READ);
        if (key != NULL && key != INVALID_HANDLE_VALUE) {
            RegCloseKey(key); /* healthy installed adapter - keep */
            continue;
        }
                if (tap_remove_devnode(set, &dev) == 0) {
            removed++;
            index = (DWORD)-1; /* restart enumeration after removal */
        }
    }
    SetupDiDestroyDeviceInfoList(set);
}

/* Create a fresh TAP-Windows adapter device in the system and attach the
 * already installed driver to it (tapctl tap_create_adapter). On success
 * the adapter's NetCfgInstanceId GUID is stored in guid. On failure
 * nothing is left installed. Returns 0 on success. */
static int tap_create_adapter_device(char *guid, size_t guidcap,
                                     char *errbuf, size_t errcap)
{
    HDEVINFO set;
    SP_DEVINFO_DATA dev;
    char class_name[MAX_PATH];
    char hwid[64];
    const char *candidates[3];
    int candidate_count = 0;
    int i;
    BOOL reboot = FALSE;
    HMODULE newdev;
    DWORD last_error = ERROR_SUCCESS;
    char component[64];

    /* Prefer the hardware ID proven to work on this system (the existing
     * adapter's ComponentId), then the well-known TAP-Windows IDs. */
    hwid[0] = '\0';
    if (tap_find_adapter_named(NULL, component, 0, NULL, 0,
                               component, sizeof component) == 0 &&
        component[0] != '\0') {
        snprintf(hwid, sizeof hwid, "%s", component);
        candidates[candidate_count++] = hwid;
    }
    candidates[candidate_count++] = "tap0901";
    candidates[candidate_count++] = "root\\tap0901";

    set = SetupDiCreateDeviceInfoList(&TAP_GUID_DEVCLASS_NET, NULL);
    if (set == INVALID_HANDLE_VALUE) {
        tap_set_error(errbuf, errcap,
                      "SetupDiCreateDeviceInfoList failed");
        return -1;
    }
    if (!SetupDiClassNameFromGuidA(&TAP_GUID_DEVCLASS_NET, class_name,
                                   sizeof class_name, NULL)) {
        tap_set_error(errbuf, errcap, "SetupDiClassNameFromGuid failed");
        SetupDiDestroyDeviceInfoList(set);
        return -1;
    }
    /* Register the device node, then attach the installed driver. Each
     * hardware ID candidate is tried on a fresh device node; a node whose
     * driver install fails is removed again (careful cleanup). */
    for (i = 0; i < candidate_count; i++) {
        char hwid_multi[128];
        size_t hwid_len = strlen(candidates[i]);
        memset(&dev, 0, sizeof dev);
        dev.cbSize = sizeof dev;
        if (hwid_len + 2 > sizeof hwid_multi)
            continue;
        memset(hwid_multi, 0, sizeof hwid_multi);
        memcpy(hwid_multi, candidates[i], hwid_len); /* MULTI_SZ: two NULs */
        if (!SetupDiCreateDeviceInfoA(set, class_name, &TAP_GUID_DEVCLASS_NET,
                                      "TAP-Windows Adapter V9", NULL,
                                      DICD_GENERATE_ID, &dev))
            continue;
        (void)SetupDiSetSelectedDevice(set, &dev);
        if (!SetupDiSetDeviceRegistryPropertyA(set, &dev, SPDRP_HARDWAREID,
                                               (const BYTE *)hwid_multi,
                                               (DWORD)(hwid_len + 2))) {
            last_error = GetLastError();
            continue;
        }
        if (!SetupDiCallClassInstaller(DIF_REGISTERDEVICE, set, &dev)) {
            last_error = GetLastError();
            continue;
        }
        /* Driver install from the driver already present in the system.
         * Three strategies, in order:
         *  1. DiInstallDevice(NULL) - best driver in the store, the tapctl
         *     sequence (Windows Vista and later);
         *  2. UpdateDriverForPlugAndPlayDevices with the INF found in the
         *     Windows INF directory - the classic tapinstall sequence
         *     ("tapinstall install OemWin2k.inf TAP0901") that works on
         *     Windows XP, where DiInstallDevice does not exist and the INF
         *     path must be explicit;
         *  3. UpdateDriverForPlugAndPlayDevices with a NULL path.
         * All functions live in newdev.dll and are resolved at run time
         * (mingw does not import them). */
        newdev = LoadLibraryA("newdev.dll");
        if (newdev != NULL) {
            typedef BOOL(WINAPI * di_install_fn)(HWND, HDEVINFO,
                                                 SP_DEVINFO_DATA *, void *,
                                                 DWORD, BOOL *);
            typedef BOOL(WINAPI * update_driver_fn)(HWND, const char *,
                                                    const char *, DWORD,
                                                    BOOL *);
            di_install_fn install_fn = (di_install_fn)(void *)
                GetProcAddress(newdev, "DiInstallDevice");
            update_driver_fn update_fn = (update_driver_fn)(void *)
                GetProcAddress(newdev, "UpdateDriverForPlugAndPlayDevicesA");
            char inf_path[MAX_PATH];
            last_error = ERROR_GEN_FAILURE;
            reboot = FALSE;
            if (install_fn != NULL &&
                install_fn(NULL, set, &dev, NULL, 0, &reboot)) {
                last_error = ERROR_SUCCESS; /* attached from the store */
            } else if (update_fn != NULL &&
                       tap_find_driver_inf(candidates[i], inf_path,
                                           sizeof inf_path) == 0 &&
                       (reboot = FALSE, 1) &&
                       update_fn(NULL, candidates[i], inf_path,
                                 INSTALLFLAG_FORCE, &reboot)) {
                last_error = ERROR_SUCCESS; /* XP: attached from the INF */
            } else if (update_fn != NULL &&
                       (reboot = FALSE, 1) &&
                       update_fn(NULL, candidates[i], NULL,
                                 INSTALLFLAG_FORCE, &reboot)) {
                last_error = ERROR_SUCCESS; /* default driver path */
            } else {
                last_error = GetLastError();
            }
            FreeLibrary(newdev);
        } else {
            last_error = GetLastError();
        }
        if (last_error == ERROR_SUCCESS) {
            if (tap_devnode_netcfgid(set, &dev, 30, guid, guidcap) == 0) {
                SetupDiDestroyDeviceInfoList(set);
                return 0;
            }
            last_error = GetLastError();
        }
        /* careful cleanup: never leave a half-installed device node */
        (void)tap_remove_devnode(set, &dev);
    }
    SetupDiDestroyDeviceInfoList(set);
    if (errbuf != NULL && errcap > 0)
        snprintf(errbuf, errcap,
                 "could not create a TAP-Windows adapter (is the OpenVPN "
                 "TAP-Windows driver installed? error %lu)",
                 (unsigned long)last_error);
    return -1;
}

/* Remove the TAP-Windows adapter with the given NetCfgInstanceId GUID from
 * the system. Only the exact adapter is touched. Returns 0 on success. */
static int tap_delete_adapter_device(const char *guid_text,
                                     char *errbuf, size_t errcap)
{
    GUID target;
    HDEVINFO set;
    DWORD index;

    if (tap_parse_guid(guid_text, &target) != 0) {
        tap_set_error(errbuf, errcap, "bad adapter GUID");
        return -1;
    }
    set = SetupDiGetClassDevsA(&TAP_GUID_DEVCLASS_NET, NULL, NULL,
                               DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) {
        tap_set_error(errbuf, errcap, "SetupDiGetClassDevs failed");
        return -1;
    }
    for (index = 0;; index++) {
        SP_DEVINFO_DATA dev;
        char guid[64];
        GUID current;
        memset(&dev, 0, sizeof dev);
        dev.cbSize = sizeof dev;
        if (!SetupDiEnumDeviceInfo(set, index, &dev))
            break;
        if (tap_devnode_netcfgid(set, &dev, 1, guid, sizeof guid) != 0)
            continue;
        if (tap_parse_guid(guid, &current) != 0)
            continue;
        if (memcmp(&target, &current, sizeof(GUID)) != 0)
            continue;
        if (tap_remove_devnode(set, &dev) != 0) {
            tap_set_error(errbuf, errcap,
                          "could not remove the TAP-Windows adapter device");
            SetupDiDestroyDeviceInfoList(set);
            return -1;
        }
        SetupDiDestroyDeviceInfoList(set);
        return 0;
    }
    SetupDiDestroyDeviceInfoList(set);
    tap_set_error(errbuf, errcap, "TAP-Windows adapter not found");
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

/* Open the device handle of an already chosen adapter and configure it.
 * On success t->handle, mac, mtu and media status are live and the
 * connection has been renamed to preferred_name. On failure the device is
 * closed and freed; -1 is returned with errbuf set. */
static int tap_finish_open(ygg_tuntap *t, const char *guid,
                           const char *preferred_name, uint16_t mtu,
                           char *errbuf, size_t errcap)
{
    char path[128];
    ULONG status = TRUE;
    DWORD bytes = 0;

    snprintf(path, sizeof path, "\\\\.\\Global\\%s.tap", guid);
    /* A freshly created/bound device is not openable immediately:
     * PnP starts the driver asynchronously and the
     * \\.\Global\<guid>.tap interface appears only when the
     * driver is ready (on XP the first open reliably loses this
     * race). Retry for up to ~60s. */
    {
        int attempt;
        t->handle = INVALID_HANDLE_VALUE;
        for (attempt = 0; attempt < 60; attempt++) {
            t->handle = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_SYSTEM |
                                        FILE_FLAG_OVERLAPPED,
                                    NULL);
            if (t->handle != INVALID_HANDLE_VALUE)
                break;
            Sleep(1000);
        }
    }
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
    return 0;
}

int ygg_tuntap_open(ygg_tuntap **out, const char *preferred_name, uint16_t mtu,
                    char *errbuf, size_t errcap)
{
    ygg_tuntap *t;
    char guid[64];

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
    snprintf(t->guid, sizeof t->guid, "%s", guid);
    if (tap_finish_open(t, guid, preferred_name, mtu, errbuf, errcap) != 0)
        return -1;
    *out = t;
    return 0;
}

int ygg_tuntap_create(ygg_tuntap **out, const char *preferred_name,
                      uint16_t mtu, char *errbuf, size_t errcap)
{
    ygg_tuntap *t;
    char guid[64];
    char name[128];

    if (out == NULL || preferred_name == NULL || preferred_name[0] == '\0') {
        tap_set_error(errbuf, errcap, "invalid arguments");
        return -1;
    }
    *out = NULL;
    /* Careful lifecycle, matching yggdrasil-go 0.5.16 (wintun creates the
     * adapter at startup and removes it at shutdown): half-created device
     * nodes are cleaned up, a leftover adapter with our exact name from a
     * previous run is removed, then a fresh adapter is created and is
     * owned by this handle. */
    tap_cleanup_orphan_devnodes();
    if (tap_find_adapter_named(preferred_name, guid, sizeof guid, name,
                               sizeof name, NULL, 0) == 0) {
                if (tap_delete_adapter_device(guid, errbuf, errcap) != 0)
            return -1;
    }
    if (tap_create_adapter_device(guid, sizeof guid, errbuf, errcap) != 0)
        return -1;
    /* The connection name appears a few seconds after the driver binds;
     * renaming and address configuration need the real name. */
    if (tap_wait_connection_name(guid, name, sizeof name, 30) != 0) {
        snprintf(name, sizeof name, "%s", "TAP-Windows Adapter V9");
            }
    t = (ygg_tuntap *)calloc(1, sizeof *t);
    if (t == NULL) {
        tap_set_error(errbuf, errcap, "out of memory");
        return -1;
    }
    t->handle = INVALID_HANDLE_VALUE;
    t->owned = 1;
    snprintf(t->guid, sizeof t->guid, "%s", guid);
    snprintf(t->os_name, sizeof t->os_name, "%s", name);
        if (tap_finish_open(t, guid, preferred_name, mtu, errbuf, errcap) != 0)
        return -1;
    *out = t;
    return 0;
}

void ygg_tuntap_close(ygg_tuntap *t)
{
    ULONG status = FALSE;
    DWORD bytes = 0;
    int owned;
    char guid[40];
    char os_name[128];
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
    owned = t->owned;
    snprintf(guid, sizeof guid, "%s", t->guid);
    snprintf(os_name, sizeof os_name, "%s", t->os_name);
    free(t);
    /* The daemon owns the adapter it created: remove it from the system on
     * exit (yggdrasil-go 0.5.16 parity - WintunCloseAdapter does the same
     * for the wintun interface). */
    if (owned && guid[0] != '\0') {
        if (tap_delete_adapter_device(guid, NULL, 0) == 0) {
                    } else {
                    }
    }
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
                         const uint8_t subnet[8], char *errbuf,
                         size_t errcap)
{
    char text[46];
    (void)errbuf;
    (void)errcap;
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


#elif defined(__linux__) /* Linux TAP backend */

/* Linux backend: a TAP device from /dev/net/tun exchanging Ethernet frames,
 * mirroring the TAP-Windows semantics above (the node core pumps Ethernet
 * frames through this layer on every platform). TUNSETIFF creates the
 * device and closing the descriptor removes it again, so open and create
 * are the same operation here. Address configuration happens in
 * ygg_tuntap_configure via netlink (Go tun_linux.setupAddress parity:
 * AddrAdd addr/7, LinkSetMTU, LinkSetUp). */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <linux/if.h>
#include <linux/if_tun.h>

#ifndef TUNSETIFF
#define TUNSETIFF 0x400454ca
#endif
#ifndef IFF_TAP
#define IFF_TAP 0x0002
#endif
#ifndef IFF_NO_PI
#define IFF_NO_PI 0x1000
#endif

/* ---- netlink helpers (Linux address setup, Go setupAddress parity) ---- */
#include <sys/types.h>
#include <sys/time.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>

static int nl_send_request(int fd, const struct nlmsghdr *nlh, size_t len)
{
    struct sockaddr_nl sa;
    struct iovec iov;
    memset(&sa, 0, sizeof sa);
    sa.nl_family = AF_NETLINK;
    {
        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    iov.iov_base = (void *)nlh;
    iov.iov_len = len;
    return sendmsg(fd, &(struct msghdr){
                           .msg_name = &sa, .msg_namelen = sizeof sa,
                           .msg_iov = &iov, .msg_iovlen = 1},
                   0) < 0
               ? -1
               : 0;
}

static int nl_recv_ack(int fd, unsigned seq)
{
    char buf[8192];
    for (;;) {
        struct sockaddr_nl sa;
        struct iovec iov;
        struct msghdr msg;
        ssize_t n;
        memset(&sa, 0, sizeof sa);
        memset(&msg, 0, sizeof msg);
        iov.iov_base = buf;
        iov.iov_len = sizeof buf;
        msg.msg_name = &sa;
        msg.msg_namelen = sizeof sa;
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        n = recvmsg(fd, &msg, 0);
        if (n < 0)
            return -1;
        for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
             NLMSG_OK(nlh, (size_t)n); nlh = NLMSG_NEXT(nlh, n)) {
            if (nlh->nlmsg_seq != seq)
                continue;
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                struct nlerrmsg {
                    int error;
                    struct nlmsghdr msg;
                } *errmsg =
                    (struct nlerrmsg *)NLMSG_DATA(nlh);
                return errmsg->error == 0 ? 0 : -errmsg->error;
            }
            if (nlh->nlmsg_type == NLMSG_DONE)
                return 0;
        }
    }
}

static int nl_request(unsigned type, unsigned flags, const void *data,
                      size_t data_len, unsigned seq)
{
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    char buf[1024];
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    int rc;
    if (fd < 0)
        return -1;
    if (sizeof buf < NLMSG_SPACE(data_len)) {
        close(fd);
        return -1;
    }
    memset(buf, 0, sizeof buf);
    nlh->nlmsg_len = NLMSG_LENGTH(data_len);
    nlh->nlmsg_type = type;
    nlh->nlmsg_flags = flags;
    nlh->nlmsg_seq = seq;
    memcpy(NLMSG_DATA(nlh), data, data_len);
    rc = nl_send_request(fd, nlh, nlh->nlmsg_len);
    if (rc == 0)
        rc = nl_recv_ack(fd, seq);
    if (rc < 0)
        rc = errno != 0 ? errno : EIO;
    close(fd);
    return rc;
}

static int nl_addr_add(unsigned ifindex, const uint8_t address[16])
{
    struct ifaddrmsg ifa;
    char buf[512];
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    struct rtattr *attr;
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int rc;
    if (fd < 0)
        return -1;
    memset(buf, 0, sizeof buf);
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof ifa);
    nlh->nlmsg_type = RTM_NEWADDR;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL |
                       NLM_F_ACK;
    nlh->nlmsg_seq = 1;
    memset(&ifa, 0, sizeof ifa);
    ifa.ifa_family = AF_INET6;
    ifa.ifa_prefixlen = 7; /* Go: 8*len(GetPrefix())-1 = 8*1-1 */
    ifa.ifa_index = ifindex;
    memcpy(NLMSG_DATA(nlh), &ifa, sizeof ifa);
    /* Go addrHandle sends IFA_LOCAL and IFA_ADDRESS (same IPv6 address,
     * no peer) — mirror that. */
    attr = (struct rtattr *)IFA_RTA(NLMSG_DATA(nlh));
    attr->rta_type = IFA_LOCAL;
    attr->rta_len = RTA_LENGTH(16);
    memcpy(RTA_DATA(attr), address, 16);
    attr = (struct rtattr *)((uint8_t *)attr + RTA_ALIGN(attr->rta_len));
    attr->rta_type = IFA_ADDRESS;
    attr->rta_len = RTA_LENGTH(16);
    memcpy(RTA_DATA(attr), address, 16);
    nlh->nlmsg_len = (size_t)((uint8_t *)attr - (uint8_t *)buf) + attr->rta_len;
    rc = nl_send_request(fd, nlh, nlh->nlmsg_len);
    if (rc == 0)
        rc = nl_recv_ack(fd, nlh->nlmsg_seq);
    if (rc < 0)
        rc = errno != 0 ? errno : EIO;
    close(fd);
    return rc;
}

static int nl_link_set_mtu(unsigned ifindex, uint32_t mtu)
{
    struct ifinfomsg ifi;
    char buf[256];
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    struct rtattr *attr;
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int rc;
    if (fd < 0)
        return -1;
    memset(buf, 0, sizeof buf);
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof ifi);
    nlh->nlmsg_type = RTM_SETLINK; /* Go LinkSetMTU uses RTM_SETLINK */
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = 2;
    memset(&ifi, 0, sizeof ifi);
    ifi.ifi_family = AF_UNSPEC;
    ifi.ifi_index = ifindex;
    memcpy(NLMSG_DATA(nlh), &ifi, sizeof ifi);
    attr = (struct rtattr *)IFLA_RTA(NLMSG_DATA(nlh));
    attr->rta_type = IFLA_MTU;
    attr->rta_len = RTA_LENGTH(sizeof(uint32_t));
    memcpy(RTA_DATA(attr), &mtu, sizeof mtu);
    nlh->nlmsg_len = (size_t)((uint8_t *)attr - (uint8_t *)buf) + attr->rta_len;
    rc = nl_send_request(fd, nlh, nlh->nlmsg_len);
    if (rc == 0)
        rc = nl_recv_ack(fd, nlh->nlmsg_seq);
    if (rc < 0)
        rc = errno != 0 ? errno : EIO;
    close(fd);
    return rc;
}

static int nl_link_set_up(unsigned ifindex)
{
    struct ifinfomsg ifi;
    memset(&ifi, 0, sizeof ifi);
    ifi.ifi_family = AF_UNSPEC;
    ifi.ifi_index = ifindex;
    ifi.ifi_flags = IFF_UP;
    ifi.ifi_change = IFF_UP;
    return nl_request(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, &ifi,
                      sizeof ifi, 3);
}

struct ygg_tuntap {
    int fd;
    int closed;
    uint8_t mac[6];
    uint16_t mtu;
    char os_name[IFNAMSIZ];
};

static void tap_set_error(char *errbuf, size_t errcap, const char *message)
{
    if (errbuf != NULL && errcap > 0)
        snprintf(errbuf, errcap, "%s", message);
}

static int tap_linux_open(ygg_tuntap **out, const char *preferred_name,
                          uint16_t mtu, char *errbuf, size_t errcap)
{
    ygg_tuntap *t;
    struct ifreq ifr;
    int sock;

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
    t->fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (t->fd < 0) {
        if (errbuf != NULL && errcap > 0)
            snprintf(errbuf, errcap, "could not open /dev/net/tun: %s",
                     strerror(errno));
        free(t);
        return -1;
    }
    memset(&ifr, 0, sizeof ifr);
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    if (preferred_name != NULL && preferred_name[0] != '\0' &&
        strcmp(preferred_name, "auto") != 0) {
        strncpy(ifr.ifr_name, preferred_name, IFNAMSIZ - 1);
    }
    if (ioctl(t->fd, TUNSETIFF, &ifr) < 0) {
        if (errbuf != NULL && errcap > 0)
            snprintf(errbuf, errcap, "TUNSETIFF failed: %s", strerror(errno));
        close(t->fd);
        free(t);
        return -1;
    }
    snprintf(t->os_name, sizeof t->os_name, "%s", ifr.ifr_name);

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock >= 0) {
        struct ifreq mreq;

        if (mtu != 0) {
            memset(&mreq, 0, sizeof mreq);
            snprintf(mreq.ifr_name, IFNAMSIZ, "%s", t->os_name);
            mreq.ifr_mtu = (int)mtu;
            (void)ioctl(sock, SIOCSIFMTU, &mreq);
        }
        memset(&mreq, 0, sizeof mreq);
        snprintf(mreq.ifr_name, IFNAMSIZ, "%s", t->os_name);
        if (ioctl(sock, SIOCGIFMTU, &mreq) == 0 &&
            mreq.ifr_mtu >= 1280 && mreq.ifr_mtu <= 65535)
            t->mtu = (uint16_t)mreq.ifr_mtu;
        memset(&mreq, 0, sizeof mreq);
        snprintf(mreq.ifr_name, IFNAMSIZ, "%s", t->os_name);
        if (ioctl(sock, SIOCGIFHWADDR, &mreq) == 0)
            memcpy(t->mac, mreq.ifr_hwaddr.sa_data, 6);
        close(sock);
    }
    if (t->mtu == 0)
        t->mtu = 1500u;
    if (t->mac[0] == 0 && t->mac[1] == 0 && t->mac[2] == 0 &&
        t->mac[3] == 0 && t->mac[4] == 0 && t->mac[5] == 0) {
        /* Fallback locally administered MAC derived from the device name. */
        uint32_t h = 2166136261u;
        const unsigned char *p = (const unsigned char *)t->os_name;
        while (*p != '\0') {
            h = (h ^ (uint32_t)*p++) * 16777619u;
        }
        t->mac[0] = 0x02u;
        t->mac[1] = (uint8_t)(h >> 24);
        t->mac[2] = (uint8_t)(h >> 16);
        t->mac[3] = (uint8_t)(h >> 8);
        t->mac[4] = (uint8_t)h;
        t->mac[5] = (uint8_t)(h >> 20);
    }
    *out = t;
    return 0;
}

int ygg_tuntap_open(ygg_tuntap **out, const char *preferred_name, uint16_t mtu,
                    char *errbuf, size_t errcap)
{
    return tap_linux_open(out, preferred_name, mtu, errbuf, errcap);
}

int ygg_tuntap_create(ygg_tuntap **out, const char *preferred_name,
                      uint16_t mtu, char *errbuf, size_t errcap)
{
    /* TUNSETIFF both creates and opens the device; it disappears again when
     * the descriptor is closed, so there is no stale adapter to remove. */
    return tap_linux_open(out, preferred_name, mtu, errbuf, errcap);
}

void ygg_tuntap_close(ygg_tuntap *t)
{
    if (t == NULL)
        return;
    if (t->fd >= 0)
        close(t->fd);
    free(t);
}

int ygg_tuntap_read(ygg_tuntap *t, uint8_t *frame, size_t capacity,
                    size_t *length)
{
    ssize_t n;

    if (t == NULL || frame == NULL || length == NULL)
        return -1;
    if (t->closed || t->fd < 0)
        return -1;
    n = read(t->fd, frame, capacity);
    if (n > 0) {
        *length = (size_t)n;
        return 0;
    }
    if (n == 0)
        return 1;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
        return 1; /* nothing pending */
    return -1;
}

int ygg_tuntap_write(ygg_tuntap *t, const uint8_t *frame, size_t length)
{
    size_t off = 0;
    int waits = 0;

    if (t == NULL || frame == NULL || length == 0)
        return -1;
    if (t->closed || t->fd < 0)
        return -1;
    while (off < length) {
        ssize_t n = write(t->fd, frame + off, length - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
            waits < 10) {
            struct pollfd pfd;
            pfd.fd = t->fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            (void)poll(&pfd, 1, 100);
            waits++;
            continue;
        }
        return -1;
    }
    return 0;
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

static void nl_cfg_error(char *errbuf, size_t errcap, const char *stage,
                         int e)
{
    if (errbuf != NULL && errcap > 0) {
        size_t off;
        snprintf(errbuf, errcap, "%s: %s", stage,
                 e != 0 ? strerror(e) : "unknown error");
        /* Go syscall.Errno texts are lowercase ("operation not
         * permitted"); glibc strerror capitalises the first letter. */
        off = strlen(stage) + 2;
        if (off < errcap && errbuf[off] >= 'A' && errbuf[off] <= 'Z')
            errbuf[off] = (char)tolower((unsigned char)errbuf[off]);
    }
}

int ygg_tuntap_configure(ygg_tuntap *t, const uint8_t address[16],
                         const uint8_t subnet[8], char *errbuf,
                         size_t errcap)
{
    struct ifreq ifr;
    unsigned ifindex;
    int sock;
    int rc;

    (void)subnet;
    if (t == NULL || t->closed || t->fd < 0 || address == NULL)
        return -1;
    /* Go setupAddress parity (vishvananda/netlink): LinkByName, then
     * AddrAdd the node's addr/7, LinkSetMTU, LinkSetUp — in that order,
     * with each stage's error wrapped Go-style. The socket() below is
     * only the ifindex lookup (LinkByName equivalent). */
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        nl_cfg_error(errbuf, errcap, "failed to find link by name", errno);
        return -1;
    }
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", t->os_name);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        nl_cfg_error(errbuf, errcap, "failed to find link by name", errno);
        close(sock);
        return -1;
    }
    ifindex = (unsigned)ifr.ifr_ifindex;
    rc = nl_addr_add(ifindex, address);
    if (rc != 0) {
        nl_cfg_error(errbuf, errcap, "failed to add address to link", rc);
        close(sock);
        return -1;
    }
    rc = nl_link_set_mtu(ifindex, t->mtu);
    if (rc != 0) {
        nl_cfg_error(errbuf, errcap, "failed to set link MTU", rc);
        close(sock);
        return -1;
    }
    rc = nl_link_set_up(ifindex);
    if (rc != 0) {
        nl_cfg_error(errbuf, errcap, "failed to bring link up", rc);
        close(sock);
        return -1;
    }
    close(sock);
    return 0;
}

void ygg_tuntap_deconfigure(ygg_tuntap *t, const uint8_t address[16])
{
    (void)t;
    (void)address;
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

int ygg_tuntap_create(ygg_tuntap **out, const char *preferred_name,
                      uint16_t mtu, char *errbuf, size_t errcap)
{
    return ygg_tuntap_open(out, preferred_name, mtu, errbuf, errcap);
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
                         const uint8_t subnet[8], char *errbuf,
                         size_t errcap)
{
    (void)t; (void)address; (void)subnet; (void)errbuf; (void)errcap;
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
