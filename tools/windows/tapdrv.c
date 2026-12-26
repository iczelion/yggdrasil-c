/*
 * tapdrv — TAP-Windows v9 driver package helper for the yggdrasil-c
 * MSI installer (contrib/msi/build-msi.sh).
 *
 * The MSI design mirrors yggdrasil-go's contrib/msi/build-msi.sh, but
 * a single package must also work on Windows XP/Vista, where the
 * wintun driver cannot be installed (wintun requires Windows 7+).
 * On those systems the package instead ships the TAP-Windows v9
 * driver files (tap0901.inf/.sys/.cat from the official
 * tap-windows-9.9.2.zip, GPLv2, (C) OpenVPN Technologies; 9.9.2 is
 * the last release whose tap0901.sys is an NDIS 5.1 miniport that
 * loads on XP -- 9.21.2+ ships an NDIS 6.0 sys) and this
 * helper stages them into the driver store from a deferred,
 * SYSTEM-context custom action. The daemon itself (src/ygg/tuntap.c)
 * then creates/removes the TAP adapter device node at runtime, the
 * same tapctl-style lifecycle it already implements.
 *
 * Usage:
 *   tapdrv install <path-to-OemWin2k.inf>
 *       1. SetupCopyOEMInfA stages the driver package into
 *          %WINDIR%\INF (the .inf becomes oemN.inf; CopyFiles pulls
 *          in tap0901.sys/.cat). This is the "driver installed" step.
 *       2. If no tap0901 device exists yet, a root-enumerated device
 *          node is registered (DIF_REGISTERDEVICE) and the staged
 *          driver is bound to it with
 *          UpdateDriverForPlugAndPlayDevicesA (newdev.dll, loaded
 *          dynamically — DiInstallDevice is Vista+ only, and the XP
 *          sequence needs an explicit INF path anyway).
 *       Exit code 0 when the package is staged (device creation is
 *       best-effort: the daemon creates the adapter at service start
 *       if needed), 1 when staging fails.
 *   tapdrv remove
 *       Remove every tap0901 device node (DIF_REMOVE, global scope).
 *       Always exits 0. The staged driver package is intentionally
 *       left in the driver store (standard OEM INF behaviour).
 *
 * All diagnostics go to stdout (visible in the MSI verbose log for
 * deferred custom actions) and to tapdrv.log next to the exe.
 * Windows XP SP2+ compatible: no Vista+ APIs are imported.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SPOST_PATH
#define SPOST_PATH 1
#endif
#ifndef INSTALLFLAG_FORCE
#define INSTALLFLAG_FORCE 0x00000001
#endif

/* Network adapter device class {4D36E972-E325-11CE-BFC1-08002BE10318}. */
static const GUID GUID_DEVCLASS_NET_TAPDRV = {
    0x4D36E972, 0xE325, 0x11CE,
    {0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18}
};

static FILE *tapdrv_log_file = NULL;

static void tapdrv_log(const char *fmt, ...)
{
    va_list ap;
    char line[2048];
    SYSTEMTIME st;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    GetLocalTime(&st);
    printf("[tapdrv %02u:%02u:%02u] %s\n", st.wHour, st.wMinute,
           st.wSecond, line);
    fflush(stdout);
    if (tapdrv_log_file != NULL) {
        fprintf(tapdrv_log_file, "[tapdrv %02u:%02u:%02u] %s\n",
                st.wHour, st.wMinute, st.wSecond, line);
        fflush(tapdrv_log_file);
    }
}

static void tapdrv_open_log(void)
{
    char path[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, path, sizeof path);
    char *slash;
    FILE *f;
    if (len == 0 || len >= sizeof path)
        return;
    slash = strrchr(path, '\\');
    if (slash == NULL)
        return;
    strcpy(slash + 1, "tapdrv.log");
    f = fopen(path, "a");
    if (f != NULL)
        tapdrv_log_file = f;
}

/* Case-insensitive substring search (mirrors tuntap.c). */
static int tapdrv_contains_nocase(const char *haystack, size_t length,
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

/* Does this SPDRP_HARDWAREID multi-sz mention tap0901? */
static int tapdrv_hwid_matches(const BYTE *buf, DWORD len)
{
    const char *p = (const char *)buf;
    const char *end = p + len;
    while (p < end && *p != '\0') {
        if (_stricmp(p, "tap0901") == 0 ||
            _stricmp(p, "root\\tap0901") == 0)
            return 1;
        p += strlen(p) + 1;
    }
    return 0;
}

/* Enumerate present TAP devices. When actions are given, each matching
 * device is passed to cb (cb returns 0 to continue). Returns the number
 * of matching devices found, or -1 on SetupAPI failure. */
typedef int (*tapdrv_device_cb)(HDEVINFO set, SP_DEVINFO_DATA *dev,
                                void *ctx);
static int tapdrv_enum_devices(tapdrv_device_cb cb, void *ctx)
{
    HDEVINFO set;
    SP_DEVINFO_DATA dev;
    DWORD index;
    int found = 0;
    set = SetupDiGetClassDevsA(&GUID_DEVCLASS_NET_TAPDRV, NULL, NULL,
                               DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE)
        return -1;
    memset(&dev, 0, sizeof dev);
    dev.cbSize = sizeof dev;
    for (index = 0; SetupDiEnumDeviceInfo(set, index, &dev); index++) {
        char buf[1024];
        DWORD type = 0;
        DWORD size = 0;
        if (!SetupDiGetDeviceRegistryPropertyA(set, &dev,
                                               SPDRP_HARDWAREID, &type,
                                               NULL, 0, &size) &&
            GetLastError() != ERROR_INSUFFICIENT_BUFFER)
            continue;
        if (size == 0 || size > sizeof buf)
            continue;
        if (!SetupDiGetDeviceRegistryPropertyA(set, &dev,
                                               SPDRP_HARDWAREID, &type,
                                               (PBYTE)buf, sizeof buf,
                                               &size))
            continue;
        if (!tapdrv_hwid_matches((const BYTE *)buf, size))
            continue;
        found++;
        if (cb != NULL)
            (void)cb(set, &dev, ctx);
    }
    SetupDiDestroyDeviceInfoList(set);
    return found;
}

/* Remove a device info element (global scope), tapctl/tuntap.c parity. */
static int tapdrv_remove_devnode(HDEVINFO set, SP_DEVINFO_DATA *dev)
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

/* Find the INF of an already staged tap0901 driver in %WINDIR%\INF
 * (content search by hardware ID, same as tuntap.c tap_find_driver_inf).
 * Returns 0 and the full path on success. */
static int tapdrv_find_driver_inf(char *path, size_t pathcap)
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
            tapdrv_contains_nocase(buffer, (size_t)size, "tap0901")) {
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

/* Stage the driver package into the INF directory. Returns 0 on success
 * and stores the staged INF path (may be empty-ish on fallback). */
static int tapdrv_stage_package(const char *src_inf, char *staged,
                                size_t stagedcap)
{
    char full_src[MAX_PATH];
    DWORD full_len;
    DWORD need_reboot = 0;
    DWORD err;
    staged[0] = '\0';
    /* The MSI custom action runs with the install dir as cwd and may
     * pass a relative INF path; SetupCopyOEMInfA wants a real path. */
    full_len = GetFullPathNameA(src_inf, sizeof full_src, full_src, NULL);
    if (full_len == 0 || full_len >= sizeof full_src) {
        tapdrv_log("install: cannot resolve INF path '%s' (err %lu)",
                   src_inf, (unsigned long)GetLastError());
        return -1;
    }
    if (GetFileAttributesA(full_src) == INVALID_FILE_ATTRIBUTES) {
        tapdrv_log("install: INF not found: %s (err %lu)", full_src,
                   (unsigned long)GetLastError());
        return -1;
    }
    tapdrv_log("install: staging driver package from %s", full_src);
    if (SetupCopyOEMInfA(full_src, NULL, SPOST_PATH, 0, staged,
                         (DWORD)stagedcap, &need_reboot, NULL)) {
        tapdrv_log("install: staged as %s", staged);
        return 0;
    }
    err = GetLastError();
    tapdrv_log("install: SetupCopyOEMInfA failed (err %lu = 0x%lx), "
               "looking for an already staged INF", (unsigned long)err,
               (unsigned long)err);
    if (tapdrv_find_driver_inf(staged, stagedcap) == 0) {
        tapdrv_log("install: using already staged driver INF %s",
                   staged);
        return 0;
    }
    tapdrv_log("install: no staged TAP-Windows driver INF found");
    return -1;
}

/* Register a root-enumerated tap0901 device node and bind the staged
 * driver to it (tapctl create_device sequence, XP strategy).
 * Returns 0 on success. */
static int tapdrv_create_device(const char *inf_path)
{
    static const char hwid_multi[] = "tap0901\0root\\tap0901\0\0";
    static const char *const hwid_candidates[2] = {
        "tap0901", "root\\tap0901"
    };
    HDEVINFO set = INVALID_HANDLE_VALUE;
    SP_DEVINFO_DATA dev;
    HMODULE newdev = NULL;
    int i;
    int result = -1;
    DWORD last_error = ERROR_GEN_FAILURE;

    set = SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET_TAPDRV, NULL);
    if (set == INVALID_HANDLE_VALUE) {
        tapdrv_log("install: SetupDiCreateDeviceInfoList failed (err %lu)",
                   (unsigned long)GetLastError());
        return -1;
    }
    memset(&dev, 0, sizeof dev);
    dev.cbSize = sizeof dev;
    for (i = 0; i < 2; i++) {
        const char *hwid = hwid_candidates[i];
        dev.ClassGuid = GUID_DEVCLASS_NET_TAPDRV;
        dev.DevInst = 0;
        if (!SetupDiCreateDeviceInfoA(set, "Net",
                                      &GUID_DEVCLASS_NET_TAPDRV,
                                      "TAP-Windows Adapter V9", NULL,
                                      DICD_GENERATE_ID, &dev))
            continue;
        (void)SetupDiSetSelectedDevice(set, &dev);
        if (!SetupDiSetDeviceRegistryPropertyA(set, &dev,
                                               SPDRP_HARDWAREID,
                                               (const BYTE *)hwid_multi,
                                               (DWORD)(sizeof hwid_multi))) {
            last_error = GetLastError();
            (void)tapdrv_remove_devnode(set, &dev);
            continue;
        }
        if (!SetupDiCallClassInstaller(DIF_REGISTERDEVICE, set, &dev)) {
            last_error = GetLastError();
            (void)tapdrv_remove_devnode(set, &dev);
            continue;
        }
        /* Bind the staged driver (newdev.dll, resolved at run time:
         * mingw does not import it and DiInstallDevice is Vista+). */
        newdev = LoadLibraryA("newdev.dll");
        if (newdev == NULL) {
            last_error = GetLastError();
            (void)tapdrv_remove_devnode(set, &dev);
            break;
        }
        {
            typedef BOOL(WINAPI * update_driver_fn)(HWND, const char *,
                                                    const char *, DWORD,
                                                    BOOL *);
            update_driver_fn update_fn =
                (update_driver_fn)(void *)GetProcAddress(
                    newdev, "UpdateDriverForPlugAndPlayDevicesA");
            BOOL reboot = FALSE;
            if (update_fn != NULL &&
                update_fn(NULL, hwid, inf_path, INSTALLFLAG_FORCE,
                          &reboot)) {
                tapdrv_log("install: TAP-Windows device created and "
                           "driver bound (hwid '%s', reboot=%d)", hwid,
                           (int)reboot);
                result = 0;
            } else {
                last_error = GetLastError();
                tapdrv_log("install: UpdateDriverForPlugAndPlayDevicesA"
                           "('%s') failed (err %lu)", hwid,
                           (unsigned long)last_error);
                (void)tapdrv_remove_devnode(set, &dev);
            }
        }
        FreeLibrary(newdev);
        newdev = NULL;
        if (result == 0)
            break;
    }
    SetupDiDestroyDeviceInfoList(set);
    if (result != 0)
        tapdrv_log("install: device creation failed (last err %lu)",
                   (unsigned long)last_error);
    return result;
}

static int tapdrv_mode_install(const char *src_inf)
{
    char staged[MAX_PATH];
    int present;
    if (tapdrv_stage_package(src_inf, staged, sizeof staged) != 0)
        return 1;
    present = tapdrv_enum_devices(NULL, NULL);
    if (present > 0) {
        tapdrv_log("install: %d tap0901 device(s) already present, "
                   "skipping device creation", present);
        return 0;
    }
    if (present < 0)
        tapdrv_log("install: device enumeration failed (err %lu), "
                   "attempting creation anyway",
                   (unsigned long)GetLastError());
    if (tapdrv_create_device(staged[0] != '\0' ? staged : src_inf) != 0)
        tapdrv_log("install: WARNING: device creation failed; the "
                   "daemon will create the adapter at service start");
    return 0;
}

static int tapdrv_remove_cb(HDEVINFO set, SP_DEVINFO_DATA *dev, void *ctx)
{
    int *removed = (int *)ctx;
    char name[256];
    DWORD size = 0;
    name[0] = '\0';
    (void)SetupDiGetDeviceRegistryPropertyA(set, dev,
                                            SPDRP_FRIENDLYNAME, NULL,
                                            NULL, 0, &size);
    if (size > 0 && size <= sizeof name)
        (void)SetupDiGetDeviceRegistryPropertyA(set, dev,
                                                SPDRP_FRIENDLYNAME, NULL,
                                                (PBYTE)name, sizeof name,
                                                &size);
    if (tapdrv_remove_devnode(set, dev) == 0) {
        tapdrv_log("remove: removed tap0901 device '%s'",
                   name[0] != '\0' ? name : "(unnamed)");
        (*removed)++;
    } else {
        tapdrv_log("remove: DIF_REMOVE failed for device '%s' (err %lu)",
                   name[0] != '\0' ? name : "(unnamed)",
                   (unsigned long)GetLastError());
    }
    return 0;
}

static int tapdrv_mode_remove(void)
{
    int removed = 0;
    int found = tapdrv_enum_devices(tapdrv_remove_cb, &removed);
    if (found < 0) {
        tapdrv_log("remove: device enumeration failed (err %lu)",
                   (unsigned long)GetLastError());
        return 0;
    }
    tapdrv_log("remove: %d tap0901 device(s) found, %d removed "
               "(driver package left staged in the INF directory)",
               found, removed);
    return 0;
}

int main(int argc, char **argv)
{
    int rc = 2;
    tapdrv_open_log();
    if (argc >= 2 && _stricmp(argv[1], "install") == 0) {
        if (argc != 3) {
            tapdrv_log("usage: tapdrv install <path-to-OemWin2k.inf>");
            rc = 2;
        } else {
            rc = tapdrv_mode_install(argv[2]);
        }
    } else if (argc == 2 && _stricmp(argv[1], "remove") == 0) {
        rc = tapdrv_mode_remove();
    } else {
        tapdrv_log("usage: tapdrv install <path-to-OemWin2k.inf>");
        tapdrv_log("       tapdrv remove");
        rc = 2;
    }
    if (tapdrv_log_file != NULL)
        fclose(tapdrv_log_file);
    return rc;
}
