/* wintunpin64.exe — tiny native (x64) helper for the Win7 persistent-adapter
 * pin (see src/ygg/wintun.c). The 32-bit daemon cannot reliably use SetupDi
 * device-property APIs under WOW64 on x64 Windows (SetupDiGetClassDevsExW
 * fails with ERROR_INVALID_DATA), so it spawns this helper directly:
 *   wintunpin64.exe <instance-id> <owner-pid> <ft-low> <ft-high>
 * It sets DEVPKEY_Wintun_OwningProcess on the device and writes "OK" or
 * "ERR<code>" to wintunpin64.result next to the EXE. Built as a plain EXE
 * (not a rundll32 DLL) because Win7's rundll32 silently refuses to call into
 * mingw-built DLLs in some sessions — measured on DEV-PC 2026-12-25. */
#define WINVER 0x0601
#include <windows.h>
#include <setupapi.h>
#include <devpropdef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Not declared by mingw-w64's setupapi.h at this _WIN32_WINNT. */
BOOL WINAPI SetupDiSetDevicePropertyW(HDEVINFO, PSP_DEVINFO_DATA,
                                      const DEVPROPKEY *, ULONG,
                                      const BYTE *, DWORD, DWORD);

static const DEVPROPKEY DEVPKEY_Wintun_OwningProcess = {
    { 0x3361c968, 0x2f2e, 0x4660, { 0xb4, 0x7e, 0x69, 0x9c, 0xdc, 0x4c, 0x32, 0xb9 } },
    DEVPROPID_FIRST_USABLE + 3 };

typedef struct {
    DWORD pid;
    FILETIME ft;
} OWNING_PROCESS;

static void write_result(const char *text)
{
    char path[MAX_PATH];
    char *slash;
    FILE *f;
    if (GetModuleFileNameA(NULL, path, MAX_PATH) == 0)
        return;
    slash = strrchr(path, '\\');
    if (slash == NULL)
        return;
    slash[1] = '\0';
    strcat(path, "wintunpin64.result");
    f = fopen(path, "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

int main(int argc, char **argv)
{
    char result[64];
    HDEVINFO devinfo;
    SP_DEVINFO_DATA data;
    OWNING_PROCESS pin;
    WCHAR winstance[MAX_PATH];
    if (argc != 5) {
        write_result("ERRBADARGS");
        return 2;
    }
    MultiByteToWideChar(CP_ACP, 0, argv[1], -1, winstance, MAX_PATH);
    devinfo = SetupDiCreateDeviceInfoListExW(NULL, NULL, NULL, NULL);
    if (devinfo == INVALID_HANDLE_VALUE) {
        snprintf(result, sizeof result, "ERR%lu",
                 (unsigned long)GetLastError());
        write_result(result);
        return 1;
    }
    memset(&data, 0, sizeof data);
    data.cbSize = sizeof data;
    if (!SetupDiOpenDeviceInfoW(devinfo, winstance, NULL,
                                DIOD_INHERIT_CLASSDRVS, &data)) {
        snprintf(result, sizeof result, "ERR%lu",
                 (unsigned long)GetLastError());
        write_result(result);
        SetupDiDestroyDeviceInfoList(devinfo);
        return 1;
    }
    pin.pid = (DWORD)strtoul(argv[2], NULL, 10);
    pin.ft.dwLowDateTime = (DWORD)strtoul(argv[3], NULL, 10);
    pin.ft.dwHighDateTime = (DWORD)strtoul(argv[4], NULL, 10);
    if (SetupDiSetDevicePropertyW(devinfo, &data,
                                  &DEVPKEY_Wintun_OwningProcess,
                                  DEVPROP_TYPE_BINARY, (const BYTE *)&pin,
                                  sizeof pin, 0)) {
        write_result("OK");
        SetupDiDestroyDeviceInfoList(devinfo);
        return 0;
    }
    snprintf(result, sizeof result, "ERR%lu", (unsigned long)GetLastError());
    write_result(result);
    SetupDiDestroyDeviceInfoList(devinfo);
    return 1;
}
