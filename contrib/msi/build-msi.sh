#!/bin/sh
# Build the yggdrasil-c MSI installer for Windows.
#
# Analogous to yggdrasil-go's contrib/msi/build-msi.sh (WiX -> MSI,
# service "Yggdrasil", first-install config generation), extended
# for the C port's full Windows support range with ONE package
# design (see wix.xml.in):
#   * Windows 7+  (VersionNT>=601): side-by-side wintun.dll
#     (vendored in third_party/wintun, pinned 0.14.1 sha256).
#   * Windows XP/Vista (VersionNT<=600): TAP-Windows v9 driver
#     package (official tap-windows-9.9.2.zip, sha256 pinned,
#     downloaded into the build cache) staged by tapdrv.exe from a
#     deferred custom action. 9.9.2 is the last TAP-Windows release
#     whose tap0901.sys is an NDIS 5.1 miniport (9.21.2+ ships an
#     NDIS 6.0 sys that cannot load on XP).
# InstallerVersion is 300 (upstream uses 500), so the package also
# installs on Windows XP SP2+ (Windows Installer 3.1).
#
# Must run on Windows in Git-Bash/MSYS2 (the DEV-PC w64devkit
# environment works) with mingw32-make and gcc in PATH, plus curl
# and unzip for the pinned downloads.
#
# Usage: contrib/msi/build-msi.sh x86|x64
#   x86  -> yggdrasil-c-<ver>-x86.msi   (XP .. modern 32-bit)
#   x64  -> yggdrasil-c-<ver>-x64.msi   (modern 64-bit)
#
# Daemon binaries are taken from dist-win/<arch>/ when present
# (build them with, from the repo root in a windows shell:
#   x86: mingw32-make clean && mingw32-make yggdrasil-c.exe yggdrasilctl-c.exe
#   x64: mingw32-make WIN64=1 CC=gcc clean && mingw32-make WIN64=1 CC=gcc yggdrasil-c.exe yggdrasilctl-c.exe
# and copy the .exe files into dist-win/<arch>/); when they are
# missing the script builds them itself (clean first: libironwood.a
# is arch-specific). Set SKIP_BUILD=1 to require staged binaries,
# YGG_BIN_DIR to override their directory, CC and WIXDIR as usual.

set -eu

PKGARCH=${1:-}
if [ "$PKGARCH" != "x86" ] && [ "$PKGARCH" != "x64" ]; then
  echo "usage: $0 x86|x64" >&2
  exit 1
fi

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT"

# --- package metadata -------------------------------------------------
VERSION=${PKGVERSION:-}
if [ -z "$VERSION" ]; then
  VERSION=$(sed -n 's/^#define DAEMON_BUILD_VERSION "\([^"]*\)".*/\1/p' \
    src/main.c | head -1)
fi
[ -n "$VERSION" ] || VERSION=0.5.16
case "$VERSION" in
  *[!0-9.]*)
    echo "version '$VERSION' is not a numeric MSI version" >&2; exit 1 ;;
esac

if [ "$PKGARCH" = "x86" ]; then
  WIXARCH=x86
  INSTFOLDER=ProgramFilesFolder
  UPGRADECODE=53b5c88a-7ef9-4f1f-8ad5-b4688abd49db
  WTUN_TREE=x86
  WTUN_SHA256=d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931
  TAP_TREE=i386
else
  WIXARCH=x64
  INSTFOLDER=ProgramFiles64Folder
  UPGRADECODE=510007ac-2d52-40b6-8824-57ab1fd15478
  WTUN_TREE=amd64
  WTUN_SHA256=e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce
  TAP_TREE=amd64
fi

WORK=build/msi/$PKGARCH
PAYLOAD=$WORK/payload
mkdir -p "$PAYLOAD"

CC=${CC:-gcc}
BIN_DIR=${YGG_BIN_DIR:-dist-win/$PKGARCH}

# --- daemon binaries --------------------------------------------------
if [ ! -f "$BIN_DIR/yggdrasil-c.exe" ] || [ ! -f "$BIN_DIR/yggdrasilctl-c.exe" ]; then
  if [ "${SKIP_BUILD:-}" = "1" ]; then
    echo "$BIN_DIR/yggdrasil-c.exe missing and SKIP_BUILD=1" >&2
    exit 1
  fi
  echo "building daemon binaries for $PKGARCH ..."
  # Release flags: -O3, no debug symbols (-s), function/data
  # sections + --gc-sections; winpthread linked statically
  # (STATIC_WINPTHREAD=1) so no libwinpthread-1.dll is needed.
  # The Makefile appends -I/-D_WIN32_WINNT/-m32|-m64 to these.
  export CFLAGS="-std=c23 -O3 -Wall -Wextra -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -fno-unwind-tables -DNDEBUG"
  export LDFLAGS="-Wl,--gc-sections -s"
  if [ "$PKGARCH" = "x86" ]; then
    mingw32-make clean
    mingw32-make STATIC_WINPTHREAD=1 yggdrasil-c.exe yggdrasilctl-c.exe
  else
    mingw32-make WIN64=1 CC=gcc clean
    mingw32-make WIN64=1 CC=gcc STATIC_WINPTHREAD=1 yggdrasil-c.exe yggdrasilctl-c.exe
  fi
  mkdir -p "$BIN_DIR"
  cp yggdrasil-c.exe yggdrasilctl-c.exe "$BIN_DIR"/
fi
cp "$BIN_DIR/yggdrasil-c.exe" "$PAYLOAD/yggdrasil-c.exe"
cp "$BIN_DIR/yggdrasilctl-c.exe" "$PAYLOAD/yggdrasilctl-c.exe"

# --- wintun.dll (vendored when present, else pinned download) ---------
# The .dll files are git-ignored (*.dll), so a fresh clone may not have
# them vendored; fall back to the official wintun 0.14.1 zip (pinned
# sha256, same pin as yggdrasil-go's contrib/msi/build-msi.sh).
WTUN_DLL=third_party/wintun/bin/$WTUN_TREE/wintun.dll
if [ ! -f "$WTUN_DLL" ]; then
  WTUN_ZIP=build/msi/wintun-0.14.1.zip
  WTUN_ZIP_SHA256=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
  mkdir -p build/msi
  if [ ! -f "$WTUN_ZIP" ]; then
    curl -sSL -o "$WTUN_ZIP" https://www.wintun.net/builds/wintun-0.14.1.zip
  fi
  ACTUAL=$(sha256sum "$WTUN_ZIP" | cut -d' ' -f1)
  if [ "$ACTUAL" != "$WTUN_ZIP_SHA256" ]; then
    echo "wintun zip sha256 mismatch: $ACTUAL != $WTUN_ZIP_SHA256" >&2
    exit 1
  fi
  rm -rf build/msi/wintun-$PKGARCH
  mkdir -p build/msi/wintun-$PKGARCH
  unzip -q -o "$WTUN_ZIP" "wintun/bin/$WTUN_TREE/wintun.dll" \
    -d build/msi/wintun-$PKGARCH
  WTUN_DLL=build/msi/wintun-$PKGARCH/wintun/bin/$WTUN_TREE/wintun.dll
fi
ACTUAL=$(sha256sum "$WTUN_DLL" | cut -d' ' -f1)
if [ "$ACTUAL" != "$WTUN_SHA256" ]; then
  echo "wintun.dll sha256 mismatch: $ACTUAL != $WTUN_SHA256" >&2
  exit 1
fi
cp "$WTUN_DLL" "$PAYLOAD/wintun.dll"
cp third_party/wintun/LICENSE.txt "$PAYLOAD/WINTUN-LICENSE.txt"

# --- TAP-Windows v9 driver package (downloaded, pinned) ---------------
TAP_ZIP=build/msi/tap-windows-9.9.2.zip
TAP_SHA256=b4dcff94694ab15165a03c4bfb7c8351b97a3a5dfc2d7f24f877bdd2600bf237
mkdir -p build/msi
if [ ! -f "$TAP_ZIP" ]; then
  curl -sSL -o "$TAP_ZIP" \
    https://build.openvpn.net/downloads/releases/tap-windows-9.9.2.zip
fi
ACTUAL=$(sha256sum "$TAP_ZIP" | cut -d' ' -f1)
if [ "$ACTUAL" != "$TAP_SHA256" ]; then
  echo "tap-windows zip sha256 mismatch: $ACTUAL != $TAP_SHA256" >&2
  exit 1
fi
rm -rf build/msi/tap-$PKGARCH
mkdir -p build/msi/tap-$PKGARCH
unzip -q -o "$TAP_ZIP" "tap-windows-9.9.2/$TAP_TREE/*" \
  "tap-windows-9.9.2/license.txt" -d build/msi/tap-$PKGARCH
cp "build/msi/tap-$PKGARCH/tap-windows-9.9.2/$TAP_TREE/OemWin2k.inf" \
   "$PAYLOAD/OemWin2k.inf"
cp "build/msi/tap-$PKGARCH/tap-windows-9.9.2/$TAP_TREE/tap0901.sys" \
   "$PAYLOAD/tap0901.sys"
cp "build/msi/tap-$PKGARCH/tap-windows-9.9.2/$TAP_TREE/tap0901.cat" \
   "$PAYLOAD/tap0901.cat"
cp "build/msi/tap-$PKGARCH/tap-windows-9.9.2/license.txt" \
   "$PAYLOAD/TAP-WINDOWS-LICENSE.txt"

# --- tapdrv helper ------------------------------------------------------
if [ "$PKGARCH" = "x86" ]; then
  ARCHFLAG=-m32
else
  ARCHFLAG=-m64
fi
echo "building tapdrv.exe ..."
$CC $ARCHFLAG -O3 -Wall -Wextra -Wl,--gc-sections -s -o "$PAYLOAD/tapdrv.exe" \
  tools/windows/tapdrv.c -lsetupapi

# --- libwinpthread: statically linked --------------------------------
# Release binaries are built with STATIC_WINPTHREAD=1 (above), so
# neither exe imports libwinpthread-1.dll and no DLL is staged.
# Fail here if a dynamic import slips back in.
echo "checking exes for dynamic libwinpthread import ..."
if command -v objdump >/dev/null 2>&1; then
  for exe in "$BIN_DIR/yggdrasil-c.exe" "$BIN_DIR/yggdrasilctl-c.exe"; do
    if objdump -p "$exe" 2>/dev/null | grep -qi "libwinpthread-1"; then
      echo "error: $exe imports libwinpthread-1.dll despite STATIC_WINPTHREAD=1" >&2
      exit 1
    fi
  done
  echo "import check OK (no libwinpthread-1.dll import)"
fi

# --- first-install config generation script ---------------------------
# (quoted paths: %ALLUSERSPROFILE% contains spaces on Windows XP)
{
  printf '@echo off\r\n'
  printf 'if not exist "%%ALLUSERSPROFILE%%\\Yggdrasil" mkdir "%%ALLUSERSPROFILE%%\\Yggdrasil"\r\n'
  printf 'if not exist "%%ALLUSERSPROFILE%%\\Yggdrasil\\yggdrasil.conf" (\r\n'
  printf '  if exist yggdrasil-c.exe (\r\n'
  printf '    yggdrasil-c.exe -genconf > "%%ALLUSERSPROFILE%%\\Yggdrasil\\yggdrasil.conf"\r\n'
  printf '  )\r\n'
  printf ')\r\n'
} > "$PAYLOAD/updateconfig.bat"

# --- WiX toolset --------------------------------------------------------
WIXDIR=${WIXDIR:-}
if [ -z "$WIXDIR" ]; then
  WIX_ZIP=build/msi/wix314-binaries.zip
  WIX_SHA256=6ac824e1642d6f7277d0ed7ea09411a508f6116ba6fae0aa5f2c7daa2ff43d31
  if [ ! -f "$WIX_ZIP" ]; then
    echo "downloading WiX binaries zip ..."
    curl -sSL --fail --retry 3 --retry-delay 2 -o "$WIX_ZIP" \
      https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip
  fi
  ACTUAL=$(sha256sum "$WIX_ZIP" | cut -d' ' -f1)
  if [ "$ACTUAL" != "$WIX_SHA256" ]; then
    echo "wix314 zip sha256 mismatch: $ACTUAL != $WIX_SHA256" >&2
    exit 1
  fi
  rm -rf build/msi/wix314
  mkdir -p build/msi/wix314
  unzip -q -o "$WIX_ZIP" -d build/msi/wix314 || {
    echo "error: unzip of WiX zip failed" >&2; exit 1; }
  echo "WiX tools unpacked"
  WIXDIR=$ROOT/build/msi/wix314
  WIXEXT_REL=../../wix314/WixUtilExtension.dll
else
  WIXEXT_REL=$WIXDIR/WixUtilExtension.dll
fi
CANDLE=$WIXDIR/candle.exe
LIGHT=$WIXDIR/light.exe
[ -f "$CANDLE" ] && [ -f "$LIGHT" ] || {
  echo "candle/light not found under $WIXDIR" >&2; exit 1; }

# --- render and compile ---------------------------------------------------
sed -e "s/@VERSION@/$VERSION/g" \
    -e "s/@UPGRADECODE@/$UPGRADECODE/g" \
    -e "s/@INSTFOLDER@/$INSTFOLDER/g" \
    contrib/msi/wix.xml.in > "$WORK/wix.xml"

OUT=$ROOT/yggdrasil-c-$VERSION-$PKGARCH.msi
OUTWIN=$OUT
command -v cygpath >/dev/null 2>&1 && OUTWIN=$(cygpath -w "$OUT")

echo "compiling MSI with candle/light ..."
(
  cd "$WORK"
  "$CANDLE" -nologo -out yggdrasil-c.wixobj -arch "$WIXARCH" wix.xml
  "$LIGHT" -nologo -spdb \
    -sice:ICE61 -sice:ICE69 -sice:ICE71 \
    -ext "$WIXEXT_REL" -out "$OUTWIN" yggdrasil-c.wixobj
)
echo "built: yggdrasil-c-$VERSION-$PKGARCH.msi"
sha256sum "$OUT"
