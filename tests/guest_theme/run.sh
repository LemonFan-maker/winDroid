#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")/Windows
kernel=$(realpath "${2:-build-arm64/ntkernel}")
test -x "$kernel"
case "${3:-}" in
    ""|--require-atlas|--require-regions|--require-active) ;;
    *) exit 2 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
drive="$tmp/drive"
sys="$drive/Windows/System32"
mkdir -p "$sys/config" "$drive/Users/Administrator"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll \
    UXInit.dll uxtheme.dll user32.dll win32u.dll gdi32.dll gdi32full.dll \
    msvcrt.dll msvcp_win.dll ucrtbase.dll comctl32.dll combase.dll \
    rpcrt4.dll sechost.dll dwmapi.dll WindowsCodecs.dll cryptsp.dll cryptbase.dll \
    bcrypt.dll bcryptprimitives.dll rsaenh.dll crypt32.dll msasn1.dll \
    C_1252.NLS C_437.NLS C_936.NLS locale.nls l_intl.nls; do
    cp "$win/System32/$file" "$sys"
done
cp "$win"/System32/config/{SOFTWARE,SYSTEM} "$sys/config"
cp -R "$win"/{Globalization,resources} "$drive/Windows"
test -s "$drive/Windows/resources/themes/aero/aero.msstyles"

lib() {
    local name=$1
    shift
    printf '%s\n' "LIBRARY $name.dll" EXPORTS "$@" > "$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
}

lib kernel32 GetStdHandle WriteFile ExitProcess GetModuleHandleW GetLastError SetLastError
lib user32 CreateWindowExW DestroyWindow GetDpiForWindow RegisterUserApiHook
lib win32u NtUserRegisterUserApiHook
lib UXInit ThemesOnEarlyCreateSession ThemesOnTerminateSession
lib uxtheme IsThemeActive GetCurrentThemeName OpenThemeDataForDpi \
    GetThemePartSize CloseThemeData
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -Wall -Wextra -Werror -O2 -c tests/guest_theme/guest.c -o "$tmp/guest.obj"
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /manifest:embed /manifestdependency:"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='arm64' publicKeyToken='6595b64144ccf1df' language='*'" \
    /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib

runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
rc=0
timeout "${WINDROID_THEME_TIMEOUT:-240}" "${runner[@]}" "$kernel" \
    --root "$drive" --boot-ntdll --trace \
    --trap=patch "$tmp/guest.exe" > "$tmp/out" 2> "$tmp/log" || rc=$?
cat "$tmp/out"
if [[ $rc != 0 && $rc != 12 ]]; then
    tail -30 "$tmp/log" >&2
    exit "$rc"
fi
if [[ $rc == 12 ]]; then
    grep -qx 'TaskbarPearl unavailable' "$tmp/out"
else
    grep -qx 'TaskbarPearl part available' "$tmp/out"
fi
awk '
    /\[AlpcConnectPort\].*\\ThemeApiPort/ { connecting = 1 }
    connecting && /\[TRACE\] NtAlpcConnectPort / {
        connecting = 0
        absent = /c0000034 /
    }
    absent && /\[OpenFile\]/ && tolower($0) ~ /\\aero\.msstyles/ && /\(fd=/ {
        opened = 1
    }
    END { exit !opened }
' "$tmp/log" || {
    echo "Expected an absent theme port followed by a real Aero.msstyles open" >&2
    exit 1
}
echo "[PASS] UXInit opened Aero.msstyles offline"
if [[ -n ${3:-} ]]; then
    grep -q 'NtGdiCreateSessionMappedDIBSection' "$tmp/log" || {
        echo "No session bitmap request after loading Aero" >&2
        exit 1
    }
    echo "[PASS] Reached original session bitmap requests"
fi
if [[ ${3:-} == --require-regions ]]; then
    awk '
        function valid(n) {
            return n ~ /^0x[1-9a-f][0-9a-f]*$/ && length(n) <= 10
        }
        /\[UNIMPLEMENTED\] NtGdi(ExtCreateRegion|GetRegionData)/ { failed = 1 }
        /\[TRACE\] NtGdiExtCreateRegion / {
            if (!valid($13)) failed = 1
            created[$13] = 1
            ++imports
        }
        /\[TRACE\] NtGdiGetRegionData / {
            h = substr($4, 2, length($4) - 2)
            if (!valid($13)) failed = 1
            if ($6 == "0x0,") {
                if (h in need) failed = 1
                need[h] = $13
            } else {
                if (need[h] != $13 || $5 != $13 ",") failed = 1
                delete need[h]
                delete created[h]
                ++exports
            }
        }
        END {
            if (failed || !imports || !exports || length(need) || length(created)) exit 1
            print "[PASS] Aero region imports:", imports, "paired exports:", exports
        }
    ' "$tmp/log" || {
        echo "Expected complete Aero region imports and matching exported sizes" >&2
        exit 1
    }
fi
if [[ ${3:-} == --require-active ]]; then
    exit "$rc"
fi
