#!/usr/bin/env bash
set -euo pipefail

src=$(realpath "$(dirname "$0")")
cd "$src/../.."
kernel=$(realpath "${1:-build-arm64/ntkernel}")
win=$(realpath "${2:-${WINDROID_WIN11_ROOT:-rootfs}}")
test -s "$win/Windows/System32/ntdll.dll"
tmp=$(mktemp -d "$(dirname "$kernel")/service-syscalls.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/drive/Windows/System32"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll C_1252.NLS \
    C_437.NLS C_936.NLS l_intl.nls locale.nls; do
    cp --reflink=auto "$win/Windows/System32/$file" "$tmp/drive/Windows/System32/$file"
done

runner=()
trap_mode=--trap=patch
if [[ $(uname -m) == aarch64 ]]; then
    trap_mode=--trap=seccomp
else
    runner+=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi

build_guest() {
    local name=$1
    shift
    local libs=()
    if [[ -s "$tmp/$name.lib" ]]; then
        libs=("$tmp/$name.lib")
    fi
    clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
        -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -O2 "$@" \
        -c "$src/$name.c" -o "$tmp/$name.obj"
    lld-link /subsystem:console /machine:arm64 /entry:Entry /nodefaultlib \
        /fixed:no "$tmp/$name.obj" "${libs[@]}" /out:"$tmp/$name.exe"
}

build_dynamic_guest() {
    local name=$1
    local symbols=$2
    printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS $symbols >"$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
    build_guest "$name" -DGUEST_DYNAMIC
}

run_guest() {
    local name=$1
    shift
    local boot=()
    if [[ "$1" == dynamic ]]; then
        boot=(--boot-ntdll)
    fi
    timeout -k 1 15 "${runner[@]}" "$kernel" --root "$tmp/drive" "$trap_mode" \
        "${boot[@]}" "$tmp/$name.exe"
}

for guest in files queries sysinfo procvm wnf setproc; do
  build_guest "$guest"
  run_guest "$guest" raw
done

build_dynamic_guest wnf 'NtWriteFile NtClose NtTerminateProcess NtCreateWnfStateName NtDeleteWnfStateName NtDeleteWnfStateData NtQueryWnfStateData NtQueryWnfStateNameInformation NtUpdateWnfStateData NtCreateEvent NtSetWnfProcessNotificationEvent NtSubscribeWnfStateChange NtUnsubscribeWnfStateChange NtGetCompleteWnfStateSubscription NtWaitForSingleObject NtAllocateVirtualMemory NtProtectVirtualMemory NtFreeVirtualMemory'
run_guest wnf dynamic

build_guest pkg
mkdir -p "$tmp/pkgapp"
cp "$tmp/pkg.exe" "$tmp/pkgapp/pkg.exe"
cat >"$tmp/pkgapp/AppxManifest.xml" <<'EOF'
<Package>
  <Identity Name="Test.App" Publisher="CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="1.2.3.4" ResourceId="neutral"/>
  <Applications>
    <Application Id="MainApp" Executable="pkg.exe"/>
  </Applications>
</Package>
EOF
timeout -k 1 15 "${runner[@]}" "$kernel" --root "$tmp/drive" "$trap_mode" "$tmp/pkgapp/pkg.exe"

build_dynamic_guest token 'NtWriteFile NtClose NtQueryInformationThread NtTerminateProcess NtCreateToken NtCreateTokenEx NtAdjustGroupsToken NtQueryInformationToken'
run_guest token dynamic
build_dynamic_guest uuids 'NtWriteFile NtClose NtTerminateProcess NtAllocateUuids'
run_guest uuids dynamic
python3 "$src/run_alpc.py" "$kernel" "$win"
if [[ -s "$win/Windows/System32/win32u.dll" && -s "$win/Windows/System32/user32.dll" ]]; then
    printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS \
        NtWriteFile NtClose NtTerminateProcess \
        NtCreateSection NtOpenSection NtOpenThread NtOpenThreadToken NtGetContextThread \
        NtWaitForSingleObject NtWaitForMultipleObjects \
        NtQueryDefaultLocale NtCreateEvent NtCreateMutant \
        NtCreateSemaphore NtCreateTimer NtSetTimer \
        NtQueryVirtualMemory NtAllocateVirtualMemory \
        NtProtectVirtualMemory NtFreeVirtualMemory >"$tmp/w32_nt.def"
    printf '%s\n' 'LIBRARY win32u.dll' EXPORTS \
        NtDCompositionCreateChannel NtDCompositionDestroyChannel \
        NtDCompositionCommitChannel NtDCompositionProcessChannelBatchBuffer \
        NtDCompositionSetChannelConnectionId NtDCompositionGetBatchId \
        NtDCompositionReleaseAllResources NtDCompositionSetChannelCommitCompletionEvent \
        NtDCompositionWaitForChannel NtDCompositionWaitForCompositorClock \
        NtDCompositionGetFrameStatistics NtDCompositionCreateAndBindSharedSection \
        NtDCompositionCreateSharedResourceHandle \
        NtUserCreateDCompositionHwndTarget NtUserDestroyDCompositionHwndTarget \
        NtCreateCompositionInputSink NtQueryCompositionInputSinkLuid \
        NtCloseCompositionInputSink NtUserDelegateInput NtUserUndelegateInput \
        NtUserGetDisplayConfigBufferSizes NtUserQueryDisplayConfig \
        NtUserDisplayConfigGetDeviceInfo NtUserEnumDisplaySettings \
        NtUserSetProcessDpiAwarenessContext \
        NtUserGetProcessDpiAwarenessContext NtUserGetKeyboardState \
        NtUserGetCursorInfo NtUserGetProcessWindowStation \
        NtUserBuildNameList NtUserOpenDesktop NtUserCloseDesktop \
        NtUserRegisterUserApiHook NtUserSystemParametersInfo \
        NtUserInvalidateRgn NtUserGetUpdateRect NtUserValidateRect \
        NtUserCreateAcceleratorTable NtUserDestroyAcceleratorTable \
        NtUserSetWindowsHookEx NtUserUnhookWindowsHookEx \
        NtUserAddClipboardFormatListener NtUserRemoveClipboardFormatListener \
        NtUserGetClipboardSequenceNumber NtUserGetClipboardOwner \
        NtUserOpenClipboard NtUserCloseClipboard NtUserEmptyClipboard \
        NtGdiCreateRectRgn NtGdiDeleteObjectApp >"$tmp/w32_u.def"
    printf '%s\n' 'LIBRARY user32.dll' EXPORTS CreateMenu InsertMenuItemW GetMenuItemInfoW DestroyMenu CreateWindowExW DestroyWindow GetWindowRect ShowWindow SetWindowPos GetClientRect GetParent GetWindow IsChild SetParent RegisterClassExW DefWindowProcW SetPropW GetPropW RemovePropW >"$tmp/w32_usr.def"
    printf '%s\n' 'LIBRARY kernel32.dll' EXPORTS GetLastError >"$tmp/w32_k32.def"
    llvm-dlltool -m arm64 -d "$tmp/w32_nt.def" -l "$tmp/w32_nt.lib"
    llvm-dlltool -m arm64 -d "$tmp/w32_u.def" -l "$tmp/w32_u.lib"
    llvm-dlltool -m arm64 -d "$tmp/w32_usr.def" -l "$tmp/w32_usr.lib"
    llvm-dlltool -m arm64 -d "$tmp/w32_k32.def" -l "$tmp/w32_k32.lib"
    clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
        -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -O2 -DGUEST_DYNAMIC \
        -c "$src/win32_mvp.c" -o "$tmp/win32_mvp.obj"
    lld-link /subsystem:console /machine:arm64 /entry:Entry /nodefaultlib /fixed:no \
        "$tmp/win32_mvp.obj" "$tmp/w32_nt.lib" "$tmp/w32_u.lib" "$tmp/w32_usr.lib" "$tmp/w32_k32.lib" \
        /out:"$tmp/win32_mvp.exe"
    timeout -k 1 20 "${runner[@]}" "$kernel" --root "$win" "$trap_mode" \
        --boot-ntdll "$tmp/win32_mvp.exe"
fi
if [[ -s "$win/Windows/System32/config/SYSTEM" && -s "$win/Windows/System32/bcryptprimitives.dll" ]]; then
    mkdir -p "$tmp/drive/Windows/System32/config"
    cp --reflink=auto "$win/Windows/System32/config/SYSTEM" "$tmp/drive/Windows/System32/config/SYSTEM"
    cp --reflink=auto "$win/Windows/System32/bcryptprimitives.dll" "$tmp/drive/Windows/System32/bcryptprimitives.dll"
    build_guest cng
    run_guest cng raw
else
    printf '%s\n' '[SKIP] guest_service_syscalls cng: missing SYSTEM hive or bcryptprimitives.dll'
fi
printf '%s\n' '[PASS] guest_service_syscalls: files, token, object/thread/system, WNF and ALPC'
