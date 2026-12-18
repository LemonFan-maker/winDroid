cmake_minimum_required(VERSION 3.20)
project(winDroid LANGUAGES CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(WINDROID_STATIC "Build statically linked ntkernel binary (recommended for Android/RK3588S)" ON)
option(WINDROID_SDL2 "Enable native Linux session display and input via SDL2" OFF)

set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

add_executable(ntkernel
    src/main.cpp
    src/trap/trap_arm64.cpp
    src/trap/guest_enter.S
    src/loader/pe_loader.cpp
    src/loader/ssn_resolver.cpp
    src/kernel/object.cpp
    src/kernel/vfs.cpp
    src/kernel/vm.cpp
    src/kernel/regf.cpp
    src/kernel/cng.cpp
    src/kernel/directory_changes.cpp
    src/kernel/syscall_dispatch.cpp
    src/syscalls/nt_process.cpp
    src/syscalls/nt_vm.cpp
    src/syscalls/nt_file.cpp
    src/syscalls/nt_notify.cpp
    src/syscalls/nt_section.cpp
    src/syscalls/nt_registry.cpp
    src/syscalls/nt_object.cpp
    src/syscalls/nt_alpc.cpp
    src/syscalls/nt_sync.cpp
    src/syscalls/nt_system.cpp
    src/syscalls/nt_wnf.cpp
    src/win32k/win32k_core.cpp
    src/win32k/ttf_font.cpp
    src/win32k/png_loader.cpp
    src/win32k/drm_panthor.cpp
    src/win32k/remote_display.cpp
    src/win32k/session.cpp
    src/win32k/session_desktop.cpp
    src/win32k/nt_user.cpp
    src/win32k/nt_gdi.cpp
    src/win32k/nt_dxgk.cpp
)

target_include_directories(ntkernel PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(ntkernel PRIVATE Threads::Threads)

if (WINDROID_SDL2)
    if (WINDROID_STATIC OR ANDROID)
        message(FATAL_ERROR "Native SDL2 sessions require Linux and -DWINDROID_STATIC=OFF")
    endif()
    find_package(SDL2 CONFIG REQUIRED)
    target_sources(ntkernel PRIVATE src/win32k/native_display.cpp)
    target_compile_definitions(ntkernel PRIVATE WINDROID_SDL2)
    target_link_libraries(ntkernel PRIVATE SDL2::SDL2)
endif()

target_compile_options(ntkernel PRIVATE
    -Wall
    -Wextra
    -Wno-unused-parameter
    $<$<COMPILE_LANGUAGE:CXX>:-ffixed-x18>
)

if (CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(ntkernel PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:-fno-sanitize=shadow-call-stack>
    )
endif()

if (WINDROID_STATIC)
    target_link_options(ntkernel PRIVATE -static)
endif()
