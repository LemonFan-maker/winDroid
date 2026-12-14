cmake_minimum_required(VERSION 3.20)
project(winDroid LANGUAGES CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(WINDROID_STATIC "Build statically linked ntkernel binary (recommended for Android/RK3588S)" ON)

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
    src/kernel/syscall_dispatch.cpp
    src/syscalls/nt_process.cpp
    src/syscalls/nt_vm.cpp
    src/syscalls/nt_file.cpp
    src/syscalls/nt_section.cpp
    src/syscalls/nt_registry.cpp
    src/syscalls/nt_object.cpp
    src/syscalls/nt_alpc.cpp
    src/syscalls/nt_sync.cpp
    src/syscalls/nt_system.cpp
)

target_include_directories(ntkernel PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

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
