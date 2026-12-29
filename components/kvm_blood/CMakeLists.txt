# SPDX-FileCopyrightText: 2026 ESP-KVM contributors
# SPDX-License-Identifier: Apache-2.0
#
# Builds the consolidated ESP-KVM Blood workspace (`blood/`, package `kvm_fw`)
# into one static archive (`libkvm_blood.a`) and generated C header (`kvm_blood.h`).
#
# Expected environment:
#   BLOOD            path to the ESP-capable Blood compiler (default: `blood` on PATH)
#   BLOOD_STD_STORE  path to the matching sealed stdlib store
#   BLOOD_CC         path to Espressif's clang (`esp-clang/bin/clang`)

idf_component_register(
    SRCS
        "kvm_rt_core.c"
        "kvm_rt_sys.c"
        "kvm_rt_net.c"
        "kvm_rt_tls_ws.c"
        "kvm_rt_boot_http.c"
        "kvm_rt_host_stubs.c"
    PRIV_REQUIRES
        esp_timer
        esp_http_client
        esp_driver_gpio
        esp_driver_uart
        esp_driver_i2c
        esp_driver_tsens
        esp_app_format
        app_update
        esp_hw_support
        esp_hal_wdt
        esp_netif
        esp_event
        esp_http_server
        esp_https_server
        espcoredump
        tcp_transport
        nvs_flash
        esp-tls
        mbedtls
        lwip
        mqtt
        espressif__qrcode
    EMBED_FILES
        "../kvm_web/assets/next.html.gz"
        "../kvm_web/assets/next.wasm.gz"
        "../kvm_web/assets/favicon.ico"
        "../kvm_web/assets/manifest.webmanifest"
        "../kvm_web/assets/sw.js"
        "../kvm_web/assets/icon-192.png"
        "../kvm_web/assets/icon-512.png"
)

set(blood_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../blood")
set(blood_out "${CMAKE_CURRENT_BINARY_DIR}/blood")

if(DEFINED ENV{BLOOD} AND NOT "$ENV{BLOOD}" STREQUAL "")
    set(blood_exe "$ENV{BLOOD}")
else()
    find_program(blood_exe blood REQUIRED)
endif()

if(DEFINED ENV{BLOOD_OPT} AND NOT "$ENV{BLOOD_OPT}" STREQUAL "")
    set(blood_opt "$ENV{BLOOD_OPT}")
else()
    set(blood_opt "z")
endif()

# Enable esp32p4 rev-3.x ISA extensions (zba/zbb/zbs) only when minimum silicon
# revision is >= 3.00 so rev-1.3 builds remain strictly rv32imafc-safe.
if(DEFINED ENV{BLOOD_CPU} AND NOT "$ENV{BLOOD_CPU}" STREQUAL "")
    set(blood_cpu "$ENV{BLOOD_CPU}")
elseif(IDF_TARGET STREQUAL "esp32p4" AND DEFINED CONFIG_ESP32P4_REV_MIN_FULL AND CONFIG_ESP32P4_REV_MIN_FULL GREATER_EQUAL 300)
    set(blood_cpu "esp32p4")
else()
    set(blood_cpu "")
endif()

if(NOT blood_cpu STREQUAL "")
    set(blood_env_cmd "${CMAKE_COMMAND}" -E env "BLOOD_CPU=${blood_cpu}")
    set(blood_cpu_desc ", cpu=${blood_cpu}")
else()
    set(blood_env_cmd)
    set(blood_cpu_desc "")
endif()

file(GLOB_RECURSE blood_sources CONFIGURE_DEPENDS
    "${blood_dir}/workspace.blood"
    "${blood_dir}/kvm_shared/*.blood"
    "${blood_dir}/kvm_core/*.blood"
    "${blood_dir}/kvm_drivers/*.blood"
    "${blood_dir}/kvm_fw/*.blood"
)
file(MAKE_DIRECTORY "${blood_out}")

add_custom_command(
    OUTPUT "${blood_out}/libkvm_blood.a" "${blood_out}/kvm_blood.h"
    COMMAND ${blood_env_cmd} "${blood_exe}" build kvm_fw --emit staticlib --target ${IDF_TARGET}
            --release --opt=${blood_opt}
            -o "${blood_out}/libkvm_blood.a" --emit-header "${blood_out}/kvm_blood.h"
    WORKING_DIRECTORY "${blood_dir}"
    DEPENDS ${blood_sources} "${blood_exe}"
    COMMENT "Building Blood staticlib (kvm_fw) for ${IDF_TARGET} (--opt=${blood_opt}${blood_cpu_desc})"
    VERBATIM
)

add_custom_target(blood_kvm_blood DEPENDS "${blood_out}/libkvm_blood.a" "${blood_out}/kvm_blood.h")

add_dependencies(${COMPONENT_LIB} blood_kvm_blood)
set_source_files_properties("${blood_out}/kvm_blood.h" PROPERTIES GENERATED TRUE)
target_sources(${COMPONENT_LIB} INTERFACE "${blood_out}/kvm_blood.h")

# `esp_rom` supplies `longjmp` on Xtensa and keeps parity with Blood's ESP-IDF contract.
# Link mutually with ${COMPONENT_LIB} so GNU ld resolves `kvm_rt_*` from `kvm_blood_rt.c`
# when referenced by `blood/libkvm_blood.a`.
add_prebuilt_library(kvm_blood_archive "${blood_out}/libkvm_blood.a" REQUIRES esp_rom)
target_link_libraries(${COMPONENT_LIB} PUBLIC kvm_blood_archive)
target_link_libraries(kvm_blood_archive INTERFACE ${COMPONENT_LIB})
target_include_directories(${COMPONENT_LIB} PUBLIC "${blood_out}")
