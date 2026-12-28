idf_component_register(
    SRCS
        "http_server.c"
        "system_api.c"
        "screentext_api.c"
        "update_api.c"
        "storage_api.c"
        "hid_api.c"
        "mcp_api.c"
        "mcp_rpc.c"
        "automation_api.c"
        "ws_server.c"
        "tls_api.c"
        "video_ws.c"
        "tls_cert.c"
        "auth.c"
        "fw_install.c"
        "net_snap.c"
        "profiles_api.c"
        "serial_api.c"
        "usb_api.c"
        "url_media.c"
        "media_ws.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "."
    REQUIRES
        esp_http_server
        esp_https_server
        kvm_blood
    PRIV_REQUIRES
        kvm_proto
        kvm_timing
        tcp_transport
        esp_driver_gpio
        video_pipeline
        kvm_screentext
        kvm_hid
        kvm_media
        kvm_config
        kvm_net
        kvm_log
        kvm_mqtt
        espressif__cjson
        espressif__qrcode
        kvm_runbook
        kvm_sched
        kvm_notify
        kvm_serial
        kvm_rtc
        app_update
        esp_app_format
        espcoredump
        esp_timer
        esp_driver_tsens
        mbedtls
        nvs_flash
        esp_hw_support
        esp_hal_wdt
        kvm_board
        esp_http_client
        esp-tls
    EMBED_FILES
        "assets/next.html.gz"
        "assets/next.wasm.gz"
        "assets/favicon.ico"
        "assets/manifest.webmanifest"
        "assets/sw.js"
        "assets/icon-192.png"
        "assets/icon-512.png"
)

if(CONFIG_KVM_ENABLE_OIDC)
    target_sources(${COMPONENT_LIB} PRIVATE oidc.c oidc_crypto.c oidc_http.c oidc_client.c oidc_api.c)
endif()

# `net_guard_mod.blood` (in `kvm_blood`) calls `net_snap_*`; keep `net_snap.c.obj`
# linked even though no other C file in `kvm_web` references it directly.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u net_snap_hold")
