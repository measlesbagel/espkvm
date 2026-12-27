idf_component_register(
    SRCS "kvm_notify.c" "notify_hook.c" "notify_ntfy.c"
    INCLUDE_DIRS "include"
    REQUIRES
        esp_common
    PRIV_REQUIRES
        esp_http_client
        espressif__cjson
        mbedtls
        nvs_flash
        esp-tls
        esp_timer
        kvm_config
        kvm_blood
        kvm_log
        kvm_screentext
        video_pipeline
)
