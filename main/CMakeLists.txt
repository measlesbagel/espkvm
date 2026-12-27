idf_component_register(
    SRCS "main.c" "profile_auto.c" "boot_cores.c"
    INCLUDE_DIRS "."
    REQUIRES
        video_pipeline
        kvm_net
        kvm_web
        kvm_rtc
        kvm_hid
        kvm_runbook
        kvm_sched
        kvm_notify
        kvm_config
        kvm_blood
        kvm_log
        kvm_serial
        kvm_mqtt
        nvs_flash
        kvm_media
        app_update
        esp_timer
        espcoredump
)

# boot_cores.c keeps core 1 stopped while core 0 creates the first tasks.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_startup_start_app"
                                                 "-Wl,--wrap=xPortStartScheduler"
                                                 "-u __wrap_esp_startup_start_app")
