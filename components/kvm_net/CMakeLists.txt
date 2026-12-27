idf_component_register(
    SRCS "ethernet.c"
         "ipv6.c"
         "ecc_wait.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_netif kvm_blood
    PRIV_REQUIRES
        kvm_board
        kvm_config
        esp_eth
        esp_event
        esp_app_format
        espressif__mdns
        mbedtls
        esp_security
        esp_hal_security
        esp_timer
        lwip
)

# ethernet.c resets the EMAC on the way into every restart (esp-idf #19085).
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_restart_noos")

# ecc_wait.c puts a time limit on IDF's wait for the ECC accelerator.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_ecc_point_multiply"
                                                 "-Wl,--wrap=esp_ecc_point_verify"
                                                 "-u __wrap_esp_ecc_point_multiply")
