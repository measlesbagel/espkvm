idf_component_register(
    SRCS "usb_hid.c"
        "xinput.c"
    INCLUDE_DIRS "include"
    REQUIRES
        kvm_blood
    PRIV_REQUIRES
        kvm_board
        kvm_config
        kvm_media
        esp_driver_gpio
        esp_tinyusb
        esp_timer
        kvm_timing
        kvm_net
        esp_netif
        esp_event
)
