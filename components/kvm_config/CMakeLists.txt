idf_component_register(
    SRCS
        "kvm_settings.c"
        "kvm_settings_table.c"
        "kvm_profiles.c"
    INCLUDE_DIRS "include"
    REQUIRES
        espressif__cjson
        kvm_board
        kvm_blood
    PRIV_REQUIRES
        nvs_flash
)
