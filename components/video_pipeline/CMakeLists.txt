idf_component_register(
    SRCS
        "capture.c"
        "capture_arena.c"
        "capture_yuv_swap.c"
        "capture_hw.c"
        "capture_loop.c"
        "capture_mjpeg.c"
        "capture_h264.c"
        "capture_screentext.c"
        "capture_snapshot.c"
        "h264_ref_pool.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "."
    REQUIRES
        kvm_blood
        kvm_bridge
        kvm_config
    PRIV_REQUIRES
        kvm_timing
        kvm_board
        kvm_screentext
        espressif__esp_h264
        esp_driver_ppa
        esp_driver_gpio
        esp_driver_i2c
        esp_driver_cam
        esp_driver_dma
        esp_driver_isp
        esp_driver_jpeg
        esp_hw_support
        esp_psram
        esp_mm
        esp_timer
        nvs_flash
    LDFRAGMENTS "linker.lf"
)

# capture.c parks the CSI DMA before every deliberate restart; see the comment
# on __wrap_esp_restart there.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_restart")
# h264_ref_pool.c keeps the encoder's reference block across rebuilds; see there.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_h264_aligned_malloc"
                                                 "-Wl,--wrap=heap_caps_free")
# capture_h264.c skips redundant 4.18 MB direct-input C2M writeback and trims
# the 1 MB output M2C invalidate to the actual coded frame length.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_h264_cache_check_and_writeback"
                                                 "-Wl,--wrap=esp_h264_cache_check_and_invalidate")
