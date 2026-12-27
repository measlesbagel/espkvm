idf_component_register(
    SRCS
        "capture.c"
        "capture_arena.c"
        "capture_pixfmt.c"
        "capture_yuv_swap.c"
        "capture_hw.c"
        "capture_loop.c"
        "capture_mjpeg.c"
        "capture_h264.c"
        "capture_screentext.c"
        "capture_flat.c"
        "capture_flat_scan.c"
        "capture_snapshot.c"
        "capture_thumb.c"
        "h264_probe.c"
        "h264_ref_pool.c"
        "h264_sps.c"
        "video_frame.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "."
    REQUIRES
        kvm_bridge
        kvm_config
    PRIV_REQUIRES
        kvm_blood
        kvm_timing
        tc358743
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
