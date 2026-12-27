#!/bin/sh
# Build and run the host tests on this machine - no device needed. The
# pin-conflict rule, USB budget, profile matcher, and I2C RTC chip drivers
# live in Blood (`blood/kvm_core/`, `blood/kvm_drivers/`) compiled into one
# host staticlib (`libkvm_blood.a`).
set -e
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

blood_exe=${BLOOD:-blood}
mkdir -p "$out/blood"
# Host tests always compile for the local machine, never through ESP-IDF's esp-clang.
(cd "$repo/blood" && env -u BLOOD_CC "$blood_exe" test)
(cd "$repo/blood" && env -u BLOOD_CC "$blood_exe" check .)
(cd "$repo/blood" && env -u BLOOD_CC "$blood_exe" build kvm_fw --emit staticlib \
    -o "$out/blood/libkvm_blood.a" --emit-header "$out/blood/kvm_blood.h")

rt_c="$repo/components/kvm_blood/kvm_blood_rt.c"

cc -std=c11 -Wall -Wextra -O2 -I "$here/.." -I "$out/blood" \
   "$here/test_pin_conflict.c" "$here/../pin_conflict.c" "$rt_c" \
   "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_pin_conflict"
"$out/test_pin_conflict"

cc -std=c11 -Wall -Wextra -O2 -I "$here/../include" -I "$out/blood" \
   "$here/test_usb_budget.c" "$here/../usb_budget.c" "$rt_c" \
   "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_usb_budget"
"$out/test_usb_budget"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" \
   "$here/test_rtc_ffi.c" "$rt_c" "$out/blood/libkvm_blood.a" \
   -lpthread -lm -o "$out/test_rtc_ffi"
"$out/test_rtc_ffi"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_proto/include" \
   "$here/test_proto_ffi.c" "$rt_c" "$out/blood/libkvm_blood.a" \
   -lpthread -lm -o "$out/test_proto_ffi"
"$out/test_proto_ffi"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" \
   "$here/test_tc358743_ffi.c" "$rt_c" "$out/blood/libkvm_blood.a" \
   -lpthread -lm -o "$out/test_tc358743_ffi"
"$out/test_tc358743_ffi"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" \
   "$here/test_rk628_ffi.c" "$rt_c" "$out/blood/libkvm_blood.a" \
   -lpthread -lm -o "$out/test_rk628_ffi"
"$out/test_rk628_ffi"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" \
   "$here/test_lt6911_ffi.c" "$rt_c" "$out/blood/libkvm_blood.a" \
   -lpthread -lm -o "$out/test_lt6911_ffi"
"$out/test_lt6911_ffi"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" \
   "$here/test_vnc_ffi.c" "$rt_c" "$out/blood/libkvm_blood.a" \
   -lpthread -lm -o "$out/test_vnc_ffi"
"$out/test_vnc_ffi"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_display/drivers" \
   "$here/test_display_gfx_ffi.c" "$rt_c" "$out/blood/libkvm_blood.a" \
   -lpthread -lm -o "$out/test_display_gfx_ffi"
"$out/test_display_gfx_ffi"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_sched/include" \
   "$here/../../kvm_sched/test/test_sched_cron.c" "$here/../../kvm_sched/sched_cron.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_sched_cron"
"$out/test_sched_cron"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_runbook/include" \
   "$here/../../kvm_runbook/test/test_runbook_script.c" "$here/../../kvm_runbook/runbook_script.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_runbook_script"
"$out/test_runbook_script"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_regions/include" \
   "$here/../../kvm_regions/test/test_regions.c" "$here/../../kvm_regions/region_core.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_regions"
"$out/test_regions"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_screentext/include" -I "$here/../../kvm_screentext" \
   "$here/../../kvm_screentext/test/test_screentext.c" "$here/../../kvm_screentext/screentext.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_screentext"
"$out/test_screentext" "$here/../../kvm_screentext/fonts/ibm_vga_8x16.bin" \
                       "$here/../../kvm_screentext/fonts/pcdos_cp437_8x16.bin" \
                       "$here/../../kvm_screentext/fonts/uefi_hii_8x19.txt" \
                       "$here/../../kvm_screentext/test/linux_console_1080p.txt"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_web" \
   "$here/../../kvm_web/test/test_totp.c" "$here/../../kvm_web/totp.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_totp"
"$out/test_totp"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_web" \
   "$here/../../kvm_web/test/test_fw_version.c" "$here/../../kvm_web/fw_version.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_fw_version"
"$out/test_fw_version"

wg_dir="$repo/third_party/microlink/components/microlink/components/wireguard_lwip/src"
if [ -f "$wg_dir/crypto/refc/chacha20.c" ]; then
    cc -std=c11 -O2 -w -c "$wg_dir/crypto/refc/chacha20.c" -o "$out/chacha20.o"
    cc -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -O2 -I "$out/blood" \
       -I "$here/../../kvm_net/include" -I "$wg_dir/crypto/refc" \
       "$here/../../kvm_net/test/test_awg.c" "$here/../../kvm_net/kvm_awg.c" \
       "$out/chacha20.o" "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_awg"
    "$out/test_awg"
fi

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_atx/include" \
   "$here/../../kvm_atx/test/test_kvmsw_expand.c" "$here/../../kvm_atx/kvmsw_expand.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_kvmsw_expand"
"$out/test_kvmsw_expand"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_hid/include" \
   "$here/../../kvm_hid/test/test_mmc.c" "$here/../../kvm_hid/mmc.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_mmc"
"$out/test_mmc"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_notify" \
   "$here/../../kvm_notify/test/test_tg_chats.c" "$here/../../kvm_notify/tg_chats.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_tg_chats"
"$out/test_tg_chats"

cc -std=gnu11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_webrtc" -I "$here/../../kvm_webrtc/test" \
   "$here/../../kvm_webrtc/test/test_webrtc.c" "$here/../../kvm_webrtc/test/host_crypto.c" \
   "$here/../../kvm_webrtc/srtp.c" "$here/../../kvm_webrtc/stun.c" "$here/../../kvm_webrtc/rtp_h264.c" \
   "$here/../../kvm_webrtc/sdp.c" "$here/../../kvm_webrtc/sps_patch.c" "$here/../../kvm_webrtc/sctp.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_webrtc"
"$out/test_webrtc"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_record/include" \
   "$here/../../kvm_record/test/test_ts_mux.c" "$here/../../kvm_record/ts_mux.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_ts_mux"
"$out/test_ts_mux"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_record/include" \
   "$here/../../kvm_record/test/test_ts_to_mp4.c" "$here/../../kvm_record/ts_to_mp4.c" \
   "$here/../../kvm_record/ts_mux.c" "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_ts_to_mp4"
"$out/test_ts_to_mp4"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_record/include" \
   "$here/../../kvm_record/test/test_keylog.c" "$here/../../kvm_record/keylog.c" \
   "$here/../../kvm_record/keymap_layouts.c" "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_keylog"
"$out/test_keylog"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_record/include" \
   "$here/../../kvm_record/test/test_frame_ring.c" "$here/../../kvm_record/frame_ring.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_frame_ring"
"$out/test_frame_ring"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" \
   "$here/../../kvm_hid/test/test_usb_net_retry.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_usb_net_retry"
"$out/test_usb_net_retry"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" \
   "$here/test_auth_storage_ffi.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_auth_storage_ffi"
"$out/test_auth_storage_ffi"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../video_pipeline" \
   "$here/../../video_pipeline/test/test_fps_gate.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_fps_gate"
"$out/test_fps_gate"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../video_pipeline" \
   "$here/../../video_pipeline/test/test_capture_flat.c" \
   "$here/../../video_pipeline/capture_flat_scan.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_capture_flat"
"$out/test_capture_flat"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../video_pipeline" \
   "$here/../../video_pipeline/test/test_h264_sps.c" \
   "$here/../../video_pipeline/h264_sps.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_h264_sps"
"$out/test_h264_sps"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../video_pipeline" \
   "$here/../../video_pipeline/test/test_capture_dirty.c" \
   "$here/../../video_pipeline/capture_dirty.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_capture_dirty"
"$out/test_capture_dirty"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_usb_video" \
   "$here/../../kvm_usb_video/test/test_usb_video_h264.c" \
   "$here/../../kvm_usb_video/usb_video_h264.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_usb_video_h264"
"$out/test_usb_video_h264"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_media" \
   "$here/../../kvm_media/test/test_cache.c" \
   "$here/../../kvm_media/media_cache.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_media_cache"
"$out/test_media_cache"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/stub" -I "$here/../../kvm_net/include" \
   "$here/../../kvm_net/test/test_vpn_wake.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_vpn_wake"
"$out/test_vpn_wake"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_web" \
   "$here/../../kvm_web/test/test_net_health.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_net_health"
"$out/test_net_health"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" \
   "$here/test_notify_push_hid_ffi.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_notify_push_hid_ffi"
"$out/test_notify_push_hid_ffi"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_vnc" \
   "$here/../../kvm_vnc/test/test_vencrypt.c" "$here/../../kvm_vnc/vencrypt_protocol.c" \
   "$rt_c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_vencrypt"
"$out/test_vencrypt"

# Set means meant: a job that names a cJSON must not skip these quietly, nor
# compile any other cJSON than the one the firmware ships.
if [ -n "${CJSON_DIR+set}" ]; then
    cjson=$CJSON_DIR
    if [ -z "$cjson" ] || ! "$here/../../../tools/fetch-cjson.sh" --check "$cjson" >/dev/null; then
        echo "profiles: CJSON_DIR='$cjson' is not the firmware's cJSON (tools/fetch-cjson.sh fetches it; unset CJSON_DIR to use a firmware build's)" >&2
        exit 1
    fi
else
    cjson=$here/../../../managed_components/espressif__cjson/cJSON
fi
if [ -f "$cjson/cJSON.c" ] && [ -f "$cjson/cJSON.h" ]; then
    cc -std=gnu11 -pthread -Wall -Wextra -O2 -I "$here/stub" -I "$here/.." -I "$here/../include" \
       -I "$out/blood" -I "$here/../../kvm_board/include" -I "$cjson" \
       "$here/test_profiles.c" "$here/fake_nvs.c" "$here/../kvm_settings.c" \
       "$here/../kvm_settings_table.c" "$here/../kvm_profiles.c" "$here/../profile_match.c" \
       "$here/../pin_conflict.c" "$here/../usb_budget.c" "$rt_c" "$cjson/cJSON.c" \
       "$out/blood/libkvm_blood.a" -lm -o "$out/test_profiles"
    "$out/test_profiles"

    cc -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_web" -I "$cjson" \
       "$here/../../kvm_web/test/test_oidc.c" "$here/../../kvm_web/oidc.c" \
       "$here/../../kvm_web/oidc_client.c" "$rt_c" "$cjson/cJSON.c" \
       "$out/blood/libkvm_blood.a" -lcrypto -lpthread -lm -o "$out/test_oidc"
    "$out/test_oidc"

    cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_web" -I "$cjson" \
       "$here/../../kvm_web/test/test_mcp_rpc.c" "$here/../../kvm_web/mcp_rpc.c" \
       "$rt_c" "$cjson/cJSON.c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_mcp_rpc"
    "$out/test_mcp_rpc"

    cc -std=gnu11 -pthread -Wall -Wextra -O2 -I "$out/blood" \
       -I "$here/../../kvm_web/test/url_stub" -I "$here/../../kvm_web" \
       -I "$here/../../kvm_web/include" -I "$here/../../kvm_media/include" \
       "$here/../../kvm_web/test/test_url_media.c" "$here/../../kvm_web/url_media.c" \
       "$rt_c" "$out/blood/libkvm_blood.a" -lm -o "$out/test_url_media"
    "$out/test_url_media"

    cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$here/../../kvm_usb_video" -I "$cjson" \
       "$here/../../kvm_usb_video/test/test_usb_video_info.c" \
       "$here/../../kvm_usb_video/usb_video_info.c" \
       "$rt_c" "$cjson/cJSON.c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_usb_video_info"
    "$out/test_usb_video_info"

    cc -std=gnu11 -pthread -Wall -Wextra -O2 -I "$here/stub" -I "$here/.." -I "$here/../include" \
       -I "$out/blood" -I "$here/../../kvm_board/include" -I "$here/../../kvm_web" -I "$cjson" \
       "$here/../../kvm_web/test/test_net_snap.c" "$here/../../kvm_web/net_snap.c" \
       "$here/fake_nvs.c" "$here/../kvm_settings.c" "$here/../kvm_settings_table.c" \
       "$here/../kvm_profiles.c" "$here/../profile_match.c" "$here/../pin_conflict.c" \
       "$here/../usb_budget.c" "$rt_c" "$cjson/cJSON.c" \
       "$out/blood/libkvm_blood.a" -lm -o "$out/test_net_snap"
    "$out/test_net_snap"
else
    echo "profiles: skipped, no cJSON at $cjson (build the firmware once, or set CJSON_DIR)"
fi
