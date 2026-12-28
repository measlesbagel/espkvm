#!/bin/sh
# Build and run the host Blood test suites and stateful C integration suites.
# Pure-logic unit & property tests live directly in Blood (`blood test`); the
# C suites here verify stateful `kvm_fw` modules (NVS/settings/profiles, OIDC,
# MCP JSON-RPC, URL virtual media, network snapshot rollback, and screentext
# golden bitmap fixtures) plus the generated `kvm_blood.h` ABI.
set -e
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

blood_exe=${BLOOD:-blood}
mkdir -p "$out/blood"
(cd "$repo" && env -u BLOOD_CC "$blood_exe" check . && env -u BLOOD_CC "$blood_exe" lint . && env -u BLOOD_CC "$blood_exe" test)
(cd "$repo/blood" && env -u BLOOD_CC "$blood_exe" check . && env -u BLOOD_CC "$blood_exe" lint . && env -u BLOOD_CC "$blood_exe" test)
(cd "$repo/blood" && env -u BLOOD_CC "$blood_exe" build kvm_fw --emit staticlib \
    -o "$out/blood/libkvm_blood.a" --emit-header "$out/blood/kvm_blood.h")

rt_dir="$repo/components/kvm_blood"
rt_srcs="$rt_dir/kvm_rt_core.c $rt_dir/kvm_rt_sys.c $rt_dir/kvm_rt_net.c $rt_dir/kvm_rt_tls_ws.c $rt_dir/kvm_rt_boot_http.c $rt_dir/kvm_rt_host_stubs.c"

cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$rt_dir" -I "$here/../../kvm_screentext/include" -I "$here/../../kvm_screentext" \
   "$here/../../kvm_screentext/test/test_screentext.c" \
   $rt_srcs "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_screentext"
"$out/test_screentext" "$here/../../kvm_screentext/fonts/ibm_vga_8x16.bin" \
                       "$here/../../kvm_screentext/fonts/pcdos_cp437_8x16.bin" \
                       "$here/../../kvm_screentext/fonts/uefi_hii_8x19.txt" \
                       "$here/../../kvm_screentext/test/linux_console_1080p.txt"

cc -std=gnu11 -pthread -Wall -Wextra -O2 -I "$out/blood" -I "$rt_dir" \
   -I "$here/../../kvm_web/test/url_stub" -I "$here/../../kvm_web" \
   -I "$here/../../kvm_web/include" -I "$here/../../kvm_media/include" \
   "$here/../../kvm_web/test/test_url_media.c" "$here/../../kvm_web/test/url_stub/url_rt_bridge.c" \
   $rt_srcs "$out/blood/libkvm_blood.a" -lm -o "$out/test_url_media"
"$out/test_url_media"

if [ -n "${CJSON_DIR+set}" ]; then
    cjson=$CJSON_DIR
    if [ -z "$cjson" ] || ! "$here/../../../tools/fetch-cjson.sh" --check "$cjson" >/dev/null; then
        echo "profiles: CJSON_DIR='$cjson' is not the firmware's cJSON" >&2
        exit 1
    fi
else
    cjson=$here/../../../managed_components/espressif__cjson/cJSON
    if [ ! -f "$cjson/cJSON.c" ]; then
        cjson=$here/../../../.cjson
    fi
fi
if [ -f "$cjson/cJSON.c" ] && [ -f "$cjson/cJSON.h" ]; then
    cc -std=gnu11 -pthread -Wall -Wextra -O2 -I "$here/stub" -I "$here/.." -I "$here/../include" \
       -I "$out/blood" -I "$rt_dir" -I "$here/../../kvm_board/include" -I "$cjson" \
       "$here/test_profiles.c" "$here/fake_nvs.c" "$here/cfg_rt_bridge.c" \
       $rt_srcs "$cjson/cJSON.c" \
       "$out/blood/libkvm_blood.a" -lm -o "$out/test_profiles"
    "$out/test_profiles"

    cc -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -O2 -I "$out/blood" -I "$rt_dir" -I "$here/../../kvm_web" -I "$cjson" \
       "$here/../../kvm_web/test/test_oidc.c" "$here/../../kvm_web/test/oidc_rt_bridge.c" \
       $rt_srcs "$cjson/cJSON.c" \
       "$out/blood/libkvm_blood.a" -lcrypto -lpthread -lm -o "$out/test_oidc"
    "$out/test_oidc"

    cc -std=c11 -Wall -Wextra -O2 -I "$out/blood" -I "$rt_dir" -I "$here/../../kvm_web" -I "$cjson" \
       "$here/../../kvm_web/test/test_mcp_rpc.c" \
       $rt_srcs "$cjson/cJSON.c" "$out/blood/libkvm_blood.a" -lpthread -lm -o "$out/test_mcp_rpc"
    "$out/test_mcp_rpc"

    cc -std=gnu11 -pthread -Wall -Wextra -O2 -I "$here/stub" -I "$here/.." -I "$here/../include" \
       -I "$out/blood" -I "$rt_dir" -I "$here/../../kvm_board/include" -I "$here/../../kvm_web" -I "$cjson" \
       "$here/../../kvm_web/test/test_net_snap.c" \
       "$here/fake_nvs.c" "$here/cfg_rt_bridge.c" \
       $rt_srcs "$cjson/cJSON.c" \
       "$out/blood/libkvm_blood.a" -lm -o "$out/test_net_snap"
    "$out/test_net_snap"
else
    echo "profiles: skipped, no cJSON at $cjson (set CJSON_DIR or run tools/fetch-cjson.sh)"
fi
