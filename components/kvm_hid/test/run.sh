#!/bin/sh
# Host tests for kvm_hid (MMC-6 replies live in Blood via kvm_blood.a).
set -e
here=$(cd "$(dirname "$0")" && pwd)
exec "$here/../../kvm_config/test/run.sh"
