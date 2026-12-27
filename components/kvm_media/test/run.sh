#!/bin/sh
# Run the media cache host tests via the workspace Blood test harness.
set -e
here=$(cd "$(dirname "$0")" && pwd)
exec "$here/../../kvm_config/test/run.sh"
