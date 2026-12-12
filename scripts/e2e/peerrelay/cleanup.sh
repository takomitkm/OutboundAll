#!/bin/bash
# Tear down a Peer Relay E2E run using ONLY its ownership manifest. Never
# touches resources not recorded by the matching setup.sh run.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/common.sh"
prereqs_base
cleanup_run
exit $?
