#!/usr/bin/env bash
# Records many runs side by side, each in its own copy of the lab.
#   lab/collect.sh PLAN OUT [PARALLEL]
# Each PLAN line is: NAME SCENARIO SEED PROFILE SECONDS. Lines starting with # are skipped.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
plan=$(realpath "$1") out=$(realpath -m "$2") parallel=${3:-8}
mkdir -p "$out"

one() {
  number=$1 name=$2 scenario=$3 seed=$4 profile=$5 seconds=$6
  [ -e "$out/$name.pcap.gz" ] && return
  export LAB_NAME=nids-lab-$number LAB_NET=172.30.$number RUN_NAME=collect-$name
  compose() { docker compose -f "$root/lab/docker-compose.yml" "$@"; }
  trap 'compose down -t 0 >/dev/null 2>&1' EXIT
  compose up -d --wait >/dev/null 2>&1
  "$root/lab/run.sh" "$scenario" "$seed" "$profile" "$seconds" 2>/dev/null
  run=$root/runs/$RUN_NAME
  grep -q "^nids: 0 packets dropped" "$run/nids.log" || echo "$name: live sensor dropped packets"
  cp "$run/truth.jsonl" "$out/$name.truth.jsonl"
  gzip -9nc "$run/capture.pcap" >"$out/$name.pcap.gz"
}
export -f one
export root out

grep -v '^#' "$plan" | grep . | nl -w1 -s' ' | xargs -P "$parallel" -L 1 bash -c 'set -euo pipefail; one "$@"' _
