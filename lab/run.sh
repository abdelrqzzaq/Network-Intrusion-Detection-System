#!/usr/bin/env bash
# One recorded run: background traffic, one attack (or none), a pcap and the ground truth.
#   lab/run.sh SCENARIO [SEED] [PROFILE] [SECONDS]
# SCENARIO is an attack name, or "normal" for ordinary traffic only.
set -euo pipefail
cd "$(dirname "$0")"
scenario=$1 seed=${2:-0} profile=${3:-everyday} seconds=${4:-60}
net=${LAB_NET:-172.30.0}
name=${RUN_NAME:-$(date +%Y%m%d-%H%M%S)-$scenario-$seed}
dir=../runs/$name
[ ! -e "$dir" ] || { echo "runs/$name already exists" >&2; exit 1; }
[ -n "$(docker compose ps -q --status running sensor)" ] || { echo "The lab is not running. Start it with: make lab-up" >&2; exit 1; }
mkdir -p "$dir"

docker compose exec -T sensor sh /lab/record.sh "/runs/$name" "$(id -u):$(id -g)" & recorder=$!
trap 'touch "$dir/stop"; wait $recorder; exit 1' ERR INT TERM
until [ -e "$dir/ready" ]; do kill -0 $recorder; sleep 0.2; done

# A sensor that has been up for a while has already seen this normal ARP exchange.
docker compose exec -T client ip neigh flush all

if [ "$scenario" = normal ]; then
  docker compose exec -T client python normal.py --target "$net.20" --seconds "$seconds" --seed "$seed" --profile "$profile"
  : >"$dir/truth.jsonl"
else
  docker compose exec -T client python normal.py --target "$net.20" --seconds 600 --seed "$seed" --profile "$profile" & noise=$!
  sleep 10
  docker compose exec -T attacker python attack.py "$scenario" --target "$net.20" --seed "$seed" >"$dir/truth.jsonl"
  sleep 5
  docker compose exec -T client touch /tmp/stop-normal-traffic
  wait $noise
fi

trap - ERR INT TERM
touch "$dir/stop"
wait $recorder
echo "runs/$name: $(cat "$dir/truth.jsonl" | wc -l) attack, $(grep -c '"status": "open"' "$dir/alerts.jsonl" || true) alerts"
