#!/bin/sh
# Runs in the sensor container. Saves packets and live alerts until DIR/stop appears.
dir=$1 owner=$2
tcpdump -i eth0 -U -w "$dir/capture.pcap" 2>"$dir/tcpdump.log" & dump=$!
python -m nids live --iface eth0 >"$dir/alerts.jsonl" 2>"$dir/nids.log" & nids=$!
until [ -s "$dir/capture.pcap" ] && grep -q watching "$dir/nids.log"; do sleep 0.2; done
sleep 1
touch "$dir/ready"
until [ -e "$dir/stop" ]; do sleep 0.2; done
kill -TERM $dump $nids
wait $dump $nids
rm "$dir/ready" "$dir/stop"
chown -R "$owner" "$dir"
