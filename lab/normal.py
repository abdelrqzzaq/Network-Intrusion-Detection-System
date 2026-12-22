"""Ordinary traffic: page loads, DNS lookups and pings, from one client.

    python normal.py --target 172.30.0.20 --seconds 300 --seed 1 --profile everyday

`everyday` is browsing, lookups and an occasional ping.
`awkward` adds harmless traffic that looks a little like an attack: a monitor
pinging several times a second, a client making many small transfers on
different ports, and a content network that uses unique host names.
"""
import argparse
import http.client
import random
import socket
import subprocess
import threading
import time
from pathlib import Path

import guard

STOP_FILE = Path("/tmp/stop-normal-traffic")
SITES = ["news", "shop", "mail", "maps", "video", "bank", "wiki", "games", "travel", "weather", "music", "school"]
HOSTS = ["www", "api", "static", "img", "login", "m", "cdn", "assets-eu-west-1", "fonts",
         "media-prod-eu-west-1-static-assets.cdn.images", "d3a7f0c19be24.edge"]


def lookup(target, name, qtype="A"):
    from scapy.layers.dns import DNS, DNSQR
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(1)
        s.sendto(bytes(DNS(id=random.randrange(65536), rd=1, qd=DNSQR(qname=name, qtype=qtype))), (target, 53))
        try:
            s.recv(2048)
        except TimeoutError:
            pass


def fetch(target, port):
    try:
        connection = http.client.HTTPConnection(target, port, timeout=3)
        connection.request("GET", "/")
        connection.getresponse().read()
        connection.close()
    except OSError:
        pass  # the target may be busy during a flood


def browse(target, rng, stop):
    while not stop.wait(rng.expovariate(1 / 4)):
        site = rng.choice(SITES)
        for host in rng.sample(HOSTS, rng.randint(1, 6)):
            name = f"{host}.{site}.example"
            lookup(target, name)
            if rng.random() < 0.5:
                lookup(target, name, "AAAA")
        port = rng.choices([443, 80, 8080], [8, 2, 1])[0]
        loads = [threading.Thread(target=fetch, args=(target, port)) for _ in range(rng.randint(1, 6))]
        for t in loads:
            t.start()
        for t in loads:
            t.join()


def occasional_ping(target, rng, stop):
    while not stop.wait(rng.uniform(5, 40)):
        subprocess.run(["ping", "-c", str(rng.randint(3, 10)), target], stdout=subprocess.DEVNULL)


def monitor_ping(target, rng, stop):
    """A latency monitor, a few pings a second in bursts."""
    while not stop.wait(rng.uniform(10, 30)):
        gap = rng.choice([0.5, 0.33, 0.25])
        subprocess.run(["ping", "-i", str(gap), "-c", str(int(15 / gap)), target], stdout=subprocess.DEVNULL)


def many_transfers(target, rng, stop):
    """Like passive FTP: every file uses a new port."""
    while not stop.wait(rng.uniform(20, 60)):
        for port in rng.sample(range(20000, 20100), rng.randint(5, 20)):
            fetch(target, port)
            if stop.wait(rng.uniform(0.5, 3)):
                return


def unique_hosts(target, rng, stop):
    """A content network with one host name per object."""
    while not stop.wait(rng.uniform(20, 60)):
        for _ in range(rng.randint(10, 45)):
            lookup(target, f"{rng.randbytes(rng.choice([4, 8, 16])).hex()}.objects.cloudstore.example")
            if stop.wait(rng.uniform(0.05, 1)):
                return


PROFILES = {
    "everyday": [browse, occasional_ping],
    "awkward": [browse, occasional_ping, monitor_ping, many_transfers, unique_hosts],
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--seconds", type=float, required=True)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--profile", choices=PROFILES, default="everyday")
    args = parser.parse_args()
    target = guard.check_target(args.target)
    STOP_FILE.unlink(missing_ok=True)
    stop, end = threading.Event(), time.monotonic() + args.seconds
    workers = [threading.Thread(target=job, args=(target, random.Random(f"{job.__name__}-{args.seed}"), stop))
               for job in PROFILES[args.profile]]
    for w in workers:
        w.start()
    while time.monotonic() < end and not STOP_FILE.exists():
        time.sleep(0.2)
    stop.set()
    for w in workers:
        w.join()


if __name__ == "__main__":
    main()
