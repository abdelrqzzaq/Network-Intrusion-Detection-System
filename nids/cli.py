"""nids live --iface eth0 | nids pcap capture.pcap

Alerts go to standard output as JSON Lines. Everything else goes to standard error.
"""
import argparse
import signal
import subprocess
import sys

from scapy.all import PcapReader
from scapy.error import Scapy_Exception

from nids import config
from nids.engine import Engine

# tcpdump captures for us. Scapy's own live capture lost two thirds of the packets
# in a fast lab scan, because it can't buffer while Python is busy.
CAPTURE_BUFFER_KB = 32768


def _say(message):
    print(f"nids: {message}", file=sys.stderr, flush=True)


def _live(iface, engine):
    command = ["tcpdump", "-i", iface, "-n", "-s", "0", "-U", "-B", str(CAPTURE_BUFFER_KB), "-w", "-"]
    try:
        capture = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        raise OSError("live capture needs tcpdump, which is not installed") from None
    # Stopping ends the capture; the loop below then finishes what is already buffered.
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: capture.terminate())
    try:
        with PcapReader(capture.stdout) as packets:  # returns once tcpdump is listening
            _say(f"watching {iface}; press Ctrl+C to stop")
            for pkt in packets:
                engine.process(pkt)
    except Scapy_Exception:
        capture.wait()
        raise OSError(capture.stderr.read().decode(errors="replace").strip() or "tcpdump failed") from None
    finally:
        capture.terminate()
    for line in capture.stderr.read().decode(errors="replace").splitlines():
        if "dropped" in line:
            _say(line)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="nids", description="Small network intrusion detection system.")
    parser.add_argument("--config", help="TOML file that overrides the default thresholds")
    commands = parser.add_subparsers(dest="command", required=True)
    live = commands.add_parser("live", help="watch an interface (needs root and tcpdump)")
    live.add_argument("--iface", required=True, help='interface to watch, or "any"')
    pcap = commands.add_parser("pcap", help="read a saved capture (no root needed)")
    pcap.add_argument("file")
    args = parser.parse_args(argv)

    try:
        settings = config.load(args.config)
    except (OSError, ValueError) as error:
        _say(f"bad config: {error}")
        return 2

    engine = Engine(settings, lambda alert: print(alert.to_json(), flush=True))
    status = 0
    try:
        if args.command == "pcap":
            with PcapReader(args.file) as packets:
                for pkt in packets:
                    engine.process(pkt)
        else:
            _live(args.iface, engine)
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, Scapy_Exception) as error:
        _say(f"cannot read packets: {error}")
        status = 1
    engine.finish()
    _say(f"{engine.packets} packets, {engine.errors} detector errors")
    return status
