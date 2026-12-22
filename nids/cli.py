"""nids live --iface eth0 | nids pcap capture.pcap

Alerts go to standard output as JSON Lines. Everything else goes to standard error.
"""
import argparse
import sys

from scapy.all import PcapReader, sniff
from scapy.error import Scapy_Exception

from nids import config
from nids.engine import Engine


def _say(message):
    print(f"nids: {message}", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="nids", description="Small network intrusion detection system.")
    parser.add_argument("--config", help="TOML file that overrides the default thresholds")
    commands = parser.add_subparsers(dest="command", required=True)
    live = commands.add_parser("live", help="watch an interface (needs root)")
    live.add_argument("--iface", action="append", required=True, help="interface to watch; repeat for more")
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
            _say(f"watching {', '.join(args.iface)}; press Ctrl+C to stop")
            sniff(iface=args.iface, prn=engine.process, store=False)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        _say("permission denied; live capture needs root")
        status = 1
    except (OSError, ValueError, Scapy_Exception) as error:
        _say(f"cannot read packets: {error}")
        status = 1
    engine.finish()
    _say(f"{engine.packets} packets, {engine.errors} detector errors")
    return status
