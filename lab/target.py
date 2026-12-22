"""The lab target: a small web server, a DNS server that answers anything, and some spare open ports."""
import asyncio
import random

from scapy.layers.dns import DNS, DNSRR

WEB_PORTS = (80, 443, 8080)
TRANSFER_PORTS = range(20000, 20100)  # stands in for passive FTP data ports


def answer(query):
    q = DNS(query)
    name = q.qd[0].qname
    return bytes(DNS(id=q.id, qr=1, rd=1, ra=1, qd=q.qd, an=DNSRR(rrname=name, type="A", ttl=60, rdata="172.30.0.20")))


class DnsUdp(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        self.transport.sendto(answer(data), peer)


async def dns_tcp(reader, writer):
    try:
        size = int.from_bytes(await reader.readexactly(2), "big")
        reply = answer(await reader.readexactly(size))
        writer.write(len(reply).to_bytes(2, "big") + reply)
        await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


async def web(reader, writer):
    try:
        await reader.readuntil(b"\r\n\r\n")
        body = b"x" * random.randint(200, 6000)
        writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
        pass
    finally:
        writer.close()


async def main():
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(DnsUdp, local_addr=("0.0.0.0", 53))
    await asyncio.start_server(dns_tcp, "0.0.0.0", 53)
    for port in (*WEB_PORTS, *TRANSFER_PORTS):
        await asyncio.start_server(web, "0.0.0.0", port)
    await asyncio.Event().wait()


asyncio.run(main())
