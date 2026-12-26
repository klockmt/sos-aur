"""What a build can reach: listeners, and the attempts to get to them.

probe.py serve WHO [LOG]  TCP and UDP on every address, IPv4 and IPv6, each
                          answering WHO; the machine called "host" also has an
                          abstract socket and joins a multicast group, and every
                          datagram it receives is written to LOG.
probe.py dns ADDRESS      answers every query for an IPv4 address with 192.0.2.53.
probe.py try ADDRESS...   one line for each address, then the abstract socket,
                          a name lookup and the interfaces.
"""

import select
import socket
import struct
import sys

PORT = 8123
ABSTRACT = "\0sos-probe"
GROUP = "224.0.0.251"
TIMEOUT = 2.0


def listeners(who):
    tcp = socket.create_server(
        ("::", PORT), family=socket.AF_INET6, dualstack_ipv6=True
    )
    v4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    v4.bind(("0.0.0.0", PORT))
    v6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    v6.bind(("::", PORT))
    if who != "host":
        return [tcp, v4, v6]
    member = socket.inet_aton(GROUP) + socket.inet_aton("10.77.0.1")
    v4.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, member)
    abstract = socket.socket(socket.AF_UNIX)
    abstract.bind(ABSTRACT)
    abstract.listen()
    return [tcp, v4, v6, abstract]


def answer_tcp(server, who):
    connection, _ = server.accept()
    try:
        connection.sendall(who.encode())
    except OSError:
        # The peer gave up first; keep listening for the next one.
        pass
    connection.close()


def serve(who, log=None):
    sockets = listeners(who)
    print("ready", flush=True)
    while True:
        for ready in select.select(sockets, [], [])[0]:
            if ready.type == socket.SOCK_STREAM:
                answer_tcp(ready, who)
                continue
            data, peer = ready.recvfrom(100)
            if log:
                with open(log, "a") as out:
                    out.write(f"{peer[0]} {data!r}\n")
            ready.sendto(who.encode(), peer)


def answer(query):
    end = query.index(b"\0", 12) + 5
    wanted = struct.unpack("!H", query[end - 4 : end - 2])[0]
    count = 1 if wanted == 1 else 0
    header = query[:2] + b"\x81\x80" + query[4:6]
    reply = header + struct.pack("!H", count) + b"\0\0\0\0" + query[12:end]
    record = b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + socket.inet_aton("192.0.2.53")
    return reply + record * count


def dns(address):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((address, 53))
    while True:
        query, peer = server.recvfrom(512)
        server.sendto(answer(query), peer)


def family(address):
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def over_tcp(address):
    try:
        with socket.create_connection((address, PORT), timeout=TIMEOUT) as peer:
            return peer.recv(20).decode()
    except OSError:
        return "no"


def over_udp(address):
    peer = socket.socket(family(address), socket.SOCK_DGRAM)
    peer.settimeout(TIMEOUT)
    try:
        peer.sendto(b"ping", (address, PORT))
        return peer.recvfrom(20)[0].decode()
    except OSError:
        return "no"


def abstract_socket():
    peer = socket.socket(socket.AF_UNIX)
    try:
        peer.connect(ABSTRACT)
        return "yes"
    except OSError:
        return "no"


def lookup():
    try:
        found = socket.getaddrinfo("probe.example", 80, socket.AF_INET)
        return found[0][4][0]
    except OSError:
        return "no"


def attempts(addresses):
    for address in addresses:
        print(f"{address} tcp={over_tcp(address)} udp={over_udp(address)}")
    print(f"abstract={abstract_socket()}")
    print(f"resolved={lookup()}")
    print("interfaces=" + " ".join(name for _, name in socket.if_nameindex()))


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    if command == "serve":
        serve(*args)
    elif command == "dns":
        dns(*args)
    else:
        attempts(args)
