"""A small authoritative DNS lab, isolated to IPv4 loopback."""
import argparse
import ipaddress
import json
import re
import secrets
import socket
import struct
from pathlib import Path

LOOPBACK = "127.0.0.1"
MAX_MESSAGE = 512
HEADER = struct.Struct("!6H")
RR = struct.Struct("!HHIH")
TYPES = {"A": 1, "AAAA": 28}
RCODES = {0: "NOERROR", 1: "FORMERR", 4: "NOTIMP", 5: "REFUSED", 3: "NXDOMAIN"}
LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\Z")


def encode_name(name):
    """Return the wire form of a simple ASCII hostname."""
    if not isinstance(name, str):
        raise ValueError("expected a DNS name string")
    if name == ".":
        return b"\0"
    labels = name.removesuffix(".").split(".")
    if not all(LABEL.fullmatch(label) for label in labels):
        raise ValueError("invalid DNS hostname")
    wire = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\0"
    if len(wire) > 255:
        raise ValueError("DNS name is too long")
    return wire


def read_question(message):
    labels, offset = [], HEADER.size
    while offset < len(message):
        length = message[offset]
        offset += 1
        if length == 0:
            if len(message) < offset + 4:
                break
            name = ".".join(labels).lower() + "."
            encode_name(name)
            code, qclass = struct.unpack_from("!HH", message, offset)
            return name, code, qclass, offset + 4
        if length > 63 or length > len(message) - offset:
            break
        labels.append(message[offset:offset + length].decode("ascii"))
        offset += length
    raise ValueError("truncated or unsupported DNS question")


def load_zone(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"zone", "ttl", "records"}:
        raise ValueError("zone file requires zone, ttl and records")
    zone = data["zone"]
    encode_name(zone)
    zone = zone.lower().removesuffix(".") + "."
    if zone == "test." or not zone.endswith(".test."):
        raise ValueError("use a zone below .test")
    ttl = data["ttl"]
    if type(ttl) is not int or not 0 <= ttl <= 86400:
        raise ValueError("ttl must be an integer from 0 to 86400")
    rows = data["records"]
    if not isinstance(rows, list) or len(rows) > 50:
        raise ValueError("records must be a list with at most 50 entries")
    records = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"name", "type", "address"}:
            raise ValueError("record requires name, type and address")
        name, kind = row["name"], row["type"]
        encode_name(name)
        name = name.lower().removesuffix(".") + "."
        if name != zone and not name.endswith("." + zone):
            raise ValueError(f"record outside {zone}: {name}")
        if kind not in ("A", "AAAA") or not isinstance(row["address"], str):
            raise ValueError("record requires A or AAAA and an IP address string")
        address = ipaddress.ip_address(row["address"])
        if address.version != (4 if kind == "A" else 6) or getattr(address, "scope_id", None):
            raise ValueError("record type and address do not match")
        entries = records.setdefault(name, {}).setdefault(TYPES[kind], [])
        if address.packed in entries or len(entries) >= 4:
            raise ValueError("duplicate or more than four addresses in one record set")
        entries.append(address.packed)
        # Include empty non-terminals so a known parent can return NODATA.
        parent = name
        while parent != zone:
            parent = parent.split(".", 1)[1]
            records.setdefault(parent, {})
    records.setdefault(zone, {})
    return zone, ttl, records


def answer(message, zone, ttl, records):
    if not HEADER.size <= len(message) <= MAX_MESSAGE:
        return None
    ident, flags, qd, an, ns, ar = HEADER.unpack_from(message)
    if flags & 0x8000:  # Ignore QR=1 messages, even on loopback.
        return None
    response_flags = 0x8000 | (flags & 0x7900)  # echo opcode and RD, never claim RA
    if flags & 0x7800:
        return HEADER.pack(ident, response_flags | 4, 0, 0, 0, 0)
    try:
        if (qd, an, ns, ar) != (1, 0, 0, 0):
            raise ValueError("expected a single, plain DNS question")
        name, kind, qclass, end = read_question(message)
        if end != len(message):
            raise ValueError("unexpected trailing data")
    except ValueError:
        return HEADER.pack(ident, response_flags | 1, 0, 0, 0, 0)
    rcode, addresses = 0, []
    if qclass != 1 or (name != zone and not name.endswith("." + zone)):
        rcode = 5
    else:
        response_flags |= 0x0400
        if name not in records:
            rcode = 3
        else:
            addresses = records[name].get(kind, [])
    records_wire = b"".join(b"\xc0\x0c" + RR.pack(kind, 1, ttl, len(addr)) + addr for addr in addresses)
    response = HEADER.pack(ident, response_flags | rcode, 1, len(addresses), 0, 0) + message[12:end] + records_wire
    if len(response) > MAX_MESSAGE:
        return HEADER.pack(ident, response_flags | 0x0200, 1, 0, 0, 0) + message[12:end]
    return response


def serve(zone_path, port):
    config = load_zone(zone_path)
    if port != 0 and not 1024 <= port <= 65535:
        raise ValueError("listen port must be 0 (automatic) or 1024–65535")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind((LOOPBACK, port))
        print(f"READY {LOOPBACK}:{listener.getsockname()[1]} zone={config[0]}", flush=True)
        while True:
            request, source = listener.recvfrom(MAX_MESSAGE + 1)
            response = answer(request, *config)
            if response is not None:
                listener.sendto(response, source)


def query(name, kind, port):
    if not 1024 <= port <= 65535:
        raise ValueError("query port must be 1024–65535")
    ident = secrets.randbelow(65536)
    question = encode_name(name) + struct.pack("!HH", TYPES[kind], 1)
    packet = HEADER.pack(ident, 0, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.connect((LOOPBACK, port))
        client.send(packet)
        message = client.recv(MAX_MESSAGE + 1)
    if not HEADER.size <= len(message) <= MAX_MESSAGE:
        raise ValueError("unsupported response length")
    rid, flags, qd, count, ns, ar = HEADER.unpack_from(message)
    if rid != ident or not flags & 0x8000 or flags & 0x0200 or (qd, ns, ar) != (1, 0, 0):
        raise ValueError("unexpected response header")
    offset = HEADER.size + len(question)
    if message[HEADER.size:offset] != question:
        raise ValueError("response question does not match")
    result = []
    for _ in range(count):
        if len(message) < offset + 2 + RR.size or message[offset:offset + 2] != b"\xc0\x0c":
            raise ValueError("unsupported lab record encoding")
        code, cls, ttl, size = RR.unpack_from(message, offset + 2)
        offset += 2 + RR.size
        if code != TYPES[kind] or cls != 1 or size != (4 if kind == "A" else 16) or len(message) < offset + size:
            raise ValueError("unexpected address in answer")
        result.append({"address": str(ipaddress.ip_address(message[offset:offset + size])), "ttl": ttl})
        offset += size
    if offset != len(message):
        raise ValueError("unexpected data in answer")
    rcode = flags & 15
    return {"name": name.lower().removesuffix(".") + ".", "type": kind,
            "status": RCODES.get(rcode, f"RCODE_{rcode}"), "authoritative": bool(flags & 0x0400),
            "answers": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve")
    server.add_argument("zone")
    server.add_argument("--port", type=int, default=8053)
    lookup = commands.add_parser("query")
    lookup.add_argument("name")
    lookup.add_argument("kind", choices=TYPES, nargs="?", default="A")
    lookup.add_argument("--port", type=int, default=8053)
    args = parser.parse_args()
    try:
        if args.command == "serve":
            serve(args.zone, args.port)
        else:
            print(json.dumps(query(args.name, args.kind, args.port), indent=2))
    except KeyboardInterrupt:
        return 0
    except (ValueError, OSError) as exc:
        parser.exit(2, f"error: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
