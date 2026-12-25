"""Minimal dependency-free DNS client helpers for load and propagation tests."""

import os
import socket
import struct
import time

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33}


def encode_name(name):
    labels = name.rstrip(".").split(".") if name.rstrip(".") else []
    out = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels)
    return out + b"\x00"


def build_query(qname, qtype="A", rd=False):
    qid = struct.unpack("!H", os.urandom(2))[0]
    flags = 0x0100 if rd else 0
    header = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0)
    question = encode_name(qname) + struct.pack("!HH", QTYPES[qtype.upper()], 1)
    return qid, header + question


def decode_name(data, offset):
    labels = []
    jumped = False
    end = offset
    while True:
        if offset >= len(data):
            raise ValueError("truncated name")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            offset = pointer
            continue
        offset += 1
        if length == 0:
            if not jumped:
                end = offset
            break
        labels.append(data[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels) + ".", end


def parse_response(data, expected_id):
    if len(data) < 12:
        raise ValueError("short DNS response")
    qid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    if qid != expected_id:
        raise ValueError("DNS id mismatch")
    rcode = flags & 0x0F
    if rcode != 0:
        raise ValueError(f"DNS rcode {rcode}")
    offset = 12
    for _ in range(qdcount):
        _, offset = decode_name(data, offset)
        offset += 4
    answers = []
    for _ in range(ancount):
        name, offset = decode_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("truncated answer")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        offset += rdlength
        value = None
        if rtype == 1 and rdlength == 4:
            value = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == 28 and rdlength == 16:
            value = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype == 6:
            mname, pos = decode_name(data, offset - rdlength)
            rname, pos = decode_name(data, pos)
            if pos + 20 <= offset:
                serial = struct.unpack("!I", data[pos:pos + 4])[0]
                value = {"mname": mname, "rname": rname, "serial": serial}
        answers.append({"name": name, "type": rtype, "ttl": ttl, "value": value})
    return {"flags": flags, "aa": bool(flags & 0x0400), "answers": answers}


def query_udp(host, port, qname, qtype="A", timeout=1.0, rd=False):
    qid, packet = build_query(qname, qtype, rd)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    start = time.perf_counter()
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (host, port))
        data, _ = sock.recvfrom(65535)
    elapsed = (time.perf_counter() - start) * 1000.0
    return elapsed, parse_response(data, qid)


def query_tcp(host, port, qname, qtype="A", timeout=1.0, rd=False):
    qid, packet = build_query(qname, qtype, rd)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    start = time.perf_counter()
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        length_data = recv_exact(sock, 2)
        length = struct.unpack("!H", length_data)[0]
        data = recv_exact(sock, length)
    elapsed = (time.perf_counter() - start) * 1000.0
    return elapsed, parse_response(data, qid)


def recv_exact(sock, length):
    chunks = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ValueError("truncated TCP response")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def extract_addresses(response, rtype):
    return [a["value"] for a in response["answers"] if a["type"] == rtype and a["value"]]


def extract_soa_serial(response):
    for answer in response["answers"]:
        if answer["type"] == 6 and answer["value"]:
            return answer["value"]["serial"]
    raise ValueError("SOA answer missing")


def percentiles(values):
    if not values:
        return {"min": None, "avg": None, "p50": None, "p95": None, "p99": None, "max": None}
    ordered = sorted(values)
    def pick(q):
        index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * q))))
        return ordered[index]
    return {
        "min": round(ordered[0], 3),
        "avg": round(sum(ordered) / len(ordered), 3),
        "p50": round(pick(0.50), 3),
        "p95": round(pick(0.95), 3),
        "p99": round(pick(0.99), 3),
        "max": round(ordered[-1], 3),
    }
