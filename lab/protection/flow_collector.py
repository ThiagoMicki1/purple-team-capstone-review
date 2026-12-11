"""Send bounded, signed flow summaries for one approved Linux IPv4 ingress."""

from ctypes import POINTER, Structure, c_ubyte, c_uint16, c_uint32
from datetime import datetime, timezone
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
from queue import Full, Queue
import socket
from struct import unpack
from threading import Thread
from time import monotonic
from uuid import uuid4

from ddos_flow import sign_summary


CONTROL = Path("/control/state.json")
KEY = Path("/run/purple/telemetry.key")
WINDOW_SECONDS = 10
MAX_FLOWS = 65_535
ETH_P_IP = 0x0800
SOL_PACKET = 263
SO_ATTACH_FILTER = 26
PACKET_STATISTICS = 6
PACKET_IGNORE_OUTGOING = 23
HEADER_PREFIX_BYTES = 74
TRANSPORT_HEADER_BYTES = {1: 8, 6: 20, 17: 8}


class FilterInstruction(Structure):
    _fields_ = [("code", c_uint16), ("match", c_ubyte), ("miss", c_ubyte), ("value", c_uint32)]


class SocketFilter(Structure):
    _fields_ = [("length", c_uint16), ("instructions", POINTER(FilterInstruction))]


def bind_capture(interface, destination):
    # Open without a protocol so the kernel filter is in place before capture starts.
    capture = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM)
    try:
        # Load the IPv4 destination, accept a bounded header prefix on match, or discard.
        instructions = (FilterInstruction * 4)(
            FilterInstruction(0x20, 0, 0, 16),
            FilterInstruction(0x15, 0, 1, int(destination)),
            FilterInstruction(0x06, 0, 0, HEADER_PREFIX_BYTES),
            FilterInstruction(0x06, 0, 0, 0),
        )
        capture.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, bytes(SocketFilter(len(instructions), instructions)))
        capture.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
        capture.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
        capture.bind((interface, ETH_P_IP))
    except OSError:
        capture.close()
        raise
    return capture


def packet_metadata(packet, destination):
    if len(packet) < 20 or packet[0] >> 4 != 4 or packet[16:20] != destination:
        return None
    header_size = (packet[0] & 15) * 4
    size = int.from_bytes(packet[2:4], "big")
    fragments = int.from_bytes(packet[6:8], "big")
    protocol = packet[9]
    minimum = TRANSPORT_HEADER_BYTES.get(protocol)
    if (minimum is None or fragments & 0x3fff or header_size < 20
            or size < header_size + minimum or len(packet) < header_size + (14 if protocol == 6 else 4)):
        return None
    source = packet[12:16]
    endpoint = packet[header_size:header_size + (2 if protocol == 1 else 4)]
    syn = protocol == 6 and bool(packet[header_size + 13] & 2)
    return (source, protocol, endpoint), size, syn


class Window:
    def __init__(self):
        self.flows = {}
        self.packets = self.bytes = self.syn = self.udp = self.icmp = 0
        self.overflowed = False

    def add(self, metadata, received_at):
        flow, size, syn = metadata
        times = self.flows.get(flow)
        if times is None and len(self.flows) == MAX_FLOWS:
            self.overflowed = True
            return
        self.flows[flow] = (received_at if times is None else times[0], received_at)
        self.packets += 1
        self.bytes += size
        self.syn += syn
        self.udp += flow[1] == 17
        self.icmp += flow[1] == 1

    def summarize(self):
        if not self.packets or self.overflowed:
            return None
        return {
            "packets_per_second": self.packets / WINDOW_SECONDS,
            "bytes_per_second": self.bytes / WINDOW_SECONDS,
            "flows_per_window": len(self.flows),
            "distinct_source_count_bucket": len({flow[0] for flow in self.flows}),
            "syn_fraction": self.syn / self.packets,
            "udp_fraction": self.udp / self.packets,
            "icmp_fraction": self.icmp / self.packets,
            "mean_flow_duration_ms": 1000 * sum(end - start for start, end in self.flows.values()) / len(self.flows),
            "bytes_per_packet": self.bytes / self.packets,
        }


def approved_scope(key):
    state = json.loads(CONTROL.read_bytes())
    profile = state["config"]["ddos"]
    if len(key) < 32 or sha256(key).hexdigest() != profile["telemetry_key_sha256"]:
        raise ValueError("Use the telemetry key approved for the DDoS gate")
    return profile["collector"], {
        "schema_version": 1, "environment": "live", "window_seconds": WINDOW_SECONDS,
        "app_id": state["config"]["app_id"], "service_id": profile["service_id"], "route": profile["path"],
        "policy_sha256": state["config_sha256"], "image_id": state["observed"]["image_id"],
    }


def send_windows(pending, key, port):
    while True:
        event = pending.get()
        body, signature = sign_summary(event, key)
        connection = HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            connection.request("POST", "/flow-summary", body, {
                "Content-Type": "application/json", "X-Purple-Signature": signature,
            })
            with connection.getresponse() as response:
                if response.status == 204:
                    print(json.dumps({"event": "flow_window_accepted", "window_id": event["window_id"]}))
                else:
                    print(json.dumps({"event": "flow_window_rejected", "status": response.status}))
        except (OSError, HTTPException):
            print(json.dumps({"event": "flow_receiver_unavailable"}))
        finally:
            connection.close()


def collect_window(capture, destination):
    window = Window()
    deadline = monotonic() + WINDOW_SECONDS
    while (remaining := deadline - monotonic()) > 0:
        capture.settimeout(remaining)
        try:
            packet = capture.recv(HEADER_PREFIX_BYTES)
        except TimeoutError:
            break
        metadata = packet_metadata(packet, destination)
        if metadata is not None:
            window.add(metadata, monotonic())
    _, dropped = unpack("=II", capture.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
    if dropped or window.overflowed:
        print(json.dumps({"event": "flow_window_skipped", "reason": "capture_capacity"}))
        return None
    return window.summarize()


def main():
    if not hasattr(socket, "AF_PACKET"):
        raise RuntimeError("The bundled flow collector needs a native Linux network interface")
    key = KEY.read_bytes()
    collector, scope = approved_scope(key)
    destination = IPv4Address(collector["destination_ipv4"])
    port = int(os.environ.get("PURPLE_DDOS_PORT", "9001"))
    if not 1 <= port <= 65535:
        raise ValueError("Invalid loopback flow receiver port")
    pending = Queue(maxsize=1)
    with bind_capture(collector["interface"], destination) as capture:
        Thread(target=send_windows, args=(pending, key, port), daemon=True).start()
        print(json.dumps({"event": "flow_collector_ready"}))
        while True:
            summary = collect_window(capture, destination.packed)
            issued_at = datetime.now(timezone.utc).isoformat()
            updated_collector, updated_scope = approved_scope(key)
            if updated_collector != collector or updated_scope["policy_sha256"] != scope["policy_sha256"]:
                raise ValueError("The approved capture scope changed. Restart after reviewing the new routing record.")
            if summary is not None and scope == updated_scope:
                event = scope | {"window_id": uuid4().hex, "issued_at": issued_at, "summary": summary}
                try:
                    pending.put_nowait(event)
                except Full:
                    print(json.dumps({"event": "flow_window_skipped", "reason": "receiver_backlog"}))
            scope = updated_scope


if __name__ == "__main__":
    main()
