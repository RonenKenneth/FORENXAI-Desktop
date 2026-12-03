from pathlib import Path
from hashlib import sha256

from scapy.all import (
    IP,
    IPv6,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    IPv6ExtHdrFragment,
    IPv6ExtHdrDestOpt,
    NoPayload,
    TCP,
    UDP,
    PcapReader
)


_IPV6_EXTENSIONS = (
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    IPv6ExtHdrFragment,
    IPv6ExtHdrDestOpt,
)


def _outer_network_and_transport(packet):
    """Return the outer IP header and its own TCP/UDP header, if present.

    Scapy's ``TCP in packet`` searches every encapsulated layer, including
    traffic quoted inside ICMP errors. Such an inner header must not be paired
    with the outer IP addresses when constructing packet references.
    """
    layer = packet
    while layer is not None:
        if isinstance(layer, (IP, IPv6)):
            break
        next_layer = getattr(layer, 'payload', None)
        if next_layer is None or next_layer is layer or isinstance(next_layer, NoPayload):
            return None, None
        layer = next_layer

    transport = layer.payload
    if isinstance(layer, IPv6):
        while isinstance(transport, _IPV6_EXTENSIONS):
            # A later fragment does not contain the original transport header.
            if isinstance(transport, IPv6ExtHdrFragment) and int(transport.offset) != 0:
                return layer, None
            transport = transport.payload
    elif int(layer.frag) != 0:
        return layer, None
    return layer, transport if isinstance(transport, (TCP, UDP)) else None


def extract_packets(
    pcap_path: Path
) -> list[dict]:

    if not pcap_path.exists():
        raise FileNotFoundError(
            f"PCAP file does not exist: {pcap_path}"
        )

    packets_data = []

    packet_number = 0

    with PcapReader(str(pcap_path)) as reader:

        for packet in reader:

            packet_number += 1

            source_ip = None
            destination_ip = None
            protocol_number = 0

            network, transport = _outer_network_and_transport(packet)
            if isinstance(network, IP):

                source_ip = str(
                    network.src
                )

                destination_ip = str(
                    network.dst
                )

                protocol_number = int(
                    network.proto
                )

            # -----------------------------
            # IPv6
            # -----------------------------

            elif isinstance(network, IPv6):

                source_ip = str(
                    network.src
                )

                destination_ip = str(
                    network.dst
                )

                protocol_number = int(
                    network.nh
                )

            else:
                continue


            protocol = "OTHER"

            source_port = None
            destination_port = None

            tcp_flags = ""


            # -----------------------------
            # TCP
            # -----------------------------

            if isinstance(transport, TCP):

                protocol = "TCP"

                protocol_number = 6

                source_port = int(
                    transport.sport
                )

                destination_port = int(
                    transport.dport
                )

                tcp_flags = str(
                    transport.flags
                )


            # -----------------------------
            # UDP
            # -----------------------------

            elif isinstance(transport, UDP):

                protocol = "UDP"

                protocol_number = 17

                source_port = int(
                    transport.sport
                )

                destination_port = int(
                    transport.dport
                )


            packet_data = {

                "packet_number":
                    int(packet_number),

                # Scapy retains captured bytes exactly as read, not a reserialized packet.
                "captured_packet_sha256":
                    sha256(packet.original).hexdigest() if isinstance(packet.original, bytes) else None,

                "timestamp":
                    float(packet.time),

                "source_ip":
                    source_ip,

                "destination_ip":
                    destination_ip,

                "protocol":
                    protocol,

                "protocol_number":
                    protocol_number,

                "source_port":
                    source_port,

                "destination_port":
                    destination_port,

                "packet_length":
                    int(len(packet)),

                "tcp_flags":
                    tcp_flags
            }


            packets_data.append(
                packet_data
            )


    return packets_data
