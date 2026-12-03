"""Experimental, offline TCP/UDP flow extraction for macOS.

The upstream Python extractor is vendored with its license and a pinned revision;
it has not been validated against the models' training-time CICFlowMeter.
"""
import csv
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from uuid import uuid4

from scapy.all import IP, IPv6ExtHdrFragment, PcapReader

from app.services.pcap_service import _outer_network_and_transport
from app.utils.runtime_paths import get_cases_directory
from app.vendor.pycicflowmeter.analyzer import NetworkAnalyzer

NOTICE = ("Experimental macOS extractor: feature calculations have not been validated "
          "against the models' training extractor. Predictions and SHAP explanations "
          "are research outputs, not verified forensic findings.")


def _fragmented(network):
    if isinstance(network, IP):
        return bool(int(network.frag) or (int(network.flags) & 1))
    layer = network.payload
    while layer is not None and getattr(layer, 'payload', None) is not None:
        if isinstance(layer, IPv6ExtHdrFragment):
            return True
        following = layer.payload
        if following is layer:
            break
        layer = following
    return False


def generate_mac_flow_csv(evidence_file: Path, case_id: str) -> Path:
    case = get_cases_directory() / case_id
    if not case.is_dir():
        raise RuntimeError(f"Case directory does not exist: {case}")
    directory = case / 'flows'
    directory.mkdir(parents=True, exist_ok=True)
    output = directory / f'mac_flows_{uuid4().hex}.csv'
    temporary = output.with_suffix('.csv.tmp')
    sidecar = output.with_suffix('.metadata.json')
    # Load the selected model's verified feature order. Column names alone do
    # not establish equivalence with the training extractor.
    from app.services.model_service import _model_variant, get_expected_features
    variant = _model_variant()
    columns = get_expected_features()
    identifiers = ['Flow ID', 'Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol', 'Timestamp']
    header = identifiers + [column for column in columns if column not in identifiers]
    counts = {'total_packets': 0, 'processed_packets': 0, 'skipped_non_tcp_udp': 0, 'skipped_fragments': 0}
    flow_count = 0
    try:
        with temporary.open('w', newline='', encoding='utf-8') as stream:
            writer = csv.DictWriter(stream, fieldnames=header, extrasaction='ignore')
            writer.writeheader()
            def completed(key, last_seen, vector):
                nonlocal flow_count
                flow = analyzer.flows[key]
                missing = set(columns) - vector.keys()
                if missing:
                    raise ValueError(f"Mac flow extractor missing model features: {sorted(missing)}")
                row = {'Flow ID': key, 'Src IP': flow.forward_ip, 'Src Port': flow.forward_port,
                       'Dst IP': flow.backward_ip, 'Dst Port': flow.backward_port,
                       'Protocol': 6 if flow.protocol == 'TCP' else 17,
                       'Timestamp': (datetime(1970, 1, 1, tzinfo=timezone.utc)
                                     + timedelta(microseconds=flow.start_time)).isoformat()}
                row.update(vector)
                writer.writerow(row)
                flow_count += 1
            analyzer = NetworkAnalyzer(on_flow_finalized=completed)
            with PcapReader(str(evidence_file)) as reader:
                for packet in reader:
                    counts['total_packets'] += 1
                    network, transport = _outer_network_and_transport(packet)
                    if network is not None and _fragmented(network):
                        counts['skipped_fragments'] += 1
                    elif transport is None:
                        counts['skipped_non_tcp_udp'] += 1
                    else:
                        # Scapy timestamps belong to the captured frame. A decoded
                        # IP sublayer may otherwise carry its creation time, which
                        # would corrupt flow durations, IATs, and label matching.
                        network.time = packet.time
                        analyzer.packet_callback(network)
                        counts['processed_packets'] += 1
            analyzer.finalize_all()
        if not flow_count:
            raise ValueError('No supported TCP/UDP flows were found in the capture. Fragmented packets are not analyzed.')
        metadata = {'engine': 'pycicflowmeter 0.1.0 (FORENXAI patched)',
                    'source_revision': '4432a32e05491c110f78fe80a59ab733b145d2cb',
                    'feature_semantics_verified': False, 'notice': NOTICE,
                    'model_variant': variant,
                    'scope': 'TCP/UDP only; fragmented and other packets are skipped.',
                    'counts': counts, 'extracted_flows': flow_count}
        temporary.replace(output)
        sidecar.write_text(json.dumps(metadata, indent=2), encoding='utf-8')
        return output
    finally:
        temporary.unlink(missing_ok=True)
