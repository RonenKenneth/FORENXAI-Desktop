"""Deterministic, evidence-linked triage. Scores are heuristics, not probabilities."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import re
import math

WINDOW_SECONDS = 300
IDLE_SECONDS = 120
CONFIDENCE_THRESHOLD = 0.70
MARGIN_THRESHOLD = 0.15
MAX_PACKET_REFERENCES = 50


def _time(value):
    if not value:
        return None
    text = str(value).strip()
    # Numeric slash dates can mean either day/month or month/day. Do not guess.
    match = re.match(r'^(\d{1,2})/(\d{1,2})/(\d{4})', text)
    if match and int(match.group(1)) <= 12 and int(match.group(2)) <= 12:
        return None
    try:
        dt = datetime.fromisoformat(text.replace('Z', '+00:00'))
    except ValueError:
        dt = None
        for fmt in ('%d/%m/%Y %H:%M:%S', '%d/%m/%Y %H:%M', '%m/%d/%Y %H:%M:%S', '%m/%d/%Y %I:%M:%S %p', '%d/%m/%Y %I:%M:%S %p', '%Y-%m-%d %H:%M:%S.%f'):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                pass
    if dt is None:
        return None
    # Naive CICFlowMeter timestamps share a display clock but have no verified timezone.
    return dt.replace(tzinfo=timezone.utc).timestamp() if dt.tzinfo is None else dt.timestamp()


def _key(src, sport, dst, dport, proto):
    try:
        sport, dport, proto = int(sport), int(dport), int(proto)
    except (TypeError, ValueError):
        return None
    if not src or not dst or not sport or not dport or proto not in (6, 17):
        return None
    return (tuple(sorted(((str(src), sport), (str(dst), dport)))), proto)


def _number(value):
    try:
        n = float(value)
        return n if math.isfinite(n) and 0 <= n <= 1 else None
    except (TypeError, ValueError):
        return None


def build_incidents(findings, packets, evidence_sha256=''):
    """Group model findings anchored to a source host; leave missing metadata isolated."""
    packet_index = defaultdict(list)
    for packet in packets or []:
        key = _key(packet.get('source_ip'), packet.get('source_port'), packet.get('destination_ip'), packet.get('destination_port'), packet.get('protocol_number'))
        if key:
            packet_index[key].append(packet.get('packet_number'))

    events = []
    for finding in findings or []:
        metadata = finding.get('metadata') or {}
        confidence = _number(finding.get('confidence'))
        scores = sorted((n for v in (finding.get('probabilities') or {}).values() if (n := _number(v)) is not None), reverse=True)
        reasons = []
        if confidence is None or confidence < CONFIDENCE_THRESHOLD:
            reasons.append('Low or unavailable model confidence')
        if len(scores) < 2:
            reasons.append('Class margin unavailable')
        elif scores[0] - scores[1] < MARGIN_THRESHOLD:
            reasons.append('Small margin between the two highest class scores')
        source, dest = metadata.get('Src IP', ''), metadata.get('Dst IP', '')
        timestamp = metadata.get('Timestamp', '')
        t = _time(timestamp)
        if not source or not dest or t is None:
            reasons.append('Incomplete or unparseable flow metadata')
        key = _key(source, metadata.get('Src Port'), dest, metadata.get('Dst Port'), metadata.get('Protocol'))
        if key is None:
            reasons.append('Incomplete or unsupported packet tuple')
        refs = [p for p in packet_index.get(key, []) if isinstance(p, int)] if key else []
        # A five-tuple can be reused by multiple CIC flows; these are candidates only.
        event = {'flow_index': finding.get('flow_index'), 'timestamp': timestamp, 'source_ip': source,
                 'source_port': metadata.get('Src Port'), 'destination_ip': dest, 'destination_port': metadata.get('Dst Port'),
                 'protocol': metadata.get('Protocol'), 'predicted_class': finding.get('predicted_class', ''),
                 'confidence': confidence, 'is_threat': bool(finding.get('is_threat')), 'review_required': bool(reasons),
                 'review_reasons': reasons, 'candidate_packet_numbers': refs[:MAX_PACKET_REFERENCES],
                 'candidate_packet_count': len(refs), '_time': t}
        if event['is_threat'] or event['review_required']:
            events.append(event)

    # Bound both total incident duration and gap, preventing unlimited transitive chains.
    groups = []
    by_source = defaultdict(list)
    for e in events:
        if e['source_ip'] and e['_time'] is not None:
            by_source[e['source_ip']].append(e)
        else:
            groups.append([e])
    for source in sorted(by_source):
        current = []
        for event in sorted(by_source[source], key=lambda x: (x['_time'], str(x['flow_index']))):
            if current and (event['_time'] - current[0]['_time'] > WINDOW_SECONDS or event['_time'] - current[-1]['_time'] > IDLE_SECONDS):
                groups.append(current)
                current = []
            current.append(event)
        if current:
            groups.append(current)

    incidents = []
    for group in groups:
        threats = sum(e['is_threat'] for e in group)
        review = sum(e['review_required'] for e in group)
        destinations = len({e['destination_ip'] for e in group if e['destination_ip']})
        # This only orders review work; it does not classify traffic or estimate risk.
        factors = {
            'predicted_threat': 30 * bool(threats),
            'additional_flows': min(30, 10 * max(0, len(group)-1)),
            'additional_destinations': min(20, 5 * max(0, destinations-1)),
            'uncertainty_or_missing_metadata': 20 * bool(review),
        }
        priority = min(100, sum(factors.values()))
        reason = (f"Review priority {priority}/100: {threats} flow(s) predicted as non-benign, "
                  f"{len(group)} flow(s) in this group, {destinations} distinct destination(s), "
                  f"and {review} flow(s) requiring review because of uncertainty or missing metadata. "
                  "This is a review-order heuristic, not a calibrated risk or proof of an attack.")
        for e in group:
            e.pop('_time')
        incidents.append({'incident_id': '', 'source_ip': group[0]['source_ip'], 'flow_count': len(group),
                          'threat_count': threats, 'review_count': review, 'priority_score': priority,
                          'priority_reason': reason, 'priority_factors': factors,
                          'classes': dict(Counter(e['predicted_class'] for e in group)), 'timeline': group})
    incidents.sort(key=lambda x: (-x['priority_score'], str(x['source_ip']), str(x['timeline'][0]['timestamp']), str(x['timeline'][0]['flow_index'])))
    for i, incident in enumerate(incidents, 1):
        incident['incident_id'] = f'INC-{i:04d}'
    return {'version': '1.0', 'evidence_sha256': evidence_sha256, 'incident_count': len(incidents),
            'review_flow_count': sum(i['review_count'] for i in incidents), 'incidents': incidents,
            'method': {'window_seconds': WINDOW_SECONDS, 'max_idle_seconds': IDLE_SECONDS,
                       'confidence_threshold': CONFIDENCE_THRESHOLD, 'margin_threshold': MARGIN_THRESHOLD},
            'limitations': 'Candidate packet references match only the bidirectional IP/port/protocol tuple; they are not verified flow-to-packet mappings. Timestamps are shown as provided; timezone may be unknown. Grouping and priority are heuristics, not proof of an attack, causation, or calibrated risk.'}
