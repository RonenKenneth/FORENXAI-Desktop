"""Investigator suggestions linked to predictions and a small curated reference index.

This is deterministic reference lookup and templated text, not an LLM or RAG.
The sources provide context; a model label does not establish an ATT&CK technique.
"""
from collections import defaultdict
from copy import deepcopy
from typing import Dict


RECOMMENDATIONS: Dict[str, Dict] = {
    "API": {
        "summary": "Review API-related activity for unusual request patterns, unauthorized access attempts, or abuse.",
        "actions": [
            "Review the endpoints associated with the flow and verify whether API traffic is present.",
            "Check application and API gateway logs for matching timestamps.",
            "Verify whether the observed API requests were authorized.",
            "Inspect authentication failures, unusual request volume, and suspicious endpoints.",
            "Preserve relevant logs and network evidence for further investigation."
        ]
    },

    "Bruteforce": {
        "summary": "Repeated authentication attempts may indicate a brute-force attack.",
        "actions": [
            "Check whether repeated authentication attempts occurred and identify their apparent source.",
            "Review authentication logs for repeated failures.",
            "Check whether any account was successfully accessed after repeated failures.",
            "Temporarily restrict or block the suspicious source if appropriate.",
            "Preserve authentication and network logs for correlation."
        ]
    },

    "BufferOverflow": {
        "summary": "The detected traffic may be associated with buffer overflow exploitation attempts.",
        "actions": [
            "Identify the involved host and service and check whether either was targeted.",
            "Review application and operating system logs for crashes or abnormal behavior.",
            "Check the affected service version for known vulnerabilities.",
            "Inspect related traffic around the detected flow.",
            "Preserve system memory, logs, and network evidence if compromise is suspected."
        ]
    },

    "C2Beaconing": {
        "summary": "The flow was classified as possible command-and-control beaconing; verify communication patterns independently.",
        "actions": [
            "Identify the involved systems and check whether communications repeat.",
            "Review destination IP addresses and domains.",
            "Check for periodic or repeated outbound connections.",
            "Correlate the activity with endpoint and DNS logs.",
            "Consider isolating the affected host if compromise is confirmed."
        ]
    },

    "DDoS": {
        "summary": "The traffic pattern may represent distributed denial-of-service activity.",
        "actions": [
            "Identify the involved host or service and check for disruption.",
            "Review traffic volume and source distribution.",
            "Check firewall and network device logs.",
            "Identify whether multiple source addresses participated in the activity.",
            "Preserve traffic evidence for timeline reconstruction."
        ]
    },

    "DNS": {
        "summary": "The flow was classified as DNS-related; verify the protocol and whether the activity is suspicious.",
        "actions": [
            "Review the queried domains and responding DNS servers.",
            "Check for unusually frequent or abnormal DNS requests.",
            "Correlate suspicious domains with endpoint activity.",
            "Inspect DNS logs for related systems.",
            "Preserve DNS and network logs for further analysis."
        ]
    },

    "DoS": {
        "summary": "The traffic pattern may indicate denial-of-service activity against a host or service.",
        "actions": [
            "Identify the involved host and service and check for disruption.",
            "Review connection rate and packet volume.",
            "Check firewall and server logs for service disruption.",
            "Identify the source of the traffic.",
            "Preserve relevant PCAP and system logs for investigation."
        ]
    },

    "Evasion": {
        "summary": "The detected traffic may contain behavior intended to avoid normal security inspection.",
        "actions": [
            "Review unusual packet and flow characteristics.",
            "Compare the activity with firewall and IDS alerts.",
            "Inspect related sessions from the same source.",
            "Check for fragmentation, unusual ports, or protocol anomalies.",
            "Preserve the original traffic capture for deeper inspection."
        ]
    },

    "Exfiltration": {
        "summary": "The detected traffic may indicate unauthorized data transfer.",
        "actions": [
            "Identify the source and destination systems.",
            "Review the amount and direction of transferred data.",
            "Check whether the destination is approved or expected.",
            "Correlate the activity with endpoint and user logs.",
            "Preserve network and host evidence before containment actions."
        ]
    },

    "Exploitation": {
        "summary": "The detected traffic may represent an attempt to exploit a vulnerable service.",
        "actions": [
            "Identify the involved host, port, and service and check whether they were targeted.",
            "Review vulnerability information for the affected service.",
            "Check system and application logs for exploitation indicators.",
            "Inspect surrounding network flows for follow-up activity.",
            "Preserve relevant host and network evidence."
        ]
    },

    "MITM": {
        "summary": "The traffic may indicate man-in-the-middle behavior.",
        "actions": [
            "Review the affected source and destination systems.",
            "Inspect ARP, DNS, and certificate-related anomalies.",
            "Check for unexpected gateway or routing changes.",
            "Compare traffic with trusted network configuration.",
            "Preserve network evidence for further validation."
        ]
    },

    "PortScan": {
        "summary": "The detected flow may indicate systematic scanning of network ports.",
        "actions": [
            "Check whether scanning occurred and identify the apparent source system.",
            "Review the destination hosts and ports contacted.",
            "Determine whether any observed scanning was authorized.",
            "Check firewall and IDS logs for additional scanning activity.",
            "Preserve the related network flows for timeline analysis."
        ]
    },

    "Slowloris": {
        "summary": "The detected behavior may indicate a Slowloris-style denial-of-service attempt.",
        "actions": [
            "Identify the involved web server or service and check for disruption.",
            "Review long-lived or incomplete connections.",
            "Check server logs for connection exhaustion.",
            "Review connection limits and timeout settings.",
            "Preserve the relevant network and server logs."
        ]
    },

    "TLSSSL": {
        "summary": "The flow was classified as TLS/SSL-related; verify the protocol and review its context.",
        "actions": [
            "Review the involved systems and verify whether the connection is encrypted.",
            "Check certificate information and destination reputation.",
            "Inspect metadata such as connection frequency and destination ports.",
            "Correlate the activity with endpoint and application logs.",
            "Preserve the encrypted traffic metadata for investigation."
        ]
    },

    "WebBased": {
        "summary": "The detected traffic may indicate a web-based attack.",
        "actions": [
            "Identify the involved web application and endpoint, if present, and check whether they were targeted.",
            "Review web server and application logs.",
            "Inspect request patterns associated with the detected flow.",
            "Check whether the activity resulted in unauthorized access or application errors.",
            "Preserve network and application evidence."
        ]
    },

    "Benign": {
        "summary": "The flow was classified as benign and does not currently require threat-response action.",
        "actions": [
            "Retain the flow as part of the forensic case record.",
            "Correlate with surrounding flows if it is relevant to the incident timeline.",
            "Do not treat the classification alone as proof that the activity is harmless."
        ]
    }
}

# The nine-class research labels are deliberately kept distinct from the
# legacy desktop model's labels. A broad class must not be described as a
# specific subtype (for example, all reconnaissance is not port scanning).
RECOMMENDATIONS.update({
    'Brute Force': {
        'summary': 'The flow was classified as possible brute-force activity; confirm this lead with independent authentication evidence.',
        'actions': ['Review authentication attempts and timestamps for the affected service.',
                    'Check relevant account and system logs for repeated failures and subsequent access.',
                    'Preserve the capture and related authentication logs.'],
    },
    'Reconnaissance': {
        'summary': 'The flow was classified as possible reconnaissance; discovery activity can take several forms.',
        'actions': ['Review related destination hosts, services, ports, and timing.',
                    'Determine whether the observed activity was authorized.',
                    'Correlate the capture with firewall and service logs.'],
    },
    'Exploit': {
        'summary': 'The flow was classified as a possible exploitation attempt; a prediction does not establish a successful compromise.',
        'actions': ['Identify the involved service and review relevant application and host logs.',
                    'Check for independently supported signs of exploitation or follow-on activity.',
                    'Preserve the capture and related host evidence.'],
    },
    'Web Attack': {
        'summary': 'The flow was classified as a possible web attack; the type and outcome need independent verification.',
        'actions': ['Review relevant application, web server, and authentication logs.',
                    'Inspect associated requests when available and determine whether they were authorized.',
                    'Preserve the capture and application evidence.'],
    },
})



# The text is a concise editorial description, not a quotation or a claim that
# every suggested action is endorsed verbatim. Reviewed 2026-11-28.
_NIST = {
    "id": "NIST-SP-800-86", "title": "Guide to Integrating Forensic Techniques into Incident Response",
    "url": "https://csrc.nist.gov/pubs/sp/800/86/final",
    "relevance": "General guidance on investigating incidents using network traffic and other data sources.",
    "scope": "general forensic context",
}
_NIST_INCIDENT_RESPONSE = {
    'id': 'NIST-SP-800-61r3',
    'title': 'Incident Response Recommendations and Considerations for Cybersecurity Risk Management',
    'url': 'https://csrc.nist.gov/pubs/sp/800/61/r3/final',
    'relevance': 'General guidance for incorporating incident response into cybersecurity risk management.',
    'scope': 'general incident response context',
}
_CLASS_SOURCES = {
    "API": {"id": "NIST-SP-800-204", "title": "Security Strategies for Microservices-based Application Systems", "url": "https://csrc.nist.gov/pubs/sp/800/204/final", "relevance": "Background on security of APIs in microservices; does not establish API misuse.", "scope": "limited subject context"},
    "BufferOverflow": {"id": "CWE-120", "title": "Buffer Copy without Checking Size of Input", "url": "https://cwe.mitre.org/data/definitions/120.html", "relevance": "Background on one possible buffer-copy weakness; other buffer overflows exist and the prediction does not identify a weakness.", "scope": "possible weakness context"},
    "DNS": {"id": "NIST-SP-800-81r3", "title": "Secure Domain Name System (DNS) Deployment Guide", "url": "https://csrc.nist.gov/pubs/sp/800/81/r3/final", "relevance": "Background on DNS infrastructure security and logging, not evidence that DNS activity is malicious.", "scope": "limited subject context"},
    "Evasion": {"id": "NIST-SP-800-94", "title": "Guide to Intrusion Detection and Prevention Systems (IDPS)", "url": "https://csrc.nist.gov/pubs/sp/800/94/final", "relevance": "General background on network monitoring from 2007; the prediction does not establish evasion.", "scope": "limited subject context"},
    "TLSSSL": {"id": "NIST-SP-800-52r2", "title": "Guidelines for the Selection, Configuration, and Use of Transport Layer Security (TLS) Implementations", "url": "https://csrc.nist.gov/pubs/sp/800/52/r2/final", "relevance": "Background on TLS configuration; NIST has decided to revise this publication. Encryption and a prediction do not establish malicious behavior.", "scope": "limited subject context"},
    "DDoS": {"id": "T1498", "title": "Network Denial of Service", "url": "https://attack.mitre.org/techniques/T1498/", "relevance": "Background on network denial of service, including distributed traffic.", "scope": "possible technique context"},
    "DoS": {"id": "T1498", "title": "Network Denial of Service", "url": "https://attack.mitre.org/techniques/T1498/", "relevance": "Background on network denial of service; endpoint denial of service is a separate technique.", "scope": "possible technique context"},
    "Slowloris": {"id": "T1499", "title": "Endpoint Denial of Service", "url": "https://attack.mitre.org/techniques/T1499/", "relevance": "Background on availability attacks that exhaust endpoint or service resources.", "scope": "possible technique context"},
    "Bruteforce": {"id": "T1110", "title": "Brute Force", "url": "https://attack.mitre.org/techniques/T1110/", "relevance": "Background on repetitive attempts to obtain account access.", "scope": "possible technique context"},
    "PortScan": {"id": "T1046", "title": "Network Service Discovery", "url": "https://attack.mitre.org/techniques/T1046/", "relevance": "Background on discovering network services, including port scanning.", "scope": "possible technique context"},
    "C2Beaconing": {"id": "T1071", "title": "Application Layer Protocol", "url": "https://attack.mitre.org/techniques/T1071/", "relevance": "Background on command-and-control communication over application protocols.", "scope": "possible technique context"},
    "Brute Force": {"id": "T1110", "title": "Brute Force", "url": "https://attack.mitre.org/techniques/T1110/", "relevance": "Background on brute-force techniques; the class label does not establish the technique.", "scope": "possible technique context"},
    "Reconnaissance": {"id": "T1046", "title": "Network Service Discovery", "url": "https://attack.mitre.org/techniques/T1046/", "relevance": "Background on service discovery, one possible form of reconnaissance; other forms exist.", "scope": "possible technique context"},
    "Exploit": {"id": "T1190", "title": "Exploit Public-Facing Application", "url": "https://attack.mitre.org/techniques/T1190/", "relevance": "Background on exploitation of public-facing applications; not all exploitation is public-facing.", "scope": "possible technique context"},
    "Exploitation": {"id": "T1190", "title": "Exploit Public-Facing Application", "url": "https://attack.mitre.org/techniques/T1190/", "relevance": "Background on one possible form of exploitation; not all exploitation is public-facing.", "scope": "possible technique context"},
    "WebBased": {"id": "T1190", "title": "Exploit Public-Facing Application", "url": "https://attack.mitre.org/techniques/T1190/", "relevance": "Background on one possible form of web exploitation; a web-related prediction does not establish exploitation.", "scope": "possible technique context"},
    "Web Attack": {"id": "T1190", "title": "Exploit Public-Facing Application", "url": "https://attack.mitre.org/techniques/T1190/", "relevance": "Background on one possible kind of web exploitation, not a description of every web attack.", "scope": "possible technique context"},
    "MITM": {"id": "T1557", "title": "Adversary-in-the-Middle", "url": "https://attack.mitre.org/techniques/T1557/", "relevance": "Background on a possible adversary-in-the-middle technique, subject to independent verification.", "scope": "possible technique context"},
    "Exfiltration": {"id": "T1041", "title": "Exfiltration Over C2 Channel", "url": "https://attack.mitre.org/techniques/T1041/", "relevance": "Background on one possible exfiltration channel; a model prediction does not establish a C2 channel.", "scope": "possible technique context"},
}


def get_recommendation(predicted_class: str) -> Dict:
    if predicted_class not in RECOMMENDATIONS:
        raise KeyError(f"No recommendation is defined for class: {predicted_class}")
    entry = RECOMMENDATIONS[predicted_class]
    specific = _CLASS_SOURCES.get(predicted_class)
    return {
        "predicted_class": predicted_class,
        "summary": entry["summary"],
        "actions": list(entry["actions"]),
        "sources": deepcopy([_NIST, _NIST_INCIDENT_RESPONSE] + ([specific] if specific else [])),
        "source_coverage": "general and class-related" if specific else "general forensic context only",
        "method": "Curated reference lookup and investigator review suggestions; no language-model generation.",
        "source_limitations": "References provide context, not confirmation that an ATT&CK technique occurred or that every action is prescribed by a source.",
    }


def build_case_recommendations(findings, incidents, evidence_sha256='', max_flows_per_class=20):
    """Aggregate predicted threats and attach bounded, explicitly tentative evidence links.

    ``incidents`` is the result of incident_service.build_incidents. Packet
    references come from its five-tuple candidates and are not verified links.
    Unmatched findings remain present without inventing packet numbers.
    """
    if max_flows_per_class < 1:
        raise ValueError("max_flows_per_class must be positive")
    event_by_index = {}
    for incident in (incidents or {}).get('incidents', []):
        for event in incident.get('timeline', []):
            idx = event.get('flow_index')
            if idx is not None:
                event_by_index.setdefault(idx, (incident.get('incident_id'), event))
    groups = defaultdict(list)
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        label = finding.get('predicted_class')
        if not label or label == 'Benign' or finding.get('is_threat') is False:
            continue
        groups[label].append(finding)
    items = []
    for label, rows in sorted(groups.items(), key=lambda item: (-len(item[1]), item[0])):
        # Unexpected model labels must not be assigned invented attack guidance.
        if label in RECOMMENDATIONS:
            item = get_recommendation(label)
        else:
            item = {"predicted_class": label, "summary": "No class-specific guidance is available; review the flow and supporting evidence.",
                    "actions": ["Preserve the capture and investigate using independent evidence."],
                    "sources": deepcopy([_NIST, _NIST_INCIDENT_RESPONSE]), "source_coverage": "general forensic context only",
                    "method": "Curated reference lookup and investigator review suggestions; no language-model generation.",
                    "source_limitations": "The predicted class has no reviewed class-specific guidance."}
        refs = []
        for row in rows[:max_flows_per_class]:
            idx = row.get('flow_index')
            incident_id, event = event_by_index.get(idx, (None, {}))
            metadata = row.get('metadata') or {}
            numbers = event.get('candidate_packet_numbers') or []
            refs.append({
                "flow_index": idx, "incident_id": incident_id,
                "timestamp": metadata.get('Timestamp', ''),
                "source_ip": metadata.get('Src IP', ''), "source_port": metadata.get('Src Port'),
                "destination_ip": metadata.get('Dst IP', ''), "destination_port": metadata.get('Dst Port'),
                "protocol": metadata.get('Protocol'),
                "candidate_packet_numbers": list(numbers),
                "candidate_packet_count": event.get('candidate_packet_count') if event else None,
                "packet_reference_status": "candidate tuple matches only" if numbers else "no candidate packet references available",
                "candidate_packet_list_truncated": (event.get('candidate_packet_count', 0) or 0) > len(numbers),
            })
        item.update({"flow_count": len(rows), "flow_references": refs,
                     "omitted_flow_references": max(0, len(rows) - len(refs))})
        items.append(item)
    return {
        "method": "Deterministic class-based retrieval from a small curated reference index and templated suggestions; not RAG.",
        "evidence_sha256": evidence_sha256,
        "recommendations": items,
        "limitations": "Predictions are leads, not confirmed attacks. Packet references are candidate five-tuple matches, not verified packet-to-flow links; reused tuples may include unrelated packets. References may be incomplete or truncated. Sources supply background and do not verify the prediction or prescribe every suggested action. No retrieval-augmented generation is performed.",
    }
