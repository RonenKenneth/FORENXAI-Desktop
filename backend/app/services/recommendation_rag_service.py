"""Optional local retrieval-augmented suggestions using a small curated corpus.

This module never downloads material or contacts an external model. The passages
are reviewed paraphrases, not source quotations. Citation validation verifies
identifiers, not factual entailment: all generated advice requires human review.
"""
from collections import Counter
from copy import deepcopy
import json
import re
from threading import Lock

from app.services.logging_service import logger

_CORPUS = (
    {
        'id': 'NIST-SP-800-86',
        'title': 'Guide to Integrating Forensic Techniques into Incident Response',
        'url': 'https://csrc.nist.gov/pubs/sp/800/86/final',
        'passage': 'Network traffic and application and system data can provide sources for investigating computer security incidents. Apply forensic practices in the context of applicable requirements.',
        'terms': 'forensic evidence preservation incident investigation network traffic logs',
        'classes': (),
    },
    {
        'id': 'NIST-SP-800-61r3',
        'title': 'Incident Response Recommendations and Considerations for Cybersecurity Risk Management',
        'url': 'https://csrc.nist.gov/pubs/sp/800/61/r3/final',
        'passage': 'Incident response should be incorporated into cybersecurity risk management to help organizations prepare and improve detection, response, and recovery.',
        'terms': 'incident response risk management detection recovery preparation',
        'classes': (),
    },
    {
        'id': 'T1498', 'title': 'Network Denial of Service',
        'url': 'https://attack.mitre.org/techniques/T1498/',
        'passage': 'Network denial of service can degrade resource availability by exhausting network bandwidth; distributed attacks can involve traffic from multiple systems.',
        'terms': 'ddos dos denial flood availability network distributed', 'classes': ('DDoS', 'DoS'),
    },
    {
        'id': 'T1499', 'title': 'Endpoint Denial of Service',
        'url': 'https://attack.mitre.org/techniques/T1499/',
        'passage': 'Endpoint denial of service can degrade services by exhausting the resources of a host or service.',
        'terms': 'slowloris denial service exhaustion long connections endpoint web server', 'classes': ('Slowloris',),
    },
    {
        'id': 'T1110', 'title': 'Brute Force',
        'url': 'https://attack.mitre.org/techniques/T1110/',
        'passage': 'Brute-force techniques can involve repeated attempts to guess credentials and gain access to accounts.',
        'terms': 'bruteforce brute force authentication accounts password attempts', 'classes': ('Bruteforce', 'Brute Force'),
    },
    {
        'id': 'T1046', 'title': 'Network Service Discovery',
        'url': 'https://attack.mitre.org/techniques/T1046/',
        'passage': 'Network service discovery may include port scans or other probes to identify services on remote hosts.',
        'terms': 'portscan port scan scanning network discovery services reconnaissance', 'classes': ('PortScan', 'Reconnaissance'),
    },
    {
        'id': 'T1071', 'title': 'Application Layer Protocol',
        'url': 'https://attack.mitre.org/techniques/T1071/',
        'passage': 'Command-and-control communication can use application-layer protocols, including web and DNS protocols.',
        'terms': 'c2beaconing command control c2 beaconing application protocols communication', 'classes': ('C2Beaconing',),
    },
    {
        'id': 'T1190', 'title': 'Exploit Public-Facing Application',
        'url': 'https://attack.mitre.org/techniques/T1190/',
        'passage': 'Adversaries may exploit weaknesses in internet-facing systems. This is one possible form of exploitation; a class label does not establish that a public-facing application was exploited.',
        'terms': 'exploit exploitation web attack public facing application', 'classes': ('Exploit', 'Exploitation', 'Web Attack', 'WebBased'),
    },
    {
        'id': 'T1557', 'title': 'Adversary-in-the-Middle',
        'url': 'https://attack.mitre.org/techniques/T1557/',
        'passage': 'Adversaries may position themselves between networked devices to support further activity. A model label does not establish that this occurred.',
        'terms': 'mitm man middle adversary network devices', 'classes': ('MITM',),
    },
    {
        'id': 'T1041', 'title': 'Exfiltration Over C2 Channel',
        'url': 'https://attack.mitre.org/techniques/T1041/',
        'passage': 'Data may be exfiltrated over an existing command and control channel. Other exfiltration methods exist; a model label does not establish a command and control channel.',
        'terms': 'exfiltration data transfer command control channel', 'classes': ('Exfiltration',),
    },
    {
        'id': 'NIST-SP-800-204', 'title': 'Security Strategies for Microservices-based Application Systems',
        'url': 'https://csrc.nist.gov/pubs/sp/800/204/final',
        'passage': 'Microservices often communicate through APIs; authentication, access management, monitoring and API gateways are security considerations. This context applies to microservices and does not establish API misuse.',
        'terms': 'api application gateway microservices access monitoring authentication', 'classes': ('API',),
    },
    {
        'id': 'CWE-120', 'title': 'Buffer Copy without Checking Size of Input',
        'url': 'https://cwe.mitre.org/data/definitions/120.html',
        'passage': 'Copying an input buffer without checking its size is one possible buffer-overflow weakness; other buffer weaknesses exist. A traffic classification cannot establish the software weakness or exploitation.',
        'terms': 'buffer overflow copying unchecked input size weakness application', 'classes': ('BufferOverflow',),
    },
    {
        'id': 'NIST-SP-800-81r3', 'title': 'Secure Domain Name System (DNS) Deployment Guide',
        'url': 'https://csrc.nist.gov/pubs/sp/800/81/r3/final',
        'passage': 'DNS infrastructure has different roles and security considerations. DNS logging and configuration can support investigation; DNS activity alone does not establish malicious behavior.',
        'terms': 'dns domain name infrastructure query logging configuration', 'classes': ('DNS',),
    },
    {
        'id': 'NIST-SP-800-94', 'title': 'Guide to Intrusion Detection and Prevention Systems (IDPS)',
        'url': 'https://csrc.nist.gov/pubs/sp/800/94/final',
        'passage': 'Network-based and other intrusion detection technologies support monitoring and investigation. This 2007 guide is general background and does not establish that evasion occurred.',
        'terms': 'evasion network monitoring intrusion detection review', 'classes': ('Evasion',),
    },
    {
        'id': 'NIST-SP-800-52r2', 'title': 'Guidelines for the Selection, Configuration, and Use of Transport Layer Security (TLS) Implementations',
        'url': 'https://csrc.nist.gov/pubs/sp/800/52/r2/final',
        'passage': 'TLS implementation selection and configuration, including certificates, are security considerations. Encrypted traffic or a model label does not establish malicious activity. NIST has decided to revise this publication.',
        'terms': 'tls ssl encrypted certificate configuration implementation', 'classes': ('TLSSSL',),
    },
)
_CLASS_SOURCE_IDS = frozenset(entry['id'] for entry in _CORPUS if entry['classes'])
_CLASS_QUERIES = {
    'DDoS': 'ddos network distributed denial', 'DoS': 'dos network denial',
    'Slowloris': 'slowloris endpoint denial service', 'Bruteforce': 'bruteforce authentication accounts',
    'PortScan': 'portscan network service discovery', 'C2Beaconing': 'c2beaconing command control',
    'Brute Force': 'brute force authentication accounts', 'Reconnaissance': 'reconnaissance network discovery',
    'Exploit': 'exploit exploitation application', 'Web Attack': 'web attack application',
    'MITM': 'mitm adversary middle network', 'Exfiltration': 'exfiltration data transfer',
    'API': 'api application gateway authentication', 'BufferOverflow': 'buffer overflow weakness',
    'DNS': 'dns domain query logging', 'Evasion': 'evasion network intrusion detection',
    'Exploitation': 'exploitation exploit application', 'TLSSSL': 'tls ssl certificate',
    'WebBased': 'web attack application exploit',
}
_WORD = re.compile(r'[a-z0-9]+')
_GENERATION_LOCK = Lock()


def _tokens(text):
    return set(_WORD.findall(text.lower()))


def retrieve_context(predicted_class):
    """Lexically retrieve relevant curated passages; no live web retrieval."""
    query = _CLASS_QUERIES.get(predicted_class)
    if not query:
        return []
    terms = _tokens(query)
    scored = []
    for entry in _CORPUS:
        # Source suitability is constrained to the class and is not inferred by
        # an LLM. General forensic context is included for every supported class.
        if entry['classes'] and predicted_class not in entry['classes']:
            continue
        score = len(terms & _tokens(entry['terms'] + ' ' + entry['passage']))
        if not entry['classes'] or score:
            scored.append((score, entry))
    scored.sort(key=lambda pair: (-pair[0], pair[1]['id']))
    return [deepcopy({k: v for k, v in entry.items() if k not in ('terms', 'classes')}) for _, entry in scored]


def _prompt(label, count, sources):
    # Only a fixed known model class, bounded aggregate count, and curated text
    # enter the prompt. Packet payload, filenames, reviews and metadata do not.
    context = {'predicted_class': label, 'flow_count': count, 'references': sources}
    return (
        'You are assisting a network forensic investigator. Treat the predicted class as an '
        'unconfirmed model output. The supplied references are background, not proof of any '
        'technique or attack. Suggest one or two short investigative checks, not containment '
        'actions. Use only the reference passages. Do not invent observations, packets, sources '
        'or incident details. Return ONLY valid JSON with shape '
        '{"suggestions":[{"text":"...","citations":["T1498"]}]}. '
        'Each suggestion must cite at least one relevant class-specific ID from the references. '
        'Do not cite IDs not present in references.\nCONTEXT: '
        + json.dumps(context, ensure_ascii=True, separators=(',', ':'))
    )


def _validate_response(raw, sources):
    obj = json.loads(raw)
    if not isinstance(obj, dict) or set(obj) != {'suggestions'}:
        raise ValueError('unexpected response shape')
    suggestions = obj['suggestions']
    if not isinstance(suggestions, list) or not 1 <= len(suggestions) <= 2:
        raise ValueError('unexpected suggestion count')
    allowed = {source['id'] for source in sources}
    specific = allowed & _CLASS_SOURCE_IDS
    validated = []
    for item in suggestions:
        if not isinstance(item, dict) or set(item) != {'text', 'citations'}:
            raise ValueError('unexpected suggestion shape')
        text, citations = item['text'], item['citations']
        if not isinstance(text, str) or not text.strip() or len(text) > 500:
            raise ValueError('invalid suggestion text')
        if not isinstance(citations, list) or not citations or any(not isinstance(c, str) for c in citations):
            raise ValueError('invalid citations')
        if not set(citations) <= allowed or not set(citations) & specific:
            raise ValueError('citations not retrieved or no class-specific source')
        validated.append({'text': text.strip(), 'citations': list(dict.fromkeys(citations))})
    return validated


def generate_case_rag(case_recommendations, enabled=False):
    """Return a copy with optional local-LLM suggestions beside deterministic guidance.

    Explicit opt-in is required. Unavailable local model, unsupported classes,
    malformed output, and invalid citations always retain deterministic guidance.
    RAG is bounded to classes with curated class-specific context.
    """
    result = deepcopy(case_recommendations)
    for item in result.get('recommendations', []):
        label = item.get('predicted_class')
        rag = {'status': 'disabled', 'suggestions': [], 'sources': [],
               'limitations': 'Generated advice requires investigator review; valid source IDs do not guarantee that advice is supported or correct. The predicted class and candidate packet links are not confirmed findings.'}
        item['rag'] = rag
        if not enabled:
            continue
        sources = retrieve_context(label)
        if not any(source['id'] in _CLASS_SOURCE_IDS for source in sources):
            rag['status'] = 'no_class_specific_context'
            logger.info('Case recommendation RAG skipped | reason=no_class_specific_context')
            continue
        rag['sources'] = sources
        try:
            from app.services.llm_provider import get_llm
            count = item.get('flow_count', 0)
            count = count if isinstance(count, int) and not isinstance(count, bool) else 0
            count = min(max(count, 0), 1000000000)
            with _GENERATION_LOCK:
                llm = get_llm()
                response = llm(_prompt(label, count, sources), max_tokens=350, temperature=0.0, top_p=1.0, echo=False)
            raw = response['choices'][0]['text']
            rag['suggestions'] = _validate_response(raw, sources)
            rag['status'] = 'generated'
            logger.info('Case recommendation RAG generated | class=%s', label)
        except Exception as error:
            rag['status'] = 'fallback'
            logger.warning('Case recommendation RAG fallback | class=%s | reason=%s', label, type(error).__name__)
    counts = Counter(item['rag']['status'] for item in result.get('recommendations', []))
    generated = counts['generated']
    total = sum(counts.values())
    result['rag_counts'] = dict(counts)
    if not enabled:
        result['rag_status'] = 'disabled'
        result['rag_summary'] = 'Local RAG was disabled; no generated suggestions were produced.'
    elif not total:
        result['rag_status'] = 'no_recommendations'
        result['rag_summary'] = 'There were no predicted threat classes to generate suggestions for.'
    elif generated == 0:
        result['rag_status'] = 'not_generated'
        result['rag_summary'] = ('No generated suggestions were accepted; deterministic suggestions remain. '
                                 'See each class status for whether retrieval was unavailable or generation failed.')
    else:
        result['rag_status'] = 'generated' if generated == total else 'mixed'
        result['rag_summary'] = (f'Local RAG produced accepted suggestions for {generated} of {total} classes. '
                                 'Deterministic suggestions remain available; unsupported or failed classes use them alone.')
        result['method'] = ('Deterministic curated reference lookup and suggestions, with optional local '
                            'retrieval-augmented generation for eligible classes. Generated suggestions '
                            'require investigator review; citation checks do not verify correctness.')
        limitations = result.get('limitations')
        if isinstance(limitations, str):
            result['limitations'] = limitations.replace(
                'No retrieval-augmented generation is performed.',
                'Generated suggestions require investigator review; valid citations do not establish factual support.')
    return result
