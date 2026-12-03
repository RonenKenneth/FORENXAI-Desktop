"""Capture-wide descriptive triage; predictions and correlations are leads, not proof."""
from collections import Counter, defaultdict
from app.services.incident_service import _time
from app.services.recommendation_service import get_recommendation

DESCRIPTIONS = {
    'DoS': 'Possible service-disruption traffic; review connection rates and service availability.',
    'DDoS': 'Possible distributed service-disruption traffic; verify source diversity and impact.',
    'Brute Force': 'Possible repeated access attempts; verify with authentication logs.',
    'Reconnaissance': 'Possible network or service discovery; review hosts, ports, and authorization.',
}

def build_capture_analysis(findings, shap_analysis):
    groups = defaultdict(list)
    for f in findings or []:
        if isinstance(f, dict) and f.get('predicted_class') and f['predicted_class'] != 'Benign':
            groups[f['predicted_class']].append(f)
    shap_by_flow = {str(e.get('flow_index')): e for e in (shap_analysis or {}).get('explanations', []) if isinstance(e, dict)}
    categories = []
    for name, flows in sorted(groups.items(), key=lambda item: (-len(item[1]), item[0])):
        features = Counter()
        for f in flows:
            for c in shap_by_flow.get(str(f.get('flow_index')), {}).get('contributors', []):
                if c.get('direction') == 'supports_prediction' and c.get('feature'):
                    features[c['feature']] += 1
        top = [{'feature': feature, 'flow_count': count} for feature, count in features.most_common(3)]
        categories.append({'category': name, 'flow_count': len(flows), 'description': DESCRIPTIONS.get(name, 'Review the predicted activity and supporting evidence.'), 'supporting_features': top,
                           'why_detected': 'Positive TreeSHAP contributors are listed where available; they describe the model score, not proof of an attack.' if top else 'The model assigned this class based on its learned flow features; TreeSHAP contributors were unavailable.'})
    # Compare distinct classes sharing a source or destination, with known timestamps
    # no more than five minutes apart. Port and flow references provide context.
    events = []
    for name, fs in groups.items():
        for f in fs:
            m = f.get('metadata') or {}; t = _time(m.get('Timestamp'))
            if t is not None and (m.get('Src IP') or m.get('Dst IP')):
                events.append((t, name, f.get('flow_index'), m))
    events.sort(key=lambda e: e[0]); relations = []; seen = set()
    for i, a in enumerate(events):
        for j in range(i + 1, min(len(events), i + 501)):
            b = events[j]
            if b[0]-a[0] > 300: break
            if a[1] == b[1]: continue
            shared = [(label, a[3].get(key)) for label,key in [('source IP','Src IP'),('destination IP','Dst IP')] if a[3].get(key) and a[3].get(key) == b[3].get(key)]
            if not shared: continue
            key = (tuple(sorted((a[1], b[1]))), tuple(shared))
            if key in seen: continue
            seen.add(key)
            relations.append({'classes': [a[1], b[1]], 'flow_indices': [a[2], b[2]], 'seconds_apart': round(b[0]-a[0], 2), 'shared_endpoints': [f'{k}: {v}' for k,v in shared], 'timestamps': [str(a[3].get('Timestamp')), str(b[3].get('Timestamp'))], 'ports': [str(a[3].get('Dst Port') or 'unknown'), str(b[3].get('Dst Port') or 'unknown')]})
            if a[1] == 'Reconnaissance' and b[1] in ('DoS', 'DDoS'):
                relations[-1]['interpretation'] = 'The earlier reconnaissance prediction and later disruption prediction may suggest probing followed by attempted disruption; verify independently.'
            else:
                relations[-1]['interpretation'] = 'These predictions may be related, but the shared endpoint and timing do not establish a common actor or cause.'
            if len(relations) >= 20: break
        if len(relations) >= 20: break
    names = [c['category'] for c in categories]
    individual = []
    consolidated = []
    for name, flows in sorted(groups.items(), key=lambda item: (-len(item[1]), item[0])):
        for f in flows:
            m = f.get('metadata') or {}
            explanation = shap_by_flow.get(str(f.get('flow_index')), {})
            supporting = [c for c in explanation.get('contributors', []) if c.get('direction') == 'supports_prediction' and c.get('feature')]
            reasons = []
            for c in supporting[:3]:
                value = c.get('raw_value')
                suffix = '' if value is None else f" (value: {value}{'; imputed' if c.get('input_was_imputed') else ''})"
                reasons.append(str(c['feature']) + suffix)
            why = ('TreeSHAP features supporting the predicted class: ' + ', '.join(reasons) + '.' if reasons else 'Supporting TreeSHAP features were unavailable for this flow.')
            context = f"Source {m.get('Src IP') or 'unknown'}:{m.get('Src Port') or 'unknown'}; destination {m.get('Dst IP') or 'unknown'}:{m.get('Dst Port') or 'unknown'}; timestamp {m.get('Timestamp') or 'unknown'}."
            individual.append({'flow_index': f.get('flow_index'), 'category': name, 'description': DESCRIPTIONS.get(name, 'Review this predicted activity.'), 'why': why, 'context': context})
        sources = {str((f.get('metadata') or {}).get('Src IP')) for f in flows if (f.get('metadata') or {}).get('Src IP')}
        destinations = {str((f.get('metadata') or {}).get('Dst IP')) for f in flows if (f.get('metadata') or {}).get('Dst IP')}
        ports = {str((f.get('metadata') or {}).get('Dst Port')) for f in flows if (f.get('metadata') or {}).get('Dst Port') not in (None, '')}
        dated = sorted((t, str((f.get('metadata') or {}).get('Timestamp'))) for f in flows if (t := _time((f.get('metadata') or {}).get('Timestamp'))) is not None)
        evidence = f"{len(flows)} predicted flow(s), {len(sources)} known source IP(s), {len(destinations)} known destination IP(s), and {len(ports)} known destination port(s)."
        if dated:
            evidence += f" Parseable timestamps span {dated[0][1]} to {dated[-1][1]} ({len(dated)} flow(s)); timezone may be unknown."
        else:
            evidence += ' No usable timestamps were available.'
        if destinations: evidence += ' Example destination IPs: ' + ', '.join(sorted(destinations)[:5]) + '.'
        if ports: evidence += ' Example destination ports: ' + ', '.join(sorted(ports)[:5]) + '.'
        consolidated.append({'category': name, 'flow_count': len(flows), 'description': DESCRIPTIONS.get(name, 'Review this predicted activity.'), 'evidence': evidence, 'interpretation': 'These predictions identify related review leads by class; they do not establish sustained activity, a common actor, or a successful attack.'})
    overall = ('Predicted categories: ' + ', '.join(names) + '. These may represent concurrent activities; review the capture and independent logs before asserting a relationship or attack.' if names else 'No non-benign categories were predicted; this does not establish that the capture is harmless.')
    if relations:
        overall += ' The candidate relationships below share an endpoint and occur within five minutes; these are leads, not proof of coordination.'
    else:
        overall += ' No candidate relationships were identified under the available timestamp and endpoint matching criteria.'
    lines = ['INDIVIDUAL ANALYSIS']
    for item in individual:
        lines.append(f"Flow {item['flow_index']} — {item['category']}: {item['description']} {item['why']} {item['context']}")
    if not individual: lines.append('No non-benign flow predictions were available.')
    lines.append('CONSOLIDATED ANALYSIS')
    for item in consolidated:
        lines.append(f"{item['category']}: {item['description']} {item['evidence']} {item['interpretation']}")
    if not consolidated: lines.append('No non-benign categories were predicted.')
    lines.extend(['COMBINED INTERPRETATION', overall])
    for r in relations:
        lines.append(f"{', '.join(r['classes'])}; flows {r['flow_indices']}; {r['seconds_apart']} seconds apart; {', '.join(r['shared_endpoints'])}; destination ports {', '.join(r['ports'])}; timestamps {' / '.join(r['timestamps'])}. {r['interpretation']}")
    lines.append('Investigation order (by predicted flow count): ' + (', '.join(names) or 'None') + '. This is not a severity or risk score.')
    limits = 'Predictions are not verified incidents. Shared endpoints and timestamps do not establish causation. Verify using the capture and independent logs. TreeSHAP describes the model raw score. Candidate relationships are limited to 20 and 500 subsequent flows per flow.'
    lines.append(limits)
    meanings = {'DoS': 'possible service disruption', 'DDoS': 'possible distributed service disruption', 'Brute Force': 'possible unauthorized access attempts', 'Reconnaissance': 'possible network probing'}
    phrases = list(dict.fromkeys(meanings.get(n, 'other suspicious activity') for n in names))
    what_means = ('The predicted traffic includes ' + ', '.join(phrases) + '.' if phrases else 'No attack category was predicted. This does not establish that the traffic is harmless.')
    brief_recommendations = []
    source_map = {}
    for name in names:
        try:
            rec = get_recommendation(name)
        except KeyError:
            continue
        actions = rec.get('actions') or []
        sources = rec.get('sources') or []
        specific = [x for x in sources if x.get('scope') == 'possible technique context']
        for source in specific:
            source_map[source['url']] = source
        brief_recommendations.append({'category': name, 'action': actions[0] if actions else 'Review related flow evidence.', 'references': specific})
    references = [
        {'id': 'NIST SP 800-86', 'title': 'Guide to Integrating Forensic Techniques into Incident Response', 'url': 'https://csrc.nist.gov/pubs/sp/800/86/final'},
        {'id': 'NIST SP 800-61 Rev. 3', 'title': 'Incident Response Recommendations and Considerations for Cybersecurity Risk Management', 'url': 'https://csrc.nist.gov/pubs/sp/800/61/r3/final'},
        {'id': 'MITRE ATT&CK', 'title': 'MITRE ATT&CK knowledge base', 'url': 'https://attack.mitre.org/'},
    ] + list(source_map.values())
    brief = ['COMBINED ATTACK ANALYSIS', 'Detected categories (predictions): ' + (', '.join(f"{c['category']} ({c['flow_count']} flows)" for c in categories) or 'None') + '.', 'What it means: ' + what_means, 'Overall interpretation: ' + overall]
    if relations:
        r = relations[0]
        brief.append(f"Example flow evidence: flows {r['flow_indices'][0]} and {r['flow_indices'][1]} share {', '.join(r['shared_endpoints'])}, {r['seconds_apart']} seconds apart. {r['interpretation']}")
    if categories:
        shap_names = list(dict.fromkeys(x['feature'] for c in categories for x in c['supporting_features']))[:5]
        if shap_names: brief.append('TreeSHAP supporting features (available flows): ' + ', '.join(shap_names) + '. These explain model scores, not attack causation.')
    if brief_recommendations:
        brief.append('RECOMMENDATIONS')
        brief.extend(f"{x['category']}: {x['action']}" for x in brief_recommendations)
    brief.append('References (investigation context; they do not confirm predictions): ' + '; '.join(f"{x['id']}: {x['url']}" for x in references))
    return {'what_means': what_means, 'brief_recommendations': brief_recommendations, 'references': references, 'display_text': '\n\n'.join(brief), 'individual_analysis': individual, 'consolidated_analysis': consolidated, 'categories': categories, 'relationships': relations, 'priority': [{'rank': i+1, 'category': c['category'], 'reason': f"Ranked by number of predicted flows: {c['flow_count']}. This is a workload ordering, not severity or proven risk."} for i,c in enumerate(categories)], 'overall_interpretation': overall, 'limitations': limits}
