"""Optional Suricata signature alerts and protocol metadata for case review.

The engine uses a configured rules file and an isolated generated configuration.
The feature is disabled until explicitly configured.
"""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

CONFIG = '''%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[0.0.0.0/0,::/0]"
    EXTERNAL_NET: "any"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: "1521"
    SSH_PORTS: "22"
    DNP3_PORTS: "20000"
    MODBUS_PORTS: "502"
    FILE_DATA_PORTS: "[80,110,143]"
    FTP_PORTS: "21"
rule-files:
  - forenxai.rules
default-rule-path: {rule_path}
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - flow
        - http
        - dns
        - tls
        - ssh
logging:
  default-log-level: error
  outputs:
    - console:
        enabled: yes
'''
ALLOWED_EVENTS = frozenset(('alert', 'flow', 'http', 'dns', 'tls', 'ssh'))
MAX_ALERTS = 1000
MAX_EVE_BYTES = 8 * 1024 * 1024
TIMEOUT_SECONDS = 60
MODE = 'signature-detection-v1'


def _digest(path):
    result = hashlib.sha256()
    with Path(path).open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def public_result(value):
    """Expose bounded, validated case results; reject unknown or legacy schemas."""
    if not isinstance(value, dict) or value.get('mode') != MODE:
        return {'status': 'not_configured', 'reason': 'Suricata signature analysis was not run for this case.'}
    if value.get('status') != 'completed':
        return {'status': 'failed', 'mode': MODE, 'reason': value.get('reason', 'Suricata signature analysis did not complete.')}
    counts, alerts = value.get('event_counts'), value.get('alerts')
    if (not isinstance(counts, dict) or any(k not in ALLOWED_EVENTS or type(v) is not int or v < 0 for k, v in counts.items())
            or not isinstance(alerts, list) or len(alerts) > MAX_ALERTS or not all(isinstance(x, dict) for x in alerts)):
        return {'status': 'failed', 'mode': MODE, 'reason': 'Invalid Suricata results.'}
    digest, rules_digest = value.get('capture_sha256', ''), value.get('rules_sha256', '')
    if any(not isinstance(d, str) or len(d) != 64 or any(c not in '0123456789abcdef' for c in d) for d in (digest, rules_digest)):
        return {'status': 'failed', 'mode': MODE, 'reason': 'Invalid evidence or rules checksum.'}
    fields = ('timestamp', 'src_ip', 'src_port', 'dest_ip', 'dest_port', 'proto', 'signature_id', 'signature', 'category', 'severity')
    safe = [{k: v for k, v in x.items() if k in fields and (isinstance(v, (str, int)) and not isinstance(v, bool))} for x in alerts]
    return {'status': 'completed', 'mode': MODE, 'capture_sha256': digest, 'rules_sha256': rules_digest,
            'engine_version': '8.0.7', 'event_counts': dict(counts), 'alerts': safe,
            'alert_count': counts.get('alert', 0), 'alerts_truncated': counts.get('alert', 0) > len(safe),
            'reason': 'Signature alerts require investigator verification; absence of alerts does not establish a clean capture.'}


def analyze_capture(evidence_file, **_ignored):
    mac_binary = Path('/opt/homebrew/bin/suricata')
    mac_rules = Path('/opt/homebrew/var/lib/suricata/rules/suricata.rules')
    auto_mac = sys.platform == 'darwin' and mac_binary.is_file() and mac_rules.is_file()
    enabled = os.environ.get('FORENXAI_SURICATA_ENABLED', '1' if auto_mac else '0')
    if enabled != '1':
        return {'status': 'not_configured', 'reason': 'Optional Suricata signature analysis is disabled.'}
    executable = os.environ.get('FORENXAI_SURICATA_EXECUTABLE', str(mac_binary) if auto_mac else '')
    if not executable or not Path(executable).is_absolute() or not Path(executable).is_file():
        return {'status': 'failed', 'mode': MODE, 'reason': 'Set an absolute path to Suricata 8.0.7.'}
    rules = Path(os.environ.get('FORENXAI_SURICATA_RULES', str(mac_rules) if auto_mac else ''))
    if not rules.is_absolute() or not rules.is_file():
        return {'status': 'failed', 'mode': MODE, 'reason': 'Set FORENXAI_SURICATA_RULES to an absolute path to a Suricata rule file.'}
    process = None
    try:
        version = subprocess.run([executable, '-V'], capture_output=True, text=True, timeout=5, check=True)
        if version.stdout.strip() != 'This is Suricata version 8.0.7 RELEASE':
            raise ValueError('Unverified Suricata version')
        with tempfile.TemporaryDirectory(prefix='forenxai-suricata-') as temp:
            work = Path(temp)
            source = Path(evidence_file)
            before = _digest(source)
            capture = work / 'evidence.pcap'
            shutil.copyfile(source, capture)
            if _digest(capture) != before or _digest(source) != before:
                raise ValueError('Evidence changed during copy')
            rules_hash = _digest(rules)
            copied_rules = work / 'forenxai.rules'
            shutil.copyfile(rules, copied_rules)
            if _digest(copied_rules) != rules_hash or _digest(rules) != rules_hash:
                raise ValueError('Rules changed during copy')
            config = work / 'suricata.yaml'
            config.write_text(CONFIG.replace('{rule_path}', json.dumps(str(work))), encoding='utf-8')
            process = subprocess.Popen([executable, '-c', str(config),
                                        '-r', str(capture), '-l', str(work)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            eve = work / 'eve.json'
            deadline = time.monotonic() + TIMEOUT_SECONDS
            while process.poll() is None:
                if time.monotonic() > deadline or (eve.exists() and eve.stat().st_size > MAX_EVE_BYTES):
                    process.kill()
                    process.wait()
                    raise ValueError('Engine timeout or metadata output limit exceeded')
                time.sleep(0.1)
            if process.returncode != 0 or not eve.is_file() or eve.stat().st_size > MAX_EVE_BYTES:
                raise ValueError('Engine did not produce bounded metadata')
            counts = Counter()
            alerts = []
            with eve.open('r', encoding='utf-8') as stream:
                for line in stream:
                    event = json.loads(line)
                    kind = event.get('event_type')
                    if kind not in ALLOWED_EVENTS:
                        raise ValueError('Unexpected event type')
                    counts[kind] += 1
                    if kind == 'alert' and len(alerts) < MAX_ALERTS:
                        detail = event.get('alert', {})
                        if not isinstance(detail, dict):
                            raise ValueError('Invalid alert')
                        alerts.append({**{k: event[k] for k in ('timestamp', 'src_ip', 'src_port', 'dest_ip', 'dest_port', 'proto') if k in event},
                                       **{k: detail[k] for k in ('signature_id', 'signature', 'category', 'severity') if k in detail}})
            if _digest(capture) != before or _digest(source) != before:
                raise ValueError('Evidence changed during analysis')
            return public_result({'status': 'completed', 'mode': MODE, 'capture_sha256': before,
                                  'rules_sha256': rules_hash, 'event_counts': dict(counts), 'alerts': alerts})
    except (OSError, ValueError, subprocess.SubprocessError, json.JSONDecodeError):
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        return {'status': 'failed', 'mode': MODE, 'reason': 'Suricata signature analysis failed or exceeded limits.'}
