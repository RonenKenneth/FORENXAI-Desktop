"""Verify an original captured packet record, not its membership in an ML flow."""
from hashlib import sha256
from pathlib import Path
import re
from scapy.all import PcapReader


def _file_digest(path):
    hasher=sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):hasher.update(chunk)
    return hasher.hexdigest()


def verify_packet_reference(path, expected_evidence_sha256, saved_packet):
    path=Path(path)
    if not path.is_file():raise FileNotFoundError('Evidence capture was not found')
    if not re.fullmatch(r'[a-fA-F0-9]{64}',str(expected_evidence_sha256 or '')):
        return {'status':'unavailable','message':'The saved capture SHA-256 is missing or invalid.'}
    expected_packet=saved_packet.get('captured_packet_sha256')
    if not re.fullmatch(r'[a-fA-F0-9]{64}',str(expected_packet or '')):
        return {'status':'unavailable','message':'This case has no stored captured-packet digest; reanalysis is needed.'}
    number=saved_packet.get('packet_number')
    if isinstance(number,bool) or not isinstance(number,int) or number<1:
        return {'status':'unavailable','message':'The saved packet number is invalid.'}
    before=_file_digest(path)
    if before.lower()!=expected_evidence_sha256.lower():
        return {'status':'evidence_mismatch','message':'Capture hash differs from the stored case hash; packet identity was not confirmed.'}
    actual=None
    with PcapReader(str(path)) as reader:
        for index,packet in enumerate(reader,1):
            if index==number:
                raw=getattr(packet,'original',None)
                if isinstance(raw,bytes):actual=sha256(raw).hexdigest()
                break
    after=_file_digest(path)
    if after!=before:
        return {'status':'evidence_mismatch','message':'Capture changed while verification was running.'}
    if actual is None:
        return {'status':'unavailable','message':'Packet record or its captured bytes were unavailable.'}
    if actual.lower()!=expected_packet.lower():
        return {'status':'packet_mismatch','message':'Captured packet bytes do not match the stored packet digest.'}
    return {'status':'verified_packet_identity','packet_number':number,'evidence_sha256':before,
            'captured_packet_sha256':actual,
            'message':'The capture hash, packet ordinal, and captured-byte hash match the saved case. This does not verify assignment to a CICFlowMeter flow.'}
