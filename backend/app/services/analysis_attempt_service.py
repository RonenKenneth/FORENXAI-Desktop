"""Record the most recent analysis attempt without overwriting prior results."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import threading
from uuid import uuid4


_locks_guard = threading.Lock()
_case_locks = {}


def acquire_case(case_directory):
    """Prevent two threads in this backend process analyzing the same case."""
    key = str(Path(case_directory).resolve())
    with _locks_guard:
        lock = _case_locks.setdefault(key, threading.Lock())
    return lock if lock.acquire(blocking=False) else None


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


def _write(case_directory, data):
    directory = Path(case_directory)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=directory,
                                         prefix='.analysis_attempt_', suffix='.tmp',
                                         delete=False) as stream:
            temp_name = stream.name
            json.dump(data, stream, indent=2, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, directory / 'analysis_attempt.json')
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def begin_attempt(case_directory, file_name):
    attempt = {'id': str(uuid4()), 'status': 'running', 'file_name': file_name,
               'started_at': _utc_now(), 'finished_at': None, 'error': None,
               'stage': 'Preparing evidence'}
    _write(case_directory, attempt)
    return attempt


def update_stage(case_directory, attempt, stage):
    """Persist the actual current operation, without estimating completion time."""
    updated = {**attempt, 'stage': stage}
    _write(case_directory, updated)
    return updated


def finish_attempt(case_directory, attempt, error=None):
    updated = {**attempt, 'status': 'failed' if error is not None else 'completed',
               'finished_at': _utc_now(), 'error': str(error) if error is not None else None,
               'stage': 'Analysis failed' if error is not None else 'Analysis complete'}
    _write(case_directory, updated)
    return updated


def read_attempt(case_directory):
    path = Path(case_directory) / 'analysis_attempt.json'
    if not path.exists():
        return None
    try:
        with path.open(encoding='utf-8') as stream:
            result = json.load(stream)
        if isinstance(result, dict) and result.get('status') in ('running', 'failed', 'completed'):
            return result
    except (OSError, ValueError):
        pass
    return {'status': 'unknown', 'error': 'The latest analysis attempt record could not be read.'}


def display_status(status, attempt):
    state = (attempt or {}).get('status')
    if state == 'failed':
        return 'Last attempt failed; previous result' if status == 'Analyzed' else 'Last attempt failed'
    if state == 'running':
        return 'Analysis running or interrupted'
    if state == 'unknown':
        return 'Last attempt status unavailable'
    return status
