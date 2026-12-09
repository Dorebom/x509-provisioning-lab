"""Bounded test execution and durable, non-secret per-test progress evidence."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import time
import unittest


def test_timeout_seconds(platform_name: str) -> int:
    """Windows CI needs headroom for its slower filesystem and process work."""
    return 1200 if platform_name == 'nt' else 600


def run_logged(cmd, *, cwd, env, path: Path, timeout: int) -> dict:
    started = time.monotonic()
    timed_out = False
    with path.open('wb') as stream:
        try:
            result = subprocess.run(cmd, cwd=cwd, env=env, stdout=stream,
                                    stderr=subprocess.STDOUT, timeout=timeout)
            rc = result.returncode
        except subprocess.TimeoutExpired:
            rc = 124
            timed_out = True
            stream.write(f'\nCommand timed out after {timeout}s; no success inferred.\n'.encode('ascii'))
    return {'exit_code': rc, 'timed_out': timed_out, 'timeout_seconds': timeout,
            'elapsed_seconds': round(time.monotonic() - started, 3)}


def run_with_progress(suite, path: Path, *, stream=None):
    """One flushed START/FINISH pair per test; no request bodies or exception text."""
    with path.open('w', encoding='utf-8', newline='\n') as trace:
        def emit(record):
            trace.write(json.dumps(record, ensure_ascii=True, allow_nan=False) + '\n')
            trace.flush()

        class TimedResult(unittest.TextTestResult):
            # Monotonic aggregation: a later subtest skip or failure cannot
            # erase a more severe outcome. Missing callbacks still fail closed.
            _priority = {'PASS': 0, 'SKIP': 1, 'EXPECTED_FAILURE': 2,
                         'UNEXPECTED_SUCCESS': 3, 'FAIL': 4, 'ERROR': 5}
            _outcome = None

            def _record(self, outcome):
                if self._outcome is None or self._priority[outcome] > self._priority[self._outcome]:
                    self._outcome = outcome

            def startTest(self, test):
                self._started = time.monotonic()
                self._outcome = None
                emit({'event': 'START', 'test': test.id()})
                super().startTest(test)

            def addSuccess(self, test):
                self._record('PASS')
                super().addSuccess(test)

            def addFailure(self, test, err):
                self._record('FAIL')
                super().addFailure(test, err)

            def addError(self, test, err):
                self._record('ERROR')
                super().addError(test, err)

            def addSkip(self, test, reason):
                self._record('SKIP')
                super().addSkip(test, reason)

            def addExpectedFailure(self, test, err):
                self._record('EXPECTED_FAILURE')
                super().addExpectedFailure(test, err)

            def addUnexpectedSuccess(self, test):
                self._record('UNEXPECTED_SUCCESS')
                super().addUnexpectedSuccess(test)

            def addSubTest(self, test, subtest, err):
                if err is not None:
                    self._record('FAIL' if issubclass(err[0], test.failureException) else 'ERROR')
                super().addSubTest(test, subtest, err)

            def stopTest(self, test):
                elapsed = round(time.monotonic() - self._started, 6)
                super().stopTest(test)
                emit({'event': 'FINISH', 'test': test.id(), 'seconds': elapsed, 'outcome': self._outcome or 'ERROR'})

        kwargs = {'verbosity': 2, 'resultclass': TimedResult}
        if stream is not None:
            kwargs['stream'] = stream
        return unittest.TextTestRunner(**kwargs).run(suite)


def summarize_progress(path: Path) -> dict:
    """Reject malformed/duplicate progress and expose the unfinished test on timeout."""
    started = set()
    finished = {}
    active = None
    last_started = None
    last_finished = None
    valid = True
    try:
        with path.open(encoding='utf-8') as stream:
            for line in stream:
                row = json.loads(line)
                test = row['test']
                if not isinstance(test, str) or not test:
                    raise ValueError('Invalid test id')
                if row['event'] == 'START':
                    if active is not None or test in started:
                        raise ValueError('Duplicate or overlapping test')
                    started.add(test)
                    active = last_started = test
                elif row['event'] == 'FINISH':
                    seconds = row['seconds']
                    if active != test or type(seconds) not in (int, float) or not 0 <= seconds < float('inf'):
                        raise ValueError('Invalid test finish')
                    finished[test] = seconds
                    active = None
                    last_finished = test
                else:
                    raise ValueError('Unknown progress event')
    except (OSError, UnicodeError, ValueError, TypeError, KeyError):
        valid = False
    return {'valid': valid, 'started': len(started), 'finished': len(finished),
            'in_flight': active, 'last_started': last_started, 'last_finished': last_finished,
            'slowest': [{'test': name, 'seconds': seconds} for name, seconds in
                        sorted(finished.items(), key=lambda x: (-x[1], x[0]))[:10]]}
