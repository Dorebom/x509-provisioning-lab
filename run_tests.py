"""Run test suite from extracted ZIP without setuptools."""
import os
from pathlib import Path
import sys
import unittest
root = Path(__file__).resolve().parent
src = str(root / 'src')
sys.path.insert(0, src)
os.environ['PYTHONPATH'] = src + (os.pathsep + os.environ['PYTHONPATH'] if os.environ.get('PYTHONPATH') else '')
if __name__ == '__main__':
    suite = unittest.defaultTestLoader.discover(str(root / 'tests'), pattern='test_*.py')
    progress = os.environ.get('X509LAB_CI_TEST_PROGRESS')
    if progress:
        from scripts.ci_diagnostics import run_with_progress
        result = run_with_progress(suite, Path(progress))
    else:
        result = unittest.TextTestRunner(verbosity=2).run(suite)
    ok = result.wasSuccessful()
    raise SystemExit(0 if ok else 1)
