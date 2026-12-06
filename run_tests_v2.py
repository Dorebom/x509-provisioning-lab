"""Run v2 normal-profile tests (including WS-00), without installing the package."""
from pathlib import Path
import sys
import unittest
root=Path(__file__).resolve().parent
sys.path.insert(0,str(root/'src'))
if __name__=='__main__':
    suite=unittest.TestSuite()
    for pattern in ('test_v2.py','test_assessment_v021.py','test_hardening.py','test_reassessment_v022.py','test_san_profile.py','test_ws00.py'):
        suite.addTests(unittest.defaultTestLoader.discover(str(root/'tests'),pattern=pattern))
    raise SystemExit(0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1)
