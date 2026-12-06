"""Run v0.2.0 CLI from a source checkout; v0.1 CLI remains separate."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent/'src'))
from x509_provisioning_lab.v2.launcher import main
if __name__=='__main__':raise SystemExit(main())
