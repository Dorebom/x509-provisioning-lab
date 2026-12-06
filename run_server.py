"""Start the local-first X.509 lab REST server."""
import sys
from run_x509lab_v2 import main
if __name__=='__main__':raise SystemExit(main(['serve',*sys.argv[1:]]))
