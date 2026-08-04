"""Allow running as: python -m ssh_sentinel"""

import sys

from .cli import main

sys.exit(main())
