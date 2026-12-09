"""Run DARK-WEBSCAN with: python -m dark_webscan"""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
