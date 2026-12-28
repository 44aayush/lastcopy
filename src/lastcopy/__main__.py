"""Module execution entry point (`python -m lastcopy`)."""

from __future__ import annotations

import sys

from lastcopy.cli import main

if __name__ == "__main__":
    sys.exit(main())
