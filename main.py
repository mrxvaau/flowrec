"""
flowrec/main.py
Entry point — works whether run as 'python main.py' (from inside flowrec/)
or as 'python -m flowrec.main' (from parent dir).
"""

import sys
import os

# Add parent directory to sys.path so 'flowrec' package is always findable.
_here = os.path.dirname(os.path.abspath(__file__))
_parent = os.path.dirname(_here)
if _parent not in sys.path:
    sys.path.insert(0, _parent)

from flowrec.cli.commands import main

if __name__ == "__main__":
    main()
