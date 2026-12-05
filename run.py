#!/usr/bin/env python3
"""Start CIPHER. Equivalent to `python -m backend` or the `cipher` command after `pip install .`."""
import sys

if sys.version_info < (3, 11):  # noqa: UP036 - friendly message before newer syntax is imported
    sys.exit(f"CIPHER needs Python 3.11 or newer (this is {sys.version.split()[0]}).")

from backend.launcher import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
