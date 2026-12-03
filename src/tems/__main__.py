"""Entry point for ``python -m tems`` and the ``tems`` command; the CLI lives in :mod:`tems.cli`."""

import os
import sys

from tems.cli import app
from tems.sanitize import clean


def main() -> None:
    """Run the TEMS CLI; any unexpected failure ends in one clean line, not a traceback.

    Set ``TEMS_DEBUG=1`` to see the full traceback when diagnosing a problem.
    """
    try:
        app(prog_name="tems")
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        if os.environ.get("TEMS_DEBUG"):
            raise
        message = clean(exc, 300) or "no details"
        print(
            f"Error: unexpected failure ({type(exc).__name__}): {message}\n"
            "Set TEMS_DEBUG=1 for the full traceback.",
            file=sys.stderr,
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
