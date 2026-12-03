"""Bootstrap for the TEMS Windows service (see install_windows_service.ps1).

The Service Control Manager starts this file with the *base* Python
interpreter, because a virtual environment's python.exe is a launcher that
runs the real interpreter as a child process, which the SCM cannot talk to.
This script therefore adds the virtual environment's site-packages itself,
then hands over to tems.winservice.

Command line: --venv DIR --workdir DIR -- <tems arguments>
"""

import site
import sys
from pathlib import Path


def main() -> None:
    argv = sys.argv[1:]
    try:
        venv = Path(argv[argv.index("--venv") + 1])
    except (ValueError, IndexError):
        sys.exit("usage: tems_service_host.py --venv DIR --workdir DIR -- <tems args>")
    site_packages = venv / "Lib" / "site-packages"
    if not site_packages.is_dir():
        sys.exit(f"virtual environment not found: {site_packages}")
    site.addsitedir(str(site_packages))  # also processes .pth files (pywin32, editable install)

    from tems.winservice import run_service

    run_service(argv)


if __name__ == "__main__":
    main()
