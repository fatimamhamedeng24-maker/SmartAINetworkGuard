"""Entry point for Smart AI Network Guard.

Internal flags:
  --elevated   started by UAC to apply a prepared network blocking session
  --cleanup    remove firewall rules left by an earlier crash, then exit
  --smoke      open the window briefly and close it (used for GUI checks)
"""

from __future__ import annotations

import sys

from utils import (
    ActivityLog, acquire_single_instance, app_data_dir, enable_dpi_awareness,
    is_admin, release_single_instance, setup_logging, show_message,
)


def run_cleanup() -> int:
    """Remove old project firewall rules from an elevated helper process."""
    from session_manager import SessionController

    if not is_admin():
        show_message("Administrator permission is required to remove firewall rules.", error=True)
        return 1
    controller = SessionController(app_data_dir(), ActivityLog())
    success, message = controller.cleanup_previous()
    show_message(message, error=not success)
    return 0 if success else 1


def main() -> int:
    setup_logging()
    enable_dpi_awareness()
    arguments = set(sys.argv[1:])
    elevated = "--elevated" in arguments
    cleanup = "--cleanup" in arguments
    smoke = "--smoke" in arguments

    # The elevated copy starts before the original window closes, so wait a bit.
    handle = acquire_single_instance(timeout=8 if (elevated or cleanup) else 0)
    if not handle:
        show_message("Smart AI Network Guard is already running.", error=True)
        return 1
    try:
        if cleanup:
            return run_cleanup()
        from ui import GuardApp

        app = GuardApp(smoke=smoke)
        app.mainloop()
        if smoke:
            print("SMOKE OK")
        return 0
    finally:
        release_single_instance(handle)


if __name__ == "__main__":
    sys.exit(main())
