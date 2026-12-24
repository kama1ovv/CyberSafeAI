"""GUI entry point, built with PyInstaller. No command shell is required."""
import multiprocessing
import sys


def main():
    from cybersafe.desktop import run_desktop
    if "--self-test" in sys.argv:
        from verify_frozen import verify
        return verify()
    # Opening a shortcut always uses local profiles, even with an old saved server.
    if any(arg in sys.argv for arg in ("--demo", "--connect", "--owner")):
        return run_desktop(packaged=True)
    return run_desktop(personal=True)


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
