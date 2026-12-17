"""GUI entry point, built with PyInstaller. No command shell is required."""
import multiprocessing
import sys


def main():
    from cybersafe.desktop import run_desktop
    if "--self-test" in sys.argv:
        from verify_frozen import verify
        return verify()
    return run_desktop(packaged=True)


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
