import sys


def main():
    if len(sys.argv) > 1:
        from cybersafe.cli import main as cli_main

        return cli_main()

    try:
        from cybersafe.desktop import run_desktop
    except ImportError:
        print(
            "Для запуска установите зависимости: python -m pip install -r requirements.txt",
            file=sys.stderr,
        )
        return 1
    return run_desktop(personal=True)


if __name__ == "__main__":
    raise SystemExit(main())
