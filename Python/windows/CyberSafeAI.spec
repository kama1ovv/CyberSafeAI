# Build from the repository root using Python 3.12 on Windows x64.
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, copy_metadata

root = Path(SPECPATH).parent
assets = [(str(root / "cybersafe" / name), "cybersafe/" + name)
          for name in ("templates", "static", "ocr_models")]
assets += [(str(root / "licenses"), "licenses")]
assets += collect_data_files("rapidocr", includes=["**/*.yaml", "**/*.txt", "models/PP-OCRv6_det_small.onnx"])
for name in ("rapidocr", "onnxruntime", "email-validator", "keyring", "psycopg", "cheroot"):
    assets += copy_metadata(name)
if (root / "windows/server.txt").exists():
    assets += [(str(root / "windows/server.txt"), ".")]

import sys
zxing = Path(sys.prefix) / "Lib/site-packages/zxing_cpp.libs"
binaries = [(str(p), "zxing_cpp.libs") for p in zxing.glob("*.dll")]
analysis = Analysis([str(root / "windows/launcher.py")], pathex=[str(root)], datas=assets, binaries=binaries,
    hiddenimports=["sqlalchemy.dialects.postgresql.psycopg", "sqlalchemy.dialects.sqlite.pysqlite",
                   "keyring.backends.Windows", "keyring.backends.fail", "psycopg_binary",
                   "sqlcipher3.dbapi2", "encodings.idna"],
    excludes=["matplotlib", "tkinter", "IPython", "pytest", "torch", "pandas", "scipy", "pytest_cov"])
# The desktop uses Widgets and WebEngine without QML or debugging resources.
def needed(entry):
    name = entry[0].replace(chr(92), "/")
    # The scanner reads still images, never video streams.
    if name.lower().startswith("cv2/opencv_videoio_ffmpeg"):
        return False
    if name.startswith("PySide6/qml/") or ".debug." in name:
        return False
    if name.startswith("PySide6/translations/"):
        leaf = name.split("/")[-1]
        return leaf in ("ru.pak", "en-US.pak", "en-GB.pak") or leaf.endswith(("_ru.qm", "_en.qm"))
    return True

analysis.datas = [f for f in analysis.datas if needed(f)]
analysis.binaries = [f for f in analysis.binaries if needed(f)]
# PyInstaller follows imports from the QML plugins before we filter them.
# Keep Qt libraries needed by the remaining native extensions and plugins,
# including dependencies loaded through the Windows delay-import table.
import pefile

def qt_dependencies(entries):
    qt = {Path(name).name.lower(): src for name, src, _ in entries
          if Path(name).name.lower().startswith("qt6") and name.lower().endswith(".dll")}
    pending = [src for name, src, _ in entries if name.lower().endswith((".pyd", ".exe", ".dll"))
               and Path(name).name.lower() not in qt and "pyside6" in name.lower()]
    used = set()
    while pending:
        with pefile.PE(pending.pop(), fast_load=True) as pe:
            tables = ("IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT")
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[t] for t in tables])
            for table in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
                for entry in getattr(pe, table, ()):
                    key = entry.dll.decode("ascii").lower()
                    if key in qt and key not in used:
                        used.add(key)
                        pending.append(qt[key])
    assert {"qt6core.dll", "qt6webenginecore.dll", "qt6widgets.dll"} <= used
    return set(qt) - used

unused_qt = qt_dependencies(analysis.binaries)
analysis.binaries = [f for f in analysis.binaries if Path(f[0]).name.lower() not in unused_qt]
pyz = PYZ(analysis.pure)
exe = EXE(pyz, analysis.scripts, [], exclude_binaries=True, name="CyberSafeAI",
          icon=str(root / "cybersafe/static/cybersafe.ico"), version=str(root / "windows/version.txt"),
          debug=False, strip=False, upx=False, console=False)
dist = COLLECT(exe, analysis.binaries, analysis.datas, strip=False, upx=False, name="CyberSafeAI")
