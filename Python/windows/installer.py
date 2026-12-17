"""Build a per-user Windows Installer database from the tested application directory.

Requires Windows x64 and CPython 3.12 (the last Python with msilib).
"""
import msilib as msi
from msilib import schema, sequence
from pathlib import Path
import sys
from uuid import UUID, uuid5

PRODUCT = "CyberSafe AI"
VERSION = "1.8.1"
UPGRADE = "{657930E3-2C07-4BD3-9AC8-4E9712B98932}"
PRODUCT_CODE = "{D51FFC9F-EC8E-4FBD-AE6E-901CE40C58AB}"


def ui(db):
    msi.add_data(db, "TextStyle", [
        ("Normal", "Segoe UI", 10, 0, 0), ("Heading", "Segoe UI", 16, 0, 1)])
    msi.add_data(db, "InstallUISequence", [
        ("Welcome", "NOT Installed", 1250), ("Progress", None, 1280),
        ("Finish", "NOT Installed", -1)])
    title = "CyberSafe AI"
    welcome = msi.Dialog(db, "Welcome", 50, 50, 350, 172, 3, title, "Install", "Install", "Cancel")
    welcome.text("Title", 18, 16, 310, 26, 3, "{\\Heading}CyberSafe AI")
    welcome.text("About", 18, 53, 312, 68, 3,
                 "Установить CyberSafe AI для текущего пользователя? "
                 "Программа добавит ярлыки на рабочий стол и в меню «Пуск». "
                 "Для запуска не требуется Python.")
    welcome.pushbutton("Install", 142, 133, 98, 22, 3, "Установить", "Cancel").event("EndDialog", "Return")
    welcome.pushbutton("Cancel", 248, 133, 82, 22, 3, "Отмена", "Install").event("EndDialog", "Exit")
    progress = msi.Dialog(db, "Progress", 50, 50, 350, 110, 1, title, "Message", None, None)
    progress.text("Message", 18, 15, 310, 32, 3, "CyberSafe AI   ·   Подождите, пока Windows завершит операцию.")
    bar = progress.control("Bar", "ProgressBar", 18, 58, 314, 15, 3, None, None, None, None)
    bar.mapping("SetProgress", "Progress")
    done = msi.Dialog(db, "Finish", 50, 50, 350, 138, 3, title, "OK", "OK", "OK")
    done.text("Title", 18, 15, 314, 28, 3, "{\\Heading}Установка завершена")
    done.text("Message", 18, 54, 314, 37, 3, "Запустите CyberSafe AI через ярлык на рабочем столе.")
    done.pushbutton("OK", 245, 99, 84, 22, 3, "Готово", "OK").event("EndDialog", "Return")


def build(root, output):
    if not (root / "CyberSafeAI.exe").is_file() or output.exists():
        raise ValueError("Проверьте путь к приложению и выберите новое имя для MSI.")
    db = msi.init_database(str(output), schema, PRODUCT, PRODUCT_CODE, VERSION, PRODUCT)
    info = db.GetSummaryInformation(10)
    info.SetProperty(msi.PID_WORDCOUNT, 10)  # Embedded cabinet + a non-elevated installation.
    info.Persist()
    del info
    msi.add_data(db, "Property", [
        ("DefaultUIFont", "Normal"), ("INSTALLLEVEL", "1"), ("UpgradeCode", UPGRADE),
        ("SecureCustomProperties", "OLDERAPP"), ("ARPNOMODIFY", "1"), ("ARPPRODUCTICON", "CyberSafe.ico")])
    msi.add_data(db, "Upgrade", [(UPGRADE, None, VERSION, None, 1, None, "OLDERAPP")])
    msi.add_data(db, "InstallExecuteSequence", [
        (action, cond, 1450 if action == "RemoveExistingProducts" else order)
        for action, cond, order in sequence.InstallExecuteSequence])
    msi.add_data(db, "InstallUISequence", [r for r in sequence.InstallUISequence if r[2] > 0])
    msi.add_data(db, "AdminExecuteSequence", sequence.AdminExecuteSequence)
    msi.add_data(db, "AdminUISequence", [r for r in sequence.AdminUISequence if r[2] > 0])
    ui(db)
    feature = msi.Feature(db, "Application", PRODUCT, PRODUCT, 1, directory="INSTALLDIR")
    cabinet = msi.CAB("CyberSafe.cab")
    target = msi.Directory(db, cabinet, None, str(root), "TARGETDIR", "SourceDir")
    local = msi.Directory(db, cabinet, target, "", "LocalAppDataFolder", ".")
    programs = msi.Directory(db, cabinet, local, "", "Programs", "Programs")
    install = msi.Directory(db, cabinet, programs, "", "INSTALLDIR", "CYBERAI|CyberSafe AI")
    folders = {root: install}
    files = sorted(root.rglob("*"))
    for number, path in enumerate(files):
        if path.is_dir():
            parent = folders[path.parent]
            label = parent.make_short(path.name) + "|" + path.name
            folders[path] = msi.Directory(db, cabinet, parent, path.name, f"D{number}", label)
    for number, (path, folder) in enumerate(folders.items()):
        members = sorted(f for f in path.iterdir() if f.is_file())
        if not members:
            continue
        component_id = str(uuid5(UUID(UPGRADE), path.relative_to(root).as_posix()))
        folder.start_component(f"C{number}", feature, 0, "CyberSafeAI.exe" if path == root else members[0].name,
                               "{" + component_id + "}")
        for child in members:
            file_id = folder.add_file(child.name, version="1.8.1.0" if child.name=="CyberSafeAI.exe" else None)
            if child.name == "CyberSafeAI.exe":
                exe_id = file_id
    msi.add_data(db, "Icon", [("CyberSafe.ico", msi.Binary(str(root / "_internal/cybersafe/static/cybersafe.ico")))])
    for folder in ("ProgramMenuFolder", "DesktopFolder"):
        msi.Directory(db, cabinet, target, "", folder, ".")
        msi.add_data(db, "Shortcut", [(folder+"Link", folder, "CYBERAI|CyberSafe AI", "C0",
                     "[#" + exe_id + "]", None, PRODUCT, None, "CyberSafe.ico", 0, 1, "INSTALLDIR")])
    cabinet.commit(db)
    db.Close()
    print("MSI", output.name, output.stat().st_size, "bytes", cabinet.index, "files")


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
