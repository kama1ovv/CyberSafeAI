# Установка на Windows x64

[Скачать CyberSafeAI-Setup.msi](https://github.com/kama1ovv/CyberSafeAI/releases/download/v1.8.1/CyberSafeAI-Setup.msi) · [К выбору версии](../README.md)

1. Закройте ранее запущенную версию CyberSafe AI.
2. Откройте MSI и нажмите **Установить**. Установка выполняется для текущего пользователя Windows.
3. Откройте **CyberSafe AI** из меню «Пуск» или с рабочего стола.
4. Выберите **На этом устройстве** для регистрации по коду из письма и сохранения данных на ПК, **Деморежим** для временной базы или [подключитесь по приглашению](../Python/windows/START.txt).

Для обновления запустите установщик более новой версии. Для удаления откройте **Параметры Windows → Приложения → Установленные приложения** и найдите CyberSafe AI.

Если ранее был выбран сервер, используйте `CyberSafeAI.exe --personal` для входа в личный профиль или `CyberSafeAI.exe --demo` для демонстрации.

Для проверки файла откройте PowerShell в папке загрузки и сравните результат с [SHA256SUMS.txt](../SHA256SUMS.txt).

```powershell
Get-FileHash .\CyberSafeAI-Setup.msi -Algorithm SHA256
```
