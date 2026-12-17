# Windows x64 без установки

[Скачать CyberSafeAI-Portable-x64.zip](https://github.com/kama1ovv/CyberSafeAI/releases/download/v1.8.0/CyberSafeAI-Portable-x64.zip) · [К выбору версии](../README.md)

1. Щёлкните архив правой кнопкой мыши и выберите **Извлечь всё**.
2. Откройте извлечённую папку `CyberSafeAI` и запустите `CyberSafeAI.exe`. Оставьте папку `_internal` рядом с EXE. Для распаковки потребуется около 611 МБ свободного места.
3. Нажмите **Деморежим** или [подключитесь по приглашению](../Python/windows/START.txt).

Отдельно устанавливать Python не требуется. Для принудительного запуска демонстрации откройте PowerShell рядом с EXE и выполните `.\CyberSafeAI.exe --demo`. Для ввода нового приглашения используйте `.\CyberSafeAI.exe --connect`.

Для проверки скачанного архива выполните команду из папки загрузки и сравните значение с [SHA256SUMS.txt](../SHA256SUMS.txt).

```powershell
Get-FileHash .\CyberSafeAI-Portable-x64.zip -Algorithm SHA256
```
