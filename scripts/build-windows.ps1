# Собирает один sdr-analyse.exe для ПК без установленного Python.
# Запуск на Windows из корня репозитория:  powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
$ErrorActionPreference = "Stop"
python -m venv .venv-build
.\.venv-build\Scripts\python -m pip install --upgrade pip
.\.venv-build\Scripts\python -m pip install . pyinstaller
.\.venv-build\Scripts\pyinstaller --onefile --console --name sdr-analyse `
    --collect-data sdrdoctor --collect-submodules rich `
    sdrdoctor\__main__.py
Write-Host "Готово: dist\sdr-analyse.exe"
