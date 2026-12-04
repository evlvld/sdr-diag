# Собирает один sdr-analyse.exe для ПК без установленного Python.
# Запуск на Windows из корня репозитория:  powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
#
# ИКОНКА ОБЯЗАТЕЛЬНА. Каждый exe собирается с assets\sdr-analyse.ico
# (исходник assets\sdr-analyse.png). Не убирайте --icon: без него в проводнике
# будет стандартная иконка Python.
$ErrorActionPreference = "Stop"
$Icon = "assets\sdr-analyse.ico"
if (-not (Test-Path $Icon)) {
    throw "Сборка остановлена: нет $Icon. Иконка должна быть в каждом билде."
}
python -m venv .venv-build
.\.venv-build\Scripts\python -m pip install --upgrade pip
.\.venv-build\Scripts\python -m pip install . pyinstaller
.\.venv-build\Scripts\pyinstaller --onefile --console --name sdr-analyse `
    --icon $Icon `
    --collect-data sdrdoctor --collect-submodules rich `
    sdrdoctor\__main__.py
Write-Host "Готово: dist\sdr-analyse.exe (иконка $Icon)"
