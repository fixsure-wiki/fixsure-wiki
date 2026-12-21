@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ==================================================
echo   fix_sure beta CTK v1.2.2 (customtkinter UI)
echo   6 features: Vanguard / Security apps / Steam / Diagnosis / Wiki / DISM+SFC
echo ==================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python이 없습니다. https://www.python.org/downloads/windows/ 에서 설치하세요.
  echo         설치할 때 "Add python.exe to PATH" 를 꼭 체크하세요.
  pause
  exit /b 1
)

python -c "import tkinter" >nul 2>nul
if errorlevel 1 (
  echo [ERROR] tkinter 가 없습니다. Python 설치 파일을 다시 실행해 "tcl/tk and IDLE" 를 체크하세요.
  pause
  exit /b 1
)

echo [0/3] 문법 검사 (py_compile)...
python -m py_compile fix_sure_beta_ctk.py
if errorlevel 1 goto :fail

echo [1/3] PyInstaller + customtkinter 설치/업데이트 중...
python -m pip install --upgrade pyinstaller customtkinter
if errorlevel 1 goto :fail

echo.
echo [2/3] exe 빌드 중... (2~3분 걸립니다, customtkinter 리소스 포함)
python -m PyInstaller --onefile --noconsole --uac-admin --collect-all customtkinter --name fix_sure_beta_ctk --clean --noconfirm fix_sure_beta_ctk.py
if errorlevel 1 goto :fail

echo.
if exist "dist\fix_sure_beta_ctk.exe" (
  echo [3/3] 빌드 완료: %cd%\dist\fix_sure_beta_ctk.exe
  echo.
  echo - --collect-all customtkinter 로 테마·폰트 리소스를 함께 넣었습니다.
  echo - --uac-admin: DISM·SFC·서비스 재시작에 필요한 관리자 권한을 처음부터 요청합니다.
  echo - 처음 실행할 때 Windows SmartScreen 이 뜨면 "추가 정보" - "실행" 을 누르세요.
  echo - 배포는 dist\fix_sure_beta_ctk.exe 파일 하나만 올리면 됩니다.
  explorer "dist"
  pause
  exit /b 0
) else (
  echo [ERROR] dist\fix_sure_beta_ctk.exe 를 찾지 못했습니다.
  goto :fail
)

:fail
echo.
echo [FAILED] 위 메시지를 확인하세요.
pause
exit /b 1
