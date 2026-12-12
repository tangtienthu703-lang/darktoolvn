@echo off
REM Đóng gói DarkTool-Engine.exe (chạy trong thư mục engine, cần Python 3.10+)
pip install -r requirements.txt pyinstaller
pyinstaller --onefile --name DarkTool-Engine ^
  --hidden-import uvicorn.logging --hidden-import uvicorn.loops.auto ^
  --hidden-import uvicorn.protocols.http.auto --hidden-import uvicorn.protocols.websockets.auto ^
  --hidden-import uvicorn.lifespan.on server.py
echo.
echo Xong. File nằm trong thư mục dist\DarkTool-Engine.exe
