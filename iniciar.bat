@echo off
cd /d %~dp0
echo QA Tester - bancada de testes de seguranca
echo So testa sistema proprio ou autorizado, ta ligado?
python run.py
pause
