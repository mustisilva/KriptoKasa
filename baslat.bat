@echo off
title KriptoKasa Local Sunucu
color 0B
echo Gerekli kutuphane kontrol ediliyor...
pip install flask >nul 2>&1
cls
python app.py
pause