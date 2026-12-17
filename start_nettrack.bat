@echo off
title NetTrack - IT Asset, IPAM & Ticketing Server
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start_nettrack.ps1"
if errorlevel 1 (
    echo.
    pause
)
