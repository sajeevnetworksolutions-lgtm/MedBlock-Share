@echo off
title MedBlock-Share Full-Stack Architecture
echo ===============================================================================
echo  MedBlock-Share: Decentralized Patient-Centric EHR Sharing
echo  via Proxy Re-Encryption, Emergency Tele-Triage & Tamper-Alert Proxy Forensics
echo ===============================================================================
echo.
echo [*] Starting Local Hardhat EVM Node (8545) + MedBlockRegistry + Server (http://localhost:4000) ...
echo [*] Open your web browser at: http://localhost:4000
echo.
node "%~dp0scripts\start_local_stack.js"
pause
