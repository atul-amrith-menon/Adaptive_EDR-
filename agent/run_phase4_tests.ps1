# run_phase4_tests.ps1
# This script automates the remaining Phase 4 verification tests for the EDR agent.

Write-Host "=== Starting EDR Phase 4 Verification ===" -ForegroundColor Cyan

# 1. Temp Execution Test (Step 4.2)
Write-Host "[*] Copying cmd.exe to Temp folder..." -ForegroundColor Yellow
$temp_exe = Join-Path $env:TEMP "temp_cmd.exe"
Copy-Item "C:\Windows\System32\cmd.exe" -Destination $temp_exe -Force

Write-Host "[*] Executing temp_cmd.exe (will stay active for 10s)..." -ForegroundColor Yellow
Start-Process -FilePath $temp_exe -ArgumentList '/c "echo Temp Execution Test && timeout /t 10"' -Wait

# 2. Honey Token Test (Step 4.3)
Write-Host "[*] Writing to honey token file passwords.txt..." -ForegroundColor Yellow
$honey_file = "C:\Users\Public\Documents\passwords.txt"
Add-Content -Path $honey_file -Value "triggered" -ErrorAction SilentlyContinue

Write-Host "=== Phase 4 Triggering Complete ===" -ForegroundColor Green
Write-Host "Check the EDR agent console/logs for detections." -ForegroundColor Green
