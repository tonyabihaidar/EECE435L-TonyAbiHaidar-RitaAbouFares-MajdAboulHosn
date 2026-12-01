param([Parameter(Mandatory=$true)][string]$WixBin, [switch]$Install,
      [string[]]$Services = @('threats','audit','reports'))
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
& $pythonExe (Join-Path $projectRoot 'scripts\build_native_packages.py')
if ($LASTEXITCODE -ne 0) { throw 'Package preparation failed' }
foreach ($entry in @(@('threats','threats'), @('audit','audit_logs'), @('reports','reports'))) {
    $serviceName, $moduleName = $entry
    if ($serviceName -notin $Services) { continue }
    $outputDir = Join-Path $projectRoot "app\services\$moduleName\target\native"
    $msiPath = Join-Path $outputDir "rita-security-$serviceName-2.0.0.msi"
    $logPath = Join-Path $projectRoot "evidence\raw\$serviceName-msi.txt"
    & (Join-Path $WixBin 'candle.exe') -nologo -out (Join-Path $outputDir 'installer.wixobj') (Join-Path $outputDir 'installer.wxs') 2>&1 | Out-File $logPath
    if ($LASTEXITCODE -ne 0) { throw "WiX compile failed for $serviceName" }
    # ICE validation requires an SDK environment; WiX compile and link remain checked.
    & (Join-Path $WixBin 'light.exe') -nologo -sval -out $msiPath (Join-Path $outputDir 'installer.wixobj') 2>&1 | Out-File $logPath -Append
    if ($LASTEXITCODE -ne 0) { throw "WiX link failed for $serviceName" }
    "MSI built: $msiPath" | Out-File $logPath -Append
    if ($Install) {
        $installLog = Join-Path $outputDir 'install.log'
        $arguments = @('/i', ('"' + $msiPath + '"'), '/qn', '/norestart', '/l*v', ('"' + $installLog + '"'))
        $installerProcess = Start-Process msiexec.exe -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
        "msiexec exit: $($installerProcess.ExitCode)" | Out-File $logPath -Append
        if ($installerProcess.ExitCode -notin @(0,3010)) { throw "MSI installation failed for $serviceName" }
        & $pythonExe (Join-Path $env:LOCALAPPDATA "RitaSecurityServices\$serviceName\launch.py") --verify 2>&1 | Out-File $logPath -Append
        if ($LASTEXITCODE -ne 0) { throw "Installed payload check failed for $serviceName" }
        Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName -eq "Rita Security $serviceName" | Select-Object DisplayName,DisplayVersion,Publisher | Format-List | Out-File $logPath -Append
    }
    $linuxRoot = (& wsl.exe -d Ubuntu-22.04 -- wslpath -a $projectRoot).Trim()
    $linuxOutput = "$linuxRoot/app/services/$moduleName/target/native"
    $debArgs = @('-d','Ubuntu-22.04','-u','root','--','python3',"$linuxRoot/deployment/build_deb.py",$serviceName,"$linuxOutput/debroot","$linuxOutput/rita-security-$serviceName-2.0.0.deb")
    if ($Install) { $debArgs += '--install' }
    & wsl.exe @debArgs 2>&1 | Out-File (Join-Path $projectRoot "evidence\raw\$serviceName-deb.txt")
    if ($LASTEXITCODE -ne 0) { throw "DEB build or installation failed for $serviceName" }
    Write-Output "$serviceName MSI and DEB checks passed"
}
