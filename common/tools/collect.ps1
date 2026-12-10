# Opens the ST-LINK virtual COM port, resets the board and saves the output until "# DONE" (or timeout).
# usage: powershell -ExecutionPolicy Bypass -File common\tools\collect.ps1 -Part 01-basics -Name my-results -Port COM5 [-Sn 003D...] [-Seconds 120]
param([Parameter(Mandatory)] [string]$Part, [Parameter(Mandatory)] [string]$Name, [Parameter(Mandatory)] [string]$Port,
      [string]$Sn = "", [int]$Seconds = 120)
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$cli = if ($env:STM32_PROGRAMMER_CLI) { $env:STM32_PROGRAMMER_CLI } else { "$env:LOCALAPPDATA\stm32cube\bundles\programmer\2.23.0\bin\STM32_Programmer_CLI.exe" }
$outDir = Join-Path $root "$Part\results"; New-Item -ItemType Directory -Force $outDir | Out-Null
$log = Join-Path $outDir "$Name.txt"
$sp = New-Object System.IO.Ports.SerialPort $Port, 115200, ([System.IO.Ports.Parity]::None), 8, ([System.IO.Ports.StopBits]::One)
$sp.ReadTimeout = 1000; $sp.NewLine = "`n"; $sp.Open(); $sp.DiscardInBuffer()
$snArg = if ($Sn -ne "") { "sn=$Sn" } else { "" }
& $cli -c port=SWD $snArg mode=HOTPLUG -rst | Out-Null
$t0 = Get-Date; $lines = @()
while (((Get-Date) - $t0).TotalSeconds -lt $Seconds) {
  try { $l = $sp.ReadLine().TrimEnd("`r"); Write-Output $l; $lines += $l; if ($l -like '# DONE*') { break } } catch [System.TimeoutException] { }
}
$sp.Close()
$lines | Out-File -FilePath $log -Encoding utf8
Write-Output ("--- saved {0} lines to {1}" -f $lines.Count, $log)
