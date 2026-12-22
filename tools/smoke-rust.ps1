param([string]$exe = (Join-Path $PSScriptRoot '..\target\release\kibo.exe'))
$ErrorActionPreference = 'Stop'
if (!(Test-Path -LiteralPath $exe)) { throw 'Build the Rust desktop executable first.' }

if (-not ('KiboSmokeKeys' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class KiboSmokeKeys {
    [DllImport("user32.dll")]
    static extern bool PostMessage(IntPtr window, int message, int key, int data);
    public static bool Enter(IntPtr window) {
        return PostMessage(window, 0x100, 13, 0x001c0001)
            && PostMessage(window, 0x101, 13, unchecked((int)0xc01c0001));
    }
}
'@
}

function Wait-KiboWindow($process, $caption) {
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    do {
        Start-Sleep -Milliseconds 200
        $process.Refresh()
        if ($process.HasExited) { throw "Unexpected exit: $($process.ExitCode)" }
        $ready = $process.MainWindowHandle -ne 0 -and
            $process.MainWindowTitle -like "Kibo * - $caption" -and $process.Responding
    } until ($ready -or [DateTime]::UtcNow -gt $deadline)
    if (!$ready) {
        throw "Window not ready: $($process.MainWindowTitle), handle $($process.MainWindowHandle)"
    }
    Write-Output "Ready: $($process.MainWindowTitle)"
}

# Isolate the launcher's last-used files, task defaults and exit confirmation.
$previousAppData = $env:APPDATA
$previousHome = $env:HOME
$previousProfile = $env:USERPROFILE
try {
    $env:APPDATA = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
    $env:HOME = $env:APPDATA
    $env:USERPROFILE = $env:APPDATA
    foreach ($direct in $false, $true) {
        $options = @{ FilePath = $exe; WindowStyle = 'Hidden'; PassThru = $true }
        if ($direct) { $options.ArgumentList = '--temporary' }
        $p = Start-Process @options
        try {
            if (!$direct) {
                Wait-KiboWindow $p 'Select project'
                Start-Sleep -Milliseconds 350
                if (![KiboSmokeKeys]::Enter($p.MainWindowHandle)) {
                    throw 'Failed to select the temporary project.'
                }
            }
            Wait-KiboWindow $p 'Temporary Project'
            if (!$p.CloseMainWindow() -or !$p.WaitForExit(5000) -or $p.ExitCode -ne 0) {
                throw 'Window did not close cleanly.'
            }
            Write-Output 'Clean exit.'
        } finally {
            if (!$p.HasExited) { $p.Kill() }
            $p.Dispose()
        }
    }
} finally {
    $env:APPDATA = $previousAppData
    $env:HOME = $previousHome
    $env:USERPROFILE = $previousProfile
}
