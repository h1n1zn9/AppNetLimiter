param([string]$KeyFile = $env:DESKBAND_SNK_PATH)
$ErrorActionPreference = "Stop"
if ($KeyFile) {
    $KeyFile = (Resolve-Path -LiteralPath $KeyFile).Path
}
Set-Location -LiteralPath $PSScriptRoot

if (!$KeyFile) {
    $KeyFile = Join-Path $PSScriptRoot "AppNetLimiterDeskBand.snk"
    $localKey = Join-Path $PSScriptRoot "AppNetLimiterDeskBand.local.snk"
    if (!(Test-Path -LiteralPath $KeyFile) -and (Test-Path -LiteralPath $localKey)) {
        $KeyFile = $localKey
    }
    # Never sign with the legacy key published in Git.
    if ((Test-Path $KeyFile) -and (Get-FileHash $KeyFile).Hash -eq "6FB07C6CC895459D721B538B82E958B723E982F7EF26E9DEA77CBED91A170626") {
        $KeyFile = Join-Path $PSScriptRoot "AppNetLimiterDeskBand.local.snk"
    }
}
if (!(Test-Path -LiteralPath $KeyFile)) {
    Write-Warning "Generating local-only signing key. Never commit this file: $KeyFile"
    $params = [System.Security.Cryptography.CspParameters]::new()
    $params.KeyNumber = [System.Security.Cryptography.KeyNumber]::Signature
    $params.Flags = [System.Security.Cryptography.CspProviderFlags]::CreateEphemeralKey
    $rsa = [System.Security.Cryptography.RSACryptoServiceProvider]::new(1024, $params)
    try {
        $rsa.PersistKeyInCsp = $false
        [IO.File]::WriteAllBytes($KeyFile, $rsa.ExportCspBlob($true))
    } finally { $rsa.Dispose() }
}

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    throw "找不到 .NET Framework 4.x C# 編譯器: $csc"
}

& $csc /nologo /target:library /optimize+ `
    "/keyfile:$KeyFile" `
    /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
    /out:AppNetLimiterDeskBand.dll AppNetLimiterDeskBand.cs
if ($LASTEXITCODE -ne 0) {
    throw "AppNetLimiterDeskBand.dll 編譯失敗"
}

$asmName = [System.Reflection.AssemblyName]::GetAssemblyName((Join-Path $PSScriptRoot "AppNetLimiterDeskBand.dll")).FullName
[System.IO.File]::WriteAllText((Join-Path $PSScriptRoot "AppNetLimiterDeskBand.dll.fullname"), $asmName, [System.Text.UTF8Encoding]::new($false))

& $csc /nologo /target:exe /optimize+ `
    /r:AppNetLimiterDeskBand.dll `
    /out:VerifyCom.exe VerifyCom.cs
if ($LASTEXITCODE -ne 0) {
    throw "VerifyCom.exe 編譯失敗"
}

Write-Host "Built: $asmName"
