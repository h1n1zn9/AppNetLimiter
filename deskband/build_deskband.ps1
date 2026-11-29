$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    throw "找不到 .NET Framework 4.x C# 編譯器: $csc"
}

& $csc /nologo /target:library /optimize+ `
    /keyfile:AppNetLimiterDeskBand.snk `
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
