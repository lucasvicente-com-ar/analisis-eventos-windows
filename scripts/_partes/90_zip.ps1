# ===================== EMPAQUETAR =====================
Log 'comprimiendo'
$zip = "$d.zip"
$ok = $false

if (Get-Command Compress-Archive -ErrorAction SilentlyContinue) {          # PowerShell 5+
    Compress-Archive -Path "$d\*" -DestinationPath $zip -Force
    $ok = Test-Path $zip
}
if (-not $ok -and $PSVersionTable.CLRVersion.Major -ge 4) {                # PowerShell 3/4 con .NET 4.5
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::CreateFromDirectory($d, $zip)
        $ok = Test-Path $zip
    } catch {}
}
if (-not $ok) {                                                             # PowerShell 2.0: zip nativo del Explorador
    try {
        Set-Content -Path $zip -Value ("PK" + [char]5 + [char]6 + ("$([char]0)" * 18))
        $shell = New-Object -ComObject Shell.Application
        $destino = $shell.NameSpace($zip)
        $items = $shell.NameSpace($d).Items()
        $destino.CopyHere($items, 0x14)
        $total = $items.Count
        for ($i = 0; $i -lt 600; $i++) {                                    # espera hasta 10 minutos
            Start-Sleep -Seconds 1
            if ($destino.Items().Count -ge $total) { break }
        }
        Start-Sleep -Seconds 3
        $ok = ($destino.Items().Count -ge $total)
    } catch {}
}

Write-Host ""
if ($ok) {
    Write-Host "Listo: $zip" -ForegroundColor Green
    Write-Host "Adjunta ese archivo en el chat." -ForegroundColor Green
} else {
    Write-Host "No se pudo comprimir automaticamente." -ForegroundColor Yellow
    Write-Host "Comprimi a mano la carpeta: $d  (clic derecho > Enviar a > Carpeta comprimida)" -ForegroundColor Yellow
}
