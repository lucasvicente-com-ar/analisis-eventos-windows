<#
  Lanzador del recolector de eventos - analisis-eventos-windows
  https://github.com/lucasvicente-com-ar/analisis-eventos-windows
  -----------------------------------------------------------------------
  Detecta la version de Windows y ejecuta el recolector de la carpeta que corresponde:

    WS2008  ->  Windows Server 2008 / 2008 R2, Windows 7
    WS2012  ->  Windows Server 2012 / 2012 R2, Windows 8 / 8.1
    WS2016  ->  Windows Server 2016, Windows 10 hasta 1803
    WS2019  ->  Windows Server 2019 / 2022 / 2025, Windows 10 1809+ / Windows 11

  Copiar la carpeta "scripts" completa al servidor y ejecutar como Administrador:
    powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1
    powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1 -Dias 30

  Tambien se puede copiar solo el script de la carpeta de la version y ejecutarlo directo.
  Windows Server 2003 no es compatible.
#>
param(
    [int]$Dias = 14,
    [string]$Salida = [Environment]::GetFolderPath('Desktop'),
    [string]$Forzar = ''
)

$v = [Environment]::OSVersion.Version
if     ($v.Major -lt 6)                     { $carpeta = 'WS2003' }
elseif ($v.Major -eq 6 -and $v.Minor -le 1) { $carpeta = 'WS2008' }
elseif ($v.Major -eq 6)                     { $carpeta = 'WS2012' }
elseif ($v.Build -lt 17763)                 { $carpeta = 'WS2016' }
else                                        { $carpeta = 'WS2019' }
if ($Forzar) { $carpeta = $Forzar }

if ($carpeta -eq 'WS2003') {
    Write-Host "Windows Server 2003 / XP no es compatible con este recolector." -ForegroundColor Red
    exit 1
}

$aqui   = Split-Path -Parent $MyInvocation.MyCommand.Path
$script = Join-Path (Join-Path $aqui $carpeta) 'recolectar_eventos.ps1'
if (-not (Test-Path $script)) {
    Write-Host "No encuentro $script. Copia la carpeta scripts completa (con WS2008, WS2012, WS2016, WS2019)." -ForegroundColor Red
    exit 1
}

Write-Host "Windows $($v.ToString()) detectado: usando $carpeta" -ForegroundColor Cyan
& $script -Dias $Dias -Salida $Salida
