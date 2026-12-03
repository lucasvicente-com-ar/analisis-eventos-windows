<#
  Recolector de eventos y estado de seguridad - {{CARPETA}} - analisis-eventos-windows v{{VERSION}}
  https://github.com/lucasvicente-com-ar/analisis-eventos-windows
  Para: {{COMPAT}}
  Requiere: {{REQUIERE}}
  -----------------------------------------------------------------------
  Solo LEE informacion; no modifica nada del sistema.

  Uso (PowerShell o CMD como Administrador):
    powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1
    powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1 -Dias 30

  Resultado: eventos_<SERVIDOR>_<fecha>.zip en el Escritorio (o en -Salida).
  El formato del zip es el mismo en todas las versiones: lo procesa analizar_eventos.py.
#>
param(
    [int]$Dias = 14,
    [string]$Salida = [Environment]::GetFolderPath('Desktop')
)

$ErrorActionPreference = 'SilentlyContinue'
$VersionScript = '{{CARPETA}}'
$VersionHerramienta = '{{VERSION}}'

if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
    Write-Host "Este equipo no tiene Get-WinEvent (PowerShell 1.0 o Windows Server 2003)." -ForegroundColor Red
    Write-Host "En Windows Server 2008 SP2 instalar Windows Management Framework 2.0 (KB968930) o superior." -ForegroundColor Red
    exit 1
}
$esAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $esAdmin) { Write-Host "Ejecutalo como Administrador." -ForegroundColor Red; exit 1 }

function Get-CarpetaIdeal {
    $v = [Environment]::OSVersion.Version
    if ($v.Major -lt 6) { return 'WS2003' }
    if ($v.Major -eq 6 -and $v.Minor -le 1) { return 'WS2008' }
    if ($v.Major -eq 6) { return 'WS2012' }
    if ($v.Build -lt 17763) { return 'WS2016' }
    return 'WS2019'
}
Write-Host "analisis-eventos-windows v$VersionHerramienta - recolector $VersionScript" -ForegroundColor Cyan
$ideal = Get-CarpetaIdeal
if ($ideal -ne $VersionScript) {
    Write-Host "Aviso: este script es para $VersionScript pero este equipo corresponde a $ideal." -ForegroundColor Yellow
    Write-Host "Sigue igual, pero conviene usar el de la carpeta $ideal (o el lanzador de la carpeta scripts)." -ForegroundColor Yellow
}
if ($PSVersionTable.PSVersion.Major -lt {{MINPS}}) {
    Write-Host "Aviso: esta version espera PowerShell {{MINPS}}+ y hay $($PSVersionTable.PSVersion). Algunos datos pueden faltar." -ForegroundColor Yellow
}

# PowerShell 2.0 con Windows en otro idioma devuelve el texto de los eventos vacio
# si la cultura no es en-US. Esto lo evita (los textos salen en ingles).
if ($PSVersionTable.PSVersion.Major -lt 3) {
    [System.Threading.Thread]::CurrentThread.CurrentCulture = New-Object System.Globalization.CultureInfo('en-US')
}

$stamp = Get-Date -Format 'yyyyMMdd_HHmm'
$d     = Join-Path $Salida ("eventos_{0}_{1}" -f $env:COMPUTERNAME, $stamp)
New-Item -ItemType Directory -Path $d -Force | Out-Null
$e     = Join-Path $d 'estado'
New-Item -ItemType Directory -Path $e -Force | Out-Null
$desde = (Get-Date).AddDays(-$Dias)
$ms    = [int64]$Dias * 86400000
