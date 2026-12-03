<#
  Recolector de eventos y estado para Windows Server
  Compatible con: Windows 7+ y Windows Server 2008 / 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022
  Funciona con PowerShell 2.0 o superior.  (Windows Server 2003 NO es compatible.)
  -----------------------------------------------------------------------
  Solo LEE informacion; no modifica nada del sistema.

  Uso (PowerShell o CMD como Administrador):
    powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1
    powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1 -Dias 30

  Resultado: eventos_<SERVIDOR>_<fecha>.zip en el Escritorio (o en -Salida).
  Si no se pudo comprimir, queda la carpeta con el mismo nombre: comprimila a mano.
#>
param(
    [int]$Dias = 14,
    [string]$Salida = [Environment]::GetFolderPath('Desktop')
)

$ErrorActionPreference = 'SilentlyContinue'

if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
    Write-Host "Este servidor no tiene Get-WinEvent (Windows Server 2003 o PowerShell 1.0). Este script no sirve aca." -ForegroundColor Red
    exit 1
}
$esAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $esAdmin) { Write-Host "Ejecutalo como Administrador." -ForegroundColor Red; exit 1 }

# En PowerShell 2.0 con Windows en espanol, Get-WinEvent devuelve el texto vacio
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

function Log($t) { Write-Host ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $t) }

$cols = 'TimeCreated','LogName','Id','Nivel','Origen','Equipo','Datos','Message'
function Convertir($ev) {
    foreach ($x in $ev) {
        $datos = ''
        try {
            $xml = [xml]$x.ToXml()
            $partes = @()
            foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $partes += ($n.Name + '=' + $n.'#text') } }
            $datos = $partes -join ' ; '
        } catch {}
        $h = @{
            TimeCreated = $x.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            LogName = $x.LogName; Id = $x.Id; Nivel = $x.LevelDisplayName; Origen = $x.ProviderName
            Equipo = $x.MachineName; Datos = $datos; Message = $x.Message
        }
        New-Object PSObject -Property $h | Select-Object $cols
    }
}

function Exportar {
    param([string]$Nombre, [hashtable]$Filtro, [string]$Log, [string]$XPath, [int]$Max = 0, [scriptblock]$Donde)
    Log $Nombre
    $p = @{ ErrorAction = 'SilentlyContinue' }
    if ($Filtro) { $p.FilterHashtable = $Filtro } else { $p.LogName = $Log; $p.FilterXPath = $XPath }
    if ($Max -gt 0) { $p.MaxEvents = $Max }
    $ev = Get-WinEvent @p
    if ($Donde) { $ev = $ev | Where-Object $Donde }
    $ruta = Join-Path $d "$Nombre.csv"
    if ($ev) { Convertir $ev | Export-Csv -Path $ruta -NoTypeInformation -Encoding UTF8 }
    else     { Set-Content -Path $ruta -Value 'SIN_EVENTOS' -Encoding UTF8 }
}

function Existe($log) { [bool](Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue) }
function Guardar($nombre, $obj) { if ($obj) { $obj | Export-Csv -Path (Join-Path $e "$nombre.csv") -NoTypeInformation -Encoding UTF8 } }
function Texto($nombre, $sb) { & $sb 2>&1 | Out-File -FilePath (Join-Path $e "$nombre.txt") -Encoding UTF8 }

# ===================== EVENTOS =====================

# --- Seguridad ---
Exportar -Nombre 'seg_logons_remotos' -Log 'Security' -Max 30000 `
  -XPath "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='8' or Data[@Name='LogonType']='10']]" `
  -Donde { $ip = [string]$_.Properties[18].Value; $ip -and (@('-', '127.0.0.1', '::1') -notcontains $ip) }

Exportar -Nombre 'seg_logons_fallidos' -Max 50000 -Filtro @{ LogName='Security'; Id=4625,4771; StartTime=$desde }

Exportar -Nombre 'seg_cuentas_y_grupos' -Filtro @{ LogName='Security'; StartTime=$desde;
  Id=4720,4722,4723,4724,4725,4726,4738,4740,4767,4781,4728,4729,4732,4733,4756,4757,4794 }

Exportar -Nombre 'seg_cambios_criticos' -Filtro @{ LogName='Security'; StartTime=$desde;
  Id=1102,4616,4697,4698,4699,4700,4702,4719,4739,4713,4706,4707,4964,5136,5141 }

Exportar -Nombre 'seg_creacion_procesos' -Max 30000 -Filtro @{ LogName='Security'; Id=4688; StartTime=$desde }

# --- Sistema y aplicacion ---
Exportar -Nombre 'sis_errores_advertencias' -Max 30000 -Filtro @{ LogName='System','Application'; Level=1,2,3; StartTime=$desde }
Exportar -Nombre 'sis_servicios_reinicios' -Filtro @{ LogName='System'; Id=7045,7040,104,41,1074,6005,6006,6008; StartTime=$desde }

# --- Escritorio remoto ---
if (Existe 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational') {
    Exportar -Nombre 'rdp_autenticaciones' -Filtro @{ LogName='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id=1149; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational') {
    Exportar -Nombre 'rdp_sesiones' -Filtro @{ LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id=21,22,23,24,25,39,40; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational') {
    Exportar -Nombre 'rdp_conexiones_entrantes' -Max 30000 -Filtro @{ LogName='Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'; Id=131,140; StartTime=$desde }
}

# --- Defender, PowerShell, tareas, WinRM (si existen) ---
if (Existe 'Microsoft-Windows-Windows Defender/Operational') {
    Exportar -Nombre 'defender' -Filtro @{ LogName='Microsoft-Windows-Windows Defender/Operational'; StartTime=$desde;
      Id=1006,1007,1008,1015,1116,1117,1118,1119,5001,5004,5007,5010,5012,5013 }
}
if (Existe 'Microsoft-Windows-PowerShell/Operational') {
    Exportar -Nombre 'powershell_operational' -Max 5000 -Filtro @{ LogName='Microsoft-Windows-PowerShell/Operational'; Level=2,3; StartTime=$desde }
}
if (Existe 'Windows PowerShell') {
    Exportar -Nombre 'powershell_clasico' -Max 5000 -Filtro @{ LogName='Windows PowerShell'; Id=400,600,800; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-TaskScheduler/Operational') {
    Exportar -Nombre 'tareas_programadas' -Filtro @{ LogName='Microsoft-Windows-TaskScheduler/Operational'; Id=106,140,141; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-WinRM/Operational') {
    Exportar -Nombre 'winrm' -Max 10000 -Filtro @{ LogName='Microsoft-Windows-WinRM/Operational'; Id=6,91,169; StartTime=$desde }
}
if (Existe 'OpenSSH/Operational') {
    Exportar -Nombre 'openssh' -Max 30000 -Filtro @{ LogName='OpenSSH/Operational'; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-Sysmon/Operational') {
    Exportar -Nombre 'sysmon' -Max 50000 -Filtro @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,3,8,10,11,12,13,22,25; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-SMBServer/Security') {
    Exportar -Nombre 'smb_seguridad' -Max 10000 -Filtro @{ LogName='Microsoft-Windows-SMBServer/Security'; StartTime=$desde }
}

# ===================== ESTADO DEL SERVIDOR =====================
Log 'estado del servidor'

$os = Get-WmiObject Win32_OperatingSystem
$cs = Get-WmiObject Win32_ComputerSystem
@(
  "Servidor:      $env:COMPUTERNAME"
  "Dominio:       $($cs.Domain)   (DomainRole=$($cs.DomainRole); 4 o 5 = controlador de dominio)"
  "SO:            $($os.Caption) $($os.CSDVersion) $($os.Version)"
  "Ultimo inicio: $($os.ConvertToDateTime($os.LastBootUpTime))"
  "PowerShell:    $($PSVersionTable.PSVersion)"
  "Recolectado:   $(Get-Date)  (ultimos $Dias dias)"
) | Set-Content (Join-Path $e 'info_sistema.txt') -Encoding UTF8

Import-Module ServerManager -ErrorAction SilentlyContinue
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    Guardar 'roles_caracteristicas' (Get-WindowsFeature | Where-Object { $_.Installed } | Select-Object Name, DisplayName, FeatureType)
}

Guardar 'parches'  (Get-WmiObject Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledOn, InstalledBy)

# Usuarios y administradores (nombre del grupo por SID, sirve en cualquier idioma)
Guardar 'usuarios_locales' (Get-WmiObject Win32_UserAccount -Filter "LocalAccount=True" | Select-Object Name, Disabled, Lockout, PasswordRequired, PasswordExpires, SID, Description)
$grpAdm = (Get-WmiObject Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'").Name
if (-not $grpAdm) { $grpAdm = 'Administrators' }
Texto 'admins_locales' { net localgroup "$grpAdm" }
if ($cs.DomainRole -ge 4) {
    Texto 'domain_admins'     { net group "Domain Admins" /domain }
    Texto 'enterprise_admins' { net group "Enterprise Admins" /domain }
    Texto 'domain_admins_es'  { net group "Admins. del dominio" /domain }
}

# Servicios, tareas, procesos, red
Guardar 'servicios' (Get-WmiObject Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName)
Texto  'tareas_programadas_lista' { schtasks /query /fo LIST /v }
Guardar 'procesos' (Get-WmiObject Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine,
    @{n='Inicio';e={ if ($_.CreationDate) { $_.ConvertToDateTime($_.CreationDate) } }})
Texto 'netstat'   { netstat -ano }
Texto 'tasklist'  { tasklist /svc }
Texto 'ipconfig'  { ipconfig /all }
Texto 'rutas'     { route print }
Texto 'firewall'  { netsh advfirewall show allprofiles }
Texto 'sesiones_abiertas' { query user }

# Inicio automatico
$claves = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
          'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$inicio = @()
foreach ($k in $claves) {
    $p = Get-ItemProperty $k
    if ($p) {
        foreach ($prop in $p.PSObject.Properties) {
            if ($prop.Name -notlike 'PS*') { $inicio += New-Object PSObject -Property @{ Origen = $k; Nombre = $prop.Name; Comando = [string]$prop.Value } }
        }
    }
}
foreach ($s in (Get-WmiObject Win32_StartupCommand)) { $inicio += New-Object PSObject -Property @{ Origen = $s.Location; Nombre = $s.Name; Comando = $s.Command } }
Guardar 'inicio_automatico' ($inicio | Select-Object Origen, Nombre, Comando)

# Software, recursos compartidos, logs
Guardar 'software' (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' |
    Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation)
Guardar 'recursos_compartidos' (Get-WmiObject Win32_Share | Select-Object Name, Path, Description)
Guardar 'tamano_logs' (Get-WinEvent -ListLog Security, System, Application | Select-Object LogName, MaximumSizeInBytes, FileSize, RecordCount, LogMode)

# Antivirus
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    Guardar 'defender_estado' (Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, AntivirusSignatureLastUpdated, QuickScanEndTime, FullScanEndTime)
    $pref = Get-MpPreference
    Guardar 'defender_exclusiones' (New-Object PSObject -Property @{
        Rutas = ($pref.ExclusionPath -join ' | '); Extensiones = ($pref.ExclusionExtension -join ' | ')
        Procesos = ($pref.ExclusionProcess -join ' | ') })
}

Texto 'politica_auditoria' { auditpol /get /category:* }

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
