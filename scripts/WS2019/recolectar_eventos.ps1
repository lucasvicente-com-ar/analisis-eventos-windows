<#
  Recolector de eventos y estado de seguridad - WS2019 - analisis-eventos-windows v1.2.0
  https://github.com/lucasvicente-com-ar/analisis-eventos-windows
  Para: Windows Server 2019 / 2022 / 2025 (y Windows 10 1809+ / Windows 11)
  Requiere: PowerShell 5.1 (viene de fabrica)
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
$VersionScript = 'WS2019'
$VersionHerramienta = '1.2.0'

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
if ($PSVersionTable.PSVersion.Major -lt 5) {
    Write-Host "Aviso: esta version espera PowerShell 5+ y hay $($PSVersionTable.PSVersion). Algunos datos pueden faltar." -ForegroundColor Yellow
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

function Log($t) { Write-Host ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $t) }

$cols = 'TimeCreated','LogName','Id','Nivel','Origen','Equipo','Datos','Message'
function Convertir($ev) {
    foreach ($x in $ev) {
        $datos = ''
        try {
            $xml = [xml]$x.ToXml()
            $partes = @()
            foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $partes += ($n.Name + '=' + $n.'#text') } }
            if (-not $partes -and $xml.Event.UserData) {
                foreach ($n in $xml.Event.UserData.FirstChild.ChildNodes) { $partes += ($n.LocalName + '=' + $n.InnerText) }
            }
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
function RegVal($ruta, $nombre) { $p = Get-ItemProperty -Path $ruta -Name $nombre -ErrorAction SilentlyContinue; if ($p) { $p.$nombre } else { $null } }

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

# --- PowerShell ---
if (Existe 'Microsoft-Windows-PowerShell/Operational') {
    Exportar -Nombre 'powershell_operational' -Max 5000 -Filtro @{ LogName='Microsoft-Windows-PowerShell/Operational'; Level=2,3; StartTime=$desde }
}
if (Existe 'Windows PowerShell') {
    Exportar -Nombre 'powershell_clasico' -Max 5000 -Filtro @{ LogName='Windows PowerShell'; Id=400,600,800; StartTime=$desde }
}

# --- Tareas, WinRM, BITS, cambios de firewall ---
if (Existe 'Microsoft-Windows-TaskScheduler/Operational') {
    Exportar -Nombre 'tareas_programadas' -Filtro @{ LogName='Microsoft-Windows-TaskScheduler/Operational'; Id=106,140,141; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-WinRM/Operational') {
    Exportar -Nombre 'winrm' -Max 10000 -Filtro @{ LogName='Microsoft-Windows-WinRM/Operational'; Id=6,91,169; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-Bits-Client/Operational') {
    Exportar -Nombre 'bits_descargas' -Max 5000 -Filtro @{ LogName='Microsoft-Windows-Bits-Client/Operational'; Id=59,60; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall') {
    Exportar -Nombre 'firewall_cambios' -Max 5000 -Filtro @{ LogName='Microsoft-Windows-Windows Firewall With Advanced Security/Firewall';
      Id=2003,2004,2005,2006,2033,2052,2097,2099; StartTime=$desde }
}

# --- Antivirus Microsoft clasico (Security Essentials / System Center Endpoint Protection) ---
Exportar -Nombre 'antimalware_legacy' -Filtro @{ LogName='System'; ProviderName='Microsoft Antimalware'; StartTime=$desde;
  Id=1006,1007,1008,1015,1116,1117,1118,1119,5001,5004,5007,5010,5012 }

# --- Opcionales (solo si existen) ---
if (Existe 'OpenSSH/Operational') {
    Exportar -Nombre 'openssh' -Max 30000 -Filtro @{ LogName='OpenSSH/Operational'; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-Sysmon/Operational') {
    Exportar -Nombre 'sysmon' -Max 50000 -Filtro @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,3,8,10,11,12,13,22,25; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-SMBServer/Security') {
    Exportar -Nombre 'smb_seguridad' -Max 10000 -Filtro @{ LogName='Microsoft-Windows-SMBServer/Security'; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-Windows Defender/Operational') {
    Exportar -Nombre 'defender' -Filtro @{ LogName='Microsoft-Windows-Windows Defender/Operational'; StartTime=$desde;
      Id=1006,1007,1008,1015,1116,1117,1118,1119,1121,1122,1123,1125,1126,5001,5004,5007,5010,5012,5013 }
}

# --- Windows Server 2012 o superior ---
if (Existe 'Microsoft-Windows-WMI-Activity/Operational') {
    # 5861 = suscripcion WMI permanente (tecnica de persistencia sin archivos)
    Exportar -Nombre 'wmi_persistencia' -Filtro @{ LogName='Microsoft-Windows-WMI-Activity/Operational'; Id=5861; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-AppLocker/EXE and DLL') {
    # 8003 = se hubiera bloqueado (modo auditoria) / 8004 = bloqueado
    Exportar -Nombre 'applocker' -Max 10000 -Filtro @{ LogName='Microsoft-Windows-AppLocker/EXE and DLL','Microsoft-Windows-AppLocker/MSI and Script'; Id=8003,8004,8006,8007; StartTime=$desde }
}

# --- Windows Server 2019 o superior ---
if (Existe 'PowerShellCore/Operational') {
    Exportar -Nombre 'powershell7' -Max 5000 -Filtro @{ LogName='PowerShellCore/Operational'; Level=2,3; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-SMBServer/Audit') {
    # 3000 = un cliente intento usar SMB1 (requiere auditoria SMB1 activada)
    Exportar -Nombre 'smb1_auditoria' -Max 5000 -Filtro @{ LogName='Microsoft-Windows-SMBServer/Audit'; Id=3000; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-LAPS/Operational') {
    Exportar -Nombre 'laps' -Max 2000 -Filtro @{ LogName='Microsoft-Windows-LAPS/Operational'; Level=2,3; StartTime=$desde }
}

# ===================== ESTADO DEL SERVIDOR (comun a todas las versiones) =====================
Log 'estado del servidor'

$os = Get-WmiObject Win32_OperatingSystem
$cs = Get-WmiObject Win32_ComputerSystem
@(
  "Servidor:      $env:COMPUTERNAME"
  "Dominio:       $($cs.Domain)   (DomainRole=$($cs.DomainRole); 4 o 5 = controlador de dominio)"
  "SO:            $($os.Caption) $($os.CSDVersion) $($os.Version)"
  "Ultimo inicio: $($os.ConvertToDateTime($os.LastBootUpTime))"
  "PowerShell:    $($PSVersionTable.PSVersion)"
  "Script:        $VersionScript (equipo detectado como $ideal)"
  "Recolector:    analisis-eventos-windows v$VersionHerramienta"
  "Recolectado:   $(Get-Date)  (ultimos $Dias dias)"
) | Set-Content (Join-Path $e 'info_sistema.txt') -Encoding UTF8

Import-Module ServerManager -ErrorAction SilentlyContinue
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    Guardar 'roles_caracteristicas' (Get-WindowsFeature | Where-Object { $_.Installed } | Select-Object Name, DisplayName, FeatureType)
}

Guardar 'parches' (Get-WmiObject Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledOn, InstalledBy)

# Usuarios y administradores (nombre del grupo por SID, sirve en cualquier idioma)
Guardar 'usuarios_locales' (Get-WmiObject Win32_UserAccount -Filter "LocalAccount=True" | Select-Object Name, Disabled, Lockout, PasswordRequired, PasswordExpires, SID, Description)
$grpAdm = (Get-WmiObject Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'").Name
if (-not $grpAdm) { $grpAdm = 'Administrators' }
Texto 'admins_locales' { net localgroup "$grpAdm" }
$grpRdp = (Get-WmiObject Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-555'").Name
if ($grpRdp) { Texto 'usuarios_escritorio_remoto' { net localgroup "$grpRdp" } }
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
Texto 'politica_auditoria' { auditpol /get /category:* }

# Configuracion de seguridad en el registro (Clave / Valor). No se exporta ninguna contrasena.
$cfg = @()
function Cfg($clave, $valor) { $script:cfg += New-Object PSObject -Property @{ Clave = $clave; Valor = [string]$valor } }
$ts  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdp = "$ts\WinStations\RDP-Tcp"
Cfg 'RDP_Deshabilitado_fDenyTSConnections' (RegVal $ts 'fDenyTSConnections')
Cfg 'RDP_NLA_UserAuthentication'           (RegVal $rdp 'UserAuthentication')
Cfg 'RDP_SecurityLayer'                    (RegVal $rdp 'SecurityLayer')
Cfg 'RDP_Puerto'                           (RegVal $rdp 'PortNumber')
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Cfg 'WDigest_UseLogonCredential' (RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential')
Cfg 'LSA_RunAsPPL'               (RegVal $lsa 'RunAsPPL')
Cfg 'LSA_LmCompatibilityLevel'   (RegVal $lsa 'LmCompatibilityLevel')
Cfg 'LSA_NoLMHash'               (RegVal $lsa 'NoLMHash')
Cfg 'LSA_RestrictAnonymous'      (RegVal $lsa 'RestrictAnonymous')
$pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Cfg 'UAC_EnableLUA'                    (RegVal $pol 'EnableLUA')
Cfg 'UAC_LocalAccountTokenFilterPolicy' (RegVal $pol 'LocalAccountTokenFilterPolicy')
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Cfg 'Winlogon_Shell'          (RegVal $wl 'Shell')
Cfg 'Winlogon_Userinit'       (RegVal $wl 'Userinit')
Cfg 'Winlogon_AutoAdminLogon' (RegVal $wl 'AutoAdminLogon')
Cfg 'Winlogon_DefaultPassword_Existe' ([bool](RegVal $wl 'DefaultPassword'))
Cfg 'SMB1_Registro' (RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1')
Cfg 'SMB_RequireSecuritySignature' (RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature')
# Puertas traseras de accesibilidad (pantalla de inicio de sesion)
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($exe in 'sethc.exe','utilman.exe','osk.exe','Magnify.exe','Narrator.exe','DisplaySwitch.exe','AtBroker.exe') {
    Cfg "IFEO_Debugger_$exe" (RegVal "$ifeo\$exe" 'Debugger')
    $f = Join-Path "$env:windir\System32" $exe
    if (Test-Path $f) { Cfg "Tamano_$exe" ((Get-Item $f).Length) }
}
Cfg 'Tamano_cmd.exe'        ((Get-Item "$env:windir\System32\cmd.exe").Length)
Cfg 'Tamano_explorer.exe'   ((Get-Item "$env:windir\explorer.exe").Length)
Cfg 'Tamano_powershell.exe' ((Get-Item "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe").Length)
Guardar 'configuracion_seguridad' ($cfg | Select-Object Clave, Valor)

# ===================== ESTADO: extras de Windows Server 2012 o superior =====================
Log 'estado (extras 2012+)'

# Tareas programadas con sus acciones reales
Guardar 'tareas' (Get-ScheduledTask | ForEach-Object {
    $t = $_
    $i = $t | Get-ScheduledTaskInfo
    New-Object PSObject -Property @{
        Ruta = $t.TaskPath; Nombre = $t.TaskName; Estado = [string]$t.State; Autor = $t.Author
        Usuario = $t.Principal.UserId
        Acciones = (($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | ')
        UltimaEjecucion = $i.LastRunTime; ProximaEjecucion = $i.NextRunTime
    } } | Select-Object Ruta, Nombre, Estado, Autor, Usuario, Acciones, UltimaEjecucion, ProximaEjecucion)

# Puertos y conexiones con el nombre del programa
$procs = @{}
foreach ($p in (Get-WmiObject Win32_Process)) { $procs[[int]$p.ProcessId] = $p }
Guardar 'puertos_escucha' (Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess,
    @{n='Proceso';e={$procs[[int]$_.OwningProcess].Name}}, @{n='Ruta';e={$procs[[int]$_.OwningProcess].ExecutablePath}})
Guardar 'conexiones_establecidas' (Get-NetTCPConnection -State Established | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
    @{n='Proceso';e={$procs[[int]$_.OwningProcess].Name}}, @{n='Ruta';e={$procs[[int]$_.OwningProcess].ExecutablePath}})

# Dominios resueltos recientemente (ayuda a ver a donde se conecta el servidor)
Guardar 'dns_cache' (Get-DnsClientCache | Select-Object Entry, Name, Type, Data, TimeToLive)

# Firewall y SMB con cmdlets nativos
Guardar 'firewall_perfiles' (Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogAllowed, LogBlocked, LogFileName)
$fwAddr = @{}; foreach ($x in (Get-NetFirewallAddressFilter))     { $fwAddr[$x.InstanceID] = $x }
$fwPort = @{}; foreach ($x in (Get-NetFirewallPortFilter))        { $fwPort[$x.InstanceID] = $x }
$fwApp  = @{}; foreach ($x in (Get-NetFirewallApplicationFilter)) { $fwApp[$x.InstanceID]  = $x }
Guardar 'firewall_reglas_entrada_abiertas' (Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True |
    Where-Object { @($fwAddr[$_.Name].RemoteAddress) -contains 'Any' } |
    ForEach-Object {
        $pf = $fwPort[$_.Name]; $ap = $fwApp[$_.Name]
        New-Object PSObject -Property @{ Nombre = $_.DisplayName; Grupo = $_.Group; Perfil = [string]$_.Profile
            Protocolo = $pf.Protocol; Puerto = (@($pf.LocalPort) -join ','); Programa = $ap.Program }
    } | Select-Object Nombre, Grupo, Perfil, Protocolo, Puerto, Programa)
Guardar 'smb_config' (Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature, EnableSecuritySignature, EncryptData, RejectUnencryptedAccess)
Guardar 'recursos_compartidos_permisos' (Get-SmbShare | Where-Object { $_.Name -notmatch '^(IPC|ADMIN|[A-Z])\$$' } |
    ForEach-Object { $s = $_; Get-SmbShareAccess -Name $s.Name | Select-Object @{n='Recurso';e={$s.Name}}, @{n='Ruta';e={$s.Path}}, AccountName, AccessControlType, AccessRight })

# ===================== ESTADO: extras de Windows Server 2016 o superior =====================
Log 'estado (extras 2016+)'

# Usuarios locales con fechas de ultimo inicio y cambio de contrasena
Guardar 'usuarios_locales' (Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, LastLogon, PasswordLastSet, PasswordExpires, UserMayChangePassword, SID, Description)
try {
    Guardar 'admins_locales_detalle' (Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object Name, ObjectClass, PrincipalSource, SID)
} catch {}   # falla si el grupo tiene SIDs huerfanos; queda admins_locales.txt

# Microsoft Defender
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    Guardar 'defender_estado' (Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, AntispywareEnabled, RealTimeProtectionEnabled,
        BehaviorMonitorEnabled, IoavProtectionEnabled, OnAccessProtectionEnabled, IsTamperProtected, AMRunningMode,
        AntivirusSignatureLastUpdated, AntivirusSignatureAge, QuickScanEndTime, FullScanEndTime)
    $pref = Get-MpPreference
    Guardar 'defender_exclusiones' (New-Object PSObject -Property @{
        Rutas = ($pref.ExclusionPath -join ' | '); Extensiones = ($pref.ExclusionExtension -join ' | ')
        Procesos = ($pref.ExclusionProcess -join ' | ') } | Select-Object Rutas, Extensiones, Procesos)

    $nombres = @{}
    foreach ($t in (Get-MpThreat)) { $nombres[[string]$t.ThreatID] = $t.ThreatName }
    Guardar 'defender_amenazas' (Get-MpThreatDetection | Select-Object ThreatID,
        @{n='Amenaza';e={$nombres[[string]$_.ThreatID]}}, InitialDetectionTime, LastThreatStatusChangeTime,
        ActionSuccess, ThreatStatusID, ProcessName, DomainUser, @{n='Recursos';e={($_.Resources -join ' | ')}})
}

# ===================== ESTADO: extras de Windows Server 2019 o superior =====================
Log 'estado (extras 2019+)'

if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
    $pref = Get-MpPreference
    # Reglas de reduccion de superficie de ataque (ASR): 0=apagada 1=bloquear 2=auditar 6=advertir
    $asr = @()
    for ($i = 0; $i -lt @($pref.AttackSurfaceReductionRules_Ids).Count; $i++) {
        $asr += New-Object PSObject -Property @{ Regla = @($pref.AttackSurfaceReductionRules_Ids)[$i]; Accion = @($pref.AttackSurfaceReductionRules_Actions)[$i] }
    }
    Guardar 'defender_asr' ($asr | Select-Object Regla, Accion)
    Guardar 'defender_preferencias' ($pref | Select-Object DisableRealtimeMonitoring, DisableBehaviorMonitoring, DisableIOAVProtection,
        DisableScriptScanning, EnableNetworkProtection, EnableControlledFolderAccess, PUAProtection, MAPSReporting, SubmitSamplesConsent)
}

# OpenSSH Server viene como caracteristica opcional desde 2019
Guardar 'openssh_estado' (Get-WindowsCapability -Online -Name 'OpenSSH*' | Select-Object Name, State)
$sshd = "$env:ProgramData\ssh\sshd_config"
if (Test-Path $sshd) { Copy-Item $sshd (Join-Path $e 'sshd_config.txt') }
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
