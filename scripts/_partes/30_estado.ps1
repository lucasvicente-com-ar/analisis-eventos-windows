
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
