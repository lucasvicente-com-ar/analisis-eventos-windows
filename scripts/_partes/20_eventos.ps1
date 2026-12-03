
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
