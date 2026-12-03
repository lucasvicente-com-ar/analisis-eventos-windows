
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
