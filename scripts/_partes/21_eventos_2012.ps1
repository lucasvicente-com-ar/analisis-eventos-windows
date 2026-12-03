
# --- Windows Server 2012 o superior ---
if (Existe 'Microsoft-Windows-WMI-Activity/Operational') {
    # 5861 = suscripcion WMI permanente (tecnica de persistencia sin archivos)
    Exportar -Nombre 'wmi_persistencia' -Filtro @{ LogName='Microsoft-Windows-WMI-Activity/Operational'; Id=5861; StartTime=$desde }
}
if (Existe 'Microsoft-Windows-AppLocker/EXE and DLL') {
    # 8003 = se hubiera bloqueado (modo auditoria) / 8004 = bloqueado
    Exportar -Nombre 'applocker' -Max 10000 -Filtro @{ LogName='Microsoft-Windows-AppLocker/EXE and DLL','Microsoft-Windows-AppLocker/MSI and Script'; Id=8003,8004,8006,8007; StartTime=$desde }
}
