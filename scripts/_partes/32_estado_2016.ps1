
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
