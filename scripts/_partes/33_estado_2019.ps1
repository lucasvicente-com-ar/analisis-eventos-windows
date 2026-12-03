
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
