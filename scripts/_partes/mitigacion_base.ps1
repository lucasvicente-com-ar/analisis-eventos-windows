<#
  Script de mitigacion generado desde el panel de analisis-eventos-windows v{{VERSION}}
  -----------------------------------------------------------------------
  Servidor:   {{SERVIDOR}}
  Origen:     {{ORIGEN}}
  Generado:   {{FECHA}}
  Acciones:   {{TOTAL}}

  USO (PowerShell o CMD como Administrador, en el servidor {{SERVIDOR}}):

    powershell -ExecutionPolicy Bypass -File .\{{ARCHIVO}}
        SIMULA: muestra el estado actual y que haria cada accion. No cambia nada.

    powershell -ExecutionPolicy Bypass -File .\{{ARCHIVO}} -Aplicar
        Pide confirmacion (s/n) accion por accion antes de cambiar algo.

  Garantias:
    - Nada se borra: las cuentas, tareas, servicios y reglas se DESHABILITAN,
      los archivos se MUEVEN a cuarentena y los valores de registro se respaldan.
    - Antes de cada cambio se guarda el estado previo y se agrega su reversion a
        {{BASE}}\Backup\IR_<fecha>\rollback.ps1   (se ejecuta igual, como Administrador)
    - Log en {{BASE}}\Logs\IR_<fecha>.log
    - Si el servidor es una maquina virtual, tome un snapshot antes de aplicar.

  Los parametros salen de los registros del servidor, que pueden contener datos
  escritos por un atacante: cada accion valida sus parametros antes de usarlos.
#>
param(
    [switch]$Aplicar,
    [string]$Base = '{{BASE}}'
)

# 'Continue': en PowerShell 2-5, 'Stop' convierte la salida de error de net/netsh/sc en excepcion.
# Los cmdlets que cambian algo usan -ErrorAction Stop individualmente.
$ErrorActionPreference = 'Continue'
$VersionHerramienta = '{{VERSION}}'
$ServidorEsperado   = '{{SERVIDOR}}'
$Total              = {{TOTAL}}

# ---------------------------------------------------------------------------
# Comprobaciones iniciales
# ---------------------------------------------------------------------------
$esAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $esAdmin) { Write-Host 'Ejecutalo como Administrador.' -ForegroundColor Red; exit 1 }

$stamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
$dirLog = Join-Path $Base 'Logs'
$dirBak = Join-Path (Join-Path $Base 'Backup') "IR_$stamp"
$dirCua = Join-Path (Join-Path $Base 'Cuarentena') "IR_$stamp"
$log    = Join-Path $dirLog "IR_$stamp.log"
$rbFile = Join-Path $dirBak 'rollback.ps1'
New-Item -ItemType Directory -Path $dirLog -Force | Out-Null

$script:nOk = 0; $script:nSim = 0; $script:nOmit = 0; $script:nNada = 0; $script:nErr = 0
$script:rollback = @()

function Log([string]$m, [string]$nivel = 'INFO') {
    $color = @{ INFO = 'Gray'; OK = 'Green'; SIM = 'Yellow'; WARN = 'Yellow'; ERROR = 'Red'; SKIP = 'DarkGray' }[$nivel]
    if (-not $color) { $color = 'Gray' }
    Write-Host ("      {0}" -f $m) -ForegroundColor $color
    Add-Content -Path $log -Value ("{0} [{1}] {2}" -f (Get-Date -Format 's'), $nivel, $m)
}
function Q($s) { "'" + ([string]$s).Replace("'", "''") + "'" }
function RB([string]$linea) { $script:rollback += $linea }
function Guardar-Rollback {
    if (-not $script:rollback) { return }
    New-Item -ItemType Directory -Path $dirBak -Force | Out-Null
    $cab = @(
        '# Reversion de la mitigacion aplicada el ' + (Get-Date -Format 's') + ' en ' + $env:COMPUTERNAME,
        '# Ejecutar como Administrador:  powershell -ExecutionPolicy Bypass -File .\rollback.ps1',
        '# Los bloques se deshacen en orden inverso al que se aplicaron.',
        '$ErrorActionPreference = ''Continue''', '')
    # Cada accion agrega un bloque que empieza con '# ['. Se invierten los bloques.
    $bloques = @(); $actual = @()
    foreach ($l in $script:rollback) {
        if ($l -like '# `[*' -and $actual) { $bloques += ,$actual; $actual = @() }
        $actual += $l
    }
    if ($actual) { $bloques += ,$actual }
    [array]::Reverse($bloques)
    $cuerpo = @(); foreach ($b in $bloques) { $cuerpo += $b; $cuerpo += '' }
    ($cab + $cuerpo) | Set-Content -Path $rbFile -Encoding UTF8
}
function Get-RegValor($ruta, $nombre) {
    $p = Get-ItemProperty -LiteralPath $ruta -Name $nombre -ErrorAction SilentlyContinue
    if ($p) { return $p.$nombre } else { return $null }
}
function Exigir([string]$valor, [string]$patron, [string]$que) {
    if (-not $valor -or $valor -notmatch $patron) { throw "Parametro '$que' invalido o sospechoso: '$valor'. Accion cancelada." }
}
function Resolver-Sid([string]$sid) {
    try { return (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return $null }
}
function Nombre-Archivo([string]$s) { ($s -replace '[^A-Za-z0-9._-]', '_') }

# Patrones de validacion (los nombres pueden tener letras con tilde)
$PAT_USUARIO = '^[\w .$@-]{1,104}$'
$PAT_GRUPO   = '^[\w .()$-]{1,256}$'
$PAT_TAREA   = '^\\?[\w .(){}\\-]{1,255}$'
$PAT_SERVICIO= '^[\w.-]{1,256}$'
$PAT_REGLA   = '^[\w .()@,_-]{1,256}$'
$IFEO_EXES   = @('sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe')

# ---------------------------------------------------------------------------
# Acciones. Cada una recibe los parametros y el modo:
#   'ver'      muestra el estado actual y devuelve $true si hay algo para cambiar
#   'aplicar'  hace el cambio, guarda el estado previo y agrega la reversion
# ---------------------------------------------------------------------------

function Act_BloquearIP($P, $modo) {
    $ip = [string]$P.IP
    $tmp = $null
    if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$tmp)) { throw "IP invalida: '$ip'" }
    $nombre = "SecIR_Bloqueo_$ip"
    & netsh advfirewall firewall show rule "name=$nombre" 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { Log "Ya existe la regla $nombre." 'SKIP'; return $false }
    Log "Se creara la regla de firewall '$nombre' que BLOQUEA todo el trafico entrante desde $ip."
    $perf = (& netsh advfirewall show allprofiles state 2>&1) -join ' '
    if ($perf -match '(OFF|DESACTIVAD|Inactivo)') { Log 'Atencion: algun perfil del firewall esta apagado; la regla no actua en ese perfil.' 'WARN' }
    if ($modo -ne 'aplicar') { return $true }
    & netsh advfirewall firewall add rule "name=$nombre" dir=in action=block "remoteip=$ip" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'netsh no pudo crear la regla.' }
    RB ('& netsh advfirewall firewall delete rule "name=' + $nombre + '"')
    Log "Regla $nombre creada." 'OK'
    return $true
}

function Act_DeshabilitarUsuario($P, $modo) {
    $u = [string]$P.Usuario
    Exigir $u $PAT_USUARIO 'Usuario'
    $out = & net user $u 2>&1
    if ($LASTEXITCODE -ne 0) {
        Log "No existe la cuenta '$u' en este servidor. Si es una cuenta de dominio, deshabilitarla en Active Directory." 'WARN'
        return $false
    }
    $linea = ($out | Where-Object { $_ -match '^(Account active|Cuenta activa)\s' } | Select-Object -First 1)
    if ($linea -match '\sNo\s*$') { Log "La cuenta '$u' ya esta deshabilitada." 'SKIP'; return $false }
    Log "La cuenta '$u' esta ACTIVA. Se deshabilitara (no se borra; se puede reactivar)."
    if ($modo -ne 'aplicar') { return $true }
    & net user $u /active:no | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "net user no pudo deshabilitar '$u'." }
    RB ('& net user ' + (Q $u) + ' /active:yes')
    Log "Cuenta '$u' deshabilitada. Recuerde cerrar sus sesiones abiertas (query user / logoff)." 'OK'
    return $true
}

function Act_QuitarDeGrupo($P, $modo) {
    $g = [string]$P.Grupo
    if ($P.GrupoSid) { $n = Resolver-Sid ([string]$P.GrupoSid); if ($n) { $g = ($n -split '\\')[-1] } }
    Exigir $g $PAT_GRUPO 'Grupo'
    $m = [string]$P.Miembro
    if ($m -match '^S-1-[0-9-]+$') {
        $r = Resolver-Sid $m
        if (-not $r) { Log "No se pudo resolver el SID $m (la cuenta puede haber sido borrada)." 'WARN'; return $false }
        $m = $r
    }
    if ($m -match '^CN=([^,]+),') { $m = $matches[1] }
    Exigir $m '^[\w .$@\\-]{1,256}$' 'Miembro'
    $cmd = 'localgroup'; if ($P.Global) { $cmd = 'group' }
    $out = & net $cmd $g 2>&1
    if ($LASTEXITCODE -ne 0) { Log "No encuentro el grupo '$g' en este servidor." 'WARN'; return $false }
    $miembros = @($out | ForEach-Object { ([string]$_).Trim() })
    $corto = ($m -split '\\')[-1]
    $esta = ($miembros -contains $m) -or ($miembros -contains $corto) -or (@($miembros | Where-Object { $_ -split '\s{2,}' -contains $corto }).Count -gt 0)
    if (-not $esta) { Log "'$m' ya no es miembro de '$g'." 'SKIP'; return $false }
    Log "'$m' es miembro de '$g'. Se lo quitara del grupo (la cuenta sigue existiendo)."
    if ($modo -ne 'aplicar') { return $true }
    & net $cmd $g $m /delete | Out-Null
    if ($LASTEXITCODE -ne 0) { & net $cmd $g $corto /delete | Out-Null }
    if ($LASTEXITCODE -ne 0) { throw "No se pudo quitar '$m' de '$g'." }
    RB ('& net ' + $cmd + ' ' + (Q $g) + ' ' + (Q $m) + ' /add')
    Log "'$m' quitado de '$g'." 'OK'
    return $true
}

function Act_DeshabilitarTarea($P, $modo) {
    $t = [string]$P.Tarea
    Exigir $t $PAT_TAREA 'Tarea'
    if ($t -match '^\\Microsoft\\') { Log 'Es una tarea de Microsoft: no se toca automaticamente.' 'WARN'; return $false }
    $q = & schtasks /query /tn $t /fo LIST 2>&1
    if ($LASTEXITCODE -ne 0) { Log "La tarea '$t' ya no existe." 'SKIP'; return $false }
    $estado = ($q | Where-Object { $_ -match '^(Status|Estado):' } | Select-Object -First 1)
    if ($estado -match '(Disabled|Deshabilitad)') { Log "La tarea '$t' ya esta deshabilitada." 'SKIP'; return $false }
    Log "Tarea '$t' activa ($estado). Se detendra si esta corriendo y se deshabilitara (no se borra)."
    if ($modo -ne 'aplicar') { return $true }
    New-Item -ItemType Directory -Path $dirBak -Force | Out-Null
    & schtasks /query /tn $t /xml 2>&1 | Out-File -FilePath (Join-Path $dirBak ('tarea_' + (Nombre-Archivo $t) + '.xml')) -Encoding Unicode
    & schtasks /end /tn $t 2>&1 | Out-Null
    & schtasks /change /tn $t /disable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "schtasks no pudo deshabilitar '$t'." }
    RB ('& schtasks /change /tn ' + (Q $t) + ' /enable')
    Log "Tarea '$t' deshabilitada. Definicion respaldada en $dirBak." 'OK'
    return $true
}

function Act_DeshabilitarServicio($P, $modo) {
    $n = [string]$P.Servicio
    Exigir $n $PAT_SERVICIO 'Servicio'
    $s = Get-WmiObject Win32_Service -Filter ("Name='{0}'" -f $n)
    if (-not $s) { Log "El servicio '$n' ya no existe." 'SKIP'; return $false }
    $reg = "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
    $start = Get-RegValor $reg 'Start'
    if ($start -eq 4 -and $s.State -ne 'Running') { Log "El servicio '$n' ya esta deshabilitado y detenido." 'SKIP'; return $false }
    Log ("Servicio '{0}': estado {1}, inicio {2}, ejecutable {3}" -f $n, $s.State, $s.StartMode, $s.PathName)
    Log 'Se detendra y quedara Deshabilitado (no se borra).'
    if ($modo -ne 'aplicar') { return $true }
    New-Item -ItemType Directory -Path $dirBak -Force | Out-Null
    & sc.exe query $n 2>&1 | Out-File -FilePath (Join-Path $dirBak ('servicio_' + (Nombre-Archivo $n) + '.txt')) -Encoding UTF8
    & sc.exe qc $n 2>&1 | Out-File -FilePath (Join-Path $dirBak ('servicio_' + (Nombre-Archivo $n) + '.txt')) -Append -Encoding UTF8
    if ($s.State -eq 'Running') { & sc.exe stop $n | Out-Null; Start-Sleep -Seconds 3 }
    & sc.exe config $n start= disabled | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe no pudo deshabilitar '$n'." }
    RB ('Set-ItemProperty -LiteralPath ' + (Q $reg) + ' -Name Start -Value ' + [int]$start)
    if ($s.State -eq 'Running') { RB ('Start-Service -Name ' + (Q $n)) }
    Log "Servicio '$n' detenido y deshabilitado." 'OK'
    return $true
}

function Act_CuarentenaArchivo($P, $modo) {
    $r = [Environment]::ExpandEnvironmentVariables([string]$P.Ruta).Trim()
    if ($r -match '^"([^"]+)"') { $r = $matches[1] }
    if ($r -match '^\\\?\?\\') { $r = $r.Substring(4) }
    if ($r -notmatch '^[A-Za-z]:\\') { throw "Ruta invalida: '$r'" }
    if (-not (Test-Path -LiteralPath $r -PathType Leaf)) { Log "El archivo '$r' ya no existe." 'SKIP'; return $false }
    $win = $env:windir.TrimEnd('\')
    if ($r.StartsWith("$win\System32\", 'OrdinalIgnoreCase') -or $r.StartsWith("$win\SysWOW64\", 'OrdinalIgnoreCase') -or
        $r.StartsWith("$win\WinSxS\", 'OrdinalIgnoreCase') -or $r -ieq "$win\explorer.exe") {
        Log "Es un archivo del sistema: no se mueve. Si fue reemplazado, usar la accion 'Reparar archivo del sistema'." 'WARN'
        return $false
    }
    $fs = [System.IO.File]::OpenRead($r)
    try { $sha = [System.Security.Cryptography.SHA256]::Create(); $h = [BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '') } finally { $fs.Close() }
    $procs = @(Get-WmiObject Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -ieq $r })
    Log "Archivo: $r"
    Log "SHA256: $h  (se puede buscar en virustotal.com)"
    if ($procs) { Log ("Hay {0} proceso(s) ejecutandolo: se terminaran." -f $procs.Count) 'WARN' }
    Log "Se movera a la cuarentena $dirCua (no se borra; se puede devolver)."
    if ($modo -ne 'aplicar') { return $true }
    foreach ($pr in $procs) { [void]$pr.Terminate() }
    if ($procs) { Start-Sleep -Seconds 2 }
    New-Item -ItemType Directory -Path $dirCua -Force | Out-Null
    $dest = Join-Path $dirCua ((Split-Path $r -Leaf) + '.cuarentena')
    $i = 1; while (Test-Path -LiteralPath $dest) { $dest = Join-Path $dirCua ((Split-Path $r -Leaf) + ".$i.cuarentena"); $i++ }
    Move-Item -LiteralPath $r -Destination $dest -ErrorAction Stop
    Add-Content -Path (Join-Path $dirCua 'manifiesto.csv') -Value ('"{0}","{1}","{2}","{3}"' -f (Get-Date -Format 's'), $r, $dest, $h)
    RB ('Move-Item -LiteralPath ' + (Q $dest) + ' -Destination ' + (Q $r))
    Log "Movido a $dest" 'OK'
    return $true
}

function Act_QuitarInicioAutomatico($P, $modo) {
    $k = [string]$P.Clave; $n = [string]$P.Nombre
    Exigir $k '^HK(LM|CU):\\Software\\(Wow6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Run(Once)?$' 'Clave'
    if (-not $n -or $n.Length -gt 255) { throw 'Nombre de valor invalido.' }
    $v = Get-RegValor $k $n
    if ($null -eq $v) { Log "El valor '$n' ya no existe en $k." 'SKIP'; return $false }
    Log "$k : '$n' = $v"
    Log 'Se quitara del inicio automatico (el valor queda respaldado).'
    if ($modo -ne 'aplicar') { return $true }
    Remove-ItemProperty -LiteralPath $k -Name $n -ErrorAction Stop
    RB ('Set-ItemProperty -LiteralPath ' + (Q $k) + ' -Name ' + (Q $n) + ' -Value ' + (Q $v))
    Log 'Quitado.' 'OK'
    return $true
}

function Act_QuitarDebuggerIFEO($P, $modo) {
    $exe = ([string]$P.Exe).ToLower()
    if ($IFEO_EXES -notcontains $exe) { throw "Ejecutable no permitido: '$exe'" }
    $k = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$exe"
    $v = Get-RegValor $k 'Debugger'
    if ($null -eq $v) { Log "No hay Debugger configurado para $exe." 'SKIP'; return $false }
    Log "$exe tiene Debugger = $v  (puerta trasera en la pantalla de inicio de sesion)"
    Log 'Se quitara el valor Debugger.'
    if ($modo -ne 'aplicar') { return $true }
    Remove-ItemProperty -LiteralPath $k -Name 'Debugger' -ErrorAction Stop
    RB ('Set-ItemProperty -LiteralPath ' + (Q $k) + ' -Name Debugger -Value ' + (Q $v))
    Log 'Quitado.' 'OK'
    return $true
}

function Act_RepararArchivoSistema($P, $modo) {
    $exe = ([string]$P.Exe).ToLower()
    if ($IFEO_EXES -notcontains $exe) { throw "Ejecutable no permitido: '$exe'" }
    $f = Join-Path "$env:windir\System32" $exe
    $cmd = (Get-Item "$env:windir\System32\cmd.exe").Length
    $tam = (Get-Item $f -ErrorAction SilentlyContinue).Length
    Log "$f : $tam bytes (cmd.exe: $cmd bytes)"
    Log 'Se ejecutara  sfc /scanfile  para restaurar la copia original de Windows. No tiene reversion automatica.'
    if ($modo -ne 'aplicar') { return $true }
    New-Item -ItemType Directory -Path $dirBak -Force | Out-Null
    if (Test-Path $f) { Copy-Item -LiteralPath $f -Destination (Join-Path $dirBak "$exe.antes_de_sfc") -Force }
    & sfc.exe "/scanfile=$f" | Out-Null
    RB "# $exe fue reparado con sfc; la version anterior quedo en $dirBak\$exe.antes_de_sfc (no se restaura automaticamente)"
    Log 'sfc ejecutado. Ver C:\Windows\Logs\CBS\CBS.log para el detalle.' 'OK'
    return $true
}

function Act_RestaurarWinlogon($P, $modo) {
    $valor = [string]$P.Valor
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ($valor -eq 'Shell') { $def = 'explorer.exe' }
    elseif ($valor -eq 'Userinit') { $def = "$env:windir\system32\userinit.exe," }
    else { throw "Valor no permitido: '$valor'" }
    $actual = Get-RegValor $k $valor
    if ($actual -ieq $def -or ($valor -eq 'Userinit' -and $actual -match '^([A-Za-z]:\\Windows\\system32\\)?userinit\.exe,?$')) { Log "$valor ya tiene el valor normal." 'SKIP'; return $false }
    $core = ($valor -eq 'Shell' -and $actual -match '(cmd\.exe|sconfig)' -and -not (Test-Path "$env:windir\explorer.exe"))
    if ($core) { Log 'Parece un Server Core (sin explorer.exe): no se cambia.' 'WARN'; return $false }
    Log "Winlogon\$valor = '$actual'. Se restaurara a '$def'."
    if ($modo -ne 'aplicar') { return $true }
    Set-ItemProperty -LiteralPath $k -Name $valor -Value $def -ErrorAction Stop
    RB ('Set-ItemProperty -LiteralPath ' + (Q $k) + ' -Name ' + $valor + ' -Value ' + (Q $actual))
    Log 'Restaurado. Toma efecto en el proximo inicio de sesion.' 'OK'
    return $true
}

function Act_QuitarAutologon($P, $modo) {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $auto = Get-RegValor $k 'AutoAdminLogon'
    $pw = Get-RegValor $k 'DefaultPassword'
    if ($auto -ne '1' -and $null -eq $pw) { Log 'El inicio de sesion automatico ya esta desactivado.' 'SKIP'; return $false }
    Log ("AutoAdminLogon = {0}; contrasena guardada en el registro: {1}; usuario: {2}" -f $auto, ($null -ne $pw), (Get-RegValor $k 'DefaultUserName'))
    Log 'Se desactivara el inicio automatico y se BORRARA la contrasena del registro (no se respalda: esta en texto claro).'
    if ($modo -ne 'aplicar') { return $true }
    Set-ItemProperty -LiteralPath $k -Name 'AutoAdminLogon' -Value '0' -ErrorAction Stop
    if ($null -ne $pw) { Remove-ItemProperty -LiteralPath $k -Name 'DefaultPassword' }
    RB ('Set-ItemProperty -LiteralPath ' + (Q $k) + ' -Name AutoAdminLogon -Value ' + (Q $auto))
    RB '# La contrasena (DefaultPassword) no se restaura: cargarla a mano si realmente hace falta.'
    Log 'Hecho. Cambie la contrasena de esa cuenta: estuvo expuesta en el registro.' 'OK'
    return $true
}

function Act_DesactivarWDigest($P, $modo) {
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    $v = Get-RegValor $k 'UseLogonCredential'
    if ($v -eq 0) { Log 'WDigest ya esta desactivado (UseLogonCredential=0).' 'SKIP'; return $false }
    Log "UseLogonCredential = $v. Se pondra en 0 para que Windows no guarde contrasenas en texto claro en memoria."
    Log 'Las contrasenas ya cargadas en memoria se van recien con un reinicio.'
    if ($modo -ne 'aplicar') { return $true }
    if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
    New-ItemProperty -Path $k -Name 'UseLogonCredential' -PropertyType DWord -Value 0 -Force -ErrorAction Stop | Out-Null
    if ($null -eq $v) { RB ('Remove-ItemProperty -LiteralPath ' + (Q $k) + ' -Name UseLogonCredential') }
    else { RB ('Set-ItemProperty -LiteralPath ' + (Q $k) + ' -Name UseLogonCredential -Value ' + [int]$v) }
    Log 'Hecho. Reinicio recomendado.' 'OK'
    return $true
}

function Act_QuitarExclusionDefender($P, $modo) {
    if (-not (Get-Command Remove-MpPreference -ErrorAction SilentlyContinue)) { Log 'Este servidor no tiene los cmdlets de Defender.' 'WARN'; return $false }
    $tipo = [string]$P.Tipo; $val = [string]$P.Valor
    if (@('Path', 'Extension', 'Process') -notcontains $tipo) { throw "Tipo de exclusion invalido: '$tipo'" }
    if (-not $val -or $val.Length -gt 1024) { throw 'Valor de exclusion invalido.' }
    $pref = Get-MpPreference
    $lista = @($pref.("Exclusion$tipo"))
    if ($lista -notcontains $val) { Log "La exclusion '$val' ya no esta configurada." 'SKIP'; return $false }
    Log "Defender excluye ($tipo): $val. Se quitara la exclusion."
    if ($modo -ne 'aplicar') { return $true }
    $prm = @{}; $prm["Exclusion$tipo"] = $val
    Remove-MpPreference @prm -ErrorAction Stop
    RB ('Add-MpPreference -Exclusion' + $tipo + ' ' + (Q $val))
    Log 'Exclusion quitada. Conviene lanzar un analisis completo: Start-MpScan -ScanType FullScan' 'OK'
    return $true
}

function Act_ActivarDefender($P, $modo) {
    if (-not (Get-Command Set-MpPreference -ErrorAction SilentlyContinue)) { Log 'Este servidor no tiene los cmdlets de Defender.' 'WARN'; return $false }
    $pref = Get-MpPreference
    $apag = @('DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableScriptScanning') | Where-Object { $pref.$_ -eq $true }
    $svc = Get-WmiObject Win32_Service -Filter "Name='WinDefend'"
    $svcMal = $svc -and ($svc.StartMode -eq 'Disabled' -or $svc.State -ne 'Running')
    if (-not $apag -and -not $svcMal) { Log 'Defender ya tiene activas sus protecciones.' 'SKIP'; return $false }
    if ($apag) { Log ('Protecciones apagadas: ' + ($apag -join ', ')) }
    if ($svcMal) { Log ("Servicio WinDefend: {0} / {1}" -f $svc.State, $svc.StartMode) }
    try { if ((Get-MpComputerStatus).AMRunningMode -ne 'Normal') { Log 'Defender esta en modo pasivo (hay otro antivirus principal): revisar ese antivirus.' 'WARN' } } catch {}
    Log 'Se reactivaran. Si Tamper Protection o una GPO lo impiden, el cambio no se aplica.'
    if ($modo -ne 'aplicar') { return $true }
    if ($svcMal) {
        RB ('& sc.exe config WinDefend start= ' + @{ Auto = 'auto'; Manual = 'demand'; Disabled = 'disabled' }[[string]$svc.StartMode])
        & sc.exe config WinDefend start= auto | Out-Null
        & sc.exe start WinDefend 2>&1 | Out-Null
    }
    foreach ($a in $apag) {
        $prm = @{}; $prm[$a] = $false
        Set-MpPreference @prm -ErrorAction Stop
        RB ('Set-MpPreference -' + $a + ' $true')
    }
    Log 'Defender reactivado. Verificar con Get-MpComputerStatus.' 'OK'
    return $true
}

function Act_DeshabilitarReglaFirewall($P, $modo) {
    $n = [string]$P.Regla
    Exigir $n $PAT_REGLA 'Regla'
    $out = (& netsh advfirewall firewall show rule "name=$n" 2>&1) -join "`n"
    if ($LASTEXITCODE -ne 0) { Log "La regla '$n' ya no existe." 'SKIP'; return $false }
    if ($out -notmatch '(Enabled|Habilitad[ao]):\s+(Yes|S)') { Log "La regla '$n' ya esta deshabilitada." 'SKIP'; return $false }
    Log "Regla de firewall '$n' habilitada. Se deshabilitara (no se borra)."
    if ($modo -ne 'aplicar') { return $true }
    & netsh advfirewall firewall set rule "name=$n" new enable=no | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'netsh no pudo deshabilitar la regla.' }
    RB ('& netsh advfirewall firewall set rule "name=' + $n + '" new enable=yes')
    Log 'Regla deshabilitada.' 'OK'
    return $true
}

# ---------------------------------------------------------------------------
function Accion {
    param([int]$N, [string]$Tipo, [string]$Titulo, [string]$Hallazgo, [hashtable]$P)
    Write-Host ''
    Write-Host ("[{0}/{1}] {2}" -f $N, $Total, $Titulo) -ForegroundColor Cyan
    if ($Hallazgo) { Write-Host ("      Hallazgo: {0}" -f $Hallazgo) -ForegroundColor DarkGray }
    Add-Content -Path $log -Value ("{0} [ACCION] [{1}/{2}] {3} :: {4}" -f (Get-Date -Format 's'), $N, $Total, $Tipo, $Titulo)
    $fn = "Act_$Tipo"
    if (-not (Get-Command $fn -ErrorAction SilentlyContinue)) { Log "Tipo de accion desconocido: $Tipo" 'ERROR'; $script:nErr++; return }
    try {
        $hay = & $fn $P 'ver'
        if (-not $hay) { $script:nNada++; return }
        if (-not $Aplicar) { Log 'SIMULACION: no se cambio nada.' 'SIM'; $script:nSim++; return }
        $r = Read-Host '      Aplicar esta accion? (s/n)'
        if ($r -notmatch '^(s|si|y|yes)$') { Log 'Omitida.' 'SKIP'; $script:nOmit++; return }
        RB ("# [{0}] {1}" -f $N, ($Titulo -replace '[\r\n]', ' '))
        [void](& $fn $P 'aplicar')
        Guardar-Rollback
        $script:nOk++
    } catch {
        Log ("Error: {0}" -f $_.Exception.Message) 'ERROR'
        $script:nErr++
        Guardar-Rollback
    }
}

# ---------------------------------------------------------------------------
Write-Host ''
Write-Host "Mitigacion para $ServidorEsperado  (analisis-eventos-windows v$VersionHerramienta)" -ForegroundColor White
if ($Aplicar) { Write-Host 'MODO APLICAR: se pedira confirmacion antes de cada cambio.' -ForegroundColor Yellow }
else          { Write-Host 'MODO SIMULACION: no se cambia nada. Para aplicar, volver a ejecutar con -Aplicar.' -ForegroundColor Yellow }
Write-Host "Log: $log"
if ($env:COMPUTERNAME -ne $ServidorEsperado) {
    Write-Host ''
    Write-Host "ATENCION: este script se genero para '$ServidorEsperado' y este equipo es '$env:COMPUTERNAME'." -ForegroundColor Red
    if ($Aplicar) {
        $c = Read-Host "Escriba el nombre de este equipo ($env:COMPUTERNAME) para continuar igual, o Enter para cancelar"
        if ($c -ne $env:COMPUTERNAME) { Write-Host 'Cancelado.'; exit 1 }
    }
}
if ($Aplicar) {
    $c = Read-Host 'Tomo un snapshot o respaldo del servidor? Escriba SI para continuar'
    if ($c -notmatch '^(si|s)$') { Write-Host 'Cancelado. Tome un respaldo y vuelva a ejecutar.'; exit 1 }
}

# ===================== ACCIONES SELECCIONADAS EN EL PANEL =====================
# {{ACCIONES}}
# ==============================================================================

Write-Host ''
Write-Host '========================================================' -ForegroundColor White
if ($Aplicar) {
    Write-Host ("Aplicadas: {0}   Omitidas: {1}   Sin cambios necesarios: {2}   Errores: {3}" -f $script:nOk, $script:nOmit, $script:nNada, $script:nErr)
    if ($script:nOk -gt 0) { Write-Host "Reversion: $rbFile" -ForegroundColor Green }
} else {
    Write-Host ("Simuladas: {0}   Sin cambios necesarios: {1}   Errores: {2}" -f $script:nSim, $script:nNada, $script:nErr)
    Write-Host 'Para aplicar:  powershell -ExecutionPolicy Bypass -File .\{{ARCHIVO}} -Aplicar' -ForegroundColor Yellow
}
Write-Host "Log: $log"
