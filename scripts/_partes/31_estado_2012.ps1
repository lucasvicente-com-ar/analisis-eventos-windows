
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
