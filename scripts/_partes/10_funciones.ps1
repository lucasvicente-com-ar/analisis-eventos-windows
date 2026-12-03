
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
