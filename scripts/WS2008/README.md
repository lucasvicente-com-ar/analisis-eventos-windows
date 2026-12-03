# Recolector WS2008

**Para:** Windows Server 2008 / 2008 R2 (y Windows 7)

**Requiere:** PowerShell 2.0. Viene con 2008 R2; en 2008 SP2 hay que instalar Windows Management Framework 2.0 (KB968930).

## Uso

Copiar `recolectar_eventos.ps1` al servidor y, en PowerShell o CMD **como Administrador**:

```
powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1
powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1 -Dias 30
```

O usar el lanzador de la carpeta `scripts`, que elige la version solo.

Solo lee informacion: no modifica nada del servidor. Deja `eventos_<SERVIDOR>_<fecha>.zip` en el Escritorio.

## Que trae esta version

- Usa solo WMI y comandos clasicos (`netstat`, `schtasks`, `net localgroup`, `netsh`, `auditpol`): no hay cmdlets modernos.
- Fuerza la cultura en-US para que PowerShell 2.0 no deje vacios los mensajes de los eventos: **los textos salen en ingles**.
- Comprime con el zip del Explorador si no hay otra opcion (puede tardar; si falla, comprimir la carpeta a mano).
- Busca eventos de Microsoft Security Essentials / System Center Endpoint Protection (no hay Defender integrado).
- Revisa configuracion critica en el registro: RDP sin NLA, WDigest (en 2008 guarda contrasenas en claro por defecto), SMB1, puertas traseras de Sticky Keys.

## A tener en cuenta

- Sistema sin soporte: el analizador siempre lo marca como ALTA.
- Los registros RdpCoreTS y Defender no existen: esos CSV no aparecen.

## Como modificarlo

Este archivo se genera con `scripts/_partes/armar.py`: **no editarlo a mano**. Para cambiarlo, editar la parte que corresponda en `scripts/_partes/` (comun o propia de la version) y volver a ejecutar `python3 scripts/_partes/armar.py`. Mantener todo en ASCII (sin tildes) para que PowerShell 2.0 lo lea bien, y no cambiar los nombres de los CSV: el analizador depende de ellos.
