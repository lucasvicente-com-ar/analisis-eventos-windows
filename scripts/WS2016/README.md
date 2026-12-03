# Recolector WS2016

**Para:** Windows Server 2016 (y Windows 10 hasta 1803)

**Requiere:** PowerShell 5.1, de fabrica.

## Uso

Copiar `recolectar_eventos.ps1` al servidor y, en PowerShell o CMD **como Administrador**:

```
powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1
powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1 -Dias 30
```

O usar el lanzador de la carpeta `scripts`, que elige la version solo.

Solo lee informacion: no modifica nada del servidor. Deja `eventos_<SERVIDOR>_<fecha>.zip` en el Escritorio.

## Que trae esta version

- Todo lo de WS2012, mas:
- `usuarios_locales.csv` con ultimo inicio de sesion y ultimo cambio de contrasena (Get-LocalUser).
- `admins_locales_detalle.csv` (Get-LocalGroupMember).
- Microsoft Defender: `defender_estado.csv`, `defender_exclusiones.csv` y `defender_amenazas.csv` (historial completo de detecciones).
- Script block logging de PowerShell 5 (evento 4104) cuando esta activo.

## A tener en cuenta

- Get-LocalGroupMember falla si el grupo tiene SIDs huerfanos; en ese caso queda `admins_locales.txt`.

## Como modificarlo

Este archivo se genera con `scripts/_partes/armar.py`: **no editarlo a mano**. Para cambiarlo, editar la parte que corresponda en `scripts/_partes/` (comun o propia de la version) y volver a ejecutar `python3 scripts/_partes/armar.py`. Mantener todo en ASCII (sin tildes) para que PowerShell 2.0 lo lea bien, y no cambiar los nombres de los CSV: el analizador depende de ellos.
