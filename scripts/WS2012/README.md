# Recolector WS2012

**Para:** Windows Server 2012 / 2012 R2 (y Windows 8 / 8.1)

**Requiere:** PowerShell 3.0 (2012) o 4.0 (2012 R2), de fabrica.

## Uso

Copiar `recolectar_eventos.ps1` al servidor y, en PowerShell o CMD **como Administrador**:

```
powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1
powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1 -Dias 30
```

O usar el lanzador de la carpeta `scripts`, que elige la version solo.

Solo lee informacion: no modifica nada del servidor. Deja `eventos_<SERVIDOR>_<fecha>.zip` en el Escritorio.

## Que trae esta version

- Todo lo de WS2008, mas:
- `tareas.csv` con las acciones reales de cada tarea (Get-ScheduledTask).
- `puertos_escucha.csv` y `conexiones_establecidas.csv` con el nombre del programa.
- `dns_cache.csv`: dominios resueltos recientemente.
- `firewall_perfiles.csv`, `firewall_reglas_entrada_abiertas.csv`, `smb_config.csv`, `recursos_compartidos_permisos.csv`.
- Eventos de persistencia WMI (5861) y de AppLocker.
- Mensajes de eventos en el idioma del sistema (no hace falta forzar ingles).

## A tener en cuenta

- Sin soporte desde octubre de 2023 (salvo ESU).
- Defender no viene integrado: si usan SCEP, sale en `antimalware_legacy.csv`.

## Como modificarlo

Este archivo se genera con `scripts/_partes/armar.py`: **no editarlo a mano**. Para cambiarlo, editar la parte que corresponda en `scripts/_partes/` (comun o propia de la version) y volver a ejecutar `python3 scripts/_partes/armar.py`. Mantener todo en ASCII (sin tildes) para que PowerShell 2.0 lo lea bien, y no cambiar los nombres de los CSV: el analizador depende de ellos.
