# Recolector WS2019

**Para:** Windows Server 2019 / 2022 / 2025 (y Windows 10 1809+ / Windows 11)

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

- Todo lo de WS2016, mas:
- Reglas ASR y preferencias de Defender (`defender_asr.csv`, `defender_preferencias.csv`) y eventos ASR / proteccion de red (1121, 1122, 1125, 1126).
- Estado de OpenSSH Server y copia de `sshd_config`.
- PowerShell 7 (`powershell7.csv`), auditoria de uso de SMB1 (`smb1_auditoria.csv`) y errores de Windows LAPS.
- En 2025, si Sysmon integrado esta activado, se exporta igual que el Sysmon clasico.

## Como modificarlo

Este archivo se genera con `scripts/_partes/armar.py`: **no editarlo a mano**. Para cambiarlo, editar la parte que corresponda en `scripts/_partes/` (comun o propia de la version) y volver a ejecutar `python3 scripts/_partes/armar.py`. Mantener todo en ASCII (sin tildes) para que PowerShell 2.0 lo lea bien, y no cambiar los nombres de los CSV: el analizador depende de ellos.
