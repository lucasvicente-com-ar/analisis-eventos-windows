# Cambios

El proyecto usa [versionado semántico](https://semver.org/lang/es/):

- **MAYOR**: cambia el formato del zip, de modo que un analizador nuevo ya no lee zips viejos (o al revés).
- **MENOR**: funciones nuevas compatibles, como reglas, acciones, archivos o versiones de Windows.
- **PARCHE**: correcciones que no cambian el comportamiento esperado.

La versión vigente está en el archivo [`VERSION`](VERSION). La llevan los recolectores (queda anotada en `estado/info_sistema.txt` de cada zip), el analizador (`python3 scripts/analizar_eventos.py --version`), el informe, el panel y cada script de mitigación generado.

## [Sin publicar]

### Agregado
- Releases automáticos (`.github/workflows/release.yml`): al subir un cambio de `VERSION` o del `CHANGELOG.md`, GitHub crea el tag y el release con las notas de esa versión, o actualiza las notas si el release ya existe.
- Verificación automática en cada push (`.github/workflows/verificar.yml`):
  - que los recolectores estén sincronizados con `scripts/_partes`;
  - que los `.ps1` estén en ASCII y tengan sintaxis válida (con el parser real de PowerShell);
  - que el JavaScript del panel sea válido;
  - que el analizador funcione con un zip de prueba;
  - que el script de mitigación de ejemplo, con las 15 acciones, sea PowerShell válido.

## [1.2.0] - 2026-12-03 — Panel de mitigación

### Agregado
- **Panel de mitigación** (`panel_<SERVIDOR>.html`): el analizador lo genera junto al informe. Se abre sin conexión en cualquier navegador y muestra cada hallazgo con:
  - su evidencia;
  - correcciones automáticas con casillas para elegir;
  - pasos manuales;
  - el paso de los scripts de hardening que corresponde.
- **Script de mitigación a medida** (`mitigacion_<SERVIDOR>.ps1`), generado desde el panel con lo que se haya marcado:
  - Compatible con PowerShell 2.0 (Server 2008) en adelante.
  - Simula por defecto. Con `-Aplicar` pide confirmación acción por acción.
  - Guarda el estado previo y genera `rollback.ps1` en `C:\SecHarden\Backup\IR_<fecha>\`.
  - Nunca borra: deshabilita, o mueve a `C:\SecHarden\Cuarentena`.
  - Valida cada parámetro, porque salen de logs que pudo haber escrito un atacante.
  - 15 tipos de acción: bloquear IP, deshabilitar usuario, quitar de grupo, deshabilitar tarea, servicio o regla de firewall, cuarentena de archivos, quitar inicio automático, quitar Debugger de Sticky Keys, reparar archivo de sistema con sfc, restaurar Winlogon, quitar autologon, desactivar WDigest, quitar exclusiones de Defender y reactivar Defender.
- `references/hardening_map.json`: relaciona cada problema de configuración con el paso de los scripts de hardening de cada versión. Es editable.
- Versionado: archivo `VERSION`, este `CHANGELOG.md`, `--version` en el analizador y versión dentro de los recolectores.
- Créditos en el README.

## [1.1.0] - 2026-12-03 — Recolectores por versión de Windows

### Agregado
- Un recolector por versión de Windows (`WS2008`, `WS2012`, `WS2016`, `WS2019`), generados a partir de `scripts/_partes/` con `armar.py`.
- Un lanzador (`scripts/recolectar_eventos.ps1`) que detecta la versión y ejecuta el recolector que corresponde.
- Nuevos datos:
  - descargas BITS;
  - cambios de reglas de firewall;
  - persistencia WMI;
  - AppLocker;
  - antivirus clásico de Microsoft (SCEP);
  - caché DNS;
  - permisos de carpetas compartidas;
  - estado, exclusiones, amenazas y reglas ASR de Defender;
  - OpenSSH, PowerShell 7, auditoría SMB1 y LAPS.
- `configuracion_seguridad.csv`: RDP sin NLA, WDigest, LSA, UAC, Winlogon, autologon, puertas traseras de Sticky Keys y SMB1.
- Reglas del analizador para todo lo anterior.
- README con la explicación de la herramienta.

## [1.0.0] - 2026-12-03 — Primera versión

### Agregado
- Recolector compatible con PowerShell 2.0 (Windows Server 2008 en adelante).
- Analizador `analizar_eventos.py` con reglas ALTA / MEDIA / INFO e informe en Markdown.
- `references/eventos_clave.md`: qué significa cada evento y qué combinaciones indican una intrusión.
- `SKILL.md`: flujo de trabajo para que una IA use la herramienta.
