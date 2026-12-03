# Análisis de eventos de Windows

![versión](https://img.shields.io/badge/versión-1.2.0-blue) ![Windows Server](https://img.shields.io/badge/Windows%20Server-2008%20→%202025-0078d4) ![PowerShell](https://img.shields.io/badge/PowerShell-2.0%2B-5391fe) ![Python](https://img.shields.io/badge/Python-3.8%2B-3776ab) [![Verificar](https://github.com/lucasvicente-com-ar/analisis-eventos-windows/actions/workflows/verificar.yml/badge.svg)](https://github.com/lucasvicente-com-ar/analisis-eventos-windows/actions/workflows/verificar.yml)

Herramienta para revisar la seguridad de servidores Windows a partir de sus registros de eventos (el **Visor de eventos**) y de su configuración, y para **corregir** lo que se encuentre.

Tiene tres partes:

1. **Un recolector** (`recolectar_eventos.ps1`) que se ejecuta en el servidor. Junta en un `.zip` los eventos importantes y una foto del estado del servidor. **Solo lee: no modifica nada.**
2. **Un analizador** (`analizar_eventos.py`) que procesa ese `.zip` en otra máquina y genera un informe con los hallazgos ordenados por gravedad (**ALTA**, **MEDIA** e **INFO**), más un **panel de mitigación**.
3. **El panel de mitigación** (`panel_<SERVIDOR>.html`): se abre en el navegador, muestra cada hallazgo con su evidencia y permite **marcar qué corregir**. Genera un script a medida que simula por defecto, pide confirmación acción por acción y deja un script para deshacer los cambios (rollback).

Además es una **skill para IA** (`SKILL.md`). Si se carga en Claude u otro asistente compatible, la IA sabe qué script entregar, cómo ejecutar el analizador, cómo verificar cada hallazgo contra los datos crudos y cómo explicar el resultado.

---

## ¿Qué detecta?

**Intrusiones y ataques**
- Fuerza bruta: muchos inicios de sesión fallidos desde una IP, sobre todo de Internet, y **entradas exitosas después de esos fallos**.
- Accesos por Escritorio remoto (RDP) desde Internet o fuera de horario.
- Usuarios creados o agregados a **Administradores**, Domain Admins o Usuarios de escritorio remoto.
- Servicios nuevos sospechosos, como **PsExec** o programas en carpetas temporales.
- Tareas programadas y suscripciones WMI que ejecutan PowerShell oculto o codificado.
- Comandos típicos de ataque y de ransomware: descargas desde Internet, Mimikatz, **borrado de copias de seguridad** (`vssadmin delete shadows`), desactivación de defensas.
- Puerta trasera de **Sticky Keys / Utilman** (abre una consola sin contraseña en la pantalla de inicio de sesión).
- Malware detectado por Defender o por el antivirus clásico de Microsoft.

**Intentos de ocultarse**
- Registros de eventos **borrados**.
- Defender desactivado o con **exclusiones** agregadas.
- Política de auditoría modificada.
- Cambios manuales de la hora del sistema.

**Configuración riesgosa**
- RDP sin autenticación a nivel de red (NLA).
- Contraseñas guardadas en texto claro en memoria (WDigest) o en el registro (inicio de sesión automático).
- SMB1 habilitado, firewall apagado, puertos sensibles abiertos a cualquier IP.
- Carpetas compartidas con escritura para todos.
- Software de acceso remoto instalado (AnyDesk, TeamViewer, ScreenConnect…).
- Sistema operativo sin soporte, parches viejos, auditoría apagada o registros demasiado chicos.

---

## Versiones de Windows compatibles

Hay un recolector por versión. Cada uno aprovecha lo que esa versión trae, y todos generan el mismo formato de `.zip`.

| Carpeta | Windows | PowerShell |
|---|---|---|
| `scripts/WS2008/` | Server 2008 / 2008 R2, Windows 7 | 2.0 |
| `scripts/WS2012/` | Server 2012 / 2012 R2, Windows 8 / 8.1 | 3.0 / 4.0 |
| `scripts/WS2016/` | Server 2016, Windows 10 hasta 1803 | 5.1 |
| `scripts/WS2019/` | Server 2019 / 2022 / 2025, Windows 10 1809+ / Windows 11 | 5.1 |

Cada carpeta tiene su propio `README.md` con lo que agrega esa versión.

> **Windows Server 2003 no es compatible**: no tiene las herramientas para leer los registros de esta forma.
> En Windows Server 2008 SP2 (no R2) hay que instalar antes WMF 2.0 (KB968930).

---

## Uso rápido

### 1. En el servidor: recolectar

Copiar al servidor la carpeta `scripts` completa, o solo el script de la versión que corresponda. Abrir **PowerShell o CMD como Administrador** en esa carpeta y ejecutar:

```powershell
powershell -ExecutionPolicy Bypass -File .\recolectar_eventos.ps1
```

- El `recolectar_eventos.ps1` suelto en `scripts/` es un **lanzador**: detecta la versión de Windows y ejecuta el de la carpeta correcta.
- Por defecto revisa los **últimos 14 días**. Para otro período: `-Dias 30`.
- Al terminar deja `eventos_<SERVIDOR>_<fecha>.zip` en el Escritorio. Si no puede comprimir, avisa y hay que comprimir la carpeta a mano.
- En servidores con mucho tráfico puede tardar varios minutos.

¿No sabés qué versión es? Ejecutá `winver` en el servidor, o usá el lanzador.

### 2. En tu equipo: analizar

Con Python 3.8 o superior (no necesita instalar nada más):

```bash
python3 scripts/analizar_eventos.py eventos_SERVIDOR_20261203_1500.zip
```

Imprime el informe y lo guarda como `eventos_SERVIDOR_20261203_1500_informe.md` al lado del zip. Para elegir otro destino: `--out informe.md`.

### 3. Corregir con el panel

El analizador también genera `panel_<SERVIDOR>.html`. Abrilo con doble clic: funciona sin Internet y no envía datos a ningún lado.

1. Revisá cada hallazgo y su evidencia. Usá los filtros (Alta, Media, Con correcciones) o el buscador.
2. Marcá las **correcciones automáticas** que quieras aplicar. Cada una indica si es reversible y qué riesgo tiene. Si la misma corrección aparece en dos hallazgos, el panel la marca en los dos y la incluye una sola vez.
3. Tocá **Descargar script**. Se baja `mitigacion_<SERVIDOR>.ps1` solo con lo que marcaste.
4. En el servidor, como Administrador:
   ```powershell
   # Simula: muestra el estado actual y qué haría. No cambia nada.
   powershell -ExecutionPolicy Bypass -File .\mitigacion_SRV01.ps1

   # Aplica: pide confirmación (s/n) en cada acción.
   powershell -ExecutionPolicy Bypass -File .\mitigacion_SRV01.ps1 -Aplicar
   ```

Qué garantiza el script de mitigación:

- **No borra nada**: deshabilita cuentas, tareas, servicios y reglas, y mueve archivos a `C:\SecHarden\Cuarentena`.
- **Respalda y permite deshacer**: guarda el estado previo y arma `C:\SecHarden\Backup\IR_<fecha>\rollback.ps1`, que revierte los cambios en orden inverso.
- **Valida los datos**: los nombres de usuarios, tareas o servicios salen de los logs y pudo escribirlos un atacante, así que se validan antes de usarlos.
- **Se protege de errores**: si se ejecuta en otro servidor distinto del analizado, pide confirmación explícita. Antes de aplicar, pide confirmar que se tomó un snapshot o respaldo.
- **Deja registro** en `C:\SecHarden\Logs\IR_<fecha>.log`.

Lo que no conviene automatizar aparece como **paso manual**, por ejemplo cambiar contraseñas, quitar suscripciones WMI o desinstalar software. Lo de configuración general (SMB1, NLA, NTLM, auditoría, firewall) remite al paso correspondiente de tus **scripts de hardening**, según [`references/hardening_map.json`](references/hardening_map.json). Ese archivo se puede editar para apuntar a otros scripts.

### 4. O con una IA

Cargá la carpeta como skill y pasale el `.zip` a la IA. Ella ejecuta el analizador, revisa los datos crudos para confirmar o descartar cada hallazgo, te pregunta lo que solo vos sabés (si reconocés un usuario, una IP o un programa) y te devuelve un informe en lenguaje claro.

---

## ¿Qué junta el recolector?

**Eventos** (archivos `.csv` en la raíz del zip):

| Archivo | Contenido |
|---|---|
| `seg_logons_remotos.csv` | Inicios de sesión por red y RDP, con IP de origen |
| `seg_logons_fallidos.csv` | Inicios de sesión fallidos |
| `seg_cuentas_y_grupos.csv` | Cuentas creadas, borradas, bloqueadas, cambios de grupos |
| `seg_cambios_criticos.csv` | Logs borrados, servicios y tareas nuevas, cambios de auditoría |
| `seg_creacion_procesos.csv` | Programas ejecutados (si la auditoría está activa) |
| `sis_*.csv` | Errores, servicios instalados, reinicios y apagados inesperados |
| `rdp_*.csv` | Conexiones y sesiones de Escritorio remoto |
| `defender.csv`, `antimalware_legacy.csv` | Detecciones y cambios del antivirus |
| `powershell_*.csv` | Scripts de PowerShell marcados como sospechosos |
| `bits_descargas.csv`, `firewall_cambios.csv`, `wmi_persistencia.csv`, `applocker.csv`… | Según la versión |

**Estado actual** (carpeta `estado/`): versión de Windows y parches, usuarios y administradores, servicios, tareas programadas, procesos en ejecución, puertos y conexiones, programas de inicio automático, software instalado, carpetas compartidas, firewall, Defender, política de auditoría y configuración de seguridad del registro.

El detalle de cada evento y qué significa está en [`references/eventos_clave.md`](references/eventos_clave.md).

---

## Privacidad

El `.zip`, el informe y el panel contienen **datos sensibles** del servidor: nombres de usuario, IPs internas, software instalado y configuración. **No incluyen contraseñas.**

- No los subas a repositorios ni los compartas públicamente. El `.gitignore` de este repo ya bloquea `eventos_*.zip`, `*_informe.md`, `panel_*.html` y `mitigacion_*.ps1`.
- Pasalos solo por canales de confianza.

---

## Limitaciones

- Las reglas del analizador son **heurísticas**. Un hallazgo ALTA significa "revisar ya", no "servidor comprometido". Hay que confirmarlo mirando los datos.
- Las correcciones del panel actúan sobre **lo que se vio en los registros**. Si un atacante entró, puede haber dejado cosas que no aparecen. Ante una intrusión confirmada, lo más seguro sigue siendo reconstruir el servidor desde una imagen limpia.
- Los scripts se revisaron y se probaron con datos simulados, **pero todavía no en servidores reales de cada versión**. Usá siempre primero el modo simulación.
- Si la auditoría está apagada o los registros se sobrescribieron, faltan eventos. El informe avisa cuando detecta poca cobertura.
- Que el informe no muestre nada grave **no garantiza** que el servidor esté limpio: solo indica que en los registros disponibles no se vieron señales.

---

## Estructura

```
analisis-eventos-windows/
├── README.md                  ← este archivo
├── CHANGELOG.md               ← historial de versiones
├── .github/                   ← releases automáticos y verificación (GitHub Actions)
├── VERSION                    ← versión vigente (fuente única)
├── SKILL.md                   ← instrucciones para la IA
├── references/
│   ├── eventos_clave.md       ← qué significa cada evento y qué combinaciones indican intrusión
│   └── hardening_map.json     ← qué paso de hardening corrige cada problema de configuración
└── scripts/
    ├── recolectar_eventos.ps1 ← lanzador: detecta la versión y ejecuta el correcto
    ├── analizar_eventos.py    ← analizador del zip: informe + panel
    ├── WS2008/  WS2012/  WS2016/  WS2019/
    │   ├── recolectar_eventos.ps1
    │   └── README.md
    └── _partes/
        ├── armar.py                ← arma los cuatro recolectores
        ├── 00_header.ps1 … 90_zip.ps1  ← piezas de los recolectores
        ├── mitigacion_base.ps1     ← acciones de mitigación (PowerShell 2.0+)
        └── panel_plantilla.html    ← panel de mitigación
```

## Modificar los recolectores

Los cuatro `WS20xx/recolectar_eventos.ps1` **se generan automáticamente**: no editarlos a mano.

1. Editar la pieza que corresponda en `scripts/_partes/`. Las piezas `20_eventos` y `30_estado` son comunes a todas las versiones; las que terminan en `_2012`, `_2016` o `_2019` aplican desde esa versión en adelante.
2. Regenerar los cuatro scripts:
   ```bash
   python3 scripts/_partes/armar.py
   ```
3. Si se agrega un archivo nuevo al zip, sumar su regla en `analizar_eventos.py` y documentarlo en `references/eventos_clave.md`.

Mantener los `.ps1` en ASCII (sin tildes ni eñes) para que PowerShell 2.0 los lea bien, y no cambiar los nombres de los CSV existentes, porque el analizador depende de ellos.

## Versionado

El proyecto sigue [versionado semántico](https://semver.org/lang/es/). La versión vigente está en [`VERSION`](VERSION) y el historial en [`CHANGELOG.md`](CHANGELOG.md). Cada versión publicada tiene su *tag* en git (`v1.0.0`, `v1.1.0`, …).

La versión queda registrada en todo lo que genera la herramienta: en el zip (`estado/info_sistema.txt`), en el informe, en el panel y en cada script de mitigación. Así siempre se sabe con qué versión se hizo cada análisis.

Para publicar una versión nueva:

1. Actualizar `VERSION` y agregar la sección en `CHANGELOG.md` con el formato `## [X.Y.Z] - fecha — Subtítulo`.
2. Regenerar los recolectores: `python3 scripts/_partes/armar.py`.
3. Hacer commit y push a `main`. GitHub Actions crea solo el tag `vX.Y.Z` y el release, con las notas tomadas del CHANGELOG. Si el release ya existía, actualiza sus notas.

En cada push, GitHub Actions también **verifica** el proyecto:
- que los recolectores coincidan con sus piezas;
- que todos los `.ps1` sean PowerShell válido, revisados con el parser real de PowerShell;
- que el panel no tenga errores de JavaScript;
- que el analizador funcione con un zip de prueba.

El resultado se ve en la pestaña **Actions** del repo.

## Créditos

- **Lucas Vicente** ([@lucasvicente-com-ar](https://github.com/lucasvicente-com-ar)): idea, dirección del proyecto y criterio sobre qué necesita un administrador de servidores reales.
- **Claude** (Anthropic): co-desarrollo de los scripts, el analizador, el panel y la documentación.
- **El cerebro colectivo**: nada de esto sale de la nada. Las reglas se apoyan en lo que la comunidad de seguridad documentó y compartió durante años: la documentación de eventos de Microsoft, [MITRE ATT&CK](https://attack.mitre.org/), las reglas [Sigma](https://github.com/SigmaHQ/sigma), las guías de detección de SANS y JPCERT, y cada analista que publicó lo que encontró en un incidente para que otros lo detecten antes.

¿Encontraste un falso positivo, una técnica que no se detecta o un error en algún script? Abrí un *issue*: así crece el cerebro colectivo.
