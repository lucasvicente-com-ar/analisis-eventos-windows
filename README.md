# Análisis de eventos de Windows

Herramienta para revisar la seguridad de servidores Windows a partir de sus registros de eventos (el **Visor de eventos**) y de su configuración.

Tiene dos partes:

1. **Un recolector** (`recolectar_eventos.ps1`) que se ejecuta en el servidor. Junta en un `.zip` los eventos importantes y una foto del estado del servidor. **Solo lee: no modifica nada.**
2. **Un analizador** (`analizar_eventos.py`) que procesa ese `.zip` en otra máquina y genera un informe con los hallazgos ordenados por gravedad (**ALTA**, **MEDIA** e **INFO**).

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

### 3. O con una IA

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

El `.zip` y el informe contienen **datos sensibles** del servidor: nombres de usuario, IPs internas, software instalado y configuración. **No incluyen contraseñas.**

- No los subas a repositorios ni los compartas públicamente. El `.gitignore` de este repo ya bloquea `eventos_*.zip` y `*_informe.md`.
- Pasalos solo por canales de confianza.

---

## Limitaciones

- Las reglas del analizador son **heurísticas**. Un hallazgo ALTA significa "revisar ya", no "servidor comprometido". Hay que confirmarlo mirando los datos.
- Si la auditoría está apagada o los registros se sobrescribieron, faltan eventos. El informe avisa cuando detecta poca cobertura.
- Que el informe no muestre nada grave **no garantiza** que el servidor esté limpio: solo indica que en los registros disponibles no se vieron señales.

---

## Estructura

```
analisis-eventos-windows/
├── README.md                  ← este archivo
├── SKILL.md                   ← instrucciones para la IA
├── references/
│   └── eventos_clave.md       ← qué significa cada evento y qué combinaciones indican intrusión
└── scripts/
    ├── recolectar_eventos.ps1 ← lanzador: detecta la versión y ejecuta el correcto
    ├── analizar_eventos.py    ← analizador del zip
    ├── WS2008/  WS2012/  WS2016/  WS2019/
    │   ├── recolectar_eventos.ps1
    │   └── README.md
    └── _partes/               ← piezas con las que se arman los cuatro recolectores
        └── armar.py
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
