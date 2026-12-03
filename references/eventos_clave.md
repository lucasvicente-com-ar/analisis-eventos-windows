# Referencia de eventos de Windows para análisis de seguridad

Qué significa cada evento que trae el recolector, en qué archivo aparece y cuándo preocuparse.
Los campos entre `comillas` son las claves de la columna **Datos** del CSV (no dependen del idioma).

## Inicios de sesión (`seg_logons_remotos.csv`, `seg_logons_fallidos.csv`)

| ID | Qué es | Campos útiles | Cuándo preocuparse |
|---|---|---|---|
| 4624 | Inicio de sesión correcto | `TargetUserName`, `IpAddress`, `LogonType`, `WorkstationName`, `ProcessName` | Tipo 10 (RDP) o 3 desde IP pública; usuario que no debería entrar a ese servidor; horario raro; mismo usuario desde muchas IPs |
| 4625 | Inicio de sesión fallido | `TargetUserName`, `IpAddress`, `Status`, `SubStatus`, `LogonType` | Muchas IPs públicas; una IP contra muchos usuarios (spraying); fallos seguidos de un 4624 desde la misma IP |
| 4771 | Fallo de preautenticación Kerberos (solo DC) | `TargetUserName`, `IpAddress`, `Status` | Igual que 4625 pero en controladores de dominio |
| 4648 | Inicio con credenciales explícitas (runas) | `TargetUserName`, `TargetServerName`, `ProcessName` | Desde procesos raros hacia otros servidores: movimiento lateral |

**LogonType:** 2 interactivo (consola) · 3 red (SMB, carpetas, WinRM) · 4 batch (tareas) · 5 servicio · 7 desbloqueo · 8 red en texto plano (IIS básica, FTP) · 10 RDP · 11 credenciales en caché.

**SubStatus de 4625:** `0xC0000064` usuario no existe (escaneo de nombres) · `0xC000006A` contraseña incorrecta (fuerza bruta a usuario real) · `0xC0000234` cuenta bloqueada · `0xC0000072` cuenta deshabilitada · `0xC000006F` fuera de horario permitido · `0xC0000071` contraseña expirada · `0xC0000193` cuenta expirada.

## Cuentas y grupos (`seg_cuentas_y_grupos.csv`)

| ID | Qué es | Preocupa si |
|---|---|---|
| 4720 | Cuenta creada | Nadie la pidió; nombre que imita a otro (admin1, soporte, svc_backup) |
| 4722 / 4725 | Cuenta habilitada / deshabilitada | Se habilita Invitado o una cuenta vieja |
| 4723 / 4724 | Cambio / reseteo de contraseña | Reseteo de cuentas admin hecho por otro usuario |
| 4726 | Cuenta eliminada | Borrado de cuentas tras usarlas (limpieza) |
| 4728 / 4732 / 4756 | Agregado a grupo global / local / universal | Grupo privilegiado: Administradores, Domain Admins, Remote Desktop Users, Backup Operators |
| 4738 | Cuenta modificada | Cambios como "contraseña nunca expira" o delegación |
| 4740 | Cuenta bloqueada | Muchos bloqueos = fuerza bruta o credencial vieja en un servicio |
| 4767 | Cuenta desbloqueada | — |
| 4781 | Cuenta renombrada | Renombrar para ocultar |
| 4794 | Intento de cambiar contraseña DSRM | Siempre revisar (persistencia en DC) |

## Cambios críticos (`seg_cambios_criticos.csv`)

| ID | Qué es | Preocupa si |
|---|---|---|
| 1102 | **Se borró el registro de Seguridad** | Casi siempre: es una técnica antiforense clásica |
| 4616 | Cambio de hora del sistema | Hecho por un usuario o proceso que no sea el servicio de hora |
| 4697 | Servicio instalado (vista de Seguridad) | Ver reglas de servicios abajo |
| 4698 / 4702 | Tarea programada creada / modificada | `TaskContent` con PowerShell, cmd, rutas temporales, base64 |
| 4699 / 4700 / 4701 | Tarea eliminada / habilitada / deshabilitada | Eliminar tareas tras usarlas |
| 4719 | Cambio en política de auditoría | Desactivan auditoría para no dejar rastro |
| 4739 | Cambio en política de dominio | Política de contraseñas o bloqueo debilitada |
| 4706 / 4707 / 4713 | Confianzas de dominio / Kerberos | En entornos chicos casi nunca cambian |
| 4964 | Grupos especiales asignados al iniciar sesión | Solo si está configurado |
| 5136 / 5141 | Objeto de AD modificado / eliminado (solo DC con auditoría DS) | Cambios en GPO, AdminSDHolder, delegaciones |

## Procesos (`seg_creacion_procesos.csv`, `sysmon.csv`)

- **4688** solo existe si la auditoría "Creación del proceso" está activa. `CommandLine` solo aparece si además está activada la directiva "Incluir línea de comandos en eventos de creación de procesos".
- **Sysmon 1** (proceso), **3** (conexión de red), **8** (CreateRemoteThread), **10** (acceso a otro proceso, ej. LSASS), **11** (archivo creado), **12/13** (registro), **22** (DNS), **25** (process tampering).

Patrones de alerta: `powershell -enc`, `IEX`, `DownloadString`, `certutil -urlcache`, `bitsadmin /transfer`, `mshta http`, `regsvr32 /i:http`, `rundll32 ...javascript`, `vssadmin delete shadows`, `wbadmin delete`, `bcdedit /set ... recoveryenabled no`, `wevtutil cl`, `net user X /add`, `net localgroup administrators X /add`, `procdump -ma lsass`, `comsvcs.dll MiniDump`, `nltest /domain_trusts`, `AdFind`, herramientas en `C:\Users\Public`, `C:\PerfLogs`, `%TEMP%`, `C:\ProgramData`.

## Sistema (`sis_servicios_reinicios.csv`, `sis_errores_advertencias.csv`)

| ID | Qué es | Preocupa si |
|---|---|---|
| 7045 | Servicio instalado | Ruta en Temp/AppData/Public/ProgramData; `cmd /c` o `powershell` en ImagePath; nombre aleatorio; PSEXESVC (PsExec) |
| 7040 | Cambió el tipo de inicio de un servicio | Defender, Windows Update, EventLog, firewall, VSS o backup pasados a deshabilitado |
| 104 | **Se borró un registro (System u otros)** | Igual que 1102 |
| 41 / 6008 | Apagado inesperado | Si coincide con actividad sospechosa o se repite |
| 1074 | Reinicio iniciado por usuario/proceso | Reinicios fuera de ventana de mantenimiento |
| 6005 / 6006 | Inicio / parada del servicio de eventos (= arranque / apagado) | Sirven para la línea de tiempo |

Ruido habitual que **no** indica ataque: DCOM 10010/10016, Time-Service 129/134, DNS-Client 1014, WLAN, Kernel-Processor-Power 37, errores de actualización de apps de la Store.

## Escritorio remoto

| Archivo | ID | Qué es |
|---|---|---|
| `rdp_autenticaciones.csv` | 1149 | Autenticación de red RDP correcta (antes de crear la sesión). Trae usuario y IP |
| `rdp_sesiones.csv` | 21 / 22 / 25 | Inicio de sesión / shell / reconexión. Campo `Address` con la IP |
| `rdp_sesiones.csv` | 23 / 24 | Cierre / desconexión |
| `rdp_sesiones.csv` | 39 / 40 | Sesión desconectada por otra / motivo |
| `rdp_conexiones_entrantes.csv` | 131 | Conexión TCP entrante al puerto RDP (`ClientIP`). Muchas IPs públicas = RDP expuesto y escaneado |

## Defender (`defender.csv`)

| ID | Qué es |
|---|---|
| 1006 / 1116 | Malware detectado |
| 1007 / 1117 | Acción tomada (cuarentena/eliminado) |
| 1008 / 1118 / 1119 | **Falló la acción**: la amenaza puede seguir activa |
| 1015 | Comportamiento sospechoso detectado |
| 5001 | **Protección en tiempo real desactivada** |
| 5004 | Configuración de tiempo real cambiada |
| 5007 | Configuración cambiada: buscar `Exclusions` en el mensaje |
| 5010 / 5012 | Antispyware / antivirus deshabilitado |
| 5013 | Tamper protection bloqueó un cambio (alguien intentó apagar Defender) |
| 1123 | Acceso controlado a carpetas bloqueó una app (suele ser falso positivo con apps legítimas) |

## PowerShell (`powershell_operational.csv`, `powershell_clasico.csv`)

- **4104** (Operational) nivel Advertencia: PowerShell marcó el bloque de script como sospechoso automáticamente. Ignorar bloques que solo contienen `__cmdletization` (módulos de Windows).
- **400 / 600 / 800** (Windows PowerShell clásico): inicio de motor, proveedor y ejecución de pipeline. En el 400 buscar `HostApplication=` con `-enc`, `-nop -w hidden`, rutas temporales. Un `EngineVersion=2.0` en un sistema moderno puede ser intento de evadir el registro (downgrade).

## WinRM / SSH / SMB

- `winrm.csv` 6 / 91 / 169: sesiones remotas de PowerShell (WinRM). Quién y desde dónde administra.
- `openssh.csv`: líneas `Accepted password/publickey for X from IP` y `Failed password` / `Invalid user`.
- `smb_seguridad.csv` 551 y similares: fallos de autenticación SMB.

## Carpeta `estado/`

| Archivo | Para qué sirve |
|---|---|
| `info_sistema.txt` | Versión de SO, dominio, rol (DomainRole 4/5 = DC), último arranque |
| `parches.csv` | Fecha del último parche. Más de 90 días = desactualizado |
| `usuarios_locales.csv` | Invitado habilitado, cuentas sin contraseña requerida |
| `admins_locales.txt`, `domain_admins*.txt` | Quién es administrador. Pedir al usuario que valide cada nombre |
| `servicios.csv` | Rutas (`PathName`) y cuentas (`StartName`) de todos los servicios |
| `tareas_programadas_lista.txt` | Salida de `schtasks /v`: "Task To Run" / "Tarea que se ejecutará" |
| `procesos.csv` | Procesos vivos con ruta y línea de comandos |
| `netstat.txt` + `tasklist.txt` | Puertos y conexiones; cruzar PID con tasklist para saber el programa |
| `inicio_automatico.csv` | Claves Run/RunOnce y carpeta Inicio |
| `software.csv` | Software instalado: acceso remoto (AnyDesk, TeamViewer, ScreenConnect…) o herramientas de ataque |
| `recursos_compartidos.csv` | Carpetas compartidas no estándar |
| `firewall.txt` | Estado de los perfiles del firewall |
| `defender_estado.csv`, `defender_exclusiones.csv` | Si Defender está activo y qué excluye |
| `politica_auditoria.txt` | Qué se audita. Si "Inicio de sesión" o "Creación del proceso" están en "Sin auditoría", hay puntos ciegos |
| `tamano_logs.csv` | Si Security es chico (<128 MB) los eventos viejos se pierden rápido |

## Combinaciones que indican intrusión probable

1. Muchos 4625 desde una IP pública → 4624 tipo 10 desde esa IP → 4720/4732 (usuario nuevo en Administradores).
2. 4624 tipo 3 desde un servidor interno → 7045 servicio PSEXESVC o con nombre aleatorio → 4688 con `cmd.exe /c`.
3. 5001/5007 (Defender apagado o exclusiones) → poco después, ejecuciones desde `C:\Users\Public` o `ProgramData`.
4. `vssadmin delete shadows` / `wbadmin delete` / `bcdedit` → preparación de ransomware.
5. 1102 o 104 (logs borrados) cerca de cualquiera de lo anterior.
6. Software de acceso remoto instalado recientemente (7045 o `software.csv` con InstallDate reciente) que nadie reconoce.

## Eventos extra (según versión)

| Archivo | Versión | IDs | Qué es / cuándo preocuparse |
|---|---|---|---|
| `bits_descargas.csv` | todas | 59, 60 | Descargas BITS (inicio/fin). Dominios desconocidos = posible descarga de herramientas |
| `firewall_cambios.csv` | todas | 2003 perfil cambiado · 2004/2097 regla agregada · 2005/2099 modificada · 2006/2052 eliminada · 2033 todas eliminadas | Reglas creadas por programas en rutas raras; perfil desactivado |
| `antimalware_legacy.csv` | todas | igual que Defender | Microsoft Security Essentials / System Center Endpoint Protection (log System) |
| `wmi_persistencia.csv` | 2012+ | 5861 | Suscripción WMI permanente. `CommandLineEventConsumer` / `ActiveScriptEventConsumer` = persistencia sin archivos |
| `applocker.csv` | 2012+ | 8003/8006 auditoría · 8004/8007 bloqueado | Ejecuciones fuera de la lista permitida |
| `powershell7.csv` | 2019+ | 4104 nivel advertencia | Igual que PowerShell 5 pero de PowerShell 7 |
| `smb1_auditoria.csv` | 2019+ | 3000 | Clientes que siguen usando SMB1 |
| `laps.csv` | 2019+ | errores | Windows LAPS no está rotando la contraseña de administrador local |
| `defender.csv` | 2016+ | 1121/1122 ASR bloqueo/auditoría · 1125/1126 protección de red | Defender frenó una técnica típica de malware |

## Estado extra

| Archivo | Versión | Qué mirar |
|---|---|---|
| `configuracion_seguridad.csv` | todas | Clave/Valor del registro: RDP sin NLA (`RDP_NLA_UserAuthentication` ≠ 1), `WDigest_UseLogonCredential`=1, `LSA_RunAsPPL`, `LmCompatibilityLevel` < 3, `UAC_LocalAccountTokenFilterPolicy`=1, `Winlogon_Shell`/`Userinit` modificados, autologon con contraseña, `IFEO_Debugger_*` (Sticky Keys), tamaños de sethc/utilman iguales a cmd.exe, SMB1 |
| `usuarios_escritorio_remoto.txt` | todas | Quién puede entrar por RDP |
| `tareas.csv` | 2012+ | Acciones reales de cada tarea (fuera de `\Microsoft\`) |
| `puertos_escucha.csv`, `conexiones_establecidas.csv` | 2012+ | Igual que netstat pero con nombre y ruta del programa |
| `dns_cache.csv` | 2012+ | Dominios resueltos: túneles (ngrok, trycloudflare), DNS dinámicos, sitios de subida de archivos, webhooks |
| `firewall_perfiles.csv`, `firewall_reglas_entrada_abiertas.csv` | 2012+ | Perfiles apagados; RDP/SMB/WinRM/SQL permitidos desde cualquier IP |
| `smb_config.csv` | 2012+ | `EnableSMB1Protocol`, firma SMB, cifrado |
| `recursos_compartidos_permisos.csv` | 2012+ | Todos / Usuarios autenticados con control total o cambio |
| `admins_locales_detalle.csv` | 2016+ | Administradores con origen (local, AD, Azure AD) |
| `defender_estado.csv`, `defender_exclusiones.csv`, `defender_amenazas.csv` | 2016+ | Defender apagado, sin tamper protection, firmas viejas, exclusiones, historial de detecciones (incluso anteriores al período) |
| `defender_asr.csv`, `defender_preferencias.csv` | 2019+ | Reglas ASR (1 = bloquear, 2 = auditar) y protecciones desactivadas por configuración |
| `openssh_estado.csv`, `sshd_config.txt` | 2019+ | Si OpenSSH Server está instalado y cómo está configurado |
