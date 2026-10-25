# Estado del desarrollo

Última actualización: 2026-10-17 (tarde)

## Cambio de hardware justificado (lector NFC)

Se sustituye el módulo PN532 genérico (placa sin USB propio, requiere soldar
pines y cablear a un microcontrolador o adaptador USB-TTL) por un lector
**ACS ACR122U**. Motivo: el PN532 "desnudo" introducía una dependencia de
hardware (soldadura, cableado) ajena al objetivo de la asignatura —
desarrollar software, no electrónica. El ACR122U:

- Usa internamente la misma familia de chip NXP PN532/PN533, por lo que no
  cambia la capa criptográfica ni de protocolo del proyecto.
- Es compatible con `nfcpy`/`libnfc` y con las herramientas de referencia
  del ecosistema (`mfoc`, `mfcuk`, `nfc-mfclassic`), incluida la escritura
  de bloque 0 en magic cards necesaria para el clonado.
- Se conecta por USB directo (CCID, plug-and-play), sin soldadura ni
  adaptadores adicionales.

Impacto en la arquitectura: ninguno a nivel de `attacks/` — es exactamente
el caso de uso para el que existe `devices/base.py`. Cambia la
implementación concreta de `devices/` (transporte USB en vez de serie) y
puede que `requirements.txt` (añadir `pyusb`/`pyscard` según el backend
elegido de `nfcpy`).

Ver [`plan.md`](plan.md) para el calendario completo de los 9 días hasta
esta entrega y el alcance objetivo (70-80% del planteamiento final).

### Transporte único: todo el acceso al ACR122U va por PC/SC

Inicialmente `poll()` usaba `nfcpy` por USB directo (driver libusb-win32
de Zadig) y `authenticate()` PC/SC (driver CCID). Windows solo permite
un driver por dispositivo, así que no podían usarse en la misma
ejecución, lo que bloqueaba el comando `attack` y la demo completa.

Se ha unificado todo en PC/SC (`pyscard`, driver CCID normal): `poll()`
obtiene el UID con `FF CA 00 00 00` y deduce el tipo de tarjeta del ATR
que sintetiza el lector (`detect_card_type_from_atr`). Se elimina la
dependencia de `nfcpy`/`pyusb` y el paso de Zadig. Contrapartida: por
PC/SC no se exponen ATQA ni SAK (quedan a `None`; se muestra el ATR).

El ACR122U hace él mismo la autenticación Crypto1 con los pseudo-APDU de
ACS (Load Key / General Authenticate / Read-Update Binary), así que el
diccionario de claves no requiere implementar Crypto1 en Python.

Estado: validado contra tarjeta real el 2026-10-17. `poll()` por PC/SC
devuelve UID, ATR (`3b8f8001804f0ca000000306030001000000006a`) y tipo
`mifare_classic_1k`; `authenticate()` autentica los 16 sectores; y el
comando `python -m keyforge.cli attack` ejecuta poll + diccionario de
claves en una misma ejecución (16/16 sectores con `FFFFFFFFFFFF`).

### Limitación de hardware detectada: reconexión entre ejecuciones

Al probar `devices/acr122u.py` contra hardware real (Windows), se detectó
que el ACR122U necesita una reconexión física (desenchufar/enchufar el
USB) entre dos **ejecuciones separadas** del script de prueba — dentro de
una misma ejecución (una conexión abierta, múltiples `poll()`) funciona
sin problema. Es una rareza conocida de este lector al acceder por USB
"en crudo" (como hace `nfcpy`) en vez de por el driver CCID oficial: al
cerrar la conexión, el dispositivo queda en un estado que no acepta una
reapertura inmediata.

Impacto en el diseño: **ninguno**, porque KeyForge abre la conexión una
única vez al arrancar y hace polling en bucle dentro de esa misma
conexión — nunca reabre el lector entre lecturas de tarjetas distintas.
El problema solo afecta al flujo de "ejecutar el script de prueba manual
varias veces seguidas", no al uso real de la herramienta.

Convenciones:
- **Estado**: ✅ Completado · 🔶 En curso · ⬜ Pendiente
- **Origen**: Alumno · IA · Software existente (librería de terceros)

## Funcionalidades planteadas en la entrega preliminar

| Funcionalidad | Estado | Origen | Notas |
|---|---|---|---|
| Capa de abstracción de dispositivo (`devices/base.py`) | ✅ | Alumno | Interfaz definida; permite añadir Proxmark3 en modo raw sin tocar `attacks/` |
| Lectura/identificación de tarjeta (ACR122U) | ✅ (poll) · ✅ (auth, caso positivo) | IA (código) · Alumno (hardware) | `poll()` validado contra hardware real con `scripts/test_reader_manual.py`: conexión USB, UID/ATQA/SAK/tipo correctos. `authenticate()`/`read_block()`/`write_block()` implementados vía PC/SC (`pyscard`, ver "Limitación de transporte"). **Validado el 2026-10-17** con `scripts/test_auth_manual.py` contra una tarjeta MIFARE Classic 1K real: 16/16 sectores autenticados con la clave de fábrica. `poll()` por PC/SC y `attack` de extremo a extremo también validados. Pendiente: probar `read_block()`/`write_block()` y el caso negativo (tarjeta con claves no estándar) |
| Ficha informativa y vulnerabilidades por tipo (hito 1) + informe (hito 6, versión sin LLM) | ✅ (software) · 🔶 (validar con hardware) | IA (código) · Alumno (revisión) | `core/cardinfo.py`: catálogo defensivo por tipo (qué es, vulnerabilidades conocidas, qué hacer, referencias). `python -m keyforge.cli read` muestra la ficha de la tarjeta identificada, `read --report` guarda el informe en `reports/<uid>.md` (carpeta fuera de git) y la GUI la muestra en un desplegable con un botón **Generar informe** (`POST /api/report`, equivalente a `read --report`: identifica la tarjeta sobre el lector y guarda el informe en `reports/`). Cubre Classic 1K/4K/Mini, Ultralight/NTAG e ISO 14443-4. El resumen redactado con LLM (hito 6) está implementado de forma opcional (`ai/report.py`, `read --report --ai`, botón de la GUI): solo se activa con `KEYFORGE_LLM_API_KEY` y `KEYFORGE_LLM_MODEL` en el `.env`, envía únicamente datos del catálogo (sin UID/ATR) y, si falla, el informe sale sin él. Pendiente de validar contra la API real. El módulo de IA de estrategia (hito 4) queda para la fase final |
| Reconocimiento de otros tipos de tarjeta | 🔶 | IA (código) · Alumno (a validar con hardware) | `detect_card_type_from_atr` reconoce MIFARE Classic 1K/4K, Mini, Ultralight/NTAG (por el nombre PC/SC del ATR) y, de forma genérica, tarjetas ISO 14443-4 (DESFire, etc.). Solo identifica: el ataque y el clonado siguen limitados a la familia Classic (la CLI `attack` lo avisa y se detiene). Probado con ATR sintéticos en tests; **falta probarlo con tarjetas físicas** de esos tipos (la ISO 14443-4 es la menos segura) |
| Diccionario de claves conocidas | ✅ (lógica + orquestación + hardware, caso positivo) · 🔶 (caso negativo) | Alumno (lógica) · IA (orquestación, APDUs PC/SC, tests) | `attacks/known_keys.py` completa. `attacks/orchestrator.py` conecta diccionario + estrategia + (futuro) nested attack en un único `attack_card()`, usado ya por los comandos `attack` y `fleet-audit` de la CLI. Validado contra hardware real el 2026-10-17 (16/16 sectores con `FFFFFFFFFFFF`). Ojo: esa tarjeta tenía claves de fábrica, así que prueba el flujo pero no cuántas claves del diccionario son útiles; falta una tarjeta con claves distintas para ver el caso de sectores sin clave. Requiere el driver CCID normal; `pyscard` no tiene wheel para Python 3.14 en Windows, se usa un venv con Python 3.12 |
| Nested attack (recuperación de claves) | ⬜ | — | Interfaz definida en `attacks/nested.py` y `crypto/crypto1.py` (LFSR de 48 bits + filtro no lineal), criptoanálisis Crypto1 pendiente de implementar. `attack_card()` ya lo invoca cuando hay una clave semilla disponible, así que en cuanto deje de lanzar `NotImplementedError` se activa solo, sin tocar la orquestación. Sigue siendo el riesgo principal del proyecto (ver `plan.md`) — se aborda con calma, no de madrugada |
| Estrategia adaptativa (capa de IA) | 🔶 | IA (heurística) · Alumno (a definir estrategia real) | Punto de entrada en `core/strategy.py` con tests propios (`tests/test_strategy.py`); heurística inicial sigue recorriendo sectores en orden. Ya está integrada de verdad en `attack_card()` — decide el orden real de ataque, no es un stub decorativo |
| Clonado de tarjeta | ✅ (tarjetas no magic) · 🔶 (UID en magic) | IA (código) · Alumno (hardware) | `keyforge/clone.py` + comando `python -m keyforge.cli clone`: vuelca una tarjeta (claves por diccionario + lectura de bloques, guardada en `dumps/<uid>.json`) y la escribe en otra, verificando cada bloque. No toca el bloque 0 ni los trailers salvo `--block0`/`--trailers`. **Validado con hardware el 2026-10-17**: tras clonar la tarjeta asignada en otra, la copia abre la cerradura, y si se reasigna la original la copia antigua queda denegada («el secreto no coincide»). También integrado en la GUI. La escritura del UID sigue sin probarse (falta una tarjeta magic). Las 4 tarjetas disponibles el 2026-10-17 NO son magic (escritura del bloque 0 rechazada, `scripts/test_magic_manual.py`), así que hoy se copia todo el contenido salvo el UID; clonar también el UID requiere una magic Gen2/CUID (Gen1a necesitaría comandos especiales, sin investigar) |
| Auditoría de flota | ✅ (lógica) · 🔶 (integración real) | Alumno (lógica) · IA (integración CLI) | Lógica y tests completos en `fleet/audit.py`. Comando `fleet-audit` ya auditará varias tarjetas reales en secuencia usando `attack_card()` por tarjeta; falta probarlo con tarjetas físicas (hoy solo verificado con tests unitarios y un dispositivo simulado). **También en la GUI** (panel «Auditoría de flota», `/api/fleet/start`, `/stop` y `/reset`): se pulsa «Empezar auditoría», cada tarjeta que se acerca se audita sola (sin pulsar nada entre una y otra), y al detener se muestra el resumen con las claves repetidas, marcando la clave de fábrica; mientras dura la auditoría no se abre la cerradura. Probado con lector simulado; pendiente de probar con las piezas reales |
| Validación física (relé + cerradura) | ✅ (circuito) · 🔶 (resto) | IA (código) · Alumno (hardware) | Circuito completo (Arduino + relé 5V + transformador + cerradura) montado y validado con `scripts/test_lock_manual.py`: ping y pulso de apertura confirmados contra hardware real. Falta la integración con el flujo de ataque real (abrir solo tras autenticación por sectores) |
| Interfaz gráfica (pantalla de escaneo, resultado, clonado) | 🔶 | IA | GUI web local (Flask, `python -m keyforge.cli gui`): detección en vivo (UID/tipo/ATR), **asignación de una única tarjeta a la cerradura** (`keyforge/access.py`: escribe un secreto aleatorio en el bloque 4 y guarda UID + hash; la comprobación del UID es opcional, para poder demostrar el clonado con tarjetas no magic) y **apertura automática solo si la tarjeta presente tiene el UID asignado y autentica el sector devolviendo el secreto**. No se puede asignar una segunda tarjeta sin quitar la primera. Botón de apertura manual de prueba (sin tarjeta). Verificado con tests y un lector simulado; **pendiente de probar con hardware**. También permite **reiniciar una tarjeta de pruebas** (`randomize`, `/api/randomize`): datos aleatorios y, en tarjetas magic, UID nuevo; no toca claves ni bits de acceso. Incluye un botón **Revocar copias** (`/api/revoke`): renueva el secreto de la tarjeta presente y las copias hechas antes dejan de abrir; no protege de copias posteriores. El clonado también se hace desde la GUI en dos pasos (leer origen, escribir destino; opción de escribir el UID en magic), sin cerrar la aplicación |

## Qué falta rellenar en este documento

Este archivo se actualiza según avanza el desarrollo. Antes de la entrega,
cada fila debe reflejar su estado real y, en la columna Origen, si el
código fue escrito por el alumno, generado/asistido por IA (y en qué
grado), o es una librería de software existente (nfcpy, click, etc.).

Ver [`uso-ia.md`](uso-ia.md) para el detalle de en qué tareas se ha usado
IA y con qué grado de automatización.
