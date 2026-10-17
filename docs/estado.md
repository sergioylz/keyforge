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

### Limitación de transporte detectada: poll() y authenticate() necesitan drivers distintos

`authenticate()`/`read_block()`/`write_block()` están implementados
(ver `devices/acr122u.py`) usando PC/SC (`pyscard`): el propio firmware
del ACR122U hace la autenticación Crypto1 contra la tarjeta, nosotros
solo mandamos la clave candidata con los pseudo-APDU estándar de ACS
(Load Key / General Authenticate / Read-Update Binary). Esto evita
tener que implementar Crypto1 en Python para el diccionario de claves
conocidas.

El problema: esto requiere el driver CCID/PC-SC normal de Windows,
mientras que `poll()` (ver más abajo) usa `nfcpy` por USB directo, que
necesita el driver libusb-win32 instalado con Zadig. Windows solo
permite un driver vinculado al dispositivo a la vez, así que **hoy no
se puede hacer poll() y authenticate() en la misma ejecución** con el
mismo lector. Se documenta como limitación conocida, no se ha resuelto
todavía — posibles vías futuras: (a) investigar si el ACR122U expone
también UID/ATQA/SAK por PC/SC (evitando nfcpy del todo), o (b) aceptar
el cambio de driver manual entre fases como parte del flujo de la demo.

Mientras tanto, cada pieza se prueba por separado con su propio script
(`scripts/test_reader_manual.py` para poll(), `scripts/test_auth_manual.py`
para authenticate()) y con su driver correspondiente.

Los pseudo-APDU de `authenticate()` quedaron validados contra una tarjeta
física el 2026-10-17 (ver tabla de funcionalidades).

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
| Lectura/identificación de tarjeta (ACR122U) | ✅ (poll) · ✅ (auth, caso positivo) | IA (código) · Alumno (hardware) | `poll()` validado contra hardware real con `scripts/test_reader_manual.py`: conexión USB, UID/ATQA/SAK/tipo correctos. `authenticate()`/`read_block()`/`write_block()` implementados vía PC/SC (`pyscard`, ver "Limitación de transporte"). **Validado el 2026-10-17** con `scripts/test_auth_manual.py` contra una tarjeta MIFARE Classic 1K real: 16/16 sectores autenticados con la clave de fábrica. Pendiente: probar `read_block()`/`write_block()` y el caso negativo (tarjeta con claves no estándar) |
| Diccionario de claves conocidas | ✅ (lógica + orquestación + hardware, caso positivo) · 🔶 (caso negativo) | Alumno (lógica) · IA (orquestación, APDUs PC/SC, tests) | `attacks/known_keys.py` completa. `attacks/orchestrator.py` conecta diccionario + estrategia + (futuro) nested attack en un único `attack_card()`, usado ya por los comandos `attack` y `fleet-audit` de la CLI. Validado contra hardware real el 2026-10-17 (16/16 sectores con `FFFFFFFFFFFF`). Ojo: esa tarjeta tenía claves de fábrica, así que prueba el flujo pero no cuántas claves del diccionario son útiles; falta una tarjeta con claves distintas para ver el caso de sectores sin clave. Requiere driver en modo PC/SC (limitación de transporte, arriba); `pyscard` no tiene wheel para Python 3.14 en Windows, se usa un venv con Python 3.12 |
| Nested attack (recuperación de claves) | ⬜ | — | Interfaz definida en `attacks/nested.py` y `crypto/crypto1.py` (LFSR de 48 bits + filtro no lineal), criptoanálisis Crypto1 pendiente de implementar. `attack_card()` ya lo invoca cuando hay una clave semilla disponible, así que en cuanto deje de lanzar `NotImplementedError` se activa solo, sin tocar la orquestación. Sigue siendo el riesgo principal del proyecto (ver `plan.md`) — se aborda con calma, no de madrugada |
| Estrategia adaptativa (capa de IA) | 🔶 | IA (heurística) · Alumno (a definir estrategia real) | Punto de entrada en `core/strategy.py` con tests propios (`tests/test_strategy.py`); heurística inicial sigue recorriendo sectores en orden. Ya está integrada de verdad en `attack_card()` — decide el orden real de ataque, no es un stub decorativo |
| Clonado a magic card | ⬜ | — | `write_block()` ya implementado (PC/SC) pero sin probar; falta además la lógica propia de clonado (volcar un dump recuperado a una magic card, incluido el bloque 0 con UID falsificado) |
| Auditoría de flota | ✅ (lógica) · 🔶 (integración real) | Alumno (lógica) · IA (integración CLI) | Lógica y tests completos en `fleet/audit.py`. Comando `fleet-audit` ya auditará varias tarjetas reales en secuencia usando `attack_card()` por tarjeta; falta probarlo con tarjetas físicas (hoy solo verificado con tests unitarios y un dispositivo simulado) |
| Validación física (relé + cerradura) | ✅ (circuito) · 🔶 (resto) | IA (código) · Alumno (hardware) | Circuito completo (Arduino + relé 5V + transformador + cerradura) montado y validado con `scripts/test_lock_manual.py`: ping y pulso de apertura confirmados contra hardware real. Falta la integración con el flujo de ataque real (abrir solo tras autenticación por sectores) |
| Interfaz gráfica (pantalla de escaneo, resultado, clonado) | 🔶 | IA | GUI web local (Flask, `python -m keyforge.cli gui`): detecta tarjeta y muestra UID/ATQA/SAK/tipo en vivo, botón de apertura manual de la cerradura. Deliberadamente sin autenticación/clonado todavía — se engancha cuando `attacks/` esté implementado. Framework: Flask + polling simple (decisión tomada, ver `plan.md`) |

## Qué falta rellenar en este documento

Este archivo se actualiza según avanza el desarrollo. Antes de la entrega,
cada fila debe reflejar su estado real y, en la columna Origen, si el
código fue escrito por el alumno, generado/asistido por IA (y en qué
grado), o es una librería de software existente (nfcpy, click, etc.).

Ver [`uso-ia.md`](uso-ia.md) para el detalle de en qué tareas se ha usado
IA y con qué grado de automatización.
