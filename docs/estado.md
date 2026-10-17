# Estado del desarrollo

Última actualización: 2026-10-17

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
| Lectura/identificación de tarjeta (ACR122U) | ✅ (conexión/lectura) · 🔶 (resto) | IA (código) · Alumno (hardware) | `devices/acr122u.py` validado contra hardware real con `scripts/test_reader_manual.py`: conexión USB, `poll()` real, UID/ATQA/SAK/tipo correctos. `authenticate()`/`read_block()`/`write_block()` siguen pendientes — son la pieza criptográfica del módulo de ataque, no de esta capa |
| Diccionario de claves conocidas | ✅ (lógica + orquestación) · 🔶 (validación con hardware real) | Alumno (lógica) · IA (orquestación, tests) | `attacks/known_keys.py` completa. Nueva pieza: `attacks/orchestrator.py` conecta diccionario + estrategia + (futuro) nested attack en un único `attack_card()`, usado ya por los comandos `attack` y `fleet-audit` de la CLI. Falta probar `attack_card()` contra una tarjeta real con `authenticate()` implementado (ver fila ACR122U) |
| Nested attack (recuperación de claves) | ⬜ | — | Interfaz definida en `attacks/nested.py` y `crypto/crypto1.py` (LFSR de 48 bits + filtro no lineal), criptoanálisis Crypto1 pendiente de implementar. `attack_card()` ya lo invoca cuando hay una clave semilla disponible, así que en cuanto deje de lanzar `NotImplementedError` se activa solo, sin tocar la orquestación. Sigue siendo el riesgo principal del proyecto (ver `plan.md`) — se aborda con calma, no de madrugada |
| Estrategia adaptativa (capa de IA) | 🔶 | IA (heurística) · Alumno (a definir estrategia real) | Punto de entrada en `core/strategy.py` con tests propios (`tests/test_strategy.py`); heurística inicial sigue recorriendo sectores en orden. Ya está integrada de verdad en `attack_card()` — decide el orden real de ataque, no es un stub decorativo |
| Clonado a magic card | ⬜ | — | Bloqueado por `authenticate()`/`read_block()`/`write_block()` de `ACR122UDevice`, que siguen sin implementar — requiere comandos MIFARE Classic reales (APDUs), no solo ISO14443-3 genérico |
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
