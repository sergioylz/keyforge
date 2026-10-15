# Estado del desarrollo

Última actualización: 2026-10-14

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

Convenciones:
- **Estado**: ✅ Completado · 🔶 En curso · ⬜ Pendiente
- **Origen**: Alumno · IA · Software existente (librería de terceros)

## Funcionalidades planteadas en la entrega preliminar

| Funcionalidad | Estado | Origen | Notas |
|---|---|---|---|
| Capa de abstracción de dispositivo (`devices/base.py`) | ✅ | Alumno | Interfaz definida; permite añadir Proxmark3 en modo raw sin tocar `attacks/` |
| Lectura/identificación de tarjeta (ACR122U) | 🔶 | IA (código) · Alumno (hardware) | `devices/acr122u.py` implementado sobre nfcpy: conexión USB, `poll()` real (UID/ATQA/SAK), clasificación de tipo (`detect_card_type`, con tests). `authenticate()`/`read_block()`/`write_block()` siguen pendientes — son la pieza criptográfica del módulo de ataque, no de esta capa. Falta probar contra una tarjeta MIFARE Classic física (`scripts/test_reader_manual.py`) |
| Diccionario de claves conocidas | 🔶 | — | Lógica en `attacks/known_keys.py` completa; falta probar contra hardware real |
| Nested attack (recuperación de claves) | ⬜ | — | Interfaz definida en `attacks/nested.py`, criptoanálisis Crypto1 pendiente |
| Estrategia adaptativa (capa de IA) | ⬜ | — | Punto de entrada definido en `core/strategy.py`, heurística inicial solo recorre sectores en orden |
| Clonado a magic card | ⬜ | — | — |
| Auditoría de flota | ✅ | Alumno | Lógica y tests completos en `fleet/audit.py`; falta integrarla con el ataque real sobre hardware |
| Validación física (relé + cerradura) | 🔶 | IA (código) · Alumno (hardware) | `devices/lock.py` controla el relé por USB/serie contra un Arduino (`hardware/arduino/relay_control/relay_control.ino`); script de prueba manual en `scripts/test_lock_manual.py`. Falta el montaje físico del circuito y la integración con el flujo de ataque real |
| Interfaz gráfica (pantalla de escaneo, resultado, clonado) | ⬜ | — | Añadida al alcance de esta entrega; decisión de framework pendiente de confirmar una vez el motor esté estable |

## Qué falta rellenar en este documento

Este archivo se actualiza según avanza el desarrollo. Antes de la entrega,
cada fila debe reflejar su estado real y, en la columna Origen, si el
código fue escrito por el alumno, generado/asistido por IA (y en qué
grado), o es una librería de software existente (nfcpy, click, etc.).

Ver [`uso-ia.md`](uso-ia.md) para el detalle de en qué tareas se ha usado
IA y con qué grado de automatización.
