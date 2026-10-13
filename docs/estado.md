# Estado del desarrollo

Última actualización: 2026-10-13

Convenciones:
- **Estado**: ✅ Completado · 🔶 En curso · ⬜ Pendiente
- **Origen**: Alumno · IA · Software existente (librería de terceros)

## Funcionalidades planteadas en la entrega preliminar

| Funcionalidad | Estado | Origen | Notas |
|---|---|---|---|
| Capa de abstracción de dispositivo (`devices/base.py`) | ✅ | Alumno | Interfaz definida; permite añadir Proxmark3 en modo raw sin tocar `attacks/` |
| Lectura/identificación de tarjeta (PN532) | 🔶 | — | Esqueleto en `devices/pn532.py`, integración real con nfcpy pendiente |
| Diccionario de claves conocidas | 🔶 | — | Lógica en `attacks/known_keys.py` completa; falta probar contra hardware real |
| Nested attack (recuperación de claves) | ⬜ | — | Interfaz definida en `attacks/nested.py`, criptoanálisis Crypto1 pendiente |
| Estrategia adaptativa (capa de IA) | ⬜ | — | Punto de entrada definido en `core/strategy.py`, heurística inicial solo recorre sectores en orden |
| Clonado a magic card | ⬜ | — | — |
| Auditoría de flota | ✅ | Alumno | Lógica y tests completos en `fleet/audit.py`; falta integrarla con el ataque real sobre hardware |
| Validación física (relé + cerradura) | 🔶 | — | Esqueleto en `devices/lock.py`, montaje físico del circuito pendiente |

## Qué falta rellenar en este documento

Este archivo se actualiza según avanza el desarrollo. Antes de la entrega,
cada fila debe reflejar su estado real y, en la columna Origen, si el
código fue escrito por el alumno, generado/asistido por IA (y en qué
grado), o es una librería de software existente (nfcpy, click, etc.).

Ver [`uso-ia.md`](uso-ia.md) para el detalle de en qué tareas se ha usado
IA y con qué grado de automatización.
