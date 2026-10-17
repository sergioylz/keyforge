# Registro de uso de IA en el desarrollo

Última actualización: 2026-10-17

Este documento recoge, para cada tarea del desarrollo, qué herramienta/agente
de IA se ha usado, para qué, y el grado de automatización alcanzado —desde
asistencia puntual hasta desarrollo agéntico completo—, tal como pide el
enunciado de la entrega.

## Escala de grado de automatización usada en este documento

1. **Asistencia puntual** — pregunta concreta, respuesta usada como referencia
2. **Autocompletado/sugerencia** — código sugerido línea a línea, revisado y aceptado/editado por el alumno
3. **Generación de bloque** — una función o módulo completo generado a partir de una especificación, luego revisado
4. **Desarrollo agéntico** — la IA ejecuta varios pasos (escribir, probar, corregir) con supervisión del alumno, no línea a línea

## Registro

| Fecha | Tarea | Herramienta | Grado | Notas / validación |
|---|---|---|---|---|
| 2026-10-13 | Estructura inicial del repositorio (carpetas, README, .gitignore, esqueletos de módulos) | Claude | 4 — Desarrollo agéntico | Generado a partir de la arquitectura por capas acordada previamente con el alumno (devices/attacks/crypto/fleet/cli). Todo el código de lógica real (criptografía, ataque, estrategia) queda como `NotImplementedError` — pendiente de implementación por el alumno |
| 2026-10-14 | Decisión y cableado del circuito de validación física (lector, relé, cerradura, transformador); implementación real de `devices/lock.py` (antes stub), sketch de Arduino y script de prueba manual | Claude | 4 — Desarrollo agéntico, con corrección a mitad de sesión | Se evaluaron varias opciones de hardware en tiempo real (listados de Amazon) para simplificar el montaje. Error detectado y corregido por el alumno junto con la IA: se recomendó inicialmente un módulo de relé USB (DSD TECH SH-UR01A) como alternativa sin Arduino; al verificar su ficha técnica se encontró que su relé solo soporta 1A/24VDC, insuficiente para los 2A/12V de la cerradura — se descartó y se mantuvo la combinación Arduino + relé 5V ya comprada por el alumno, que sí tiene margen suficiente (el módulo alternativo verificado, DollaTek LCUS-1, soporta 10A). El código de `lock.py` pasó de stubs de GPIO (asumían Raspberry Pi, nunca confirmado como hardware real) a comunicación por puerto serie con el Arduino, acorde al hardware real disponible |
| 2026-10-15 | Implementación real de `devices/acr122u.py` (reemplaza el stub `pn532.py`, retirado del repo) sobre nfcpy: conexión USB, `poll()` real con mapeo UID/ATQA/SAK, clasificación de tipo de tarjeta; comando `read` de la CLI conectado a esta implementación; tests de `detect_card_type`; script de prueba manual de lectura | Claude | 3 — Generación de bloque, revisado por el alumno | `authenticate()`/`read_block()`/`write_block()` se dejan deliberadamente como `NotImplementedError`: la autenticación MIFARE Classic (Crypto1) no es parte del contrato ISO14443-3 genérico que abstrae nfcpy y es la pieza criptográfica central del proyecto — se aborda en su propio hito (módulo de ataque), no de pasada en la capa de dispositivo. Pendiente de validar `poll()` contra una tarjeta física real |
| 2026-10-15/16 | Validación del lector y la cerradura contra hardware real (Windows); corrección de driver USB (Zadig, WinUSB→libusb-win32) y documentación de la rareza de reconexión del ACR122U; GUI web local mínima (Flask) con detección de tarjeta en vivo y apertura manual | Claude | 3-4 — Generación de bloque + algo de orquestación, con corrección de rumbo guiada por el alumno | El alumno pidió inicialmente una GUI completa (con clonado); se le señaló que eso contradecía el propio `plan.md` ("motor antes que interfaz") y se acordó en su lugar una GUI mínima honesta con lo que ya funciona (lectura + apertura manual), sin aparentar funcionalidad de autenticación/clonado que no existe todavía. Documentado el cambio de orden y su justificación en `plan.md` |
| 2026-10-17 | Orquestación real del motor de ataque: nuevo `attacks/orchestrator.py` (`attack_card()`) que conecta diccionario de claves conocidas + estrategia de IA (`core/strategy.py`) + nested attack; comandos `attack` y `fleet-audit` de la CLI conectados a esta orquestación (antes eran stubs con `click.echo("TODO...")`); tests nuevos para `known_keys.py`, `strategy.py` y la orquestación (con un dispositivo simulado, sin hardware real) | Claude | 4 — Desarrollo agéntico (sesión sin supervisión directa, de madrugada, mientras el alumno dormía) | El alumno pidió explícitamente "ve desarrollando" sin más indicación. Decisión tomada de forma autónoma: en vez de intentar implementar el criptoanálisis Crypto1 (`crypto/crypto1.py`, nested attack) a ciegas y sin poder validarlo contra hardware real esta noche —el propio `plan.md` lo marca como la pieza de mayor riesgo del proyecto y pide abordarla "con calma"—, se priorizó conectar de verdad las piezas ya existentes y de bajo riesgo (diccionario + estrategia + CLI), que antes estaban completas por separado pero nunca se habían unido en un flujo real. El nested attack sigue como `NotImplementedError` documentado, no simulado ni rellenado con un placeholder. Validación: 20/20 tests pasan (`pytest`), incluidos los 11 nuevos; CLI verificada con `--help` en los tres comandos nuevos/modificados (no probado contra hardware real porque el puente al ordenador de Windows del alumno no estaba disponible en esta sesión) |

## Qué falta documentar aquí

Cada sesión de trabajo con IA durante el desarrollo (criptoanálisis
Crypto1, integración con nfcpy, estrategia de la capa de IA, etc.) debe
añadirse a la tabla anterior con fecha, qué se pidió, qué grado de
automatización tuvo, y qué validación/corrección hizo el alumno sobre lo
generado — especialmente los errores detectados en código generado por
IA y cómo se corrigieron, que pide explícitamente el enunciado.
