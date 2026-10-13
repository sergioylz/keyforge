# Registro de uso de IA en el desarrollo

Última actualización: 2026-10-13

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

## Qué falta documentar aquí

Cada sesión de trabajo con IA durante el desarrollo (criptoanálisis
Crypto1, integración con nfcpy, estrategia de la capa de IA, etc.) debe
añadirse a la tabla anterior con fecha, qué se pidió, qué grado de
automatización tuvo, y qué validación/corrección hizo el alumno sobre lo
generado — especialmente los errores detectados en código generado por
IA y cómo se corrigieron, que pide explícitamente el enunciado.
