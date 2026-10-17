# Plan de la entrega de progreso (9 días)

Última actualización: 2026-10-17

## Alcance de esta entrega

Objetivo: llegar a un 70-80% del planteamiento completo de KeyForge para la
entrega final, dejando el 20-30% restante como hitos planificados y
justificados (no como huecos sin explicar).

**No** se persigue en esta entrega la integración con Proxmark3 ni el modo
raw de radiofrecuencia — eso queda como ampliación para la entrega final /
TFG, documentado como decisión consciente en `docs/estado.md`.

## Qué entra en el MVP de esta entrega

1. **Reconocimiento de tarjeta** — identificar tipo (MIFARE Classic 1K/4K)
   a partir de la respuesta del lector.
2. **Recuperación de claves** — diccionario de claves conocidas primero;
   si no funciona, el módulo de ataque más profundo sobre sectores sin
   clave conocida (la parte criptográfica más delicada del proyecto:
   se aborda con calma, en su propio hito, no de forma apresurada).
3. **Estrategia adaptativa (capa de IA)** — decide qué sector atacar y con
   qué método según el progreso de la auditoría.
4. **Clonado** a una magic card.
5. **Auditoría de flota** — reutilización de claves entre varias tarjetas.
6. **Validación física** — relé + cerradura, activados solo tras
   autenticación completa por sectores.
7. **Interfaz gráfica** (ver más abajo).
8. **Documentación de la entrega**: `docs/estado.md`, `docs/uso-ia.md`,
   README del repo.

## Interfaz gráfica

Se añade una capa de interfaz por encima del motor (CLI actual), con el
objetivo de que la demo sea atractiva y no dependa de leer una terminal:

- Pantalla de espera: "Acerca una tarjeta al lector", con una animación
  mientras no hay tarjeta presente.
- Al detectar una tarjeta: animación de "escaneando" mientras corre el
  reconocimiento.
- Resultado: tipo de tarjeta detectado, qué vulnerabilidades/ataques le
  aplican (catálogo, no ejecución automática), y si coincide con la
  tarjeta objetivo de la demo, un botón explícito para lanzar el clonado
  (acción separada de la lectura, nunca automática).
- Vista de resultado del clonado + estado de la validación física
  (abierto/no abierto).

Decisión técnica: una aplicación web local (framework ligero en Python,
tipo Flask o FastAPI + frontend simple) es más rápida de construir en el
plazo disponible que una GUI de escritorio nativa, y es más fácil de
grabar en vídeo para la presentación final. **Confirmado: Flask.**

### Cambio de orden respecto al plan original (justificado)

El plan original dejaba la interfaz para el Día 8, después del motor de
ataque completo, razonando que "sin motor funcionando la interfaz no
tiene nada que mostrar". Se adelanta una primera versión mínima al Día
2, justo tras validar lector y cerradura, por dos motivos:

1. En ese momento **sí había algo real que mostrar** (detección de
   tarjeta + apertura de cerradura, ambas contra hardware real) — no es
   una GUI vacía, es una GUI honesta con el alcance real de esa fecha.
2. Sirve de evidencia visual inmediata para la memoria de progreso.

Lo que **no** cambia: la autenticación/clonado siguen sin empezar, y la
GUI no pretende aparentar que existen — el botón de apertura es manual,
no está condicionado a ninguna autenticación todavía. Esta pieza de la
GUI se ampliará cuando el motor de ataque esté listo, no al revés.

## Hitos por día

| Día | Fecha aprox. | Objetivo |
|---|---|---|
| 1 | hoy | Montaje físico del circuito (relé + cerradura) con el hardware que llega hoy. Verificación manual (sin código) de que el relé abre la cerradura. Cambio de lector a ACR122U (ver `estado.md`), pedido hoy, llega mañana |
| 2 | hoy | Integración real del lector (ACR122U, USB directo) **validada** contra hardware real (Windows + Zadig/libusb-win32). Circuito de validación física (relé + cerradura) **también montado y validado** la misma noche con `test_lock_manual.py` — ambos hitos de hardware cerrados un día antes de lo previsto |
| 3-4 | en curso | Orquestación real del ataque (`attacks/orchestrator.py`): conecta diccionario de claves + estrategia de IA + nested attack (cuando exista) en un único `attack_card()`, ya enganchado a los comandos `attack` y `fleet-audit` de la CLI. Falta: probar `attack_card()` contra hardware real (bloqueado por `authenticate()` de `ACR122UDevice`, todavía sin implementar) y arrancar el criptoanálisis Crypto1 real en `crypto/crypto1.py` / `attacks/nested.py` |
| 5-6 | — | Cierre del módulo de recuperación de claves + clonado a magic card |
| 7 | — | Auditoría de flota probada con varias tarjetas reales; validación física integrada en el flujo (no solo manual) |
| 8 | — | Interfaz gráfica: pantalla de espera, escaneo, resultado, botón de clonado |
| 9 | — | Memoria de progreso, limpieza del repo, grabación de evidencias (capturas/vídeo corto) |

Este calendario es orientativo y se ajusta según lo que vaya surgiendo —
lo importante es el orden de prioridad: **motor de ataque antes que
interfaz**, porque sin motor funcionando la interfaz no tiene nada que
mostrar.

## Riesgo principal y plan B

El módulo de recuperación de claves (más allá del diccionario) es la
pieza de mayor incertidumbre técnica y la que más tiempo puede consumir.

**Plan B si no llega a tiempo:** entregar con el diccionario de claves
conocidas como único método de recuperación automática, dejar el módulo
más profundo documentado como "en curso" en `docs/estado.md` con el
motivo técnico concreto, y mantener funcionando el resto del pipeline
(clonado, flota, validación física, interfaz). Es preferible entregar
menos piezas pero todas funcionando y bien documentadas que forzar algo
a medio hacer la noche antes.

## Mapeo con los 5 puntos obligatorios de la memoria

1. **Estado del desarrollo** → `docs/estado.md`, actualizado cada día
2. **Pruebas con evidencias** → capturas/vídeos de cada hito al cerrarlo,
   guardados fuera del repo de código (o en una carpeta `docs/evidencias/`
   si son ligeras) y enlazados desde la memoria
3. **Grado de avance y desviaciones** → se redacta al final, comparando
   este plan con lo realmente conseguido
4. **Planificación de hitos restantes** → lo que quede del 20-30% final
   (Proxmark3, ampliación de protocolos, etc.)
5. **Cambios justificados + uso de IA** → `docs/uso-ia.md`, actualizado
   en cada sesión de trabajo con IA, no al final de un tirón
