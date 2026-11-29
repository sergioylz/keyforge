# Estado del desarrollo

Última actualización: 2026-11-29

Convenciones:
- **Estado**: ✅ Completado · 🔶 En curso o pendiente de validar con hardware · ⬜ Pendiente / fuera de alcance
- **Origen**: Alumno · IA · Software existente (herramienta o librería de terceros)
- **Validación**: dónde se ha probado (tests con dispositivos simulados, hardware real)

El repositorio tiene 176 tests automatizados que se ejecutan sin hardware
(`python -m pytest -q`). El registro detallado del uso de IA está en
[`uso-ia.md`](uso-ia.md) y la planificación en [`plan.md`](plan.md).

## Funcionalidades

| Funcionalidad | Estado | Origen | Validación y notas |
|---|---|---|---|
| Abstracción de dispositivo (`devices/base.py`) y selector de lector (`--device`, `KEYFORGE_DEVICE`) | ✅ | Alumno (interfaz) · IA (selector) | Dos implementaciones detrás de la misma interfaz: ACR122U y Proxmark3. El resto de KeyForge no sabe qué lector hay detrás |
| Lector ACR122U por PC/SC (`devices/acr122u.py`) | ✅ | IA (código) · Alumno (hardware) | Validado con hardware desde el 2026-10-17: UID, ATR, tipo, autenticación, lectura y escritura. Envía también comandos ISO 7816 (`transceive`) para DESFire |
| Proxmark3 con el cliente Iceman (`devices/proxmark3.py`) | 🔶 | IA (adaptador) · Software existente (cliente Iceman, externo) | Iceman se ejecuta como programa externo, no se incluye en el repo (licencia GPL-3.0). Identificación HF (UID, ATQA, SAK, magic) y LF (EM4100, HID, T5577), y lectura/escritura de bloques Classic. Probado con salidas del cliente aproximadas (`tests/fixtures/pm3/`). **Sin validar con hardware**: la Proxmark dejó de detectarse por USB tras actualizar el bootrom y se devolvió (ver desviaciones) |
| Identificación del tipo de tarjeta | ✅ (Classic, DESFire) · 🔶 (Ultralight/NTAG, LF) | IA (código) · Alumno (hardware) | Classic 1K validada con hardware. ISO 14443-4 validada el 2026-11-23 con una DESFire EV1 real y con una tarjeta de pago propia (correctamente rechazada). Ultralight/NTAG pendiente de una tarjeta; los tipos de 125 kHz necesitan la Proxmark |
| Ficha defensiva por tipo e informe en Markdown | ✅ | IA (código) · Alumno (revisión) | `core/cardinfo.py`: qué es la tarjeta, vulnerabilidades conocidas, qué hacer y referencias. Classic, Ultralight/NTAG, ISO 14443-4 y tipos de 125 kHz. CLI `read --report` y botón de la GUI |
| Resumen del informe con IA (hito 6) | ✅ | IA | `ai/report.py`, API compatible con OpenAI (Groq, `openai/gpt-oss-20b`). Solo recibe datos del catálogo, nunca UID ni contenido. Validado por el alumno con la API real el 2026-10-25 |
| Diccionario de claves conocidas | ✅ (caso positivo) · 🔶 (caso negativo) | Alumno (lógica) · IA (orquestación) | 16/16 sectores con la clave de fábrica en hardware real. Falta probar una tarjeta con claves propias para el caso de sectores sin clave |
| Nested attack / criptoanálisis Crypto1 propio | ⬜ | — | Fuera del alcance de la asignatura: pasa al TFG. Necesita acceso en bruto a las tramas, que el ACR122U no da. La interfaz (`attacks/nested.py`, `crypto/crypto1.py`) se conserva |
| Estrategia con IA (hito 4) | ✅ | IA (código) · Alumno (decisión de diseño) | `ai/strategy.py`: hechos de la auditoría → hallazgos por reglas propias con prioridad → plan de remediación redactado por el LLM. Las prioridades las fija el código; al modelo solo llegan recuentos (test). Sin IA, el plan sale igual con las reglas. `attack --plan`, `fleet-audit --plan` y botón «Plan de remediación» en la GUI. Validado con la API real en la GUI el 2026-11-23 |
| Análisis de seguridad de MIFARE Classic | ✅ (software) · 🔶 (hardware) | IA (código) · Alumno (requisito) | `core/analysis.py`: bits de acceso de cada sector según la hoja de datos de NXP (permisos de fábrica, clave B legible, bloques abiertos, bits corruptos), contenido (MAD, NDEF, monederos y saldo, bloques vacíos o aleatorios) y riesgo 0-100 con desglose. CLI `analyze` y botón «Analizar seguridad». Probado con tarjetas simuladas; pendiente de una captura con tarjeta real |
| Inventario DESFire sin claves | ✅ (tarjeta) · 🔶 (aplicaciones y ficheros) | IA (código) · Alumno (hardware) | `core/desfire.py`: generación (original, EV1, EV2, EV3, Light), memoria, configuración de la clave maestra, aplicaciones listables, UID aleatorio; hallazgos y riesgo 0-100. **Ampliado el 2026-11-29:** dentro de cada aplicación listable, configuración y versiones de sus claves, ficheros con tipo, tamaño, cifrado de la comunicación y derechos de acceso, y lectura del contenido de los ficheros legibles sin clave y en claro (datos, valor y registros). Ficheros legibles o modificables sin clave suman riesgo. Solo lectura. La ampliación está probada con una DESFire simulada con aplicaciones; pendiente de una DESFire propia. **Validado el 2026-11-23** con una DESFire EV1 real (sistema de terceros, solo información pública, sin repetir). Las tarjetas de pago se rechazan a propósito y no se guarda nada. **Clave maestra de fábrica (2026-11-29):** botón «¿Clave de fábrica?» y `analyze --check-key` intentan autenticarse con la clave de fábrica (DES, 3K3DES o AES a cero, según el tipo que declara la tarjeta); si la acepta, +30 de riesgo y cómo corregirlo. Solo esa clave, con confirmación y solo para tarjetas propias. Cifrado comprobado con los vectores de referencia de DES y AES; el protocolo, solo con el simulador: pendiente de una DESFire propia |
| Volcado y clonado | ✅ | IA (código) · Alumno (hardware) | `clone.py`, CLI `clone` y GUI. Validado con hardware: copia de contenido (2026-10-17) y clonado con UID en tarjetas magic CUID (2026-10-25), escribiendo el bloque 0 al final y verificando tras reconectar |
| Revocar copias y reiniciar tarjetas de prueba | ✅ | IA | Validado con hardware el 2026-10-25. Revocar renueva el secreto de la tarjeta puesta; reiniciar escribe datos aleatorios y, en magic, un UID nuevo |
| Auditoría de flota | ✅ | Alumno (lógica) · IA (CLI y GUI) | Modo automático en la GUI (empezar, acercar tarjetas, detener). Validada con las 10 piezas CUID reales el 2026-10-25. Ahora muestra el riesgo por tarjeta y de la flota, y genera el plan de remediación |
| Detección de tarjetas magic (UID regrabable) | ✅ (Gen 2 / CUID) · ⬜ (Gen 1a con ACR122U) | IA (código) · Alumno (idea) | `core/magic.py`: reescribe el bloque 0 con sus mismos bytes; una Classic original lo rechaza y una CUID lo acepta. Acción explícita (`keyforge magic`, botón «¿UID regrabable?») porque en tarjetas FUID gasta la única escritura. El resultado se refleja en la ficha, el análisis (+5 de riesgo) y la flota. Las Gen 1a necesitan tramas en bruto: solo con la Proxmark3. Probado con el simulador |
| Securización de tarjetas Classic | ✅ (software) · 🔶 (hardware) | IA (código) · Alumno (idea) | `harden.py`: claves A/B diversificadas por tarjeta y sector (HMAC-SHA256 de una clave maestra del .env) y bits de acceso de producción (A lee, solo B escribe y administra; en monederos A decrementa y solo B incrementa). Comprueba los bits antes de escribir, verifica cada sector, se detiene ante el primer fallo, respeta MAD/NDEF y es reversible (`--restore`). El control de acceso pasa a usar la clave B diversificada. No evita el clonado por criptoanálisis; elimina el ataque por diccionario y la reutilización de claves. Riesgo de una tarjeta de fábrica en modo demo: 80 → 30. Probado con el simulador, que ahora aplica los bits de acceso como una tarjeta real; pendiente de probar con un llavero real |
| Informe de auditoría en HTML | ✅ (software) | IA (código) · Alumno (idea) | `report_html.py`: un único HTML autocontenido e imprimible con el plan de la flota, el análisis de cada tarjeta, los empleados y el registro de accesos. Botón «Informe HTML» en la GUI y `keyforge fleet-audit --html`. Todo el texto se escapa. Probado en modo demo |
| Control de acceso con empleados | ✅ (software) · 🔶 (hardware) | IA (código) · Alumno (idea) | `access.py`: varias tarjetas con titular y permiso, registro de accesos, detección de posibles copias (UID de un empleado sin su secreto, o contenido válido con otro UID), revocación por tarjeta y **secreto rotatorio** opcional: cambia en cada acceso, de modo que si se usan una tarjeta y su copia, la segunda se rechaza como «posible copia en uso», aunque el clon tenga el mismo UID. Gestión desde la GUI. Compatible con el fichero antiguo de una sola tarjeta. Probado con lector simulado; pendiente de probar con la cerradura |
| Validación física (Arduino + relé + cerradura) | ✅ | IA (código) · Alumno (hardware) | Circuito montado y validado; la cerradura abre solo tras verificar el secreto de la tarjeta |
| Modo demo sin hardware (`--device sim` o interruptor «Modo demo» en la GUI) | ✅ | IA | Se activa y desactiva en caliente desde la GUI; los empleados de la demo van en un fichero aparte. Lector y cerradura simulados con siete tarjetas de ejemplo (entre ellas una DESFire con aplicaciones y ficheros) en una mesa de pruebas de la GUI. Permite probar todas las funciones sin hardware |
| Interfaz gráfica (Flask, estilo terminal) | ✅ | IA | Lectura en vivo, panel lateral con ficha, informe y análisis, empleados y registro, clonado, flota y plan con IA. Revisada con capturas en cada cambio |

## Desviaciones respecto al planteamiento

| Desviación | Motivo | Consecuencia |
|---|---|---|
| PN532 → ACR122U, y `nfcpy` → PC/SC | Evitar electrónica ajena al objetivo; en Windows `nfcpy` y PC/SC no podían convivir | Un único transporte (PC/SC); el lector hace Crypto1 |
| Nested attack fuera de la asignatura | Necesita acceso en bruto a las tramas y es la pieza de mayor riesgo | Pasa al TFG; se sustituye por análisis de configuración y contenido, que aporta valor defensivo con el hardware disponible |
| Proxmark3 sin validar | Tras actualizar el bootrom con la versión genérica de Iceman (2026-11-22), la placa (variante AT91SAM7S512 con dos USB) dejó de detectarse por USB en dos ordenadores | Se devolvió al vendedor. El adaptador queda terminado y con tests; su validación con hardware pasa al TFG, con una Proxmark3 nueva |
| Alcance ampliado a "todo NFC" (feedback del profesor) | Pasar de "auditor de MIFARE Classic" a evaluador de tarjetas NFC | Identificación de más tipos, fichas de 125 kHz, inventario DESFire y Proxmark3 como segundo lector |
| Proveedor de LLM: API de Claude → API compatible con OpenAI (Groq) | El alumno dispone de una clave gratuita | URL, modelo y clave configurables en el `.env` |

## Alcance: asignatura frente a TFG

La asignatura cubre lo que **integra y orquesta**: identificación, análisis,
riesgo, flota, plan con IA, clonado, control de acceso y dos lectores. El TFG
partirá de esta base para **aportar y evaluar algo propio**: criptoanálisis
de MIFARE Classic sobre tramas en bruto, autenticación y auditoría completa
de DESFire con claves propias, análisis de comunicaciones, más familias de
tarjetas y una metodología de auditoría con evaluación.

## Pendiente antes de la entrega final

- [ ] Captura del análisis de seguridad con una tarjeta Classic real.
- [ ] Securizar y restaurar un llavero de laboratorio con el lector real.
- [ ] Probar el control de acceso con empleados con la cerradura real.
- [ ] Caso negativo del diccionario (sector con clave propia en una tarjeta de pruebas).
- [ ] Ultralight/NTAG, si se consigue una tarjeta.
- [ ] Probar el inventario DESFire ampliado con una DESFire propia (no de terceros).
- [x] Memoria final (falta el anexo de capturas).
