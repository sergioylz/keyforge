# KeyForge

**Auditoría de tarjetas NFC de control de acceso:** identifica la tarjeta, mide su
riesgo, demuestra en laboratorio cómo se copia y propone cómo protegerla.

KeyForge cubre MIFARE Classic de punta a punta (análisis, clonado, auditoría de
flota y securización), inventaría tarjetas DESFire, integra un control de acceso
con cerradura física y genera planes de remediación e informes con ayuda de un
LLM. Funciona con un lector **ACR122U** de unos 30 €, con una **Proxmark3** o en
**modo demo** sin hardware, desde la línea de comandos o desde una GUI web local.

![GUI de KeyForge en modo demo: lector simulado, tarjeta detectada, empleado registrado e informe de vulnerabilidades](docs/img/gui.png)

> [!WARNING]
> **Solo para tarjetas y sistemas propios o con autorización expresa.** KeyForge
> se ha desarrollado y probado únicamente con hardware propio de laboratorio.
> Leer, copiar o modificar tarjetas de terceros sin permiso puede ser delito.
> Las tarjetas de pago se detectan y se rechazan a propósito.

## Qué hace

| Área | Funcionalidad |
|---|---|
| **Identificación** | Tipo de tarjeta por el ATR (MIFARE Classic, Ultralight/NTAG, ISO 14443-4; 125 kHz con la Proxmark3) y ficha defensiva con vulnerabilidades conocidas y qué hacer |
| **MIFARE Classic** | Diccionario de claves conocidas, volcado, decodificación de los bits de acceso, MAD, NDEF y monederos, y **riesgo de 0 a 100** con su desglose |
| **Tarjetas magic** | Distingue una Classic original de una magic Gen 2 / CUID (UID regrabable) |
| **Clonado** | Copia con un solo lector, incluido el UID en tarjetas CUID; reinicio de tarjetas de prueba |
| **Flota** | Audita varias tarjetas seguidas, detecta claves reutilizadas y calcula el riesgo de la flota |
| **Securización** | Claves diversificadas por tarjeta y sector (HMAC-SHA256) y permisos de producción, verificado sector a sector y reversible |
| **DESFire** | Inventario sin claves: generación, configuración, aplicaciones, ficheros, contenido de acceso libre y, si se pide, si la clave maestra es la de fábrica |
| **Control de acceso** | Cerradura con Arduino y relé; empleados con permisos, registro de accesos y **secreto rotatorio** que delata una copia en uso |
| **IA** | Resumen del informe y plan de remediación redactados por un LLM; las prioridades las fijan reglas propias y al modelo nunca llegan UID, claves ni contenido |
| **Informes** | Markdown y un informe de auditoría en un único HTML imprimible |

## Instalación

### Linux (Kali, Debian, Ubuntu)

```bash
git clone https://github.com/sergioylz/keyforge.git
cd keyforge
./scripts/install-linux.sh      # pregunta antes de cada paso que usa sudo
cp config/.env.example .env
keyforge --device sim gui       # modo demo, en http://127.0.0.1:5000
```

El script instala `pcscd`, `pcsc-tools`, `libpcsclite-dev` y `pipx`; bloquea los
módulos del kernel `pn533`, que capturan el ACR122U e impiden que lo use
`pcscd`; añade tu usuario al grupo `dialout` para el puerto serie de la
cerradura, e instala KeyForge con `pipx`. Con el lector conectado, `pcsc_scan`
comprueba que el sistema lo ve. Solo para el modo demo basta con `pipx install .`.

### Windows

Requiere Python 3.12 o 3.13 (`pyscard` no tiene paquete para 3.14).

```powershell
git clone https://github.com/sergioylz/keyforge.git
cd keyforge
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[lector]"
copy config\.env.example .env
keyforge gui
```

El ACR122U debe usar el driver CCID normal de Windows.

### Configuración

Todo es opcional y va en el `.env` de la carpeta desde la que se ejecuta
`keyforge`. El `.env` está en `.gitignore`: **no lo subas nunca**.

| Variable | Para qué |
|---|---|
| `KEYFORGE_DEVICE` | Lector por defecto: `acr122u` (por defecto), `pm3` o `sim` |
| `KEYFORGE_LOCK_PORT` | Puerto del Arduino de la cerradura (`COM5`, `/dev/ttyACM0`…) |
| `KEYFORGE_LLM_API_KEY`, `KEYFORGE_LLM_BASE_URL`, `KEYFORGE_LLM_MODEL` | API compatible con OpenAI para los textos con IA (por ejemplo Groq) |
| `KEYFORGE_MASTER_KEY` | Clave maestra para `harden` (32 bytes en hexadecimal). **Guarda una copia aparte**: sin ella, las tarjetas securizadas no se pueden recuperar |
| `KEYFORGE_PM3_PATH`, `KEYFORGE_PM3_PORT` | Cliente Iceman y puerto de la Proxmark3 |
| `KEYFORGE_ACCESS_FILE`, `KEYFORGE_DUMPS_DIR` | Dónde se guardan los empleados y los volcados (por defecto en `dumps/`, ignorado por git) |

## Uso

### GUI

```bash
keyforge gui        # http://127.0.0.1:5000
```

Al acercar una tarjeta aparecen su ficha y los botones que le corresponden:
analizar seguridad, ¿UID regrabable?, securizar o, en DESFire, ¿clave de
fábrica? Desde la misma página se gestionan los empleados, se clona, se audita
una flota y se generan el plan de remediación y el informe HTML. Las acciones
más delicadas (registrar, securizar, comprobar el bloque 0 o la clave de
fábrica, reiniciar o borrar) piden confirmación.

### Modo demo

El interruptor **«Modo demo»**, arriba a la derecha, cambia en caliente entre el
lector real y uno simulado, con cerradura simulada y una mesa de siete tarjetas
de ejemplo: Classic de fábrica, monedero mal configurado, magic CUID, tarjeta
NFC con una URL, DESFire vacía, DESFire con aplicaciones y ficheros, y tarjeta
de pago. Los empleados de la demo se guardan aparte de los reales. También se
puede arrancar directamente en modo demo con `keyforge --device sim gui`.

### CLI

```bash
keyforge read [--report] [--ai]      # identifica la tarjeta y muestra su ficha
keyforge attack [--plan]             # claves por diccionario y plan de remediación
keyforge analyze [--check-key]       # Classic: riesgo 0-100; DESFire: inventario (+ clave de fábrica)
keyforge magic                       # ¿UID regrabable? (magic Gen 2 / CUID)
keyforge clone [--block0]            # clona con un solo lector (--block0: también el UID)
keyforge randomize [--uid]           # reinicia una tarjeta de pruebas
keyforge harden [--restore]          # securiza una tarjeta propia o la devuelve a fábrica
keyforge fleet-audit --cards 10 [--plan] [--html]
keyforge llm-models                  # modelos disponibles en tu API de IA
keyforge --device pm3 <comando>      # cualquier comando con la Proxmark3
```

Cada comando admite `--help`.

## Cómo funciona

### Arquitectura

```
src/keyforge/
├── devices/   # interfaz común NFCDevice: ACR122U (PC/SC), Proxmark3 (Iceman), simulador
├── core/      # fichas por tipo, análisis de Classic, DESFire, detección de magic
├── attacks/   # diccionario de claves y orquestación
├── fleet/     # auditoría de flota
├── ai/        # informe y plan de remediación con un LLM
├── web/       # GUI (Flask)
├── cli/       # línea de comandos (click)
├── access.py  # control de acceso: empleados, secreto rotatorio
├── harden.py  # securización de tarjetas Classic
└── clone.py   # volcado y clonado
```

Toda la lógica habla con el lector a través de `devices/base.py`, así que el
ACR122U, la Proxmark3 y el simulador son intercambiables. La Proxmark3 se usa
ejecutando el cliente **Iceman** como programa externo, que no se incluye aquí
(licencia GPL-3.0).

### Securizar una MIFARE Classic

Crypto1 está roto: ninguna Classic es imposible de clonar con un ataque
*nested* o *hardnested*. `harden` elimina el ataque barato y limita el daño:

- **Claves diversificadas:** A y B distintas por tarjeta y sector, derivadas de
  la clave maestra con HMAC-SHA256. El diccionario deja de funcionar y romper
  una tarjeta no da las claves de las demás.
- **Permisos de producción:** la clave A solo lee y solo la B escribe y cambia
  claves; en monederos, A solo resta saldo y solo B lo suma.
- **Sin inutilizar sectores:** los bits de acceso se validan antes de escribir,
  cada sector se verifica, el proceso se detiene ante el primer fallo, los
  sectores MAD/NDEF no se tocan y `--restore` lo deshace.

Combinado con el **secreto rotatorio** del control de acceso, si se usan una
tarjeta y su clon, el segundo en llegar trae el secreto anterior y se rechaza
como «posible copia en uso», aunque tenga el mismo UID.

### IA

El código resume la auditoría en hechos y reglas propias los convierten en
hallazgos con prioridad; el LLM solo redacta el plan a partir de recuentos.
Nunca recibe UID, claves ni contenido de las tarjetas (hay un test que lo
comprueba). Sin clave de API, todo funciona igual y el plan sale con las reglas.

## Hardware

- Lector **ACS ACR122U** (USB) o **Proxmark3** con el cliente Iceman.
- Tarjetas MIFARE Classic 1K de prueba y tarjetas magic CUID como destino de clonado.
- Opcional, para la cerradura: Arduino Uno, módulo relé de 5 V y cerradura de
  12 V. Esquema y sketch en [`hardware/`](hardware/README.md).

## Pruebas

```bash
pip install -e ".[dev]"
python -m pytest -q
```

Los tests usan lectores y tarjetas simulados, así que se ejecutan sin hardware.
El simulador aplica los bits de acceso como una tarjeta real. Los scripts de
`scripts/` son pruebas manuales contra el lector real.

## Estado y limitaciones

| Validado con hardware real | Solo con simulador o pendiente |
|---|---|
| ACR122U, diccionario, volcado y clonado con UID en CUID | Análisis de Classic sobre una tarjeta real (captura pendiente) |
| Auditoría de flota con 10 llaveros | Securización, detección de magic y secreto rotatorio con la cerradura |
| Cerradura con verificación del secreto | Aplicaciones, ficheros y clave de fábrica en DESFire |
| Inventario de una DESFire EV1 y rechazo de una tarjeta de pago | Proxmark3 (adaptador con tests, sin validar en hardware) |
| Plan de remediación con la API real | Ultralight/NTAG y tarjetas de 125 kHz |

Fuera de alcance por ahora: criptoanálisis propio de Crypto1 (*nested*,
*hardnested*) y auditoría de DESFire con claves propias.

El detalle está en [`docs/estado.md`](docs/estado.md), y el registro del uso de
IA en el desarrollo, en [`docs/uso-ia.md`](docs/uso-ia.md).

## Sobre el proyecto

Proyecto de la asignatura *Proyectos de Ciberseguridad – Desarrollo de
herramientas* (U-TAD, 2026) y base de un futuro TFG. Referencias principales:
Garcia et al., *Dismantling MIFARE Classic* (ESORICS 2008), y la hoja de datos
de NXP MF1S50 (MIFARE Classic EV1 1K).
