# KeyForge

Herramienta en Python para **auditar y clonar tarjetas MIFARE Classic** y
generar informes defensivos de cualquier tarjeta NFC que identifique. Se
desarrolla para la asignatura *Proyectos de Ciberseguridad – Desarrollo de
herramientas* (U-TAD), con el objetivo de llegar a un equivalente software a
una Proxmark3: reconocer el tipo de tarjeta, recuperar claves, volcar y
clonar, auditar una flota y validar el resultado contra una cerradura real.

> **Uso exclusivamente autorizado.** Se desarrolla y prueba solo con hardware
> propio de laboratorio (tarjetas compradas para pruebas, lector ACR122U y
> una cerradura propia). No está autorizado su uso contra sistemas de terceros
> sin consentimiento explícito.

## Estado

Entrega intermedia. Qué está completado, en curso o pendiente: [`docs/estado.md`](docs/estado.md).
Planificación: [`docs/plan.md`](docs/plan.md). Registro del uso de IA en el
desarrollo: [`docs/uso-ia.md`](docs/uso-ia.md).

## Qué hace hoy

- Identifica el tipo de tarjeta (MIFARE Classic 1K/4K/Mini, Ultralight/NTAG, ISO 14443-4) y muestra una ficha defensiva con sus vulnerabilidades conocidas y qué hacer.
- Recupera claves con un diccionario de claves conocidas.
- Vuelca y clona tarjetas MIFARE Classic, incluido el UID en tarjetas magic CUID.
- Audita una flota de tarjetas y detecta claves reutilizadas.
- Control de acceso de demostración con cerradura (Arduino + relé), con revocación de copias.
- Informe en Markdown con un resumen redactado por un LLM, opcional.
- Securiza tarjetas Classic propias dentro de lo posible: claves diversificadas por tarjeta y permisos de producción.
- Plan de remediación con IA e informe de auditoría en HTML.
- GUI web local con estilo de terminal y modo demo sin hardware.

El ataque *nested* (criptoanálisis de Crypto1) queda fuera de esta asignatura y pasa al TFG (ver `docs/estado.md`).

## Arquitectura

```
src/keyforge/
├── core/      # modelos, catálogo de fichas por tipo de tarjeta, estrategia
├── devices/   # abstracción de hardware (ACR122U por PC/SC; cerradura por Arduino)
├── attacks/   # diccionario de claves y orquestación del ataque
├── crypto/    # primitivas Crypto1 (pendiente)
├── fleet/     # auditoría de flota
├── ai/        # resumen opcional del informe con un LLM
├── web/       # GUI Flask
└── cli/       # línea de comandos
```

`devices/base.py` define la interfaz del lector, de modo que el motor de
ataque no depende del lector concreto y se podrá añadir una Proxmark3.

## Hardware

- Lector **ACS ACR122U** (USB, driver CCID normal), o
- **Proxmark3** (Easy u otra) con el cliente **Iceman**, que se instala aparte y KeyForge ejecuta como programa externo (no se incluye en este repositorio, que así no queda ligado a su licencia GPL-3.0). Con la Proxmark3 KeyForge ve también tarjetas de 125 kHz.
- Tarjetas MIFARE Classic 1K de prueba y tarjetas magic CUID (bloque 0 regrabable) como destino de clonado.
- Opcional, para la cerradura: Arduino + módulo relé 5 V + cerradura 12 V ([`hardware/README.md`](hardware/README.md)).

## Instalación en Linux (Kali, Debian, Ubuntu)

KeyForge se instala como un comando, `keyforge`:

```bash
git clone https://github.com/sergioylz/keyforge.git
cd keyforge
./scripts/install-linux.sh      # pregunta antes de cada paso que usa sudo
keyforge --device sim gui       # modo demo, en http://127.0.0.1:5000
```

El script instala `pcscd` y `libpcsclite-dev` (necesarios para el ACR122U),
puede bloquear los módulos del kernel `pn533`, que capturan el lector y no
dejan que lo use `pcscd`, añade tu usuario al grupo `dialout` (puerto serie
de la cerradura, `/dev/ttyACM0` o `/dev/ttyUSB0` en `KEYFORGE_LOCK_PORT`) e
instala KeyForge con `pipx`. Solo para el modo
demo basta con `pipx install .`. Con el lector conectado, `pcsc_scan`
comprueba que el sistema lo ve.

## Instalación en Windows

Requiere Python 3.10 o superior (en Windows, 3.12 o 3.13: `pyscard` no tiene
paquete para 3.14).

```bash
git clone <url-de-este-repo>
cd keyforge
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[lector]"
cp config/.env.example .env    # Windows: copy config\.env.example .env
```

El `.env` está ignorado por git. Para ejecutar KeyForge no hace falta ninguna
clave: la API de IA es opcional (ver más abajo).

## Modo demo (sin hardware)

En la GUI, el interruptor «Modo demo» (arriba a la derecha) cambia en caliente
entre el lector real y uno simulado. También se puede arrancar directamente en
modo demo:

```bash
keyforge --device sim gui
```

La GUI muestra una «mesa de pruebas» con tarjetas de ejemplo (llavero de
fábrica, monedero mal configurado, llavero magic CUID, tarjeta NFC con URL,
DESFire EV1 vacía, DESFire con aplicaciones y ficheros, y tarjeta de pago) y una cerradura simulada. Se puede recorrer
todo: análisis, empleados, clonado, detección de copias, flota y plan con IA.
En la CLI, `KEYFORGE_SIM_CARD=<nombre>` elige la tarjeta puesta (por defecto,
`fabrica`).

## Uso

```bash
keyforge read                      # identifica la tarjeta y muestra su ficha
keyforge read --report [--ai]      # además guarda reports/<uid>.md
keyforge attack [--plan]           # recupera claves (diccionario) y, con --plan, plan de remediación
keyforge analyze [--check-key]     # Classic: bits de acceso, contenido y riesgo 0-100; DESFire: inventario (+ clave de fábrica)
keyforge clone [--block0]          # clona con un solo lector (--block0: también el UID, solo magic)
keyforge randomize [--uid]         # deja una tarjeta de PRUEBAS con datos aleatorios
keyforge harden [--restore]        # securiza una tarjeta propia (o la devuelve a fábrica)
keyforge magic                     # ¿UID regrabable? (detecta magic Gen 2 / CUID)
keyforge fleet-audit --cards 10 [--plan] [--html]  # claves reutilizadas, plan con IA e informe HTML
keyforge llm-models                # lista los modelos de tu API de IA
keyforge gui                       # GUI en http://127.0.0.1:5000
keyforge --device pm3 read         # cualquier comando con la Proxmark3
```

Para usar la Proxmark3, instala el cliente Iceman, comprueba que conecta y
pon en tu `.env` `KEYFORGE_PM3_PATH` (ruta al ejecutable) y `KEYFORGE_PM3_PORT`
(por ejemplo `COM5`). `KEYFORGE_DEVICE=pm3` la deja como lector por defecto.

Cada comando admite `--help`. `python -m keyforge` equivale a `keyforge`.

### Securizar tarjetas MIFARE Classic

Crypto1 está roto: ninguna tarjeta Classic es imposible de clonar. `harden`
sube el coste del ataque y limita el daño:

- Claves A y B distintas por tarjeta y sector, derivadas de `KEYFORGE_MASTER_KEY`
  (HMAC-SHA256). El diccionario deja de funcionar y romper una tarjeta no da las
  claves de las demás.
- Permisos de producción: la clave A solo lee; solo la B escribe y cambia claves.
- Con el secreto rotatorio del control de acceso, una copia queda delatada en
  cuanto se usan la original y el clon.

Los sectores MAD/NDEF y los de clave desconocida no se tocan, cada sector se
verifica tras escribirlo y `harden --restore` lo deshace. Guarda una copia de la
clave maestra: sin ella, las tarjetas securizadas no se pueden recuperar.
Pruébalo primero con un llavero de laboratorio.

### Resumen con IA (opcional)

Con una clave de una API compatible con OpenAI (por ejemplo Groq), edita tu
`.env` local:

```
KEYFORGE_LLM_API_KEY=...
KEYFORGE_LLM_BASE_URL=https://api.groq.com/openai/v1
KEYFORGE_LLM_MODEL=openai/gpt-oss-20b
```

Solo se envían al modelo datos del catálogo (tipo de tarjeta, vulnerabilidades,
recomendaciones); nunca el UID, el ATR ni el contenido de la tarjeta. Sin
clave, el informe sale igual, sin ese apartado.

## Pruebas

```bash
python -m pytest -q
```

Los tests usan lectores y tarjetas simulados, así que no necesitan hardware.
Los scripts de `scripts/` son pruebas manuales contra el lector real.

## Seguridad del repositorio

No se versionan credenciales ni claves de API. `.env`, `dumps/` (claves de las
tarjetas) y `reports/` están en `.gitignore`.
