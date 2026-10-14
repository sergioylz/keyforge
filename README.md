# KeyForge

Herramienta de auditoría y clonado de tarjetas MIFARE Classic, con una capa de
IA que decide la estrategia de ataque sector a sector. Desarrollada como
proyecto de la asignatura de desarrollo de herramienta con integración de IA
(U-TAD), con el objetivo de ir hacia un equivalente software a Proxmark3:
reconocimiento del tipo de tag, recuperación de claves, clonado, y validación
contra hardware de control de accesos real.

> ⚠️ **Uso exclusivamente autorizado.** Este proyecto se desarrolla y prueba
> únicamente contra hardware propio de laboratorio (tarjetas MIFARE Classic
> compradas para pruebas, lector PN532, cerradura solenoide propia). No está
> autorizado su uso contra sistemas de terceros sin consentimiento explícito.

## Estado del proyecto

En desarrollo activo — entrega de progreso de la asignatura. Ver
[`docs/estado.md`](docs/estado.md) para el detalle de qué está completado,
en curso o pendiente.

## Arquitectura

```
src/keyforge/
├── core/        # Lógica de orquestación, modelos de datos (Card, KeySet, Dump...)
├── devices/     # Capa de abstracción de hardware (PN532 ahora; Proxmark3 futuro)
├── attacks/     # Nested attack, diccionario de claves conocidas
├── crypto/      # Primitivas MIFARE Classic (Crypto1, autenticación)
├── fleet/       # Auditoría de flota (reutilización de claves entre tarjetas)
└── cli/         # Interfaz de línea de comandos
```

La capa `devices/` existe para que el resto del código (`attacks`, `fleet`)
no dependa de qué lector hay detrás. Ahora mismo solo hay una implementación
(PN532), pero el motor de ataque está escrito contra una interfaz, no contra
el PN532 directamente — así se puede añadir Proxmark3 en modo raw más
adelante sin reescribir el ataque.

## Hardware necesario

- Lector NFC PN532 (vía USB/serie)
- Tarjetas MIFARE Classic 1K/4K (objetivo de pruebas)
- Tarjetas "magic card" (UID regrabable) como destino de clonado
- Para la validación física: módulo relé 5V + cerradura solenoide 12V +
  fuente de alimentación 12V (ver [`hardware/README.md`](hardware/README.md)
  para el esquema de conexión)
- Opcional, como referencia de comparación: Proxmark3 (no es una dependencia
  del software, se usa de forma externa para validar resultados)

## Instalación

```bash
git clone <url-de-este-repo>
cd keyforge
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp config/.env.example .env    # y edita los valores si hace falta (puerto del lector, etc.)
```

No se requiere ninguna API key ni credencial para ejecutar el proyecto.

## Uso

```bash
# Leer una tarjeta y mostrar su tipo detectado
python -m keyforge.cli read

# Lanzar el ataque de recuperación de claves (diccionario + nested attack)
python -m keyforge.cli attack --target <puerto-del-lector>

# Clonar un dump recuperado a una magic card
python -m keyforge.cli clone --dump <ruta-al-dump>

# Auditoría de flota sobre varias tarjetas
python -m keyforge.cli fleet-audit
```

(Los comandos exactos se irán cerrando a medida que avance el desarrollo —
este bloque se mantiene actualizado conforme al estado real del código.)

## Pruebas

```bash
pytest tests/
```

## Documentación

- [`docs/plan.md`](docs/plan.md) — plan de la entrega de progreso: alcance, hitos por día, riesgos y plan B
- [`docs/estado.md`](docs/estado.md) — estado de cada funcionalidad y quién la desarrolló (alumno / IA / software existente)
- [`docs/uso-ia.md`](docs/uso-ia.md) — registro de uso de IA en el desarrollo
- [`hardware/README.md`](hardware/README.md) — esquema de conexión del circuito de validación física

## Alcance y autorización

Todo el desarrollo y las pruebas de este proyecto se realizan exclusivamente
sobre hardware propiedad del autor, adquirido para este fin. No se ha
utilizado, ni se utilizará, contra sistemas de control de acceso de
terceros sin autorización expresa.
