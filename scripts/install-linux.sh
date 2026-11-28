#!/usr/bin/env bash
# Instalación de KeyForge en Linux (Debian, Ubuntu, Kali).
#
# Qué hace, paso a paso (pide confirmación antes de cada cambio en el sistema):
#   1. Instala con apt los paquetes del lector PC/SC (pcscd, libpcsclite-dev,
#      swig) y pipx.
#   2. Opcional: bloquea los módulos del kernel pn533, que capturan el ACR122U
#      y no dejan que lo use pcscd (/etc/modprobe.d/blacklist-keyforge.conf).
#   3. Opcional: añade el usuario al grupo dialout para usar el puerto serie
#      del Arduino de la cerradura (/dev/ttyACM0 o /dev/ttyUSB0).
#   4. Instala KeyForge con pipx desde esta carpeta, con el extra del lector.
#
# No hace falta para el modo demo: `pipx install .` basta.
set -euo pipefail

cd "$(dirname "$0")/.."

ask() {
    read -r -p "$1 [s/N] " reply
    [[ "$reply" =~ ^[sSyY]$ ]]
}

if ask "1/4 · ¿Instalar pcscd, libpcsclite-dev, swig y pipx con apt (usa sudo)?"; then
    sudo apt-get update
    sudo apt-get install -y pcscd pcsc-tools libpcsclite-dev swig pipx python3-venv
    sudo systemctl enable --now pcscd
    pipx ensurepath
fi

if ask "2/4 · ¿Bloquear los módulos pn533 para que pcscd pueda usar el ACR122U (usa sudo)?"; then
    printf 'blacklist pn533_usb\nblacklist pn533\nblacklist nfc\n' | sudo tee /etc/modprobe.d/blacklist-keyforge.conf >/dev/null
    sudo modprobe -r pn533_usb pn533 nfc 2>/dev/null || true
    echo "Módulos bloqueados. Desenchufa y vuelve a enchufar el lector."
fi

if ask "3/4 · ¿Dar a tu usuario acceso al puerto serie de la cerradura (grupo dialout, usa sudo)?"; then
    sudo usermod -aG dialout "$USER"
    echo "Hecho. Cierra la sesión y vuelve a entrar para que se aplique."
fi

if ask "4/4 · ¿Instalar KeyForge con pipx (comando 'keyforge')?"; then
    pipx install --force ".[lector]"
fi

echo
echo "Listo. Pruebas rápidas:"
echo "  keyforge --device sim gui     # modo demo, sin hardware"
echo "  pcsc_scan                     # comprueba que se ve el ACR122U"
echo "  keyforge read                 # lectura real"
