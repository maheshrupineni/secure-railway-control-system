#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOST_BUILD="$ROOT_DIR/build/host"
FW_BUILD="$ROOT_DIR/build/firmware"
CERT_DIR="$ROOT_DIR/build/certs"

mkdir -p "$HOST_BUILD" "$FW_BUILD" "$CERT_DIR" "$ROOT_DIR/build/reports"

python3 "$ROOT_DIR/scripts/generate_source_manifest.py" --output "$ROOT_DIR/build/reports/SOURCE_SHA256.json"
echo "[0/4] Generating ephemeral educational demo keys (never committed)..."
python3 "$ROOT_DIR/scripts/generate_demo_keys.py" --output "$ROOT_DIR/security/crypto/crypto_keys.h"

echo "[1/4] Configuring & building host C/C++ targets via CMake + Ninja..."
OPENSSL_ROOT="${OPENSSL_ROOT_DIR:-/opt/homebrew/opt/openssl@3}"
cmake -S "$ROOT_DIR" -B "$HOST_BUILD" -G Ninja \
  -DOPENSSL_ROOT_DIR="$OPENSSL_ROOT" \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "$HOST_BUILD"

echo "[2/4] Generating local TLS 1.3 certificates..."
python3 "$ROOT_DIR/scripts/generate_certs.py" --out-dir "$CERT_DIR"

echo "[3/4] Compiling & linking ARM Cortex-M4/M7 firmware ELFs..."
CLANG="${CLANG_BIN:-clang}"
LINKER="$ROOT_DIR/scripts/arm_elf_link.py"
OBJCOPY="${ARM_OBJCOPY:-/opt/homebrew/opt/binutils/bin/objcopy}"
if [ ! -x "$OBJCOPY" ]; then
  OBJCOPY="$(command -v arm-none-eabi-objcopy || command -v llvm-objcopy || command -v objcopy)"
fi

CFLAGS_M4=(
  --target=arm-none-eabi -mcpu=cortex-m4 -mthumb -mfloat-abi=soft
  -ffreestanding -nostdlib -fno-unwind-tables -fno-asynchronous-unwind-tables
  -Os -Wall -Wextra -I"$ROOT_DIR"
)

COMMON_SRCS=(
  "$ROOT_DIR/controllers/common/startup_stm32f4.c"
  "$ROOT_DIR/controllers/common/aeabi_builtins.c"
  "$ROOT_DIR/controllers/common/stm32f4_hal.c"
  "$ROOT_DIR/controllers/common/rtos_kernel.c"
  "$ROOT_DIR/controllers/common/sensors.c"
  "$ROOT_DIR/security/crypto/sha256.c"
  "$ROOT_DIR/communication/can_protocol.c"
)

build_ecu_elf() {
  local name="$1"
  local flash_origin="$2"
  shift 2
  local objs=()
  local idx=0
  for src in "$@"; do
    local obj="$FW_BUILD/${name}_${idx}.o"
    "$CLANG" "${CFLAGS_M4[@]}" -c "$src" -o "$obj"
    objs+=("$obj")
    idx=$((idx + 1))
  done
  python3 "$LINKER" --flash-origin "$flash_origin" -o "$FW_BUILD/${name}.elf" "${objs[@]}"
  echo "  Built $FW_BUILD/${name}.elf"
}

build_ecu_elf traction_ecu 0x08000000 \
  "${COMMON_SRCS[@]}" \
  "$ROOT_DIR/controllers/traction/traction_logic.c" \
  "$ROOT_DIR/controllers/traction/main_stm32f4.c"

build_ecu_elf braking_ecu 0x08000000 \
  "${COMMON_SRCS[@]}" \
  "$ROOT_DIR/controllers/braking/braking_logic.c" \
  "$ROOT_DIR/controllers/braking/main_stm32f4.c"

build_ecu_elf door_ecu 0x08000000 \
  "${COMMON_SRCS[@]}" \
  "$ROOT_DIR/controllers/door/door_logic.c" \
  "$ROOT_DIR/controllers/door/main_stm32f4.c"

build_ecu_elf diag_ecu 0x08000000 \
  "${COMMON_SRCS[@]}" \
  "$ROOT_DIR/controllers/diagnostics/diag_logic.c" \
  "$ROOT_DIR/controllers/diagnostics/main_stm32f4.c"

# Build STM32F4 Secure Bootloader at 0x08000000
build_ecu_elf bootloader_stm32f4 0x08000000 \
  "$ROOT_DIR/controllers/common/startup_stm32f4.c" \
  "$ROOT_DIR/controllers/common/aeabi_builtins.c" \
  "$ROOT_DIR/controllers/common/stm32f4_hal.c" \
  "$ROOT_DIR/security/crypto/sha256.c" \
  "$ROOT_DIR/security/crypto/ed25519.c" \
  "$ROOT_DIR/security/bootloader/secure_boot.c" \
  "$ROOT_DIR/security/bootloader/bootloader_main.c"

# Build Traction App linked at 0x08008100 (256B header sits at 0x08008000)
build_ecu_elf traction_app 0x08008100 \
  "${COMMON_SRCS[@]}" \
  "$ROOT_DIR/controllers/traction/traction_logic.c" \
  "$ROOT_DIR/controllers/traction/main_stm32f4.c"

"$OBJCOPY" -O binary "$FW_BUILD/traction_app.elf" "$FW_BUILD/traction_app.bin"
python3 "$ROOT_DIR/scripts/sign_firmware.py" \
  --signer "$HOST_BUILD/srcs_fw_signer" \
  --input "$FW_BUILD/traction_app.bin" \
  --output "$FW_BUILD/traction_app_signed.bin" \
  --ecu 2 --ver 1
python3 "$ROOT_DIR/scripts/sign_firmware.py" \
  --signer "$HOST_BUILD/srcs_fw_signer" \
  --input "$FW_BUILD/traction_app.bin" \
  --output "$FW_BUILD/traction_app_tampered.bin" \
  --ecu 2 --ver 1 --tamper

# Build STM32H7 CAN FD Demonstrator ELF
CFLAGS_M7=(
  --target=arm-none-eabi -mcpu=cortex-m7 -mthumb -mfloat-abi=soft
  -ffreestanding -nostdlib -fno-unwind-tables -fno-asynchronous-unwind-tables
  -Os -Wall -Wextra -I"$ROOT_DIR"
)
"$CLANG" "${CFLAGS_M7[@]}" -c "$ROOT_DIR/controllers/stm32h7_canfd/main_stm32h7.c" -o "$FW_BUILD/stm32h7_canfd.o"
python3 "$LINKER" --flash-origin 0x08000000 -o "$FW_BUILD/stm32h7_canfd.elf" "$FW_BUILD/stm32h7_canfd.o"
echo "  Built $FW_BUILD/stm32h7_canfd.elf"

echo "[4/4] Build complete."
