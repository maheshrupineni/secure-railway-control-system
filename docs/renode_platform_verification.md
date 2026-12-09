# Renode 1.17.1 Platform & Peripheral Verification Report

> **Educational Demonstrator Notice**: This project is an educational railway software and cybersecurity demonstrator. It is **not** a certified railway control system and does not claim SIL certification or suitability for operational railway deployment.

## 1. Host Environment Inspected
- **Host OS**: macOS (`arm64`, Apple Silicon)
- **Renode**: `1.17.1` (`/opt/homebrew/bin/renode`, `.NET 10.0.15` runtime)
- **Compiler & Build Tools**: Apple Clang `21.0.0` (`--target=arm-none-eabi` supported for object generation), CMake `4.5.1`, Ninja `1.13.2`, GNU Binutils (`objcopy`, `readelf`, `objdump` in `/opt/homebrew/opt/binutils/bin/`), OpenSSL 3 (`/opt/homebrew/opt/openssl@3`), Python `3.15.2`.
- **Toolchain Limitation Observed**: `arm-none-eabi-gcc` and `ld.lld` are not installed by default on this host. Bare-metal ARM Cortex-M4/M7 ELFs are compiled with Apple Clang (`--target=arm-none-eabi -mcpu=cortex-m4/-mcpu=cortex-m7 -mthumb -ffreestanding -nostdlib`) and statically linked using [`scripts/arm_elf_link.py`](../scripts/arm_elf_link.py).

## 2. Inspected Renode Platform Files
1. `/opt/homebrew/Cellar/renode/1.17.1/libexec/platforms/boards/stm32f4_discovery.repl`
   - Includes `platforms/cpus/stm32f4.repl`.
   - Adds `UserButton: Miscellaneous.Button @ gpioPortA` (`gpioPortA@0`) and `UserLED: Miscellaneous.LED @ gpioPortD` (`gpioPortD` pin 12).
2. `/opt/homebrew/Cellar/renode/1.17.1/libexec/platforms/boards/stm32f4_discovery-bb.repl`
   - Adds `phy: Network.EthernetPhysicalLayer @ ethernet 0` and `phy1 @ ethernet 1` (not present in base `stm32f4_discovery.repl`).
3. `/opt/homebrew/Cellar/renode/1.17.1/libexec/platforms/cpus/stm32f4.repl`
   - Verified peripherals instantiated by Renode 1.17.1:
     - **CPU**: `CPU.CortexM` (`cortex-m4`), `nvic` (`systickFrequency: 72000000`), `flash` (`0x08000000`, 2 MB), `sram` (`0x20000000`, 256 KB), `flash_controller` (`STM32F4_FlashController`).
     - **CAN (Classic CAN 2.0A/2.0B)**: `can1: CAN.STMCAN @ sysbus <0x40006400, +0x400>`, `can2: CAN.STMCAN @ sysbus <0x40006800, +0x400>` (`master: can1`). Connectable via `emulation CreateCANHub "canHub"`.
     - **CAN FD**: **NOT supported on STM32F4** (`STMCAN` is classic bxCAN, max 8-byte payload).
     - **UART**: `usart1`, `usart2`, `usart3`, `uart4`, `uart5` (`UART.STM32_UART`). `usart2` is at `0x40004400`.
     - **GPIO**: `gpioPortA`–`gpioPortK` (`GPIOPort.STM32_GPIOPort`) + `exti` (`STM32F4_EXTI`).
     - **Timers**: `timer1`–`timer14` (`Timers.STM32_Timer`), `iwdg` (`STM32_IndependentWatchdog`), `rtc` (`STM32F4_RTC`).
     - **Ethernet**: `ethernet: Network.SynopsysEthernetMAC @ sysbus 0x40028000` (requires `stm32f4_discovery-bb.repl` for MDIO PHY).
     - **Crypto / Entropy / Integrity**: `rng: Miscellaneous.STM32_RNG @ sysbus 0x50060800`, `crc: CRC.STM32_CRC @ sysbus 0x40023000`. **No hardware AES or SHA peripheral** exists in `stm32f4.repl`, so SHA-256, HMAC-SHA256, and Ed25519 execute in software.
     - **ADC**: **Not defined** in `stm32f4.repl`.
4. `/opt/homebrew/Cellar/renode/1.17.1/libexec/platforms/cpus/stm32h7.repl` & `platforms/boards/stm32h7_renode_reference_platform.repl`
   - Verified `fdcan1: CAN.MCAN @ sysbus 0x4000A000` with `canMessageRAM @ <0x4000AC00, +0x2800>`. Used in `simulation/stm32h7_canfd.resc` to demonstrate genuine ISO 11898-1 CAN FD (64-byte frames, `FDF=1`, `BRS=1`).

## 3. Simulator Capability Boundaries
- `emulation LogCANTraffic` in Renode requires Wireshark installed; automated HIL tests instead capture decoded CAN traffic and security events via `diag_ecu` over `CreateServerSocketTerminal`.
- Renode macOS `CreateTap` requires privileged virtual network interfaces; multi-node Ethernet switching uses `emulation CreateSwitch` inside Renode and OpenSSL TLS 1.3 TCP sockets on the host Linux/POSIX CTCU & MQTT broker.
- Upstream FreeRTOS kernel sources are not bundled; STM32F4 ECUs use `controllers/common/rtos_kernel.c`, an educational deterministic priority/tick task scheduler implementing a FreeRTOS-inspired API subset (`xTaskCreate`, `xQueueCreate`, `xQueueSend`, `xQueueReceive`, `vTaskStartScheduler`).
