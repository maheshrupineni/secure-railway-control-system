#include "../../controllers/common/stm32f4_hal.h"
#include "../../controllers/common/stm32f4_regs.h"
#include "../crypto/crypto_keys.h"
#include "secure_boot.h"

#define APP_SLOT_BASE      0x08008000U
#define APP_REGION_BYTES   0x001F8000U
#define EXPECTED_ECU_ID    0U /* 0 accepts any ECU target signed by Root key */
#define MIN_ANTI_ROLLBACK  1U

static void jump_to_application(uint32_t vector_table_addr) {
    uint32_t app_sp = *(volatile uint32_t *)(vector_table_addr);
    uint32_t app_reset = *(volatile uint32_t *)(vector_table_addr + 4U);

    SCB_VTOR = vector_table_addr;
    __asm__ volatile(
        "msr msp, %0\n"
        "bx %1\n"
        :
        : "r"(app_sp), "r"(app_reset)
        : "memory");
}

int main(void) {
    hal_init_clocks_and_uart();
    hal_uart_puts("[BOOT] STM32F4 Secure Bootloader v1.0\r\n");
    hal_uart_puts("[BOOT] Checking app header at 0x08008000...\r\n");

    const uint8_t *slot = (const uint8_t *)APP_SLOT_BASE;
    srcs_boot_status_t st = srcs_secure_boot_verify(
        slot,
        APP_REGION_BYTES,
        EXPECTED_ECU_ID,
        MIN_ANTI_ROLLBACK,
        SRCS_ROOT_FW_PUBKEY);

    if (st == SRCS_BOOT_OK) {
        const srcs_fw_header_t *hdr = (const srcs_fw_header_t *)slot;
        hal_led_set(true);
        hal_uart_puts("[BOOT] STATUS=");
        hal_uart_puts(srcs_boot_status_str(st));
        hal_uart_puts(" fw_ver=");
        hal_uart_put_dec(hdr->fw_version);
        hal_uart_puts(" size=");
        hal_uart_put_dec(hdr->image_size);
        hal_uart_puts("\r\n");
        hal_uart_puts("[BOOT] Jumping to verified application...\r\n");
        jump_to_application(APP_SLOT_BASE + hdr->entry_offset);
    } else {
        hal_led_set(false);
        hal_uart_puts("[BOOT] SECURITY_LOCKDOWN STATUS=");
        hal_uart_puts(srcs_boot_status_str(st));
        hal_uart_puts("\r\n");
        while (1) {
            __asm__ volatile("wfi");
        }
    }
    return 0;
}
