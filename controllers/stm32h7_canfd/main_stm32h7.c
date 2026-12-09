/*
 * STM32H7 CAN FD (CAN.MCAN @ 0x4000A000) Demonstrator Firmware for Renode.
 * Demonstrates ISO 11898-1 CAN FD (64-byte payload, FDF + BRS) initialization
 * and authenticated frame emission on platforms that natively model CAN FD
 * (stm32h7_renode_reference_platform.repl), contrasted with STM32F4 bxCAN.
 */
#include <stdint.h>

extern uint32_t _estack;
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss;

void Reset_Handler(void);
void Default_Handler(void) { while (1) {} }

__attribute__((section(".isr_vector")))
const uint32_t vector_table[16] = {
    (uint32_t)&_estack,
    (uint32_t)Reset_Handler,
    (uint32_t)Default_Handler,
    (uint32_t)Default_Handler,
};

/* STM32H7 USART2 (UART.STM32F7_USART @ 0x40004400) */
#define H7_USART2_CR1 (*(volatile uint32_t *)0x40004400U)
#define H7_USART2_BRR (*(volatile uint32_t *)0x4000440CU)
#define H7_USART2_ISR (*(volatile uint32_t *)0x4000441CU)
#define H7_USART2_TDR (*(volatile uint32_t *)0x40004428U)

/* STM32H7 FDCAN1 (CAN.MCAN @ 0x4000A000) & Message RAM (0x4000AC00) */
#define FDCAN1_CCCR   (*(volatile uint32_t *)0x4000A018U)
#define FDCAN1_NBTP   (*(volatile uint32_t *)0x4000A01CU)
#define FDCAN1_DBTP   (*(volatile uint32_t *)0x4000A00CU)
#define FDCAN1_TXBC   (*(volatile uint32_t *)0x4000A0C0U)
#define FDCAN1_TXBAR  (*(volatile uint32_t *)0x4000A0D0U)
#define FDCAN1_RXF0S  (*(volatile uint32_t *)0x4000A0A4U)
#define FDCAN1_RXF0A  (*(volatile uint32_t *)0x4000A0A8U)
#define FDCAN1_RXF0C  (*(volatile uint32_t *)0x4000A0A0U)
#define FDCAN_MSGRAM  ((volatile uint32_t *)0x4000AC00U)

static void h7_uart_puts(const char *s) {
    while (*s) {
        while ((H7_USART2_ISR & (1U << 7)) == 0U) {}
        H7_USART2_TDR = (uint32_t)(uint8_t)(*s++);
    }
}

void Reset_Handler(void) {
    uint32_t *src = &_sidata, *dst = &_sdata;
    while (dst < &_edata) *dst++ = *src++;
    dst = &_sbss;
    while (dst < &_ebss) *dst++ = 0U;

    H7_USART2_BRR = 0x43DU;
    H7_USART2_CR1 = (1U << 0) | (1U << 3) | (1U << 2);

    h7_uart_puts("[H7_FDCAN] STM32H7 CAN.MCAN CAN FD Node Booted\r\n");

    /* Enter INIT + CCE + FDOE + BRSE */
    FDCAN1_CCCR = (1U << 0); /* INIT */
    while ((FDCAN1_CCCR & 1U) == 0U) {}
    FDCAN1_CCCR |= (1U << 1) | (1U << 8) | (1U << 9); /* CCE | FDOE | BRSE */

    FDCAN1_NBTP = 0x06000A03U;
    FDCAN1_DBTP = 0x00000A33U;
    /* Configure TX Buffer at offset 0x100 bytes (64 words) & RX FIFO0 at offset 0x000 */
    FDCAN1_RXF0C = (4U << 16) | 0x0000U;
    FDCAN1_TXBC  = (2U << 24) | 0x0100U;

    FDCAN1_CCCR &= ~(1U << 0); /* Leave INIT */
    while ((FDCAN1_CCCR & 1U) != 0U) {}

    /* Build a 64-byte CAN FD frame (DLC=15, FDF=1, BRS=1, ID=0x210) in TX Buffer 0 */
    volatile uint32_t *txb0 = &FDCAN_MSGRAM[0x100U / 4U];
    txb0[0] = (0x210U << 18);              /* T0: Standard ID 0x210 */
    txb0[1] = (15U << 16) | (1U << 21) | (1U << 20); /* T1: DLC=15 (64B), FDF=1, BRS=1 */
    for (uint32_t w = 0; w < 16U; ++w) {
        txb0[2U + w] = 0x5241494CU ^ w;
    }
    FDCAN1_TXBAR = 1U;
    h7_uart_puts("[H7_FDCAN] TX 64-byte CAN FD frame (ID=0x210 FDF=1 BRS=1 DLC=15)\r\n");

    while (1) {
        if ((FDCAN1_RXF0S & 0x7FU) > 0U) {
            h7_uart_puts("[H7_FDCAN] RX CAN FD frame received\r\n");
            FDCAN1_RXF0A = 0U;
        }
        __asm__ volatile("wfi");
    }
}
