#include "stm32f4_hal.h"
#include "stm32f4_regs.h"

volatile uint32_t g_systick_ms = 0U;

#define SRCS_UART_RX_BUF_SIZE 256U
static volatile uint8_t  g_uart_rx_buf[SRCS_UART_RX_BUF_SIZE];
static volatile uint16_t g_uart_rx_head = 0U;
static volatile uint16_t g_uart_rx_tail = 0U;

#define SRCS_CAN_RX_RING_SIZE 32U
static srcs_can_frame_t g_can_rx_ring[SRCS_CAN_RX_RING_SIZE];
static volatile uint8_t g_can_rx_head = 0U;
static volatile uint8_t g_can_rx_tail = 0U;

void SysTick_Handler(void) {
    g_systick_ms++;
}

void USART2_IRQHandler(void) {
    uint32_t sr = USART2_SR;
    while ((sr & (1U << 5)) != 0U) {
        uint8_t b = (uint8_t)(USART2_DR & 0xFFU);
        uint16_t next = (uint16_t)((g_uart_rx_head + 1U) & (SRCS_UART_RX_BUF_SIZE - 1U));
        if (next != g_uart_rx_tail) {
            g_uart_rx_buf[g_uart_rx_head] = b;
            g_uart_rx_head = next;
        }
        sr = USART2_SR;
    }
    if ((sr & (1U << 3)) != 0U) {
        (void)USART2_DR;
    }
}

static void can1_drain_fifo0_to_ring(void) {
    while ((CAN1_RF0R & 0x3U) != 0U) {
        uint32_t rir = CAN1_RI0R;
        uint32_t rdtr = CAN1_RDT0R;
        uint32_t rdl = CAN1_RDL0R;
        uint32_t rdh = CAN1_RDH0R;
        CAN1_RF0R = (1U << 5); /* RFOM0 release FIFO 0 output mailbox */

        uint8_t next = (uint8_t)((g_can_rx_head + 1U) & (SRCS_CAN_RX_RING_SIZE - 1U));
        if (next != g_can_rx_tail) {
            srcs_can_frame_t *f = &g_can_rx_ring[g_can_rx_head];
            f->id = (rir >> 21) & 0x7FFU;
            f->dlc = (uint8_t)(rdtr & 0xFU);
            if (f->dlc > 8U) {
                f->dlc = 8U;
            }
            f->data[0] = (uint8_t)(rdl & 0xFFU);
            f->data[1] = (uint8_t)((rdl >> 8) & 0xFFU);
            f->data[2] = (uint8_t)((rdl >> 16) & 0xFFU);
            f->data[3] = (uint8_t)((rdl >> 24) & 0xFFU);
            f->data[4] = (uint8_t)(rdh & 0xFFU);
            f->data[5] = (uint8_t)((rdh >> 8) & 0xFFU);
            f->data[6] = (uint8_t)((rdh >> 16) & 0xFFU);
            f->data[7] = (uint8_t)((rdh >> 24) & 0xFFU);
            g_can_rx_head = next;
        }
    }
}

void CAN1_RX0_IRQHandler(void) {
    can1_drain_fifo0_to_ring();
}

void hal_init_clocks_and_uart(void) {
    /* Enable GPIOA, GPIOD, CRC, ETH, CAN1, USART2, TIM2, RNG clocks */
    RCC_AHB1ENR |= (1U << 0) | (1U << 3) | (1U << 12) | (1U << 25);
    RCC_AHB2ENR |= (1U << 6);
    RCC_APB1ENR |= (1U << 0) | (1U << 17) | (1U << 25);

    /* Configure PD12 (UserLED) as output */
    GPIOD_MODER &= ~(3U << (12U * 2U));
    GPIOD_MODER |= (1U << (12U * 2U));

    /* Configure PA0 (UserButton) as input */
    GPIOA_MODER &= ~(3U << 0U);

    /* Configure USART2 (115200 baud approx, TX+RX+RXNEIE enable) */
    USART2_BRR = 0x16DU;
    USART2_CR1 = (1U << 13) | (1U << 5) | (1U << 3) | (1U << 2);
    NVIC_ISER1 = (1U << (38U - 32U)); /* Enable USART2 IRQ 38 */

    /* Configure TIM2 as 1 kHz free-running micro-timer */
    TIM2_PSC = 9999U;
    TIM2_ARR = 0xFFFFFFFFU;
    TIM2_CR1 = 1U;

    /* Enable RNG */
    RNG_CR |= (1U << 2);
}

void hal_uart_putc(char c) {
    while ((USART2_SR & (1U << 7)) == 0U) {}
    USART2_DR = (uint32_t)(uint8_t)c;
}

void hal_uart_puts(const char *s) {
    if (!s) {
        return;
    }
    while (*s) {
        hal_uart_putc(*s++);
    }
}

void hal_uart_put_hex32(uint32_t v) {
    static const char hex[] = "0123456789ABCDEF";
    hal_uart_puts("0x");
    for (int i = 7; i >= 0; --i) {
        hal_uart_putc(hex[(v >> ((uint32_t)i * 4U)) & 0xFU]);
    }
}

void hal_uart_put_dec(uint32_t v) {
    char buf[12];
    int idx = 0;
    if (v == 0U) {
        hal_uart_putc('0');
        return;
    }
    while (v > 0U && idx < 11) {
        buf[idx++] = (char)('0' + (v % 10U));
        v /= 10U;
    }
    while (idx > 0) {
        hal_uart_putc(buf[--idx]);
    }
}

bool hal_uart_try_getc(char *out_c) {
    if (!out_c) {
        return false;
    }
    if (g_uart_rx_tail != g_uart_rx_head) {
        *out_c = (char)g_uart_rx_buf[g_uart_rx_tail];
        g_uart_rx_tail = (uint16_t)((g_uart_rx_tail + 1U) & (SRCS_UART_RX_BUF_SIZE - 1U));
        return true;
    }
    if ((USART2_SR & (1U << 5)) != 0U) {
        *out_c = (char)(USART2_DR & 0xFFU);
        return true;
    }
    return false;
}

void hal_led_set(bool on) {
    if (on) {
        GPIOD_BSRR = (1U << 12);
    } else {
        GPIOD_BSRR = (1U << (12U + 16U));
    }
}

void hal_led_toggle(void) {
    if ((GPIOD_ODR & (1U << 12)) != 0U) {
        hal_led_set(false);
    } else {
        hal_led_set(true);
    }
}

bool hal_button_pressed(void) {
    return (GPIOA_IDR & 1U) != 0U;
}

int hal_can_init(void) {
    uint32_t guard = 100000U;
    CAN1_MCR &= ~(1U << 1); /* Exit SLEEP */
    CAN1_MCR |= (1U << 0);  /* Enter INRQ */
    while (((CAN1_MSR & (1U << 0)) == 0U) && guard-- > 0U) {}
    if (guard == 0U) {
        return -1;
    }

    CAN1_BTR = 0x001C0003U; /* 500 kbps nominal */
    CAN1_MCR &= ~(1U << 0); /* Leave INRQ -> Normal mode */
    guard = 100000U;
    while (((CAN1_MSR & (1U << 0)) != 0U) && guard-- > 0U) {}
    if (guard == 0U) {
        return -2;
    }

    /* Filter bank 0: 32-bit mask mode, accept all standard frames into FIFO 0 */
    CAN1_FMR |= 1U;
    CAN1_FA1R &= ~1U;
    CAN1_FS1R |= 1U;
    CAN1_F0R1 = 0U;
    CAN1_F0R2 = 0U;
    CAN1_FA1R |= 1U;
    CAN1_FMR &= ~1U;

    /* Enable FIFO 0 message pending interrupt (FMPIE0) -> NVIC IRQ 20 */
    CAN1_IER |= (1U << 1);
    NVIC_ISER0 = (1U << 20U);
    return 0;
}

int hal_can_send(const srcs_can_frame_t *frame) {
    if (!frame || frame->dlc > 8U || frame->id > 0x7FFU) {
        return -1;
    }
    uint32_t guard = 50000U;
    while (((CAN1_TSR & (1U << 26)) == 0U) && guard > 0U) {
        guard--;
    }
    if ((CAN1_TSR & (1U << 26)) == 0U) {
        return -2; /* TX Mailbox 0 busy after bounded wait */
    }
    uint32_t dl = ((uint32_t)frame->data[0]) |
                  ((uint32_t)frame->data[1] << 8) |
                  ((uint32_t)frame->data[2] << 16) |
                  ((uint32_t)frame->data[3] << 24);
    uint32_t dh = ((uint32_t)frame->data[4]) |
                  ((uint32_t)frame->data[5] << 8) |
                  ((uint32_t)frame->data[6] << 16) |
                  ((uint32_t)frame->data[7] << 24);

    CAN1_TDT0R = (uint32_t)frame->dlc;
    CAN1_TDL0R = dl;
    CAN1_TDH0R = dh;
    CAN1_TI0R = ((frame->id & 0x7FFU) << 21) | 1U; /* TXRQ = 1 */
    return 0;
}

int hal_can_recv(srcs_can_frame_t *frame) {
    if (!frame) {
        return -1;
    }
    if (g_can_rx_tail == g_can_rx_head) {
        __asm__ volatile("cpsid i" ::: "memory");
        can1_drain_fifo0_to_ring();
        __asm__ volatile("cpsie i" ::: "memory");
        if (g_can_rx_tail == g_can_rx_head) {
            return 0; /* Empty */
        }
    }
    *frame = g_can_rx_ring[g_can_rx_tail];
    g_can_rx_tail = (uint8_t)((g_can_rx_tail + 1U) & (SRCS_CAN_RX_RING_SIZE - 1U));
    return 1;
}

uint32_t hal_rng_read32(void) {
    uint32_t guard = 10000U;
    while (((RNG_SR & 1U) == 0U) && guard-- > 0U) {}
    return RNG_DR;
}

uint32_t hal_crc32_word(uint32_t word, bool reset) {
    if (reset) {
        CRC_CR = 1U;
    }
    CRC_DR = word;
    return CRC_DR;
}

uint16_t hal_eth_phy_read(uint8_t phy_addr, uint8_t reg_addr) {
    uint32_t guard = 10000U;
    ETH_MACMIIAR = ((uint32_t)(phy_addr & 0x1FU) << 11) |
                   ((uint32_t)(reg_addr & 0x1FU) << 6) |
                   (1U << 0); /* MB = 1 (Read) */
    while (((ETH_MACMIIAR & 1U) != 0U) && guard-- > 0U) {}
    return (uint16_t)(ETH_MACMIIDR & 0xFFFFU);
}

void hal_systick_init_1khz(void) {
    /* STM32F4 Renode NVIC systickFrequency = 72 MHz -> 72000 ticks per 1 ms */
    SYST_RVR = 72000U - 1U;
    SYST_CVR = 0U;
    SYST_CSR = 0x7U; /* Enable, TickInt, Processor Clock */
}

uint32_t hal_ticks_ms(void) {
    return g_systick_ms;
}
