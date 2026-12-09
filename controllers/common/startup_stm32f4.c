#include <stdint.h>

extern uint32_t _estack;
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss;

extern int main(void);
extern void SysTick_Handler(void);
extern void CAN1_RX0_IRQHandler(void);
extern void USART2_IRQHandler(void);

void Reset_Handler(void);
void Default_Handler(void) {
    while (1) {}
}

__attribute__((weak)) void SysTick_Handler(void) {}
__attribute__((weak)) void CAN1_RX0_IRQHandler(void) {}
__attribute__((weak)) void USART2_IRQHandler(void) {}

__attribute__((section(".isr_vector")))
const uint32_t vector_table[64] = {
    (uint32_t)&_estack,            /* 0: Initial MSP */
    (uint32_t)Reset_Handler,       /* 1: Reset */
    (uint32_t)Default_Handler,     /* 2: NMI */
    (uint32_t)Default_Handler,     /* 3: HardFault */
    (uint32_t)Default_Handler,     /* 4: MemManage */
    (uint32_t)Default_Handler,     /* 5: BusFault */
    (uint32_t)Default_Handler,     /* 6: UsageFault */
    0, 0, 0, 0,
    (uint32_t)Default_Handler,     /* 11: SVCall */
    (uint32_t)Default_Handler,     /* 12: DebugMon */
    0,
    (uint32_t)Default_Handler,     /* 14: PendSV */
    (uint32_t)SysTick_Handler,     /* 15: SysTick */
    /* External IRQs 0..19 */
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)CAN1_RX0_IRQHandler, /* 36 (IRQ 20): CAN1_RX0 */
    /* External IRQs 21..37 */
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)Default_Handler,
    (uint32_t)USART2_IRQHandler,   /* 54 (IRQ 38): USART2 */
    /* External IRQs 39..47 */
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler, (uint32_t)Default_Handler,
    (uint32_t)Default_Handler
};

void Reset_Handler(void) {
    uint32_t *src = &_sidata;
    uint32_t *dst = &_sdata;
    while (dst < &_edata) {
        *dst++ = *src++;
    }
    dst = &_sbss;
    while (dst < &_ebss) {
        *dst++ = 0U;
    }

    (void)main();
    while (1) {}
}
