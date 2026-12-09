#ifndef SRCS_STM32F4_HAL_H
#define SRCS_STM32F4_HAL_H

#include "../../communication/can_protocol.h"
#include <stdbool.h>
#include <stdint.h>

void hal_init_clocks_and_uart(void);
void hal_uart_putc(char c);
void hal_uart_puts(const char *s);
void hal_uart_put_hex32(uint32_t v);
void hal_uart_put_dec(uint32_t v);
bool hal_uart_try_getc(char *out_c);

void hal_led_set(bool on);
void hal_led_toggle(void);
bool hal_button_pressed(void);

int  hal_can_init(void);
int  hal_can_send(const srcs_can_frame_t *frame);
int  hal_can_recv(srcs_can_frame_t *frame);

uint32_t hal_rng_read32(void);
uint32_t hal_crc32_word(uint32_t word, bool reset);
uint16_t hal_eth_phy_read(uint8_t phy_addr, uint8_t reg_addr);

void hal_systick_init_1khz(void);
uint32_t hal_ticks_ms(void);

#endif /* SRCS_STM32F4_HAL_H */
