#ifndef SRCS_STM32F4_REGS_H
#define SRCS_STM32F4_REGS_H

#include <stdint.h>

/* Cortex-M4 Core Peripherals */
#define SCB_VTOR        (*(volatile uint32_t *)0xE000ED08U)
#define SCB_CPACR       (*(volatile uint32_t *)0xE000ED88U)
#define SYST_CSR        (*(volatile uint32_t *)0xE000E010U)
#define SYST_RVR        (*(volatile uint32_t *)0xE000E014U)
#define SYST_CVR        (*(volatile uint32_t *)0xE000E018U)
#define NVIC_ISER0      (*(volatile uint32_t *)0xE000E100U)
#define NVIC_ISER1      (*(volatile uint32_t *)0xE000E104U)

/* RCC (0x40023800) */
#define RCC_BASE        0x40023800U
#define RCC_AHB1ENR     (*(volatile uint32_t *)(RCC_BASE + 0x30U))
#define RCC_AHB2ENR     (*(volatile uint32_t *)(RCC_BASE + 0x34U))
#define RCC_APB1ENR     (*(volatile uint32_t *)(RCC_BASE + 0x40U))

/* GPIOA (0x40020000) & GPIOD (0x40020C00) */
#define GPIOA_BASE      0x40020000U
#define GPIOA_MODER     (*(volatile uint32_t *)(GPIOA_BASE + 0x00U))
#define GPIOA_IDR       (*(volatile uint32_t *)(GPIOA_BASE + 0x10U))

#define GPIOD_BASE      0x40020C00U
#define GPIOD_MODER     (*(volatile uint32_t *)(GPIOD_BASE + 0x00U))
#define GPIOD_ODR       (*(volatile uint32_t *)(GPIOD_BASE + 0x14U))
#define GPIOD_BSRR      (*(volatile uint32_t *)(GPIOD_BASE + 0x18U))

/* USART2 (0x40004400) */
#define USART2_BASE     0x40004400U
#define USART2_SR       (*(volatile uint32_t *)(USART2_BASE + 0x00U))
#define USART2_DR       (*(volatile uint32_t *)(USART2_BASE + 0x04U))
#define USART2_BRR      (*(volatile uint32_t *)(USART2_BASE + 0x08U))
#define USART2_CR1      (*(volatile uint32_t *)(USART2_BASE + 0x0CU))

/* CAN1 (STMCAN bxCAN at 0x40006400) */
#define CAN1_BASE       0x40006400U
#define CAN1_MCR        (*(volatile uint32_t *)(CAN1_BASE + 0x000U))
#define CAN1_MSR        (*(volatile uint32_t *)(CAN1_BASE + 0x004U))
#define CAN1_TSR        (*(volatile uint32_t *)(CAN1_BASE + 0x008U))
#define CAN1_RF0R       (*(volatile uint32_t *)(CAN1_BASE + 0x00CU))
#define CAN1_IER        (*(volatile uint32_t *)(CAN1_BASE + 0x014U))
#define CAN1_BTR        (*(volatile uint32_t *)(CAN1_BASE + 0x01CU))
#define CAN1_TI0R       (*(volatile uint32_t *)(CAN1_BASE + 0x180U))
#define CAN1_TDT0R      (*(volatile uint32_t *)(CAN1_BASE + 0x184U))
#define CAN1_TDL0R      (*(volatile uint32_t *)(CAN1_BASE + 0x188U))
#define CAN1_TDH0R      (*(volatile uint32_t *)(CAN1_BASE + 0x18CU))
#define CAN1_RI0R       (*(volatile uint32_t *)(CAN1_BASE + 0x1B0U))
#define CAN1_RDT0R      (*(volatile uint32_t *)(CAN1_BASE + 0x1B4U))
#define CAN1_RDL0R      (*(volatile uint32_t *)(CAN1_BASE + 0x1B8U))
#define CAN1_RDH0R      (*(volatile uint32_t *)(CAN1_BASE + 0x1BCU))
#define CAN1_FMR        (*(volatile uint32_t *)(CAN1_BASE + 0x200U))
#define CAN1_FS1R       (*(volatile uint32_t *)(CAN1_BASE + 0x20CU))
#define CAN1_FA1R       (*(volatile uint32_t *)(CAN1_BASE + 0x21CU))
#define CAN1_F0R1       (*(volatile uint32_t *)(CAN1_BASE + 0x240U))
#define CAN1_F0R2       (*(volatile uint32_t *)(CAN1_BASE + 0x244U))

/* TIM2 (0x40000000) */
#define TIM2_BASE       0x40000000U
#define TIM2_CR1        (*(volatile uint32_t *)(TIM2_BASE + 0x00U))
#define TIM2_PSC        (*(volatile uint32_t *)(TIM2_BASE + 0x28U))
#define TIM2_ARR        (*(volatile uint32_t *)(TIM2_BASE + 0x2CU))
#define TIM2_CNT        (*(volatile uint32_t *)(TIM2_BASE + 0x24U))

/* RNG (0x50060800) */
#define RNG_BASE        0x50060800U
#define RNG_CR          (*(volatile uint32_t *)(RNG_BASE + 0x00U))
#define RNG_SR          (*(volatile uint32_t *)(RNG_BASE + 0x04U))
#define RNG_DR          (*(volatile uint32_t *)(RNG_BASE + 0x08U))

/* CRC (0x40023000) */
#define CRC_BASE        0x40023000U
#define CRC_DR          (*(volatile uint32_t *)(CRC_BASE + 0x00U))
#define CRC_CR          (*(volatile uint32_t *)(CRC_BASE + 0x08U))

/* Synopsys Ethernet MAC (0x40028000) */
#define ETH_BASE        0x40028000U
#define ETH_MACCR       (*(volatile uint32_t *)(ETH_BASE + 0x0000U))
#define ETH_MACMIIAR    (*(volatile uint32_t *)(ETH_BASE + 0x0010U))
#define ETH_MACMIIDR    (*(volatile uint32_t *)(ETH_BASE + 0x0014U))
#define ETH_MACA0HR     (*(volatile uint32_t *)(ETH_BASE + 0x0040U))
#define ETH_MACA0LR     (*(volatile uint32_t *)(ETH_BASE + 0x0044U))

#endif /* SRCS_STM32F4_REGS_H */
