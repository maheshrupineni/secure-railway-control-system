#ifndef SRCS_RTOS_KERNEL_H
#define SRCS_RTOS_KERNEL_H

#include <stddef.h>
#include <stdint.h>

/*
 * Educational deterministic cooperative/tick-driven Cortex-M4 task & queue kernel.
 * Exposes a FreeRTOS-inspired API subset (xTaskCreate, vTaskDelay, xQueueCreate,
 * xQueueSend, xQueueReceive, vTaskStartScheduler) without claiming upstream
 * FreeRTOS kernel source provenance.
 */

#define SRCS_RTOS_MAX_TASKS  8U
#define SRCS_RTOS_MAX_QUEUES 8U

typedef void (*TaskFunction_t)(void *pvParameters);
typedef uint32_t TickType_t;
typedef int32_t  BaseType_t;

#define pdPASS  ((BaseType_t)1)
#define pdFAIL  ((BaseType_t)0)
#define pdTRUE  ((BaseType_t)1)
#define pdFALSE ((BaseType_t)0)

typedef struct {
    TaskFunction_t fn;
    void          *arg;
    const char    *name;
    uint32_t       priority;
    TickType_t     period_ticks;
    TickType_t     next_run_tick;
    uint8_t        active;
} srcs_task_tcb_t;

typedef struct {
    uint8_t  storage[16 * 16];
    size_t   item_size;
    size_t   capacity;
    size_t   head;
    size_t   tail;
    size_t   count;
} srcs_queue_t;

typedef srcs_queue_t *QueueHandle_t;

void srcs_rtos_init(void);
BaseType_t xTaskCreate(TaskFunction_t pxTaskCode,
                       const char *pcName,
                       uint16_t usStackDepth,
                       void *pvParameters,
                       uint32_t uxPriority,
                       void **pxCreatedTask,
                       TickType_t period_ms);

QueueHandle_t xQueueCreate(size_t uxQueueLength, size_t uxItemSize);
BaseType_t xQueueSend(QueueHandle_t xQueue, const void *pvItemToQueue);
BaseType_t xQueueReceive(QueueHandle_t xQueue, void *pvBuffer);
TickType_t xTaskGetTickCount(void);
void vTaskStartScheduler(void);

#endif /* SRCS_RTOS_KERNEL_H */
