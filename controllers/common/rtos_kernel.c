#include "rtos_kernel.h"
#include "stm32f4_hal.h"

static srcs_task_tcb_t g_tasks[SRCS_RTOS_MAX_TASKS];
static size_t g_task_count = 0U;

static srcs_queue_t g_queues[SRCS_RTOS_MAX_QUEUES];
static size_t g_queue_count = 0U;

void srcs_rtos_init(void) {
    g_task_count = 0U;
    g_queue_count = 0U;
    for (size_t i = 0; i < SRCS_RTOS_MAX_TASKS; ++i) {
        g_tasks[i].active = 0U;
    }
}

BaseType_t xTaskCreate(TaskFunction_t pxTaskCode,
                       const char *pcName,
                       uint16_t usStackDepth,
                       void *pvParameters,
                       uint32_t uxPriority,
                       void **pxCreatedTask,
                       TickType_t period_ms) {
    (void)usStackDepth;
    if (!pxTaskCode || g_task_count >= SRCS_RTOS_MAX_TASKS) {
        return pdFAIL;
    }
    srcs_task_tcb_t *t = &g_tasks[g_task_count];
    t->fn = pxTaskCode;
    t->arg = pvParameters;
    t->name = pcName;
    t->priority = uxPriority;
    t->period_ticks = period_ms == 0U ? 1U : period_ms;
    t->next_run_tick = 0U;
    t->active = 1U;
    if (pxCreatedTask) {
        *pxCreatedTask = (void *)t;
    }
    g_task_count++;
    return pdPASS;
}

QueueHandle_t xQueueCreate(size_t uxQueueLength, size_t uxItemSize) {
    if (g_queue_count >= SRCS_RTOS_MAX_QUEUES || uxQueueLength == 0U || uxQueueLength > 16U ||
        uxItemSize == 0U || uxItemSize > 16U) {
        return NULL;
    }
    srcs_queue_t *q = &g_queues[g_queue_count++];
    q->item_size = uxItemSize;
    q->capacity = uxQueueLength;
    q->head = 0U;
    q->tail = 0U;
    q->count = 0U;
    return q;
}

BaseType_t xQueueSend(QueueHandle_t xQueue, const void *pvItemToQueue) {
    if (!xQueue || !pvItemToQueue || xQueue->count >= xQueue->capacity) {
        return pdFAIL;
    }
    uint8_t *dst = &xQueue->storage[xQueue->tail * xQueue->item_size];
    const uint8_t *src = (const uint8_t *)pvItemToQueue;
    for (size_t i = 0; i < xQueue->item_size; ++i) {
        dst[i] = src[i];
    }
    xQueue->tail = (xQueue->tail + 1U) % xQueue->capacity;
    xQueue->count++;
    return pdPASS;
}

BaseType_t xQueueReceive(QueueHandle_t xQueue, void *pvBuffer) {
    if (!xQueue || !pvBuffer || xQueue->count == 0U) {
        return pdFALSE;
    }
    const uint8_t *src = &xQueue->storage[xQueue->head * xQueue->item_size];
    uint8_t *dst = (uint8_t *)pvBuffer;
    for (size_t i = 0; i < xQueue->item_size; ++i) {
        dst[i] = src[i];
    }
    xQueue->head = (xQueue->head + 1U) % xQueue->capacity;
    xQueue->count--;
    return pdTRUE;
}

TickType_t xTaskGetTickCount(void) {
    return hal_ticks_ms();
}

void vTaskStartScheduler(void) {
    hal_systick_init_1khz();
    while (1) {
        TickType_t now = hal_ticks_ms();
        /* Highest priority ready task runs first */
        int best_idx = -1;
        uint32_t best_prio = 0U;
        for (size_t i = 0; i < g_task_count; ++i) {
            if (g_tasks[i].active && (int32_t)(now - g_tasks[i].next_run_tick) >= 0) {
                if (best_idx < 0 || g_tasks[i].priority > best_prio) {
                    best_idx = (int)i;
                    best_prio = g_tasks[i].priority;
                }
            }
        }
        if (best_idx >= 0) {
            srcs_task_tcb_t *t = &g_tasks[best_idx];
            t->next_run_tick = now + t->period_ticks;
            t->fn(t->arg);
        } else {
            __asm__ volatile("wfi");
        }
    }
}
