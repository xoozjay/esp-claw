/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * serial_screen implementation: TJC / Nextion-protocol transport over UART.
 */
#include "serial_screen.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "driver/uart.h"
#include "esp_err.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "hal/uart_types.h"

static const char *TAG = "serial_screen";

#define SS_RX_FRM_BUF      256     /* uplink frame accumulation buffer */
#define SS_RX_CHUNK         64     /* per-read chunk from the UART driver */
#define SS_DEFAULT_RX_BUF 1024
#define SS_TASK_STACK     4096
#define SS_TASK_PRIO        5
#define SS_MAX_OBJ_NAME     64     /* pending get obj name */
#define SS_TERM_LEN           3     /* FF FF FF */

static const uint8_t s_term[SS_TERM_LEN] = {0xFF, 0xFF, 0xFF};

typedef struct {
    serial_screen_config_t cfg;
    bool installed;
    TaskHandle_t task;
    SemaphoreHandle_t tx_lock;

    /* uplink frame accumulation */
    uint8_t rxbuf[SS_RX_FRM_BUF];
    size_t rxlen;

    /* outstanding get obj.txt request (only one at a time) */
    char pending_obj[SS_MAX_OBJ_NAME];
    bool pending_valid;
} serial_screen_t;

static serial_screen_t s_ss;

/* ---- frame dispatch ---- */

static void dispatch_touch(uint8_t page, uint8_t comp, int event)
{
    if (s_ss.cfg.on_touch) {
        s_ss.cfg.on_touch(page, comp, event, s_ss.cfg.user_ctx);
    }
}

static void dispatch_string(const char *text)
{
    if (s_ss.cfg.on_string) {
        const char *obj = s_ss.pending_valid ? s_ss.pending_obj : "";
        s_ss.pending_valid = false;
        s_ss.cfg.on_string(obj, text, s_ss.cfg.user_ctx);
    } else {
        s_ss.pending_valid = false;
    }
}

/* consume n bytes from the head of rxbuf */
static void rx_consume(size_t n)
{
    if (n == 0 || n > s_ss.rxlen) {
        s_ss.rxlen = 0;
        return;
    }
    size_t remain = s_ss.rxlen - n;
    if (remain) {
        memmove(s_ss.rxbuf, s_ss.rxbuf + n, remain);
    }
    s_ss.rxlen = remain;
}

/* find the index k (>=1) where the FF FF FF terminator begins in rxbuf[1..],
 * or -1 if not present. Caller guarantees rxlen >= 1. */
static int find_terminator_from(size_t start)
{
    for (size_t i = start; i + SS_TERM_LEN <= s_ss.rxlen; ++i) {
        if (s_ss.rxbuf[i] == 0xFF && s_ss.rxbuf[i + 1] == 0xFF && s_ss.rxbuf[i + 2] == 0xFF) {
            return (int)i;
        }
    }
    return -1;
}

/* try to parse as many complete frames as possible from the head of rxbuf */
static void parse_frames(void)
{
    while (s_ss.rxlen > 0) {
        uint8_t head = s_ss.rxbuf[0];

        if (head == 0x65) {                 /* touch event */
            if (s_ss.rxlen < 6) {
                break;                      /* need more bytes */
            }
            if (s_ss.rxbuf[3] == 0xFF && s_ss.rxbuf[4] == 0xFF && s_ss.rxbuf[5] == 0xFF) {
                /* 6-byte printh custom frame: 65 pp cc FF FF FF */
                dispatch_touch(s_ss.rxbuf[1], s_ss.rxbuf[2], -1);
                rx_consume(6);
            } else if (s_ss.rxbuf[3] == 0x00 || s_ss.rxbuf[3] == 0x01) {
                if (s_ss.rxlen < 7) {
                    break;                  /* need the 7th byte */
                }
                if (s_ss.rxbuf[4] == 0xFF && s_ss.rxbuf[5] == 0xFF && s_ss.rxbuf[6] == 0xFF) {
                    /* 7-byte standard frame: 65 pp cc ev FF FF FF */
                    dispatch_touch(s_ss.rxbuf[1], s_ss.rxbuf[2], (int)s_ss.rxbuf[3]);
                    rx_consume(7);
                } else {
                    rx_consume(1);          /* malformed, resync */
                }
            } else {
                rx_consume(1);              /* unknown event byte, resync */
            }
        } else if (head == 0x70) {          /* string response */
            int k = find_terminator_from(1);
            if (k < 0) {
                if (s_ss.rxlen >= SS_RX_FRM_BUF) {
                    /* no terminator in a full buffer: drop the 0x70 and resync */
                    rx_consume(1);
                } else {
                    break;                  /* wait for more bytes */
                }
            } else {
                /* text is rxbuf[1..k-1], terminator at k..k+2 */
                size_t text_len = (size_t)k - 1;
                char text[SS_RX_FRM_BUF];
                size_t copy = text_len < sizeof(text) - 1 ? text_len : sizeof(text) - 1;
                memcpy(text, s_ss.rxbuf + 1, copy);
                text[copy] = '\0';
                rx_consume((size_t)k + SS_TERM_LEN);
                dispatch_string(text);
            }
        } else if (head == 0x66) {          /* sendme reply: 66 pp FF FF FF */
            if (s_ss.rxlen < 5) {
                break;
            }
            rx_consume(5);                  /* not dispatched; UI does not need it */
        } else if (head == 0x71) {          /* numeric reply: 71 b0 b1 b2 b3 FF FF FF */
            if (s_ss.rxlen < 8) {
                break;
            }
            rx_consume(8);
        } else {
            /* 0x00 / 0x1A status byte, or unknown header: drop one byte */
            rx_consume(1);
        }
    }
}

static void feed_chunk(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        if (s_ss.rxlen >= SS_RX_FRM_BUF) {
            /* overflow: flush and start fresh on this byte */
            s_ss.rxlen = 0;
        }
        s_ss.rxbuf[s_ss.rxlen++] = data[i];
        parse_frames();
    }
}

static void rx_task(void *arg)
{
    (void)arg;
    uint8_t chunk[SS_RX_CHUNK];
    while (true) {
        int n = uart_read_bytes((uart_port_t)s_ss.cfg.uart_port, chunk, sizeof(chunk),
                                pdMS_TO_TICKS(100));
        if (n > 0) {
            feed_chunk(chunk, (size_t)n);
        } else if (n < 0) {
            /* driver error; brief backoff */
            vTaskDelay(pdMS_TO_TICKS(50));
        }
    }
}

/* ---- TX helpers ---- */

static esp_err_t send_raw(const char *data, size_t len)
{
    if (!s_ss.installed) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!data || len == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (xSemaphoreTake(s_ss.tx_lock, pdMS_TO_TICKS(100)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }
    uart_write_bytes((uart_port_t)s_ss.cfg.uart_port, (const char *)data, len);
    uart_write_bytes((uart_port_t)s_ss.cfg.uart_port, (const char *)s_term, SS_TERM_LEN);
    xSemaphoreGive(s_ss.tx_lock);
    return ESP_OK;
}

static esp_err_t send_str(const char *s)
{
    return send_raw(s, strlen(s));
}

/* ---- public API ---- */

esp_err_t serial_screen_start(const serial_screen_config_t *cfg)
{
    if (!cfg) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_ss.installed) {
        return ESP_OK;     /* idempotent */
    }

    int port = cfg->uart_port;
    int baud = cfg->baud_rate > 0 ? cfg->baud_rate : 9600;
    size_t rx_buf = cfg->rx_buf_size ? cfg->rx_buf_size : SS_DEFAULT_RX_BUF;

    s_ss.cfg = *cfg;
    s_ss.cfg.uart_port = port;
    s_ss.cfg.baud_rate = baud;
    s_ss.rxlen = 0;
    s_ss.pending_valid = false;

    uart_config_t uart_cfg = {
        .baud_rate = baud,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };

    esp_err_t err = uart_driver_install((uart_port_t)port, (int)rx_buf, 0, 0, NULL, 0);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "uart_driver_install port=%d err=%d", port, err);
        return err;
    }
    err = uart_param_config((uart_port_t)port, &uart_cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "uart_param_config err=%d", err);
        uart_driver_delete((uart_port_t)port);
        return err;
    }
    err = uart_set_pin((uart_port_t)port, cfg->tx_gpio, cfg->rx_gpio,
                       UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "uart_set_pin tx=%d rx=%d err=%d", cfg->tx_gpio, cfg->rx_gpio, err);
        uart_driver_delete((uart_port_t)port);
        return err;
    }

    s_ss.tx_lock = xSemaphoreCreateMutex();
    if (!s_ss.tx_lock) {
        uart_driver_delete((uart_port_t)port);
        return ESP_ERR_NO_MEM;
    }

    if (xTaskCreate(rx_task, "ss_rx", SS_TASK_STACK, NULL, SS_TASK_PRIO, &s_ss.task) != pdPASS) {
        vSemaphoreDelete(s_ss.tx_lock);
        uart_driver_delete((uart_port_t)port);
        return ESP_ERR_NO_MEM;
    }

    s_ss.installed = true;
    ESP_LOGI(TAG, "started uart=%d tx=%d rx=%d baud=%d", port, cfg->tx_gpio, cfg->rx_gpio, baud);
    return ESP_OK;
}

esp_err_t serial_screen_stop(void)
{
    if (!s_ss.installed) {
        return ESP_OK;
    }
    if (s_ss.task) {
        vTaskDelete(s_ss.task);
        s_ss.task = NULL;
    }
    if (s_ss.tx_lock) {
        vSemaphoreDelete(s_ss.tx_lock);
        s_ss.tx_lock = NULL;
    }
    uart_driver_delete((uart_port_t)s_ss.cfg.uart_port);
    s_ss.installed = false;
    s_ss.rxlen = 0;
    s_ss.pending_valid = false;
    return ESP_OK;
}

esp_err_t serial_screen_send_cmd(const char *cmd)
{
    if (!cmd) {
        return ESP_ERR_INVALID_ARG;
    }
    return send_str(cmd);
}

esp_err_t serial_screen_goto_page(uint8_t page)
{
    char buf[16];
    snprintf(buf, sizeof(buf), "page %u", (unsigned)page);
    return send_str(buf);
}

esp_err_t serial_screen_set_txt(const char *obj, const char *txt)
{
    if (!obj || !txt) {
        return ESP_ERR_INVALID_ARG;
    }
    /* value must not contain '"' or '\\' (TJC text assignment); caller's responsibility.
     * Buffer sized for the page5 multi-line agent reply (~4 short paragraphs). */
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "%s.txt=\"%s\"", obj, txt);
    if (n < 0) {
        return ESP_FAIL;
    }
    return send_raw(buf, (size_t)n);
}

esp_err_t serial_screen_set_val(const char *obj, int32_t val)
{
    if (!obj) {
        return ESP_ERR_INVALID_ARG;
    }
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%s.val=%ld", obj, (long)val);
    if (n < 0) {
        return ESP_FAIL;
    }
    return send_raw(buf, (size_t)n);
}

esp_err_t serial_screen_set_vis(const char *obj, bool visible)
{
    if (!obj) {
        return ESP_ERR_INVALID_ARG;
    }
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "vis %s,%d", obj, visible ? 1 : 0);
    if (n < 0) {
        return ESP_FAIL;
    }
    return send_raw(buf, (size_t)n);
}

esp_err_t serial_screen_clear_txt(const char *obj)
{
    return serial_screen_set_txt(obj, "");
}

esp_err_t serial_screen_get_txt(const char *obj)
{
    if (!obj) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_ss.installed) {
        return ESP_ERR_INVALID_STATE;
    }
    size_t n = strlen(obj);
    if (n >= sizeof(s_ss.pending_obj)) {
        return ESP_ERR_INVALID_SIZE;
    }
    memcpy(s_ss.pending_obj, obj, n + 1);
    s_ss.pending_valid = true;

    char buf[80];
    int m = snprintf(buf, sizeof(buf), "get %s.txt", obj);
    if (m < 0) {
        return ESP_FAIL;
    }
    return send_raw(buf, (size_t)m);
}
