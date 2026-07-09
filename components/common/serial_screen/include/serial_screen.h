/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * serial_screen: TJC / Nextion-protocol serial screen transport.
 *   - UART driver (configurable port/pins/baud, default 9600)
 *   - Uplink frame parser: 0x65 touch (6-byte printh and 7-byte standard),
 *     0x70 string response, 0x66 sendme reply, 0x71 numeric, 0x1A/0x00 status
 *   - Downlink command helpers: page N, obj.txt="...", obj.val=N, vis obj 1/0,
 *     obj.txt="" (clear), get obj.txt (async, result via on_string)
 *
 * Single screen / static singleton, matching the wifi_measure / wifi_manager
 * house style (opaque start/stop + esp_err_t returns).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Touch uplink frame decoded callback.
 *   page / comp : from the 0x65 frame bytes.
 *   event       : 0 = press, 1 = release (7-byte standard frame);
 *                 -1 when the frame is a 6-byte printh custom frame (no event byte).
 */
typedef void (*serial_screen_touch_cb_t)(uint8_t page, uint8_t comp, int event, void *user_ctx);

/*
 * String uplink (0x70) callback. Fires in response to a prior serial_screen_get_txt()
 * call; `obj` is the object name that was requested, `text` its current .txt value
 * (NUL-terminated, may be empty).
 */
typedef void (*serial_screen_string_cb_t)(const char *obj, const char *text, void *user_ctx);

typedef struct {
    int uart_port;              /* UART_NUM_x */
    int tx_gpio;                /* GPIO for TX */
    int rx_gpio;                /* GPIO for RX */
    int baud_rate;              /* e.g. 9600 for TJC factory default */
    size_t rx_buf_size;         /* UART driver RX buffer; 0 -> 1024 */
    serial_screen_touch_cb_t on_touch;
    serial_screen_string_cb_t on_string;
    void *user_ctx;
} serial_screen_config_t;

/* Install UART, start the RX parser task. Idempotent on re-start. */
esp_err_t serial_screen_start(const serial_screen_config_t *cfg);

/* Stop RX task and tear down the UART driver. */
esp_err_t serial_screen_stop(void);

/* ---- Downlink command helpers (all append the FF FF FF terminator) ---- */

/* Raw command, e.g. "page 1", "sendme". */
esp_err_t serial_screen_send_cmd(const char *cmd);

/* page N */
esp_err_t serial_screen_goto_page(uint8_t page);

/* obj.txt="txt"  (value must not contain '"' or '\\') */
esp_err_t serial_screen_set_txt(const char *obj, const char *txt);

/* obj.val=N */
esp_err_t serial_screen_set_val(const char *obj, int32_t val);

/* vis obj,1 / vis obj,0 */
esp_err_t serial_screen_set_vis(const char *obj, bool visible);

/* obj.txt=""  (clear, e.g. wipe a password field) */
esp_err_t serial_screen_clear_txt(const char *obj);

/* get obj.txt -> result delivered via on_string callback. Only one outstanding
 * get at a time; a new request supersedes a pending one. */
esp_err_t serial_screen_get_txt(const char *obj);

#ifdef __cplusplus
}
#endif
