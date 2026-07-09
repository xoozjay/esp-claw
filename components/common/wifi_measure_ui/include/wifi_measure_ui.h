/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * wifi_measure_ui: drives a TJC/Nextion serial screen as a front-end for the
 * wifi_measure capability. Starts the serial_screen transport (configured from
 * Kconfig), runs a small state machine (home / list / running / detail /
 * password), polls wifi_measure progress, and renders results.
 *
 * Single call from main: wifi_measure_ui_start(). Honors CONFIG_SERIAL_SCREEN_ENABLE.
 */
esp_err_t wifi_measure_ui_start(void);
esp_err_t wifi_measure_ui_stop(void);

/* page5: serial-screen <-> espclaw agent chat. main.c wires the agent side:
 * set_claw_send_fn injects the emit-to-agent function (called when the user
 * submits text on page5); show_claw_reply pushes an agent reply onto page5. */
typedef esp_err_t (*wifi_measure_ui_claw_send_fn)(const char *text);
esp_err_t wifi_measure_ui_set_claw_send_fn(wifi_measure_ui_claw_send_fn fn);
esp_err_t wifi_measure_ui_show_claw_reply(const char *text);

#ifdef __cplusplus
}
#endif
