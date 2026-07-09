/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *ssid;
    const char *password;
    uint8_t channel;
    uint32_t sniff_duration_ms;
    uint32_t reconnect_timeout_ms;
    uint32_t sta_duration_ms;
    uint32_t sta_probe_interval_ms;
    const char *dns_host;
    const char *http_url;
    const char *download_url;
    uint32_t download_max_ms;
    uint32_t download_max_bytes;
    bool keep_connected;
} wifi_measure_scan_config_t;

esp_err_t wifi_measure_start_scan(const wifi_measure_scan_config_t *config);
esp_err_t wifi_measure_start_score(const wifi_measure_scan_config_t *config);
esp_err_t wifi_measure_start_sniff(const wifi_measure_scan_config_t *config);
esp_err_t wifi_measure_start_sta(const wifi_measure_scan_config_t *config);
esp_err_t wifi_measure_stop(void);
esp_err_t wifi_measure_restore_last(uint32_t timeout_ms);
esp_err_t wifi_measure_get_status_json(char *buf, size_t size);
esp_err_t wifi_measure_get_report_json(char *buf, size_t size);
esp_err_t wifi_measure_get_ap_list_json(char *buf, size_t size);
esp_err_t wifi_measure_get_ap_result_json(char *buf, size_t size, uint16_t index);

#ifdef __cplusplus
}
#endif
