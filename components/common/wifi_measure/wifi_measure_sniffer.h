/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WIFI_MEASURE_SNIFF_SERIES_SAMPLES 32

typedef struct {
    bool valid;
    uint32_t frames;
    uint32_t bytes;
    uint32_t data_frames;
    uint32_t retry_data_frames;
    uint32_t mgmt_frames;
    uint32_t beacons;
    int retry_rate_x100;
    int data_ratio_x100;
    int frame_density_fps;
    int byte_density_kbps;
    int beacon_jitter_ms;
} wifi_measure_sniff_stats_t;

typedef struct {
    int n;
    int beacon_jitter_ms[WIFI_MEASURE_SNIFF_SERIES_SAMPLES];
    int frame_density[WIFI_MEASURE_SNIFF_SERIES_SAMPLES];
    int retry_rate_x100[WIFI_MEASURE_SNIFF_SERIES_SAMPLES];
} wifi_measure_sniff_series_t;

esp_err_t wifi_measure_sniffer_init(void);
esp_err_t wifi_measure_sniffer_start(uint8_t channel);
esp_err_t wifi_measure_sniffer_stop(void);
void wifi_measure_sniffer_get_stats(wifi_measure_sniff_stats_t *out);
void wifi_measure_sniffer_get_series(wifi_measure_sniff_series_t *out);

#ifdef __cplusplus
}
#endif
