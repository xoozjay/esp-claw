/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "wifi_measure_sniffer.h"

#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define BEACON_SLOTS 8

typedef struct {
    uint8_t bssid[6];
    bool used;
    int64_t last_us;
    int32_t iv[8];
    int n;
    int head;
} wifi_measure_beacon_slot_t;

static const char *TAG = "wifi_measure_sniff";

static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;
static bool s_initialized;
static bool s_running;
static esp_timer_handle_t s_timer;

static uint32_t s_frames;
static uint32_t s_bytes;
static uint32_t s_data_frames;
static uint32_t s_retry_data_frames;
static uint32_t s_mgmt_frames;
static uint32_t s_beacons;
static wifi_measure_beacon_slot_t s_bslot[BEACON_SLOTS];

static wifi_measure_sniff_stats_t s_latest;
static int s_ring_jitter[WIFI_MEASURE_SNIFF_SERIES_SAMPLES];
static int s_ring_density[WIFI_MEASURE_SNIFF_SERIES_SAMPLES];
static int s_ring_retry[WIFI_MEASURE_SNIFF_SERIES_SAMPLES];
static int s_ring_head;
static int s_ring_filled;

static void track_beacon(const wifi_promiscuous_pkt_t *pkt)
{
    if (pkt->rx_ctrl.sig_len < 24) {
        return;
    }

    int64_t now = esp_timer_get_time();
    const uint8_t *bssid = &pkt->payload[16];
    int slot = -1;
    int free_slot = -1;

    for (int i = 0; i < BEACON_SLOTS; i++) {
        if (s_bslot[i].used && memcmp(s_bslot[i].bssid, bssid, 6) == 0) {
            slot = i;
            break;
        }
        if (!s_bslot[i].used && free_slot < 0) {
            free_slot = i;
        }
    }
    if (slot < 0) {
        slot = free_slot;
    }
    if (slot < 0) {
        return;
    }

    if (!s_bslot[slot].used) {
        s_bslot[slot].used = true;
        memcpy(s_bslot[slot].bssid, bssid, 6);
        s_bslot[slot].last_us = 0;
        s_bslot[slot].n = 0;
        s_bslot[slot].head = 0;
    }

    if (s_bslot[slot].last_us != 0) {
        int32_t interval_us = (int32_t)(now - s_bslot[slot].last_us);
        s_bslot[slot].iv[s_bslot[slot].head] = interval_us;
        s_bslot[slot].head = (s_bslot[slot].head + 1) % 8;
        if (s_bslot[slot].n < 8) {
            s_bslot[slot].n++;
        }
    }
    s_bslot[slot].last_us = now;
}

static void promisc_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (!buf) {
        return;
    }
    if (type != WIFI_PKT_MGMT && type != WIFI_PKT_DATA) {
        return;
    }

    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    if (pkt->rx_ctrl.sig_len < 2) {
        return;
    }

    uint8_t fc0 = pkt->payload[0];
    uint8_t fc1 = pkt->payload[1];
    int ftype = (fc0 >> 2) & 0x3;
    int sub = (fc0 >> 4) & 0xF;
    int retry = (fc1 >> 3) & 0x1;

    taskENTER_CRITICAL(&s_lock);
    s_frames++;
    s_bytes += pkt->rx_ctrl.sig_len;
    if (ftype == 0) {
        s_mgmt_frames++;
        if (sub == 8) {
            s_beacons++;
            track_beacon(pkt);
        }
    } else if (ftype == 2) {
        s_data_frames++;
        if (retry) {
            s_retry_data_frames++;
        }
    }
    taskEXIT_CRITICAL(&s_lock);
}

static void window_snapshot(void *arg)
{
    (void)arg;

    uint32_t frames;
    uint32_t bytes;
    uint32_t data_frames;
    uint32_t retry_data_frames;
    uint32_t mgmt_frames;
    uint32_t beacons;
    wifi_measure_beacon_slot_t bcopy[BEACON_SLOTS];

    taskENTER_CRITICAL(&s_lock);
    frames = s_frames;
    bytes = s_bytes;
    data_frames = s_data_frames;
    retry_data_frames = s_retry_data_frames;
    mgmt_frames = s_mgmt_frames;
    beacons = s_beacons;
    memcpy(bcopy, s_bslot, sizeof(s_bslot));

    s_frames = 0;
    s_bytes = 0;
    s_data_frames = 0;
    s_retry_data_frames = 0;
    s_mgmt_frames = 0;
    s_beacons = 0;
    memset(s_bslot, 0, sizeof(s_bslot));
    taskEXIT_CRITICAL(&s_lock);

    int retry_rate_x100 = data_frames ? (int)((uint64_t)retry_data_frames * 100 / data_frames) : 0;
    int data_ratio_x100 = frames ? (int)((uint64_t)data_frames * 100 / frames) : 0;
    int frame_density_fps = (int)frames;
    int byte_density_kbps = (int)(bytes / 1024);
    int beacon_jitter_ms = 0;
    int best_n = 0;

    for (int i = 0; i < BEACON_SLOTS; i++) {
        if (!bcopy[i].used || bcopy[i].n < 2 || bcopy[i].n <= best_n) {
            continue;
        }
        best_n = bcopy[i].n;
        int64_t sum = 0;
        for (int j = 0; j < bcopy[i].n; j++) {
            sum += bcopy[i].iv[j];
        }
        int64_t mean = sum / bcopy[i].n;
        int64_t dev = 0;
        for (int j = 0; j < bcopy[i].n; j++) {
            int64_t d = (int64_t)bcopy[i].iv[j] - mean;
            dev += d < 0 ? -d : d;
        }
        beacon_jitter_ms = (int)((dev / bcopy[i].n) / 1000);
    }

    taskENTER_CRITICAL(&s_lock);
    s_latest.valid = true;
    s_latest.frames = frames;
    s_latest.bytes = bytes;
    s_latest.data_frames = data_frames;
    s_latest.retry_data_frames = retry_data_frames;
    s_latest.mgmt_frames = mgmt_frames;
    s_latest.beacons = beacons;
    s_latest.retry_rate_x100 = retry_rate_x100;
    s_latest.data_ratio_x100 = data_ratio_x100;
    s_latest.frame_density_fps = frame_density_fps;
    s_latest.byte_density_kbps = byte_density_kbps;
    s_latest.beacon_jitter_ms = beacon_jitter_ms;

    s_ring_jitter[s_ring_head] = beacon_jitter_ms;
    s_ring_density[s_ring_head] = frame_density_fps;
    s_ring_retry[s_ring_head] = retry_rate_x100;
    s_ring_head = (s_ring_head + 1) % WIFI_MEASURE_SNIFF_SERIES_SAMPLES;
    if (s_ring_filled < WIFI_MEASURE_SNIFF_SERIES_SAMPLES) {
        s_ring_filled++;
    }
    taskEXIT_CRITICAL(&s_lock);
}

esp_err_t wifi_measure_sniffer_init(void)
{
    if (s_initialized) {
        return ESP_OK;
    }

    esp_err_t err = esp_wifi_set_promiscuous_rx_cb(promisc_cb);
    if (err != ESP_OK) {
        return err;
    }

    const esp_timer_create_args_t args = {
        .callback = window_snapshot,
        .name = "wifi_measure_sniff",
    };
    err = esp_timer_create(&args, &s_timer);
    if (err != ESP_OK) {
        return err;
    }

    s_initialized = true;
    ESP_LOGI(TAG, "promiscuous callback registered");
    return ESP_OK;
}

esp_err_t wifi_measure_sniffer_start(uint8_t channel)
{
    if (channel < 1 || channel > 14) {
        return ESP_ERR_INVALID_ARG;
    }

    esp_err_t err = wifi_measure_sniffer_init();
    if (err != ESP_OK) {
        return err;
    }

    (void)esp_timer_stop(s_timer);
    (void)esp_wifi_set_promiscuous(false);

    taskENTER_CRITICAL(&s_lock);
    s_frames = 0;
    s_bytes = 0;
    s_data_frames = 0;
    s_retry_data_frames = 0;
    s_mgmt_frames = 0;
    s_beacons = 0;
    memset(s_bslot, 0, sizeof(s_bslot));
    memset(&s_latest, 0, sizeof(s_latest));
    memset(s_ring_jitter, 0, sizeof(s_ring_jitter));
    memset(s_ring_density, 0, sizeof(s_ring_density));
    memset(s_ring_retry, 0, sizeof(s_ring_retry));
    s_ring_head = 0;
    s_ring_filled = 0;
    taskEXIT_CRITICAL(&s_lock);

    err = esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
    if (err != ESP_OK) {
        return err;
    }

    wifi_promiscuous_filter_t filter = {
        .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA,
    };
    err = esp_wifi_set_promiscuous_filter(&filter);
    if (err != ESP_OK) {
        return err;
    }

    err = esp_wifi_set_promiscuous(true);
    if (err != ESP_OK) {
        return err;
    }

    err = esp_timer_start_periodic(s_timer, 1000000);
    if (err != ESP_OK) {
        (void)esp_wifi_set_promiscuous(false);
        return err;
    }

    s_running = true;
    ESP_LOGI(TAG, "sniffer started on channel %u", channel);
    return ESP_OK;
}

esp_err_t wifi_measure_sniffer_stop(void)
{
    if (!s_initialized) {
        return ESP_OK;
    }

    (void)esp_timer_stop(s_timer);
    (void)esp_wifi_set_promiscuous(false);
    s_running = false;
    ESP_LOGI(TAG, "sniffer stopped");
    return ESP_OK;
}

void wifi_measure_sniffer_get_stats(wifi_measure_sniff_stats_t *out)
{
    if (!out) {
        return;
    }
    taskENTER_CRITICAL(&s_lock);
    *out = s_latest;
    taskEXIT_CRITICAL(&s_lock);
}

void wifi_measure_sniffer_get_series(wifi_measure_sniff_series_t *out)
{
    if (!out) {
        return;
    }
    taskENTER_CRITICAL(&s_lock);
    out->n = s_ring_filled;
    for (int i = 0; i < s_ring_filled; i++) {
        int idx = (s_ring_head - s_ring_filled + i + WIFI_MEASURE_SNIFF_SERIES_SAMPLES) %
                  WIFI_MEASURE_SNIFF_SERIES_SAMPLES;
        out->beacon_jitter_ms[i] = s_ring_jitter[idx];
        out->frame_density[i] = s_ring_density[idx];
        out->retry_rate_x100[i] = s_ring_retry[idx];
    }
    taskEXIT_CRITICAL(&s_lock);
}
