/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "wifi_measure.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_err.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi_types_generic.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/api.h"
#include "lwip/ip_addr.h"
#include "ping/ping_sock.h"
#include "wifi_manager.h"
#include "wifi_measure_sniffer.h"

#define WIFI_MEASURE_MAX_APS 32
#define WIFI_MEASURE_TASK_STACK_SIZE 16384
#define WIFI_MEASURE_TASK_PRIORITY 5
#define WIFI_MEASURE_DEFAULT_SNIFF_MS 5000
#define WIFI_MEASURE_DEFAULT_RECONNECT_MS 15000
#define WIFI_MEASURE_DEFAULT_STA_MS 10000
#define WIFI_MEASURE_DEFAULT_STA_INTERVAL_MS 2000
#define WIFI_MEASURE_DEFAULT_DNS_HOST "mirrors.hust.edu.cn"
#define WIFI_MEASURE_DEFAULT_HTTP_URL "http://connectivitycheck.platform.hicloud.com/generate_204"
#define WIFI_MEASURE_DEFAULT_DOWNLOAD_URL "http://mirrors.hust.edu.cn/ubuntu/ls-lR.gz"
#define WIFI_MEASURE_DEFAULT_DOWNLOAD_MAX_MS 5000
#define WIFI_MEASURE_DEFAULT_DOWNLOAD_MAX_BYTES (256 * 1024)
#define WIFI_MEASURE_STA_SERIES_SAMPLES 16

typedef enum {
    WIFI_MEASURE_JOB_SCAN = 0,
    WIFI_MEASURE_JOB_SCORE,
    WIFI_MEASURE_JOB_SNIFF,
    WIFI_MEASURE_JOB_STA,
} wifi_measure_job_t;

typedef struct {
    wifi_manager_scan_record_t record;
    uint8_t same_channel_count;
    uint8_t same_ssid_count;
    int rssi_score;
    int auth_score;
    int congestion_score;
    int score;
} wifi_measure_ap_result_t;

typedef struct {
    bool enabled;
    bool done;
    bool connected_initial;
    bool connected_final;
    uint32_t duration_ms;
    uint32_t probe_interval_ms;
    uint32_t samples;
    uint32_t connected_samples;
    uint32_t disconnected_samples;
    uint32_t ping_sent;
    uint32_t ping_recv;
    uint8_t ping_loss_pct;
    bool dns_ok;
    bool http_ok;
    bool download_ok;
    int avg_rssi;
    int min_rssi;
    int max_rssi;
    int avg_ping_ms;
    int dns_ms;
    int tcp_ms;
    int http_ms;
    int http_status;
    int download_ms;
    uint32_t download_bytes;
    int download_kbps;
    int score;
    bool temporary_connect;
    bool restore_original_ok;
    bool keep_connected;
    char ip[16];
    char gateway[16];
    char target_ssid[33];
    char dns_host[64];
    char dns_ip[64];
    char http_url[160];
    char download_url[160];
    char error[48];
    char restore_error[48];
    int series_n;
    int rssi_series[WIFI_MEASURE_STA_SERIES_SAMPLES];
    int ping_ms_series[WIFI_MEASURE_STA_SERIES_SAMPLES];
} wifi_measure_sta_result_t;

typedef struct {
    SemaphoreHandle_t lock;
    TaskHandle_t task;
    bool running;
    bool done;
    bool stop_requested;
    char phase[16];
    char error[48];
    char target_ssid[33];
    char target_password[65];
    int progress;
    int64_t started_ms;
    int64_t finished_ms;
    uint16_t count;
    int best_index;
    wifi_measure_job_t job;
    bool sniff_enabled;
    bool sniff_done;
    bool sniff_restore_sta;
    bool sniff_reconnect_ok;
    uint8_t sniff_channel;
    uint32_t sniff_duration_ms;
    uint32_t reconnect_timeout_ms;
    uint32_t sta_duration_ms;
    uint32_t sta_probe_interval_ms;
    uint32_t download_max_ms;
    uint32_t download_max_bytes;
    bool keep_connected;
    char dns_host[64];
    char http_url[160];
    char download_url[160];
    int sniff_score;
    char sniff_error[48];
    char reconnect_error[48];
    wifi_measure_sniff_stats_t sniff_stats;
    wifi_measure_sniff_series_t sniff_series;
    wifi_measure_sta_result_t sta;
    wifi_measure_ap_result_t aps[WIFI_MEASURE_MAX_APS];
} wifi_measure_state_t;

typedef struct {
    char *buf;
    size_t size;
    size_t len;
    bool truncated;
} wifi_measure_json_writer_t;

static const char *TAG = "wifi_measure";
static wifi_measure_state_t s_state;

static bool wifi_measure_stop_requested(void);

typedef struct {
    wifi_manager_config_t config;
    char sta_ssid[33];
    char sta_password[65];
    char ap_ssid_prefix[33];
    char ap_ssid[33];
    char ap_password[65];
    char ap_behavior[16];
} wifi_measure_wifi_config_snapshot_t;

static wifi_measure_wifi_config_snapshot_t s_restore_snapshot;
static bool s_restore_snapshot_valid;

static void wifi_measure_bind_snapshot_config(wifi_measure_wifi_config_snapshot_t *snapshot)
{
    if (!snapshot) {
        return;
    }

    snapshot->config.sta_ssid = snapshot->sta_ssid[0] ? snapshot->sta_ssid : NULL;
    snapshot->config.sta_password = snapshot->sta_password[0] ? snapshot->sta_password : NULL;
    snapshot->config.ap_ssid_prefix = snapshot->ap_ssid_prefix[0] ? snapshot->ap_ssid_prefix : NULL;
    snapshot->config.ap_ssid = snapshot->ap_ssid[0] ? snapshot->ap_ssid : NULL;
    snapshot->config.ap_password = snapshot->ap_password[0] ? snapshot->ap_password : NULL;
    snapshot->config.ap_behavior = snapshot->ap_behavior[0] ? snapshot->ap_behavior : NULL;
}

static int64_t wifi_measure_now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static esp_err_t wifi_measure_ensure_lock(void)
{
    if (!s_state.lock) {
        s_state.lock = xSemaphoreCreateMutex();
        if (!s_state.lock) {
            return ESP_ERR_NO_MEM;
        }
    }
    return ESP_OK;
}

static void wifi_measure_lock(void)
{
    xSemaphoreTake(s_state.lock, portMAX_DELAY);
}

static void wifi_measure_unlock(void)
{
    xSemaphoreGive(s_state.lock);
}

static const char *wifi_measure_auth_to_str(wifi_auth_mode_t authmode)
{
    switch (authmode) {
        case WIFI_AUTH_OPEN:
            return "open";
        case WIFI_AUTH_WEP:
            return "wep";
        case WIFI_AUTH_WPA_PSK:
            return "wpa_psk";
        case WIFI_AUTH_WPA2_PSK:
            return "wpa2_psk";
        case WIFI_AUTH_WPA_WPA2_PSK:
            return "wpa_wpa2_psk";
        case WIFI_AUTH_WPA2_ENTERPRISE:
            return "wpa2_enterprise";
        case WIFI_AUTH_WPA3_PSK:
            return "wpa3_psk";
        case WIFI_AUTH_WPA2_WPA3_PSK:
            return "wpa2_wpa3_psk";
        case WIFI_AUTH_WAPI_PSK:
            return "wapi_psk";
        default:
            return "unknown";
    }
}

static bool wifi_measure_auth_is_open(wifi_auth_mode_t authmode)
{
    return authmode == WIFI_AUTH_OPEN;
}

static bool wifi_measure_capture_wifi_config(wifi_measure_wifi_config_snapshot_t *snapshot)
{
    wifi_manager_config_t current = { 0 };

    if (!snapshot || wifi_manager_get_current_config(&current) != ESP_OK) {
        return false;
    }

    memset(snapshot, 0, sizeof(*snapshot));
    strlcpy(snapshot->sta_ssid, current.sta_ssid ? current.sta_ssid : "", sizeof(snapshot->sta_ssid));
    strlcpy(snapshot->sta_password, current.sta_password ? current.sta_password : "", sizeof(snapshot->sta_password));
    strlcpy(snapshot->ap_ssid_prefix, current.ap_ssid_prefix ? current.ap_ssid_prefix : "", sizeof(snapshot->ap_ssid_prefix));
    strlcpy(snapshot->ap_ssid, current.ap_ssid ? current.ap_ssid : "", sizeof(snapshot->ap_ssid));
    strlcpy(snapshot->ap_password, current.ap_password ? current.ap_password : "", sizeof(snapshot->ap_password));
    strlcpy(snapshot->ap_behavior, current.ap_behavior ? current.ap_behavior : "", sizeof(snapshot->ap_behavior));

    snapshot->config = current;
    wifi_measure_bind_snapshot_config(snapshot);
    return true;
}

static wifi_manager_config_t wifi_measure_make_temp_sta_config(
    const wifi_measure_wifi_config_snapshot_t *original,
    const char *ssid,
    const char *password)
{
    wifi_manager_config_t config = original ? original->config : (wifi_manager_config_t) { 0 };

    config.sta_ssid = ssid && ssid[0] ? ssid : NULL;
    config.sta_password = password && password[0] ? password : NULL;
    return config;
}

static int wifi_measure_clamp_score(int score)
{
    if (score < 0) {
        return 0;
    }
    if (score > 100) {
        return 100;
    }
    return score;
}

static int wifi_measure_rssi_score(int8_t rssi)
{
    if (rssi >= -50) {
        return 100;
    }
    if (rssi <= -90) {
        return 0;
    }
    return (int)((rssi + 90) * 100 / 40);
}

static int wifi_measure_auth_score(wifi_auth_mode_t authmode)
{
    switch (authmode) {
        case WIFI_AUTH_OPEN:
            return 35;
        case WIFI_AUTH_WEP:
            return 45;
        case WIFI_AUTH_WPA_PSK:
            return 55;
        case WIFI_AUTH_WPA_WPA2_PSK:
            return 70;
        case WIFI_AUTH_WPA2_PSK:
        case WIFI_AUTH_WPA2_ENTERPRISE:
            return 85;
        case WIFI_AUTH_WPA3_PSK:
        case WIFI_AUTH_WPA2_WPA3_PSK:
            return 90;
        default:
            return 60;
    }
}

static int wifi_measure_congestion_score(uint8_t same_channel_count, uint8_t same_ssid_count)
{
    int penalty = 0;

    if (same_channel_count > 1) {
        penalty += (same_channel_count - 1) * 7;
    }
    if (same_ssid_count > 1) {
        penalty += (same_ssid_count - 1) * 4;
    }
    return wifi_measure_clamp_score(100 - penalty);
}

static int wifi_measure_total_score(int rssi_score, int auth_score, int congestion_score)
{
    return wifi_measure_clamp_score((rssi_score * 60 + auth_score * 20 + congestion_score * 20) / 100);
}

static int wifi_measure_sniff_score(const wifi_measure_sniff_stats_t *stats)
{
    if (!stats || !stats->valid) {
        return -1;
    }

    int retry_score = wifi_measure_clamp_score(100 - stats->retry_rate_x100 * 2);
    int jitter_score = wifi_measure_clamp_score(100 - stats->beacon_jitter_ms * 2);
    int density_penalty = stats->frame_density_fps <= 200 ? 0 :
                          stats->frame_density_fps >= 1200 ? 70 :
                          (stats->frame_density_fps - 200) * 70 / 1000;
    int density_score = wifi_measure_clamp_score(100 - density_penalty);

    return wifi_measure_clamp_score((retry_score * 40 + jitter_score * 30 + density_score * 30) / 100);
}

typedef struct {
    SemaphoreHandle_t done;
    int64_t rtt_sum_us;
    uint32_t sent;
    uint32_t recv;
} wifi_measure_ping_ctx_t;

static void wifi_measure_ping_success_cb(esp_ping_handle_t handle, void *args)
{
    wifi_measure_ping_ctx_t *ctx = (wifi_measure_ping_ctx_t *)args;
    uint32_t elapsed_ms = 0;

    if (!ctx) {
        return;
    }
    esp_ping_get_profile(handle, ESP_PING_PROF_TIMEGAP, &elapsed_ms, sizeof(elapsed_ms));
    ctx->rtt_sum_us += (int64_t)elapsed_ms * 1000;
    ctx->recv++;
}

static void wifi_measure_ping_end_cb(esp_ping_handle_t handle, void *args)
{
    wifi_measure_ping_ctx_t *ctx = (wifi_measure_ping_ctx_t *)args;

    if (!ctx) {
        return;
    }
    esp_ping_get_profile(handle, ESP_PING_PROF_REQUEST, &ctx->sent, sizeof(ctx->sent));
    esp_ping_get_profile(handle, ESP_PING_PROF_REPLY, &ctx->recv, sizeof(ctx->recv));
    xSemaphoreGive(ctx->done);
}

static esp_err_t wifi_measure_ping_ip(const ip_addr_t *target,
                                      uint32_t count,
                                      int *avg_rtt_ms,
                                      uint8_t *loss_pct)
{
    wifi_measure_ping_ctx_t ctx = { 0 };
    esp_ping_handle_t handle = NULL;
    esp_err_t err;

    if (avg_rtt_ms) {
        *avg_rtt_ms = -1;
    }
    if (loss_pct) {
        *loss_pct = 100;
    }
    if (!target || count == 0) {
        return ESP_ERR_INVALID_ARG;
    }

    ctx.done = xSemaphoreCreateBinary();
    if (!ctx.done) {
        return ESP_ERR_NO_MEM;
    }

    esp_ping_config_t config = ESP_PING_DEFAULT_CONFIG();
    config.count = count;
    config.interval_ms = 500;
    config.data_size = 64;
    config.task_stack_size = 4096;
    config.task_prio = 1;
    config.target_addr = *target;

    esp_ping_callbacks_t callbacks = {
        .cb_args = &ctx,
        .on_ping_success = wifi_measure_ping_success_cb,
        .on_ping_end = wifi_measure_ping_end_cb,
    };

    err = esp_ping_new_session(&config, &callbacks, &handle);
    if (err == ESP_OK) {
        err = esp_ping_start(handle);
    }
    if (err == ESP_OK) {
        TickType_t wait_ticks = pdMS_TO_TICKS(count * 600 + 1500);
        if (xSemaphoreTake(ctx.done, wait_ticks) != pdTRUE) {
            err = ESP_ERR_TIMEOUT;
        }
    }
    if (handle) {
        (void)esp_ping_stop(handle);
        esp_ping_delete_session(handle);
    }

    if (ctx.sent == 0) {
        ctx.sent = count;
    }
    if (avg_rtt_ms && ctx.recv > 0) {
        *avg_rtt_ms = (int)(ctx.rtt_sum_us / 1000 / ctx.recv);
    }
    if (loss_pct) {
        uint32_t lost = ctx.sent > ctx.recv ? ctx.sent - ctx.recv : 0;
        *loss_pct = (uint8_t)(ctx.sent ? (lost * 100 / ctx.sent) : 100);
    }

    vSemaphoreDelete(ctx.done);
    return ctx.recv > 0 ? ESP_OK : (err == ESP_OK ? ESP_ERR_TIMEOUT : err);
}

static esp_err_t wifi_measure_dns_resolve(const char *host,
                                          int *dns_ms,
                                          char *ip_out,
                                          size_t ip_out_size)
{
    ip_addr_t addr = { 0 };
    int64_t start_us;

    if (dns_ms) {
        *dns_ms = -1;
    }
    if (ip_out && ip_out_size > 0) {
        ip_out[0] = '\0';
    }
    if (!host || !host[0]) {
        return ESP_ERR_INVALID_ARG;
    }

    start_us = esp_timer_get_time();
    if (netconn_gethostbyname((char *)host, &addr) != 0) {
        return ESP_FAIL;
    }

    if (dns_ms) {
        *dns_ms = (int)((esp_timer_get_time() - start_us) / 1000);
    }
    if (ip_out && ip_out_size > 0) {
        ipaddr_ntoa_r(&addr, ip_out, (int)ip_out_size);
    }
    return ESP_OK;
}

typedef struct {
    int64_t start_us;
    int tcp_ms;
    int http_ms;
    int status;
    bool error;
} wifi_measure_http_ctx_t;

static esp_err_t wifi_measure_http_event_cb(esp_http_client_event_t *evt)
{
    wifi_measure_http_ctx_t *ctx = (wifi_measure_http_ctx_t *)evt->user_data;

    if (!ctx) {
        return ESP_OK;
    }

    int elapsed_ms = (int)((esp_timer_get_time() - ctx->start_us) / 1000);
    switch (evt->event_id) {
        case HTTP_EVENT_ON_CONNECTED:
            ctx->tcp_ms = elapsed_ms;
            break;
        case HTTP_EVENT_ON_FINISH:
            ctx->http_ms = elapsed_ms;
            ctx->status = esp_http_client_get_status_code(evt->client);
            break;
        case HTTP_EVENT_ERROR:
            ctx->error = true;
            break;
        case HTTP_EVENT_DISCONNECTED:
            if (ctx->http_ms < 0) {
                ctx->error = true;
            }
            break;
        default:
            break;
    }
    return ESP_OK;
}

static esp_err_t wifi_measure_http_get(const char *url,
                                       int *tcp_ms,
                                       int *http_ms,
                                       int *status)
{
    wifi_measure_http_ctx_t ctx = {
        .tcp_ms = -1,
        .http_ms = -1,
        .status = -1,
        .start_us = esp_timer_get_time(),
    };
    esp_http_client_config_t config = {
        .url = url,
        .event_handler = wifi_measure_http_event_cb,
        .user_data = &ctx,
        .max_redirection_count = 5,
        .timeout_ms = 8000,
    };

    if (tcp_ms) {
        *tcp_ms = -1;
    }
    if (http_ms) {
        *http_ms = -1;
    }
    if (status) {
        *status = -1;
    }
    if (!url || !url[0]) {
        return ESP_ERR_INVALID_ARG;
    }

    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) {
        return ESP_ERR_NO_MEM;
    }

    esp_err_t err = esp_http_client_perform(client);
    int total_ms = (int)((esp_timer_get_time() - ctx.start_us) / 1000);
    int status_code = esp_http_client_get_status_code(client);
    if (ctx.status < 0 && status_code > 0) {
        ctx.status = status_code;
    }
    if (ctx.http_ms < 0 && err == ESP_OK) {
        ctx.http_ms = total_ms;
    }
    esp_http_client_cleanup(client);

    if (tcp_ms) {
        *tcp_ms = ctx.tcp_ms;
    }
    if (http_ms) {
        *http_ms = ctx.http_ms;
    }
    if (status) {
        *status = ctx.status;
    }

    if (err != ESP_OK || ctx.error) {
        return err != ESP_OK ? err : ESP_FAIL;
    }
    return (ctx.status >= 100 && ctx.status < 400) ? ESP_OK : ESP_FAIL;
}

static esp_err_t wifi_measure_download(const char *url,
                                       uint32_t max_ms,
                                       uint32_t max_bytes,
                                       int *download_ms,
                                       uint32_t *bytes_out,
                                       int *kbps_out)
{
    esp_http_client_config_t config = {
        .url = url,
        .max_redirection_count = 5,
        .timeout_ms = 5000,
    };
    uint8_t *buf = NULL;
    uint32_t total = 0;
    int64_t start_us;
    esp_err_t err = ESP_OK;

    if (download_ms) {
        *download_ms = -1;
    }
    if (bytes_out) {
        *bytes_out = 0;
    }
    if (kbps_out) {
        *kbps_out = 0;
    }
    if (!url || !url[0]) {
        return ESP_ERR_INVALID_ARG;
    }
    if (max_ms == 0) {
        max_ms = WIFI_MEASURE_DEFAULT_DOWNLOAD_MAX_MS;
    }
    if (max_bytes == 0) {
        max_bytes = WIFI_MEASURE_DEFAULT_DOWNLOAD_MAX_BYTES;
    }

    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) {
        return ESP_ERR_NO_MEM;
    }

    buf = malloc(1024);
    if (!buf) {
        esp_http_client_cleanup(client);
        return ESP_ERR_NO_MEM;
    }

    start_us = esp_timer_get_time();
    err = esp_http_client_open(client, 0);
    if (err == ESP_OK) {
        (void)esp_http_client_fetch_headers(client);
        while (!wifi_measure_stop_requested()) {
            int read_len = esp_http_client_read(client, (char *)buf, 1024);
            if (read_len < 0) {
                err = ESP_FAIL;
                break;
            }
            if (read_len == 0) {
                break;
            }
            total += (uint32_t)read_len;
            uint32_t elapsed_ms = (uint32_t)((esp_timer_get_time() - start_us) / 1000);
            if (elapsed_ms >= max_ms || total >= max_bytes) {
                break;
            }
        }
        esp_http_client_close(client);
    }

    int elapsed_ms = (int)((esp_timer_get_time() - start_us) / 1000);
    if (download_ms) {
        *download_ms = elapsed_ms;
    }
    if (bytes_out) {
        *bytes_out = total;
    }
    if (kbps_out) {
        *kbps_out = elapsed_ms > 0 ? (int)((int64_t)total * 8 / elapsed_ms) : 0;
    }

    free(buf);
    esp_http_client_cleanup(client);
    return (err == ESP_OK && total > 0) ? ESP_OK : (err == ESP_OK ? ESP_ERR_TIMEOUT : err);
}

static int wifi_measure_sta_score(const wifi_measure_sta_result_t *sta)
{
    if (!sta || !sta->done || sta->samples == 0) {
        return -1;
    }

    int connected_score = (int)(sta->connected_samples * 100 / sta->samples);
    int ping_score = wifi_measure_clamp_score(100 - sta->ping_loss_pct);
    int rssi_score = sta->avg_rssi == 0 ? 0 : wifi_measure_rssi_score((int8_t)sta->avg_rssi);
    int dns_score = sta->dns_ok ? wifi_measure_clamp_score(100 - (sta->dns_ms > 100 ? sta->dns_ms - 100 : 0) / 10) : 0;
    int http_score = sta->http_ok ? wifi_measure_clamp_score(100 - (sta->http_ms > 200 ? sta->http_ms - 200 : 0) / 20) : 0;
    int download_score = sta->download_ok ? wifi_measure_clamp_score(sta->download_kbps / 100) : 0;

    return wifi_measure_clamp_score((connected_score * 35 + ping_score * 25 + rssi_score * 15 +
                                     dns_score * 10 + http_score * 10 + download_score * 5) / 100);
}

static bool wifi_measure_ssid_matches_target(const char *ssid, const char *target)
{
    return !target[0] || strcmp(ssid, target) == 0;
}

/* Whether a scanned AP should be dropped before entering s_state.aps.
 * Drops hidden/empty SSIDs and a project blacklist of networks the user does
 * not want measured (e.g. campus captive portals that cannot be joined). */
static bool wifi_measure_ap_is_ignored(const char *ssid)
{
    if (!ssid || ssid[0] == '\0') {
        return true;            /* hidden / empty SSID */
    }
    /* prefix blacklist: any SSID starting with these is dropped (covers
     * DianGroup101/102/103/... — campus nets that cannot be joined). */
    static const char *const k_blocked_prefix[] = {
        "DianGroup",
    };
    for (size_t i = 0; i < sizeof(k_blocked_prefix) / sizeof(k_blocked_prefix[0]); ++i) {
        if (strncmp(ssid, k_blocked_prefix[i], strlen(k_blocked_prefix[i])) == 0) {
            return true;
        }
    }
    /* exact blacklist */
    static const char *const k_blocked_exact[] = {
        "HUST_WIRELESS_2.4G",
    };
    for (size_t i = 0; i < sizeof(k_blocked_exact) / sizeof(k_blocked_exact[0]); ++i) {
        if (strcmp(ssid, k_blocked_exact[i]) == 0) {
            return true;
        }
    }
    return false;
}

static void wifi_measure_score_results(const char *target_ssid)
{
    int best_index = -1;
    int best_score = -1;

    for (uint16_t i = 0; i < s_state.count; ++i) {
        uint8_t same_channel_count = 0;
        uint8_t same_ssid_count = 0;

        for (uint16_t j = 0; j < s_state.count; ++j) {
            if (s_state.aps[j].record.primary == s_state.aps[i].record.primary) {
                same_channel_count++;
            }
            if (s_state.aps[i].record.ssid[0] &&
                strcmp(s_state.aps[j].record.ssid, s_state.aps[i].record.ssid) == 0) {
                same_ssid_count++;
            }
        }

        s_state.aps[i].same_channel_count = same_channel_count;
        s_state.aps[i].same_ssid_count = same_ssid_count;
        s_state.aps[i].rssi_score = wifi_measure_rssi_score(s_state.aps[i].record.rssi);
        s_state.aps[i].auth_score = wifi_measure_auth_score(s_state.aps[i].record.authmode);
        s_state.aps[i].congestion_score =
            wifi_measure_congestion_score(same_channel_count, same_ssid_count);
        s_state.aps[i].score = wifi_measure_total_score(s_state.aps[i].rssi_score,
                                                        s_state.aps[i].auth_score,
                                                        s_state.aps[i].congestion_score);

        if (wifi_measure_ssid_matches_target(s_state.aps[i].record.ssid, target_ssid) &&
            s_state.aps[i].score > best_score) {
            best_index = i;
            best_score = s_state.aps[i].score;
        }
    }

    s_state.best_index = best_index;
}

static bool wifi_measure_stop_requested(void)
{
    bool stop_requested;

    wifi_measure_lock();
    stop_requested = s_state.stop_requested;
    wifi_measure_unlock();
    return stop_requested;
}

static void wifi_measure_set_phase(const char *phase, int progress)
{
    wifi_measure_lock();
    strlcpy(s_state.phase, phase, sizeof(s_state.phase));
    s_state.progress = progress;
    wifi_measure_unlock();
}

static uint8_t wifi_measure_choose_sniff_channel(uint8_t requested_channel)
{
    if (requested_channel >= 1 && requested_channel <= 14) {
        return requested_channel;
    }
    if (s_state.best_index >= 0 && s_state.best_index < s_state.count) {
        return s_state.aps[s_state.best_index].record.primary;
    }
    return 1;
}

static void wifi_measure_store_error(const char *field, esp_err_t err)
{
    const char *name = esp_err_to_name(err);

    if (strcmp(field, "sniff") == 0) {
        strlcpy(s_state.sniff_error, name, sizeof(s_state.sniff_error));
    } else if (strcmp(field, "reconnect") == 0) {
        strlcpy(s_state.reconnect_error, name, sizeof(s_state.reconnect_error));
    } else {
        strlcpy(s_state.error, name, sizeof(s_state.error));
    }
}

static esp_err_t wifi_measure_run_sniff(uint8_t channel,
                                        uint32_t duration_ms,
                                        uint32_t reconnect_timeout_ms)
{
    wifi_manager_status_t wifi_status = { 0 };
    wifi_measure_sniff_stats_t stats = { 0 };
    wifi_measure_sniff_series_t series = { 0 };
    bool should_restore_sta = false;
    esp_err_t err;

    wifi_manager_get_status(&wifi_status);
    should_restore_sta = wifi_status.sta_configured;

    wifi_measure_lock();
    s_state.sniff_enabled = true;
    s_state.sniff_done = false;
    s_state.sniff_restore_sta = should_restore_sta;
    s_state.sniff_reconnect_ok = false;
    s_state.sniff_channel = channel;
    s_state.sniff_duration_ms = duration_ms;
    s_state.reconnect_timeout_ms = reconnect_timeout_ms;
    s_state.sniff_score = -1;
    s_state.sniff_error[0] = '\0';
    s_state.reconnect_error[0] = '\0';
    memset(&s_state.sniff_stats, 0, sizeof(s_state.sniff_stats));
    memset(&s_state.sniff_series, 0, sizeof(s_state.sniff_series));
    wifi_measure_unlock();

    if (should_restore_sta) {
        wifi_measure_set_phase("sniff_prepare", 45);
        err = wifi_manager_pause_sta_for_radio();
        if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
            wifi_measure_lock();
            wifi_measure_store_error("sniff", err);
            wifi_measure_unlock();
            return err;
        }
        vTaskDelay(pdMS_TO_TICKS(300));
    }

    wifi_measure_set_phase("sniff", 55);
    err = wifi_measure_sniffer_start(channel);
    if (err != ESP_OK) {
        wifi_measure_lock();
        wifi_measure_store_error("sniff", err);
        wifi_measure_unlock();
        goto restore;
    }

    if (duration_ms == 0) {
        duration_ms = WIFI_MEASURE_DEFAULT_SNIFF_MS;
    }

    uint32_t elapsed_ms = 0;
    while (elapsed_ms < duration_ms && !wifi_measure_stop_requested()) {
        uint32_t step_ms = duration_ms - elapsed_ms;
        if (step_ms > 250) {
            step_ms = 250;
        }
        vTaskDelay(pdMS_TO_TICKS(step_ms));
        elapsed_ms += step_ms;

        int progress = 55 + (int)(elapsed_ms * 25 / duration_ms);
        if (progress > 80) {
            progress = 80;
        }
        wifi_measure_set_phase("sniff", progress);
    }

    wifi_measure_sniffer_get_stats(&stats);
    wifi_measure_sniffer_get_series(&series);
    wifi_measure_lock();
    s_state.sniff_stats = stats;
    s_state.sniff_series = series;
    s_state.sniff_score = wifi_measure_sniff_score(&s_state.sniff_stats);
    wifi_measure_unlock();

restore:
    (void)wifi_measure_sniffer_stop();

    if (should_restore_sta) {
        wifi_measure_set_phase("reconnect", 85);
        err = wifi_manager_resume_sta_after_radio();
        if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
            wifi_measure_lock();
            wifi_measure_store_error("reconnect", err);
            wifi_measure_unlock();
        } else {
            err = wifi_manager_wait_connected(reconnect_timeout_ms);
            wifi_measure_lock();
            if (err == ESP_OK) {
                s_state.sniff_reconnect_ok = true;
            } else {
                wifi_measure_store_error("reconnect", err);
            }
            wifi_measure_unlock();
        }
    }

    wifi_measure_lock();
    s_state.sniff_done = true;
    wifi_measure_unlock();

    return ESP_OK;
}

static void wifi_measure_publish_sta_skip(const char *reason,
                                          const char *target_ssid,
                                          uint32_t duration_ms,
                                          uint32_t probe_interval_ms,
                                          const char *dns_host,
                                          const char *http_url,
                                          const char *download_url)
{
    wifi_measure_sta_result_t result = { 0 };

    result.enabled = false;
    result.done = true;
    result.duration_ms = duration_ms ? duration_ms : WIFI_MEASURE_DEFAULT_STA_MS;
    result.probe_interval_ms = probe_interval_ms ? probe_interval_ms : WIFI_MEASURE_DEFAULT_STA_INTERVAL_MS;
    result.score = -1;
    result.avg_ping_ms = -1;
    result.dns_ms = -1;
    result.tcp_ms = -1;
    result.http_ms = -1;
    result.http_status = -1;
    result.download_ms = -1;
    strlcpy(result.target_ssid, target_ssid ? target_ssid : "", sizeof(result.target_ssid));
    strlcpy(result.dns_host,
            (dns_host && dns_host[0]) ? dns_host : WIFI_MEASURE_DEFAULT_DNS_HOST,
            sizeof(result.dns_host));
    strlcpy(result.http_url,
            (http_url && http_url[0]) ? http_url : WIFI_MEASURE_DEFAULT_HTTP_URL,
            sizeof(result.http_url));
    strlcpy(result.download_url,
            (download_url && download_url[0]) ? download_url : WIFI_MEASURE_DEFAULT_DOWNLOAD_URL,
            sizeof(result.download_url));
    strlcpy(result.error, reason ? reason : "sta_skipped", sizeof(result.error));

    wifi_measure_lock();
    s_state.sta = result;
    wifi_measure_unlock();
}

static esp_err_t wifi_measure_run_sta(uint32_t duration_ms,
                                      uint32_t probe_interval_ms,
                                      uint32_t reconnect_timeout_ms,
                                      const char *target_ssid,
                                      bool temporary_connect,
                                      const char *dns_host,
                                      const char *http_url,
                                      const char *download_url,
                                      uint32_t download_max_ms,
                                      uint32_t download_max_bytes)
{
    wifi_manager_status_t status = { 0 };
    wifi_measure_sta_result_t result = { 0 };
    esp_netif_t *sta_netif;
    esp_netif_ip_info_t ip_info = { 0 };
    ip_addr_t gateway = { 0 };
    bool gateway_valid = false;

    result.score = -1;
    result.avg_ping_ms = -1;
    result.dns_ms = -1;
    result.tcp_ms = -1;
    result.http_ms = -1;
    result.http_status = -1;
    result.download_ms = -1;

    if (duration_ms == 0) {
        duration_ms = WIFI_MEASURE_DEFAULT_STA_MS;
    }
    if (probe_interval_ms == 0) {
        probe_interval_ms = WIFI_MEASURE_DEFAULT_STA_INTERVAL_MS;
    }
    if (probe_interval_ms < 500) {
        probe_interval_ms = 500;
    }

    wifi_measure_lock();
    s_state.sta.enabled = true;
    s_state.sta.done = false;
    s_state.sta.duration_ms = duration_ms;
    s_state.sta.probe_interval_ms = probe_interval_ms;
    s_state.sta.error[0] = '\0';
    wifi_measure_unlock();

    wifi_measure_set_phase("sta_prepare", 88);
    wifi_manager_get_status(&status);
    result.enabled = true;
    result.duration_ms = duration_ms;
    result.probe_interval_ms = probe_interval_ms;
    result.connected_initial = status.sta_connected;
    result.temporary_connect = temporary_connect;
    strlcpy(result.target_ssid, target_ssid ? target_ssid : "", sizeof(result.target_ssid));
    strlcpy(result.dns_host,
            (dns_host && dns_host[0]) ? dns_host : WIFI_MEASURE_DEFAULT_DNS_HOST,
            sizeof(result.dns_host));
    strlcpy(result.http_url,
            (http_url && http_url[0]) ? http_url : WIFI_MEASURE_DEFAULT_HTTP_URL,
            sizeof(result.http_url));
    strlcpy(result.download_url,
            (download_url && download_url[0]) ? download_url : WIFI_MEASURE_DEFAULT_DOWNLOAD_URL,
            sizeof(result.download_url));

    if (!status.sta_connected && status.sta_configured) {
        (void)wifi_manager_wait_connected(reconnect_timeout_ms);
        wifi_manager_get_status(&status);
    }

    if (!status.sta_connected) {
        strlcpy(result.error,
                status.sta_configured ? "sta_not_connected" : "sta_not_configured",
                sizeof(result.error));
        goto publish;
    }

    sta_netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    if (sta_netif && esp_netif_get_ip_info(sta_netif, &ip_info) == ESP_OK) {
        esp_ip4addr_ntoa(&ip_info.ip, result.ip, sizeof(result.ip));
        esp_ip4addr_ntoa(&ip_info.gw, result.gateway, sizeof(result.gateway));
        if (ip_info.gw.addr != 0) {
            gateway.u_addr.ip4.addr = ip_info.gw.addr;
            gateway.type = IPADDR_TYPE_V4;
            gateway_valid = true;
        }
    }

    int64_t rssi_sum = 0;
    int64_t ping_sum = 0;
    int rssi_count = 0;
    int ping_count = 0;
    result.min_rssi = 0;
    result.max_rssi = 0;

    uint32_t elapsed_ms = 0;
    while (elapsed_ms < duration_ms && !wifi_measure_stop_requested()) {
        wifi_manager_get_status(&status);
        result.samples++;
        if (status.sta_connected) {
            result.connected_samples++;

            wifi_ap_record_t ap;
            if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
                int rssi = ap.rssi;
                if (rssi_count == 0 || rssi < result.min_rssi) {
                    result.min_rssi = rssi;
                }
                if (rssi_count == 0 || rssi > result.max_rssi) {
                    result.max_rssi = rssi;
                }
                rssi_sum += rssi;
                rssi_count++;

                if (result.series_n < WIFI_MEASURE_STA_SERIES_SAMPLES) {
                    result.rssi_series[result.series_n] = rssi;
                }
            }

            int ping_ms = -1;
            uint8_t loss = 100;
            if (gateway_valid) {
                result.ping_sent++;
                if (wifi_measure_ping_ip(&gateway, 1, &ping_ms, &loss) == ESP_OK) {
                    result.ping_recv++;
                    ping_sum += ping_ms;
                    ping_count++;
                }
            }
            if (result.series_n < WIFI_MEASURE_STA_SERIES_SAMPLES) {
                result.ping_ms_series[result.series_n] = ping_ms;
                result.series_n++;
            }
        } else {
            result.disconnected_samples++;
            if (result.series_n < WIFI_MEASURE_STA_SERIES_SAMPLES) {
                result.rssi_series[result.series_n] = 0;
                result.ping_ms_series[result.series_n] = -1;
                result.series_n++;
            }
        }

        elapsed_ms += probe_interval_ms;
        int progress = 88 + (int)(elapsed_ms * 10 / duration_ms);
        if (progress > 98) {
            progress = 98;
        }
        wifi_measure_set_phase("sta", progress);

        if (elapsed_ms < duration_ms) {
            vTaskDelay(pdMS_TO_TICKS(probe_interval_ms));
        }
    }

    wifi_manager_get_status(&status);
    result.connected_final = status.sta_connected;
    result.avg_rssi = rssi_count ? (int)(rssi_sum / rssi_count) : 0;
    result.avg_ping_ms = ping_count ? (int)(ping_sum / ping_count) : -1;
    if (result.ping_sent > 0) {
        uint32_t lost = result.ping_sent > result.ping_recv ? result.ping_sent - result.ping_recv : 0;
        result.ping_loss_pct = (uint8_t)(lost * 100 / result.ping_sent);
    } else {
        result.ping_loss_pct = 100;
    }

    if (result.connected_final && !wifi_measure_stop_requested()) {
        wifi_measure_set_phase("dns", 96);
        result.dns_ok = wifi_measure_dns_resolve(result.dns_host,
                                                 &result.dns_ms,
                                                 result.dns_ip,
                                                 sizeof(result.dns_ip)) == ESP_OK;
    }

    wifi_manager_get_status(&status);
    if (status.sta_connected && !wifi_measure_stop_requested()) {
        wifi_measure_set_phase("http", 97);
        result.http_ok = wifi_measure_http_get(result.http_url,
                                               &result.tcp_ms,
                                               &result.http_ms,
                                               &result.http_status) == ESP_OK;
    }

    wifi_manager_get_status(&status);
    if (status.sta_connected && !wifi_measure_stop_requested()) {
        wifi_measure_set_phase("download", 98);
        result.download_ok = wifi_measure_download(result.download_url,
                                                   download_max_ms,
                                                   download_max_bytes,
                                                   &result.download_ms,
                                                   &result.download_bytes,
                                                   &result.download_kbps) == ESP_OK;
    }

    wifi_manager_get_status(&status);
    result.connected_final = status.sta_connected;
    result.done = true;
    result.score = wifi_measure_sta_score(&result);

publish:
    result.done = true;
    wifi_measure_lock();
    s_state.sta = result;
    wifi_measure_unlock();
    return result.error[0] ? ESP_ERR_INVALID_STATE : ESP_OK;
}

static void wifi_measure_task(void *arg)
{
    char target_ssid[33] = { 0 };
    char target_password[65] = { 0 };
    wifi_measure_job_t job;
    uint8_t requested_channel;
    uint32_t sniff_duration_ms;
    uint32_t reconnect_timeout_ms;
    uint32_t sta_duration_ms;
    uint32_t sta_probe_interval_ms;
    uint32_t download_max_ms;
    uint32_t download_max_bytes;
    bool keep_connected;
    char dns_host[64];
    char http_url[160];
    char download_url[160];
    wifi_manager_scan_record_t *records = NULL;
    uint16_t count = 0;
    esp_err_t err;
    int best_index = -1;
    wifi_auth_mode_t best_auth = WIFI_AUTH_OPEN;

    (void)arg;

    wifi_measure_lock();
    strlcpy(target_ssid, s_state.target_ssid, sizeof(target_ssid));
    strlcpy(target_password, s_state.target_password, sizeof(target_password));
    job = s_state.job;
    requested_channel = s_state.sniff_channel;
    sniff_duration_ms = s_state.sniff_duration_ms;
    reconnect_timeout_ms = s_state.reconnect_timeout_ms;
    sta_duration_ms = s_state.sta_duration_ms;
    sta_probe_interval_ms = s_state.sta_probe_interval_ms;
    download_max_ms = s_state.download_max_ms;
    download_max_bytes = s_state.download_max_bytes;
    keep_connected = s_state.keep_connected;
    strlcpy(dns_host, s_state.dns_host, sizeof(dns_host));
    strlcpy(http_url, s_state.http_url, sizeof(http_url));
    strlcpy(download_url, s_state.download_url, sizeof(download_url));
    strlcpy(s_state.phase, "scan", sizeof(s_state.phase));
    s_state.progress = 10;
    wifi_measure_unlock();

    if ((job == WIFI_MEASURE_JOB_SNIFF && requested_channel >= 1 && requested_channel <= 14) ||
        job == WIFI_MEASURE_JOB_STA) {
        err = ESP_OK;
    } else {
        records = calloc(WIFI_MEASURE_MAX_APS, sizeof(*records));
        if (!records) {
            err = ESP_ERR_NO_MEM;
        } else {
            err = wifi_manager_scan_aps(records, WIFI_MEASURE_MAX_APS, &count);
        }
    }

    wifi_measure_lock();
    if (s_state.stop_requested) {
        strlcpy(s_state.phase, "stopped", sizeof(s_state.phase));
        strlcpy(s_state.error, "stopped", sizeof(s_state.error));
        s_state.count = 0;
        s_state.best_index = -1;
    } else if (err != ESP_OK) {
        strlcpy(s_state.phase, "error", sizeof(s_state.phase));
        strlcpy(s_state.error, esp_err_to_name(err), sizeof(s_state.error));
        s_state.count = 0;
        s_state.best_index = -1;
        ESP_LOGW(TAG, "scan failed: %s", esp_err_to_name(err));
    } else {
        uint16_t kept = 0;
        for (uint16_t i = 0; i < count && kept < WIFI_MEASURE_MAX_APS; ++i) {
            if (wifi_measure_ap_is_ignored(records[i].ssid)) {
                ESP_LOGD(TAG, "scan: ignored ssid '%s'", records[i].ssid);
                continue;
            }
            memset(&s_state.aps[kept], 0, sizeof(s_state.aps[kept]));
            s_state.aps[kept].record = records[i];
            kept++;
        }
        s_state.count = kept;
        wifi_measure_score_results(target_ssid);
        strlcpy(s_state.phase, "done", sizeof(s_state.phase));
        s_state.error[0] = '\0';
    }
    best_index = s_state.best_index;
    if (best_index >= 0 && best_index < s_state.count) {
        best_auth = s_state.aps[best_index].record.authmode;
    }
    bool can_sniff = err == ESP_OK && !s_state.stop_requested &&
                     (job == WIFI_MEASURE_JOB_SCORE || job == WIFI_MEASURE_JOB_SNIFF);
    uint8_t sniff_channel = can_sniff ? wifi_measure_choose_sniff_channel(requested_channel) : 0;
    bool can_sta = err == ESP_OK && !s_state.stop_requested &&
                   (job == WIFI_MEASURE_JOB_SCORE || job == WIFI_MEASURE_JOB_STA);
    wifi_measure_unlock();

    if (can_sniff) {
        (void)wifi_measure_run_sniff(sniff_channel, sniff_duration_ms, reconnect_timeout_ms);
    }
    if (can_sta && !wifi_measure_stop_requested()) {
        wifi_measure_wifi_config_snapshot_t original_config = { 0 };
        bool have_original_config = wifi_measure_capture_wifi_config(&original_config);
        bool temporary_connect = false;
        bool restore_config = false;
        bool skip_sta = false;
        const char *skip_reason = NULL;
        const char *sta_target_ssid = target_ssid;

        if (job == WIFI_MEASURE_JOB_SCORE && target_ssid[0]) {
            bool target_is_open = wifi_measure_auth_is_open(best_auth);
            bool original_matches_target = have_original_config &&
                                           original_config.sta_ssid[0] &&
                                           strcmp(original_config.sta_ssid, target_ssid) == 0;

            if (best_index < 0) {
                skip_sta = true;
                skip_reason = "target_ap_not_found";
            } else if (original_matches_target) {
                sta_target_ssid = target_ssid;
            } else if (!have_original_config) {
                skip_sta = true;
                skip_reason = "wifi_config_unavailable";
            } else if (target_is_open || target_password[0]) {
                wifi_manager_config_t temp_config =
                    wifi_measure_make_temp_sta_config(&original_config,
                                                      target_ssid,
                                                      target_is_open ? "" : target_password);
                wifi_measure_set_phase("sta_connect", 86);
                restore_config = true;
                esp_err_t apply_err = wifi_manager_apply_sta_config(&temp_config);
                if (apply_err == ESP_OK) {
                    (void)wifi_manager_wait_connected(reconnect_timeout_ms);
                    temporary_connect = true;
                } else {
                    skip_sta = true;
                    skip_reason = esp_err_to_name(apply_err);
                }
            } else {
                skip_sta = true;
                skip_reason = "password_required";
            }
        }

        if (skip_sta) {
            wifi_measure_publish_sta_skip(skip_reason,
                                          sta_target_ssid,
                                          sta_duration_ms,
                                          sta_probe_interval_ms,
                                          dns_host,
                                          http_url,
                                          download_url);
        } else {
            (void)wifi_measure_run_sta(sta_duration_ms,
                                       sta_probe_interval_ms,
                                       reconnect_timeout_ms,
                                       sta_target_ssid,
                                       temporary_connect,
                                       dns_host,
                                       http_url,
                                       download_url,
                                       download_max_ms,
                                       download_max_bytes);
            if (keep_connected) {
                wifi_measure_lock();
                s_state.sta.keep_connected = true;
                wifi_measure_unlock();
            }
        }

        if (restore_config && keep_connected && temporary_connect) {
            wifi_measure_lock();
            s_restore_snapshot = original_config;
            wifi_measure_bind_snapshot_config(&s_restore_snapshot);
            s_restore_snapshot_valid = true;
            s_state.sta.keep_connected = true;
            strlcpy(s_state.sta.restore_error,
                    "restore_skipped_keep_connected",
                    sizeof(s_state.sta.restore_error));
            wifi_measure_unlock();
        } else if (restore_config && have_original_config && !wifi_measure_stop_requested()) {
            wifi_measure_set_phase("restore", 99);
            esp_err_t restore_err = wifi_manager_apply_sta_config(&original_config.config);
            bool restore_ok = restore_err == ESP_OK;
            if (restore_ok && original_config.sta_ssid[0]) {
                restore_err = wifi_manager_wait_connected(reconnect_timeout_ms);
                restore_ok = restore_err == ESP_OK;
            }
            wifi_measure_lock();
            s_state.sta.restore_original_ok = restore_ok;
            if (restore_err != ESP_OK) {
                strlcpy(s_state.sta.restore_error,
                        esp_err_to_name(restore_err),
                        sizeof(s_state.sta.restore_error));
            }
            wifi_measure_unlock();
        }
    }

    free(records);

    wifi_measure_lock();
    if (s_state.stop_requested) {
        strlcpy(s_state.phase, "stopped", sizeof(s_state.phase));
        strlcpy(s_state.error, "stopped", sizeof(s_state.error));
    } else if (!s_state.error[0]) {
        strlcpy(s_state.phase, "done", sizeof(s_state.phase));
    }
    s_state.progress = 100;
    s_state.done = true;
    s_state.running = false;
    s_state.stop_requested = false;
    s_state.finished_ms = wifi_measure_now_ms();
    s_state.task = NULL;
    wifi_measure_unlock();

    vTaskDelete(NULL);
}

static esp_err_t wifi_measure_start_common(wifi_measure_job_t job,
                                           const wifi_measure_scan_config_t *config)
{
    esp_err_t err = wifi_measure_ensure_lock();
    char ssid[33] = { 0 };
    char password[65] = { 0 };
    uint8_t channel = 0;
    uint32_t sniff_duration_ms = WIFI_MEASURE_DEFAULT_SNIFF_MS;
    uint32_t reconnect_timeout_ms = WIFI_MEASURE_DEFAULT_RECONNECT_MS;
    uint32_t sta_duration_ms = WIFI_MEASURE_DEFAULT_STA_MS;
    uint32_t sta_probe_interval_ms = WIFI_MEASURE_DEFAULT_STA_INTERVAL_MS;
    uint32_t download_max_ms = WIFI_MEASURE_DEFAULT_DOWNLOAD_MAX_MS;
    uint32_t download_max_bytes = WIFI_MEASURE_DEFAULT_DOWNLOAD_MAX_BYTES;
    bool keep_connected = false;
    char dns_host[64];
    char http_url[160];
    char download_url[160];

    if (err != ESP_OK) {
        return err;
    }
    strlcpy(dns_host, WIFI_MEASURE_DEFAULT_DNS_HOST, sizeof(dns_host));
    strlcpy(http_url, WIFI_MEASURE_DEFAULT_HTTP_URL, sizeof(http_url));
    strlcpy(download_url, WIFI_MEASURE_DEFAULT_DOWNLOAD_URL, sizeof(download_url));
    if (config && config->ssid) {
        strlcpy(ssid, config->ssid, sizeof(ssid));
    }
    if (config && config->password) {
        strlcpy(password, config->password, sizeof(password));
    }
    if (config) {
        channel = config->channel;
        if (config->sniff_duration_ms > 0) {
            sniff_duration_ms = config->sniff_duration_ms;
        }
        if (config->reconnect_timeout_ms > 0) {
            reconnect_timeout_ms = config->reconnect_timeout_ms;
        }
        if (config->sta_duration_ms > 0) {
            sta_duration_ms = config->sta_duration_ms;
        }
        if (config->sta_probe_interval_ms > 0) {
            sta_probe_interval_ms = config->sta_probe_interval_ms;
        }
        if (config->dns_host && config->dns_host[0]) {
            strlcpy(dns_host, config->dns_host, sizeof(dns_host));
        }
        if (config->http_url && config->http_url[0]) {
            strlcpy(http_url, config->http_url, sizeof(http_url));
        }
        if (config->download_url && config->download_url[0]) {
            strlcpy(download_url, config->download_url, sizeof(download_url));
        }
        if (config->download_max_ms > 0) {
            download_max_ms = config->download_max_ms;
        }
        if (config->download_max_bytes > 0) {
            download_max_bytes = config->download_max_bytes;
        }
        keep_connected = config->keep_connected;
    }

    wifi_measure_lock();
    if (s_state.running) {
        wifi_measure_unlock();
        return ESP_ERR_INVALID_STATE;
    }

    memset(s_state.aps, 0, sizeof(s_state.aps));
    s_state.running = true;
    s_state.done = false;
    s_state.stop_requested = false;
    s_state.progress = 0;
    s_state.count = 0;
    s_state.best_index = -1;
    s_state.job = job;
    s_state.sniff_enabled = job == WIFI_MEASURE_JOB_SCORE || job == WIFI_MEASURE_JOB_SNIFF;
    s_state.sniff_done = false;
    s_state.sniff_restore_sta = false;
    s_state.sniff_reconnect_ok = false;
    s_state.sniff_channel = channel;
    s_state.sniff_duration_ms = sniff_duration_ms;
    s_state.reconnect_timeout_ms = reconnect_timeout_ms;
    s_state.sta_duration_ms = sta_duration_ms;
    s_state.sta_probe_interval_ms = sta_probe_interval_ms;
    s_state.download_max_ms = download_max_ms;
    s_state.download_max_bytes = download_max_bytes;
    s_state.keep_connected = keep_connected;
    strlcpy(s_state.dns_host, dns_host, sizeof(s_state.dns_host));
    strlcpy(s_state.http_url, http_url, sizeof(s_state.http_url));
    strlcpy(s_state.download_url, download_url, sizeof(s_state.download_url));
    s_state.sniff_score = -1;
    s_state.sniff_error[0] = '\0';
    s_state.reconnect_error[0] = '\0';
    memset(&s_state.sniff_stats, 0, sizeof(s_state.sniff_stats));
    memset(&s_state.sniff_series, 0, sizeof(s_state.sniff_series));
    memset(&s_state.sta, 0, sizeof(s_state.sta));
    s_state.sta.enabled = job == WIFI_MEASURE_JOB_SCORE || job == WIFI_MEASURE_JOB_STA;
    s_state.sta.duration_ms = sta_duration_ms;
    s_state.sta.probe_interval_ms = sta_probe_interval_ms;
    s_state.sta.score = -1;
    s_state.error[0] = '\0';
    strlcpy(s_state.phase, "queued", sizeof(s_state.phase));
    strlcpy(s_state.target_ssid, ssid, sizeof(s_state.target_ssid));
    strlcpy(s_state.target_password, password, sizeof(s_state.target_password));
    s_state.started_ms = wifi_measure_now_ms();
    s_state.finished_ms = 0;

    BaseType_t ok = xTaskCreate(wifi_measure_task,
                                "wifi_measure",
                                WIFI_MEASURE_TASK_STACK_SIZE,
                                NULL,
                                WIFI_MEASURE_TASK_PRIORITY,
                                &s_state.task);
    if (ok != pdPASS) {
        s_state.running = false;
        s_state.done = true;
        strlcpy(s_state.phase, "error", sizeof(s_state.phase));
        strlcpy(s_state.error, "no_mem", sizeof(s_state.error));
        wifi_measure_unlock();
        return ESP_ERR_NO_MEM;
    }
    wifi_measure_unlock();
    return ESP_OK;
}

esp_err_t wifi_measure_start_scan(const wifi_measure_scan_config_t *config)
{
    return wifi_measure_start_common(WIFI_MEASURE_JOB_SCAN, config);
}

esp_err_t wifi_measure_start_score(const wifi_measure_scan_config_t *config)
{
    return wifi_measure_start_common(WIFI_MEASURE_JOB_SCORE, config);
}

esp_err_t wifi_measure_start_sniff(const wifi_measure_scan_config_t *config)
{
    return wifi_measure_start_common(WIFI_MEASURE_JOB_SNIFF, config);
}

esp_err_t wifi_measure_start_sta(const wifi_measure_scan_config_t *config)
{
    return wifi_measure_start_common(WIFI_MEASURE_JOB_STA, config);
}

esp_err_t wifi_measure_stop(void)
{
    esp_err_t err = wifi_measure_ensure_lock();

    if (err != ESP_OK) {
        return err;
    }

    wifi_measure_lock();
    if (s_state.running) {
        s_state.stop_requested = true;
        strlcpy(s_state.phase, "stopping", sizeof(s_state.phase));
    }
    wifi_measure_unlock();
    return ESP_OK;
}

esp_err_t wifi_measure_restore_last(uint32_t timeout_ms)
{
    esp_err_t err = wifi_measure_ensure_lock();
    wifi_measure_wifi_config_snapshot_t restore = { 0 };

    if (err != ESP_OK) {
        return err;
    }

    wifi_measure_lock();
    if (s_state.running) {
        wifi_measure_unlock();
        return ESP_ERR_INVALID_STATE;
    }
    if (!s_restore_snapshot_valid) {
        wifi_measure_unlock();
        return ESP_ERR_NOT_FOUND;
    }
    restore = s_restore_snapshot;
    wifi_measure_bind_snapshot_config(&restore);
    wifi_measure_unlock();

    err = wifi_manager_apply_sta_config(&restore.config);
    if (err != ESP_OK) {
        return err;
    }

    if (restore.sta_ssid[0]) {
        err = wifi_manager_wait_connected(timeout_ms ? timeout_ms : WIFI_MEASURE_DEFAULT_RECONNECT_MS);
        if (err != ESP_OK) {
            return err;
        }
    }

    wifi_measure_lock();
    s_restore_snapshot_valid = false;
    wifi_measure_unlock();
    return ESP_OK;
}

static void wifi_measure_json_append(wifi_measure_json_writer_t *writer, const char *fmt, ...)
{
    va_list args;
    int written;

    if (!writer || writer->truncated || writer->len >= writer->size) {
        return;
    }

    va_start(args, fmt);
    written = vsnprintf(writer->buf + writer->len, writer->size - writer->len, fmt, args);
    va_end(args);

    if (written < 0) {
        writer->truncated = true;
        return;
    }
    if ((size_t)written >= writer->size - writer->len) {
        writer->len = writer->size - 1;
        writer->truncated = true;
        return;
    }
    writer->len += (size_t)written;
}

static void wifi_measure_json_string(wifi_measure_json_writer_t *writer, const char *value)
{
    const char *s = value ? value : "";

    wifi_measure_json_append(writer, "\"");
    for (; *s && !writer->truncated; ++s) {
        unsigned char c = (unsigned char)*s;

        if (c == '"' || c == '\\') {
            wifi_measure_json_append(writer, "\\%c", c);
        } else if (c == '\n') {
            wifi_measure_json_append(writer, "\\n");
        } else if (c == '\r') {
            wifi_measure_json_append(writer, "\\r");
        } else if (c == '\t') {
            wifi_measure_json_append(writer, "\\t");
        } else if (c < 0x20) {
            wifi_measure_json_append(writer, "\\u%04x", c);
        } else {
            wifi_measure_json_append(writer, "%c", c);
        }
    }
    wifi_measure_json_append(writer, "\"");
}

static void wifi_measure_json_ap(wifi_measure_json_writer_t *writer,
                                 const wifi_measure_ap_result_t *ap)
{
    wifi_measure_json_append(writer, "{\"ssid\":");
    wifi_measure_json_string(writer, ap->record.ssid);
    wifi_measure_json_append(writer,
                             ",\"bssid\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"rssi\":%d,\"channel\":%u,\"auth\":",
                             ap->record.bssid[0], ap->record.bssid[1],
                             ap->record.bssid[2], ap->record.bssid[3],
                             ap->record.bssid[4], ap->record.bssid[5],
                             ap->record.rssi,
                             ap->record.primary);
    wifi_measure_json_string(writer, wifi_measure_auth_to_str(ap->record.authmode));
    wifi_measure_json_append(writer,
                             ",\"same_channel_count\":%u,\"same_ssid_count\":%u,"
                             "\"rssi_score\":%d,\"auth_score\":%d,"
                             "\"congestion_score\":%d,\"score\":%d}",
                             ap->same_channel_count,
                             ap->same_ssid_count,
                             ap->rssi_score,
                             ap->auth_score,
                             ap->congestion_score,
                             ap->score);
}

static void wifi_measure_json_int_array(wifi_measure_json_writer_t *writer,
                                        const int *values,
                                        int count)
{
    wifi_measure_json_append(writer, "[");
    for (int i = 0; i < count; ++i) {
        if (i > 0) {
            wifi_measure_json_append(writer, ",");
        }
        wifi_measure_json_append(writer, "%d", values[i]);
    }
    wifi_measure_json_append(writer, "]");
}

static void wifi_measure_json_sniff(wifi_measure_json_writer_t *writer)
{
    const wifi_measure_sniff_stats_t *stats = &s_state.sniff_stats;
    const wifi_measure_sniff_series_t *series = &s_state.sniff_series;

    wifi_measure_json_append(writer,
                             "{\"enabled\":%s,\"done\":%s,\"channel\":%u,"
                             "\"duration_ms\":%u,\"score\":%d,"
                             "\"restore_sta\":%s,\"reconnect_ok\":%s,"
                             "\"error\":",
                             s_state.sniff_enabled ? "true" : "false",
                             s_state.sniff_done ? "true" : "false",
                             s_state.sniff_channel,
                             s_state.sniff_duration_ms,
                             s_state.sniff_score,
                             s_state.sniff_restore_sta ? "true" : "false",
                             s_state.sniff_reconnect_ok ? "true" : "false");
    if (s_state.sniff_error[0]) {
        wifi_measure_json_string(writer, s_state.sniff_error);
    } else {
        wifi_measure_json_append(writer, "null");
    }

    wifi_measure_json_append(writer, ",\"reconnect_error\":");
    if (s_state.reconnect_error[0]) {
        wifi_measure_json_string(writer, s_state.reconnect_error);
    } else {
        wifi_measure_json_append(writer, "null");
    }

    wifi_measure_json_append(writer,
                             ",\"stats\":{\"valid\":%s,\"frames\":%" PRIu32
                             ",\"bytes\":%" PRIu32 ",\"data_frames\":%" PRIu32
                             ",\"retry_data_frames\":%" PRIu32
                             ",\"mgmt_frames\":%" PRIu32 ",\"beacons\":%" PRIu32
                             ",\"retry_rate_x100\":%d,\"data_ratio_x100\":%d,"
                             "\"frame_density_fps\":%d,\"byte_density_kbps\":%d,"
                             "\"beacon_jitter_ms\":%d}",
                             stats->valid ? "true" : "false",
                             stats->frames,
                             stats->bytes,
                             stats->data_frames,
                             stats->retry_data_frames,
                             stats->mgmt_frames,
                             stats->beacons,
                             stats->retry_rate_x100,
                             stats->data_ratio_x100,
                             stats->frame_density_fps,
                             stats->byte_density_kbps,
                             stats->beacon_jitter_ms);

    wifi_measure_json_append(writer, ",\"series\":{\"n\":%d,\"beacon_jitter_ms\":", series->n);
    wifi_measure_json_int_array(writer, series->beacon_jitter_ms, series->n);
    wifi_measure_json_append(writer, ",\"frame_density\":");
    wifi_measure_json_int_array(writer, series->frame_density, series->n);
    wifi_measure_json_append(writer, ",\"retry_rate_x100\":");
    wifi_measure_json_int_array(writer, series->retry_rate_x100, series->n);
    wifi_measure_json_append(writer, "}}");
}

static void wifi_measure_json_sta(wifi_measure_json_writer_t *writer)
{
    const wifi_measure_sta_result_t *sta = &s_state.sta;

    wifi_measure_json_append(writer,
                             "{\"enabled\":%s,\"done\":%s,"
                             "\"connected_initial\":%s,\"connected_final\":%s,"
                             "\"temporary_connect\":%s,\"restore_original_ok\":%s,"
                             "\"keep_connected\":%s,"
                             "\"duration_ms\":%" PRIu32 ",\"probe_interval_ms\":%" PRIu32
                             ",\"samples\":%" PRIu32 ",\"connected_samples\":%" PRIu32
                             ",\"disconnected_samples\":%" PRIu32
                             ",\"ping_sent\":%" PRIu32 ",\"ping_recv\":%" PRIu32
                             ",\"ping_loss_pct\":%u,"
                             "\"avg_rssi\":%d,\"min_rssi\":%d,\"max_rssi\":%d,"
                             "\"avg_ping_ms\":%d,"
                             "\"dns_ok\":%s,\"dns_ms\":%d,"
                             "\"http_ok\":%s,\"tcp_ms\":%d,\"http_ms\":%d,\"http_status\":%d,"
                             "\"download_ok\":%s,\"download_ms\":%d,"
                             "\"download_bytes\":%" PRIu32 ",\"download_kbps\":%d,"
                             "\"score\":%d,\"ip\":",
                             sta->enabled ? "true" : "false",
                             sta->done ? "true" : "false",
                             sta->connected_initial ? "true" : "false",
                             sta->connected_final ? "true" : "false",
                             sta->temporary_connect ? "true" : "false",
                             sta->restore_original_ok ? "true" : "false",
                             sta->keep_connected ? "true" : "false",
                             sta->duration_ms,
                             sta->probe_interval_ms,
                             sta->samples,
                             sta->connected_samples,
                             sta->disconnected_samples,
                             sta->ping_sent,
                             sta->ping_recv,
                             sta->ping_loss_pct,
                             sta->avg_rssi,
                             sta->min_rssi,
                             sta->max_rssi,
                             sta->avg_ping_ms,
                             sta->dns_ok ? "true" : "false",
                             sta->dns_ms,
                             sta->http_ok ? "true" : "false",
                             sta->tcp_ms,
                             sta->http_ms,
                             sta->http_status,
                             sta->download_ok ? "true" : "false",
                             sta->download_ms,
                             sta->download_bytes,
                             sta->download_kbps,
                             sta->score);
    wifi_measure_json_string(writer, sta->ip);
    wifi_measure_json_append(writer, ",\"target_ssid\":");
    wifi_measure_json_string(writer, sta->target_ssid);
    wifi_measure_json_append(writer, ",\"gateway\":");
    wifi_measure_json_string(writer, sta->gateway);
    wifi_measure_json_append(writer, ",\"dns_host\":");
    wifi_measure_json_string(writer, sta->dns_host);
    wifi_measure_json_append(writer, ",\"dns_ip\":");
    wifi_measure_json_string(writer, sta->dns_ip);
    wifi_measure_json_append(writer, ",\"http_url\":");
    wifi_measure_json_string(writer, sta->http_url);
    wifi_measure_json_append(writer, ",\"download_url\":");
    wifi_measure_json_string(writer, sta->download_url);
    wifi_measure_json_append(writer, ",\"error\":");
    if (sta->error[0]) {
        wifi_measure_json_string(writer, sta->error);
    } else {
        wifi_measure_json_append(writer, "null");
    }
    wifi_measure_json_append(writer, ",\"restore_error\":");
    if (sta->restore_error[0]) {
        wifi_measure_json_string(writer, sta->restore_error);
    } else {
        wifi_measure_json_append(writer, "null");
    }
    wifi_measure_json_append(writer, ",\"series\":{\"n\":%d,\"rssi\":", sta->series_n);
    wifi_measure_json_int_array(writer, sta->rssi_series, sta->series_n);
    wifi_measure_json_append(writer, ",\"ping_ms\":");
    wifi_measure_json_int_array(writer, sta->ping_ms_series, sta->series_n);
    wifi_measure_json_append(writer, "}}");
}

esp_err_t wifi_measure_get_status_json(char *buf, size_t size)
{
    esp_err_t err = wifi_measure_ensure_lock();
    wifi_measure_json_writer_t writer = {
        .buf = buf,
        .size = size,
    };

    if (!buf || size == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (err != ESP_OK) {
        return err;
    }

    wifi_measure_lock();
    wifi_measure_json_append(&writer,
                             "{\"running\":%s,\"done\":%s,\"phase\":",
                             s_state.running ? "true" : "false",
                             s_state.done ? "true" : "false");
    wifi_measure_json_string(&writer, s_state.phase[0] ? s_state.phase : "idle");
    wifi_measure_json_append(&writer,
                             ",\"progress\":%d,\"count\":%u,\"sniff_enabled\":%s,"
                             "\"sniff_done\":%s,\"sta_enabled\":%s,\"sta_done\":%s,"
                             "\"target_ssid\":",
                             s_state.progress,
                             s_state.count,
                             s_state.sniff_enabled ? "true" : "false",
                             s_state.sniff_done ? "true" : "false",
                             s_state.sta.enabled ? "true" : "false",
                             s_state.sta.done ? "true" : "false");
    wifi_measure_json_string(&writer, s_state.target_ssid);
    wifi_measure_json_append(&writer, ",\"error\":");
    if (s_state.error[0]) {
        wifi_measure_json_string(&writer, s_state.error);
    } else {
        wifi_measure_json_append(&writer, "null");
    }
    wifi_measure_json_append(&writer, "}");
    wifi_measure_unlock();

    return writer.truncated ? ESP_ERR_INVALID_SIZE : ESP_OK;
}

esp_err_t wifi_measure_get_report_json(char *buf, size_t size)
{
    esp_err_t err = wifi_measure_ensure_lock();
    wifi_measure_json_writer_t writer = {
        .buf = buf,
        .size = size,
    };

    if (!buf || size == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (err != ESP_OK) {
        return err;
    }

    wifi_measure_lock();
    wifi_measure_json_append(&writer,
                             "{\"running\":%s,\"done\":%s,\"phase\":",
                             s_state.running ? "true" : "false",
                             s_state.done ? "true" : "false");
    wifi_measure_json_string(&writer, s_state.phase[0] ? s_state.phase : "idle");
    wifi_measure_json_append(&writer,
                             ",\"progress\":%d,\"target_ssid\":",
                             s_state.progress);
    wifi_measure_json_string(&writer, s_state.target_ssid);
    wifi_measure_json_append(&writer,
                             ",\"count\":%u,\"started_ms\":%lld,\"finished_ms\":%lld,"
                             "\"error\":",
                             s_state.count,
                             (long long)s_state.started_ms,
                             (long long)s_state.finished_ms);
    if (s_state.error[0]) {
        wifi_measure_json_string(&writer, s_state.error);
    } else {
        wifi_measure_json_append(&writer, "null");
    }

    wifi_measure_json_append(&writer, ",\"best\":");
    if (s_state.best_index >= 0 && s_state.best_index < s_state.count) {
        wifi_measure_json_ap(&writer, &s_state.aps[s_state.best_index]);
    } else {
        wifi_measure_json_append(&writer, "null");
    }

    wifi_measure_json_append(&writer, ",\"aps\":[");
    for (uint16_t i = 0; i < s_state.count; ++i) {
        if (i > 0) {
            wifi_measure_json_append(&writer, ",");
        }
        wifi_measure_json_ap(&writer, &s_state.aps[i]);
    }
    wifi_measure_json_append(&writer, "],\"sniff\":");
    wifi_measure_json_sniff(&writer);
    wifi_measure_json_append(&writer, ",\"sta\":");
    wifi_measure_json_sta(&writer);
    wifi_measure_json_append(&writer, "}");
    wifi_measure_unlock();

    return writer.truncated ? ESP_ERR_INVALID_SIZE : ESP_OK;
}

static void wifi_measure_json_ap_brief(wifi_measure_json_writer_t *writer,
                                       const wifi_measure_ap_result_t *ap)
{
    wifi_measure_json_append(writer, "{\"ssid\":");
    wifi_measure_json_string(writer, ap->record.ssid);
    wifi_measure_json_append(writer,
                             ",\"bssid\":\"%02x:%02x:%02x:%02x:%02x:%02x\","
                             "\"rssi\":%d,\"channel\":%u,\"auth\":",
                             ap->record.bssid[0], ap->record.bssid[1],
                             ap->record.bssid[2], ap->record.bssid[3],
                             ap->record.bssid[4], ap->record.bssid[5],
                             ap->record.rssi,
                             ap->record.primary);
    wifi_measure_json_string(writer, wifi_measure_auth_to_str(ap->record.authmode));
    wifi_measure_json_append(writer, ",\"score\":%d}", ap->score);
}

esp_err_t wifi_measure_get_ap_list_json(char *buf, size_t size)
{
    esp_err_t err = wifi_measure_ensure_lock();
    wifi_measure_json_writer_t writer = {
        .buf = buf,
        .size = size,
    };

    if (!buf || size == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (err != ESP_OK) {
        return err;
    }

    wifi_measure_lock();
    wifi_measure_json_append(&writer,
                             "{\"running\":%s,\"done\":%s,\"phase\":",
                             s_state.running ? "true" : "false",
                             s_state.done ? "true" : "false");
    wifi_measure_json_string(&writer, s_state.phase[0] ? s_state.phase : "idle");
    wifi_measure_json_append(&writer,
                             ",\"progress\":%d,\"count\":%u,\"best_index\":%d,\"aps\":[",
                             s_state.progress,
                             s_state.count,
                             (int)s_state.best_index);
    for (uint16_t i = 0; i < s_state.count; ++i) {
        if (i > 0) {
            wifi_measure_json_append(&writer, ",");
        }
        wifi_measure_json_ap_brief(&writer, &s_state.aps[i]);
    }
    wifi_measure_json_append(&writer, "]}");
    wifi_measure_unlock();

    return writer.truncated ? ESP_ERR_INVALID_SIZE : ESP_OK;
}

esp_err_t wifi_measure_get_ap_result_json(char *buf, size_t size, uint16_t index)
{
    esp_err_t err = wifi_measure_ensure_lock();
    wifi_measure_json_writer_t writer = {
        .buf = buf,
        .size = size,
    };

    if (!buf || size == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (err != ESP_OK) {
        return err;
    }

    wifi_measure_lock();
    wifi_measure_json_append(&writer,
                             "{\"running\":%s,\"done\":%s,\"phase\":",
                             s_state.running ? "true" : "false",
                             s_state.done ? "true" : "false");
    wifi_measure_json_string(&writer, s_state.phase[0] ? s_state.phase : "idle");
    wifi_measure_json_append(&writer,
                             ",\"progress\":%d,\"count\":%u,\"best_index\":%d,"
                             "\"index\":%u,\"target_ssid\":",
                             s_state.progress,
                             s_state.count,
                             (int)s_state.best_index,
                             index);
    wifi_measure_json_string(&writer, s_state.target_ssid);
    wifi_measure_json_append(&writer, ",\"ap\":");
    if (index < s_state.count) {
        wifi_measure_json_ap(&writer, &s_state.aps[index]);
    } else {
        wifi_measure_json_append(&writer, "null");
    }
    wifi_measure_json_append(&writer, "}");
    wifi_measure_unlock();

    return writer.truncated ? ESP_ERR_INVALID_SIZE : ESP_OK;
}
