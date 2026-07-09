/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * wifi_measure_ui: serial-screen front-end for wifi_measure.
 *
 * State machine:  HOME -> LIST -> RUNNING -> DETAIL ;  PASSWORD side-branch.
 * Measurement is a single wifi_measure_start_score() call (the SCORE job runs
 * scan + score + sniff + sta with the built-in password logic), so the UI only
 * has to render progress and, on completion, fetch the result.
 */
#include "wifi_measure_ui.h"
#include "wifi_measure_ui_screen.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "cJSON.h"
#include "esp_err.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "serial_screen.h"
#include "wifi_measure.h"

#ifndef CONFIG_SERIAL_SCREEN_ENABLE
#define CONFIG_SERIAL_SCREEN_ENABLE 1
#endif

static const char *TAG = "wifi_measure_ui";

#define UI_POLL_MS         300
#define UI_TASK_STACK     6144
#define UI_TASK_PRIO        4
#define UI_JSON_BUF      16384    /* full report (aps[] + sniff.series + sta) can exceed 6K */

typedef enum {
    UI_STATE_IDLE = 0,
    UI_STATE_HOME,
    UI_STATE_LIST,
    UI_STATE_RUNNING,
    UI_STATE_DETAIL,
    UI_STATE_PASSWORD,
    UI_STATE_CLAW,
} ui_state_t;

typedef enum {
    UI_ACT_NONE = 0,
    UI_ACT_SCAN,
    UI_ACT_SCORE,
} ui_action_t;

typedef struct {
    char ssid[33];
    char bssid[18];
    int8_t rssi;
    uint8_t channel;
    uint8_t same_channel;
    char auth[16];
    int score;
} ui_ap_t;

typedef struct {
    ui_state_t state;
    ui_action_t action;
    ui_ap_t aps[UI_MAX_APS];
    int ap_count;
    int best_index;
    int list_offset;          /* first AP shown on the current list page */
    int detail_index;         /* AP shown on the detail page */
    int pending_ap;           /* AP awaiting a password on the password page */
    int sniff_score;          /* from the last report */
    int sta_score;
    int sniff_retry;          /* retry_rate_x100 from report */
    int sniff_density;        /* frame_density_fps */
    int sta_loss;             /* ping_loss_pct */
    int sta_ping;             /* avg_ping_ms */
    int sta_dl;               /* download_kbps */
    bool running;
    bool done;
    char phase[16];
    int progress;
    char last_phase[16];      /* last phase rendered (to avoid spamming the screen) */
    int last_progress;
    char claw_reply[512];          /* page5: last agent reply (\r-separated lines) */
    wifi_measure_ui_claw_send_fn claw_send_fn;  /* page5: emit to agent, injected by main.c */
    TaskHandle_t task;
    SemaphoreHandle_t lock;
} wifi_measure_ui_t;

static wifi_measure_ui_t s_ui;

/* ---- small helpers ---- */

static bool auth_is_open(const char *auth)
{
    return auth && strcmp(auth, "open") == 0;
}

static void secure_wipe(char *s, size_t n)
{
    if (s && n) {
        memset(s, 0, n);
    }
}

static const char *phase_label(const char *phase)
{
    if (!phase || !phase[0]) {
        return "idle";
    }
    if (!strncmp(phase, "scan", 4))            return "扫描中";
    if (!strncmp(phase, "sniff_prepare", 12))  return "抓包准备";
    if (!strncmp(phase, "sniff", 5))           return "抓包中";
    if (!strncmp(phase, "reconnect", 9))       return "重连中";
    if (!strncmp(phase, "sta_prepare", 10))    return "关联准备";
    if (!strncmp(phase, "sta_connect", 10))    return "关联中";
    if (!strncmp(phase, "sta", 3))             return "关联测试";
    if (!strncmp(phase, "dns", 3))             return "DNS测试";
    if (!strncmp(phase, "http", 4))            return "HTTP测试";
    if (!strncmp(phase, "download", 8))        return "下载测速";
    if (!strncmp(phase, "restore", 7))         return "恢复中";
    if (!strncmp(phase, "done", 4))            return "完成";
    if (!strncmp(phase, "error", 5))           return "错误";
    if (!strncmp(phase, "stop", 4))            return "已停止";
    if (!strncmp(phase, "queued", 6))          return "排队中";
    return phase;
}

static void build_measure_config(wifi_measure_scan_config_t *cfg,
                                 const char *ssid,
                                 const char *password)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->ssid = ssid ? ssid : "";
    cfg->password = password ? password : "";
    cfg->channel = 0;
    cfg->sniff_duration_ms = 5000;
    cfg->reconnect_timeout_ms = 10000;
    cfg->sta_duration_ms = 15000;
    cfg->sta_probe_interval_ms = 1000;
    cfg->dns_host = "223.5.5.5";
    cfg->http_url = "http://connect.rom.miui.com/generate_204";
    cfg->download_url = "http://www.baidu.com";
    cfg->download_max_ms = 8000;
    cfg->download_max_bytes = 256 * 1024;
    cfg->keep_connected = false;
}

/* ---- cJSON parsing (refresh the local cache from wifi_measure JSON) ---- */

static void refresh_ap_cache(void)
{
    static char buf[UI_JSON_BUF];
    wifi_measure_get_ap_list_json(buf, sizeof(buf));

    cJSON *root = cJSON_Parse(buf);
    if (!root) {
        return;
    }

    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    s_ui.ap_count = 0;
    s_ui.best_index = -1;

    cJSON *jcount = cJSON_GetObjectItem(root, "count");
    cJSON *jbest = cJSON_GetObjectItem(root, "best_index");
    if (cJSON_IsNumber(jcount)) {
        s_ui.ap_count = jcount->valueint;
        if (s_ui.ap_count > UI_MAX_APS) {
            s_ui.ap_count = UI_MAX_APS;
        }
    }
    if (cJSON_IsNumber(jbest)) {
        s_ui.best_index = jbest->valueint;
    }

    cJSON *aps = cJSON_GetObjectItem(root, "aps");
    if (cJSON_IsArray(aps)) {
        int i = 0;
        cJSON *ap;
        cJSON_ArrayForEach(ap, aps) {
            if (i >= s_ui.ap_count) {
                break;
            }
            ui_ap_t *a = &s_ui.aps[i];
            memset(a, 0, sizeof(*a));
            cJSON *j;
            j = cJSON_GetObjectItem(ap, "ssid");     if (cJSON_IsString(j)) strlcpy(a->ssid, j->valuestring, sizeof(a->ssid));
            j = cJSON_GetObjectItem(ap, "bssid");    if (cJSON_IsString(j)) strlcpy(a->bssid, j->valuestring, sizeof(a->bssid));
            j = cJSON_GetObjectItem(ap, "rssi");     if (cJSON_IsNumber(j)) a->rssi = (int8_t)j->valueint;
            j = cJSON_GetObjectItem(ap, "channel");  if (cJSON_IsNumber(j)) a->channel = (uint8_t)j->valueint;
            j = cJSON_GetObjectItem(ap, "auth");     if (cJSON_IsString(j)) strlcpy(a->auth, j->valuestring, sizeof(a->auth));
            j = cJSON_GetObjectItem(ap, "score");    if (cJSON_IsNumber(j)) a->score = j->valueint;
            i++;
        }
        s_ui.ap_count = i;
    }
    xSemaphoreGive(s_ui.lock);
    cJSON_Delete(root);
}

static void refresh_report_scores(void)
{
    static char buf[UI_JSON_BUF];
    esp_err_t err = wifi_measure_get_report_json(buf, sizeof(buf));
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "get_report_json err=%s", esp_err_to_name(err));
        return;
    }
    cJSON *root = cJSON_Parse(buf);
    if (!root) {
        ESP_LOGW(TAG, "report parse failed (truncated? len=%u)", (unsigned)strlen(buf));
        return;
    }
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    s_ui.sniff_score = 0;
    s_ui.sta_score = 0;
    s_ui.sniff_retry = 0;
    s_ui.sniff_density = 0;
    s_ui.sta_loss = 0;
    s_ui.sta_ping = 0;
    s_ui.sta_dl = 0;
    cJSON *sniff = cJSON_GetObjectItem(root, "sniff");
    cJSON *ss = sniff ? cJSON_GetObjectItem(sniff, "score") : NULL;
    if (cJSON_IsNumber(ss)) {
        s_ui.sniff_score = ss->valueint;
    }
    cJSON *sstats = sniff ? cJSON_GetObjectItem(sniff, "stats") : NULL;
    cJSON *rr = sstats ? cJSON_GetObjectItem(sstats, "retry_rate_x100") : NULL;
    if (cJSON_IsNumber(rr)) {
        s_ui.sniff_retry = rr->valueint;
    }
    cJSON *fd = sstats ? cJSON_GetObjectItem(sstats, "frame_density_fps") : NULL;
    if (cJSON_IsNumber(fd)) {
        s_ui.sniff_density = fd->valueint;
    }
    cJSON *sta = cJSON_GetObjectItem(root, "sta");
    cJSON *ts = sta ? cJSON_GetObjectItem(sta, "score") : NULL;
    if (cJSON_IsNumber(ts)) {
        s_ui.sta_score = ts->valueint;
    }
    cJSON *pl = sta ? cJSON_GetObjectItem(sta, "ping_loss_pct") : NULL;
    if (cJSON_IsNumber(pl)) {
        s_ui.sta_loss = pl->valueint;
    }
    cJSON *pg = sta ? cJSON_GetObjectItem(sta, "avg_ping_ms") : NULL;
    if (cJSON_IsNumber(pg)) {
        s_ui.sta_ping = pg->valueint;
    }
    cJSON *dl = sta ? cJSON_GetObjectItem(sta, "download_kbps") : NULL;
    if (cJSON_IsNumber(dl)) {
        s_ui.sta_dl = dl->valueint;
    }
    int sr = s_ui.sniff_retry, sd = s_ui.sniff_density;
    int sl = s_ui.sta_loss, sp = s_ui.sta_ping, sdl = s_ui.sta_dl;
    xSemaphoreGive(s_ui.lock);
    cJSON_Delete(root);
    ESP_LOGI(TAG, "report params: sniff retry=%d dens=%d | sta loss=%d ping=%d dl=%d",
             sr, sd, sl, sp, sdl);
}

static bool fetch_status(bool *running, bool *done, char *phase, size_t phase_sz, int *progress)
{
    char buf[512];
    if (wifi_measure_get_status_json(buf, sizeof(buf)) != ESP_OK) {
        return false;
    }
    cJSON *root = cJSON_Parse(buf);
    if (!root) {
        return false;
    }
    cJSON *jr = cJSON_GetObjectItem(root, "running");
    cJSON *jd = cJSON_GetObjectItem(root, "done");
    cJSON *jp = cJSON_GetObjectItem(root, "phase");
    cJSON *jpr = cJSON_GetObjectItem(root, "progress");
    if (running && cJSON_IsBool(jr)) {
        *running = cJSON_IsTrue(jr);
    }
    if (done && cJSON_IsBool(jd)) {
        *done = cJSON_IsTrue(jd);
    }
    if (phase && phase_sz && cJSON_IsString(jp)) {
        strlcpy(phase, jp->valuestring, phase_sz);
    }
    if (progress && cJSON_IsNumber(jpr)) {
        *progress = jpr->valueint;
    }
    cJSON_Delete(root);
    return true;
}

/* fetch one AP's full result (sub-scores) by index */
static bool fetch_ap_detail(int index, ui_ap_t *out, int *rssi_scr, int *auth_scr, int *cong_scr)
{
    if (index < 0) {
        return false;
    }
    static char buf[2048];
    if (wifi_measure_get_ap_result_json(buf, sizeof(buf), (uint16_t)index) != ESP_OK) {
        return false;
    }
    cJSON *root = cJSON_Parse(buf);
    if (!root) {
        return false;
    }
    bool ok = false;
    cJSON *ap = cJSON_GetObjectItem(root, "ap");
    if (ap) {
        if (out) {
            memset(out, 0, sizeof(*out));
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            if (index < s_ui.ap_count) {
                *out = s_ui.aps[index];   /* ssid/bssid/rssi/channel/auth from the cache */
            }
            xSemaphoreGive(s_ui.lock);
        }
        cJSON *j;
        j = cJSON_GetObjectItem(ap, "rssi_score");        if (rssi_scr && cJSON_IsNumber(j)) *rssi_scr = j->valueint;
        j = cJSON_GetObjectItem(ap, "auth_score");        if (auth_scr && cJSON_IsNumber(j)) *auth_scr = j->valueint;
        j = cJSON_GetObjectItem(ap, "congestion_score");  if (cong_scr && cJSON_IsNumber(j)) *cong_scr = j->valueint;
        j = cJSON_GetObjectItem(ap, "score");             if (out && cJSON_IsNumber(j)) out->score = j->valueint;
        j = cJSON_GetObjectItem(ap, "channel");           if (out && cJSON_IsNumber(j)) out->channel = (uint8_t)j->valueint;
        j = cJSON_GetObjectItem(ap, "auth");              if (out && cJSON_IsString(j)) strlcpy(out->auth, j->valuestring, sizeof(out->auth));
        j = cJSON_GetObjectItem(ap, "same_channel_count"); if (out && cJSON_IsNumber(j)) out->same_channel = (uint8_t)j->valueint;
        ok = true;
    }
    cJSON_Delete(root);
    return ok;
}

/* Local advice fallback: rough rules on score/RSSI (thresholds are heuristic).
 * TODO: when the espclaw agent advice is wired in (via wifi_network_expert.lua
 * or an agent API), prefer the agent's advice over this fallback. */
static void build_advice(const ui_ap_t *ap, char *out, size_t sz)
{
    if (!ap || !out || sz == 0) {
        return;
    }
    if (ap->rssi != 0 && ap->rssi < -75) {
        snprintf(out, sz, "信号弱,请靠近");
    } else if (ap->score >= 85) {
        snprintf(out, sz, "优秀,可直接使用");
    } else if (ap->score >= 60) {
        snprintf(out, sz, "一般,可用");
    } else {
        snprintf(out, sz, "较差,需优化");
    }
}

/* ---- screen rendering ---- */

static void render_home(void)
{
    serial_screen_goto_page(SS_PAGE_HOME);
}

static void render_list(void)
{
    ui_ap_t aps[SS_ROWS_PER_PAGE];
    int count = 0, offset = 0, total = 0;
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    total = s_ui.ap_count;
    offset = s_ui.list_offset;
    int n = total - offset;
    if (n > SS_ROWS_PER_PAGE) {
        n = SS_ROWS_PER_PAGE;
    }
    if (n < 0) {
        n = 0;
    }
    for (int i = 0; i < n; ++i) {
        aps[i] = s_ui.aps[offset + i];
    }
    count = n;
    xSemaphoreGive(s_ui.lock);

    serial_screen_goto_page(SS_PAGE_LIST);

    for (int row = 0; row < SS_ROWS_PER_PAGE; ++row) {
        char obj[16];
        char val[32];
        if (row < count) {
            const ui_ap_t *a = &aps[row];
            snprintf(obj, sizeof(obj), SSFMT_LIST_SSID, row);
            serial_screen_set_txt(obj, a->ssid[0] ? a->ssid : " ");
            snprintf(obj, sizeof(obj), SSFMT_LIST_RSSI, row);
            snprintf(val, sizeof(val), "%d", a->rssi);
            serial_screen_set_txt(obj, val);
            snprintf(obj, sizeof(obj), SSFMT_LIST_CH, row);
            snprintf(val, sizeof(val), "%u", (unsigned)a->channel);
            serial_screen_set_txt(obj, val);
        } else {
            snprintf(obj, sizeof(obj), SSFMT_LIST_SSID, row);
            serial_screen_set_txt(obj, " ");
            snprintf(obj, sizeof(obj), SSFMT_LIST_RSSI, row);
            serial_screen_set_txt(obj, " ");
            snprintf(obj, sizeof(obj), SSFMT_LIST_CH, row);
            serial_screen_set_txt(obj, " ");
        }
    }

    /* page indicator "cur/total" (1-based) */
    int pages = (total + SS_ROWS_PER_PAGE - 1) / SS_ROWS_PER_PAGE;
    if (pages < 1) {
        pages = 1;
    }
    int cur = offset / SS_ROWS_PER_PAGE + 1;
    char pind[32];
    snprintf(pind, sizeof(pind), "%d/%d", cur, pages);
    serial_screen_set_txt(OBJ_LIST_PAGE, pind);
}

static void render_running(void)
{
    serial_screen_goto_page(SS_PAGE_RUNNING);
    char target[33];
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    strlcpy(target, (s_ui.detail_index >= 0 && s_ui.detail_index < s_ui.ap_count)
                     ? s_ui.aps[s_ui.detail_index].ssid : "", sizeof(target));
    xSemaphoreGive(s_ui.lock);
    serial_screen_set_txt(OBJ_RUN_TARGET, target[0] ? target : " ");
    s_ui.last_phase[0] = '\0';
    s_ui.last_progress = -1;
}

static void render_detail(void)
{
    int index = s_ui.detail_index;
    ui_ap_t ap;
    int sniff_retry = 0, sniff_density = 0, sta_loss = 0, sta_ping = 0, sta_dl = 0;
    memset(&ap, 0, sizeof(ap));

    if (!fetch_ap_detail(index, &ap, NULL, NULL, NULL)) {
        serial_screen_set_txt(OBJ_DET_SSID, "无数据");
        return;
    }
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    sniff_retry = s_ui.sniff_retry;
    sniff_density = s_ui.sniff_density;
    sta_loss = s_ui.sta_loss;
    sta_ping = s_ui.sta_ping;
    sta_dl = s_ui.sta_dl;
    xSemaphoreGive(s_ui.lock);

    serial_screen_goto_page(SS_PAGE_DETAIL);

    char val[64];
    serial_screen_set_txt(OBJ_DET_SSID, ap.ssid[0] ? ap.ssid : " ");
    snprintf(val, sizeof(val), "%d", ap.rssi);
    serial_screen_set_txt(OBJ_DET_RSSI, val);
    snprintf(val, sizeof(val), "%u", ap.channel);
    serial_screen_set_txt(OBJ_DET_CHANNEL, val);
    snprintf(val, sizeof(val), "%d", ap.score);
    serial_screen_set_txt(OBJ_DET_SCORE, val);
    snprintf(val, sizeof(val), "同频 %u", ap.same_channel);
    serial_screen_set_txt(OBJ_DET_CONG_SCR, val);
    snprintf(val, sizeof(val), "重传 %d%% 密度 %d", sniff_retry / 100, sniff_density);
    serial_screen_set_txt(OBJ_DET_SNIFF_SCR, val);
    snprintf(val, sizeof(val), "丢包 %d%% 时延 %dms 速率 %dkbps", sta_loss, sta_ping, sta_dl);
    serial_screen_set_txt(OBJ_DET_STA_SCR, val);
    char advice[40];
    build_advice(&ap, advice, sizeof(advice));
    serial_screen_set_txt(OBJ_DET_ADVICE, advice[0] ? advice : " ");
}

static void render_password(void)
{
    char ssid[33];
    char auth[16];
    int idx = s_ui.pending_ap;
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    strlcpy(ssid, (idx >= 0 && idx < s_ui.ap_count) ? s_ui.aps[idx].ssid : "", sizeof(ssid));
    strlcpy(auth, (idx >= 0 && idx < s_ui.ap_count) ? s_ui.aps[idx].auth : "", sizeof(auth));
    xSemaphoreGive(s_ui.lock);

    serial_screen_goto_page(SS_PAGE_PASSWORD);
    serial_screen_clear_txt(OBJ_PWD_FIELD);
    serial_screen_set_txt(OBJ_PWD_SSID, ssid[0] ? ssid : " ");
    serial_screen_set_txt(OBJ_PWD_AUTH, auth[0] ? auth : " ");
}

static void render_claw(void)
{
    serial_screen_goto_page(SS_PAGE_CLAW);
    serial_screen_clear_txt(OBJ_CLAW_INPUT);
    char reply[512];
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    strlcpy(reply, s_ui.claw_reply, sizeof(reply));
    xSemaphoreGive(s_ui.lock);
    serial_screen_set_txt(OBJ_CLAW_REPLY, reply[0] ? reply : " ");
}

/* main.c injects the agent emit fn; called when the user submits page5 text. */
esp_err_t wifi_measure_ui_set_claw_send_fn(wifi_measure_ui_claw_send_fn fn)
{
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    s_ui.claw_send_fn = fn;
    xSemaphoreGive(s_ui.lock);
    return ESP_OK;
}

/* Push an agent reply onto page5. Runs in the agent/router callback context.
 * Converts \n -> \r (TJC line break) and drops '"' / '\' (set_txt limits).
 * Buffer kept under set_txt's per-call text ceiling (~497 B). */
esp_err_t wifi_measure_ui_show_claw_reply(const char *text)
{
    if (!text) {
        return ESP_ERR_INVALID_ARG;
    }
    char buf[480];
    size_t j = 0;
    for (size_t i = 0; text[i] && j + 1 < sizeof(buf); ++i) {
        char c = text[i];
        if (c == '\r') {
            continue;              /* skip CRLF's \r; the \n below emits the \r */
        } else if (c == '\n') {
            buf[j++] = '\r';
        } else if (c == '"' || c == '\\') {
            continue;              /* set_txt cannot encode these */
        } else {
            buf[j++] = c;
        }
    }
    buf[j] = '\0';
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    strlcpy(s_ui.claw_reply, buf, sizeof(s_ui.claw_reply));
    xSemaphoreGive(s_ui.lock);
    return serial_screen_set_txt(OBJ_CLAW_REPLY, buf);
}

/* ---- measurement actions ---- */

static void do_start_scan(void)
{
    wifi_measure_scan_config_t cfg;
    build_measure_config(&cfg, "", "");
    if (wifi_measure_start_scan(&cfg) != ESP_OK) {
        ESP_LOGW(TAG, "start_scan failed");
        return;
    }
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    s_ui.action = UI_ACT_SCAN;
    s_ui.state = UI_STATE_RUNNING;
    xSemaphoreGive(s_ui.lock);
    render_running();
}

static void do_start_score(int ap_index, const char *password)
{
    char ssid[33];
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    strlcpy(ssid, (ap_index >= 0 && ap_index < s_ui.ap_count) ? s_ui.aps[ap_index].ssid : "",
            sizeof(ssid));
    s_ui.detail_index = ap_index;
    s_ui.action = UI_ACT_SCORE;
    s_ui.state = UI_STATE_RUNNING;
    xSemaphoreGive(s_ui.lock);

    wifi_measure_scan_config_t cfg;
    build_measure_config(&cfg, ssid, password ? password : "");
    esp_err_t err = wifi_measure_start_score(&cfg);
    if (password) {
        /* password was on a local stack buffer in the caller; nothing to wipe here */
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "start_score failed: %s", esp_err_to_name(err));
        return;
    }
    render_running();
}

static void do_cancel(void)
{
    wifi_measure_stop();
    xSemaphoreTake(s_ui.lock, portMAX_DELAY);
    s_ui.state = UI_STATE_HOME;
    s_ui.action = UI_ACT_NONE;
    xSemaphoreGive(s_ui.lock);
    render_home();
}

/* ---- uplink callbacks (run in the serial_screen RX task) ---- */

static void ui_on_touch(uint8_t page, uint8_t comp, int event, void *ctx)
{
    (void)event;
    (void)ctx;
    ESP_LOGI(TAG, "touch page=%u comp=0x%02X", (unsigned)page, (unsigned)comp);

    if (page == SS_PAGE_HOME) {
        if (comp == 0x01) {
            do_start_scan();
        } else if (comp == 0x02) {
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            s_ui.state = UI_STATE_CLAW;
            xSemaphoreGive(s_ui.lock);
            render_claw();
        }
        return;
    }

    if (page == SS_PAGE_LIST) {
        int row = -1;
        if (comp <= 0x06) {
            row = comp;
        } else if (comp >= 0x10 && comp <= 0x16) {
            row = comp - 0x10;
        }
        if (row >= 0) {
            int idx = s_ui.list_offset + row;
            if (idx < 0 || idx >= s_ui.ap_count) {
                return;
            }
            const char *auth = s_ui.aps[idx].auth;
            if (auth_is_open(auth)) {
                do_start_score(idx, "");
            } else {
                xSemaphoreTake(s_ui.lock, portMAX_DELAY);
                s_ui.pending_ap = idx;
                s_ui.state = UI_STATE_PASSWORD;
                xSemaphoreGive(s_ui.lock);
                render_password();
            }
        } else if (comp == 0xFD) {
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            s_ui.list_offset += SS_ROWS_PER_PAGE;
            if (s_ui.list_offset >= s_ui.ap_count) {
                s_ui.list_offset -= SS_ROWS_PER_PAGE;
            }
            xSemaphoreGive(s_ui.lock);
            render_list();
        } else if (comp == 0xFE) {
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            s_ui.list_offset -= SS_ROWS_PER_PAGE;
            if (s_ui.list_offset < 0) {
                s_ui.list_offset = 0;
            }
            xSemaphoreGive(s_ui.lock);
            render_list();
        } else if (comp == 0xFF) {
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            s_ui.state = UI_STATE_HOME;
            xSemaphoreGive(s_ui.lock);
            render_home();
        }
        return;
    }

    if (page == SS_PAGE_RUNNING) {
        if (comp == 0x01) {
            do_cancel();
        }
        return;
    }

    if (page == SS_PAGE_DETAIL) {
        switch (comp) {
        case 0x01: {  /* prev ap */
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            if (s_ui.detail_index > 0) {
                s_ui.detail_index--;
            }
            xSemaphoreGive(s_ui.lock);
            render_detail();
            break;
        }
        case 0x02: {  /* next ap */
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            if (s_ui.detail_index < s_ui.ap_count - 1) {
                s_ui.detail_index++;
            }
            xSemaphoreGive(s_ui.lock);
            render_detail();
            break;
        }
        case 0x03: {  /* rescore */
            int idx = s_ui.detail_index;
            const char *auth = (idx >= 0 && idx < s_ui.ap_count) ? s_ui.aps[idx].auth : "open";
            if (auth_is_open(auth)) {
                do_start_score(idx, "");
            } else {
                xSemaphoreTake(s_ui.lock, portMAX_DELAY);
                s_ui.pending_ap = idx;
                s_ui.state = UI_STATE_PASSWORD;
                xSemaphoreGive(s_ui.lock);
                render_password();
            }
            break;
        }
        case 0x04: {  /* back to list */
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            s_ui.state = UI_STATE_LIST;
            xSemaphoreGive(s_ui.lock);
            render_list();
            break;
        }
        default:
            break;
        }
        return;
    }

    if (page == SS_PAGE_PASSWORD) {
        switch (comp) {
        case 0x01:  /* confirm -> read password, then start_score */
            serial_screen_get_txt(OBJ_PWD_FIELD);
            break;
        case 0x02: {  /* skip -> radio only */
            int idx = s_ui.pending_ap;
            do_start_score(idx, "");
            break;
        }
        case 0x03: {  /* cancel -> back to list */
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            s_ui.state = UI_STATE_LIST;
            xSemaphoreGive(s_ui.lock);
            render_list();
            break;
        }
        default:
            break;
        }
        return;
    }

    if (page == SS_PAGE_CLAW) {
        switch (comp) {
        case 0x01:  /* send: read input text, then emit to agent */
            serial_screen_get_txt(OBJ_CLAW_INPUT);
            break;
        case 0x02: {  /* back to home */
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            s_ui.state = UI_STATE_HOME;
            xSemaphoreGive(s_ui.lock);
            render_home();
            break;
        }
        default:
            break;
        }
        return;
    }
}

static void ui_on_string(const char *obj, const char *text, void *ctx)
{
    (void)ctx;
    if (!obj) {
        return;
    }
    if (strcmp(obj, OBJ_PWD_FIELD) == 0) {
        /* password read back from the screen; start the measurement with it */
        char pwd[65];
        strlcpy(pwd, text ? text : "", sizeof(pwd));
        int idx = s_ui.pending_ap;
        do_start_score(idx, pwd);
        secure_wipe(pwd, sizeof(pwd));
        return;
    }
    if (strcmp(obj, OBJ_CLAW_INPUT) == 0) {
        /* page5: user submitted a question -> emit to the espclaw agent */
        char input[128];
        strlcpy(input, text ? text : "", sizeof(input));
        if (input[0] == '\0') {
            serial_screen_set_txt(OBJ_CLAW_REPLY, "输入为空");
            return;
        }
        wifi_measure_ui_claw_send_fn send_fn = s_ui.claw_send_fn;
        if (send_fn) {
            serial_screen_set_txt(OBJ_CLAW_REPLY, "正在测量,约2分钟…");
            send_fn(input);
        } else {
            serial_screen_set_txt(OBJ_CLAW_REPLY, "agent 未连接");
        }
        serial_screen_clear_txt(OBJ_CLAW_INPUT);
        return;
    }
}

/* ---- poll task ---- */

static void on_measurement_done(void)
{
    ui_action_t act = s_ui.action;
    refresh_ap_cache();
    if (act == UI_ACT_SCORE) {
        refresh_report_scores();
        xSemaphoreTake(s_ui.lock, portMAX_DELAY);
        /* keep the AP the user picked (detail_index set in do_start_score);
         * do not override with best_index — the score was measured for the
         * picked SSID, so its sniff/sta results must pair with that AP. */
        s_ui.state = UI_STATE_DETAIL;
        s_ui.action = UI_ACT_NONE;
        int di = s_ui.detail_index;
        xSemaphoreGive(s_ui.lock);
        (void)di;
        render_detail();
    } else {
        xSemaphoreTake(s_ui.lock, portMAX_DELAY);
        s_ui.list_offset = 0;
        s_ui.state = UI_STATE_LIST;
        s_ui.action = UI_ACT_NONE;
        xSemaphoreGive(s_ui.lock);
        render_list();
    }
}

static void poll_task(void *arg)
{
    (void)arg;
    bool was_running = false;
    while (true) {
        vTaskDelay(pdMS_TO_TICKS(UI_POLL_MS));

        bool running = false, done = false;
        char phase[16] = {0};
        int progress = 0;
        if (!fetch_status(&running, &done, phase, sizeof(phase), &progress)) {
            continue;
        }

        ui_state_t state = s_ui.state;
        if (state == UI_STATE_RUNNING) {
            /* update the running screen when phase/progress changed */
            bool changed = false;
            xSemaphoreTake(s_ui.lock, portMAX_DELAY);
            if (strcmp(s_ui.last_phase, phase) != 0 || s_ui.last_progress != progress) {
                strlcpy(s_ui.last_phase, phase, sizeof(s_ui.last_phase));
                s_ui.last_progress = progress;
                changed = true;
            }
            xSemaphoreGive(s_ui.lock);
            if (changed) {
                serial_screen_set_txt(OBJ_RUN_PHASE, phase_label(phase));
                serial_screen_set_val(OBJ_RUN_PROGRESS, progress);
            }
        }

        if (running) {
            was_running = true;
        } else if (was_running && done) {
            was_running = false;
            on_measurement_done();
        }
    }
}

/* ---- public API ---- */

esp_err_t wifi_measure_ui_start(void)
{
#if !CONFIG_SERIAL_SCREEN_ENABLE
    ESP_LOGI(TAG, "disabled by Kconfig");
    return ESP_OK;
#else
    if (s_ui.task) {
        return ESP_OK;
    }

    s_ui.lock = xSemaphoreCreateMutex();
    if (!s_ui.lock) {
        return ESP_ERR_NO_MEM;
    }
    s_ui.state = UI_STATE_HOME;
    s_ui.action = UI_ACT_NONE;
    s_ui.ap_count = 0;
    s_ui.best_index = -1;
    s_ui.list_offset = 0;
    s_ui.detail_index = -1;
    s_ui.pending_ap = -1;

    serial_screen_config_t scfg = {
        .uart_port  = CONFIG_SERIAL_SCREEN_UART_PORT,
        .tx_gpio    = CONFIG_SERIAL_SCREEN_TX_GPIO,
        .rx_gpio    = CONFIG_SERIAL_SCREEN_RX_GPIO,
        .baud_rate  = CONFIG_SERIAL_SCREEN_BAUDRATE,
        .rx_buf_size = 0,
        .on_touch   = ui_on_touch,
        .on_string  = ui_on_string,
        .user_ctx   = NULL,
    };
    esp_err_t err = serial_screen_start(&scfg);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "serial_screen_start failed: %s", esp_err_to_name(err));
        vSemaphoreDelete(s_ui.lock);
        s_ui.lock = NULL;
        return err;
    }

    if (xTaskCreate(poll_task, "wmui", UI_TASK_STACK, NULL, UI_TASK_PRIO, &s_ui.task) != pdPASS) {
        serial_screen_stop();
        vSemaphoreDelete(s_ui.lock);
        s_ui.lock = NULL;
        return ESP_ERR_NO_MEM;
    }

    render_home();
    ESP_LOGI(TAG, "started");
    return ESP_OK;
#endif
}

esp_err_t wifi_measure_ui_stop(void)
{
    if (s_ui.task) {
        vTaskDelete(s_ui.task);
        s_ui.task = NULL;
    }
    serial_screen_stop();
    if (s_ui.lock) {
        vSemaphoreDelete(s_ui.lock);
        s_ui.lock = NULL;
    }
    return ESP_OK;
}
