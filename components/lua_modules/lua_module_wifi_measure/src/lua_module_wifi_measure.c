/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "lua_module_wifi_measure.h"

#include <stdlib.h>

#include "cap_lua.h"
#include "esp_err.h"
#include "lauxlib.h"
#include "wifi_measure.h"

#define LUA_WIFI_MEASURE_JSON_BUFFER_SIZE 24576

static void lua_wifi_measure_get_config(lua_State *L, int index, wifi_measure_scan_config_t *config)
{
    if (!config) {
        return;
    }

    *config = (wifi_measure_scan_config_t) { 0 };

    if (lua_isnoneornil(L, index)) {
        return;
    }
    if (lua_istable(L, index)) {
        lua_getfield(L, index, "ssid");
        if (!lua_isnil(L, -1)) {
            config->ssid = luaL_checkstring(L, -1);
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "password");
        if (!lua_isnil(L, -1)) {
            config->password = luaL_checkstring(L, -1);
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "channel");
        if (!lua_isnil(L, -1)) {
            lua_Integer channel = luaL_checkinteger(L, -1);
            if (channel < 0 || channel > 14) {
                luaL_error(L, "channel must be 1..14");
            }
            config->channel = (uint8_t)channel;
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "sniff_duration_ms");
        if (!lua_isnil(L, -1)) {
            lua_Integer duration = luaL_checkinteger(L, -1);
            if (duration < 0) {
                luaL_error(L, "sniff_duration_ms must be >= 0");
            }
            config->sniff_duration_ms = (uint32_t)duration;
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "reconnect_timeout_ms");
        if (!lua_isnil(L, -1)) {
            lua_Integer timeout = luaL_checkinteger(L, -1);
            if (timeout < 0) {
                luaL_error(L, "reconnect_timeout_ms must be >= 0");
            }
            config->reconnect_timeout_ms = (uint32_t)timeout;
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "sta_duration_ms");
        if (!lua_isnil(L, -1)) {
            lua_Integer duration = luaL_checkinteger(L, -1);
            if (duration < 0) {
                luaL_error(L, "sta_duration_ms must be >= 0");
            }
            config->sta_duration_ms = (uint32_t)duration;
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "sta_probe_interval_ms");
        if (!lua_isnil(L, -1)) {
            lua_Integer interval = luaL_checkinteger(L, -1);
            if (interval < 0) {
                luaL_error(L, "sta_probe_interval_ms must be >= 0");
            }
            config->sta_probe_interval_ms = (uint32_t)interval;
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "dns_host");
        if (!lua_isnil(L, -1)) {
            config->dns_host = luaL_checkstring(L, -1);
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "http_url");
        if (!lua_isnil(L, -1)) {
            config->http_url = luaL_checkstring(L, -1);
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "download_url");
        if (!lua_isnil(L, -1)) {
            config->download_url = luaL_checkstring(L, -1);
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "download_max_ms");
        if (!lua_isnil(L, -1)) {
            lua_Integer max_ms = luaL_checkinteger(L, -1);
            if (max_ms < 0) {
                luaL_error(L, "download_max_ms must be >= 0");
            }
            config->download_max_ms = (uint32_t)max_ms;
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "download_max_bytes");
        if (!lua_isnil(L, -1)) {
            lua_Integer max_bytes = luaL_checkinteger(L, -1);
            if (max_bytes < 0) {
                luaL_error(L, "download_max_bytes must be >= 0");
            }
            config->download_max_bytes = (uint32_t)max_bytes;
        }
        lua_pop(L, 1);

        lua_getfield(L, index, "keep_connected");
        if (!lua_isnil(L, -1)) {
            config->keep_connected = lua_toboolean(L, -1);
        }
        lua_pop(L, 1);
        return;
    }
    config->ssid = luaL_checkstring(L, index);
}

static int lua_wifi_measure_push_esp_error(lua_State *L, esp_err_t err)
{
    return luaL_error(L, "%s", esp_err_to_name(err));
}

static int lua_wifi_measure_start_scan(lua_State *L)
{
    wifi_measure_scan_config_t config;
    lua_wifi_measure_get_config(L, 1, &config);
    esp_err_t err = wifi_measure_start_scan(&config);

    if (err != ESP_OK) {
        return lua_wifi_measure_push_esp_error(L, err);
    }
    lua_pushboolean(L, 1);
    return 1;
}

static int lua_wifi_measure_start_score(lua_State *L)
{
    wifi_measure_scan_config_t config;
    lua_wifi_measure_get_config(L, 1, &config);
    esp_err_t err = wifi_measure_start_score(&config);

    if (err != ESP_OK) {
        return lua_wifi_measure_push_esp_error(L, err);
    }
    lua_pushboolean(L, 1);
    return 1;
}

static int lua_wifi_measure_start_sniff(lua_State *L)
{
    wifi_measure_scan_config_t config;
    lua_wifi_measure_get_config(L, 1, &config);
    esp_err_t err = wifi_measure_start_sniff(&config);

    if (err != ESP_OK) {
        return lua_wifi_measure_push_esp_error(L, err);
    }
    lua_pushboolean(L, 1);
    return 1;
}

static int lua_wifi_measure_start_sta(lua_State *L)
{
    wifi_measure_scan_config_t config;
    lua_wifi_measure_get_config(L, 1, &config);
    esp_err_t err = wifi_measure_start_sta(&config);

    if (err != ESP_OK) {
        return lua_wifi_measure_push_esp_error(L, err);
    }
    lua_pushboolean(L, 1);
    return 1;
}

static int lua_wifi_measure_stop(lua_State *L)
{
    esp_err_t err = wifi_measure_stop();

    if (err != ESP_OK) {
        return lua_wifi_measure_push_esp_error(L, err);
    }
    lua_pushboolean(L, 1);
    return 1;
}

static int lua_wifi_measure_restore_last(lua_State *L)
{
    lua_Integer timeout = luaL_optinteger(L, 1, 15000);
    if (timeout < 0) {
        luaL_error(L, "timeout_ms must be >= 0");
    }

    esp_err_t err = wifi_measure_restore_last((uint32_t)timeout);
    if (err != ESP_OK) {
        return lua_wifi_measure_push_esp_error(L, err);
    }
    lua_pushboolean(L, 1);
    return 1;
}

static int lua_wifi_measure_get_status(lua_State *L)
{
    char *json = malloc(LUA_WIFI_MEASURE_JSON_BUFFER_SIZE);
    esp_err_t err;

    if (!json) {
        return lua_wifi_measure_push_esp_error(L, ESP_ERR_NO_MEM);
    }

    err = wifi_measure_get_status_json(json, LUA_WIFI_MEASURE_JSON_BUFFER_SIZE);

    if (err != ESP_OK) {
        free(json);
        return lua_wifi_measure_push_esp_error(L, err);
    }
    lua_pushstring(L, json);
    free(json);
    return 1;
}

static int lua_wifi_measure_get_report(lua_State *L)
{
    char *json = malloc(LUA_WIFI_MEASURE_JSON_BUFFER_SIZE);
    esp_err_t err;

    if (!json) {
        return lua_wifi_measure_push_esp_error(L, ESP_ERR_NO_MEM);
    }

    err = wifi_measure_get_report_json(json, LUA_WIFI_MEASURE_JSON_BUFFER_SIZE);

    if (err != ESP_OK) {
        free(json);
        return lua_wifi_measure_push_esp_error(L, err);
    }
    lua_pushstring(L, json);
    free(json);
    return 1;
}

int luaopen_wifi_measure(lua_State *L)
{
    lua_newtable(L);
    lua_pushcfunction(L, lua_wifi_measure_start_scan);
    lua_setfield(L, -2, "start_scan");
    lua_pushcfunction(L, lua_wifi_measure_start_score);
    lua_setfield(L, -2, "start_score");
    lua_pushcfunction(L, lua_wifi_measure_start_sniff);
    lua_setfield(L, -2, "start_sniff");
    lua_pushcfunction(L, lua_wifi_measure_start_sta);
    lua_setfield(L, -2, "start_sta");
    lua_pushcfunction(L, lua_wifi_measure_get_status);
    lua_setfield(L, -2, "get_status");
    lua_pushcfunction(L, lua_wifi_measure_get_report);
    lua_setfield(L, -2, "get_report");
    lua_pushcfunction(L, lua_wifi_measure_stop);
    lua_setfield(L, -2, "stop");
    lua_pushcfunction(L, lua_wifi_measure_restore_last);
    lua_setfield(L, -2, "restore_last");
    return 1;
}

esp_err_t lua_module_wifi_measure_register(void)
{
    return cap_lua_register_module("wifi_measure", luaopen_wifi_measure);
}
