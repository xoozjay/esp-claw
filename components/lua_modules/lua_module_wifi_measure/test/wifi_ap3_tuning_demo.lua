local capability = require("capability")
local delay = require("delay")
local json = require("json")
local wm = require("wifi_measure")

local mode = args and args.mode or "optimize"
local ssid = args and args.ssid or "AP_3_2.4G"
local password = args and args.password or nil
local ap_api = args and args.ap_api or "http://192.168.1.3/cgi-bin/ap-tune"
local token = args and args.token or nil
local apply = args and args.apply or false
local sniff_duration_ms = args and args.sniff_duration_ms or 5000
local sta_duration_ms = args and args.sta_duration_ms or 15000
local sta_probe_interval_ms = args and args.sta_probe_interval_ms or 2000
local download_max_ms = args and args.download_max_ms or 5000
local connect_sniff_duration_ms = args and args.connect_sniff_duration_ms or 1000
local connect_sta_duration_ms = args and args.connect_sta_duration_ms or 3000
local connect_download_max_ms = args and args.connect_download_max_ms or 1000
local post_apply_measure = args and args.post_apply_measure or false

local function yesno(value)
    return value and "yes" or "no"
end

local function value_or_dash(value)
    if value == nil or value == "" then
        return "-"
    end
    return tostring(value)
end

local function url_params(params)
    local out = {}
    for k, v in pairs(params) do
        if v ~= nil then
            table.insert(out, tostring(k) .. "=" .. tostring(v))
        end
    end
    table.sort(out)
    return table.concat(out, "&")
end

local function http_get(url, headers)
    local payload = {
        url = url,
        method = "GET",
        timeout_ms = 15000,
        max_body_bytes = 8192,
    }
    if headers then
        payload.headers = headers
    end
    local ok, out, err = capability.call("http_request", payload, {
        source_cap = "wifi_ap3_tuning_demo",
        max_output_bytes = 16384,
    })
    if not ok then
        return false, nil, err or out or "http_request_failed"
    end
    local status, body = string.match(out or "", "^HTTP%s+(%d+)[^\n]*\n(.*)$")
    if not status then
        return false, nil, out or "invalid_http_response"
    end
    local parsed_ok, parsed = pcall(json.decode, body)
    if not parsed_ok or not parsed then
        return false, nil, body
    end
    parsed.http_status = tonumber(status)
    return true, parsed, nil
end

local function ap_tune(params)
    local p = {}
    for k, v in pairs(params) do
        p[k] = v
    end
    if apply then
        p.apply = "true"
    end
    local headers = nil
    if apply and token and token ~= "" then
        headers = { ["X-AP-Tune-Token"] = token }
    end
    return http_get(ap_api .. "?" .. url_params(p), headers)
end

local function ap_weight(rssi)
    rssi = tonumber(rssi or -100) or -100
    if rssi >= -55 then
        return 10
    elseif rssi >= -65 then
        return 7
    elseif rssi >= -75 then
        return 4
    elseif rssi >= -85 then
        return 2
    end
    return 1
end

local function overlap_factor(ap_channel, target_channel)
    local d = math.abs((tonumber(ap_channel) or 0) - target_channel)
    if d == 0 then
        return 1.0
    elseif d == 1 then
        return 0.75
    elseif d == 2 then
        return 0.5
    elseif d == 3 then
        return 0.25
    elseif d == 4 then
        return 0.1
    end
    return 0
end

local function channel_load(aps, target_channel)
    local load = 0
    for _, ap in ipairs(aps or {}) do
        load = load + ap_weight(ap.rssi) * overlap_factor(ap.channel, target_channel)
    end
    return load
end

local function choose_channel(aps)
    local candidates = {1, 6, 11}
    local best = candidates[1]
    local best_load = channel_load(aps, best)
    for i = 2, #candidates do
        local ch = candidates[i]
        local load = channel_load(aps, ch)
        if load < best_load then
            best = ch
            best_load = load
        end
    end
    return best, best_load
end

local function measure(label, keep_connected, options)
    options = options or {}
    wm.start_score({
        ssid = ssid,
        password = password,
        sniff_duration_ms = options.sniff_duration_ms or sniff_duration_ms,
        sta_duration_ms = options.sta_duration_ms or sta_duration_ms,
        sta_probe_interval_ms = sta_probe_interval_ms,
        download_max_ms = options.download_max_ms or download_max_ms,
        keep_connected = keep_connected or false,
    })

    local timeout_ms = (options.sniff_duration_ms or sniff_duration_ms) +
        (options.sta_duration_ms or sta_duration_ms) +
        (options.download_max_ms or download_max_ms) + 90000
    if timeout_ms < 180000 then
        timeout_ms = 180000
    end

    print("ap3_measure_log_begin label=" .. label)
    local elapsed_ms = 0
    while true do
        local status = wm.get_status()
        local ok, parsed = pcall(json.decode, status)
        if ok and parsed then
            print(string.format("status label=%s phase=%s progress=%d count=%d sniff_done=%s sta_done=%s",
                label,
                value_or_dash(parsed.phase),
                parsed.progress or 0,
                parsed.count or 0,
                yesno(parsed.sniff_done),
                yesno(parsed.sta_done)))
        else
            print(status)
        end
        if string.find(status, '"done":true', 1, true) then
            break
        end
        if elapsed_ms >= timeout_ms then
            print(string.format("timeout label=%s after=%d", label, elapsed_ms))
            break
        end
        delay.delay_ms(1000)
        elapsed_ms = elapsed_ms + 1000
    end
    print("ap3_measure_log_end label=" .. label)

    local report_text = wm.get_report()
    local ok, report = pcall(json.decode, report_text)
    if not ok or not report then
        print("ap3_measure_error label=" .. label)
        print(report_text)
        return nil
    end

    local target = report.best
    local sniff = report.sniff or {}
    local stats = sniff.stats or {}
    local sta = report.sta or {}
    local overall = target and target.score or 0
    if sta.done and sta.score then
        overall = math.floor(((overall or 0) * 45 + sta.score * 35 + (sniff.score or 0) * 20) / 100)
    elseif sniff.done and sniff.score then
        overall = math.floor(((overall or 0) * 70 + sniff.score * 30) / 100)
    end

    print(string.format("ap3_measure_summary label=%s overall=%s channel=%s rssi=%s ap_score=%s sniff_score=%s retry_rate_x100=%s beacon_jitter_ms=%s sta_score=%s ping_loss_pct=%s avg_ping_ms=%s download_kbps=%s sta_error=%s",
        label,
        value_or_dash(overall),
        target and value_or_dash(target.channel) or "-",
        target and value_or_dash(target.rssi) or "-",
        target and value_or_dash(target.score) or "-",
        value_or_dash(sniff.score),
        value_or_dash(stats.retry_rate_x100),
        value_or_dash(stats.beacon_jitter_ms),
        value_or_dash(sta.score),
        value_or_dash(sta.ping_loss_pct),
        value_or_dash(sta.avg_ping_ms),
        value_or_dash(sta.download_kbps),
        value_or_dash(sta.error)))
    return report
end

local function connect_for_api()
    print("ap3_connect_for_api_begin")
    local report = measure("connect_for_api", true, {
        sniff_duration_ms = connect_sniff_duration_ms,
        sta_duration_ms = connect_sta_duration_ms,
        download_max_ms = connect_download_max_ms,
    })
    local sta = report and report.sta or {}
    if report and sta.connected_final then
        print(string.format("ap3_connect_for_api_ok ssid=%s ip=%s keep_connected=%s",
            ssid,
            value_or_dash(sta.ip),
            yesno(sta.keep_connected)))
        return true
    end
    print(string.format("ap3_connect_for_api_failed ssid=%s sta_error=%s connected_final=%s",
        ssid,
        value_or_dash(sta.error),
        yesno(sta.connected_final)))
    return false
end

local function restore_original_network(label)
    label = label or "final"
    print("ap3_restore_original_begin label=" .. label)
    local ok, err = pcall(wm.restore_last, 20000)
    if ok then
        print("ap3_restore_original_ok label=" .. label)
        return true
    end
    print("ap3_restore_original_skip label=" .. label .. " error=" .. value_or_dash(err))
    return false
end

local function print_api_result(label, ok, result, err)
    print("ap3_api_result_begin label=" .. label)
    if ok and result then
        print(string.format("ok=%s dry_run=%s applied=%s message=%s",
            yesno(result.ok),
            yesno(result.dry_run),
            yesno(result.applied),
            value_or_dash(result.message)))
        if result.current then
            print(string.format("current ssid=%s channel=%s htmode=%s txpower=%s country=%s legacy_rates=%s cell_density=%s",
                value_or_dash(result.current.ssid),
                value_or_dash(result.current.channel),
                value_or_dash(result.current.htmode),
                value_or_dash(result.current.txpower),
                value_or_dash(result.current.country),
                value_or_dash(result.current.legacy_rates),
                value_or_dash(result.current.cell_density)))
        end
        if result.commands then
            for i, cmd in ipairs(result.commands) do
                print(string.format("cmd[%d]=%s", i, cmd))
            end
        end
        if result.error then
            print("error=" .. tostring(result.error))
        end
    else
        print("ok=no error=" .. value_or_dash(err))
    end
    print("ap3_api_result_end label=" .. label)
end

print("ap3_tuning_demo_begin")
print(string.format("mode=%s ssid=%s ap_api=%s apply=%s post_apply_measure=%s",
    mode,
    ssid,
    ap_api,
    yesno(apply),
    yesno(post_apply_measure)))

if mode == "bad" then
    local bad_params = {
        channel = "1",
        htmode = "HT40",
        txpower = "5",
        legacy_rates = "1",
        cell_density = "0",
        country = "CN",
    }
    connect_for_api()
    local ok, result, err = ap_tune(bad_params)
    print_api_result("make_bad", ok, result, err)
    if apply and ok and result and result.applied then
        restore_original_network("bad_after_apply")
        print("ap3_note=ESP-Claw restored its original Wi-Fi before final reply; AP parameters remain applied.")
    end
    if apply and ok and result and result.applied then
        if post_apply_measure then
            delay.delay_ms(30000)
            measure("after_bad")
            restore_original_network("bad_after_measure")
        end
    else
        restore_original_network("bad")
    end
elseif mode == "measure" then
    measure("current")
elseif mode == "optimize" then
    local before = measure("before", true)
    local best_channel = 6
    if before then
        best_channel = choose_channel(before.aps or {})
    end
    local target = before and before.best or nil
    local sta = before and before.sta or {}
    local sniff = before and before.sniff or {}
    local stats = sniff.stats or {}
    local rssi = target and tonumber(target.rssi or -100) or -100
    local retry = tonumber(stats.retry_rate_x100 or 0) or 0
    local txpower = "16"
    if rssi < -70 then
        txpower = "18"
    elseif retry > 25 then
        txpower = "16"
    end
    local params = {
        channel = tostring(best_channel),
        htmode = "HT20",
        txpower = txpower,
        legacy_rates = "0",
        cell_density = "1",
        country = "CN",
    }
    if sta and sta.error == "password_required" then
        print("ap3_note=STA full validation needs AP password; optimization uses scan/sniff evidence.")
    end
    if not (before and before.sta and before.sta.connected_final) then
        connect_for_api()
    end
    local ok, result, err = ap_tune(params)
    print_api_result("optimize", ok, result, err)
    if apply and ok and result and result.applied then
        restore_original_network("optimize_after_apply")
        print("ap3_note=ESP-Claw restored its original Wi-Fi before final reply; AP parameters remain applied.")
        if post_apply_measure then
            delay.delay_ms(35000)
            measure("after_optimize")
            restore_original_network("optimize_after_measure")
        end
    else
        restore_original_network("optimize")
    end
else
    print("ap3_error=unknown_mode")
end

print("ap3_tuning_demo_end")
