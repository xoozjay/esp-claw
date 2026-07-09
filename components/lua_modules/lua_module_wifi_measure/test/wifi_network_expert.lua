local delay = require("delay")
local json = require("json")
local wm = require("wifi_measure")

local ssid = args and args.ssid or nil
local password = args and args.password or nil
local sniff_duration_ms = args and args.sniff_duration_ms or 5000
local reconnect_timeout_ms = args and args.reconnect_timeout_ms or 15000
local sta_duration_ms = args and args.sta_duration_ms or 15000
local sta_probe_interval_ms = args and args.sta_probe_interval_ms or 2000
local dns_host = args and args.dns_host or nil
local http_url = args and args.http_url or nil
local download_url = args and args.download_url or nil
local download_max_ms = args and args.download_max_ms or 5000
local download_max_bytes = args and args.download_max_bytes or nil
local raw_report = args and args.raw_report or false
local timeout_ms = args and args.timeout_ms or nil

if not timeout_ms then
    timeout_ms = sniff_duration_ms + reconnect_timeout_ms + sta_duration_ms + download_max_ms + 60000
    if timeout_ms < 180000 then
        timeout_ms = 180000
    end
end

local function yesno(value)
    return value and "yes" or "no"
end

local function value_or_dash(value)
    if value == nil or value == "" then
        return "-"
    end
    return tostring(value)
end

local function quality_label(score)
    score = tonumber(score or 0) or 0
    if score >= 90 then
        return "excellent"
    elseif score >= 75 then
        return "good"
    elseif score >= 60 then
        return "usable"
    elseif score >= 40 then
        return "weak"
    end
    return "poor"
end

local function add_advice(list, text)
    for _, item in ipairs(list) do
        if item == text then
            return
        end
    end
    table.insert(list, text)
end

local function find_target_ap(report)
    if report.best then
        return report.best
    end
    if not ssid or not report.aps then
        return nil
    end
    local best = nil
    for _, ap in ipairs(report.aps) do
        if ap.ssid == ssid and (not best or (ap.score or 0) > (best.score or 0)) then
            best = ap
        end
    end
    return best
end

local function build_advice(report, target)
    local advice = {}
    if not target then
        add_advice(advice, "Target SSID was not found in the scan; verify the SSID, distance, and 2.4G/5G band.")
        return advice
    end

    local rssi = tonumber(target.rssi or -100) or -100
    local congestion = tonumber(target.congestion_score or 100) or 100
    if rssi < -75 then
        add_advice(advice, "Signal is weak; move ESP-Claw closer to the AP or reduce obstacles.")
    elseif rssi < -65 then
        add_advice(advice, "Signal is moderate; small placement changes may improve stability and speed.")
    end
    if congestion < 65 then
        add_advice(advice, "Channel looks crowded; try another AP/BSSID or adjust the router channel.")
    end
    if target.auth == "open" then
        add_advice(advice, "Network is open; avoid sensitive traffic or use a secured AP.")
    end

    local sniff = report.sniff or {}
    local stats = sniff.stats or {}
    local retry_rate = tonumber(stats.retry_rate_x100 or 0) or 0
    local jitter = tonumber(stats.beacon_jitter_ms or 0) or 0
    if sniff.done and retry_rate > 20 then
        add_advice(advice, "Air retry rate is high; reduce interference or choose a cleaner channel.")
    end
    if sniff.done and jitter > 20 then
        add_advice(advice, "Beacon jitter is high; AP load or interference may be unstable.")
    end

    local sta = report.sta or {}
    if sta.enabled and sta.done then
        local loss = tonumber(sta.ping_loss_pct or 0) or 0
        local ping = tonumber(sta.avg_ping_ms or 0) or 0
        local kbps = tonumber(sta.download_kbps or 0) or 0
        if not sta.connected_final then
            add_advice(advice, "STA did not remain connected; check password, roaming, and AP compatibility.")
        end
        if loss > 0 then
            add_advice(advice, "Ping loss is present; prioritize link stability before throughput tuning.")
        end
        if ping > 100 then
            add_advice(advice, "Latency is high; check gateway load and upstream network quality.")
        end
        if sta.download_ok and kbps > 0 and kbps < 1500 then
            add_advice(advice, "Download throughput is low; compare with a stronger BSSID or less crowded channel.")
        end
        if not sta.dns_ok then
            add_advice(advice, "DNS probe failed; check DNS server reachability after Wi-Fi association.")
        end
        if not sta.http_ok then
            add_advice(advice, "HTTP probe failed; Wi-Fi may be connected but internet access is not verified.")
        end
    else
        if sta.error == "password_required" then
            add_advice(advice, "Password is required for full STA, DNS, HTTP, and download testing.")
        else
            add_advice(advice, "Only radio-side quality is verified; connect ESP-Claw to this SSID to test DNS, HTTP, and download.")
        end
    end

    if #advice == 0 then
        add_advice(advice, "Network quality is healthy; keep current AP placement and channel settings.")
    end
    return advice
end

wm.start_score({
    ssid = ssid,
    password = password,
    sniff_duration_ms = sniff_duration_ms,
    reconnect_timeout_ms = reconnect_timeout_ms,
    sta_duration_ms = sta_duration_ms,
    sta_probe_interval_ms = sta_probe_interval_ms,
    dns_host = dns_host,
    http_url = http_url,
    download_url = download_url,
    download_max_ms = download_max_ms,
    download_max_bytes = download_max_bytes,
})

print("network_quality_log_begin")
local elapsed_ms = 0
while true do
    local status = wm.get_status()
    local ok, parsed = pcall(json.decode, status)
    if ok and parsed then
        print(string.format("status phase=%s progress=%d count=%d sniff_done=%s sta_done=%s",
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
        print(string.format("timeout after %d ms", elapsed_ms))
        break
    end

    delay.delay_ms(1000)
    elapsed_ms = elapsed_ms + 1000
end
print("network_quality_log_end")

local report_text = wm.get_report()
local ok, report = pcall(json.decode, report_text)
if not ok or not report then
    print("network_quality_error invalid_report")
    print(report_text)
    return
end

local target = find_target_ap(report)
local sniff = report.sniff or {}
local sniff_stats = sniff.stats or {}
local sta = report.sta or {}
local advice = build_advice(report, target)
local overall_score = target and target.score or 0
if sta.done and sta.score then
    overall_score = math.floor(((overall_score or 0) * 45 + sta.score * 35 + (sniff.score or 0) * 20) / 100)
elseif sniff.done and sniff.score then
    overall_score = math.floor(((overall_score or 0) * 70 + sniff.score * 30) / 100)
end

print("network_quality_summary_begin")
print(string.format("target_ssid=%s done=%s phase=%s ap_count=%d overall_score=%s overall_quality=%s verified_full_connectivity=%s",
    value_or_dash(ssid or report.target_ssid),
    yesno(report.done),
    value_or_dash(report.phase),
    report.count or 0,
    value_or_dash(overall_score),
    quality_label(overall_score),
    yesno(sta.done and sta.connected_final and sta.dns_ok and sta.http_ok)))

if target then
    print(string.format("target_ap ssid=%s bssid=%s channel=%s rssi=%s auth=%s ap_score=%s rssi_score=%s auth_score=%s congestion_score=%s",
        value_or_dash(target.ssid),
        value_or_dash(target.bssid),
        value_or_dash(target.channel),
        value_or_dash(target.rssi),
        value_or_dash(target.auth),
        value_or_dash(target.score),
        value_or_dash(target.rssi_score),
        value_or_dash(target.auth_score),
        value_or_dash(target.congestion_score)))
else
    print("target_ap none")
end

if sniff.done then
    print(string.format("radio_sniff channel=%s score=%s frames=%s retry_rate_x100=%s beacon_jitter_ms=%s frame_density_fps=%s byte_density_kbps=%s reconnect_ok=%s",
        value_or_dash(sniff.channel),
        value_or_dash(sniff.score),
        value_or_dash(sniff_stats.frames),
        value_or_dash(sniff_stats.retry_rate_x100),
        value_or_dash(sniff_stats.beacon_jitter_ms),
        value_or_dash(sniff_stats.frame_density_fps),
        value_or_dash(sniff_stats.byte_density_kbps),
        yesno(sniff.reconnect_ok)))
else
    print(string.format("radio_sniff done=no error=%s", value_or_dash(sniff.error)))
end

if sta.enabled then
    print(string.format("sta_quality done=%s score=%s target_ssid=%s temporary_connect=%s restore_original_ok=%s connected_initial=%s connected_final=%s ip=%s avg_rssi=%s ping_loss_pct=%s avg_ping_ms=%s dns_ok=%s dns_ms=%s http_ok=%s http_status=%s http_ms=%s download_ok=%s download_kbps=%s error=%s restore_error=%s",
        yesno(sta.done),
        value_or_dash(sta.score),
        value_or_dash(sta.target_ssid),
        yesno(sta.temporary_connect),
        yesno(sta.restore_original_ok),
        yesno(sta.connected_initial),
        yesno(sta.connected_final),
        value_or_dash(sta.ip),
        value_or_dash(sta.avg_rssi),
        value_or_dash(sta.ping_loss_pct),
        value_or_dash(sta.avg_ping_ms),
        yesno(sta.dns_ok),
        value_or_dash(sta.dns_ms),
        yesno(sta.http_ok),
        value_or_dash(sta.http_status),
        value_or_dash(sta.http_ms),
        yesno(sta.download_ok),
        value_or_dash(sta.download_kbps),
        value_or_dash(sta.error),
        value_or_dash(sta.restore_error)))
else
    print(string.format("sta_quality enabled=no error=%s", value_or_dash(sta.error)))
end

for i, item in ipairs(advice) do
    print(string.format("advice[%d]=%s", i, item))
end

if target then
    print(string.format("memory_observation=SSID %s BSSID %s channel %s RSSI %s overall_score %s quality %s ping_ms %s loss_pct %s download_kbps %s",
        value_or_dash(target.ssid),
        value_or_dash(target.bssid),
        value_or_dash(target.channel),
        value_or_dash(target.rssi),
        value_or_dash(overall_score),
        quality_label(overall_score),
        value_or_dash(sta.avg_ping_ms),
        value_or_dash(sta.ping_loss_pct),
        value_or_dash(sta.download_kbps)))
end
print("network_quality_summary_end")

if raw_report then
    print("network_quality_report_json_begin")
    print(report_text)
    print("network_quality_report_json_end")
end
