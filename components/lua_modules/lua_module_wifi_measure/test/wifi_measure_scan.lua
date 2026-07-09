local delay = require("delay")
local json = require("json")
local wm = require("wifi_measure")

local ssid = nil
if args and args.ssid then
    ssid = args.ssid
end

local password = args and args.password or nil
local sniff_duration_ms = args and args.sniff_duration_ms or nil
local reconnect_timeout_ms = args and args.reconnect_timeout_ms or nil
local sta_duration_ms = args and args.sta_duration_ms or nil
local sta_probe_interval_ms = args and args.sta_probe_interval_ms or nil
local dns_host = args and args.dns_host or nil
local http_url = args and args.http_url or nil
local download_url = args and args.download_url or nil
local download_max_ms = args and args.download_max_ms or nil
local download_max_bytes = args and args.download_max_bytes or nil
local timeout_ms = args and args.timeout_ms or nil
local raw_report = args and args.raw_report or false

if not timeout_ms then
    timeout_ms = (sniff_duration_ms or 5000) +
        (reconnect_timeout_ms or 15000) +
        (sta_duration_ms or 10000) +
        (download_max_ms or 5000) +
        60000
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
        print(string.format("wifi_measure timeout after %d ms", elapsed_ms))
        break
    end

    delay.delay_ms(1000)
    elapsed_ms = elapsed_ms + 1000
end

local report_text = wm.get_report()
local ok, report = pcall(json.decode, report_text)
if not ok or not report then
    print(report_text)
    return
end

print("wifi_measure_summary_begin")
print(string.format("done=%s phase=%s progress=%d target_ssid=%s count=%d error=%s",
    yesno(report.done),
    value_or_dash(report.phase),
    report.progress or 0,
    value_or_dash(report.target_ssid),
    report.count or 0,
    value_or_dash(report.error)))

if report.best then
    print(string.format("best ssid=%s bssid=%s channel=%s rssi=%s auth=%s score=%s rssi_score=%s auth_score=%s congestion_score=%s",
        value_or_dash(report.best.ssid),
        value_or_dash(report.best.bssid),
        value_or_dash(report.best.channel),
        value_or_dash(report.best.rssi),
        value_or_dash(report.best.auth),
        value_or_dash(report.best.score),
        value_or_dash(report.best.rssi_score),
        value_or_dash(report.best.auth_score),
        value_or_dash(report.best.congestion_score)))
else
    print("best none")
end

if report.aps then
    for i, ap in ipairs(report.aps) do
        print(string.format("ap[%d] ssid=%s bssid=%s channel=%s rssi=%s auth=%s score=%s",
            i,
            value_or_dash(ap.ssid),
            value_or_dash(ap.bssid),
            value_or_dash(ap.channel),
            value_or_dash(ap.rssi),
            value_or_dash(ap.auth),
            value_or_dash(ap.score)))
    end
end

if report.sniff then
    local sniff = report.sniff
    local stats = sniff.stats or {}
    print(string.format("sniff enabled=%s done=%s channel=%s duration_ms=%s score=%s reconnect_ok=%s error=%s reconnect_error=%s",
        yesno(sniff.enabled),
        yesno(sniff.done),
        value_or_dash(sniff.channel),
        value_or_dash(sniff.duration_ms),
        value_or_dash(sniff.score),
        yesno(sniff.reconnect_ok),
        value_or_dash(sniff.error),
        value_or_dash(sniff.reconnect_error)))
    print(string.format("sniff_stats valid=%s frames=%s data_frames=%s retry_data_frames=%s retry_rate_x100=%s frame_density_fps=%s byte_density_kbps=%s beacon_jitter_ms=%s",
        yesno(stats.valid),
        value_or_dash(stats.frames),
        value_or_dash(stats.data_frames),
        value_or_dash(stats.retry_data_frames),
        value_or_dash(stats.retry_rate_x100),
        value_or_dash(stats.frame_density_fps),
        value_or_dash(stats.byte_density_kbps),
        value_or_dash(stats.beacon_jitter_ms)))
end

if report.sta then
    local sta = report.sta
    print(string.format("sta enabled=%s done=%s connected_initial=%s connected_final=%s ip=%s gateway=%s error=%s score=%s",
        yesno(sta.enabled),
        yesno(sta.done),
        yesno(sta.connected_initial),
        yesno(sta.connected_final),
        value_or_dash(sta.ip),
        value_or_dash(sta.gateway),
        value_or_dash(sta.error),
        value_or_dash(sta.score)))
    print(string.format("sta_stats samples=%s connected_samples=%s disconnected_samples=%s avg_rssi=%s min_rssi=%s max_rssi=%s ping_sent=%s ping_recv=%s ping_loss_pct=%s avg_ping_ms=%s",
        value_or_dash(sta.samples),
        value_or_dash(sta.connected_samples),
        value_or_dash(sta.disconnected_samples),
        value_or_dash(sta.avg_rssi),
        value_or_dash(sta.min_rssi),
        value_or_dash(sta.max_rssi),
        value_or_dash(sta.ping_sent),
        value_or_dash(sta.ping_recv),
        value_or_dash(sta.ping_loss_pct),
        value_or_dash(sta.avg_ping_ms)))
    print(string.format("sta_dns ok=%s host=%s ip=%s ms=%s",
        yesno(sta.dns_ok),
        value_or_dash(sta.dns_host),
        value_or_dash(sta.dns_ip),
        value_or_dash(sta.dns_ms)))
    print(string.format("sta_http ok=%s status=%s tcp_ms=%s http_ms=%s url=%s",
        yesno(sta.http_ok),
        value_or_dash(sta.http_status),
        value_or_dash(sta.tcp_ms),
        value_or_dash(sta.http_ms),
        value_or_dash(sta.http_url)))
    print(string.format("sta_download ok=%s bytes=%s ms=%s kbps=%s url=%s",
        yesno(sta.download_ok),
        value_or_dash(sta.download_bytes),
        value_or_dash(sta.download_ms),
        value_or_dash(sta.download_kbps),
        value_or_dash(sta.download_url)))
end
print("wifi_measure_summary_end")

if raw_report then
    print("wifi_measure_report_json_begin")
    print(report_text)
    print("wifi_measure_report_json_end")
end
