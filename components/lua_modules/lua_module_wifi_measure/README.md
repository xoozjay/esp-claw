# lua_module_wifi_measure

`wifi_measure` exposes Wi-Fi quality measurement helpers to Lua.

## API

- `wifi_measure.start_scan([ssid_or_options])`
- `wifi_measure.start_score([ssid_or_options])`
- `wifi_measure.start_sniff([options])`
- `wifi_measure.start_sta([options])`
- `wifi_measure.get_status()`
- `wifi_measure.get_report()`
- `wifi_measure.stop()`
- `wifi_measure.restore_last([timeout_ms])`

`ssid_or_options` can be a string SSID or a table like `{ ssid = "DianGroup" }`.
`start_score()` runs scan plus sniffer sampling, temporarily pauses STA for the
fixed-channel sniffer, reconnects to the saved STA network, then probes STA
connection stability. `start_sta()` skips scan/sniffer and probes the currently
configured STA link.

Options:

- `ssid`: target SSID used to choose the best scan result.
- `password`: optional temporary password for the target SSID. It is used only
  for this measurement and is not written to saved Wi-Fi configuration.
- `channel`: fixed sniffer channel; if omitted, the best target AP channel is used.
- `sniff_duration_ms`: sniffer sampling duration; default is 5000.
- `reconnect_timeout_ms`: wait time for STA reconnect; default is 15000.
- `sta_duration_ms`: STA stability probe duration; default is 10000.
- `sta_probe_interval_ms`: STA RSSI/ping probe interval; default is 2000.
- `dns_host`: host resolved during STA network probe; default is `mirrors.hust.edu.cn`.
- `http_url`: HTTP connectivity-check URL; default is Huawei's `generate_204`.
- `download_url`: URL used for the bounded download throughput probe.
- `download_max_ms`: maximum download probe time; default is 5000.
- `download_max_bytes`: maximum download bytes; default is 262144.
- `keep_connected`: when a temporary target-SSID connection is made, keep the
  STA on that target after measurement instead of restoring the original saved
  network. This is intended for AP management flows that must reach a local AP
  API after moving into that AP's subnet.
- `restore_last([timeout_ms])`: restores the saved network snapshot captured by
  a previous `keep_connected=true` temporary connection.

Status and report functions return JSON strings.

## Recommended LLM invocation

For a user request such as "run one full Wi-Fi measurement and report the
result", call a bundled script synchronously so the same assistant turn returns
the final measurement output.

For network-expert diagnosis, AP comparison, or advice, prefer
`wifi_network_expert.lua`:

```json
{
  "path": "/system/skills/builtin_lua_modules/scripts/builtin/test/wifi_network_expert.lua",
  "timeout_ms": 180000,
  "args": {
    "ssid": "DianGroup",
    "password": "<optional password for a non-saved secured target>",
    "sniff_duration_ms": 5000,
    "sta_duration_ms": 15000,
    "sta_probe_interval_ms": 2000,
    "download_max_ms": 5000
  }
}
```

For full structured logs and the raw measurement summary, use
`wifi_measure_scan.lua`:

```json
{
  "path": "/system/skills/builtin_lua_modules/scripts/builtin/test/wifi_measure_scan.lua",
  "timeout_ms": 180000,
  "args": {
    "ssid": "DianGroup",
    "password": "<optional password for a non-saved secured target>",
    "sniff_duration_ms": 5000,
    "sta_duration_ms": 15000,
    "sta_probe_interval_ms": 2000,
    "download_max_ms": 5000
  }
}
```

Use `lua_run_script` for this path. Do not use `lua_run_script_async` unless the
user explicitly asks to start the measurement in the background or wants to
check results later.

`wifi_network_expert.lua` prints `network_quality_summary_begin/end`, including
radio-side AP evidence, sniffer quality, STA/DNS/HTTP/download evidence when
available, advice lines, and a compact `memory_observation` line suitable for
long-term network-quality tracking.

For the AP3 2.4G tuning demo, use `wifi_ap3_tuning_demo.lua`:

```json
{
  "path": "/system/skills/builtin_lua_modules/scripts/builtin/test/wifi_ap3_tuning_demo.lua",
  "timeout_ms": 240000,
  "args": {
    "mode": "optimize",
    "ssid": "AP_3_2.4G",
    "ap_api": "http://192.168.1.3/cgi-bin/ap-tune",
    "apply": false
  }
}
```

Modes are `measure`, `bad`, and `optimize`. The script measures AP quality,
connects to `ssid` with `keep_connected=true` before calling the AP HTTP
adapter, prints dry-run or applied AP parameters, re-measures after apply, then
restores the original Wi-Fi network before returning output to the LLM.
`apply=true` directly writes the AP3 demo adapter in the competition LAN.
By default the script restores ESP-Claw's original Wi-Fi connection right after
applying AP parameters so WeChat/LLM replies happen on the normal network.
Set `post_apply_measure=true` only for a longer before/after comparison.

When a target SSID is not the currently saved STA network, `start_score()` will
attempt a temporary STA connection only if the target AP is open or `password`
is provided. For secured targets without a password, scan/sniffer still run and
the STA result reports `error="password_required"`.
