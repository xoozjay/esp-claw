---
{
  "name": "network_quality_expert",
  "description": "Measure nearby Wi-Fi and network quality, diagnose AP/STA/DNS/HTTP/download results, and give optimization advice.",
  "metadata": {
    "cap_groups": [
      "cap_lua",
      "claw_memory"
    ],
    "manage_mode": "readonly"
  }
}
---

# Network Quality Expert

Use this skill when the user asks about Wi-Fi quality, nearby AP quality,
network stability, latency, DNS, HTTP, download speed, channel congestion, or
which SSID/BSSID/channel is better.

## Measurement First

Prefer real measurements over speculation.

1. Activate `builtin_lua_modules`.
2. Read `lua_module_wifi_measure.md` if the API details are not already known.
3. Run the bundled script synchronously with `lua_run_script`, not async.
   For WeChat-triggered requests, never use `lua_run_script_async`, because the
   user expects the final quality report in the same reply after measurement.

Use this path:

```json
{
  "path": "/system/skills/builtin_lua_modules/scripts/builtin/test/wifi_network_expert.lua",
  "timeout_ms": 120000,
  "args": {
    "ssid": "<target ssid if provided>",
    "password": "<optional password only if the user provided it>",
    "sniff_duration_ms": 3000,
    "sta_duration_ms": 8000,
    "sta_probe_interval_ms": 2000,
    "download_max_ms": 3000
  }
}
```

For a serial/web request where the user explicitly asks for full logs or a
longer test, the same script may use `timeout_ms=180000`,
`sniff_duration_ms=5000`, `sta_duration_ms=15000`, and
`download_max_ms=5000`. For normal WeChat requests, keep the shorter profile so
the agent can finish and send the result in the current conversation turn.

If `wifi_network_expert.lua` is unavailable, use
`wifi_measure_scan.lua` with the same synchronous timeout and interpret its
output yourself.

For a target SSID that is not the currently saved STA network:

- If the scan shows the target AP is open, the measurement script may
  temporarily connect without asking for a password.
- If the scan shows the target AP is secured and the user has not provided a
  password, complete scan/sniffer measurement first and report that full
  STA/DNS/HTTP/download testing requires the password.
- If the user provides a password, pass it as `args.password`. Never store or
  print that password.

## What The Result Means

Report the result in four short parts:

- `Conclusion`: good/usable/weak/unavailable, with the overall reason.
- `Evidence`: AP count, best/target AP channel, RSSI, security, congestion,
  sniffer retry/jitter/frame density, STA loss/latency, DNS/HTTP/download.
- `Limits`: say whether the result is radio-only or full connectivity.
- `Advice`: 2 to 5 concrete actions, such as moving closer, choosing a better
  BSSID/channel, switching AP band/channel width, avoiding crowded channels,
  reconnecting, or setting/checking the Wi-Fi password.

Always distinguish:

- AP/radio quality: scan RSSI, channel, auth, same-channel congestion, sniffer
  retry rate, beacon jitter, frame density.
- Full network quality: STA stability, ping loss/latency, DNS, HTTP status,
  TCP setup time, and bounded download throughput.

If the target SSID is visible but ESP-Claw is not connected to that network and
no credential is available, only scan/sniffer results are verified and the STA
result should show `password_required` for secured APs. Do not claim
DNS/HTTP/download quality for that SSID.

## Memory And Iterative Optimization

When the user asks for iterative optimization, comparison with earlier tests, or
long-term tracking, activate `memory_ops` after the measurement and store one
compact observation. This is allowed because the user requested persistent
network optimization behavior.

Store only durable, non-secret facts. Never store Wi-Fi passwords, API keys, or
raw full reports.

Good memory content:

`ESP-Claw measured SSID DianGroup on BSSID xx:xx channel 11: RSSI -63 dBm, overall score 90, ping 22 ms, loss 0%, download 1080 kbps; advice was to prefer the stronger channel 1 AP when available.`

Good summary labels:

- `network_quality`
- `wifi_measurement`
- `ssid_<name>` when the SSID is stable and not secret

Before answering a follow-up like "比上次怎么样" or "继续优化", recall relevant
`network_quality` or `wifi_measurement` memories if they are present.

## Response Style

Use concise Chinese when the user speaks Chinese. Avoid long raw JSON unless the
user asks for complete logs. If complete logs are requested, include the script
status lines and the final interpreted report.
