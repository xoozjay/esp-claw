---
{
  "name": "ap_tuning_expert",
  "description": "Run the AP3 2.4G tuning demo: measure Wi-Fi quality, create bad/optimized AP parameters, send them to the AP HTTP adapter, and compare results.",
  "metadata": {
    "cap_groups": [
      "cap_lua",
      "cap_http_request"
    ],
    "manage_mode": "readonly"
  }
}
---

# AP Tuning Expert

Use this skill when the user wants ESP-Claw to demonstrate AP tuning, make AP3
from laggy to smoother, or adjust 2.4G parameters from Wi-Fi measurement scores.

## Target

Default AP HTTP adapter:

- URL: `http://192.168.1.3/cgi-bin/ap-tune`
- Target SSID: `AP_3_2.4G`
- Scope: 2.4 GHz only
- Radio: `wireless.radio0`
- Interface: `wireless.default_radio0`

The adapter allows only these 2.4G parameters:

- `channel`: `auto`, `1`, `6`, `11`
- `htmode`: `HT20`, `HT40`
- `txpower`: `0..20`
- `country`: two uppercase letters, normally `CN`
- `legacy_rates`: `0`, `1`
- `cell_density`: `0`, `1`, `2`, `3`

It does not change 5G, SSID, password, LAN/WAN, DHCP, or firewall.

## Run Script

Activate `builtin_lua_modules`, then run this script synchronously:

```json
{
  "path": "/system/skills/builtin_lua_modules/scripts/builtin/test/wifi_ap3_tuning_demo.lua",
  "timeout_ms": 240000,
  "args": {
    "mode": "optimize",
    "ssid": "AP_3_2.4G",
    "ap_api": "http://192.168.1.3/cgi-bin/ap-tune",
    "apply": false,
    "post_apply_measure": false
  }
}
```

Modes:

- `measure`: only measure current AP3 quality.
- `bad`: create a laggy 2.4G setting plan, or apply it if `apply=true`.
- `optimize`: measure, choose conservative 2.4G improvements, send dry-run or
  apply request, and re-measure after apply.

`post_apply_measure` defaults to `false` for WeChat-triggered demos. With the
default flow, the script applies AP parameters, immediately restores ESP-Claw's
original Wi-Fi connection, and then lets the agent send the final reply. Set
`post_apply_measure=true` only when the user explicitly asks for a before/after
measurement and accepts the longer runtime.

## Safety Rules

- Default to `apply=false`.
- Only use `apply=true` when the user explicitly wants to apply parameters.
- The AP3 demo adapter does not require a token in the competition LAN.
- Explain that Wi-Fi reload may disconnect clients briefly.
- Do not claim the AP parameters were automatically restored. The script
  restores ESP-Claw's original Wi-Fi connection; AP parameters remain applied
  until another tuning request changes them.
- If `apply=false`, report the dry-run command plan and ask before applying.

## Demo Flow

For a complete competition demo:

1. Run `mode="bad"` with `apply=true` to make AP3 intentionally worse:
   `channel=1`, `HT40`, `txpower=5`, `legacy_rates=1`, `cell_density=0`.
2. Run `mode="measure"` and show lower score, higher retry/jitter/latency, or
   lower download speed. Alternatively set `post_apply_measure=true` during
   step 1 if a longer single-turn comparison is acceptable.
3. Run `mode="optimize"` with `apply=true` to choose a cleaner channel, `HT20`,
   reasonable txpower, `legacy_rates=0`, and `cell_density=1`.
4. Re-measure and compare before/after.

## Response Style

Answer in Chinese. Keep the result compact:

- Current problem
- Planned or applied AP parameters
- Evidence from score/retry/jitter/ping/download
- Before/after comparison
- Next re-test suggestion
