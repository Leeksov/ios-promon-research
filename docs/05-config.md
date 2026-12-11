# 05 · Configuration

## How fields are identified

The config (`config-encrypt.txt`, [04](04-formats.md)) is a list of tagged records:
- The 16-byte tag values are randomised in every build.
- The **position** of a tag in the build's sorted tag table is stable, so the position is used as the field id.
- The five game builds have 79 positions. mobileappx (SHIELD 1.9) has 76; its positions are mapped onto the canonical ids by alignment plus 9 code anchors, with corrections from emulation.

```mermaid
flowchart LR
  T["record tag (16 B)"] --> LK["tag lookup<br/>laserx 0x4090dc · newstatex 0x79757c"] --> P["position = field id"]
  P --> H["handler case → object offset"]
  H --> G["getter (often an encrypted PMF)"]
  G --> D["detector / response code"]
```

**How fields are read [V].**
- Every field is read through a getter; nothing reads the config object directly.
- 33 values stay encrypted at rest, and their getters hold the defaults.
- A getter for a string at offset 0 is a bare `ret`, which hid several readers in earlier passes.
- Each detection class has a **run** gate (the check executes) and a **report** gate (a hit goes to `report_fatal`). With the report gate off, a hit only produces an observer notification.

## Schema (79 canonical fields)

| # | Name in schema | Type | Default | Role |
|---|---|---|---|---|
| 0 | `secure_channel_server_key` | string | – | secure-channel server key / CA material (read with #33) |
| 1 | `flag_1` | bool | – | **unread** in every build |
| 2 | `string_2` | string | – | **unread** in every build |
| 3 | `detector_enable_3` | bool | 1 | report gate: hook-framework image/symbol → event 4 |
| 4 | `switch_overrides` | parsed | – | switch overrides (forced OFF/ON 64-bit switch ids) |
| 5 | `detector_enable_5` | bool | 1 | run gate: hook-image scan |
| 6 | `wb2_bundle_secret` | string | – | whitebox-2 secret record (bundle-id gated) |
| 7 | `exit_instead_of_crash` | bool | – | response mode: 1 = exit(1), 0 = encoded crash |
| 8 | `exit_message_8` | string | – | exit message, event 0 (jailbreak) |
| 9 | `secure_channel_server_urls` | list<blob> | – | secure-channel server URLs |
| 10 | `lifecycle_flag_10` | bool | – | run gate: clipboard monitor |
| 11 | `exit_message_event1` | string | – | exit message, event 1 (debugger) |
| 12 | `flag_12` | bool | – | **unread** in every build |
| 13 | `exit_message_screen_recording` | string | – | exit message, event 6 (screen recording) |
| 14 | `flag_14` | bool | – | **unread** in every build |
| 15 | `flag_15` | bool | – | **unread** in every build |
| 16 | `flag_16` | bool | 0 | background privacy overlay off (inside #62) |
| 17 | `secure_channel_server_ca` | list<blob> | – | secure-channel server CAs |
| 18 | `screen_recording_check_enable` | bool | 0 | report gate: screen recording → event 6 |
| 19 | `dyld_add_image_monitor_enable` | bool | 1 | run gate: dyld add-image callback |
| 20 | `flag_20` | bool | – | **unread** in every build |
| 21 | `int_21` | int32 | 3000 | monitor period on battery (ms, default 3000) |
| 22 | `string_22` | string | – | **unread** in every build |
| 23 | `detector_enable_23` | bool | 1 | report gate: Corellium/Frida/emulator → event 8 |
| 24 | `screen_protection_color` | string | – | privacy overlay colour |
| 25 | `int_25` | int32 | – | **unread** in every build |
| 26 | `monitor_flag_26` | bool | 0 | monitor mode: 1 = one-shot, lifecycle-driven |
| 27 | `detector_enable_27` | bool | 1 | run gate: developer-mode check |
| 28 | `detector_enable_28` | bool | 1 | run gate: Corellium/Frida files + emulator thread |
| 29 | `flag_29` | bool | 0 | **unread** in every build |
| 30 | `screenshot_check_enable` | bool | 0 | report gate: screenshot → event 3 |
| 31 | `secure_channel_ca_list` | list<blob> | – | shared CA list |
| 32 | `string_32` | string | – | **unread** in every build |
| 33 | `secure_channel_string_33` | string | – | secure-channel setup parameter (read with #0) |
| 34 | `screen_protection_blur` | int32 | 0 | privacy overlay blur |
| 35 | `string_35` | string | – | **unread** in every build |
| 36 | `lifecycle_flag_36` | bool | 1 | run gate: screenshot monitor |
| 37 | `config_update_schedule` | parsed | – | config-update source (update fetch only if non-empty) |
| 38 | `bundle_id` | string | – | bundle id (compared with mainBundle) |
| 39 | `bundle_id_2` | string | – | **unread** in every build |
| 40 | `repackaging_policy_string` | string | – | code-signature policy mode (whitelist / whitelist-anyroot / blacklist / allow) |
| 41 | `screen_protection_flag_41` | bool | 1 | run gate: screen-mirroring monitor; overlay mask 0x10 |
| 42 | `detector_enable_42` | bool | 0 | report gate: csrctl/SIP → event 16 (default 0) |
| 43 | `string_43` | string | – | **unread** in every build |
| 44 | `boot_flag_44` | bool | 1 | master switch: monitor, hook check, ObjC-call guard |
| 45 | `int_45` | int32 | – | **unread** in every build |
| 46 | `lifecycle_flag_46` | bool | – | run gate: config-update module on launch |
| 47 | `crash_signal_handlers` | int32 | – | crash signal handlers (int ≥ 1) |
| 48 | `exit_message_screenshot` | string | – | exit message, event 3 (screenshot) |
| 49 | `int_49` | int32 | 60 | **unread** in every build |
| 50 | `detector_enable_50` | bool | 0 | report gate: developer mode → event 9 |
| 51 | `secure_app_rom_item` | string | – | whitebox-2 secure-app-ROM item |
| 52 | `secure_channel_list_52` | parsed | – | config-update / pinning servers list |
| 53 | `config_timestamp` | int64 | – | config timestamp |
| 54 | `flag_54` | bool | – | **unread** in every build |
| 55 | `detector_enable_55` | bool | 1 | run gate: jailbreak aggregator |
| 56 | `jailbreak_check_enable_56` | bool | 1 | report gate: jailbreak → event 0 (default 1) |
| 57 | `exit_message_57` | string | – | exit message, event 16 (SIP) |
| 58 | `list_58` | list<blob> | – | List read by laserx 0x7e130. |
| 59 | `hooking_check_enable` | bool | 1 | report gate: ObjC method / hook tamper → event 5 |
| 60 | `boot_secret_60` | string | – | two 64-byte secrets; #2 = self-pipe / attestation secret |
| 61 | `exit_message_template` | string | – | exit-screen template |
| 62 | `lifecycle_flag_62` | bool | 0 | run gate: background privacy overlay |
| 63 | `exit_message_emulator` | string | – | exit message, event 8 (emulator/Frida) |
| 64 | `exit_message_64` | string | – | exit message, event 7 (iOS app on macOS) |
| 65 | `int_65` | int32 | 600 | monitor period while charging/unknown (ms, default 600) |
| 66 | `screen_protection_flag_66` | bool | 0 | overlay mask 0x2 |
| 67 | `signature_policy_route1_off` | bool | 0 | code-signature route 1 off |
| 68 | `signature_policy_route2_off` | bool | 0 | code-signature route 2 (TestFlight) off |
| 69 | `exit_message_hooking` | string | – | exit message, event 5 (hooking) |
| 70 | `lifecycle_flag_70` | bool | 1 | run gate: screen-capture monitor |
| 71 | `allowed_signing_certificates` | list<string> | – | allowed signing certificates (route 3) |
| 72 | `allowed_team_ids` | list<string> | – | allowed team ids |
| 73 | `detector_enable_73` | bool | 1 | run gate: csrctl/SIP check |
| 74 | `parsed_74` | parsed | – | **unread** in every build |
| 75 | `early_boot_flag_75` | bool | 0 | skip iOS-on-macOS check (0 = check → event 7) |
| 76 | `exit_message_76` | string | – | exit message, event 9 (developer mode) |
| 77 | `exit_message_77` | string | – | exit message, event 4 (hook framework) |
| 78 | `screen_protection_image` | string | – | privacy overlay image |

Full data, including per-build handler cases, object offsets, getter addresses and mobileappx alignments:
- `data/catalog/config_schema.json`
- `data/catalog/config_field_readers.json`
- `data/catalog/gates*.json`

## Values shipped in each app

Decoded from each app's `config-encrypt.txt`. All signatures and MACs verify. Fields not listed below are absent, so the built-in defaults apply. Full records are in `data/samples/<module>/config.json`.

| # | laserx | scrollx | magicx | soilx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|
| 4 | `nested list` | `nested list` | `nested list` | `nested list` | `nested list` | – | `nested list` |
| 6 | `` | `` | `` | `` | `` | `` | `` |
| 7 | `False` | `False` | `False` | `False` | `False` | – | – |
| 8 | – | – | – | – | – | `http://13.113.125.63/x2/xls.cgi?l=g…` | – |
| 11 | – | – | – | – | – | `http://13.113.125.63/x2/xls.cgi?l=g…` | – |
| 15 | `False` | `False` | `False` | `False` | `False` | `False` | – |
| 21 | – | – | – | – | – | `20000` | – |
| 23 | – | – | – | – | – | `False` | – |
| 26 | – | – | – | – | – | `True` | – |
| 27 | – | – | – | – | – | `False` | – |
| 28 | – | – | – | – | – | `False` | – |
| 36 | – | – | – | – | – | `False` | – |
| 38 | `com.supercell.laser` | `com.supercell.scroll` | `com.supercell.magic` | `com.supercell.soil` | `com.supercell.reef` | `com.pubg.newstate` | `com.rbinternational.retail.mobileapp` |
| 39 | `com.supercell.laser` | `com.supercell.scroll` | `com.supercell.magic` | `com.supercell.soil` | `com.supercell.reef` | `com.pubg.newstate` | `com.rbinternational.retail.mobileapp` |
| 41 | `False` | `False` | `False` | `False` | `False` | `False` | – |
| 53 | `1795164724` | `1795778666` | `1796632105` | `1796247232` | `1796821531` | `1795578697` | `1796733356` |
| 56 | `False` | `False` | – | – | – | – | – |
| 60 | `{"pair": ["C]&}W/tOXazo?b.u#$X/k\\\…` | `{"pair": ["-5,v2TA/oWQ-4(Q>_tufhka;…` | `{"pair": ["qc0\\?qN-HAk6key8Rj_u`I …` | `{"pair": ["mo*1 /iV(/nfo]/ 9!-Mqukr…` | `{"pair": ["#9Hr;)[:J%6xS(YEKqkL>h9F…` | – | – |
| 64 | – | – | – | – | – | `http://13.113.125.63/x2/xls.cgi?l=g…` | – |
| 65 | – | – | – | – | – | `12000` | – |
| 66 | – | – | – | – | – | – | `True` |
| 69 | – | – | – | – | – | `http://13.113.125.63/x2/xls.cgi?l=g…` | `https://www.raiffeisen.hu/mobil-alk…` |
| 71 | `None` | `None` | `None` | `None` | `None` | `None` | `None` |
| 77 | – | – | – | – | – | `http://13.113.125.63/x2/xls.cgi?l=g…` | `https://www.raiffeisen.hu/mobil-alk…` |

What this means per app:
- **Every app**
  - #40, #67, #68 and #72 are absent, so the default certificate policy applies and the team-id check is skipped.
  - #42, #30, #18 and #50 are unset (default 0), so SIP, screenshot, screen-recording and developer-mode hits are only notified, not reported.
  - #37 is empty, so remote config updates never run.
- **laserx / scrollx**: `#56 = 0`, so jailbreak hits are not reported. `#7 = 0`, so fatal reports end in the deliberate encoded crash.
- **newstatex**:
  - #23, #27, #28 and #36 = 0, which turns off the Corellium/Frida file probe and its reporting, the developer-mode check and the screenshot monitor.
  - #26 = 1, so the monitor makes one pass and then runs only on lifecycle events.
  - The monitor periods are 20000 / 12000 ms.
  - The exit messages are report URLs (`http://13.113.125.63/x2/xls.cgi?…&reason=%REASON%&model=%MODEL%…`).
- **mobileappx**:
  - Messages point to `raiffeisen.hu` security pages.
  - #66 = 1 (overlay mask).
  - VPN detection is on (m45). Its report gate m66 is off.

## Switch ids (field #4)

Field #4 holds two nested lists of 64-bit ids forced OFF and forced ON. The lookup is laserx `0x14a0fc`: forced-ON → 1, forced-OFF → 0, otherwise the built-in default table.

Default tables: laserx `0x62ec40`, scrollx `0x14cff4`, magicx `0xa6674`, reefx `0x727af8`, newstatex `0x178054`, mobileappx `0x785ca8`.

| Id | Controls | Default / shipped |
|---|---|---|
| `0xB4DABF81F11B71D6` | WKWebView TLS probe (part of the ObjC-origin check object) | ON only in laserx/scrollx defaults; six apps force OFF; off everywhere |
| `0x3F288035B349C466` | extra pass inside the hook-image scan | – |
| `E014…` | launchd jb-domain probe | – |
| `7E79…` | launchd job-label probe (Dopamine / TrollStore / roothide) | – |
| `0182…` | launchd XPC prefix probe | – |
| `11A5…` | launchd services probe | – |
| `2DCF…` | `kill(pid, 0)` probe | OFF |
| `02C1…` | follow-up to the kill probe | OFF |
| `CF70…` | exception-ports check | – |
| `9B8E…` | SSH banner probe (port 2222) | – |
| `0x9F49434943A20F57` (mobileappx) | `mincore` page-residency probe → event 5 | OFF |
| `0xF1C9C224767DD02D` (mobileappx) | `kill(pid, 0)` on pids 2–5 in the jailbreak aggregator → event 0 | OFF |

Full ids: `data/catalog/gates.json → switch_ids`.
