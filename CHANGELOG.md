## 2.0.0-beta.6 (2026-12-23)
### Changes
- Google Nest thermostats linked to Vivint are back in HomeKit when `authMethod` is `oauth` (#176): temperature, humidity, mode, target temperatures and fan, updated live. This uses Vivint's new thermostat service, ported from `vivintpy`, and has not been tried with a real Nest yet. If another plugin already adds your Nest, add `nest_thermostat_device` to **Ignore Devices** to avoid duplicates (an existing `thermostat_device` entry already does this).
- Added `outletDeviceIds` and `switchDeviceIds`: show selected Vivint switches and dimmers in HomeKit as an on/off Outlet or Switch, for example an outlet module that appears as a dimmable light (Discussion #131). The accessory and its room are kept, but scenes and automations that use it may need to be set up again.
- Added `thermostatFanOnMode`: choose how long the thermostat fan runs when it is turned on in HomeKit, from 15 minutes to 16 hours, or until it is turned off. The default is still 30 minutes (Discussion #111).
- Cameras without a stream address, such as the Doorbell Camera Pro Gen 3 (DBC450), now show Vivint's still image as their preview. It can be older than a normal preview. Live view and recording are not supported for these cameras.
- New camera settings, all off by default:
  - `cameraPrewarm` *(experimental)*: opens a camera's stream on motion, a doorbell ring or a preview request, so live view starts faster. Live view, previews and recordings share one connection to the camera.
  - `prebufferCameraIds` *(experimental)*: keeps selected cameras connected all the time, so HomeKit Secure Video recordings include the seconds before the motion.
  - `cameraStreamSource: "auto"`: uses the first of direct, panel and external that answers, for each camera.
  - `liveStream`: `sd`, or `auto` for standard definition on Apple Watch and slow connections.
  - `hksvVideoEncoder`: hardware encoders for transcoded recordings, with libx264 as the fallback.
  - `disableCameraAudio`: no sound in live view and recordings.
  - `unbridgeCameras`: publishes cameras as separate HomeKit accessories. Changing it means adding the cameras to the Home app again.

### Fixes
- When a camera without a stream address is opened, the Home app's repeated live view requests are slowed down (a tester's log showed up to 13 per second) and the reason is logged once.

## 2.0.0-beta.5 (2026-12-22)
### Changes
- **Retired legacy FFmpeg live-view video handling & dropped `videoProcessing` config:** Live-view H.264 video now always streams directly over the zero-FFmpeg pure-JS RTSP/RTSPS → SRTP pipeline (field-confirmed 0.8 s median time-to-first-frame on Wi-Fi and 5G cellular) with decoupled audio-only FFmpeg. Snapshots and HKSV (`hksvVideoProcessing`) continue to use FFmpeg; any old `videoProcessing` key left in `config.json` is safely ignored.
- Added `Doorbell Camera Pro Gen 3 (DBC450)` (`vivint_dbc450_camera_device`) model metadata in `CAMERA_INFO_MAP`.
- An old `videoProcessing` setting is now reported in the log at startup (a warning for `transcode`, which no longer has an equivalent).
- `[StreamMetrics]` lines moved from info to debug level.
- Snapshots are no longer attempted for cameras Vivint reports as offline.
- Removed the unused `get-port` dependency and refreshed locked dependencies.

### Fixes
- A revoked or already used OAuth refresh token is no longer sent to Vivint again on every refresh; the plugin says once that a new token is needed.
- Camera streams from Vivint's cloud (`cameraStreamSource: "external"`) now verify the server's TLS certificate before sending the camera login, for live view, audio, snapshots, and recordings. Local streams addressed by IP are unaffected.
- Live view that goes silent for 15 seconds is ended, which frees the HomeKit stream slot.
- Slow cameras get the full 15 seconds to start live view; each step was limited to 6 - 8 seconds.
- A `/None` placeholder no longer hides a usable stream URL listed after it, and a camera without a usable URL is explained in the log.
- Setting the panel to the armed state it is already in no longer disarms and re-arms it. When re-arming fails after switching between Stay and Away, it is tried once more.
- The Vivint token and session cookie are no longer forwarded when a request is redirected to another server.
- **Eliminated 10–11 second periodic event-loop freezes (`O(1)` `VivintDict` mapping):** Pre-indexed `lib/vivint_dictionary.json` (4,573 entries) into a cached reverse `Map` inside `lib/vivint_api.js` (`mapObject` and `getKeyByValueDeep`), replacing the uncached recursive linear scan that froze Node.js for 10–11 seconds on every 60-second system refresh and blocked PubNub updates, live-view SRTP delivery (~20% choppiness), and camera snapshots (`slow to respond` warnings) — ~7,000× faster with identical output.
- Extrapolated 90 kHz video RTP timestamps in `DirectVideoStream` RTCP Sender Reports from the last packet arrival time so Apple Home's A/V sync clock stays phase-locked instead of oscillating with the 500 ms RTCP timer.
- Ignored Vivint's literal `/None` placeholder RTSP URLs (observed on pre-release `vivint_dbc450_camera_device` / Doorbell Pro Gen 3) in `Camera.buildRtspUrl()` instead of repeatedly spawning FFmpeg against a guaranteed `404 Stream Not Found`.

## 2.0.0-beta.4 (2026-12-14)
### Changes
- Added GitHub Sponsors (`https://github.com/sponsors/balansse`) to `package.json` `funding` (for Homebridge UI's Donate modal and `npm fund`), aligned `.github/FUNDING.yml` and README sponsorship badges/links, added full Apache 2.0 `LICENSE` text with matching `package.json` `"license": "Apache-2.0"`, added `SECURITY.md` and `.github/ISSUE_TEMPLATE/config.yml`, and updated the README header with a dark-mode-compatible vector logo and updated Node.js/config documentation.
- Doorbell cameras are now detected automatically from Vivint's `CapabilityCategory` (`CapabilityCategoryType.Doorbell`) and doorbell model types (`vivint_dbc*` / `vivotek_db*`), in addition to camera names containing "doorbell" and `doorbellCameraIds` (#12, #32). Existing cameras are updated in place without re-creating the accessory.
- Added `cameraStreamSource` setting (`panel` default, `direct` for local direct-to-camera LAN RTSP skipping Ping CS6022 cameras and falling back to panel, or `external` for Vivint cloud TLS `rtsps://` streams) alongside Vivint camera thumbnail API helpers (`requestCameraThumbnail`, `getCameraThumbnailUrl`, UTC `parseThumbnailDate`), ported from `vivintpy` PR #440.
- Added opt-in Beam gRPC camera control switches (`beam.Beam` on `grpc.vivintsky.com:50051`, requires `authMethod: "oauth"`): `showCameraPrivacySwitches`, `showCameraDeterSwitches`, `showCameraChimeExtenderSwitches`, and momentary `showCameraRebootSwitches` (all off by default, gated by camera capabilities/features, and updated in place without re-creating camera accessories).
- Added opt-in wireless sensor chime switches (`showSensorChimeSwitches`, off by default, updated in place) using Vivint's `sensor-api/v2` endpoint to mute or re-enable sensor chimes while keeping their saved chime sound (ported from `vivintpy` PR #436).
- Added opt-in Panel switches (`showPanelTriggerAlarmSwitch` with emergency alarm warning, and `showPanelUpdateSwitch` for checking/starting panel firmware updates; both off by default and updated in place), live `FirmwareRevision` updates on `AccessoryInformation` when device firmware changes via snapshots or PubNub patches, plus `account_system` arm/disarm attribution logging (`seca`/`secd` + `/history` keyfob/keypad lookup, ported from `vivintpy`).
- Mapped additional Vivint thermostat operating modes (`EMERG_HEAT`, `FURNACE`, `ENERGY_SAVE_HEAT`, `ENERGY_SAVE_COOL`, `RESUME`, `AUTO_CHANGEOVER`, `AWAY`, `FAN_ONLY`, `DRY_AIR`, `MOIST_AIR`) and enriched camera & panel accessory model labels (`CAMERA_INFO_MAP` including `ODC400`, plus `Sky Control` / `Smart Hub`).
- Added opt-in `videoProcessing: "direct"` mode *(experimental, Phase 4)*: pure-JS RTSP/RTSPS-over-TCP client + RFC 6184 H.264 RTP repacketizer + RFC 3711 `AES_CM_128_HMAC_SHA1_80` SRTP/SRTCP sender using Node's built-in OpenSSL `crypto` (zero external dependencies). Bypasses FFmpeg entirely for video live view, runs optional camera audio in a decoupled audio-only FFmpeg process so audio init never blocks keyframe #1, and falls back automatically to the existing FFmpeg `copy` pipeline if direct streaming fails before the first frame. Leaves `copy` (default) and `transcode` completely unchanged.
- Added temporary beta `[StreamMetrics]` info logging (strictly redacted) comparing `direct` vs FFmpeg `copy`/`transcode` startup timings (RTSP handshake, SDP codecs/params, first-frame latency, observed GOP/IDR counts, DTS warnings, snapshot latency, and session stop summaries), redacted startup camera stream summaries, and full external RTSP URL output (HD/SD, with auth) when opt-in `showCameraConfig` is enabled.
- Added `snapshotCacheSecs` setting (default `5` seconds, `0`–`60`, bypassed for event snapshots) to cache periodic Home app camera snapshots across Apple devices and reduce Vivint panel RTSP load.
- Quieted startup log noise for Vivint internal/infrastructure device types observed on live panels (`lgit_poe_wifi_bridge_ble_device`, `zigbee_bridge_device`, `display_device`, `sound_effect_handling`, `photo_frame_service`).

### Fixes
- **Faster camera live view, snapshots, and HKSV startup (Phase 1 latency optimizations):**
  - Answered HomeKit's stream `START` request immediately when FFmpeg spawns (instead of holding up to 2.5 seconds waiting for `-progress`), preventing the first H.264 IDR keyframe from arriving before iOS starts decoding while retaining the 15-second first-frame watchdog and automatic `forceStopStreamingSession` slot release.
  - Tuned FFmpeg RTSP input arguments across live view (`copy` and `transcode`), snapshots, and HKSV (`-probesize 131072 -analyzeduration 500000 -fflags +discardcorrupt -flags +low_delay`, `-reorder_queue_size 0` on TCP, and `-allowed_media_types video` whenever audio is not used), removing `-fflags +nobuffer` (which discarded Keyframe #1 during probing in FFmpeg 8 and added an entire GOP wait), cleaning up misplaced/conflicting output flags in `copy` mode (including `-use_wallclock_as_timestamps` audio timestamp warnings), adding `-bsf:v dump_extra=k` for inline SPS/PPS on keyframes, honoring HomeKit's negotiated MTU and audio parameters, and honoring HomeKit's negotiated bitrate, profile/level, 2-second keyframe interval (`-g`), and inline headers (`repeat-headers=1`) in `transcode` mode.
  - Fixed `prepareStream()` advertising an unbound `audioServerPort` instead of `returnAudioPort` for HomeKit audio RTCP, and replaced sequential TCP `get-port` probing with parallel UDP (`dgram`) port allocation.
  - Changed live-stream `stopStream()` and first-frame timeouts to send `SIGTERM` first (with a 2-second `SIGKILL` fallback) plus `-rtpflags +send_bye`, letting FFmpeg send RTSP `TEARDOWN` so the Vivint panel frees stream slots immediately (#134).
  - Sped up camera snapshots with video-only RTSP negotiation, downscaling to HomeKit's requested preview width, `-q:v 5`, and `-f image2pipe`, and removed the `-re` anti-pattern from `showCameraConfig` live RTSP output.
- External camera streams (`useExternalVideoStreams` / `cameraStreamSource: "external"`) now prefer Vivint's cloud TLS URL (`CameraExternalTLSURL` / `cetu` & `cetus`) rewritten to `rtsps://`, falling back to `CameraExternalURL` (`ceu` / `ceus`) only when TLS URLs are absent — fixing timeouts since Vivint's plain external RTSP host stopped answering (`vivintpy` PR #440).
- Multi-system Vivint accounts no longer lose HomeKit rooms and automations when `panelId` is not set and Vivint returns `u.system` in a different order across logins (or when switching to an OAuth login with multiple systems): startup now waits until cached accessories are restored and keeps the already-cached `panelId` if it is still present on the account, logging a warning recommending pinning `panelId` (#133).
- Guarded against wiping all cached HomeKit accessories if Vivint returns an empty device snapshot on startup: the plugin now keeps cached accessories and retries with backoff instead of unregistering them.
- Registered the platform under its scoped package identifier (`@balansse/homebridge-vivint`) instead of `homebridge-vivint`, eliminating Homebridge's "tried to register with an incorrect plugin identifier" startup warning while preserving existing cached accessories.

## 2.0.0-beta.3 (2026-12-07)
### Changes
- Added opt-in OAuth PKCE authentication (`authMethod: "oauth"`, default `"legacy"`). Supports SMS/email and authenticator-app (TOTP) 2FA in the Homebridge Config UI and `npm run mfa -- --oauth`, and persists Vivint's single-use rotating refresh tokens in `vivint-oauth-token.json` under Homebridge's storage directory (#163, #186).
- Panel arm/disarm now uses Vivint's gRPC security service (`securityprotobuf.v1.Security` on `grpc.vivintsky.com:50051`) when `authMethod: "oauth"` is enabled on partition 1 (with fallback to the REST `armedstates` endpoint only on gRPC `UNIMPLEMENTED`, matching `vivintpy`). Legacy mode keeps REST and logs a hint pointing to `authMethod: "oauth"` if REST arming returns HTTP 500.
- Added opt-in panel reboot switch (`showPanelRebootSwitch`, off by default): adds a momentary "Reboot" switch to the Panel accessory in place (turns itself off after 1s; requires an admin Vivint account) (#148).
- Added opt-in sensor bypass switches (`showSensorBypassSwitches`, off by default): adds a "Bypass" switch in place to wireless sensor accessories so zones can be bypassed/unbypassed from HomeKit and reflect bypass state from Vivint.
- Added opt-in wireless sensor classification by Vivint `EquipmentType` (`eqt`) and `SensorType` (`set`) (`classifySensorsByType`, off by default), including Z-Wave Long Range `security_sensor_device` support and HomeKit `LeakSensor` support for water/flood sensors (`eqt=8`). **Enabling `classifySensorsByType` removes and re-adds any existing sensor whose HomeKit accessory class changes (for example, water sensors moving from Contact Sensor to Leak Sensor); re-assign their room and automations in the Home app.**

### Fixes
- Fixed garage door open/close commands when using `authMethod: "oauth"` by calling Vivint's gRPC garage service (`garageprotobuf.v1.Garage` on `grpc.vivintsky.com:50051`) instead of the retired REST `PUT .../door/{id}` endpoint that Vivint now rejects with HTTP 500. Looks up each door's `vendor_device_id` via `GetAllGarageDoors` (matching panel and MyQ-linked doors by `:<panelId>:<deviceId>` suffix, then by name), caches it per door, and falls back to REST only on gRPC `UNIMPLEMENTED`. In `legacy` mode, an HTTP 500 on a garage door command now logs a hint pointing to `authMethod: "oauth"` (#186).
- Camera Smart Deter motion messages (`{ _id, deter_on_duty, t }`) are now recognized regardless of whether `deter_on_duty` is `true` or `false` (matching `vivintpy`), fixing missed motion events and missing `cameraMotionFromDeter` log hints on cameras such as the Vivint ODC400 that send `deter_on_duty: false` on motion when Smart Deter is off (#206, #63).
- Camera `MotionDetected` HomeKit reads (`GET`) now return `true` while an active motion window is held (instead of returning `false` because the raw Vivint flags were already cleared), improving HomeKit / HKSV motion state consistency (#63).
- Kept and newly bound accessories now call `api.updatePlatformAccessories(...)` immediately after binding so in-place service/controller changes (such as enabling/disabling HKSV or doorbell services) are persisted to Homebridge's `cachedAccessories` right away rather than waiting for shutdown. HKSV cameras also now log when they are waiting for Apple Home to enable recording and log `Recording active -> true/false` at info level (#63).

## 2.0.0-beta.2 (2026-12-04)
### Changes
- Added experimental opt-in HomeKit Secure Video (HKSV) recording support for cameras and doorbells (`enableHksv`, off by default, with optional `hksvCameraIds` filter, `hksvVideoProcessing` `copy`/`transcode`, `hksvStream` `hd`/`sd`, and `hksvMotionTimeoutSecs`). Uses on-demand fMP4 recording triggered by Vivint motion events and updates camera accessories in place without re-creating them (#63).
- The `showCameraConfig` setting's description now warns that its log output includes each camera's RTSP URL with the panel login and password.

## 2.0.0-beta.1 (2026-11-25)
### Changes
- Cameras that report motion only as Smart Deter messages or short camera status messages (never "person in view") can now trigger HomeKit motion: turn on the new `cameraMotionFromDeter` or `cameraMotionFromStatus` setting. Both are off by default, so existing setups behave as before; the log suggests the setting the first time such a message arrives (#206).
- Doorbells whose camera name doesn't contain "doorbell" (for example "Front Door") can be set up as doorbells with the new `doorbellCameraIds` setting (names or IDs), so they get ring notifications. The log lists every camera with its ID and whether it was set up as a doorbell, and logs each ring. Adding or removing a camera keeps the accessory, its room and automations (#12, #32).
- Camera live view passes the camera's video through unchanged again (the 1.10 behaviour) instead of re-encoding it with libx264, which was CPU-heavy and broke live view for many users since 1.11 (#171, #174). The new `videoProcessing` setting switches back to transcoding (`transcode`), which may be needed for viewing away from home. Audio (AAC-ELD) works in both modes. New `rtspTransport` setting (`tcp` default, or `udp`).
- Accounts with several Vivint systems: the log lists every system on startup, and the new `panelId` setting picks which one to use (default: the first, as before). Changing it replaces the accessories of the previous system (#133).

### Fixes
- A Vivint error while Homebridge starts (for example an HTTP 500 when loading the system) no longer leaves every accessory at "No Response" until the next restart. The plugin retries after 1, 2 and 5 minutes, then every 5 minutes, and logs one line per attempt; accessories show "No Response" while it waits. An expired refresh token, an unknown `panelId` or an unsupported account type is still reported once, without retrying (#204).
- Camera snapshots (Home app preview images): slow cameras get up to 20 seconds again instead of failing after 8 seconds (Homebridge gives up on a snapshot after 22 - 25 seconds); ffmpeg is then asked to stop (SIGTERM) before it is killed. Snapshots are taken from the camera's standard-definition stream, as in version 1.10, with HD for cameras without one; the new `snapshotStream` setting switches back to HD. Several Apple devices asking for a snapshot at the same time now share one ffmpeg run instead of starting one each, and a running snapshot is stopped when Homebridge shuts down (#205, #182).
- Cameras without audio can stream again: since 1.11 an audio stream was always requested, and ffmpeg refuses to start when the camera has no audio track.
- Camera streams are cleaned up reliably: HomeKit is told a stream started when video is flowing (or after 2.5 seconds, to stay within HomeKit's time limit), a stream that sends no video within 15 seconds is stopped, a stream that fails or dies frees its slot right away, at most two streams run per camera, and every ffmpeg process is stopped when Homebridge shuts down. This should stop the doorbell camera from becoming unavailable after a ring (#134).
- On accounts with several systems, real-time updates from another system no longer change this system's accessories when device IDs overlap (#133).
- Clearer diagnostics: an HTTP 403 from Vivint is reported as a Cloudflare block ("try again later or from another network") instead of a wrong password (#107); accounts that only have a `smarthomesystem` are reported as not supported yet instead of "No Vivint system found" (#82); Nest entries no longer show up as "Device not (yet) supported" (#176); network errors with an empty message (such as a failed connection to every address of a host) are logged as a readable one-line reason (#151, #173).
- Locks that report their state as a number (0 = unlocked; 1 or 255 = locked) no longer stay stuck as unknown / "Locking…" in HomeKit. Any other value is still shown as unknown, and the raw value is logged once so it can be added (#121).
- Combo smoke/CO detectors (equipment codes 4040/4050) now appear as Smoke and Carbon Monoxide sensors, and PIR3 motion sensors (4020) as motion sensors, instead of contact sensors (#144, #172). **These accessories are re-created once after updating: re-assign their room and any automations in the Home app.**
- Real-time updates (motion, doorbell, camera events) no longer stop for good after a network or PubNub outage. The plugin now reconnects with backoff after PubNub gives up retrying, and resubscribes if the stream has been silent for an hour. It logs one line when the connection is lost and one when it is restored (#172).

## 2.0.0-beta (2026-11-24)
### Fixes
- A failed command (lock, arm/disarm, garage door, thermostat) no longer crashes Homebridge, and the failure is now reported to HomeKit instead of showing success.
- One malformed real-time message no longer stops all further device updates.
- An expired or revoked refresh token is reported clearly once instead of retrying the login forever.
- The occupancy sensor (`motionDetectedOccupancySensorMins`) now turns on when motion is detected (it never triggered before).
- Thermostat set point and fan changes are batched properly, and rapid dimmer/fan slider changes no longer time out in HomeKit.
- Celsius thermostats now report the correct display unit on Homebridge 2.
- Camera streams now work with panel passwords that contain special characters, and use refreshed panel credentials.
- Camera snapshots time out cleanly instead of leaving ffmpeg running, and can no longer crash Homebridge when ffmpeg is missing.
- Security system target state is no longer set to an invalid value while the alarm is triggered; jammed/unknown locks keep their target state.
- A device that fails to set up no longer prevents all other accessories from loading.
- Timers and the PubNub connection are cleaned up when Homebridge shuts down.

### Security
- Refresh tokens, session cookies, panel credentials, MFA codes and passwords are no longer written to the Homebridge log. The exception is the opt-in `showCameraConfig` setting, which prints each camera's RTSP URL with the panel login on purpose (as in 1.x).
- The MFA CLI (`npm run mfa`) hides the password while typing and no longer prints raw API responses.

### Maintenance
- Replaced the deprecated `request` library with a built-in HTTPS client (same request format), and upgraded PubNub to v14. Production dependencies have no known vulnerabilities.
- Config UI migrated from Create React App to Vite and React 19; `@homebridge/plugin-ui-utils` 2.x.
- The published package now ships only runtime files (and includes `lib/accessories` with current npm versions).
- Beta releases: the publish workflow can release prerelease versions under the `beta` npm tag (opt-in for testers).
- New CI: lint, unit tests, config UI build, and end-to-end tests of the packed plugin in Homebridge 1.x and 2.x on Node 22 and 24.

## 1.10.1 (2025-03-03)
### Changes
- Add additional types to irrelevantDeviceTypes. by @meek2100 in #167
- Sanative Device Names to prevent incompatibility or HomeKit errors. by @meek2100 in #169

## 1.10.0 (2025-02-28)
### Changes
- Added garage tilt sensor; fixes #125 by @mbentley in #165
- Homebridge 2.0 support by @jgrimard in #164

## 1.9.0 (2024-06-27)
### Changes
- Add Lighting Groups to Accessories by @erceth in #146

## 1.8.1 (2023-05-18)
### Changes
- Add hue bridge & multi level switch devices to the ignore device type list (@LuisRodriguezLD)
- Add capability to manually enter device type / equipment code / ID to the ignore list using Settings UI.

## 1.8.0 (2023-05-17)
### Changes
- Added support for new wireless sensor devices (#83) (#96).
- Doorbells now create a linked "contact sensor" accessory to indicate the doorbell button press (#78).
    - The contact sensor briefly becomes "open" on the button press event.
- Added the ability to ignore individual devices based on their ID or equipment code (#110).
    - To use this feature, add the [] key to the config to show all configured Vivint device data in the log. Then, add the IDs or Equipment Codes of devices to hide to the ignore list.
- Added back the ability to generate ffmpeg configs for all cameras in the log using the showCameraConfig flag (#77)
### Bug fixes
- Fixed double notification from doorbell button press

## 1.7.0 (2022-06-29)
### Changes
- Add support for fan rotation speed (thanks to @mikedecaro)
- Add support for water sensor (#67)
- Add lowBatteryLevel override to config (#52)
    - Use lowBatteryLevel key in config to configure, if not defined plugin will use default Vivint flag
    
### Bug fixes
- Fixed empty name preventing devices from being added (#41) (#65)
- Fixed Garage Door handling (#35) (#30)
- Fixed for handling missing device info (#25) (#56) (#62)

## 1.6.1 (2022-05-03)
### Bug fixes
- Fixed handling Dimmer switches (thanks to @mikedecaro)
- Fixed event subscription

## 1.6.0 (2021-09-19)
### Changes
- Added support for Multi Factor Authentication (thanks to @jgrimard and @arjunmehta)
    - If upgrading from previous versions, please go to the settings page of the plugin to reconfigure the authentication.

## 1.5.4 (2021-03-21)
### Bug Fixes
- Fix for the camera snapshot / streaming issue

## 1.5.3 (2021-03-11)
### Changes
- Added the option to switch video feeds to stream from Vivint servers

## 1.5.1 (2021-03-10)
### Bug Fixes
- Fixed handling cameras with no audio feed
- Improved video loading speed
- Switched to the direct snapshot retrieval
- Remove cameras from the system completely after disableCameras flag was enabled

## 1.5.0 (2021-02-23)
### Changes
- Added native support for cameras and doorbells, no external plugin required

## 1.4.3 (2021-02-21)
### Bug Fixes
- Fixed bug with locks when updated to Homebridge 1.3.0

## 1.4.2 (2021-02-07)
### Bug Fixes
- Fixed bug with too many doorbell notifications
- Fixed bug with panel when updated to Homebridge 1.3.0

## 1.4.1 (2021-01-26)
### Bug Fixes
- Fixed error on old NodeJS versions

## 1.4.0 (2021-01-14)
### Bug Fixes
- Fixed Thermostat handling

## 1.3.0 (2020-10-14)
### Changes
- Added support for new contact and glass break sensors
#### Other Changes
- More accurate Serial number assignment (important for Home Assistant integrations)

## 1.2.2 (2020-10-13)
### Bug Fixes
- Fixed thermostat handling

## 1.2.1 (2020-10-13)
### Bug Fixes
- Fixed startup issues

## 1.2.0 (2020-10-12)
### Changes
- Added Doorbell button press detection 
- Added "Motion detected" event handlihg for cameras
    - Requires [homebridge-camera-ffmpeg](https://github.com/Sunoo/homebridge-camera-ffmpeg) HTTP automation set up. Make sure to specify HTTP port configured on [homebridge-camera-ffmpeg](https://github.com/Sunoo/homebridge-camera-ffmpeg) side in **cameraAutomationHttpPort** config parameter

## 1.1.0 (2020-10-09)
### Changes
- Added support for new sensors
- Added Smoke Sensor and Carbon Monoxide device handling
- Added Tamper monitoring for sensors
### Bug Fixes
- Fixed error handling
- Fixed error if panel device is ignored

## 1.0.1 (2020-09-10)
### Bug Fixes
- Fixed thermostat handling

## 1.0.0 (2020-09-10)
### Changes
- Added support for new devices:
    - CO detector
    - Smoke detector
    - Heat / Freeze sensors
- "Jammed" state support for locks
- Ability to change panel states between Stay and Away while armed

## 0.0.13 (2020-08-11)
### Bug Fixes
- Fixed Panel arm/disarm notification lag

## 0.0.11 (2020-08-02)
### Bug Fixes
- Fixed thermostat handling
### Other Changes
- More accurate security panel status mapping

## 0.0.10 (2020-07-31)
### Changes
- Use Vivint battery management for Low Battery states
- Added an option to display camera config in the log file to be used with [homebridge-camera-ffmpeg](https://github.com/Sunoo/homebridge-camera-ffmpeg) plugin

## 0.0.9 (2020-07-14)
### Changes
- Added support for new devices:
    - Glass Break
    - Fire Alert
    - Tilt sensor
    - Third party motion detectors
    - Third party contact sensors

### Bug Fixes
- Report battery level as 100 in case it is not reported

## 0.0.8 (2020-07-09)
### Bug Fixes
- Default contact sensor battery value to 100% when unknown

## 0.0.7 (2020-06-26)
### Changes
- Increase stability of event stream;
- Dynamically add and remove accessories;
- Remove excessive logging;
- Add object mapping using dictionary;
