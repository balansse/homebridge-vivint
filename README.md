<div align="center">

<a href="https://github.com/balansse/homebridge-vivint">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/balansse/homebridge-vivint/master/homebridge-vivint-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/balansse/homebridge-vivint/master/homebridge-vivint.svg" />
    <img alt="homebridge-vivint: Native HomeKit support for Vivint" src="https://raw.githubusercontent.com/balansse/homebridge-vivint/master/homebridge-vivint.svg" width="420" />
  </picture>
</a>

# Homebridge Vivint

[![verified-by-homebridge](https://img.shields.io/badge/homebridge-verified-blueviolet?color=%23491F59&style=flat&logo=homebridge&logoColor=white)](https://github.com/homebridge/homebridge/wiki/Verified-Plugins)
[![npm](https://img.shields.io/npm/v/@balansse/homebridge-vivint?label=npm&color=cb3837&logo=npm)](https://www.npmjs.com/package/@balansse/homebridge-vivint)
[![npm beta](https://img.shields.io/npm/v/@balansse/homebridge-vivint/beta?label=beta&color=orange)](https://www.npmjs.com/package/@balansse/homebridge-vivint?activeTab=versions)
[![downloads](https://img.shields.io/npm/d18m/@balansse/homebridge-vivint?label=downloads)](https://www.npmjs.com/package/@balansse/homebridge-vivint)
<br />
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/balansse)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/balansse)
[![PayPal](https://img.shields.io/badge/PayPal-Donate-00457C?logo=paypal&logoColor=white)](https://paypal.me/balansse)

### HomeKit support for Vivint Smart Home systems using [Homebridge](https://homebridge.io)

</div>

## Overview

This is a fork of [homebridge-vivint](https://github.com/timcharper/homebridge-vivint) plugin for [Homebridge](https://github.com/homebridge/homebridge).
It allows you to use your Vivint Smart Home products in Apple HomeKit. The main changes in this fork include:

* Support for Multi-Factor Authentication
* More devices are supported
* Increased stability of notifications
* Support for camera streaming
* Ignore list for specific device types (useful in case of external integrations like Nest or MyQ that may be managed directly by another plugin)
* Dynamic accessory cache management - any accessories that are no longer managed by the plugin or are disconnected from the Vivint system are removed from the cache automatically
* Homebridge Config UI X Web UI settings support

Homebridge-Vivint was initially written by a former Vivint employee, Tim Harper. This project is not officially endorsed, sponsored, or affiliated with Vivint Smart Home in any way.

## Usage

This plugin supports installation and changing settings (for `config.json`) via the popular [Homebridge Config UI X](https://github.com/homebridge/homebridge-config-ui-x) plugin (recommended for easiest usage).

After entering your username and password (and possibly an MFA code) in the Plugin Settings, a Vivint Refresh Token will be automatically populated. Depending on your Vivint user settings, your MFA code may come from your authenticator app or it will be sent to you via SMS or email. When done, click **Save** then restart Homebridge to connect.

Ensure you are running **Node.js v22 or higher** (and Homebridge `>=1.0.0` or `2.0.0-beta`). You can check by running `node -v`.

Either install and configure using Homebridge UI, or manually install the plugin by running:

```sh
npm install -g @balansse/homebridge-vivint
```

Then, add the following configuration to the `platforms` array in your Homebridge `config.json`.

If needed, you can manually generate a refresh token by running `npm run mfa` (or `npm run mfa -- --oauth` for OAuth) in the command line.

```json
{
  "platform": "Vivint",
  "refreshToken": "your-vivint-refresh-token"
}
```

That's it! The plugin will automatically load all supported Vivint devices into Homebridge.

### HOOBS Users

Unfortunately HOOBS doesn't support the Custom UI components created for Homebridge.

As a workaround, you can open a terminal in HOOBS and run the following commands, where `vivintbridge` is the name of the bridge in lowercase with no spaces:

```sh
cd /var/lib/hoobs/vivintbridge/node_modules/@balansse/homebridge-vivint
npm run mfa
```

### Trying Beta Versions

New versions are sometimes released as betas first (for example `2.0.0-beta.3`). Betas are never installed automatically and Homebridge will not prompt you to update to them.
To try one, open the plugin in the Homebridge UI, choose **Install Alternate Version** and pick the beta, or run `npm install -g @balansse/homebridge-vivint@beta`.
To go back, install the latest regular version the same way. Follow beta updates in [Discussion #194](https://github.com/balansse/homebridge-vivint/discussions/194) and report problems using the [Beta Feedback issue form](https://github.com/balansse/homebridge-vivint/issues/new/choose).

## Supported Items

Currently, the following items are supported:

* Locks
* Contact sensors
* Thermostat
* Google Nest thermostats linked to Vivint (beta, requires `authMethod: "oauth"`)
* Motion sensors
* Garage Door Opener
* Alarm Panel (arm home/away, disarm)
* Cameras & Doorbells
  * Doorbell Camera Pro Gen 3 (DBC450): preview images only. Vivint provides no stream address for this model, so live view and HomeKit Secure Video recording don't work.
* Tilt sensors
* Fire alert sensors
* Glass break sensors
* Smoke detectors
* Carbon monoxide sensors
* Heat / Freeze sensors (shown as contact sensors, as HomeKit has no matching type)
* Z-Wave switches (binary and dimmer) that are paired with the Vivint panel. Be sure they are labeled "light" or "fan" if they control those respective devices.

When a newer plugin version maps a device to a different HomeKit type (for example, combo smoke/CO detectors that used to show up as contact sensors), that accessory is removed and re-added once. Its room and any automations that use it need to be set up again in the Home app.

As I do not have access to all varieties of hardware that is supported by Vivint, some incompatibilities might happen. If you notice any weird behavior or your Vivint device is not supported, please submit an issue with your homebridge.log file attached.

## Configuration

Configuration of the plugin is simple. The Vivint plugin is a dynamic platform which caches the accessories registered.

Configuration sample:

```json
{
  "platform": "Vivint",
  "refreshToken": "your-vivint-refresh-token",
  "ignoreDeviceTypes": ["thermostat_device", "garage_door_device"]
}
```

A general recommendation: consider creating and using a new Vivint account named "Apple Home". This way, your Vivint logs will show "the front door was unlocked by Apple Home", etc.

Configuration options overview:

* **authMethod** - `legacy` (default) or `oauth`. Choose `oauth` to control garage doors (Vivint retired the legacy REST garage door endpoint in November 2026, returning HTTP 500; garage open/close now uses Vivint's gRPC garage service which requires an OAuth access token), to arm/disarm the primary security panel via Vivint's gRPC security service (`securityprotobuf.v1.Security`, with automatic fallback to REST on `UNIMPLEMENTED`), to use Vivint Beam gRPC camera switches (privacy mode, deter mode, chime extender, camera reboot), to show Google Nest thermostats linked to Vivint, and to sign in with authenticator-app (TOTP) 2FA. When switching methods, click **Generate New Refresh Token** in the plugin settings (or run `npm run mfa -- --oauth`) so the stored token matches. Vivint OAuth refresh tokens are single-use and rotate on refresh; the plugin automatically persists the newest token in `vivint-oauth-token.json` inside Homebridge's storage directory (do not share one OAuth refresh token across multiple Homebridge instances).
* **refreshToken** - Your Vivint refresh token. This will be generated after entering your Vivint username and password in the Homebridge Config UI X plugin.
* **panelId** - Only needed if your Vivint account has more than one system. This is Vivint's internal numeric Panel ID (`panid`, not the service number, communication ID, or name). Leave it empty on first start and check the Homebridge log for `Found Vivint system [PanelId]:... [Name]:...`, then enter that number here to pin your system (Vivint can return multiple systems in varying order across logins; if left blank, the plugin now sticks with whichever system is already cached in Homebridge). Changing `panelId` removes the other system's accessories from HomeKit and adds the selected system's. One plugin instance controls one system.
* **apiLoginRefreshSecs** - How often should Vivint Homebridge renew the session token? The token that Vivint provides when authenticating will expire. Also, when this renewal occurs, the plugin requests another snapshot. The event stream can sometimes fail to report device state appropriately and events can come out of order with the snapshot, or updates can be missed entirely. The occasional snapshot retrieval will auto-correct any such errors. Avoid setting this any more frequent than 10 minutes.
* **motionDetectedOccupancySensorMins** - Homebridge-Vivint will create occupancy sensors for motion sensors that will stay active for X minutes after a motion event is detected. This value configures for how long that occupancy sensor will stay active if no further motion events are detected. Note: Vivint's reporting of motion events over the event stream can be a little inconsistent, at times. As a recommendation, don't plan on creating HomeKit automations that respond to Vivint motion events.
* **ignoreDeviceTypes** - The array containing the device types that should be ignored. Allowed types: "thermostat_device", "door_lock_device", "garage_door_device", "camera_device", "wireless_sensor", "security_sensor_device", "phillips_hue_bridge_device", "multilevel_switch_device". Could also be used to ignore individual devices by ID or Equipment Code. `"thermostat_device"` also hides Google Nest thermostats; use `"nest_thermostat_device"` to hide only those, for example when another plugin already adds them.
* **logDeviceList** - If checked, shows data for all configured Vivint devices in the log.
* **outletDeviceIds** / **switchDeviceIds** - Names or IDs of Vivint switches and dimmers to show in HomeKit as an on/off Outlet or Switch, for example an outlet module that Vivint reports as a dimmer and that would otherwise appear as a dimmable light. A device in both lists is shown as an outlet. Changing these settings keeps the accessory and its room, but scenes and automations that use it may need to be set up again.
* **thermostatFanOnMode** - What turning on a thermostat's fan in HomeKit does, as a Vivint fan mode: `99` = 15 minutes, `100` = 30 minutes (default), `102` = 45 minutes, `101` = 1 hour, `103` = 2 hours, `104` = 4 hours, `105` = 8 hours, `107` = 12 hours, `106` = 16 hours, `1` = until turned off. Your thermostat may not support every time.
* **showPanelRebootSwitch** - *(Off by default)* Adds a momentary "Reboot" switch service to the Vivint Panel accessory that sends `POST /api/systems/{panelId}/reboot-panel` and switches itself back off after 1 second. Requires a Vivint account with admin permissions. Toggling this updates the Panel accessory in place (no re-pairing; room and automations stay).
* **showPanelTriggerAlarmSwitch** - *(Off by default — use with caution)* Adds a momentary "Trigger Alarm" switch service to the Vivint Panel accessory (`POST /api/{panelId}/{partitionId}/alarm`, resets off after 1 second). **Warning: turning this switch on immediately triggers an emergency alarm on your Vivint panel (including siren and central monitoring dispatch if monitored).** Scenes, automations and voice commands such as "turn everything on" can switch it on too. Leave off unless you intentionally want panic alarm triggering in HomeKit. Updates in place (no re-pairing).
* **showPanelUpdateSwitch** - *(Off by default)* Adds a "Firmware Update" switch service to the Vivint Panel accessory (requires an admin Vivint account). Shows ON while a panel software update is downloading/installing (`SoftwareUpdateState`), and turning it on checks `GET /api/systems/{panelId}/system-update` and starts `POST /api/systems/{panelId}/system-update` if an update is available. Updates in place (no re-pairing).
* **showSensorBypassSwitches** - *(Off by default)* Adds a "Bypass" switch service to each wireless sensor accessory (contact, motion, smoke, CO, and leak sensors) to manually bypass or unbypass zones from HomeKit and reflect current bypass state from Vivint. Toggling this updates existing sensor accessories in place (no re-pairing; rooms and automations stay).
* **showSensorChimeSwitches** - *(Off by default)* Adds a "Chime" switch service in place to each wireless sensor accessory that reports chime state (`ChimeEnabled`), using Vivint's `sensor-api/v2` endpoint to mute (`{"chime_enabled": false}`) or re-enable the sensor's chime while preserving its configured chime sound on the panel (falls back to Traditional Doorbell if no sound was saved). Toggling this updates existing sensor accessories in place (no re-pairing).
* **classifySensorsByType** - *(Off by default)* Classifies wireless sensors (and Z-Wave Long Range `security_sensor_device` sensors) using Vivint's `EquipmentType` (`eqt`) and `SensorType` (`set`) fields instead of fixed `EquipmentCode` lists, matching Home Assistant's Vivint integration: water/flood sensors (`eqt=8`) become HomeKit Leak Sensors, fire/CO sensors (`set=9,16,14`) map to Smoke/CO sensors, motion sensors (`eqt=2`) map to Motion sensors, and contact/freeze/heat/emergency sensors map to Contact sensors (falling back to `EquipmentCode` when `eqt`/`set` are absent). **Enabling this removes and re-adds any existing sensor whose HomeKit type changes (for example, water sensors switching from Contact Sensor to Leak Sensor); re-assign their room and automations in the Home app.**
* **disableCameras** - If checked, camera video feeds would not appear in Homebridge.
* **cameraStreamSource** - Where camera live view, snapshots, and HKSV read RTSP streams from: `panel` (default, local through the Vivint panel), `direct` (directly from each camera's LAN IP when `CameraDirectAvailable` is true, skipping Ping CS6022 cameras and falling back to `panel` if unavailable), `external` (Vivint cloud over TLS `rtsps://` via `CameraExternalTLSURL`, falling back to `CameraExternalURL` if absent), or `auto` (for each camera, the first of direct, panel and external that answers; checked again every 10 minutes when the camera is used, and right away on the next use after a source fails).
* **liveStream** - Which camera stream live view uses: `hd` (default), `sd`, or `auto` (standard definition on Apple Watch and on slow connections such as cellular, HD otherwise). Cameras without an SD stream always use HD.
* **disableCameraAudio** - *(Off by default)* Leaves the sound out of live view and recordings.
* **cameraPrewarm** - *(Experimental, off by default)* Connects to a camera when it reports motion, when the doorbell rings, or when the Home app asks for its preview, and closes the connection 45 seconds after the last activity. Live view, previews and recordings share that connection and start from the last few seconds of video kept in memory, so live view starts faster and several viewers need only one stream from the panel. A recording can include video from before it started only if the camera was already connected. At most 3 cameras that nobody is using are kept open at once.
* **prebufferCameraIds** - *(Experimental)* Names or IDs of cameras whose stream stays open all the time, so that HKSV recordings include the seconds before the motion. This works without `cameraPrewarm`. Each camera uses bandwidth, a few MB of memory and one of the panel's streams 24/7 (two if live view and recordings use different streams), so start with one camera. Not recommended for battery-powered cameras.
* **unbridgeCameras** - *(Off by default)* Publishes every camera as its own HomeKit accessory instead of part of the bridge. **Turning this on or off removes the cameras from the Home app: add each one again (Add Accessory → More options, with the bridge's setup code). Their rooms, automations and recording settings are lost.**
* **useExternalVideoStreams** - Legacy boolean shortcut for `cameraStreamSource: "external"` (now uses Vivint's cloud TLS `rtsps://` URL when available). Ignored when `cameraStreamSource` is explicitly set.
* **showCameraPrivacySwitches** / **showCameraDeterSwitches** / **showCameraChimeExtenderSwitches** / **showCameraRebootSwitches** - *(All off by default)* Add opt-in switches in place to cameras advertising the corresponding Vivint capability/feature via Vivint's Beam gRPC service (`beam.Beam` on `grpc.vivintsky.com:50051`, requires `authMethod: "oauth"`; Privacy Mode and Deter Mode also require an admin Vivint account; Camera Reboot is momentary and resets off after 1 second). Toggling any of these updates existing camera accessories in place without re-creating them.
* **doorbellCameraIds** - Vivint doorbell cameras (advertising `CapabilityCategoryType.Doorbell` or model `vivint_dbc*`/`vivotek_db*`) and cameras whose name contains "doorbell" are set up as doorbells automatically (ring notifications and a "Button" sensor). If another doorbell camera is still detected as a regular camera, add its name or ID here; the log lists every camera with its ID on startup. Adding or removing a camera here keeps the accessory (no re-pairing); its room and automations stay.
* **cameraMotionFromDeter** / **cameraMotionFromStatus** - Camera motion normally comes from Vivint's "person in view" / "visitor detected" events. Newer Vivint cameras (field-confirmed on Vivint DBC350 Doorbell, IDC350 Indoor, and ODC400 Outdoor cameras) often never send those and instead send a Smart Deter message (`deter_on_duty`, even with value `false` when Smart Deter is off) or a short camera status message (`act`/`s`) on motion, which Home Assistant's Vivint integration also counts as motion. Turn on the matching setting if a camera never shows motion in HomeKit (which is also required to trigger HKSV recordings on those cameras); the log suggests the setting the first time such a message arrives. Both are off by default: a Smart Deter message might also be sent when Smart Deter switches on or off by schedule (unconfirmed), and status messages are also sent when a detection ends, so either can cause extra motion notifications.
* **rtspTransport** - `tcp` (default) or `udp`: transport used by FFmpeg for camera snapshots, HKSV recordings, and live-view audio. Live-view H.264 video streams directly over RTSP/RTSPS TCP → HomeKit SRTP in Node.js (zero-FFmpeg video) with decoupled audio. Change `rtspTransport` only if FFmpeg snapshots/audio don't start.
* **snapshotStream** - Which camera stream the Home app's preview images (snapshots) are taken from: `sd` (default) uses the standard-definition stream, like version 1.10, and falls back to HD for cameras without one; `hd` always uses the HD stream (versions 1.11 - 2.0.0-beta.1). Snapshots negotiate video-only RTSP (`-allowed_media_types video`), scale down to HomeKit's requested preview width, and time out after 20 seconds (just before Homebridge's 22 - 25 second limit).
* **snapshotCacheSecs** - How long periodic Home app preview snapshots are cached before fetching a fresh frame (`0` to `60` seconds; default `5`, `0` disables caching). Keeps multiple Apple devices from opening back-to-back snapshot RTSP sessions on the Vivint panel right before live view; event snapshots (doorbell rings / HKSV triggers) always bypass the cache.
* **enableHksv** - *(Experimental, off by default)* Enables HomeKit Secure Video recording on cameras and doorbells (requires Homebridge 1.4+, an Apple Home Hub, and an iCloud+ plan covering your camera count: 50 GB = 1 camera, 200 GB = 5 cameras, 2 TB+ = unlimited). Turning this on in Homebridge only advertises HKSV support — after restarting Homebridge, you must open **Apple Home → Camera → Settings → Recording Options** and set **When Home** / **When Away** to **Stream & Allow Recording** on each camera. If **Recording Options** does not appear immediately on already-paired cameras, force-quit and reopen the Apple Home app (or restart your active Home Hub). Recording starts on demand when Vivint reports camera motion, so idle cameras do not hold RTSP connections open on the Vivint panel (to also record the seconds before the motion, see `prebufferCameraIds`) — if a camera reports motion only via `deter_on_duty` (such as ODC400 outdoor cameras), enable `cameraMotionFromDeter` as well. Toggling `enableHksv` updates existing camera accessories in place (no re-pairing; rooms and automations stay). Two-way audio is not supported because Vivint does not expose its talkback protocol.
* **hksvCameraIds** - Optional list of camera names or IDs (same format as `doorbellCameraIds`) to enable HomeKit Secure Video on selected cameras only when `enableHksv` is on. Recommended to start with 1 camera while testing (or to stay within your iCloud+ camera limit). Leave empty to enable HKSV on all cameras.
* **hksvVideoProcessing** - How HKSV recordings are encoded when `enableHksv` is on: `copy` (default) passes the camera's H.264 video through unchanged (light on CPU); `transcode` re-encodes to match HomeKit's negotiated resolution, bitrate, and 4-second keyframe interval (heavier on CPU; try this if recordings fail or time out on your camera model). Audio is included only when "Record Audio" is enabled in the Home app and the camera reports an audio stream.
* **hksvVideoEncoder** - Encoder for `hksvVideoProcessing: "transcode"`: `libx264` (default, software), or a hardware encoder that uses less CPU: `h264_videotoolbox` (Mac), `h264_vaapi` (Intel/AMD on Linux, uses `/dev/dri/renderD128`), `h264_qsv` (Intel), `h264_nvenc` (NVIDIA) or `h264_v4l2m2m` (Raspberry Pi 4 and similar). It needs matching hardware and FFmpeg support; it is tested before the first recording, and libx264 is used if it doesn't work (see the log).
* **hksvStream** - Which camera stream HKSV records from: `hd` (default) or `sd` (falls back to HD for cameras without an SD stream).
* **hksvMotionTimeoutSecs** - How long camera motion stays active per Vivint motion event when `enableHksv` is on (5 to 120 seconds, default `15`). Repeated motion events extend the window up to a 3-minute safety cap.
* **showCameraConfig** - Log [homebridge-camera-ffmpeg](https://github.com/homebridge-plugins/homebridge-camera-ffmpeg) configuration and the full external RTSP URLs (HD and SD) for all detected cameras. The output includes each camera's RTSP URLs with the panel login and password (that is what another camera plugin or direct stream analysis needs), so treat that log output like a password and turn the option off again afterwards. This is the only setting that writes credentials to the log.

## Support & Sponsorship

If you find this plugin useful and would like to support ongoing development and maintenance, consider sponsoring or leaving a tip:

* [GitHub Sponsors](https://github.com/sponsors/balansse)
* [Ko-fi](https://ko-fi.com/balansse)
* [PayPal](https://paypal.me/balansse)

## Credits

* [@timcharper](https://github.com/timcharper/homebridge-vivint) - The original creator of the `homebridge-vivint` plugin.
* [@dgreif](https://github.com/dgreif/ring) - The base for the `homebridge-vivint` custom UI for entering login and MFA codes.
* [@natekspencer](https://github.com/natekspencer/vivintpy) ([`vivintpy`](https://github.com/natekspencer/vivintpy) & [`hacs-vivint`](https://github.com/natekspencer/hacs-vivint)) - Reference implementations (MIT) for Vivint's OAuth PKCE authentication flow, gRPC garage/security/beam services, external TLS & direct camera streams, panel reboot/alarm/update/history, sensor bypass & chime control, camera model metadata, and wireless sensor classification.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
