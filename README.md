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

If needed, you can manually generate a refresh token by running `npm run mfa` in the command line.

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

New versions are released as betas first (for example `2.0.0-beta.3`, which adds OAuth/gRPC support for garage doors & arming, HomeKit Secure Video recording, improved camera streaming/snapshots, multi-system selection, and more — see [Discussion #194](https://github.com/balansse/homebridge-vivint/discussions/194) and the [`beta` branch README](https://github.com/balansse/homebridge-vivint/blob/beta/README.md)). Betas are never installed automatically and Homebridge will not prompt you to update to them.

To try the beta, open the plugin in the Homebridge UI, choose **Install Alternate Version** and pick the latest `beta` version, or run:

```sh
npm install -g @balansse/homebridge-vivint@beta
```

To go back, install the latest regular version the same way. Please report beta feedback using the [Beta Feedback issue form](https://github.com/balansse/homebridge-vivint/issues/new/choose).

## Supported Items

Currently, the following items are supported:

* Locks
* Contact sensors
* Thermostat
* Motion sensors
* Garage Door Opener
* Alarm Panel (arm home/away, disarm)
* Cameras & Doorbells
* Tilt sensors
* Fire alert sensors
* Glass break sensors
* Smoke detectors
* Carbon monoxide sensors
* Heat / Freeze sensors
* Z-Wave switches (binary and dimmer) that are paired with the Vivint panel. Be sure they are labeled "light" or "fan" if they control those respective devices.

As I do not have access to all varieties of hardware that is supported by Vivint, some incompatibilities might happen. If you notice any weird behavior or your Vivint device is not supported, please submit an issue with your `homebridge.log` file attached.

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

* **refreshToken** - Your Vivint refresh token. This will be generated after entering your Vivint username and password in the Homebridge Config UI X plugin.
* **apiLoginRefreshSecs** - How often should Vivint Homebridge renew the session token? The token that Vivint provides when authenticating will expire. Also, when this renewal occurs, the plugin requests another snapshot. The event stream can sometimes fail to report device state appropriately and events can come out of order with the snapshot, or updates can be missed entirely. The occasional snapshot retrieval will auto-correct any such errors. Avoid setting this any more frequent than 10 minutes.
* **motionDetectedOccupancySensorMins** - Homebridge-Vivint will create occupancy sensors for motion sensors that will stay active for X minutes after a motion event is detected. This value configures for how long that occupancy sensor will stay active if no further motion events are detected. Note: Vivint's reporting of motion events over the event stream can be a little inconsistent, at times. As a recommendation, don't plan on creating HomeKit automations that respond to Vivint motion events.
* **ignoreDeviceTypes** - The array containing the device types that should be ignored. Allowed types: `"thermostat_device"`, `"door_lock_device"`, `"garage_door_device"`, `"camera_device"`, `"wireless_sensor"`, `"phillips_hue_bridge_device"`, `"multilevel_switch_device"`. Could also be used to ignore individual devices by ID or Equipment Code.
* **logDeviceList** - If checked, shows data for all configured Vivint devices in the log.
* **disableCameras** - If checked, camera video feeds will not appear in Homebridge.
* **useExternalVideoStreams** - Stream camera feeds from Vivint servers instead of streaming directly from the Panel.
* **showCameraConfig** - Log [homebridge-camera-ffmpeg](https://github.com/homebridge-plugins/homebridge-camera-ffmpeg) configuration for all detected cameras. Note: this output contains RTSP URLs with your panel login and password, so treat it as sensitive and turn the option off again afterwards.

## Support & Sponsorship

If you find this plugin useful and would like to support ongoing development and maintenance, consider sponsoring or leaving a tip:

* [GitHub Sponsors](https://github.com/sponsors/balansse)
* [Ko-fi](https://ko-fi.com/balansse)
* [PayPal](https://paypal.me/balansse)

## Credits

* [@timcharper](https://github.com/timcharper/homebridge-vivint) - The original creator of the `homebridge-vivint` plugin.
* [@dgreif](https://github.com/dgreif/ring) - The base for the `homebridge-vivint` custom UI for entering login and MFA codes.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
