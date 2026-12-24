const VivintDict = require("./vivint_dictionary.json")
const SanitizeName = require('./sanitize_name.js')
const { describeError } = require('./http.js')

const ContactSensor = require("./accessories/contact_sensor.js")
const SmokeSensor = require("./accessories/smoke_sensor.js")
const CarbonMonoxideSensor = require("./accessories/carbon_monoxide_sensor.js")
const LeakSensor = require("./accessories/leak_sensor.js")
const MotionSensor = require("./accessories/motion_sensor.js")
const Lock = require("./accessories/lock.js")
const ClimateThermostat = require("./accessories/climate_thermostat.js")
const Thermostat = require("./accessories/thermostat.js")
const GarageDoor = require("./accessories/garage_door.js")
const Panel = require("./accessories/panel.js")
const Camera = require("./accessories/camera.js")
const LightSwitch = require("./accessories/light_switch.js")
const DimmerSwitch = require("./accessories/dimmer_switch.js")
const LightGroup = require("./accessories/light_group.js")

// Friendly camera manufacturer/model labels ported from natekspencer/vivintpy (MIT) + live ODC400 logs
const CAMERA_INFO_MAP = {
  alpha_cs6022_camera_device: ['Vivint', 'Indoor Camera (CS6022)'],
  camera_device: ['Vivint', 'Generic Camera Device'],
  hd100_camera_device: ['LG', 'HD 100 Camera'],
  lgit_hd110_camera_device: ['LG', 'HD 110 Camera'],
  panel_camera_device: ['Vivint', 'Panel Camera'],
  touch_link_camera_device: ['Vivint', 'Panel Camera'],
  vivint_dbc300_camera_device: ['Vivint', 'Doorbell Camera Pro Gen 1 (DBC300)'],
  vivint_dbc301_camera_device: ['Vivint', 'Doorbell Camera Pro Gen 1 (DBC301)'],
  vivint_dbc350_camera_device: ['Vivint', 'Doorbell Camera Pro Gen 2 (DBC350)'],
  vivint_dbc450_camera_device: ['Vivint', 'Doorbell Camera Pro Gen 3 (DBC450)'],
  vivint_idc350_camera_device: ['Vivint', 'Indoor Camera Pro (IDC350)'],
  vivint_odc300_camera_device: ['Vivint', 'Outdoor Camera Pro Gen 1 (ODC300)'],
  vivint_odc350_camera_device: ['Vivint', 'Outdoor Camera Pro Gen 2 (ODC350)'],
  vivint_odc400_camera_device: ['Vivint', 'Outdoor Camera Pro Gen 2 (ODC400)'],
  vivotek_520ir_camera_device: ['Vivotek', 'Fixed Camera (V520IR)'],
  vivotek_620pt_camera_device: ['Vivotek', 'Pan and Tilt Camera (V620PT)'],
  vivotek_720_camera_device: ['Vivotek', 'Outdoor Camera (V720)'],
  vivotek_720w_camera_device: ['Vivotek', 'Wireless Outdoor Camera (V720W)'],
  vivotek_721w_camera_device: ['Vivotek', 'Wireless Outdoor Camera (V721W)'],
  vivotek_cc8130_camera_device: ['Vivotek', 'Dome Camera (CC8130)'],
  vivotek_db8331w_camera_device: ['Vivotek', 'Doorbell Camera (DB8331W)'],
  vivotek_db8332_camera_device: ['Vivotek', 'Doorbell Camera v2 (DB8332)'],
  vivotek_db8332s1_camera_device: ['Vivotek', 'Doorbell Camera 2S1 (DB8332S1)'],
  vivotek_db8332sw_camera_device: ['Vivotek', 'Doorbell Camera v2s (DB8332SW)'],
  vivotek_fd8134v_camera_device: ['Vivotek', 'Dome Camera (FD8134V)'],
  vivotek_fd8151v_camera_device: ['Vivotek', 'Dome Camera (FD8151V)'],
  vivotek_hd400w_camera_device: ['Vivotek', 'Outdoor Camera v2 (HD400W)'],
  vivotek_hdp450_camera_device: ['Vivotek', 'Outdoor Camera (HDP450)'],
}

// History icons matching Vivint armed/disarmed states (ported from vivintpy/system.py)
const HISTORY_ICONS = {
  [VivintDict.SecurityState.DISARMED]: 'disarmed',
  [VivintDict.SecurityState.ARMED_STAY]: 'armed_stay',
  [VivintDict.SecurityState.ARMED_AWAY]: 'armed_away',
}
const SECURITY_STATE_LABELS = {
  [VivintDict.SecurityState.DISARMED]: 'disarmed',
  [VivintDict.SecurityState.ARMED_STAY]: 'armed stay',
  [VivintDict.SecurityState.ARMED_AWAY]: 'armed away',
  [VivintDict.SecurityState.ARMING_STAY_IN_EXIT_DELAY]: 'arming stay',
  [VivintDict.SecurityState.ARMING_AWAY_IN_EXIT_DELAY]: 'arming away',
}
const DEFAULT_HISTORY_RETRY_DELAYS_MS = [500, 1000, 2000, 4000]
const HISTORY_TIME_TOLERANCE_MS = 5000

function parseVivintTimestamp(value) {
  if (typeof value !== 'string' || !value.trim()) return null
  const trimmed = value.trim()
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2})?$/i.exec(trimmed)
  if (!match) return null
  const iso = match[2] ? `${match[1]}${match[2]}` : `${match[1]}Z`
  const ms = Date.parse(iso)
  return Number.isNaN(ms) ? null : ms
}

function findMatchingHistoryEvent(event, history) {
  const icon = HISTORY_ICONS[event.Status]
  const eventMs = parseVivintTimestamp(event.Timestamp)
  if (!icon || eventMs === null || !Array.isArray(history)) return null
  return history.find((item) => {
    if (!item || item.Icon !== icon) return false
    const itemMs = parseVivintTimestamp(item.Timestamp)
    return itemMs !== null && Math.abs(itemMs - eventMs) <= HISTORY_TIME_TOLERANCE_MS
  }) || null
}

function DeviceSetModule(config, log, homebridge, vivintApi) {
  let PlatformAccessory = homebridge.platformAccessory
  let Service = homebridge.hap.Service
  let Characteristic = homebridge.hap.Characteristic
  let uuid = homebridge.hap.uuid
  let Categories = homebridge.hap.Categories

  let config_IgnoredDevices = config.ignoreDeviceTypes || []
  let config_LogDeviceList = config.logDeviceList || false

  class DeviceSet {
    constructor() {
      this.lastSnapshotTime = 0
      this.devices = []
      this.devicesById = {}
      this.panel_DeviceId = 0
      this.historyRetryDelaysMs = DEFAULT_HISTORY_RETRY_DELAYS_MS
      this._changedByLookupToken = 0
      this._changedByTimer = null
    }

    bindAccessory(accessory, data) {

      let deviceClass = Devices.find((dc) => {
        return dc.name == accessory.context.deviceClassName
      })
      if (!deviceClass)
        throw "Unknown device class name " + accessory.context.deviceClassName

      let device = new deviceClass(accessory, data, config, log, homebridge, vivintApi)
      this.devices.push(device)
      this.devicesById[device.id] = device

      if (accessory.context.deviceClassName === "Panel") this.panel_DeviceId = device.id
      return device
    }

    unbindAccessory(accessory) {
      const device = this.devicesById[accessory.context.id]
      if (!device) return
      device.destroy()
      this.devices = this.devices.filter((d) => d !== device)
      delete this.devicesById[device.id]
    }

    handleSnapshot(deviceData, timestamp) {
      this.lastSnapshotTime = timestamp
      log.debug(`Handling incoming device snapshot for timestamp ${timestamp}`)

      //Move Security Status value to the Panel device
      let panelData = deviceData.Devices.find((dvc) => dvc.Id == this.panel_DeviceId)
      if (panelData) {
        panelData.Status = deviceData.Status
      }

      for (let _deviceId in this.devicesById) {
        let deviceId = parseInt(_deviceId)
        let data = deviceData.Devices.find((dvc) => dvc.Id == deviceId)

        if (data) this.devicesById[_deviceId].handleSnapshot(data)
      }
    }

    handleMessage(message) {
      //PubNub delivers messages for every system on the account, and device ids are only unique per panel.
      //Messages without a panel id (e.g. some inbox alerts) are still processed, as before.
      if (message.PanelId !== undefined && message.PanelId !== null && `${message.PanelId}` !== `${vivintApi.panelId}`) {
        log.debug(`Ignoring PubNub message for another Vivint system [PanelId]:${message.PanelId}`)
        return
      }

      if (message.Data) {

        //Messages from Nest and MyQ devices does not have PlatformContext info
        if (message.Data.PlatformContext && message.Data.PlatformContext.Timestamp < this.lastSnapshotTime) {
          log.warn("Ignoring stale update", message.Data.PlatformContext.Timestamp, "<", this.lastSnapshotTime)
          return;
        }

        //Panel
        if (message.Id === vivintApi.panelId && message.Data.Status != undefined) {
          //Move Security Status value to the Panel device
          message.Data.Devices = [{
            Id: this.panel_DeviceId,
            Status: message.Data.Status
          }]
        }
        //Jammed lock notification
        else if (message.Type === VivintDict.ObjectType.InboxMessage && typeof message.Data.Subject === 'string' && message.Data.Subject.indexOf('failed to lock') !== -1){
          const match = /^Alert:\s*(.+?) failed to lock/.exec(message.Data.Subject)
          const lockName = match && SanitizeName.sanitizeDeviceName(match[1], '')
          var lockDevice = lockName && this.devices.find(device => {
            return device.data.Type === VivintDict.PanelDeviceType.DoorLock && device.name === lockName
          })
          if (lockDevice) {
            message.Data.Devices = [{
              Id: lockDevice.data.Id,
              Status: Characteristic.LockCurrentState.JAMMED
            }]
          }
        }

        if (message.Data.Devices) {
          message.Data.Devices.forEach((patch) => {
            if (this.devicesById[patch.Id]) {
              this.devicesById[patch.Id].handlePatch(patch)
            }
          })
        }

        // System arm/disarm attribution (`seca` / `secd`, mapped to `seca` / `Second` by VivintDict),
        // ported from natekspencer/vivintpy/system.py.
        if (message.Type === 'account_system' && message.Operation === 'u') {
          this.handleSecurityChangedBy(message.Data)
        }
      }
    }

    handleSecurityChangedBy(data) {
      if (!data || typeof data !== 'object') return
      const panel = this.devicesById[this.panel_DeviceId]
      if (!panel || typeof panel.updateChangedBy !== 'function') return

      // `seca` maps to `SecurityStateHistory_Armed` and `secd` maps to `Second` in VivintDict; accept both raw and mapped keys
      const events = [data.SecurityStateHistory_Armed, data.seca, data.Second, data.secd]
        .filter((ev) => ev && typeof ev === 'object')
      if (events.length === 0) return

      for (const event of events) {
        const changedBy = event.Name || null
        const stateLabel = SECURITY_STATE_LABELS[event.Status] || `state ${event.Status}`
        panel.updateChangedBy(changedBy)
        if (changedBy) {
          log.info(`Vivint panel [${panel.name}] ${stateLabel} by ${changedBy}`)
        }
        this.cancelChangedByLookup()
        if (
          HISTORY_ICONS[event.Status] &&
          event.Timestamp &&
          typeof vivintApi.getHistory === 'function'
        ) {
          this._startChangedByHistoryLookup(event, panel)
        }
      }
    }

    cancelChangedByLookup() {
      this._changedByLookupToken++
      if (this._changedByTimer) {
        clearTimeout(this._changedByTimer)
        this._changedByTimer = null
      }
    }

    _startChangedByHistoryLookup(event, panel) {
      const token = ++this._changedByLookupToken
      const isDevice = event.Name === 'panel' && !event.UserId
      const delays = Array.isArray(this.historyRetryDelaysMs) ? this.historyRetryDelaysMs : DEFAULT_HISTORY_RETRY_DELAYS_MS

      const attempt = (idx) => {
        if (idx >= delays.length || token !== this._changedByLookupToken) return
        this._changedByTimer = setTimeout(async () => {
          this._changedByTimer = null
          if (token !== this._changedByLookupToken) return
          let history
          try {
            history = await vivintApi.getHistory(10)
          } catch (err) {
            log.debug(`Unable to get Vivint panel history: ${describeError(err)}`)
            return
          }
          if (token !== this._changedByLookupToken) return
          const match = findMatchingHistoryEvent(event, history)
          if (match) {
            const deviceName = match.PanelContext && match.PanelContext.DeviceName
            const resolvedBy = (isDevice && deviceName) ? deviceName : (event.Name || null)
            const msg = match.Message || null
            panel.updateChangedBy(resolvedBy, msg)
            if (msg) {
              log.info(`Vivint panel [${panel.name}]: ${msg}`)
            } else if (isDevice && deviceName) {
              log.info(`Vivint panel [${panel.name}] changed by ${deviceName}`)
            }
            return
          }
          attempt(idx + 1)
        }, delays[idx])
      }

      attempt(0)
    }

    /** Stop timers and release resources held by devices (called on Homebridge shutdown). */
    destroy() {
      this.cancelChangedByLookup()
      this.devices.forEach((device) => device.destroy())
    }

    static createDeviceAccessory(data) {
      let deviceClass = Devices.find((dc) => {
        return dc.appliesTo(data, config)
      })

      //These device types are not useable for HomeKit purposes
      const irrelevantDeviceTypes = [
        'sensor_group','network_hosts_service','panel_diagnostics_service','iot_service','scheduler_service',
        'yofi_device','keyfob_device','control4_device','lgit_poe_wifi_bridge_device','lgit_poe_wifi_bridge_ble_device',
        'zigbee_bridge_device','display_device','sound_effect_handling','photo_frame_service',
        'mqtt_audio_sync_service','holiday_theme_service',
        // Nest thermostats moved to a separate Vivint service, see climate.js (#176)
        'nest','hvac_control',
      ]
      if (irrelevantDeviceTypes.indexOf(data.Type) != -1) {
        log.debug(`Ignored unuseable device [Type]:${data.Type} [Data]:`, JSON.stringify(data, undefined, 4))
        return null
      }

      if (!deviceClass) {
        log.info(`Device not (yet) supported [ID]:${data.Id} [Type]:${data.Type} [EquipmentCode]:${data.EquipmentCode} [Name]:${data.Name}`)
        log.debug('Unsupported device found! [Data]:', JSON.stringify(data, undefined, 4))
        return null
      }

      if ((config_IgnoredDevices.indexOf(data.Type) != -1) ||
          (config_IgnoredDevices.indexOf(`${data.EquipmentCode}`) != -1) ||
          (config_IgnoredDevices.indexOf(`${data.Id}`) != -1)) {
        log.info(`Ignored device [ID]:${data.Id} [Type]:${data.Type} [EquipmentCode]:${data.EquipmentCode} [Name]:${data.Name}`)
        return null
      }

      let serial = (data.SerialNumber32Bit || 0).toString(16).padStart(8, '0') + ':' + (data.SerialNumber || 0).toString(16).padStart(8, '0') + ':' + data.Id

      let category = deviceClass.inferCategory && deviceClass.inferCategory(data, Categories, config) || Categories.OTHER

      var manufacturer = "Vivint"
      var model = (data.EquipmentCode !== undefined && vivintApi.getDictionaryKeyByValue(VivintDict.EquipmentCode, data.EquipmentCode)) || deviceClass.name

      if (data.Manufacturer) {
        manufacturer = data.Manufacturer
        model = data.Model
      } else if (deviceClass.name === 'Panel') {
        model = data.PanelType === 1 ? 'Sky Control' : 'Smart Hub'
      } else if (data.ActualType && CAMERA_INFO_MAP[data.ActualType]) {
        manufacturer = CAMERA_INFO_MAP[data.ActualType][0] || manufacturer
        model = CAMERA_INFO_MAP[data.ActualType][1]
      } else if (data.ActualType) {
        //For non-Vivint devices override values
        let splittedName = data.ActualType.split('_')
        if (splittedName.length > 0) {
          manufacturer = splittedName[0].toUpperCase()
        }
        if (splittedName.length > 1) {
          model = splittedName[1].toUpperCase()
        }
      }

      //Rename device if no name is received from Vivint
      let deviceName = data.Name;
      if (!deviceName || deviceName.length === 0) {
        deviceName = 'Unnamed device ID' + data.Id;
      }

      // Sanitize the device name of unsupported characters
      deviceName = SanitizeName.sanitizeDeviceName(deviceName, data.Id);

      let accessory = new PlatformAccessory(
        deviceName,
        uuid.generate("Vivint:" + data.Id + ":" + serial),
        category)

      accessory.context.name = deviceName
      accessory.context.id = data.Id
      accessory.context.panelId = vivintApi.panelId
      accessory.context.deviceClassName = deviceClass.name

      let informationService = accessory.getService(Service.AccessoryInformation)
      informationService
        .setCharacteristic(Characteristic.Manufacturer, manufacturer)
        .setCharacteristic(Characteristic.Model, model)
        .setCharacteristic(Characteristic.SerialNumber, data.HardwareSerial || serial)

      if (data.CurrentSoftwareVersion || data.SoftwareVersion){
        informationService
          .setCharacteristic(Characteristic.FirmwareRevision, data.CurrentSoftwareVersion || data.SoftwareVersion)
      }

      deviceClass.addServices(accessory, Service, config, data)

      //Print device info to log for config purposes
      if (config_LogDeviceList === true) {
        log.info(`Managing device [ID]:${data.Id} [Type]:${data.Type} [EquipmentCode]:${data.EquipmentCode} [Name]:${data.Name}`)
      }

      return accessory
    }
  }

  let Devices = [SmokeSensor, CarbonMonoxideSensor, LeakSensor, MotionSensor, ContactSensor, Lock, Thermostat, ClimateThermostat, GarageDoor, Panel, Camera, LightSwitch, DimmerSwitch, LightGroup]
  return DeviceSet
}

module.exports = DeviceSetModule
