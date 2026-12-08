const dataPatch = require("./datapatch.js")
const SanitizeName = require('./sanitize_name.js')
const VivintDict = require('./vivint_dictionary.json')
const { describeError } = require('./http.js')
const { SENSOR_CHIMES, VALID_SENSOR_CHIME_VALUES } = require('./wireless_sensor.js')

const BYPASS_SWITCH_SUBTYPE = 'bypass'
const CHIME_SWITCH_SUBTYPE = 'chime'

class Device {
    constructor(accessory, data, config, log, homebridge, vivintApi) {
        this.Service = homebridge.hap.Service
        this.Accessory = homebridge.hap.Accessory
        this.Characteristic = homebridge.hap.Characteristic
        this.hap = homebridge.hap

        this.config = config
        this.log = log
        this.vivintApi = vivintApi

        this.id = accessory.context.id
        this.name = accessory.context.name
        this.data = data || {}
        this._sentChime = null
        this._lastFirmwareRevision = null

        this.informationService = this.Service.AccessoryInformation
          ? accessory.getService(this.Service.AccessoryInformation)
          : null
        this.batteryService = accessory.getService(this.Service.Battery)

        if (this.batteryService) {
          this.batteryService
            .getCharacteristic(this.Characteristic.StatusLowBattery)
            .on('get', callback => callback(null, this.getLowBatteryState()))

          this.batteryService
            .getCharacteristic(this.Characteristic.BatteryLevel)
            .on('get', callback => callback(null, this.getBatteryLevelValue()))
        }

        this.updateFirmwareRevision()
    }

    getFirmwareRevision() {
      const raw = this.data && (this.data.CurrentSoftwareVersion || this.data.SoftwareVersion)
      if (typeof raw === 'string' && raw.trim()) return raw.trim()
      if (typeof raw === 'number' && raw !== 0) return String(raw)
      return null
    }

    updateFirmwareRevision() {
      if (!this.informationService || !this.Characteristic.FirmwareRevision) return
      const fw = this.getFirmwareRevision()
      if (!fw || fw === this._lastFirmwareRevision) return
      this._lastFirmwareRevision = fw
      this.informationService.updateCharacteristic(this.Characteristic.FirmwareRevision, fw)
    }

    getBatteryLevelValue() {
      return (typeof this.data.BatteryLevel === 'number') ? this.data.BatteryLevel : 100
    }

    getLowBatteryState() {
      if (this.config.lowBatteryLevel && this.getBatteryLevelValue() <= this.config.lowBatteryLevel ||
          !this.config.lowBatteryLevel && Boolean(this.data.LowBattery)) {
        return this.Characteristic.StatusLowBattery.BATTERY_LEVEL_LOW
      }
      else {
        return this.Characteristic.StatusLowBattery.BATTERY_LEVEL_NORMAL
      }
    }

    getTamperedState() {
      if (this.data.Tamper) {
        return this.Characteristic.StatusTampered.TAMPERED
      }
      else {
        return this.Characteristic.StatusTampered.NOT_TAMPERED
      }
    }

    getBypassedState() {
      return this.data.Bypassed === true || Number(this.data.Bypassed) > 0
    }

    getChimeEnabledState() {
      return Boolean(this.data && this.data.ChimeEnabled)
    }

    /**
     * Adds or removes an opt-in Chime switch (`showSensorChimeSwitches`) in place on a wireless sensor
     * accessory that reports `ChimeEnabled`, without re-creating the accessory (ported from vivintpy PR #436).
     */
    configureChimeSwitch(accessory) {
      const existing = typeof accessory.getServiceById === 'function'
        ? accessory.getServiceById(this.Service.Switch, CHIME_SWITCH_SUBTYPE)
        : null
      const reportsChime = this.data && this.data.ChimeEnabled !== undefined && this.data.ChimeEnabled !== null
      if (this.config && this.config.showSensorChimeSwitches === true && reportsChime) {
        const sanitizedName = SanitizeName.sanitizeDeviceName(accessory.context.name, accessory.context.id)
        this.chimeService = existing || accessory.addService(new this.Service.Switch(`${sanitizedName} Chime`, CHIME_SWITCH_SUBTYPE))
        this.chimeService
          .getCharacteristic(this.Characteristic.On)
          .on('get', (callback) => callback(null, this.getChimeEnabledState()))
          .on('set', async (value, callback) => this.setChimeEnabledState(value, callback))
      } else {
        if (existing && typeof accessory.removeService === 'function') {
          accessory.removeService(existing)
        }
        this.chimeService = null
      }
    }

    async setChimeEnabledState(targetState, callback) {
      const enable = Boolean(targetState)
      try {
        if (enable) {
          const candidate = this._sentChime !== null ? this._sentChime : (this.data && this.data.Chime)
          const sound = VALID_SENSOR_CHIME_VALUES.has(Number(candidate))
            ? Number(candidate)
            : SENSOR_CHIMES.TRADITIONAL_DOORBELL
          await this.vivintApi.setSensorChime(this.id, sound)
          this._sentChime = sound
          this.data.ChimeEnabled = true
        } else {
          await this.vivintApi.setSensorChime(this.id, null)
          this.data.ChimeEnabled = false
        }
        callback()
      } catch (err) {
        this.log.error(`Failure setting sensor chime for [${this.name}]:`, describeError(err))
        callback(new Error(`An error occurred while setting sensor chime: ${describeError(err)}`))
      }
    }

    /**
     * Adds or removes an opt-in Bypass switch (`showSensorBypassSwitches`) in place on a wireless sensor
     * accessory without re-creating the accessory.
     */
    configureBypassSwitch(accessory) {
      const existing = typeof accessory.getServiceById === 'function'
        ? accessory.getServiceById(this.Service.Switch, BYPASS_SWITCH_SUBTYPE)
        : null
      if (this.config && this.config.showSensorBypassSwitches === true) {
        const sanitizedName = SanitizeName.sanitizeDeviceName(accessory.context.name, accessory.context.id)
        this.bypassService = existing || accessory.addService(new this.Service.Switch(`${sanitizedName} Bypass`, BYPASS_SWITCH_SUBTYPE))
        this.bypassService
          .getCharacteristic(this.Characteristic.On)
          .on('get', (callback) => callback(null, this.getBypassedState()))
          .on('set', async (value, callback) => this.setBypassedState(value, callback))
      } else {
        if (existing && typeof accessory.removeService === 'function') {
          accessory.removeService(existing)
        }
        this.bypassService = null
      }
    }

    async setBypassedState(targetState, callback) {
      const bypass = Boolean(targetState)
      try {
        await this.vivintApi.setSensorBypass(this.id, bypass)
        this.data.Bypassed = bypass
          ? VivintDict.ZoneBypass.MANUALLY_BYPASSED
          : VivintDict.ZoneBypass.UNBYPASSED
        callback()
      } catch (err) {
        this.log.error(`Failure setting sensor bypass for [${this.name}]:`, describeError(err))
        callback(new Error(`An error occurred while setting sensor bypass: ${describeError(err)}`))
      }
    }

    handleSnapshot(data) {
      if (data.Id != this.id)
        throw "This snapshot does not belong to this device"
      if (Object.prototype.hasOwnProperty.call(data, 'Chime') && data.Chime !== undefined) {
        this._sentChime = null
      }
      this.data = data
      this.updateFirmwareRevision()
      this.notify()
    }

    /**
     * Handle a PubSub patch
     */
    handlePatch(patch) {
      if (patch.Id != this.id)
        throw "This patch does not belong to this device"

      this.log.debug("Patching data: ", this.data)
      this.log.debug("Applying patch: ", patch)

      if (!this.data) this.data = {}
      if (Object.prototype.hasOwnProperty.call(patch, 'Chime') && patch.Chime !== undefined) {
        this._sentChime = null
      }

      dataPatch(this.data, patch)

      this.log.debug("Patched data: ", this.data)

      this.updateFirmwareRevision()
      this.notify()
    }

    notify() {
      if (this.batteryService) {
        this.batteryService.updateCharacteristic(this.Characteristic.StatusLowBattery, this.getLowBatteryState())
        this.batteryService.updateCharacteristic(this.Characteristic.BatteryLevel, this.getBatteryLevelValue())
      }
      if (this.bypassService) {
        this.bypassService.updateCharacteristic(this.Characteristic.On, this.getBypassedState())
      }
      if (this.chimeService) {
        this.chimeService.updateCharacteristic(this.Characteristic.On, this.getChimeEnabledState())
      }
    }

    /** Release timers/resources. Subclasses that start timers must override and call super. */
    destroy() {}

    /** Set a characteristic on the battery service if this accessory has one. */
    updateBatteryCharacteristic(characteristic, value) {
      if (this.batteryService) this.batteryService.updateCharacteristic(characteristic, value)
    }

    static appliesTo(data) {
      throw "appliesTo is not implemented"
    }

    static inferCategory(data) {
      throw "inferCategory is not implemented"
    }

    static addServices(accessory, Service) {
        const sanitizedName = SanitizeName.sanitizeDeviceName(accessory.context.name, accessory.context.id)
        accessory.addService(new Service.Battery(sanitizedName))
    }
}

module.exports = Device
