const Device = require('../device.js')
const VivintDict = require("../vivint_dictionary.json")
const coalesce = require("../coalesce.js")
const { describeError } = require("../http.js")
const { addSwitchService, resolveSwitchService } = require('../switch_service.js')

class DimmerSwitch extends Device {
    constructor(accessory, data, config, log, homebridge, vivintApi) {
        super(accessory, data, config, log, homebridge, vivintApi)

      // Brightness/speed sliders fire many sets per second: send only the latest value,
      // and answer every HomeKit request once the write that covers it has completed.
      let writeBrightness = coalesce((value) => this.vivintApi.putDevice('switches', this.id, { val: value, _id: this.id }), 300)
      let promiseSetter = () => async (value, next) => {
        try {
          await writeBrightness(value)
          next()
        } catch (err) {
          this.log.error("Failure setting dimmer brightness state:", describeError(err))
          next(err)
        }
      }

      this.service = resolveSwitchService(accessory, this.Service, config, data, DimmerSwitch.defaultService(accessory.context.name))
      this.outlet = accessory.context.serviceOverride === 'Outlet'

      this.service
        .getCharacteristic(this.Characteristic.On)
        .on('get', (next) => next(null, this.switchCurrentValue()))
        .on('set', this.setSwitchCurrentValue.bind(this))

      // Shown as a plain outlet or switch: on/off only, no level
      this.has_level = !accessory.context.serviceOverride
      this.is_fan = this.has_level && DimmerSwitch.defaultService(accessory.context.name) === 'Fan'

      if (this.is_fan) {
        this.service
          .getCharacteristic(this.Characteristic.RotationSpeed)
          .on('get', (next) => next(null, this.switchBrightnessValue()))
          .on('set', promiseSetter())
      } else if (this.has_level) {
        this.service
          .getCharacteristic(this.Characteristic.Brightness)
          .on('get', (next) => next(null, this.switchBrightnessValue()))
          .on('set', promiseSetter())
      }

      if (this.outlet) {
        this.service
          .getCharacteristic(this.Characteristic.OutletInUse)
          .on('get', (next) => next(null, Boolean(this.switchCurrentValue())))
      }

      this.last_val_s = null
      this.last_val = null
    }

    switchCurrentValue() {
      return this.data.Status
    }

    setSwitchCurrentValue(targetState, next) {
      if (targetState) {
        // turn switch on
        this.vivintApi.putDevice('switches', this.id, {
            s: true,
            _id: this.id
          })
          .then(
            (success) => next(),
            (failure) => {
              this.log.error("Failure setting dimmer switch state:", describeError(failure))
              next(failure)
            })
      } else {
        // turn switch off
        this.vivintApi.putDevice('switches', this.id, {
            s: false,
            _id: this.id
          })
          .then(
            (success) => next(),
            (failure) => {
              this.log.error("Failure setting dimmer switch state:", describeError(failure))
              next(failure)
            })
      }
    }

    switchBrightnessValue() {
      return this.data.Value
    }

    notify() {
      // vivint will typically send two notifications

      if (this.service) {
        if (this.has_level && this.data.Value !== this.last_val) {
          // dimmer level has changed, update HomeKit
          this.last_val = this.data.Value
          if (this.is_fan) {
            this.service
              .getCharacteristic(this.Characteristic.RotationSpeed)
              .updateValue(this.data.Value)
          } else {
            this.service
              .getCharacteristic(this.Characteristic.Brightness)
              .updateValue(this.data.Value)
          }
        }

        if (this.data.Status !== this.last_val_s) {
          // on/off state has changed, update HomeKit
          this.last_val_s = this.data.Status
          this.service
            .getCharacteristic(this.Characteristic.On)
            .updateValue(this.switchCurrentValue())
          if (this.outlet) {
            this.service
              .getCharacteristic(this.Characteristic.OutletInUse)
              .updateValue(Boolean(this.switchCurrentValue()))
          }
        }
      }
    }

    static appliesTo(data) {
      return data.Type == VivintDict.PanelDeviceType.MultiLevelSwitch
    }

    static inferCategory(data, Categories) {
      return Categories.SWITCH
    }

    static defaultService(name) {
      return /\bfan\b/i.test(name) ? 'Fan' : 'Lightbulb'
    }

    static addServices(accessory, Service, config, data) {
      addSwitchService(accessory, Service, config, data, DimmerSwitch.defaultService(accessory.context.name))
    }
  }

module.exports = DimmerSwitch
