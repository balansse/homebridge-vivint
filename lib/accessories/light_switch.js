const Device = require('../device.js')
const VivintDict = require("../vivint_dictionary.json")
const { addSwitchService, resolveSwitchService } = require('../switch_service.js')
const { describeError } = require('../http.js')

class LightSwitch extends Device {
  constructor(accessory, data, config, log, homebridge, vivintApi) {
    super(accessory, data, config, log, homebridge, vivintApi)

      this.service = resolveSwitchService(accessory, this.Service, config, data, LightSwitch.defaultService(accessory.context.name))
      this.outlet = accessory.context.serviceOverride === 'Outlet'

      this.service
        .getCharacteristic(this.Characteristic.On)
        .on('get', (next) => next(null, this.switchCurrentValue()))
        .on('set', this.setSwitchCurrentValue.bind(this))

      if (this.outlet) {
        this.service
          .getCharacteristic(this.Characteristic.OutletInUse)
          .on('get', (next) => next(null, Boolean(this.switchCurrentValue())))
      }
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
              this.log.error("Failure setting switch state:", describeError(failure))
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
              this.log.error("Failure setting switch state:", describeError(failure))
              next(failure)
            })
      }
    }


    notify() {
      if (this.service) {
        const on = this.data.Value != 0
        this.service.getCharacteristic(this.Characteristic.On).updateValue(on)
        if (this.outlet) this.service.getCharacteristic(this.Characteristic.OutletInUse).updateValue(on)
      }
    }

    static appliesTo(data) {
      return data.Type == VivintDict.PanelDeviceType.BinarySwitch
    }

    static inferCategory(data, Categories) {
      return Categories.SWITCH
    }

    static defaultService(name) {
      if (/\blight\b/i.test(name)) return 'Lightbulb'
      if (/\bfan\b/i.test(name)) return 'Fan'
      return 'Switch'
    }

    static addServices(accessory, Service, config, data) {
      addSwitchService(accessory, Service, config, data, LightSwitch.defaultService(accessory.context.name))
    }
  }

module.exports = LightSwitch
