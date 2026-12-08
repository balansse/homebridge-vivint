const Device = require('../device.js')
const SanitizeName = require('../sanitize_name.js')
const { matchesWirelessSensorClass } = require('../wireless_sensor.js')

class LeakSensor extends Device {
    constructor(accessory, data, config, log, homebridge, vivintApi) {
        super(accessory, data, config, log, homebridge, vivintApi)
      this.service = accessory.getService(this.Service.LeakSensor)

      this.updateBatteryCharacteristic(this.Characteristic.ChargingState, this.Characteristic.ChargingState.NOT_CHARGEABLE)

      this.service
        .getCharacteristic(this.Characteristic.LeakDetected)
        .on('get', callback => callback(null, this.getSensorState()))

      this.service
        .getCharacteristic(this.Characteristic.StatusTampered)
        .on('get', callback => callback(null, this.getTamperedState()))

      this.configureBypassSwitch(accessory)
      this.configureChimeSwitch(accessory)
      this.notify()
    }

    getSensorState() {
      if (this.data.Status)
        return this.Characteristic.LeakDetected.LEAK_DETECTED
      else
        return this.Characteristic.LeakDetected.LEAK_NOT_DETECTED
    }

    notify() {
      super.notify()
      if (this.service) {
        this.service.updateCharacteristic(this.Characteristic.LeakDetected, this.getSensorState())
        this.service.updateCharacteristic(this.Characteristic.StatusTampered, this.getTamperedState())
      }
    }

    static appliesTo(data, config) {
      return matchesWirelessSensorClass('LeakSensor', data, config)
    }

    static inferCategory(data, Categories) {
      return Categories.SENSOR
    }

    static addServices(accessory, Service) {
      super.addServices(accessory, Service)
      const sanitizedName = SanitizeName.sanitizeDeviceName(accessory.context.name, accessory.context.id)
      accessory.addService(new Service.LeakSensor(sanitizedName))
    }
}

module.exports = LeakSensor
