const Device = require('../device.js')
const VivintDict = require("../vivint_dictionary.json")
const SanitizeName = require('../sanitize_name.js')
const { matchesWirelessSensorClass } = require('../wireless_sensor.js')

class CarbonMonoxideSensor extends Device {
    constructor(accessory, data, config, log, homebridge, vivintApi) {
        super(accessory, data, config, log, homebridge, vivintApi)
      this.service = accessory.getService(this.Service.CarbonMonoxideSensor)

      this.updateBatteryCharacteristic(this.Characteristic.ChargingState, this.Characteristic.ChargingState.NOT_CHARGEABLE)
      
      this.service
        .getCharacteristic(this.Characteristic.CarbonMonoxideDetected)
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
        return this.Characteristic.CarbonMonoxideDetected.CO_LEVELS_ABNORMAL
      else
        return this.Characteristic.CarbonMonoxideDetected.CO_LEVELS_NORMAL
    }

    notify() {
      super.notify()
      if (this.service) {
        this.service.updateCharacteristic(this.Characteristic.CarbonMonoxideDetected, this.getSensorState())
        this.service.updateCharacteristic(this.Characteristic.StatusTampered, this.getTamperedState())
      }
    }

    static appliesTo(data, config) {
      return matchesWirelessSensorClass('CarbonMonoxideSensor', data, config, (d) => (
        (d.Type == VivintDict.PanelDeviceType.WirelessSensor) &&
        (
          (d.EquipmentCode == VivintDict.EquipmentCode.VS_CO3_DETECTOR) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.EXISTING_CO) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.CO1_CO_CANADA) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.CO1_CO) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.CO3_2GIG_CO) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.CARBON_MONOXIDE_DETECTOR_345_MHZ) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.APOLLO_COMBO_CO)
        )
      ))
    }

    static inferCategory(data, Categories) {
        return Categories.SENSOR
    }
    
    static addServices(accessory, Service) {
        super.addServices(accessory, Service)
        
        // Sanitize the name before creating the service
        const sanitizedName = SanitizeName.sanitizeDeviceName(accessory.context.name, accessory.context.id)
            accessory.addService(new Service.CarbonMonoxideSensor(sanitizedName))
    }
}

  module.exports = CarbonMonoxideSensor
