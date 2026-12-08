const Device = require('../device.js')
const VivintDict = require("../vivint_dictionary.json")
const SanitizeName = require('../sanitize_name.js')
const { matchesWirelessSensorClass } = require('../wireless_sensor.js')

class SmokeSensor extends Device {
    constructor(accessory, data, config, log, homebridge, vivintApi) {
        super(accessory, data, config, log, homebridge, vivintApi)

      this.service = accessory.getService(this.Service.SmokeSensor)

      this.updateBatteryCharacteristic(this.Characteristic.ChargingState, this.Characteristic.ChargingState.NOT_CHARGEABLE)

      this.service
        .getCharacteristic(this.Characteristic.SmokeDetected)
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
        return this.Characteristic.SmokeDetected.SMOKE_DETECTED
      else
        return this.Characteristic.SmokeDetected.SMOKE_NOT_DETECTED
    }

    notify() {
      super.notify()
      if (this.service) {
        this.service.updateCharacteristic(this.Characteristic.SmokeDetected, this.getSensorState())
        this.service.updateCharacteristic(this.Characteristic.StatusTampered, this.getTamperedState())
      }
    }

    static appliesTo(data, config) {
      return matchesWirelessSensorClass('SmokeSensor', data, config, (d) => (
        (d.Type == VivintDict.PanelDeviceType.WirelessSensor) &&
        (
          (d.EquipmentCode == VivintDict.EquipmentCode.FIREFIGHTER_AUDIO_DETECTOR) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.HW_SMOKE_5808W3) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.EXISTING_SMOKE) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.SMKE1_SMOKE_CANADA) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.SMKE1_SMOKE) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.VS_SMKT_SMOKE_DETECTOR) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.SMKT2_GE_SMOKE_HEAT) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.SMKT3_2GIG) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.SMKT6_2GIG) ||
          (d.EquipmentCode == VivintDict.EquipmentCode.APOLLO_COMBO_SMOKE)
        )
      ))
    }

    static inferCategory(data, Categories) {
        return Categories.SENSOR
    }

    static addServices(accessory, Service) {
        super.addServices(accessory, Service)
        const sanitizedName = SanitizeName.sanitizeDeviceName(accessory.context.name, accessory.context.id)
        accessory.addService(new Service.SmokeSensor(sanitizedName))
    }
  }

  module.exports = SmokeSensor
