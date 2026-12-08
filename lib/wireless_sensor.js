// Wireless & security sensor classification by EquipmentType (`eqt`) and SensorType (`set`).
// Logic ported from natekspencer/vivintpy (MIT, including PR #433 Z-Wave Long Range sensors)
// and natekspencer/hacs-vivint (MIT).

const VivintDict = require('./vivint_dictionary.json')

// Z-Wave Long Range security sensors (vivintpy PR #433) report this device type instead of wireless_sensor
const SECURITY_SENSOR_DEVICE_TYPE = 'security_sensor_device'

// Z-Wave Long Range sensors omit `eqt`, so their equipment type is derived from `ec` (matching vivintpy)
const ZWAVE_LR_EQUIPMENT_TYPE = {
  4001: VivintDict.AuxiliaryEquipmentType.CONTACT, // VS_ZWDW01_DOOR_WINDOW
  4021: VivintDict.AuxiliaryEquipmentType.MOTION,  // VS_ZWPIR01_MOTION
}

// Wireless sensor chime sounds supported by Vivint's sensor-api/v2 (ported from natekspencer/vivintpy PR #436)
const SENSOR_CHIMES = {
  TRADITIONAL_DOORBELL: 1,
  ELEVATOR_DOORBELL: 2,
  INSIGHT: 3,
  LOW_DOUBLE: 4,
  PIANO: 5,
  SPARKLE: 6,
  HIGH_DOUBLE: 7,
  MELODY: 8,
  MISSILE_WARNING: 9,
  TRIP_WIRE: 10,
  INTRUDER_ALERT: 11,
}

const VALID_SENSOR_CHIME_VALUES = new Set(Object.values(SENSOR_CHIMES))

function isWirelessSensorDevice(data) {
  return Boolean(data) && (
    data.Type == VivintDict.PanelDeviceType.WirelessSensor ||
    data.Type == SECURITY_SENSOR_DEVICE_TYPE
  )
}

/**
 * Classifies a Vivint wireless/security sensor into a HomeKit accessory class using `EquipmentType` (`eqt`)
 * and `SensorType` (`set`), matching Home Assistant's Vivint integration.
 *
 * Returns null when `eqt`/`set` are absent or unrecognized (so callers can fall back to legacy EquipmentCode
 * matching) or when the slot is unused.
 *
 * @param {object} data Mapped Vivint device object
 * @returns {'SmokeSensor'|'CarbonMonoxideSensor'|'LeakSensor'|'MotionSensor'|'ContactSensor'|null}
 */
function classifyWirelessSensor(data) {
  if (!isWirelessSensorDevice(data)) return null
  if (data.SensorType === VivintDict.SensorZoneType.UNUSED || data.EquipmentCode === VivintDict.EquipmentCode.OTHER) {
    return null
  }

  // Fire and CO sensors report EquipmentType=CONTACT (1) on Vivint panels, so check SensorType first
  if (
    data.SensorType == VivintDict.SensorZoneType.FIRE ||
    data.SensorType == VivintDict.SensorZoneType.FIRE_WITH_VERIFICATION
  ) {
    return 'SmokeSensor'
  }
  if (data.SensorType == VivintDict.SensorZoneType.CARBON_MONOXIDE) {
    return 'CarbonMonoxideSensor'
  }

  const equipmentType = data.EquipmentType !== undefined && data.EquipmentType !== null
    ? data.EquipmentType
    : ZWAVE_LR_EQUIPMENT_TYPE[data.EquipmentCode]

  if (equipmentType == VivintDict.AuxiliaryEquipmentType.WATER) {
    return 'LeakSensor'
  }
  if (equipmentType == VivintDict.AuxiliaryEquipmentType.MOTION) {
    return 'MotionSensor'
  }
  if (
    equipmentType == VivintDict.AuxiliaryEquipmentType.CONTACT ||
    equipmentType == VivintDict.AuxiliaryEquipmentType.FREEZE ||
    equipmentType == VivintDict.AuxiliaryEquipmentType.TEMPERATURE ||
    equipmentType == VivintDict.AuxiliaryEquipmentType.EMERGENCY
  ) {
    return 'ContactSensor'
  }

  return null
}

/**
 * Shared `appliesTo` helper for wireless sensor classes:
 * - When `config.classifySensorsByType` is true, classifies by `eqt`/`set` (and Z-Wave LR codes), falling back
 *   to `legacyMatcher` only if `eqt`/`set` are missing or unrecognized.
 * - Otherwise, uses `legacyMatcher` unchanged so existing setups never re-register accessories.
 */
function matchesWirelessSensorClass(className, data, config, legacyMatcher = null) {
  if (config && config.classifySensorsByType === true) {
    if (!isWirelessSensorDevice(data)) return false
    if (data.SensorType === VivintDict.SensorZoneType.UNUSED || data.EquipmentCode === VivintDict.EquipmentCode.OTHER) {
      return false
    }
    const classified = classifyWirelessSensor(data)
    if (classified !== null) return classified === className
  }
  return typeof legacyMatcher === 'function' ? Boolean(legacyMatcher(data)) : false
}

module.exports = {
  SECURITY_SENSOR_DEVICE_TYPE,
  SENSOR_CHIMES,
  VALID_SENSOR_CHIME_VALUES,
  isWirelessSensorDevice,
  classifyWirelessSensor,
  matchesWirelessSensorClass,
}
