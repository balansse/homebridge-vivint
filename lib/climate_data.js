// Converts thermostats of Vivint's climate service (climate.proto) into the field names the accessories use.
// The merge rules are ported from natekspencer/vivintpy (MIT).

const VivintDict = require('./vivint_dictionary.json')

const CLIMATE_DEVICE_TYPE = 'climate_thermostat_device'

// Entries of `ignoreDeviceTypes` that turn Nest thermostats off. `thermostat_device` is what older versions of the plugin
// listed them as, and what the README suggests when another plugin handles them.
const NEST_IGNORE_KEYS = [VivintDict.PanelDeviceType.Thermostat, 'nest_thermostat_device', 'nest']

// Vivint fan mode number (`thermostatFanOnMode`) and the climate service's name for it, by increasing run time
const FAN_MODES = [
  ['TIMER_15', 'FIFTEEN_MINUTE'], ['TIMER_30', 'THIRTY_MINUTE'], ['TIMER_45', 'FORTY_FIVE_MINUTE'], ['TIMER_60', 'SIXTY_MINUTE'],
  ['TIMER_120', 'ONE_TWENTY_MINUTE'], ['TIMER_240', 'TWO_FORTY_MINUTE'], ['TIMER_480', 'FOUR_EIGHTY_MINUTE'],
  ['TIMER_720', 'SEVEN_TWENTY_MINUTE'], ['TIMER_960', 'NINE_SIXTY_MINUTE'], ['ON_LOW', 'ON_LOW'],
].map(([key, name]) => ({ mode: VivintDict.FanModes[key], name }))

/** The name of a fan mode number, or of the closest run time in `supported` (names; empty when unknown). */
function fanModeName(mode, supported = []) {
  const wanted = FAN_MODES.findIndex((m) => m.mode === mode)
  const usable = FAN_MODES.map((m, index) => ({ ...m, distance: Math.abs(index - wanted) })).filter((m) => supported.includes(m.name))
  if (usable.length === 0) return FAN_MODES[wanted].name
  return usable.reduce((best, m) => (m.distance < best.distance ? m : best)).name
}

const OPERATING_MODES = { ...VivintDict.OperatingModes, EMERGENCY_HEAT: VivintDict.OperatingModes.EMERG_HEAT }

function component(device, kind) {
  return (device.components || []).find((c) => c.value === kind)
}

/** A proto3 number without presence tracking: 0 means it was left out. */
function setValue(value) {
  return typeof value === 'number' && value !== 0 ? value : undefined
}

/**
 * Applies a device message to what is known about the device. An update only carries the components that changed;
 * a listing has all of them, so a component missing from it is gone.
 */
function mergeDevice(known, update, { listing }) {
  if (!known) return update
  const components = new Map(listing ? [] : known.components.map((c) => [c.id, c]))
  update.components.forEach((c) => components.set(c.id, c))
  const merged = {
    ...known,
    name: update.name || known.name,
    // `false` can also mean "left out", so only a listing is believed about it
    is_online: listing ? update.is_online : update.is_online || known.is_online,
    details: update.details || known.details,
    temperature_units: update.temperature_units !== 'UNSPECIFIED' ? update.temperature_units : known.temperature_units,
    components: [...components.values()],
  }
  if (update.is_online && !component(update, 'online')) {
    // It says online without an `online` component to say so
    merged.components = merged.components.map((c) => (c.value === 'online' ? { ...c, online: { ...c.online, value: true } } : c))
  }
  return merged
}

function isNest(device) {
  return device.details === 'nest_thermostat_device'
}

/** Device data as the accessory classes expect it. Temperatures are in °C. */
function toDeviceData(device, panelId) {
  const get = (kind) => {
    const found = component(device, kind)
    return found ? found[kind] : {}
  }
  const setpoints = get('setpoints')
  const mode = get('operating_mode_setting')
  const fan = get('fan_setting')
  const online = component(device, 'online')
  const humidity = Number(get('humidity_detection').value)

  return {
    Id: device.id,
    Type: CLIMATE_DEVICE_TYPE,
    Name: device.name,
    PanelId: panelId,
    HardwareSerial: get('device_info').serial_number || device.id.slice(-64),
    Manufacturer: 'Google',
    Model: 'Nest Thermostat',
    // The component is present whenever the service knows, so it can say `false`
    Online: online ? online.online.value : device.is_online,
    Value: setValue(get('temperature_detection').current_temperature),
    HeatSetPoint: setValue(setpoints.heat_setpoint),
    CoolSetPoint: setValue(setpoints.cool_setpoint),
    Humidity: Number.isFinite(humidity) ? humidity : undefined,
    OperatingMode: OPERATING_MODES[mode.current_mode],
    OperatingState: VivintDict.OperatingStates[get('operating_state').current_state],
    ModesSupported: mode.modes_supported || [],
    FanState: fan.is_on ? 1 : 0,
    FanModesSupported: fan.modes_supported || [],
    TemperatureCelsius: device.temperature_units === 'CELSIUS',
    SoftwareVersion: get('device_info').firmware_version || undefined,
    ComponentIds: Object.fromEntries((device.components || []).map((c) => [c.value, c.id])),
  }
}

module.exports = { CLIMATE_DEVICE_TYPE, NEST_IGNORE_KEYS, fanModeName, component, mergeDevice, isNest, toDeviceData }
