// Which HomeKit service a Vivint switch or dimmer is shown as.
//
// By default the device type and name decide (Lightbulb, Fan or Switch). `outletDeviceIds` and `switchDeviceIds`
// show selected devices as an Outlet or a plain Switch instead, for example an outlet module that Vivint reports as a
// dimmer (Discussion #131). The service is swapped in place, so the accessory keeps its room.

const SanitizeName = require('./sanitize_name.js')

const MAIN_SERVICES = ['Lightbulb', 'Fan', 'Switch', 'Outlet']

function isListed(list, id, names) {
  if (!Array.isArray(list)) return false
  const lowerNames = names.filter((n) => typeof n === 'string').map((n) => n.trim().toLowerCase())
  return list
    .filter((entry) => entry !== undefined && entry !== null)
    .map((entry) => `${entry}`.trim().toLowerCase())
    .some((entry) => entry !== '' && (entry === `${id}` || lowerNames.includes(entry)))
}

/** 'Outlet', 'Switch', or null when the settings don't list the device. The outlet list wins if it is on both. */
function configuredService(accessory, data, config) {
  const names = [accessory.context.name, data && data.Name]
  if (isListed(config && config.outletDeviceIds, accessory.context.id, names)) return 'Outlet'
  if (isListed(config && config.switchDeviceIds, accessory.context.id, names)) return 'Switch'
  return null
}

function addMainService(accessory, Service, name) {
  const sanitizedName = SanitizeName.sanitizeDeviceName(accessory.context.name, accessory.context.id)
  return accessory.addService(new Service[name](sanitizedName))
}

/** Adds the service of a new accessory. `context.serviceOverride` records that the settings chose it. */
function addSwitchService(accessory, Service, config, data, defaultService) {
  const override = configuredService(accessory, data, config)
  if (override) accessory.context.serviceOverride = override
  return addMainService(accessory, Service, override || defaultService)
}

/**
 * Returns the main service of an accessory, first replacing it when the settings now ask for another one.
 * An accessory that was never listed keeps whatever service it was cached with.
 */
function resolveSwitchService(accessory, Service, config, data, defaultService) {
  const find = (name) => Service[name] && accessory.getService(Service[name])
  const override = configuredService(accessory, data, config)
  const wanted = override || (accessory.context.serviceOverride ? defaultService : null)

  if (override) accessory.context.serviceOverride = override
  else delete accessory.context.serviceOverride

  if (wanted) {
    MAIN_SERVICES.filter((name) => name !== wanted).forEach((name) => {
      const stale = find(name)
      if (stale) accessory.removeService(stale)
    })
    return find(wanted) || addMainService(accessory, Service, wanted)
  }
  return MAIN_SERVICES.map(find).find((service) => service)
}

module.exports = { addSwitchService, resolveSwitchService, configuredService }
