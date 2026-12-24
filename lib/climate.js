// Nest thermostats linked to a Vivint system (#176).
//
// They are not in the panel's device list. Vivint's climate service (climate.proto) sends them over a gRPC stream: the
// first message of a connection lists every thermostat, later ones only carry what changed. ClimateManager keeps that
// stream open and adds, updates and removes the matching accessories. Reconnect rules follow natekspencer/vivintpy (MIT).

const { describeError } = require('./http.js')
const { GRPC_STATUS, VivintGrpcError } = require('./vivint_grpc.js')
const { NEST_IGNORE_KEYS, component, mergeDevice, isNest, toDeviceData } = require('./climate_data.js')

const DEVICE_CLASS_NAME = 'ClimateThermostat'

const DEFAULT_TIMINGS = {
  retryMinMs: 5000,
  retryMaxMs: 300000,
  // At most one extra listing per interval is requested when an update names an unknown thermostat
  resyncMs: 60000,
  // Without a connection for this long the values can't be trusted, and HomeKit shows "No Response"
  staleMs: 300000,
}

class ClimateManager {
  /**
   * @param {object} hooks
   * @param {(accessory, data) => object} hooks.bind creates the device object of an accessory
   * @param {(data) => object|null} hooks.create creates an accessory, or null if the settings ignore the device
   * @param {(accessory) => void} hooks.added registers a new accessory
   * @param {(accessory) => void} hooks.restored a cached accessory is about to be bound
   * @param {(accessory) => void} hooks.removed unregisters an accessory
   */
  constructor({ vivintApi, config, log, cachedAccessories, hooks, timings }) {
    this.vivintApi = vivintApi
    this.log = log
    this.hooks = hooks
    this.timings = { ...DEFAULT_TIMINGS, ...timings }
    this.ignored = new Set(((config && config.ignoreDeviceTypes) || []).map(String))
    this.known = new Map() // id -> merged ClimateDevice, also of thermostats that are not shown
    this.accessories = new Map(cachedAccessories.map((acc) => [acc.context.id, acc]))
    this.devices = new Map() // id -> ClimateThermostat
    this.retryMs = this.timings.retryMinMs
    this.stopped = false
  }

  start() {
    this.connect()
  }

  destroy() {
    this.stopped = true
    this.closeStream()
    clearTimeout(this.retryTimer)
    clearTimeout(this.resyncTimer)
    clearTimeout(this.staleTimer)
  }

  closeStream() {
    this.connection = null
    if (this.stream) this.stream.cancel()
    this.stream = null
  }

  async connect() {
    if (this.stopped) return
    this.closeStream()
    // Identifies this attempt: anything that arrives from an earlier one is ignored
    const connection = { listed: false }
    this.connection = connection
    const current = () => this.connection === connection
    try {
      const stream = await this.vivintApi.openClimateStream({
        onMessage: (message) => { if (current()) this.handleMessage(connection, message) },
        onEnd: (err) => { if (current()) this.handleEnd(connection, err) },
      })
      if (current()) this.stream = stream
      else stream.cancel()
    } catch (err) {
      if (current()) this.handleEnd(connection, err)
    }
  }

  async handleEnd(connection, err) {
    this.connection = null
    this.stream = null
    this.log.debug('Thermostat updates stopped:', err ? describeError(err) : 'the connection was closed')
    if (!this.staleTimer) {
      this.staleTimer = setTimeout(() => this.setStale(), this.timings.staleMs)
    }

    if (!connection.listed && err instanceof VivintGrpcError && err.grpcCode === GRPC_STATUS.UNAUTHENTICATED) {
      if (this.tokenRenewed) {
        // The new token was refused too. Renewing uses up a refresh token each time, so don't keep trying.
        this.retryMs = this.timings.retryMaxMs
      } else {
        this.tokenRenewed = true
        try {
          await this.vivintApi.renew({ force: true })
          return this.connect()
        } catch (renewError) {
          err = renewError
        }
      }
    }
    if (this.stopped) return
    // A dead refresh token needs a new login and a restart; the token refresh in index.js reports it
    if (err && err.permanent) return this.setStale()

    this.retryTimer = setTimeout(() => this.connect(), this.retryMs)
    this.retryMs = Math.min(this.retryMs * 2, this.timings.retryMaxMs)
  }

  setStale() {
    if (this.stale) return
    this.stale = true
    this.devices.forEach((device) => device.setStale(true))
    if (this.accessories.size > 0) {
      this.log.warn('No connection to Vivint\'s thermostat service. Nest thermostats show "No Response" until it is back.')
    }
  }

  handleMessage(connection, message) {
    clearTimeout(this.staleTimer)
    this.staleTimer = null
    this.retryMs = this.timings.retryMinMs
    this.tokenRenewed = false
    const listing = !connection.listed
    connection.listed = true
    if (listing && this.stale) {
      this.stale = false
      this.devices.forEach((device) => device.setStale(false))
    }

    // A single malformed device must never break the update stream
    const attempt = (fn) => {
      try {
        fn()
      } catch (err) {
        this.log.warn('Ignoring a thermostat update that could not be processed:', describeError(err))
      }
    }
    const updates = message.climate_devices || []
    let unknown = false
    updates.forEach((update) => {
      if (listing || this.known.has(update.id)) attempt(() => this.applyUpdate(update, listing))
      else unknown = true
    })
    ;(message.deleted_device_ids || []).forEach((id) => attempt(() => this.remove(id)))
    if (listing) attempt(() => this.removeUnlisted(new Set(updates.map((d) => d.id))))
    // An update only has what changed, so a new thermostat needs a full listing
    if (unknown) this.requestListing()
  }

  applyUpdate(update, listing) {
    const device = mergeDevice(this.known.get(update.id), update, { listing })
    this.known.set(device.id, device)
    if (!isNest(device)) return // Other thermostats are in the panel's device list
    if (NEST_IGNORE_KEYS.some((key) => this.ignored.has(key)) || this.ignored.has(device.id)) {
      if (listing) this.log.info(`Ignored Nest thermostat [Name]:${device.name}`)
      return this.removeAccessory(device.id)
    }

    const data = toDeviceData(device, this.vivintApi.panelId)
    const bound = this.devices.get(device.id)
    if (bound) {
      bound.setStale(false)
      return bound.handleSnapshot(data)
    }

    let accessory = this.accessories.get(device.id)
    if (accessory) {
      this.hooks.restored(accessory)
      this.bind(accessory, data)
      return
    }
    accessory = this.hooks.create(data)
    if (!accessory) return
    this.accessories.set(device.id, accessory)
    this.bind(accessory, data)
    this.hooks.added(accessory)
    this.log.info(`Added Nest thermostat [Name]:${device.name}`)
  }

  bind(accessory, data) {
    const device = this.hooks.bind(accessory, data)
    device.onAccepted = (kind, fields) => this.applyAccepted(data.Id, kind, fields)
    this.devices.set(data.Id, device)
    device.notify()
  }

  /** Shows a change Vivint accepted right away; the stream confirms or corrects it. */
  applyAccepted(id, kind, fields) {
    const device = this.known.get(id)
    const changed = device && component(device, kind)
    if (!changed) return
    this.applyUpdate({ ...device, components: [{ ...changed, [kind]: { ...changed[kind], ...fields } }] }, false)
  }

  removeUnlisted(listed) {
    for (const id of [...this.known.keys()]) {
      if (!listed.has(id) && !this.accessories.has(id)) this.known.delete(id)
    }
    const missing = [...this.accessories.keys()].filter((id) => !listed.has(id))
    if (missing.length === 0) return
    if (listed.size === 0) {
      // Possibly a passing problem with the Nest account link: removing them would lose rooms and automations
      this.log.warn(`Vivint lists no thermostats at the moment; keeping ${missing.length} saved Nest thermostat(s) as "No Response". ` +
        'If you unlinked Nest from Vivint, remove them from the cached accessories in the Homebridge settings.')
      missing.forEach((id) => { if (this.devices.has(id)) this.devices.get(id).setStale(true) })
      return
    }
    missing.forEach((id) => this.remove(id))
  }

  remove(id) {
    this.known.delete(id)
    this.removeAccessory(id)
  }

  removeAccessory(id) {
    const accessory = this.accessories.get(id)
    if (!accessory) return
    this.accessories.delete(id)
    this.devices.delete(id)
    this.log.info(`Removing Nest thermostat '${accessory.displayName}'`)
    this.hooks.removed(accessory)
  }

  requestListing() {
    if (this.resyncTimer) return
    const wait = this.lastResync === undefined ? 0 : Math.max(0, this.lastResync + this.timings.resyncMs - Date.now())
    this.resyncTimer = setTimeout(() => {
      this.resyncTimer = null
      this.lastResync = Date.now()
      // Not connected: the next connection starts with a listing anyway
      if (this.stream) this.connect()
    }, wait)
  }
}

module.exports = { ClimateManager, DEVICE_CLASS_NAME }
