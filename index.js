var Service;

const PluginName = "@balansse/homebridge-vivint"
const PlatformName = "Vivint"
const VivintApiModule = require("./lib/vivint_api.js")
const DeviceSetModule = require("./lib/device_set.js")
const { describeError } = require("./lib/http.js")
const { ClimateManager, DEVICE_CLASS_NAME: CLIMATE_CLASS_NAME } = require("./lib/climate.js")
const PubNubSupervisor = require("./lib/pubnub_supervisor.js")
const { startWithRetry, StartupCancelled } = require("./lib/startup_retry.js")

module.exports = function (homebridge) {
  Service = homebridge.hap.Service;

  // Answers HomeKit reads with an error, so HomeKit shows "No Response" instead of stale values
  // while the platform could not start. One shared handler, so it can be removed again.
  function failGet(next) {
    next(new Error("Platform failed to initialize"))
  }

  function forEachCharacteristic(accessories, fn) {
    accessories.forEach((accessory) => {
      accessory.services
      .filter((service) => service.UUID !== Service.AccessoryInformation.UUID)
      .forEach((service) => service.characteristics.forEach(fn))
    })
  }

  // Make every characteristic of the given accessories report an error. Safe to call repeatedly.
  function setCatastrophe(accessories) {
    forEachCharacteristic(accessories, (characteristic) => {
      characteristic.removeListener('get', failGet)
      characteristic.on('get', failGet)
    })
  }

  // Undo setCatastrophe once a later startup attempt succeeds. Must run before the devices bind their own
  // 'get' handlers: HAP answers with the first handler that calls back.
  function clearCatastrophe(accessories) {
    forEachCharacteristic(accessories, (characteristic) => characteristic.removeListener('get', failGet))
  }

  function formatDelay(ms) {
    const secs = Math.round(ms / 1000)
    return secs % 60 === 0 ? `${secs / 60} minute${secs === 60 ? '' : 's'}` : `${secs} seconds`
  }

  class VivintPlatform {
    constructor(log, config, api) {
      this.log = log
      this.config = config || {}
      this.api = api
      this.cachedAccessories = []
      this.timers = []
      this.pubNub = null
      this.pubNubSupervisor = null
      this.deviceSet = null
      this.climate = null
      this.startup = null
      this.stopped = false

      if (this.config.videoProcessing === 'transcode') {
        log.warn("The 'videoProcessing: transcode' setting is no longer supported and is ignored: live view now always passes the camera's " +
          "H.264 video through unchanged. Remove it from the plugin config. (Recordings have their own 'hksvVideoProcessing' setting.)")
      } else if (this.config.videoProcessing !== undefined) {
        log.info("The 'videoProcessing' setting is no longer used and can be removed from the plugin config.")
      }

      if (!config || !config.refreshToken) {
        log.error("No refresh token configured. Open the plugin settings to log in to Vivint and generate one.")
        return
      }

      let config_apiLoginRefreshSecs = config.apiLoginRefreshSecs || 1200 // once per 20 minutes default

      const storagePath = api && api.user && typeof api.user.storagePath === 'function' ? api.user.storagePath() : null
      let VivintApi = VivintApiModule(config, log, { storagePath })
      // Shared by every attempt: a login stores the rotated refresh token here
      const creds = {refreshToken: config.refreshToken}

      const launched = new Promise((resolve) => api.on('didFinishLaunching', resolve))

      // Derive the panelId already recorded on cached accessories (if any) so multi-system accounts
      // do not accidentally switch panels if Vivint returns `u.system` in a different order across logins.
      const preferredPanelIdFromCache = () => {
        const counts = new Map()
        for (const acc of this.cachedAccessories) {
          const pid = acc && acc.context && acc.context.panelId
          if (pid !== undefined && pid !== null && `${pid}` !== '') {
            const key = `${pid}`
            counts.set(key, (counts.get(key) || 0) + 1)
          }
        }
        let best
        let bestCount = 0
        for (const [pid, count] of counts.entries()) {
          if (count > bestCount) {
            best = pid
            bestCount = count
          }
        }
        return best
      }

      // Login and PubNub connect are retried with backoff after errors a later attempt can fix (#204).
      // An invalid refresh token or a configuration error is final.
      const connect = async () => {
        const preferredPanelId = preferredPanelIdFromCache()
        const vivintApi = await VivintApi.login(creds, { preferredPanelId })
        if (this.stopped) throw new StartupCancelled()

        const snapshotDevices = (vivintApi.deviceSnapshot() && vivintApi.deviceSnapshot().Devices) || []
        const cachedForPanel = this.cachedAccessories.filter((acc) => {
          const pid = acc.context && acc.context.panelId !== undefined ? acc.context.panelId : vivintApi.defaultPanelId
          return `${pid}` === `${vivintApi.panelId}`
        })
        if (snapshotDevices.length === 0 && cachedForPanel.length > 0) {
          throw new Error(`Vivint returned an empty device list for panel ${vivintApi.panelId}; keeping ${cachedForPanel.length} cached accessories`)
        }

        const pubNub = await vivintApi.connectPubNub()
        if (this.stopped) {
          this.stopPubNub(pubNub)
          throw new StartupCancelled()
        }
        return { vivintApi, pubNub }
      }

      this.initialLoad = launched
        .then(() => {
          if (this.stopped) throw new StartupCancelled()
          this.startup = startWithRetry(connect, {
            shouldRetry: (error) => !(error instanceof VivintApiModule.VivintAuthError ||
              error instanceof VivintApiModule.VivintConfigError || error instanceof StartupCancelled),
            onRetry: (error, delayMs) => {
              log.error(`Could not connect to Vivint (${describeError(error)}). Retrying in ${formatDelay(delayMs)}.`)
              setCatastrophe(this.cachedAccessories)
            },
          })
          return this.startup.promise
        })
        .then(({ result: { vivintApi, pubNub }, attempts }) => {
          this.startup = null
          if (this.stopped) return this.stopPubNub(pubNub)
          if (attempts > 1) {
            log.info(`Connected to Vivint after ${attempts} attempts`)
            clearCatastrophe(this.cachedAccessories)
          }
          this.pubNub = pubNub
          // Runs once: it registers new accessories, so it is never retried
          this.bootstrap(vivintApi, pubNub, config_apiLoginRefreshSecs)
        })
        .catch((error) => {
          this.startup = null
          if (error instanceof StartupCancelled) return
          if (error instanceof VivintApiModule.VivintAuthError || error instanceof VivintApiModule.VivintConfigError) {
            log.error(error.message)
          } else {
            log.error("Error while bootstrapping accessories:", describeError(error))
          }
          setCatastrophe(this.cachedAccessories)
        })

      api.on('shutdown', () => this.shutdown())
    }

    bootstrap(vivintApi, pubNub, config_apiLoginRefreshSecs) {
      const log = this.log
      const config = this.config
      const api = this.api

      let DeviceSet = DeviceSetModule(config, log, homebridge, vivintApi)
      let deviceSet = new DeviceSet()
      this.deviceSet = deviceSet
      let cachedAccessories = this.cachedAccessories

      log.debug(JSON.stringify(vivintApi.deviceSnapshot(), undefined, 4))

      let snapshotDevices = vivintApi.deviceSnapshot().Devices || []
      let snapshotAccessories = snapshotDevices
          .filter((data) => data.Id)
          .map((deviceData) => {
            try {
              return DeviceSet.createDeviceAccessory(deviceData)
            } catch (err) {
              log.error(`Skipping device [ID]:${deviceData.Id} [Type]:${deviceData.Type} [Name]:${deviceData.Name} - could not create accessory:`, describeError(err))
              return null
            }
          })
          .filter((dvc) => dvc)

      //Cameras can be separate HomeKit accessories instead of part of the bridge. Homebridge doesn't cache those, so they
      //are created on every start, and cameras cached on the bridge are removed below.
      const unbridged = (acc) => config.unbridgeCameras === true && config.disableCameras !== true && acc.context.deviceClassName === 'Camera'
      let externalAccessories = snapshotAccessories.filter(unbridged)
      snapshotAccessories = snapshotAccessories.filter((acc) => !unbridged(acc))

      //Device ids are only unique within a panel. Accessories cached before panelId was recorded
      //belong to the first system on the account, which is the one older versions always used.
      const panelOf = (acc) => acc.context.panelId !== undefined ? acc.context.panelId : vivintApi.defaultPanelId
      let currentPanelCached = cachedAccessories.filter((acc) => `${panelOf(acc)}` === `${vivintApi.panelId}`)

      //Nest thermostats aren't in the snapshot: ClimateManager looks after them. It needs the OAuth login.
      let climateAccessories = vivintApi.isOAuth
          ? currentPanelCached.filter((acc) => acc.context.deviceClassName === CLIMATE_CLASS_NAME)
          : []

      //Remove stale/ignored accessories, and accessories of another panel
      let removedAccessories = cachedAccessories
          .filter((acc) => !climateAccessories.includes(acc))
          .filter((acc) => !currentPanelCached.includes(acc) || !snapshotAccessories.some((snap_acc) => snap_acc.context.id === acc.context.id))
      //Remove accessories that are handled differently (and previously enabled cameras if disabled now)
      let changedAccessories = currentPanelCached
          .filter((acc) => snapshotAccessories.some((snap_acc) => snap_acc.context.id === acc.context.id && snap_acc.context.deviceClassName !== acc.context.deviceClassName || config.disableCameras && acc.getService(Service.CameraRTPStreamManagement)))
      let removedAndChangedAccessories = removedAccessories.concat(changedAccessories)
      log.info(`Removing ${removedAndChangedAccessories.length} accessories`)
      api.unregisterPlatformAccessories(PluginName, PlatformName, removedAndChangedAccessories)

      //Adding new accessories
      let newAccessories = snapshotAccessories
          .filter((acc) => !currentPanelCached.some((cached_acc) => cached_acc.context.id === acc.context.id) || changedAccessories.some((changed_acc) => changed_acc.context.id === acc.context.id))
      log.info(`Adding ${newAccessories.length} accessories`)
      api.registerPlatformAccessories(PluginName, PlatformName, newAccessories)

      let keptAccessories = cachedAccessories.filter((el) => !removedAndChangedAccessories.includes(el) && !climateAccessories.includes(el))

      //Record the panel on accessories cached by older versions
      keptAccessories.forEach((acc) => {
        if (acc.context.panelId === undefined) acc.context.panelId = vivintApi.panelId
      })

      let boundAccessories = keptAccessories.concat(newAccessories)
      let failedAccessories = []
      boundAccessories.concat(externalAccessories).forEach((accessory) => {
        let data = snapshotDevices.find((snap_device) => snap_device.Id === accessory.context.id)
        try {
          deviceSet.bindAccessory(accessory, data)
        } catch (err) {
          log.error(`Could not set up accessory '${accessory.displayName}':`, describeError(err))
          setCatastrophe([accessory])
          failedAccessories.push(accessory)
        }
      })

      externalAccessories = externalAccessories.filter((acc) => !failedAccessories.includes(acc))
      if (externalAccessories.length > 0) {
        log.info(`Publishing ${externalAccessories.length} cameras as separate accessories. Add each one in the Home app with this bridge's setup code: ` +
          'Add Accessory > More options.')
        api.publishExternalAccessories(PluginName, externalAccessories)
      }

      //Persist panelId migrations and any services/controllers added or removed in place during bindAccessory
      //(such as HKSV recording services or doorbell services) right away instead of waiting for shutdown.
      if (boundAccessories.length > 0) {
        api.updatePlatformAccessories(boundAccessories)
      }

      if (vivintApi.isOAuth) this.startClimate(vivintApi, DeviceSet, climateAccessories)

      // Reconnects PubNub after it gives up retrying, and resubscribes if the stream goes quiet for too long
      const supervisor = new PubNubSupervisor(pubNub, [vivintApi.pubNubChannel()], log)
      this.pubNubSupervisor = supervisor
      pubNub.addListener({
        status: (statusEvent) => supervisor.handleStatus(statusEvent),
        message: (msg) => {
          supervisor.noteActivity()
          // A single malformed message must never break the real-time update stream
          try {
            let parsed = vivintApi.parsePubNub(msg.message)
            log.debug("Parsed PubNub message:", JSON.stringify(parsed, undefined, 4))
            deviceSet.handleMessage(parsed)
          } catch (err) {
            log.warn("Ignoring PubNub message that could not be processed:", describeError(err))
          }
        }
      })
      deviceSet.handleSnapshot(vivintApi.deviceSnapshot(), vivintApi.deviceSnapshotTs())

      // Once Vivint has declared the refresh token dead, only a new token and a restart can help: say so once and
      // stop calling the API. PubNub stays connected, so updates that still arrive are applied.
      let tokenRejected = false
      const onRefreshError = (what) => (err) => {
        if (!err || !err.permanent) return log.error(what, describeError(err))
        if (tokenRejected) return
        tokenRejected = true
        log.error(`${err.message} Until then, commands will fail and device states may be out of date.`)
      }

      //Refreshing the token
      this.timers.push(setInterval(() => {
        supervisor.check()
        if (tokenRejected) return
        vivintApi.renew()
          .then((vivintApi) => vivintApi.renewPanelLogin())
          .catch(onRefreshError("Error refreshing login info:"))
      }, config_apiLoginRefreshSecs * 1000))

      //Setting up the system info refresh to keep the notification stream active
      this.timers.push(setInterval(() => {
          if (tokenRejected) return
          vivintApi.renewSystemInfo()
            .then((vivintApi) => deviceSet.handleSnapshot(vivintApi.deviceSnapshot(), vivintApi.deviceSnapshotTs()))
            .catch(onRefreshError("Error getting system info:"))
      }, (config_apiLoginRefreshSecs / 20) * 1000))
    }

    /** Shows Nest thermostats, which come from a separate Vivint service. */
    startClimate(vivintApi, DeviceSet, cachedAccessories) {
      // No values until the service has sent them
      setCatastrophe(cachedAccessories)
      this.climate = new ClimateManager({
        vivintApi,
        config: this.config,
        log: this.log,
        cachedAccessories,
        hooks: {
          create: (data) => DeviceSet.createDeviceAccessory(data),
          bind: (accessory, data) => this.deviceSet.bindAccessory(accessory, data),
          restored: (accessory) => clearCatastrophe([accessory]),
          added: (accessory) => this.api.registerPlatformAccessories(PluginName, PlatformName, [accessory]),
          removed: (accessory) => {
            this.deviceSet.unbindAccessory(accessory)
            this.api.unregisterPlatformAccessories(PluginName, PlatformName, [accessory])
          },
        },
      })
      this.climate.start()
    }

    shutdown() {
      this.stopped = true
      if (this.startup) this.startup.cancel()
      this.timers.forEach((t) => clearInterval(t))
      this.timers = []
      if (this.climate) this.climate.destroy()
      if (this.deviceSet) this.deviceSet.destroy()
      if (this.pubNubSupervisor) this.pubNubSupervisor.destroy()
      if (this.pubNub) this.stopPubNub(this.pubNub)
    }

    stopPubNub(pubNub) {
      try {
        pubNub.unsubscribeAll()
        pubNub.stop()
      } catch (err) {
        this.log.debug("Error stopping PubNub:", describeError(err))
      }
    }

    configureAccessory(accessory) {
      this.cachedAccessories.push(accessory)
    }
  }

  homebridge.registerPlatform(PluginName, PlatformName, VivintPlatform)
};
