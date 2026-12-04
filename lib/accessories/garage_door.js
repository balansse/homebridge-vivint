const Device = require('../device.js')
const VivintDict = require("../vivint_dictionary.json")
const SanitizeName = require('../sanitize_name.js')
const { describeError, VivintApiError } = require('../http.js')
const { VivintGrpcError, GRPC_STATUS } = require('../vivint_grpc.js')

class GarageDoor extends Device {
    constructor(accessory, data, config, log, homebridge, vivintApi) {
        super(accessory, data, config, log, homebridge, vivintApi)
      this.service = accessory.getService(this.Service.GarageDoorOpener)
      // Cached garageprotobuf.v1.Garage vendor_device_id once looked up (ported from natekspencer/vivintpy)
      this.vendorDeviceId = null

      this.service
        .getCharacteristic(this.Characteristic.CurrentDoorState)
        .on('get', (callback) => callback(null, this.getGarageDoorCurrentState()));

      this.service
        .getCharacteristic(this.Characteristic.TargetDoorState)
        .on('get', (callback) => callback(null, this.getGarageDoorTargetState()))
        .on('set', async (state, callback) => this.setTargetState(state, callback))

      this.notify()
    }

    async getVendorDeviceId() {
      if (this.vendorDeviceId) return this.vendorDeviceId

      const doors = await this.vivintApi.getGarageDoors()
      const listing = doors.length > 0
        ? doors.map((d) => `${d.vendor_device_id} (${d.name})`).join(', ')
        : 'no doors'
      this.log.debug(`Garage service lists ${listing}`)

      const suffix = `:${this.vivintApi.panelId}:${this.id}`
      const byId = doors.filter((d) => typeof d.vendor_device_id === 'string' && d.vendor_device_id.endsWith(suffix))
      if (byId.length === 1) {
        this.vendorDeviceId = byId[0].vendor_device_id
        return this.vendorDeviceId
      }

      const rawName = ((this.data && this.data.Name) || '').trim().toLowerCase()
      const sanitizedName = (this.name || '').trim().toLowerCase()
      const candidates = rawName && sanitizedName && rawName !== sanitizedName
        ? [rawName, sanitizedName]
        : [rawName || sanitizedName].filter(Boolean)

      for (const candidate of candidates) {
        const byName = doors.filter((d) => typeof d.name === 'string' && d.name.trim().toLowerCase() === candidate)
        if (byName.length === 1) {
          this.vendorDeviceId = byName[0].vendor_device_id
          return this.vendorDeviceId
        }
      }

      const label = (this.data && this.data.Name) || this.name
      throw new VivintApiError(`The garage service doesn't list a door matching ${label} (${this.id})`)
    }

    async setTargetState(targetState, callback) {
      const isClose = targetState == this.Characteristic.TargetDoorState.CLOSED
      const targetVivintState = isClose ?
        VivintDict.GarageDoorStates.Closing : VivintDict.GarageDoorStates.Opening

      if (this.vivintApi.isOAuth) {
        try {
          const vendorDeviceId = await this.getVendorDeviceId()
          if (isClose) {
            await this.vivintApi.closeGarageDoor(vendorDeviceId)
          } else {
            await this.vivintApi.openGarageDoor(vendorDeviceId)
          }
          callback()
          return
        } catch (err) {
          if (err instanceof VivintGrpcError && err.grpcCode === GRPC_STATUS.UNIMPLEMENTED) {
            this.log.debug(`${err.method} isn't supported for garage door ${this.id}, falling back to legacy door endpoint`)
          } else {
            if (err instanceof VivintGrpcError && err.grpcCode === GRPC_STATUS.NOT_FOUND) {
              this.vendorDeviceId = null
            }
            this.log.error("Failure setting garage door state:", describeError(err))
            callback(new Error(`An error occurred while setting the garage door state: ${describeError(err)}`))
            return
          }
        }
      }

      try {
        await this.vivintApi.setGarageDoorState(this.id, targetVivintState)
        callback()
      }
      catch (err) {
        this.log.error("Failure setting garage door state:", describeError(err))
        if (!this.vivintApi.isOAuth && err instanceof VivintApiError && err.status === 500) {
          this.log.warn("Vivint retired the legacy garage door endpoint (HTTP 500). Switch 'authMethod' to 'oauth' and generate a new OAuth refresh token in the plugin settings to control garage doors (#186).")
        }
        callback(new Error(`An error occurred while setting the garage door state: ${describeError(err)}`))
      }
    }

    getGarageDoorCurrentState() {
      switch(this.data.Status){
        case VivintDict.GarageDoorStates.Unknown: // unknown state but this eliminates double notification
        case VivintDict.GarageDoorStates.Closed:
          return this.Characteristic.CurrentDoorState.CLOSED

        case VivintDict.GarageDoorStates.Closing:
          return this.Characteristic.CurrentDoorState.CLOSING

        case VivintDict.GarageDoorStates.Opening:
          return this.Characteristic.CurrentDoorState.OPENING

        case VivintDict.GarageDoorStates.Opened:
          return this.Characteristic.CurrentDoorState.OPEN

        default:
          return this.Characteristic.CurrentDoorState.STOPPED
      }
    }

    getGarageDoorTargetState() {
      switch(this.data.Status){
        case VivintDict.GarageDoorStates.Opening:
        case VivintDict.GarageDoorStates.Opened:
          return this.Characteristic.TargetDoorState.OPEN

        case VivintDict.GarageDoorStates.Unknown: // unknown state but this eliminates double notification
        case VivintDict.GarageDoorStates.Closed:
        case VivintDict.GarageDoorStates.Closing:
        default:
          return this.Characteristic.TargetDoorState.CLOSED
      }
    }

    notify() {
      super.notify()
      if (this.service) {
        this.service.updateCharacteristic(this.Characteristic.CurrentDoorState, this.getGarageDoorCurrentState())
        this.service.updateCharacteristic(this.Characteristic.TargetDoorState, this.getGarageDoorTargetState())
      }
    }

    static appliesTo(data) {
      return data.Type == VivintDict.PanelDeviceType.GarageDoor
    }

    static inferCategory(data, Categories) {
      return Categories.GARAGE_DOOR_OPENER
    }

    static addServices(accessory, Service) {
        const sanitizedName = SanitizeName.sanitizeDeviceName(accessory.context.name, accessory.context.id)
        accessory.addService(new Service.GarageDoorOpener(sanitizedName))
    }
  }

module.exports = GarageDoor
