const Device = require('../device.js')
const VivintDict = require("../vivint_dictionary.json")
const SanitizeName = require('../sanitize_name.js')
const { describeError, VivintApiError } = require('../http.js')
const { VivintGrpcError, GRPC_STATUS, SECURITY_ARM_STATE } = require('../vivint_grpc.js')

const GRPC_ARM_STATES = {
  [VivintDict.SecurityState.ARMED_STAY]: SECURITY_ARM_STATE.ARMED_STAY,
  [VivintDict.SecurityState.ARMED_AWAY]: SECURITY_ARM_STATE.ARMED_AWAY,
}

const REBOOT_SWITCH_SUBTYPE = 'reboot'
const DEFAULT_REBOOT_RESET_MS = 1000

class Panel extends Device {
    constructor(accessory, data, config, log, homebridge, vivintApi) {
        super(accessory, data, config, log, homebridge, vivintApi)

      this.log = log
      this.service = accessory.getService(this.Service.SecuritySystem)
      // Cached securityprotobuf.v1.Security vendor_device_id once looked up (ported from natekspencer/vivintpy)
      this.securityServiceId = null
      this.rebooting = false
      this.rebootResetTimer = null
      this.rebootResetMs = DEFAULT_REBOOT_RESET_MS

      this.VIVINT_TO_HOMEKIT = {
        [VivintDict.SecurityState.DISARMED]:                  this.Characteristic.SecuritySystemCurrentState.DISARMED,
        [VivintDict.SecurityState.ARMING_AWAY_IN_EXIT_DELAY]: this.Characteristic.SecuritySystemCurrentState.AWAY_ARM,
        [VivintDict.SecurityState.ARMING_STAY_IN_EXIT_DELAY]: this.Characteristic.SecuritySystemCurrentState.STAY_ARM,
        [VivintDict.SecurityState.ARMED_STAY]:                this.Characteristic.SecuritySystemCurrentState.STAY_ARM,
        [VivintDict.SecurityState.ARMED_AWAY]:                this.Characteristic.SecuritySystemCurrentState.AWAY_ARM,
        [VivintDict.SecurityState.ARMED_STAY_IN_ENTRY_DELAY]: this.Characteristic.SecuritySystemCurrentState.STAY_ARM,
        [VivintDict.SecurityState.ARMED_AWAY_IN_ENTRY_DELAY]: this.Characteristic.SecuritySystemCurrentState.AWAY_ARM,
        [VivintDict.SecurityState.ALARM]:                     this.Characteristic.SecuritySystemCurrentState.ALARM_TRIGGERED,
        [VivintDict.SecurityState.ALARM_FIRE]:                this.Characteristic.SecuritySystemCurrentState.ALARM_TRIGGERED,
        [VivintDict.SecurityState.DISABLED]:                  this.Characteristic.SecuritySystemCurrentState.DISARMED,
        [VivintDict.SecurityState.WALK_TEST]:                 this.Characteristic.SecuritySystemCurrentState.DISARMED
      };

      this.HOMEKIT_TO_VIVINT = {
        [this.Characteristic.SecuritySystemTargetState.DISARM]: VivintDict.SecurityState.DISARMED,
        [this.Characteristic.SecuritySystemTargetState.STAY_ARM]: VivintDict.SecurityState.ARMED_STAY,
        [this.Characteristic.SecuritySystemTargetState.AWAY_ARM]: VivintDict.SecurityState.ARMED_AWAY
      };

      this.VALID_CURRENT_STATE_VALUES = [
        this.Characteristic.SecuritySystemCurrentState.STAY_ARM,
        this.Characteristic.SecuritySystemCurrentState.AWAY_ARM,
        this.Characteristic.SecuritySystemCurrentState.DISARMED,
        this.Characteristic.SecuritySystemCurrentState.ALARM_TRIGGERED
      ];

      this.VALID_TARGET_STATE_VALUES = [
          this.Characteristic.SecuritySystemTargetState.STAY_ARM,
          this.Characteristic.SecuritySystemTargetState.AWAY_ARM,
          this.Characteristic.SecuritySystemTargetState.DISARM
      ];

      this.service
        .getCharacteristic(this.Characteristic.SecuritySystemCurrentState)
        .setProps({ validValues: this.VALID_CURRENT_STATE_VALUES })
        .on('get', async callback => this.getCurrentState(callback))

      this.service
        .getCharacteristic(this.Characteristic.SecuritySystemTargetState)
        .setProps({ validValues: this.VALID_TARGET_STATE_VALUES })
        //.on('get', async callback => this.getTargetState(callback))
        .on('set', async (state, callback) => this.setTargetState(state, callback))

      // Opt-in momentary Reboot switch (#148), added or removed in place without re-creating the Panel accessory
      this.configureRebootSwitch(accessory)

      //this.notify()
    }

    configureRebootSwitch(accessory) {
      const existing = typeof accessory.getServiceById === 'function'
        ? accessory.getServiceById(this.Service.Switch, REBOOT_SWITCH_SUBTYPE)
        : null
      if (this.config && this.config.showPanelRebootSwitch === true) {
        const sanitizedName = SanitizeName.sanitizeDeviceName(accessory.context.name, accessory.context.id)
        this.rebootService = existing || accessory.addService(new this.Service.Switch(`${sanitizedName} Reboot`, REBOOT_SWITCH_SUBTYPE))
        this.rebootService
          .getCharacteristic(this.Characteristic.On)
          .on('get', (callback) => callback(null, Boolean(this.rebooting)))
          .on('set', async (value, callback) => this.setRebootSwitch(value, callback))
        this.rebootService.updateCharacteristic(this.Characteristic.On, false)
      } else {
        if (existing && typeof accessory.removeService === 'function') {
          accessory.removeService(existing)
        }
        this.rebootService = null
      }
    }

    async setRebootSwitch(value, callback) {
      if (!value || this.rebooting) {
        return callback()
      }
      this.rebooting = true
      try {
        await this.vivintApi.rebootPanel()
        this.log.info(`Rebooting Vivint panel [${this.name}]`)
        callback()
        if (this.rebootResetTimer) clearTimeout(this.rebootResetTimer)
        this.rebootResetTimer = setTimeout(() => {
          this.rebootResetTimer = null
          this.rebooting = false
          if (this.rebootService) {
            this.rebootService.updateCharacteristic(this.Characteristic.On, false)
          }
        }, this.rebootResetMs)
      } catch (err) {
        this.rebooting = false
        this.log.error('Failure rebooting panel:', describeError(err))
        callback(new Error(`An error occurred while rebooting the panel: ${describeError(err)}`))
      }
    }

    destroy() {
      super.destroy()
      if (this.rebootResetTimer) {
        clearTimeout(this.rebootResetTimer)
        this.rebootResetTimer = null
      }
      this.rebooting = false
    }

    getPanelState() {
      return this.VIVINT_TO_HOMEKIT[this.data.Status];
    }

    async getCurrentState(callback) {
      return callback(null, this.getPanelState())
    }

    // async getTargetState(callback) {
    //   return callback(null, this.service.getCharacteristic(this.Characteristic.SecuritySystemTargetState).value);
    // }

    async setVivintPanelState(vivintState) {
      // In OAuth mode on partition 1, arm/disarm through Vivint's gRPC security service (matching vivintpy PR #424)
      // and fall back to the legacy armedstates endpoint only on gRPC UNIMPLEMENTED.
      const isPrimaryPartition = this.vivintApi.parId === undefined || Number(this.vivintApi.parId) === 1
      const canUseGrpc = Boolean(this.vivintApi.isOAuth) && isPrimaryPartition &&
        (vivintState === VivintDict.SecurityState.DISARMED || GRPC_ARM_STATES[vivintState] !== undefined)

      if (canUseGrpc) {
        try {
          if (!this.securityServiceId) {
            const state = await this.vivintApi.getSecurityState()
            if (!state || !state.vendor_device_id) {
              throw new VivintApiError(`The security service didn't return an id for ${this.name}`)
            }
            this.securityServiceId = state.vendor_device_id
          }
          if (vivintState === VivintDict.SecurityState.DISARMED) {
            await this.vivintApi.disarmSecurity(this.securityServiceId)
          } else {
            await this.vivintApi.armSecurity(this.securityServiceId, GRPC_ARM_STATES[vivintState])
          }
          return
        } catch (err) {
          if (err instanceof VivintGrpcError && err.grpcCode === GRPC_STATUS.UNIMPLEMENTED) {
            this.log.debug(`${err.method} isn't supported for panel ${this.name}, falling back to legacy armedstates endpoint`)
          } else {
            if (err instanceof VivintGrpcError && err.grpcCode === GRPC_STATUS.NOT_FOUND) {
              this.securityServiceId = null
            }
            throw err
          }
        }
      }

      try {
        await this.vivintApi.setPanelState(vivintState)
      } catch (err) {
        if (!this.vivintApi.isOAuth && err instanceof VivintApiError && err.status === 500) {
          this.log.warn("The legacy Vivint arm/disarm endpoint returned HTTP 500. If Vivint retired it, switch 'authMethod' to 'oauth' and generate a new OAuth refresh token in the plugin settings to use Vivint's gRPC security service.")
        }
        throw err
      }
    }

    async setTargetState(targetState, callback) {
      let vivintState = this.HOMEKIT_TO_VIVINT[targetState]
      let disarmedFirst = false

      try {
        //Vivint does not support changing from Stay to Away and vice versa when armed so we need to disarm first
        if (targetState !== this.Characteristic.SecuritySystemTargetState.DISARM &&
          this.getPanelState() !== undefined &&
          this.getPanelState() !== this.Characteristic.SecuritySystemCurrentState.DISARMED) {
            await this.setVivintPanelState(this.HOMEKIT_TO_VIVINT[this.Characteristic.SecuritySystemTargetState.DISARM])
            disarmedFirst = true
        }

        await this.setVivintPanelState(vivintState)
        callback()
      }
      catch (err) {
        if (disarmedFirst) {
          this.log.error("Failure setting panel state - the system was DISARMED but re-arming failed:", describeError(err))
        } else {
          this.log.error("Failure setting panel state:", describeError(err))
        }
        callback(new Error(`An error occurred while setting the panel state: ${describeError(err)}`))
      }
    }

    notify(){
      super.notify()
      if (this.service) {
        let state = this.getPanelState()
        if (state !== undefined) {
          this.service.updateCharacteristic(this.Characteristic.SecuritySystemCurrentState, state)
          // ALARM_TRIGGERED is not a valid target state; keep the armed target while the alarm sounds
          if (state !== this.Characteristic.SecuritySystemCurrentState.ALARM_TRIGGERED) {
            this.service.updateCharacteristic(this.Characteristic.SecuritySystemTargetState, state)
          }
        }
      }
    }

    static appliesTo(data) {
      return data.Type == VivintDict.PanelDeviceType.Panel
    }

    static inferCategory(data, Categories) {
      return Categories.SECURITY_SYSTEM
    }

    static addServices(accessory, Service) {
        super.addServices(accessory, Service)
        const sanitizedName = SanitizeName.sanitizeDeviceName(accessory.context.name, accessory.context.id)
        accessory.addService(new Service.SecuritySystem(sanitizedName))
    }
  }

  module.exports = Panel
