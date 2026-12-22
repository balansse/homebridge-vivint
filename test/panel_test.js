const assert = require('assert')
const Panel = require('../lib/accessories/panel.js')
const VivintDict = require('../lib/vivint_dictionary.json')
const { VivintApiError } = require('../lib/http.js')
const { VivintGrpcError, GRPC_STATUS, SECURITY_ARM_STATE } = require('../lib/vivint_grpc.js')

const Characteristic = {
  SecuritySystemCurrentState: { STAY_ARM: 0, AWAY_ARM: 1, NIGHT_ARM: 2, DISARMED: 3, ALARM_TRIGGERED: 4 },
  SecuritySystemTargetState: { STAY_ARM: 0, AWAY_ARM: 1, NIGHT_ARM: 2, DISARM: 3 },
  StatusLowBattery: { BATTERY_LEVEL_NORMAL: 0, BATTERY_LEVEL_LOW: 1 },
  BatteryLevel: 'BatteryLevel',
  On: 'On',
}

class MockChar {
  constructor(type) {
    this.type = type
    this.value = undefined
    this.handlers = {}
  }
  setProps() { return this }
  on(event, fn) {
    this.handlers[event] = fn
    return this
  }
  triggerGet() {
    return new Promise((resolve, reject) => {
      this.handlers.get((err, value) => (err ? reject(err) : resolve(value)))
    })
  }
  triggerSet(value) {
    return new Promise((resolve, reject) => {
      this.handlers.set(value, (err) => (err ? reject(err) : resolve()))
    })
  }
}

class MockService {
  constructor(displayName, subtype) {
    this.displayName = displayName
    this.subtype = subtype
    this.chars = new Map()
  }
  getCharacteristic(type) {
    if (!this.chars.has(type)) this.chars.set(type, new MockChar(type))
    return this.chars.get(type)
  }
  updateCharacteristic(type, value) {
    this.getCharacteristic(type).value = value
    return this
  }
}

const Service = {
  SecuritySystem: class SecuritySystem extends MockService {},
  Battery: class Battery extends MockService {},
  Switch: class Switch extends MockService {},
}

function makePanel({ data = {}, config = {}, vivintApi = {}, services = null } = {}) {
  const logs = []
  const log = Object.assign(() => {}, {
    debug: (...a) => logs.push(['debug', a.join(' ')]),
    info: (...a) => logs.push(['info', a.join(' ')]),
    warn: (...a) => logs.push(['warn', a.join(' ')]),
    error: (...a) => logs.push(['error', a.join(' ')]),
  })
  const secService = new Service.SecuritySystem('Panel')
  const accServices = services ? [secService, ...services] : [secService]
  const accessory = {
    context: { id: 1, name: 'Panel' },
    services: accServices,
    getService: (cls) => accServices.find((s) => s instanceof cls),
    getServiceById: (cls, subtype) => accServices.find((s) => s instanceof cls && s.subtype === subtype),
    addService: (svc) => { accServices.push(svc); return svc },
    removeService: (svc) => {
      const idx = accServices.indexOf(svc)
      if (idx !== -1) accServices.splice(idx, 1)
    },
  }
  const homebridge = { hap: { Service, Characteristic } }
  const fullData = { Id: 1, Name: 'Panel', Status: VivintDict.SecurityState.DISARMED, ...data }
  const panel = new Panel(accessory, fullData, config, log, homebridge, vivintApi)
  return { panel, accessory, secService, logs }
}

describe('Panel (gRPC security A3 & reboot switch F1)', function () {
  describe('gRPC arm/disarm (A3)', function () {
    it('arms Stay/Away and disarms via gRPC in OAuth mode on partition 1, caching vendor_device_id', async function () {
      const calls = []
      const { panel, secService } = makePanel({
        vivintApi: {
          isOAuth: true,
          panelId: 13,
          parId: 1,
          getSecurityState: async () => {
            calls.push(['GetSecurityState'])
            return { vendor_device_id: 'urn:vivint:panel:13:1', security_state: 'SECURITY_STATE_DISARMED' }
          },
          armSecurity: async (id, state) => { calls.push(['ArmSecurity', id, state]) },
          disarmSecurity: async (id) => { calls.push(['DisarmSecurity', id]) },
          setPanelState: async () => { throw new Error('REST should not be called') },
        },
      })

      const targetChar = secService.getCharacteristic(Characteristic.SecuritySystemTargetState)
      await targetChar.triggerSet(Characteristic.SecuritySystemTargetState.AWAY_ARM)
      panel.data.Status = VivintDict.SecurityState.ARMED_AWAY
      // Switching Away -> Stay must disarm first, then arm Stay, reusing cached vendor_device_id
      await targetChar.triggerSet(Characteristic.SecuritySystemTargetState.STAY_ARM)
      await targetChar.triggerSet(Characteristic.SecuritySystemTargetState.DISARM)

      assert.deepStrictEqual(calls, [
        ['GetSecurityState'],
        ['ArmSecurity', 'urn:vivint:panel:13:1', SECURITY_ARM_STATE.ARMED_AWAY],
        ['DisarmSecurity', 'urn:vivint:panel:13:1'],
        ['ArmSecurity', 'urn:vivint:panel:13:1', SECURITY_ARM_STATE.ARMED_STAY],
        ['DisarmSecurity', 'urn:vivint:panel:13:1'],
      ])
    })

    it('uses REST on non-primary partitions (parId != 1) and in legacy mode', async function () {
      const restCalls = []
      const { secService: sec2 } = makePanel({
        vivintApi: {
          isOAuth: true,
          panelId: 13,
          parId: 2,
          getSecurityState: async () => { throw new Error('gRPC should not be called on partition 2') },
          setPanelState: async (state) => { restCalls.push(['par2', state]) },
        },
      })
      await sec2.getCharacteristic(Characteristic.SecuritySystemTargetState)
        .triggerSet(Characteristic.SecuritySystemTargetState.STAY_ARM)

      const { secService: secLegacy } = makePanel({
        vivintApi: {
          isOAuth: false,
          panelId: 13,
          parId: 1,
          getSecurityState: async () => { throw new Error('gRPC should not be called in legacy mode') },
          setPanelState: async (state) => { restCalls.push(['legacy', state]) },
        },
      })
      await secLegacy.getCharacteristic(Characteristic.SecuritySystemTargetState)
        .triggerSet(Characteristic.SecuritySystemTargetState.AWAY_ARM)

      assert.deepStrictEqual(restCalls, [
        ['par2', VivintDict.SecurityState.ARMED_STAY],
        ['legacy', VivintDict.SecurityState.ARMED_AWAY],
      ])
    })

    it('falls back to REST only on gRPC UNIMPLEMENTED', async function () {
      const restCalls = []
      const { secService } = makePanel({
        vivintApi: {
          isOAuth: true,
          panelId: 13,
          parId: 1,
          getSecurityState: async () => ({ vendor_device_id: 'urn:vivint:panel:13:1' }),
          armSecurity: async () => { throw new VivintGrpcError('ArmSecurity', GRPC_STATUS.UNIMPLEMENTED, 'unsupported') },
          setPanelState: async (state) => { restCalls.push(state) },
        },
      })

      await secService.getCharacteristic(Characteristic.SecuritySystemTargetState)
        .triggerSet(Characteristic.SecuritySystemTargetState.AWAY_ARM)
      assert.deepStrictEqual(restCalls, [VivintDict.SecurityState.ARMED_AWAY])
    })

    it('does not fall back on non-UNIMPLEMENTED gRPC errors and clears cached id on NOT_FOUND', async function () {
      let lookups = 0
      let failNotFound = true
      const restCalls = []
      const { panel, secService } = makePanel({
        vivintApi: {
          isOAuth: true,
          panelId: 13,
          parId: 1,
          getSecurityState: async () => {
            lookups += 1
            return { vendor_device_id: `urn:vivint:panel:13:${lookups}` }
          },
          armSecurity: async () => {
            if (failNotFound) {
              failNotFound = false
              throw new VivintGrpcError('ArmSecurity', GRPC_STATUS.NOT_FOUND, 'stale id')
            }
            throw new VivintGrpcError('ArmSecurity', GRPC_STATUS.FAILED_PRECONDITION, 'door open')
          },
          setPanelState: async (state) => { restCalls.push(state) },
        },
      })

      const targetChar = secService.getCharacteristic(Characteristic.SecuritySystemTargetState)
      await assert.rejects(targetChar.triggerSet(Characteristic.SecuritySystemTargetState.AWAY_ARM), /NOT_FOUND/)
      assert.strictEqual(panel.securityServiceId, null, 'cached id cleared on NOT_FOUND')
      await assert.rejects(targetChar.triggerSet(Characteristic.SecuritySystemTargetState.AWAY_ARM), /FAILED_PRECONDITION/)
      assert.strictEqual(lookups, 2, 're-looked up vendor_device_id after NOT_FOUND')
      assert.strictEqual(restCalls.length, 0, 'never fell back to REST')
    })

    it('logs an OAuth hint when legacy REST arm/disarm fails with HTTP 500', async function () {
      const { secService, logs } = makePanel({
        vivintApi: {
          isOAuth: false,
          panelId: 13,
          parId: 1,
          setPanelState: async () => { throw new VivintApiError('PUT /armedstates failed: HTTP 500', { status: 500 }) },
        },
      })

      await assert.rejects(
        secService.getCharacteristic(Characteristic.SecuritySystemTargetState)
          .triggerSet(Characteristic.SecuritySystemTargetState.AWAY_ARM),
        /HTTP 500/
      )
      assert.ok(logs.some(([lvl, msg]) => lvl === 'warn' && msg.includes("authMethod") && msg.includes('oauth')))
    })
  })

  describe('already armed / re-arming', function () {
    const { ARMED_STAY, ARMED_AWAY, DISARMED } = VivintDict.SecurityState
    const setup = ({ local, remote, failures = 0 }) => {
      const states = []
      const made = makePanel({
        data: { Status: local },
        vivintApi: {
          isOAuth: false,
          renewSystemInfo: async () => {},
          deviceSnapshot: () => ({ Devices: [{ Id: 1, Status: remote }] }),
          setPanelState: async (state) => {
            states.push(state)
            if (state !== DISARMED && failures-- > 0) throw new VivintApiError('PUT failed: HTTP 502', { status: 502 })
          },
        },
      })
      made.panel.rearmRetryMs = 1
      const target = made.secService.getCharacteristic(Characteristic.SecuritySystemTargetState)
      return { ...made, states, target }
    }
    const { STAY_ARM } = Characteristic.SecuritySystemTargetState

    it('leaves the panel alone when Vivint confirms it is already armed as requested', async function () {
      const { states, target } = setup({ local: ARMED_STAY, remote: ARMED_STAY })
      await target.triggerSet(STAY_ARM)
      assert.deepStrictEqual(states, [])
    })

    it('still arms when the local state is outdated', async function () {
      const { states, target } = setup({ local: ARMED_STAY, remote: DISARMED })
      await target.triggerSet(STAY_ARM)
      assert.strictEqual(states[states.length - 1], ARMED_STAY)
    })

    it('retries once when re-arming fails after the disarm, then reports the error', async function () {
      const ok = setup({ local: ARMED_AWAY, remote: ARMED_AWAY, failures: 1 })
      await ok.target.triggerSet(STAY_ARM)
      assert.deepStrictEqual(ok.states, [DISARMED, ARMED_STAY, ARMED_STAY])

      const bad = setup({ local: ARMED_AWAY, remote: ARMED_AWAY, failures: 5 })
      await assert.rejects(bad.target.triggerSet(STAY_ARM), /HTTP 502/)
      assert.deepStrictEqual(bad.states, [DISARMED, ARMED_STAY, ARMED_STAY])
      assert.ok(bad.logs.some(([lvl, msg]) => lvl === 'error' && msg.includes('DISARMED but re-arming failed')))
    })
  })

  describe('momentary Reboot switch (F1, #148)', function () {
    it('omits the Reboot switch by default and removes a stale cached one in place', function () {
      const stale = new Service.Switch('Panel Reboot', 'reboot')
      const { panel, accessory } = makePanel({ config: {}, services: [stale] })
      assert.strictEqual(panel.rebootService, null)
      assert.strictEqual(accessory.getServiceById(Service.Switch, 'reboot'), undefined)
    })

    it('triggers rebootPanel() and resets itself off after rebootResetMs', async function () {
      let reboots = 0
      const { panel, accessory } = makePanel({
        config: { showPanelRebootSwitch: true },
        vivintApi: { rebootPanel: async () => { reboots += 1 } },
      })
      panel.rebootResetMs = 30
      assert.ok(panel.rebootService)
      assert.strictEqual(accessory.getServiceById(Service.Switch, 'reboot'), panel.rebootService)

      const onChar = panel.rebootService.getCharacteristic(Characteristic.On)
      assert.strictEqual(await onChar.triggerGet(), false)

      await onChar.triggerSet(true)
      assert.strictEqual(reboots, 1)
      assert.strictEqual(await onChar.triggerGet(), true)

      // Duplicate true while rebooting is ignored
      await onChar.triggerSet(true)
      assert.strictEqual(reboots, 1)

      await new Promise((r) => setTimeout(r, 60))
      assert.strictEqual(await onChar.triggerGet(), false)
      assert.strictEqual(onChar.value, false)

      // Turning off manually is a no-op
      await onChar.triggerSet(false)
      assert.strictEqual(reboots, 1)
      panel.destroy()
    })

    it('reports reboot failures to HomeKit and does not stay stuck ON', async function () {
      const { panel } = makePanel({
        config: { showPanelRebootSwitch: true },
        vivintApi: { rebootPanel: async () => { throw new VivintApiError('not admin', { status: 403 }) } },
      })
      const onChar = panel.rebootService.getCharacteristic(Characteristic.On)
      await assert.rejects(onChar.triggerSet(true), /not admin/)
      assert.strictEqual(await onChar.triggerGet(), false)
      panel.destroy()
    })
  })

  describe('momentary Trigger Alarm switch & Firmware Update switch (vivintpy parity)', function () {
    it('omits Trigger Alarm and Firmware Update switches by default and removes stale cached ones in place', function () {
      const staleAlarm = new Service.Switch('Panel Trigger Alarm', 'trigger-alarm')
      const staleUpdate = new Service.Switch('Panel Firmware Update', 'firmware-update')
      const { panel, accessory } = makePanel({ config: {}, services: [staleAlarm, staleUpdate] })
      assert.strictEqual(panel.triggerAlarmService, null)
      assert.strictEqual(panel.updateService, null)
      assert.strictEqual(accessory.getServiceById(Service.Switch, 'trigger-alarm'), undefined)
      assert.strictEqual(accessory.getServiceById(Service.Switch, 'firmware-update'), undefined)
    })

    it('triggers triggerAlarm() when showPanelTriggerAlarmSwitch is enabled and resets off', async function () {
      let triggered = 0
      const { panel, accessory } = makePanel({
        config: { showPanelTriggerAlarmSwitch: true },
        vivintApi: { triggerAlarm: async () => { triggered += 1 } },
      })
      panel.rebootResetMs = 30
      assert.strictEqual(accessory.getServiceById(Service.Switch, 'trigger-alarm'), panel.triggerAlarmService)
      const onChar = panel.triggerAlarmService.getCharacteristic(Characteristic.On)
      assert.strictEqual(await onChar.triggerGet(), false)

      await onChar.triggerSet(true)
      assert.strictEqual(triggered, 1)
      assert.strictEqual(await onChar.triggerGet(), true)

      await new Promise((r) => setTimeout(r, 60))
      assert.strictEqual(await onChar.triggerGet(), false)
      panel.destroy()
    })

    it('checks getSystemUpdate() and only installs when Available is true, reflecting SoftwareUpdateState', async function () {
      let updateCalls = 0
      let available = false
      const { panel } = makePanel({
        config: { showPanelUpdateSwitch: true },
        data: { Id: 1, Type: 'primary_touch_link_device', Status: 0, SoftwareUpdateState: 'Idle', CurrentSoftwareVersion: '3.25.0' },
        vivintApi: {
          getSystemUpdate: async () => ({ Available: available, AvailableSoftwareVersion: '3.26.0', CurrentSoftwareVersion: '3.25.0' }),
          updatePanelSoftware: async () => { updateCalls += 1 },
        },
      })
      panel.rebootResetMs = 30
      const onChar = panel.updateService.getCharacteristic(Characteristic.On)
      assert.strictEqual(await onChar.triggerGet(), false)

      // When up to date, does not call updatePanelSoftware
      await onChar.triggerSet(true)
      assert.strictEqual(updateCalls, 0)
      await new Promise((r) => setTimeout(r, 60))
      assert.strictEqual(await onChar.triggerGet(), false)

      // When update is available, starts installation
      available = true
      await onChar.triggerSet(true)
      assert.strictEqual(updateCalls, 1)
      await new Promise((r) => setTimeout(r, 60))

      // Reflects SoftwareUpdateState from panel patches
      panel.handlePatch({ Id: 1, SoftwareUpdateState: 'Downloading' })
      assert.strictEqual(await onChar.triggerGet(), true)
      assert.strictEqual(onChar.value, true)
      panel.handlePatch({ Id: 1, SoftwareUpdateState: 'Reboot Pending' })
      assert.strictEqual(await onChar.triggerGet(), false)
      panel.destroy()
    })
  })
})
