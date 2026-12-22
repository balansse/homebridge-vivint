const assert = require('assert')
const DeviceSetModule = require('../lib/device_set.js')
const VivintDict = require('../lib/vivint_dictionary.json')

// ---------------------------------------------------------------------------
// Minimal Homebridge / HAP mocks
// ---------------------------------------------------------------------------

class MockCharacteristic {
  constructor(type) {
    this.type = type
    this.value = undefined
    this.props = {}
    this.handlers = {}
  }
  on(event, fn) {
    this.handlers[event] = fn
    return this
  }
  setProps(props) {
    Object.assign(this.props, props)
    return this
  }
  // Invoke the registered legacy 'get' handler and resolve with its value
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
    this.characteristics = new Map()
  }
  getCharacteristic(type) {
    if (!this.characteristics.has(type)) this.characteristics.set(type, new MockCharacteristic(type))
    return this.characteristics.get(type)
  }
  setCharacteristic(type, value) {
    this.getCharacteristic(type).value = value
    return this
  }
  updateCharacteristic(type, value) {
    this.getCharacteristic(type).value = value
    return this
  }
  valueOf(type) {
    return this.getCharacteristic(type).value
  }
}

const Service = {}
for (const name of ['AccessoryInformation', 'Battery', 'ContactSensor', 'MotionSensor',
  'OccupancySensor', 'SmokeSensor', 'CarbonMonoxideSensor', 'LeakSensor', 'LockMechanism', 'SecuritySystem', 'Switch', 'Thermostat', 'Fan']) {
  Service[name] = class extends MockService {}
  Object.defineProperty(Service[name], 'name', { value: name })
}

class MockPlatformAccessory {
  constructor(displayName, uuid, category) {
    this.displayName = displayName
    this.UUID = uuid
    this.category = category
    this.context = {}
    this.services = [new Service.AccessoryInformation(displayName)]
  }
  addService(service) {
    this.services.push(service)
    return service
  }
  getService(ServiceClass) {
    return this.services.find((s) => s instanceof ServiceClass)
  }
  getServiceById(ServiceClass, subtype) {
    return this.services.find((s) => s instanceof ServiceClass && s.subtype === subtype)
  }
  removeService(service) {
    const idx = this.services.indexOf(service)
    if (idx !== -1) this.services.splice(idx, 1)
  }
}

// Values mirror HAP-NodeJS constants
const Characteristic = {
  Manufacturer: { name: 'Manufacturer' },
  Model: { name: 'Model' },
  SerialNumber: { name: 'SerialNumber' },
  FirmwareRevision: { name: 'FirmwareRevision' },
  BatteryLevel: { name: 'BatteryLevel' },
  ChargingState: { name: 'ChargingState', NOT_CHARGING: 0, CHARGING: 1, NOT_CHARGEABLE: 2 },
  StatusLowBattery: { name: 'StatusLowBattery', BATTERY_LEVEL_NORMAL: 0, BATTERY_LEVEL_LOW: 1 },
  StatusTampered: { name: 'StatusTampered', NOT_TAMPERED: 0, TAMPERED: 1 },
  ContactSensorState: { name: 'ContactSensorState', CONTACT_DETECTED: 0, CONTACT_NOT_DETECTED: 1 },
  MotionDetected: { name: 'MotionDetected' },
  SmokeDetected: { name: 'SmokeDetected', SMOKE_NOT_DETECTED: 0, SMOKE_DETECTED: 1 },
  CarbonMonoxideDetected: { name: 'CarbonMonoxideDetected', CO_LEVELS_NORMAL: 0, CO_LEVELS_ABNORMAL: 1 },
  LeakDetected: { name: 'LeakDetected', LEAK_NOT_DETECTED: 0, LEAK_DETECTED: 1 },
  OccupancyDetected: { name: 'OccupancyDetected', OCCUPANCY_NOT_DETECTED: 0, OCCUPANCY_DETECTED: 1 },
  On: { name: 'On' },
  LockCurrentState: { name: 'LockCurrentState', UNSECURED: 0, SECURED: 1, JAMMED: 2, UNKNOWN: 3 },
  LockTargetState: { name: 'LockTargetState', UNSECURED: 0, SECURED: 1 },
  SecuritySystemCurrentState: { name: 'SecuritySystemCurrentState', STAY_ARM: 0, AWAY_ARM: 1, NIGHT_ARM: 2, DISARMED: 3, ALARM_TRIGGERED: 4 },
  SecuritySystemTargetState: { name: 'SecuritySystemTargetState', STAY_ARM: 0, AWAY_ARM: 1, NIGHT_ARM: 2, DISARM: 3 },
  CurrentHeatingCoolingState: { name: 'CurrentHeatingCoolingState', OFF: 0, HEAT: 1, COOL: 2 },
  TargetHeatingCoolingState: { name: 'TargetHeatingCoolingState', OFF: 0, HEAT: 1, COOL: 2, AUTO: 3 },
  CurrentTemperature: { name: 'CurrentTemperature' },
  TargetTemperature: { name: 'TargetTemperature' },
  CurrentRelativeHumidity: { name: 'CurrentRelativeHumidity' },
  CoolingThresholdTemperature: { name: 'CoolingThresholdTemperature' },
  HeatingThresholdTemperature: { name: 'HeatingThresholdTemperature' },
  TemperatureDisplayUnits: { name: 'TemperatureDisplayUnits', CELSIUS: 0, FAHRENHEIT: 1 },
}

const Categories = { OTHER: 1, SECURITY_SYSTEM: 11, DOOR_LOCK: 6, DOOR: 12, WINDOW: 13, SENSOR: 10, THERMOSTAT: 9, IP_CAMERA: 17, VIDEO_DOORBELL: 18 }

const MockHomebridge = {
  platformAccessory: MockPlatformAccessory,
  hap: {
    uuid: { generate: (input) => `uuid:${input}` },
    Service,
    Characteristic,
    Categories,
    Accessory: { Categories },
  },
}

const silentLog = Object.assign(() => {}, { debug() {}, info() {}, warn() {}, error() {} })

const PANEL_ID = 1
const mockVivintApi = {
  panelId: 99,
  getDictionaryKeyByValue: (dict, value) => Object.keys(dict).find((k) => dict[k] === value),
}

// ---------------------------------------------------------------------------
// Fixtures (current Vivint API format, after parsePubNub/mapObject)
// ---------------------------------------------------------------------------

const panelData = () => ({ Id: PANEL_ID, Type: VivintDict.PanelDeviceType.Panel, Name: 'Panel' })

const windowSensorData = () => ({
  Id: 42,
  Type: VivintDict.PanelDeviceType.WirelessSensor,
  EquipmentCode: VivintDict.EquipmentCode.DW10_THIN_DOOR_WINDOW,
  Name: 'Basement Shop Window',
  SerialNumber: 192977,
  SerialNumber32Bit: 16970193,
  Status: false,
  LowBattery: false,
  Tamper: false,
})

const doorSensorData = () => ({
  Id: 28,
  Type: VivintDict.PanelDeviceType.WirelessSensor,
  EquipmentCode: VivintDict.EquipmentCode.DW10_THIN_DOOR_WINDOW,
  Name: 'Back Door',
  Status: false,
})

const motionSensorData = () => ({
  Id: 45,
  Type: VivintDict.PanelDeviceType.WirelessSensor,
  EquipmentCode: VivintDict.EquipmentCode.PIR1_MOTION,
  Name: 'Family Room Motion Sensor',
  Status: false,
})

const doorLockData = () => ({
  Id: 24,
  Type: VivintDict.PanelDeviceType.DoorLock,
  Name: 'Front Door',
  Status: true,
  BatteryLevel: 50,
})

const snapshotTs = '2018-06-16T06:59:00.000000'
const earlierTs = '2018-06-16T06:58:00.999999'
const laterTs = '2018-06-16T06:59:09.198000'

// ---------------------------------------------------------------------------

describe('DeviceSet', function () {
  let DeviceSet

  const build = (devices, { config = {}, securityStatus = VivintDict.SecurityState.DISARMED } = {}) => {
    DeviceSet = DeviceSetModule(config, silentLog, MockHomebridge, mockVivintApi)
    const deviceSet = new DeviceSet()
    devices.forEach((data) => {
      const accessory = DeviceSet.createDeviceAccessory(data)
      if (accessory) deviceSet.bindAccessory(accessory, data)
    })
    deviceSet.handleSnapshot({ Status: securityStatus, Devices: devices }, snapshotTs)
    return deviceSet
  }

  const contactState = (device) => device.service.valueOf(Characteristic.ContactSensorState)

  describe('.createDeviceAccessory', function () {
    beforeEach(() => {
      DeviceSet = DeviceSetModule({}, silentLog, MockHomebridge, mockVivintApi)
    })

    it('creates a contact sensor accessory with category inferred from its name', function () {
      const accessory = DeviceSet.createDeviceAccessory(windowSensorData())
      assert.strictEqual(accessory.context.deviceClassName, 'ContactSensor')
      assert.strictEqual(accessory.context.id, 42)
      assert.strictEqual(accessory.category, Categories.WINDOW)
      assert.ok(accessory.getService(Service.ContactSensor))
      assert.ok(accessory.getService(Service.Battery))

      const info = accessory.getService(Service.AccessoryInformation)
      assert.strictEqual(info.valueOf(Characteristic.Manufacturer), 'Vivint')
      assert.strictEqual(info.valueOf(Characteristic.Model), 'DW10_THIN_DOOR_WINDOW')
      assert.strictEqual(info.valueOf(Characteristic.SerialNumber), '0102f1d1:0002f1d1:42')
    })

    it('categorizes doors and locks', function () {
      assert.strictEqual(DeviceSet.createDeviceAccessory(doorSensorData()).category, Categories.DOOR)
      assert.strictEqual(DeviceSet.createDeviceAccessory(doorLockData()).category, Categories.DOOR_LOCK)
    })

    it('sanitizes device names and names unnamed devices', function () {
      const named = DeviceSet.createDeviceAccessory({ ...doorSensorData(), Name: ' Back Door! (Main) ' })
      assert.strictEqual(named.context.name, 'Back Door Main')

      const unnamed = DeviceSet.createDeviceAccessory({ ...doorSensorData(), Name: '' })
      assert.strictEqual(unnamed.context.name, 'Unnamed device ID28')
    })

    it('returns null for unsupported and irrelevant device types', function () {
      assert.strictEqual(DeviceSet.createDeviceAccessory({ Id: 7, Type: 'some_future_device', Name: 'X' }), null)
      assert.strictEqual(DeviceSet.createDeviceAccessory({ Id: 8, Type: 'keyfob_device', Name: 'Fob' }), null)
    })

    it('ignores Nest entries quietly instead of logging them as unsupported (#176)', function () {
      const lines = []
      const log = Object.assign(() => {}, { debug() {}, info: (...a) => lines.push(a.join(' ')), warn() {}, error() {} })
      DeviceSet = DeviceSetModule({}, log, MockHomebridge, mockVivintApi)
      assert.strictEqual(DeviceSet.createDeviceAccessory({ Id: 85, Type: 'nest' }), null)
      assert.strictEqual(DeviceSet.createDeviceAccessory({ Id: 86, Type: 'hvac_control' }), null)
      assert.strictEqual(DeviceSet.createDeviceAccessory({ Id: 7, Type: 'some_future_device', Name: 'X' }), null)
      assert.deepStrictEqual(lines.map((l) => /\[ID\]:(\d+)/.exec(l)[1]), ['7'], 'only the unknown type is reported')
    })

    it('honours ignoreDeviceTypes by type, equipment code and id', function () {
      for (const ignored of [VivintDict.PanelDeviceType.WirelessSensor, `${VivintDict.EquipmentCode.DW10_THIN_DOOR_WINDOW}`, '42']) {
        DeviceSet = DeviceSetModule({ ignoreDeviceTypes: [ignored] }, silentLog, MockHomebridge, mockVivintApi)
        assert.strictEqual(DeviceSet.createDeviceAccessory(windowSensorData()), null, `ignore ${ignored}`)
      }
    })

    describe('wireless sensor classification by equipment code', function () {
      const sensor = (code, Id = 80) => ({
        Id, Type: VivintDict.PanelDeviceType.WirelessSensor, EquipmentCode: code, Name: `Sensor ${code}`, Status: false,
      })
      const EC = VivintDict.EquipmentCode

      // #144 / #172: these were claimed by ContactSensor, which is checked first
      for (const [code, className, ServiceClass] of [
        [EC.APOLLO_COMBO_SMOKE, 'SmokeSensor', 'SmokeSensor'],
        [EC.APOLLO_COMBO_CO, 'CarbonMonoxideSensor', 'CarbonMonoxideSensor'],
        [EC.PIR3_MOTION, 'MotionSensor', 'MotionSensor'],
      ]) {
        it(`maps equipment code ${code} to ${className}`, function () {
          const accessory = DeviceSet.createDeviceAccessory(sensor(code))
          assert.strictEqual(accessory.context.deviceClassName, className)
          assert.ok(accessory.getService(Service[ServiceClass]), `has ${ServiceClass} service`)
          assert.ok(!accessory.getService(Service.ContactSensor), 'no ContactSensor service')
        })
      }

      for (const code of [EC.EXISTING_HEAT, EC.EXISTING_FLOOD_TEMP, EC.GB3_GLASS_BREAK, EC.DW10_THIN_DOOR_WINDOW]) {
        it(`keeps equipment code ${code} as a contact sensor`, function () {
          assert.strictEqual(DeviceSet.createDeviceAccessory(sensor(code)).context.deviceClassName, 'ContactSensor')
        })
      }

      it('reports combo smoke/CO and PIR3 motion state from snapshots and patches', function () {
        const deviceSet = build([panelData(), sensor(EC.APOLLO_COMBO_SMOKE, 81), sensor(EC.APOLLO_COMBO_CO, 82), sensor(EC.PIR3_MOTION, 83)])
        const smoke = deviceSet.devicesById[81].service
        const co = deviceSet.devicesById[82].service
        const motion = deviceSet.devicesById[83].service
        assert.strictEqual(smoke.valueOf(Characteristic.SmokeDetected), Characteristic.SmokeDetected.SMOKE_NOT_DETECTED)
        assert.strictEqual(co.valueOf(Characteristic.CarbonMonoxideDetected), Characteristic.CarbonMonoxideDetected.CO_LEVELS_NORMAL)
        assert.strictEqual(motion.valueOf(Characteristic.MotionDetected), false)

        deviceSet.handleMessage({ Id: 13, Data: { PlatformContext: { Timestamp: laterTs },
          Devices: [{ Id: 81, Status: true }, { Id: 82, Status: true }, { Id: 83, Status: true }] } })
        assert.strictEqual(smoke.valueOf(Characteristic.SmokeDetected), Characteristic.SmokeDetected.SMOKE_DETECTED)
        assert.strictEqual(co.valueOf(Characteristic.CarbonMonoxideDetected), Characteristic.CarbonMonoxideDetected.CO_LEVELS_ABNORMAL)
        assert.strictEqual(motion.valueOf(Characteristic.MotionDetected), true)
      })
    })

    describe('doorbell cameras (#12, #32)', function () {
      const cameraData = (Name, Id = 71) => ({ Id, Type: VivintDict.PanelDeviceType.Camera, Name })
      const isDoorbellAccessory = (accessory) => accessory.category === Categories.VIDEO_DOORBELL && Boolean(accessory.getService(Service.ContactSensor))

      it('sets up a camera named "...Doorbell" as a doorbell', function () {
        const doorbell = DeviceSet.createDeviceAccessory(cameraData('Front Doorbell', 70))
        assert.strictEqual(doorbell.context.deviceClassName, 'Camera')
        assert.ok(isDoorbellAccessory(doorbell))
        assert.ok(doorbell.getService(Service.MotionSensor))
        const camera = DeviceSet.createDeviceAccessory(cameraData('Front Door'))
        assert.strictEqual(camera.category, Categories.IP_CAMERA)
        assert.ok(!camera.getService(Service.ContactSensor))
      })

      it('sets up cameras listed in doorbellCameraIds (by ID or name) as doorbells', function () {
        DeviceSet = DeviceSetModule({ doorbellCameraIds: ['71', 'Side Gate'] }, silentLog, MockHomebridge, mockVivintApi)
        assert.ok(isDoorbellAccessory(DeviceSet.createDeviceAccessory(cameraData('Front Door', 71))))
        assert.ok(isDoorbellAccessory(DeviceSet.createDeviceAccessory(cameraData('Side Gate', 72))))
        assert.ok(!isDoorbellAccessory(DeviceSet.createDeviceAccessory(cameraData('Garage', 73))))
      })
    })

    it('only adds an occupancy service when motionDetectedOccupancySensorMins is set', function () {
      assert.ok(!DeviceSet.createDeviceAccessory(motionSensorData()).getService(Service.OccupancySensor))

      DeviceSet = DeviceSetModule({ motionDetectedOccupancySensorMins: 5 }, silentLog, MockHomebridge, mockVivintApi)
      assert.ok(DeviceSet.createDeviceAccessory(motionSensorData()).getService(Service.OccupancySensor))
    })
  })

  describe('#bindAccessory', function () {
    it('binds devices by id using the matching accessory class', function () {
      const deviceSet = build([panelData(), windowSensorData(), doorSensorData(), doorLockData()])
      assert.strictEqual(deviceSet.devices.length, 4)
      assert.strictEqual(deviceSet.devicesById[1].constructor.name, 'Panel')
      assert.strictEqual(deviceSet.devicesById[42].constructor.name, 'ContactSensor')
      assert.strictEqual(deviceSet.devicesById[28].constructor.name, 'ContactSensor')
      assert.strictEqual(deviceSet.devicesById[24].constructor.name, 'Lock')
      assert.strictEqual(deviceSet.panel_DeviceId, PANEL_ID)
    })

    it('throws for an unknown cached device class', function () {
      DeviceSet = DeviceSetModule({}, silentLog, MockHomebridge, mockVivintApi)
      const accessory = new MockPlatformAccessory('Old', 'uuid', Categories.OTHER)
      accessory.context = { id: 5, name: 'Old', deviceClassName: 'NoSuchDevice' }
      assert.throws(() => new DeviceSet().bindAccessory(accessory, {}), /Unknown device class name/)
    })
  })

  describe('#handleSnapshot', function () {
    it('publishes sensor state from the snapshot', async function () {
      const deviceSet = build([panelData(), windowSensorData()])
      const window = deviceSet.devicesById[42]
      assert.strictEqual(contactState(window), Characteristic.ContactSensorState.CONTACT_DETECTED)
      assert.strictEqual(
        await window.service.getCharacteristic(Characteristic.ContactSensorState).triggerGet(),
        Characteristic.ContactSensorState.CONTACT_DETECTED)

      deviceSet.handleSnapshot({
        Status: VivintDict.SecurityState.DISARMED,
        Devices: [panelData(), { ...windowSensorData(), Status: true }],
      }, laterTs)

      assert.strictEqual(contactState(window), Characteristic.ContactSensorState.CONTACT_NOT_DETECTED)
      assert.strictEqual(deviceSet.lastSnapshotTime, laterTs)
    })

    it('moves the partition security status onto the panel device', function () {
      const deviceSet = build([panelData()], { securityStatus: VivintDict.SecurityState.ARMED_AWAY })
      const panel = deviceSet.devicesById[PANEL_ID]
      assert.strictEqual(panel.service.valueOf(Characteristic.SecuritySystemCurrentState),
        Characteristic.SecuritySystemCurrentState.AWAY_ARM)
    })

    it('handles a snapshot when the panel is not managed (e.g. ignored)', function () {
      const deviceSet = build([windowSensorData()])
      assert.strictEqual(contactState(deviceSet.devicesById[42]), Characteristic.ContactSensorState.CONTACT_DETECTED)
    })

    it('reports lock and battery state', function () {
      const deviceSet = build([panelData(), doorLockData()], { config: { lowBatteryLevel: 50 } })
      const lock = deviceSet.devicesById[24]
      assert.strictEqual(lock.service.valueOf(Characteristic.LockCurrentState), Characteristic.LockCurrentState.SECURED)
      assert.strictEqual(lock.batteryService.valueOf(Characteristic.BatteryLevel), 50)
      assert.strictEqual(lock.batteryService.valueOf(Characteristic.StatusLowBattery),
        Characteristic.StatusLowBattery.BATTERY_LEVEL_LOW)
    })
  })

  describe('#handleMessage', function () {
    const deviceUpdate = (devices, ts) => ({
      Id: 13,
      Type: 'account_partition',
      Data: { PlatformContext: { Timestamp: ts }, Devices: devices },
    })

    it('applies device patches', function () {
      const deviceSet = build([panelData(), windowSensorData(), doorSensorData()])
      deviceSet.handleMessage(deviceUpdate([{ Id: 42, Status: true }], laterTs))
      assert.strictEqual(contactState(deviceSet.devicesById[42]), Characteristic.ContactSensorState.CONTACT_NOT_DETECTED)
      assert.strictEqual(contactState(deviceSet.devicesById[28]), Characteristic.ContactSensorState.CONTACT_DETECTED)
    })

    it('ignores messages originating before the current snapshot', function () {
      const deviceSet = build([panelData(), windowSensorData()])
      deviceSet.handleMessage(deviceUpdate([{ Id: 42, Status: true }], earlierTs))
      assert.strictEqual(contactState(deviceSet.devicesById[42]), Characteristic.ContactSensorState.CONTACT_DETECTED)
    })

    it('applies messages without a platform context (Nest/MyQ)', function () {
      const deviceSet = build([panelData(), windowSensorData()])
      deviceSet.handleMessage({ Id: 13, Data: { Devices: [{ Id: 42, Status: true }] } })
      assert.strictEqual(contactState(deviceSet.devicesById[42]), Characteristic.ContactSensorState.CONTACT_NOT_DETECTED)
    })

    it('ignores patches for unknown devices', function () {
      const deviceSet = build([panelData(), windowSensorData()])
      assert.doesNotThrow(() => deviceSet.handleMessage(deviceUpdate([{ Id: 12345, Status: true }], laterTs)))
    })

    it('routes panel security status updates to the panel device', function () {
      const deviceSet = build([panelData()])
      deviceSet.handleMessage({
        Id: mockVivintApi.panelId,
        Data: { PlatformContext: { Timestamp: laterTs }, Status: VivintDict.SecurityState.ARMED_STAY },
      })
      assert.strictEqual(deviceSet.devicesById[PANEL_ID].service.valueOf(Characteristic.SecuritySystemCurrentState),
        Characteristic.SecuritySystemCurrentState.STAY_ARM)
    })

    describe('numeric lock states (#121)', function () {
      const S = Characteristic.LockCurrentState
      const T = Characteristic.LockTargetState
      const patch = (deviceSet, status) => deviceSet.handleMessage(deviceUpdate([{ Id: 24, Status: status }], laterTs))
      const current = (deviceSet) => deviceSet.devicesById[24].service.valueOf(S)
      const target = (deviceSet) => deviceSet.devicesById[24].service.valueOf(T)

      for (const [status, expected, name] of [[0, 0, 'UNSECURED'], [1, 1, 'SECURED'], [255, 1, 'SECURED'], [false, 0, 'UNSECURED'], [true, 1, 'SECURED']]) {
        it(`maps status ${JSON.stringify(status)} to ${name} and moves the target state`, function () {
          const deviceSet = build([panelData(), { ...doorLockData(), Status: expected === 1 ? false : true }])
          patch(deviceSet, status)
          assert.strictEqual(current(deviceSet), expected)
          assert.strictEqual(target(deviceSet), expected)
        })
      }

      it('reads a numeric status from the snapshot', function () {
        assert.strictEqual(current(build([panelData(), { ...doorLockData(), Status: 0 }])), S.UNSECURED)
        assert.strictEqual(current(build([panelData(), { ...doorLockData(), Status: 255 }])), S.SECURED)
      })

      it('shows other numbers as UNKNOWN (never guesses secured), keeps the target, and reports each value once', function () {
        const lines = []
        const log = Object.assign(() => {}, { debug() {}, info: (...a) => lines.push(a.join(' ')), warn() {}, error() {} })
        DeviceSet = DeviceSetModule({}, log, MockHomebridge, mockVivintApi)
        const deviceSet = new DeviceSet()
        const data = doorLockData()
        deviceSet.bindAccessory(DeviceSet.createDeviceAccessory(data), data)
        deviceSet.handleSnapshot({ Status: VivintDict.SecurityState.DISARMED, Devices: [data] }, snapshotTs)
        assert.strictEqual(target(deviceSet), T.SECURED)

        for (const status of [16, 254, 16, 'locked', 254]) {
          patch(deviceSet, status)
          assert.strictEqual(current(deviceSet), S.UNKNOWN, `status ${JSON.stringify(status)}`)
          assert.strictEqual(target(deviceSet), T.SECURED, 'target unchanged')
        }
        assert.deepStrictEqual(lines.map((l) => /unrecognized state (\S+);/.exec(l)[1]), ['16', '254', '"locked"'])
        assert.ok(lines.every((l) => l.includes("Lock 'Front Door'") && l.includes('issues/121')))

        patch(deviceSet, 0)
        assert.strictEqual(current(deviceSet), S.UNSECURED)
      })
    })

    describe('with several systems on the account (#133)', function () {
      it('ignores updates for another panel even when device ids overlap', function () {
        const deviceSet = build([panelData(), windowSensorData()])
        deviceSet.handleMessage({ ...deviceUpdate([{ Id: 42, Status: true }], laterTs), PanelId: 14 })
        assert.strictEqual(contactState(deviceSet.devicesById[42]), Characteristic.ContactSensorState.CONTACT_DETECTED)
      })

      it('ignores security status updates for another panel', function () {
        const deviceSet = build([panelData()])
        deviceSet.handleMessage({ Id: 14, PanelId: 14, Data: { PlatformContext: { Timestamp: laterTs }, Status: VivintDict.SecurityState.ARMED_STAY } })
        assert.strictEqual(deviceSet.devicesById[PANEL_ID].service.valueOf(Characteristic.SecuritySystemCurrentState),
          Characteristic.SecuritySystemCurrentState.DISARMED)
      })

      it('applies updates for our panel (number or string id) and messages without a panel id', function () {
        const deviceSet = build([panelData(), windowSensorData(), doorSensorData()])
        deviceSet.handleMessage({ ...deviceUpdate([{ Id: 42, Status: true }], laterTs), PanelId: mockVivintApi.panelId })
        assert.strictEqual(contactState(deviceSet.devicesById[42]), Characteristic.ContactSensorState.CONTACT_NOT_DETECTED)
        deviceSet.handleMessage({ ...deviceUpdate([{ Id: 28, Status: true }], laterTs), PanelId: `${mockVivintApi.panelId}` })
        assert.strictEqual(contactState(deviceSet.devicesById[28]), Characteristic.ContactSensorState.CONTACT_NOT_DETECTED)
        deviceSet.handleMessage(deviceUpdate([{ Id: 42, Status: false }], laterTs))
        assert.strictEqual(contactState(deviceSet.devicesById[42]), Characteristic.ContactSensorState.CONTACT_DETECTED)
      })

      it('records the panel id on new accessories', function () {
        DeviceSet = DeviceSetModule({}, silentLog, MockHomebridge, mockVivintApi)
        assert.strictEqual(DeviceSet.createDeviceAccessory(windowSensorData()).context.panelId, mockVivintApi.panelId)
      })
    })

    it('marks a lock as jammed from a "failed to lock" inbox message', function () {
      const deviceSet = build([panelData(), doorLockData()])
      deviceSet.handleMessage({
        Id: 13,
        Type: VivintDict.ObjectType.InboxMessage,
        Data: { Subject: 'Alert: Front Door failed to lock' },
      })
      assert.strictEqual(deviceSet.devicesById[24].service.valueOf(Characteristic.LockCurrentState),
        Characteristic.LockCurrentState.JAMMED)
    })
  })

  describe('sensor bypass switches (F2)', function () {
    it('does not add bypass switches by default and removes stale ones in place', function () {
      DeviceSet = DeviceSetModule({}, silentLog, MockHomebridge, mockVivintApi)
      const data = windowSensorData()
      const acc = DeviceSet.createDeviceAccessory(data)
      acc.addService(new Service.Switch('Basement Shop Window Bypass', 'bypass'))
      const ds = new DeviceSet()
      ds.bindAccessory(acc, data)
      assert.strictEqual(acc.getServiceById(Service.Switch, 'bypass'), undefined)
    })

    it('adds a bypass switch on wireless sensors, reflects Vivint bypass state, and sends setSensorBypass', async function () {
      const bypassCalls = []
      const api = {
        ...mockVivintApi,
        setSensorBypass: async (id, bypass) => { bypassCalls.push([id, bypass]) },
      }
      DeviceSet = DeviceSetModule({ showSensorBypassSwitches: true, classifySensorsByType: true }, silentLog, MockHomebridge, api)
      const ds = new DeviceSet()
      const sensors = [
        { ...windowSensorData(), Bypassed: VivintDict.ZoneBypass.UNBYPASSED },
        { ...motionSensorData(), Bypassed: VivintDict.ZoneBypass.FORCE_BYPASSED },
        { Id: 80, Type: VivintDict.PanelDeviceType.WirelessSensor, EquipmentType: VivintDict.AuxiliaryEquipmentType.WATER, EquipmentCode: 1264, Name: 'Sump Leak', Status: false, Bypassed: 2 },
      ]
      for (const s of sensors) {
        const acc = DeviceSet.createDeviceAccessory(s)
        ds.bindAccessory(acc, s)
        assert.ok(acc.getServiceById(Service.Switch, 'bypass'), `bypass switch on ${s.Name}`)
      }

      const win = ds.devicesById[42]
      const mot = ds.devicesById[45]
      const leak = ds.devicesById[80]
      assert.strictEqual(await win.bypassService.getCharacteristic(Characteristic.On).triggerGet(), false)
      assert.strictEqual(await mot.bypassService.getCharacteristic(Characteristic.On).triggerGet(), true, 'FORCE_BYPASSED -> on')
      assert.strictEqual(await leak.bypassService.getCharacteristic(Characteristic.On).triggerGet(), true, 'MANUALLY_BYPASSED -> on')

      // HomeKit toggles bypass on -> calls setSensorBypass(42, true)
      await win.bypassService.getCharacteristic(Characteristic.On).triggerSet(true)
      assert.deepStrictEqual(bypassCalls, [[42, true]])
      assert.strictEqual(await win.bypassService.getCharacteristic(Characteristic.On).triggerGet(), true)

      // PubNub patch clears bypass -> switch updates to false
      ds.handlePatch = null
      win.handlePatch({ Id: 42, Bypassed: VivintDict.ZoneBypass.UNBYPASSED })
      assert.strictEqual(win.bypassService.valueOf(Characteristic.On), false)

      // Failed bypass command propagates error without flipping state
      api.setSensorBypass = async () => { throw new Error('panel offline') }
      await assert.rejects(win.bypassService.getCharacteristic(Characteristic.On).triggerSet(true), /panel offline/)
      assert.strictEqual(await win.bypassService.getCharacteristic(Characteristic.On).triggerGet(), false)
    })
  })

  describe('wireless sensor classification by eqt/set (F3)', function () {
    const waterSensor = () => ({
      Id: 90,
      Type: VivintDict.PanelDeviceType.WirelessSensor,
      EquipmentCode: VivintDict.EquipmentCode.SWS1_SMART_WATER_SENSOR,
      EquipmentType: VivintDict.AuxiliaryEquipmentType.WATER,
      SensorType: VivintDict.SensorZoneType.NO_RESPONSE,
      Name: 'Laundry Water Sensor',
      Status: false,
      Tamper: false,
    })

    it('keeps existing EquipmentCode mapping when classifySensorsByType is off (no re-registration)', function () {
      DeviceSet = DeviceSetModule({}, silentLog, MockHomebridge, mockVivintApi)
      assert.strictEqual(DeviceSet.createDeviceAccessory(waterSensor()).context.deviceClassName, 'ContactSensor')
      assert.strictEqual(DeviceSet.createDeviceAccessory({
        Id: 91, Type: 'security_sensor_device', EquipmentCode: 4001, SensorType: 1, Name: 'LR Door', Status: false,
      }), null)
    })

    it('classifies water -> LeakSensor, fire -> SmokeSensor, CO -> CarbonMonoxideSensor, motion -> MotionSensor, contact/freeze/heat -> ContactSensor, and Z-Wave LR sensors', async function () {
      DeviceSet = DeviceSetModule({ classifySensorsByType: true }, silentLog, MockHomebridge, mockVivintApi)

      // Water sensor -> LeakSensor (handles snapshot + patch updates)
      const leakAcc = DeviceSet.createDeviceAccessory(waterSensor())
      assert.strictEqual(leakAcc.context.deviceClassName, 'LeakSensor')
      const ds = new DeviceSet()
      ds.bindAccessory(leakAcc, waterSensor())
      const leak = ds.devicesById[90]
      assert.strictEqual(await leak.service.getCharacteristic(Characteristic.LeakDetected).triggerGet(), Characteristic.LeakDetected.LEAK_NOT_DETECTED)
      leak.handlePatch({ Id: 90, Status: true, Tamper: true })
      assert.strictEqual(leak.service.valueOf(Characteristic.LeakDetected), Characteristic.LeakDetected.LEAK_DETECTED)
      assert.strictEqual(leak.service.valueOf(Characteristic.StatusTampered), Characteristic.StatusTampered.TAMPERED)

      // Smoke & CO have EquipmentType=CONTACT (1) on real Vivint panels; SensorType takes priority even with unknown ec
      const smokeAcc = DeviceSet.createDeviceAccessory({
        Id: 92, Type: 'wireless_sensor', EquipmentCode: 99991, EquipmentType: 1, SensorType: 9, Name: 'Unknown Smoke', Status: false,
      })
      assert.strictEqual(smokeAcc.context.deviceClassName, 'SmokeSensor')
      assert.strictEqual(smokeAcc.getService(Service.AccessoryInformation).valueOf(Characteristic.Model), 'SmokeSensor')

      const smokeVerAcc = DeviceSet.createDeviceAccessory({
        Id: 93, Type: 'wireless_sensor', EquipmentCode: 99992, EquipmentType: 1, SensorType: 16, Name: 'Verified Smoke', Status: false,
      })
      assert.strictEqual(smokeVerAcc.context.deviceClassName, 'SmokeSensor')

      const coAcc = DeviceSet.createDeviceAccessory({
        Id: 94, Type: 'wireless_sensor', EquipmentCode: 99993, EquipmentType: 1, SensorType: 14, Name: 'Unknown CO', Status: false,
      })
      assert.strictEqual(coAcc.context.deviceClassName, 'CarbonMonoxideSensor')

      // Motion with unknown ec
      const motAcc = DeviceSet.createDeviceAccessory({
        Id: 95, Type: 'wireless_sensor', EquipmentCode: 99994, EquipmentType: 2, SensorType: 4, Name: 'Unknown PIR', Status: false,
      })
      assert.strictEqual(motAcc.context.deviceClassName, 'MotionSensor')

      // Freeze / Temperature / Emergency / Contact -> ContactSensor
      for (const eqt of [1, 6, 10, 11]) {
        const acc = DeviceSet.createDeviceAccessory({
          Id: 100 + eqt, Type: 'wireless_sensor', EquipmentCode: 99995, EquipmentType: eqt, SensorType: 8, Name: `Sensor ${eqt}`, Status: false,
        })
        assert.strictEqual(acc.context.deviceClassName, 'ContactSensor', `eqt ${eqt} -> ContactSensor`)
      }

      // Z-Wave Long Range security_sensor_device without eqt (vivintpy PR #433)
      const lrDoor = DeviceSet.createDeviceAccessory({
        Id: 96, Type: 'security_sensor_device', EquipmentCode: 4001, SensorType: 1, Name: 'Front Door LR', Status: false,
      })
      assert.strictEqual(lrDoor.context.deviceClassName, 'ContactSensor')
      assert.strictEqual(lrDoor.getService(Service.AccessoryInformation).valueOf(Characteristic.Model), 'ContactSensor')

      const lrMotion = DeviceSet.createDeviceAccessory({
        Id: 97, Type: 'security_sensor_device', EquipmentCode: 4021, SensorType: 4, Name: 'Hall Motion LR', Status: false,
      })
      assert.strictEqual(lrMotion.context.deviceClassName, 'MotionSensor')

      // Unused zone slot (set=0 or ec=0) is ignored
      assert.strictEqual(DeviceSet.createDeviceAccessory({
        Id: 98, Type: 'wireless_sensor', EquipmentCode: 862, EquipmentType: 1, SensorType: 0, Name: 'Unused Zone', Status: false,
      }), null)
      assert.strictEqual(DeviceSet.createDeviceAccessory({
        Id: 99, Type: 'wireless_sensor', EquipmentCode: 0, EquipmentType: 1, SensorType: 3, Name: 'Other Zone', Status: false,
      }), null)

      // Fallback to EquipmentCode when eqt/set are both absent (existing fixtures never disappear)
      assert.strictEqual(DeviceSet.createDeviceAccessory(windowSensorData()).context.deviceClassName, 'ContactSensor')
      assert.strictEqual(DeviceSet.createDeviceAccessory(motionSensorData()).context.deviceClassName, 'MotionSensor')
    })

    it('quietly ignores Vivint infrastructure/internal device types observed on live panels', function () {
      const infoLogs = []
      const log = Object.assign(() => {}, { debug() {}, info: (...a) => infoLogs.push(a.join(' ')), warn() {}, error() {} })
      DeviceSet = DeviceSetModule({}, log, MockHomebridge, mockVivintApi)
      for (const type of ['lgit_poe_wifi_bridge_ble_device', 'zigbee_bridge_device', 'display_device', 'sound_effect_handling', 'photo_frame_service']) {
        assert.strictEqual(DeviceSet.createDeviceAccessory({ Id: 500, Type: type, Name: type }), null)
      }
      assert.deepStrictEqual(infoLogs, [])
    })
  })

  describe('wireless sensor chime switches (vivintpy PR #436)', function () {
    it('omits chime switch by default, adds it in place when enabled, preserves sound, and removes stale switch when off', async function () {
      const chimeCalls = []
      const api = {
        ...mockVivintApi,
        setSensorChime: async (id, chime) => { chimeCalls.push([id, chime]) },
      }
      const sensorData = () => ({ ...windowSensorData(), ChimeEnabled: false, Chime: 5 })

      // Default off: no chime switch
      DeviceSet = DeviceSetModule({}, silentLog, MockHomebridge, api)
      const acc = DeviceSet.createDeviceAccessory(sensorData())
      const sensorId = sensorData().Id
      let ds = new DeviceSet()
      ds.bindAccessory(acc, sensorData())
      assert.strictEqual(ds.devicesById[sensorId].chimeService, null)

      // Enable showSensorChimeSwitches: adds switch in place
      DeviceSet = DeviceSetModule({ showSensorChimeSwitches: true }, silentLog, MockHomebridge, api)
      ds = new DeviceSet()
      ds.bindAccessory(acc, sensorData())
      const dev = ds.devicesById[sensorId]
      assert.ok(dev.chimeService)
      const onChar = dev.chimeService.getCharacteristic(Characteristic.On)
      assert.strictEqual(await onChar.triggerGet(), false)

      // Turning ON sends saved Chime=5
      await onChar.triggerSet(true)
      assert.deepStrictEqual(chimeCalls[0], [sensorId, 5])
      assert.strictEqual(await onChar.triggerGet(), true)

      // Turning OFF sends null (chime_enabled: false)
      await onChar.triggerSet(false)
      assert.deepStrictEqual(chimeCalls[1], [sensorId, null])
      assert.strictEqual(await onChar.triggerGet(), false)

      // Patch reporting a new Chime clears _sentChime so turning ON uses panel's reported sound
      dev.handlePatch({ Id: sensorId, Chime: 8, ChimeEnabled: false })
      await onChar.triggerSet(true)
      assert.deepStrictEqual(chimeCalls[2], [sensorId, 8])

      // Turning ON when no valid sound is present falls back to Traditional Doorbell (1)
      dev.handleSnapshot({ ...windowSensorData(), ChimeEnabled: false, Chime: 99 })
      await onChar.triggerSet(true)
      assert.deepStrictEqual(chimeCalls[3], [sensorId, 1])

      // Disabling removes cached chime switch in place
      DeviceSet = DeviceSetModule({ showSensorChimeSwitches: false }, silentLog, MockHomebridge, api)
      ds = new DeviceSet()
      ds.bindAccessory(acc, sensorData())
      assert.strictEqual(ds.devicesById[sensorId].chimeService, null)
      assert.strictEqual(acc.getServiceById(Service.Switch, 'chime'), undefined)
    })

    it('skips chime switch on wireless sensors that do not report ChimeEnabled', function () {
      DeviceSet = DeviceSetModule({ showSensorChimeSwitches: true }, silentLog, MockHomebridge, mockVivintApi)
      const acc = DeviceSet.createDeviceAccessory(windowSensorData())
      const ds = new DeviceSet()
      ds.bindAccessory(acc, windowSensorData())
      assert.strictEqual(ds.devicesById[windowSensorData().Id].chimeService, null)
    })
  })

  describe('panel changed_by / history lookup, thermostat modes, and device metadata (vivintpy parity)', function () {
    it('tracks account_system arm/disarm attribution and resolves panel keyfob via /history', async function () {
      const infoLogs = []
      const log = Object.assign(() => {}, { debug() {}, info: (...a) => infoLogs.push(a.join(' ')), warn() {}, error() {} })
      let historyCalls = 0
      const api = {
        ...mockVivintApi,
        getHistory: async () => {
          historyCalls += 1
          if (historyCalls === 1) return []
          return [{
            Icon: 'armed_away',
            Message: 'Your home was armed from the Front Keyfob',
            Timestamp: '2026-12-08T10:00:01.000000',
            PanelContext: { DeviceName: 'Front Keyfob' },
          }]
        },
      }
      DeviceSet = DeviceSetModule({}, log, MockHomebridge, api)
      const panelData = { Id: 1, Type: 'primary_touch_link_device', Name: 'Home Panel', Status: 0, PanelType: 2 }
      const panelAcc = DeviceSet.createDeviceAccessory(panelData)
      assert.strictEqual(panelAcc.getService(Service.AccessoryInformation).valueOf(Characteristic.Model), 'Smart Hub')

      const skyAcc = DeviceSet.createDeviceAccessory({ ...panelData, Id: 2, PanelType: 1 })
      assert.strictEqual(skyAcc.getService(Service.AccessoryInformation).valueOf(Characteristic.Model), 'Sky Control')

      const ds = new DeviceSet()
      ds.historyRetryDelaysMs = [10, 10]
      ds.bindAccessory(panelAcc, panelData)

      // Mapped seca -> SecurityStateHistory_Armed with Name='panel' triggers history lookup
      ds.handleMessage({
        Type: 'account_system',
        Operation: 'u',
        PanelId: mockVivintApi.panelId,
        Data: {
          SecurityStateHistory_Armed: {
            Name: 'panel',
            Status: VivintDict.SecurityState.ARMED_AWAY,
            Timestamp: '2026-12-08T10:00:00',
          },
        },
      })
      assert.strictEqual(ds.devicesById[1].changedBy, 'panel')

      await new Promise((r) => setTimeout(r, 60))
      assert.strictEqual(historyCalls, 2)
      assert.strictEqual(ds.devicesById[1].changedBy, 'Front Keyfob')
      assert.strictEqual(ds.devicesById[1].changedByMessage, 'Your home was armed from the Front Keyfob')
      assert.ok(infoLogs.some((l) => l.includes('Front Keyfob')))

      // Mapped secd -> Second with user name updates changedBy immediately
      ds.handleMessage({
        Type: 'account_system',
        Operation: 'u',
        PanelId: mockVivintApi.panelId,
        Data: {
          Second: {
            Name: 'Alice',
            Status: VivintDict.SecurityState.DISARMED,
            Timestamp: '2026-12-08T10:05:00',
            UserId: 'user-1',
          },
        },
      })
      assert.strictEqual(ds.devicesById[1].changedBy, 'Alice')
      ds.destroy()
    })

    it('maps all vivintpy thermostat OperatingModes and CAMERA_INFO_MAP model labels', function () {
      DeviceSet = DeviceSetModule({}, silentLog, MockHomebridge, mockVivintApi)
      const camAcc = DeviceSet.createDeviceAccessory({
        Id: 50,
        Type: 'camera_device',
        ActualType: 'vivint_odc400_camera_device',
        Name: 'Backyard',
      })
      assert.strictEqual(camAcc.getService(Service.AccessoryInformation).valueOf(Characteristic.Manufacturer), 'Vivint')
      assert.strictEqual(camAcc.getService(Service.AccessoryInformation).valueOf(Characteristic.Model), 'Outdoor Camera Pro Gen 2 (ODC400)')

      const thermData = {
        Id: 60,
        Type: 'thermostat_device',
        Name: 'Hallway',
        Value: 21,
        HeatSetPoint: 20,
        CoolSetPoint: 24,
        OperatingMode: 0,
        OperatingState: 0,
        Humidity: 45,
        FanState: 0,
        TemperatureCelsius: true,
      }
      const thermAcc = DeviceSet.createDeviceAccessory(thermData)
      const ds = new DeviceSet()
      ds.bindAccessory(thermAcc, thermData)
      const therm = ds.devicesById[60]

      const cases = [
        [VivintDict.OperatingModes.EMERG_HEAT, Characteristic.TargetHeatingCoolingState.HEAT],
        [VivintDict.OperatingModes.FURNACE, Characteristic.TargetHeatingCoolingState.HEAT],
        [VivintDict.OperatingModes.ENERGY_SAVE_HEAT, Characteristic.TargetHeatingCoolingState.HEAT],
        [VivintDict.OperatingModes.ENERGY_SAVE_COOL, Characteristic.TargetHeatingCoolingState.COOL],
        [VivintDict.OperatingModes.AUTO_CHANGEOVER, Characteristic.TargetHeatingCoolingState.AUTO],
        [VivintDict.OperatingModes.AWAY, Characteristic.TargetHeatingCoolingState.AUTO],
        [VivintDict.OperatingModes.ECO, Characteristic.TargetHeatingCoolingState.AUTO],
        [VivintDict.OperatingModes.FAN_ONLY, Characteristic.TargetHeatingCoolingState.OFF],
      ]
      for (const [mode, expected] of cases) {
        therm.data.OperatingMode = mode
        assert.strictEqual(therm.getOperatingMode(), expected, `OperatingMode ${mode}`)
      }
    })

    it('updates AccessoryInformation FirmwareRevision live on startup, snapshot, and PubNub patch', function () {
      DeviceSet = DeviceSetModule({}, silentLog, MockHomebridge, mockVivintApi)
      const panelInfo = { Id: 1, Type: 'primary_touch_link_device', Name: 'Home Panel', Status: 0, CurrentSoftwareVersion: '3.25.0' }
      const panelAcc = DeviceSet.createDeviceAccessory(panelInfo)
      const infoSvc = panelAcc.getService(Service.AccessoryInformation)
      assert.strictEqual(infoSvc.valueOf(Characteristic.FirmwareRevision), '3.25.0')

      // Cached accessory bound with newer firmware on startup updates immediately
      const ds = new DeviceSet()
      ds.bindAccessory(panelAcc, { ...panelInfo, CurrentSoftwareVersion: '3.26.0' })
      assert.strictEqual(infoSvc.valueOf(Characteristic.FirmwareRevision), '3.26.0')

      // Live PubNub patch updates FirmwareRevision
      ds.devicesById[1].handlePatch({ Id: 1, CurrentSoftwareVersion: '3.27.0' })
      assert.strictEqual(infoSvc.valueOf(Characteristic.FirmwareRevision), '3.27.0')

      // Snapshot updates FirmwareRevision too, and blank/0 values do not overwrite it
      ds.devicesById[1].handleSnapshot({ ...panelInfo, CurrentSoftwareVersion: '3.28.0' })
      assert.strictEqual(infoSvc.valueOf(Characteristic.FirmwareRevision), '3.28.0')
      ds.devicesById[1].handlePatch({ Id: 1, CurrentSoftwareVersion: '' })
      assert.strictEqual(infoSvc.valueOf(Characteristic.FirmwareRevision), '3.28.0')
    })

    it('maps vivint_dbc450_camera_device to Doorbell Camera Pro Gen 3 (DBC450)', function () {
      DeviceSet = DeviceSetModule({}, silentLog, MockHomebridge, mockVivintApi)
      const acc = DeviceSet.createDeviceAccessory({
        Id: 9005602,
        Type: 'camera_device',
        ActualType: 'vivint_dbc450_camera_device',
        Name: 'Doorbell Test',
      })
      const infoSvc = acc.getService(Service.AccessoryInformation)
      assert.strictEqual(infoSvc.valueOf(Characteristic.Manufacturer), 'Vivint')
      assert.strictEqual(infoSvc.valueOf(Characteristic.Model), 'Doorbell Camera Pro Gen 3 (DBC450)')
    })
  })
})
