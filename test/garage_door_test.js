const assert = require('assert')
const GarageDoor = require('../lib/accessories/garage_door.js')
const VivintDict = require('../lib/vivint_dictionary.json')
const { VivintApiError } = require('../lib/http.js')
const { VivintGrpcError, GRPC_STATUS } = require('../lib/vivint_grpc.js')

const PANEL_ID = 1234567890123456
const DEVICE_ID = 45
const VENDOR_ID = `urn:vivint:panel:${PANEL_ID}:${DEVICE_ID}`

function makeStubHomebridge() {
  const Characteristic = {
    CurrentDoorState: { OPEN: 0, CLOSED: 1, OPENING: 2, CLOSING: 3, STOPPED: 4 },
    TargetDoorState: { OPEN: 0, CLOSED: 1 },
    StatusLowBattery: { BATTERY_LEVEL_NORMAL: 0, BATTERY_LEVEL_LOW: 1 },
    BatteryLevel: 'BatteryLevel',
  }
  const Service = {
    GarageDoorOpener: 'GarageDoorOpener',
    Battery: 'Battery',
  }
  return { hap: { Service, Characteristic } }
}

function createGarageDoor({ isOAuth = true, doors = null, name = 'Garage', rawName = undefined } = {}) {
  const logs = []
  const log = Object.assign((...a) => logs.push(['info', a.join(' ')]), {
    debug: (...a) => logs.push(['debug', a.join(' ')]),
    info: (...a) => logs.push(['info', a.join(' ')]),
    warn: (...a) => logs.push(['warn', a.join(' ')]),
    error: (...a) => logs.push(['error', a.join(' ')]),
  })

  const handlers = {}
  const characteristicStub = (key) => ({
    on(event, fn) { handlers[`${key}:${event}`] = fn; return this },
  })
  const service = {
    getCharacteristic(key) { return characteristicStub(key) },
    updateCharacteristic() {},
  }
  const accessory = {
    context: { id: DEVICE_ID, name },
    getService(svc) { return svc === 'GarageDoorOpener' ? service : null },
  }

  const calls = { getGarageDoors: 0, open: [], close: [], rest: [] }
  const api = {
    isOAuth,
    panelId: PANEL_ID,
    doors: doors !== null ? doors : [{ vendor_device_id: VENDOR_ID, name: rawName || name }],
    async getGarageDoors() {
      calls.getGarageDoors += 1
      return this.doors
    },
    async openGarageDoor(vendorId) {
      calls.open.push(vendorId)
    },
    async closeGarageDoor(vendorId) {
      calls.close.push(vendorId)
    },
    async setGarageDoorState(id, state) {
      calls.rest.push({ id, state })
    },
  }

  const hb = makeStubHomebridge()
  const data = { Id: DEVICE_ID, Type: VivintDict.PanelDeviceType.GarageDoor, Name: rawName !== undefined ? rawName : name, Status: VivintDict.GarageDoorStates.Closed }
  const door = new GarageDoor(accessory, data, {}, log, hb, api)

  const setTarget = (target) => new Promise((resolve, reject) => {
    door.setTargetState(target, (err) => (err ? reject(err) : resolve()))
  })

  return { door, api, calls, logs, hb, setTarget }
}

describe('GarageDoor accessory', function () {
  it('opens and closes through gRPC when authMethod is oauth, caching vendor_device_id', async function () {
    const { calls, hb, setTarget } = createGarageDoor()
    await setTarget(hb.hap.Characteristic.TargetDoorState.OPEN)
    await setTarget(hb.hap.Characteristic.TargetDoorState.CLOSED)

    assert.strictEqual(calls.getGarageDoors, 1, 'vendor_device_id cached after first lookup')
    assert.deepStrictEqual(calls.open, [VENDOR_ID])
    assert.deepStrictEqual(calls.close, [VENDOR_ID])
    assert.deepStrictEqual(calls.rest, [])
  })

  const matchCases = [
    {
      label: 'panel door by id suffix over name',
      doors: [
        { vendor_device_id: `urn:vivint:panel:${PANEL_ID}:450`, name: 'Garage' },
        { vendor_device_id: VENDOR_ID, name: 'Shop' },
      ],
      expected: VENDOR_ID,
    },
    {
      label: 'myQ door by id suffix over name',
      doors: [
        { vendor_device_id: `urn:vivint:myq:${PANEL_ID}:7`, name: 'Garage' },
        { vendor_device_id: `urn:vivint:myq:${PANEL_ID}:45`, name: 'Shop' },
      ],
      expected: `urn:vivint:myq:${PANEL_ID}:45`,
    },
    {
      label: 'device id on another panel falls back to name',
      doors: [
        { vendor_device_id: 'urn:vivint:myq:1:45', name: 'Shop' },
        { vendor_device_id: 'urn:vivint:myq:2:9', name: 'Garage' },
      ],
      expected: 'urn:vivint:myq:2:9',
    },
    {
      label: 'case-insensitive trimmed name',
      doors: [
        { vendor_device_id: 'myq-abc123', name: '  garage ' },
        { vendor_device_id: 'myq-def456', name: 'Shop' },
      ],
      expected: 'myq-abc123',
    },
    {
      label: 'raw Vivint name containing characters removed by HomeKit sanitizer',
      name: 'Main Garage Left',
      rawName: 'Main Garage - Left',
      doors: [{ vendor_device_id: 'myq-raw-1', name: 'Main Garage - Left' }],
      expected: 'myq-raw-1',
    },
  ]

  for (const tc of matchCases) {
    it(`matches vendor_device_id (${tc.label})`, async function () {
      const { calls, hb, setTarget } = createGarageDoor({ doors: tc.doors, name: tc.name || 'Garage', rawName: tc.rawName })
      await setTarget(hb.hap.Characteristic.TargetDoorState.OPEN)
      assert.deepStrictEqual(calls.open, [tc.expected])
    })
  }

  for (const [label, doors] of [
    ['no match', [{ vendor_device_id: 'myq-1', name: 'Shop' }]],
    ['duplicate names', [{ vendor_device_id: 'myq-1', name: 'Garage' }, { vendor_device_id: 'myq-2', name: 'Garage' }]],
    ['empty list', []],
  ]) {
    it(`raises and logs listing without sending commands when unmatched (${label})`, async function () {
      const { calls, logs, hb, setTarget } = createGarageDoor({ doors })
      await assert.rejects(setTarget(hb.hap.Characteristic.TargetDoorState.OPEN), /matching Garage \(45\)/)
      assert.deepStrictEqual(calls.open, [])
      assert.deepStrictEqual(calls.rest, [])
      assert.ok(logs.some(([lvl, m]) => lvl === 'debug' && m.includes('Garage service lists')))
    })
  }

  it('re-looks up an unmatched door on a later command', async function () {
    const { api, calls, hb, setTarget } = createGarageDoor({ doors: [] })
    await assert.rejects(setTarget(hb.hap.Characteristic.TargetDoorState.OPEN), /matching Garage/)
    api.doors = [{ vendor_device_id: VENDOR_ID, name: 'Garage' }]
    await setTarget(hb.hap.Characteristic.TargetDoorState.OPEN)
    assert.strictEqual(calls.getGarageDoors, 2)
    assert.deepStrictEqual(calls.open, [VENDOR_ID])
  })

  for (const failing of ['getGarageDoors', 'openGarageDoor']) {
    it(`falls back to REST door endpoint when ${failing} returns UNIMPLEMENTED`, async function () {
      const { api, calls, hb, setTarget } = createGarageDoor()
      api[failing] = async () => { throw new VivintGrpcError(failing, GRPC_STATUS.UNIMPLEMENTED, 'nope') }
      await setTarget(hb.hap.Characteristic.TargetDoorState.OPEN)
      assert.deepStrictEqual(calls.rest, [{ id: DEVICE_ID, state: VivintDict.GarageDoorStates.Opening }])
    })
  }

  it('does not fall back to REST on non-UNIMPLEMENTED gRPC errors', async function () {
    const { api, calls, hb, setTarget } = createGarageDoor()
    api.openGarageDoor = async () => { throw new VivintGrpcError('OpenGarageDoor', GRPC_STATUS.PERMISSION_DENIED, 'denied') }
    await assert.rejects(setTarget(hb.hap.Characteristic.TargetDoorState.OPEN), /PERMISSION_DENIED/)
    assert.deepStrictEqual(calls.rest, [])
  })

  it('clears cached vendor_device_id when OpenGarageDoor returns NOT_FOUND', async function () {
    const { api, calls, hb, setTarget } = createGarageDoor()
    let failOnce = true
    api.openGarageDoor = async (id) => {
      calls.open.push(id)
      if (failOnce) {
        failOnce = false
        throw new VivintGrpcError('OpenGarageDoor', GRPC_STATUS.NOT_FOUND, 'stale id')
      }
    }
    await assert.rejects(setTarget(hb.hap.Characteristic.TargetDoorState.OPEN), /NOT_FOUND/)
    await setTarget(hb.hap.Characteristic.TargetDoorState.OPEN)
    assert.strictEqual(calls.getGarageDoors, 2, 're-fetched doors after NOT_FOUND')
  })

  it('uses REST in legacy mode and hints about OAuth when Vivint returns HTTP 500 (#186)', async function () {
    const { api, calls, logs, hb, setTarget } = createGarageDoor({ isOAuth: false })
    await setTarget(hb.hap.Characteristic.TargetDoorState.OPEN)
    assert.strictEqual(calls.getGarageDoors, 0)
    assert.deepStrictEqual(calls.rest, [{ id: DEVICE_ID, state: VivintDict.GarageDoorStates.Opening }])

    api.setGarageDoorState = async () => { throw new VivintApiError('PUT /api/13/1/door/45 failed: HTTP 500', { status: 500 }) }
    await assert.rejects(setTarget(hb.hap.Characteristic.TargetDoorState.CLOSED), /HTTP 500/)
    assert.ok(logs.some(([lvl, m]) => lvl === 'warn' && m.includes("Switch 'authMethod' to 'oauth'")))
  })
})
