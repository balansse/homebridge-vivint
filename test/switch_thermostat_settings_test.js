const assert = require('assert')
const DimmerSwitch = require('../lib/accessories/dimmer_switch.js')
const LightSwitch = require('../lib/accessories/light_switch.js')
const Thermostat = require('../lib/accessories/thermostat.js')
const schema = require('../config.schema.json')

const Characteristic = new Proxy({}, { get: (_, name) => name })

class MockService {
  constructor(name) {
    this.name = name
    this.chars = {}
  }
  getCharacteristic(type) {
    if (!this.chars[type]) {
      const ch = { handlers: {}, on(event, fn) { ch.handlers[event] = fn; return ch }, updateValue(v) { ch.value = v; return ch } }
      this.chars[type] = ch
    }
    return this.chars[type]
  }
}
const Service = {}
for (const name of ['Lightbulb', 'Fan', 'Switch', 'Outlet', 'Battery']) Service[name] = class extends MockService {}

function newAccessory(name, id = 61) {
  const services = []
  return {
    services,
    context: { name, id },
    addService(s) { services.push(s); return s },
    getService: (S) => services.find((s) => s instanceof S),
    removeService(s) { services.splice(services.indexOf(s), 1) },
  }
}

const kinds = (acc) => acc.services.map((s) => Object.keys(Service).find((n) => s instanceof Service[n]))
const log = { debug() {}, info() {}, warn() {}, error() {} }

// Like a Homebridge start: the accessory is new (services added) or restored from the cache, then bound
function start(Class, accessory, config, data = {}) {
  if (accessory.services.length === 0) Class.addServices(accessory, Service, config, data)
  const writes = []
  const api = { putDevice: async (...args) => { writes.push(args) } }
  const device = new Class(accessory, { Id: accessory.context.id, Status: false, Value: 0, ...data }, config, log,
    { hap: { Service, Characteristic } }, api)
  device.writes = writes
  return device
}

describe('outletDeviceIds / switchDeviceIds', function () {
  it('changes nothing when the lists are missing, empty or do not match', function () {
    for (const config of [{}, { outletDeviceIds: [], switchDeviceIds: ['', null, 'Other', 6] }]) {
      for (const [Class, name, expected] of [
        [DimmerSwitch, 'Heater', 'Lightbulb'], [DimmerSwitch, 'Attic Fan', 'Fan'],
        [LightSwitch, 'Porch Light', 'Lightbulb'], [LightSwitch, 'Attic Fan', 'Fan'], [LightSwitch, 'Heater', 'Switch'],
      ]) {
        const acc = newAccessory(name)
        start(Class, acc, config)
        assert.deepStrictEqual(kinds(acc), [expected], `${Class.name} ${name}`)
      }
    }
  })

  it('swaps a cached accessory in place by ID or name, and back when removed from the list', function () {
    for (const Class of [DimmerSwitch, LightSwitch]) {
      const acc = newAccessory('Heater Light')
      start(Class, acc, {})
      assert.deepStrictEqual(kinds(acc), ['Lightbulb'])
      start(Class, acc, { outletDeviceIds: ['61'] })
      assert.deepStrictEqual(kinds(acc), ['Outlet'])
      const outlet = acc.services[0]
      start(Class, acc, { outletDeviceIds: [' heater light '] })
      assert.strictEqual(acc.services[0], outlet, 'kept across restarts')
      start(Class, acc, { switchDeviceIds: [61] })
      assert.deepStrictEqual(kinds(acc), ['Switch'])
      start(Class, acc, { switchDeviceIds: [61], outletDeviceIds: [61] })
      assert.deepStrictEqual(kinds(acc), ['Outlet'], 'the outlet list wins')
      start(Class, acc, {})
      assert.deepStrictEqual(kinds(acc), ['Lightbulb'])
      assert.strictEqual(acc.context.serviceOverride, undefined)
    }
  })

  it('shows a dimmer named "fan" as an outlet with on/off and in-use, but no level', async function () {
    const acc = newAccessory('Fan Heater')
    const device = start(DimmerSwitch, acc, { outletDeviceIds: ['Fan Heater'] })
    assert.deepStrictEqual(kinds(acc), ['Outlet'])
    device.handleSnapshot({ Id: 61, Status: true, Value: 80 })
    const { chars } = acc.services[0]
    assert.deepStrictEqual(Object.keys(chars).sort(), ['On', 'OutletInUse'])
    assert.strictEqual(chars.On.value, true)
    assert.strictEqual(chars.OutletInUse.value, true)
    await new Promise((resolve, reject) => chars.On.handlers.set(false, (err) => (err ? reject(err) : resolve())))
    assert.deepStrictEqual(device.writes, [['switches', 61, { s: false, _id: 61 }]])
  })

  it('still updates the level of a normal dimmer', function () {
    const acc = newAccessory('Kitchen')
    start(DimmerSwitch, acc, {}).handleSnapshot({ Id: 61, Status: true, Value: 80 })
    assert.strictEqual(acc.services[0].chars.Brightness.value, 80)
  })
})

describe('thermostatFanOnMode', function () {
  it('defaults to 30 minutes and ignores unknown values', function () {
    for (const config of [undefined, {}, { thermostatFanOnMode: '' }, { thermostatFanOnMode: 0 }, { thermostatFanOnMode: 555 }]) {
      assert.strictEqual(Thermostat.fanOnMode(config), 100)
    }
  })

  it('accepts every mode offered in the settings', function () {
    const offered = schema.schema.properties.thermostatFanOnMode.oneOf.map((o) => o.enum[0])
    assert.strictEqual(offered.length, 10)
    offered.forEach((mode) => assert.strictEqual(Thermostat.fanOnMode({ thermostatFanOnMode: mode }), mode))
  })

  it('sends the chosen mode for on, and auto for off', async function () {
    const sent = []
    const device = Object.assign(Object.create(Thermostat.prototype), {
      log, config: { thermostatFanOnMode: 104 }, setFanState: async (v) => { sent.push(v) },
    })
    for (const on of [true, false]) await new Promise((resolve) => device.setFanOn(on, resolve))
    assert.deepStrictEqual(sent, [104, 0])
  })
})
