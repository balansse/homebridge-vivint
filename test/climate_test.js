const assert = require('assert')
const grpc = require('@grpc/grpc-js')
const { ClimateManager } = require('../lib/climate.js')
const { fanModeName, mergeDevice, toDeviceData } = require('../lib/climate_data.js')
const ClimateThermostat = require('../lib/accessories/climate_thermostat.js')
const settle = require('../lib/settle.js')
const VivintApiModule = require('../lib/vivint_api.js')
const { VivintGrpcError, loadClimateProto, streamClimateDevices } = require('../lib/vivint_grpc.js')

const wait = (ms) => new Promise((r) => setTimeout(r, ms))
const ID = 'urn:vivint:nest:one'
const S = { UNAUTH: grpc.status.UNAUTHENTICATED, DOWN: grpc.status.UNAVAILABLE }

function nest(over = {}, id = ID) {
  const c = {
    temperature_detection: { current_temperature: 21 },
    humidity_detection: { value: '40' },
    setpoints: { heat_setpoint: 20, cool_setpoint: 25 },
    operating_mode_setting: { modes_supported: ['OFF', 'HEAT', 'COOL', 'AUTO'], current_mode: 'HEAT' },
    operating_state: { current_state: 'HEATING' },
    fan_setting: { modes_supported: ['AUTO_LOW', 'FIFTEEN_MINUTE', 'SIXTY_MINUTE'], current_mode: 'AUTO_LOW', is_on: false },
    online: { value: true },
    ...over,
  }
  return {
    id, name: 'Nest', is_online: true, temperature_units: 'CELSIUS', details: 'nest_thermostat_device', nest_thermostat_device: {},
    components: Object.keys(c).filter((k) => c[k]).map((k) => ({ id: `c-${k}`, value: k, [k]: c[k] })),
  }
}
const patch = (over, id = ID) => ({
  id, name: '', is_online: false, temperature_units: 'UNSPECIFIED',
  components: Object.keys(over).map((k) => ({ id: `c-${k}`, value: k, [k]: over[k] })),
})

// Characteristic values as HAP numbers them; every other characteristic is its own name
const Characteristic = new Proxy({
  TargetHeatingCoolingState: { OFF: 0, HEAT: 1, COOL: 2, AUTO: 3, toString: () => 'Target' },
  CurrentHeatingCoolingState: { OFF: 0, HEAT: 1, COOL: 2, toString: () => 'Current' },
  TemperatureDisplayUnits: { CELSIUS: 0, FAHRENHEIT: 1, toString: () => 'Units' },
}, { get: (t, name) => t[name] || name })
class MockService {
  constructor() { this.chars = {} }
  getCharacteristic(type) {
    const ch = this.chars[type] = this.chars[type] || {
      handlers: {}, on(e, fn) { ch.handlers[e] = fn; return ch }, setProps(p) { ch.props = { ...ch.props, ...p }; return ch },
      updateValue(v) { ch.value = v; return ch },
    }
    return ch
  }
  updateCharacteristic(type, v) { this.getCharacteristic(type).updateValue(v); return this }
}
const Service = {}
for (const n of ['Thermostat', 'Fan', 'Battery']) Service[n] = class extends MockService {}

function thermostat(device = nest(), config = {}) {
  const services = []
  const acc = {
    context: { id: device.id, name: 'Nest' }, services,
    addService(s) { services.push(s); return s }, getService: (K) => services.find((s) => s instanceof K),
    removeService(s) { services.splice(services.indexOf(s), 1) },
  }
  const data = toDeviceData(device, 13)
  ClimateThermostat.addServices(acc, Service, config, data)
  const calls = []
  const errors = []
  const api = { fail: null, async climateRequest(method, id, component, fields) { if (api.fail) throw api.fail; calls.push([method, component, fields]) } }
  const log = { debug() {}, info() {}, warn() {}, error: (...a) => errors.push(a.join(' ')) }
  const t = new ClimateThermostat(acc, data, config, log, { hap: { Service, Characteristic } }, api)
  const service = acc.getService(Service.Thermostat)
  const invoke = (type, event, ...args) => new Promise((resolve, reject) =>
    service.getCharacteristic(type).handlers[event](...args, (err, v) => (err ? reject(err) : resolve(v))))
  return { t, api, calls, errors, acc, service, get: (type) => invoke(type, 'get'), set: (type, v) => invoke(type, 'set', v) }
}

function manager({ config = {}, cached = [], timings = {}, openErrors = [] } = {}) {
  const events = []
  const api = {
    panelId: 13, streams: [], renews: 0,
    async openClimateStream(handlers) {
      if (openErrors.length) throw openErrors.shift()
      const s = { ...handlers, cancelled: false, cancel() { s.cancelled = true } }
      api.streams.push(s)
      return s
    },
    async renew() { api.renews++; if (api.renewError) throw api.renewError },
  }
  const bound = new Map()
  const warnings = []
  const m = new ClimateManager({
    vivintApi: api, config, cachedAccessories: cached,
    log: { debug() {}, info() {}, warn: (...a) => warnings.push(a.join(' ')), error() {} },
    timings: { retryMinMs: 5, retryMaxMs: 40, resyncMs: 40, staleMs: 30, ...timings },
    hooks: {
      create: (data) => ({ displayName: data.Name, context: { id: data.Id } }),
      bind: (acc, data) => {
        const d = { data, stale: false, notify() {}, setStale(v) { d.stale = v }, handleSnapshot(n) { d.data = n } }
        bound.set(data.Id, d)
        return d
      },
      added: (a) => events.push(`added ${a.context.id}`), restored: (a) => events.push(`restored ${a.context.id}`),
      removed: (a) => events.push(`removed ${a.context.id}`),
    },
  })
  const last = () => api.streams[api.streams.length - 1]
  const send = (devices, deleted = []) => last().onMessage({ climate_devices: devices, deleted_device_ids: deleted })
  return { m, api, events, bound, warnings, last, send }
}
const saved = (id = ID) => ({ displayName: 'Nest', context: { id } })

describe('climate data', function () {
  it('merges updates into the known components and believes "offline" only when it is certain', function () {
    let d = mergeDevice(nest(), patch({ temperature_detection: { current_temperature: 25 } }), { listing: false })
    let data = toDeviceData(d, 13)
    assert.deepStrictEqual([data.Value, data.HeatSetPoint, data.Online, data.Name, data.TemperatureCelsius], [25, 20, true, 'Nest', true])
    d = mergeDevice(d, patch({ online: { value: false } }), { listing: false })
    assert.strictEqual(toDeviceData(d, 13).Online, false)
    d = mergeDevice(d, { ...patch({}), is_online: true }, { listing: false })
    assert.strictEqual(toDeviceData(d, 13).Online, true)
    d = mergeDevice(d, nest({ fan_setting: null }), { listing: true })
    assert.strictEqual(toDeviceData(d, 13).ComponentIds.fan_setting, undefined, 'a listing drops missing components')
  })

  it('picks the closest supported fan time', function () {
    assert.strictEqual(fanModeName(100), 'THIRTY_MINUTE')
    assert.strictEqual(fanModeName(107, ['AUTO_LOW', 'FIFTEEN_MINUTE', 'SIXTY_MINUTE']), 'SIXTY_MINUTE')
    assert.strictEqual(fanModeName(100, ['AUTO_LOW', 'UNSPECIFIED']), 'THIRTY_MINUTE')
  })
})

describe('settle', function () {
  it('merges changes into one call, honours the maximum wait, and reports failures to every caller', async function () {
    const calls = []
    const add = settle(async (c) => { calls.push(c); if (c.bad) throw new Error('no') }, 15, 40)
    await Promise.all([add({ a: 1 }), add({ b: 2 }), add({ a: 3 })])
    assert.deepStrictEqual(calls, [{ a: 3, b: 2 }])
    const results = await Promise.allSettled([add({ bad: 1 }), add({ c: 1 })])
    assert.deepStrictEqual(results.map((r) => r.status), ['rejected', 'rejected'])
    await add({ d: 1 })
    calls.length = 0
    const pending = []
    for (let i = 0; i < 10; i++) { pending.push(add({ i })); await wait(10) }
    await Promise.all(pending)
    assert.ok(calls.length >= 2, 'did not wait for the drag to end')
  })
})

describe('ClimateThermostat', function () {
  it('shows values, only offers supported modes, and has no fan without a fan component', async function () {
    const a = thermostat(nest({ operating_mode_setting: { modes_supported: ['OFF', 'HEAT'], current_mode: 'ECO' }, fan_setting: null }))
    assert.deepStrictEqual(a.service.getCharacteristic(Characteristic.TargetHeatingCoolingState).props.validValues, [0, 1])
    assert.strictEqual(await a.get(Characteristic.TargetHeatingCoolingState), 1)
    assert.strictEqual(a.acc.getService(Service.Fan), undefined)
    assert.strictEqual(await a.get('CurrentTemperature'), 21)
  })

  it('answers reads with an error when offline, stale or without a temperature', async function () {
    await assert.rejects(thermostat(nest({ online: { value: false } })).get('CurrentTemperature'), /offline/)
    await assert.rejects(thermostat(nest({ temperature_detection: null })).get('CurrentTemperature'), /offline/)
    const a = thermostat()
    a.t.setStale(true)
    await assert.rejects(a.get(Characteristic.TargetHeatingCoolingState), /offline/)
  })

  it('never reports a set point outside the HomeKit range when Vivint leaves it out', async function () {
    const a = thermostat(nest({ setpoints: { heat_setpoint: 5 } }))
    assert.strictEqual(await a.get('HeatingThresholdTemperature'), 10)
    const b = thermostat(nest({ setpoints: {}, operating_mode_setting: { modes_supported: ['AUTO'], current_mode: 'AUTO' } }))
    assert.strictEqual(await b.get('CoolingThresholdTemperature'), 21)
  })

  it('sends both limits together in auto mode, or only the changed one when the other is unknown', async function () {
    const auto = { operating_mode_setting: { modes_supported: ['AUTO'], current_mode: 'AUTO' } }
    const a = thermostat(nest(auto))
    await Promise.all([a.set('HeatingThresholdTemperature', 18), a.set('CoolingThresholdTemperature', 24)])
    assert.deepStrictEqual(a.calls, [['SetTemperatureSetpoints', 'c-setpoints', { heat_celsius: 18, cool_celsius: 24 }]])
    const b = thermostat(nest({ ...auto, setpoints: { heat_setpoint: 19 } }))
    await b.set('HeatingThresholdTemperature', 18)
    assert.deepStrictEqual(b.calls, [['SetHeatSetpoint', 'c-setpoints', { celsius: 18 }]])
  })

  it('uses the configured fan time and explains the rate limit', async function () {
    const a = thermostat(nest(), { thermostatFanOnMode: 101 })
    const fan = a.acc.getService(Service.Fan).getCharacteristic('On').handlers
    await new Promise((r) => fan.set(true, r))
    await new Promise((r) => fan.set(false, r))
    assert.deepStrictEqual(a.calls.map((c) => c[2].mode), ['SIXTY_MINUTE', 'AUTO_LOW'])
    a.api.fail = new VivintGrpcError('SetFanMode', grpc.status.RESOURCE_EXHAUSTED, 'x')
    assert.ok(await new Promise((r) => fan.set(true, r)) instanceof Error)
    assert.match(a.errors[0], /about 5 a minute/)
  })
})

describe('ClimateManager', function () {
  let x
  afterEach(() => x && x.m.destroy())
  const open = async (opts) => { x = manager(opts); x.m.start(); await wait(2); return x }

  it('adds, updates, and removes Nest thermostats only', async function () {
    await open()
    x.send([nest(), { ...nest({}, 'ct'), details: 'ct100_thermostat_device' }])
    assert.deepStrictEqual(x.events, [`added ${ID}`])
    x.send([patch({ temperature_detection: { current_temperature: 26 } })])
    assert.strictEqual(x.bound.get(ID).data.Value, 26)
    x.bound.get(ID).onAccepted('setpoints', { heat_setpoint: 17 })
    assert.deepStrictEqual([x.bound.get(ID).data.HeatSetPoint, x.bound.get(ID).data.CoolSetPoint], [17, 25])
    x.send([], [ID])
    assert.deepStrictEqual(x.events, [`added ${ID}`, `removed ${ID}`])
  })

  it('restores saved thermostats, removes unlisted ones, and keeps all when the listing is empty', async function () {
    await open({ cached: [saved(), saved('old')] })
    x.send([])
    assert.deepStrictEqual(x.events, [])
    assert.match(x.warnings[0], /keeping 2 saved/)
    x.last().onEnd(null)
    await wait(20)
    x.send([nest()])
    assert.deepStrictEqual(x.events, [`restored ${ID}`, 'removed old'])
  })

  it('recovers a thermostat after an empty listing', async function () {
    await open()
    x.send([nest()])
    x.last().onEnd(null); await wait(20)
    x.send([])
    assert.strictEqual(x.bound.get(ID).stale, true)
    x.last().onEnd(null); await wait(20)
    x.send([nest()])
    assert.strictEqual(x.bound.get(ID).stale, false)
  })

  it('leaves thermostats alone that the settings ignore', async function () {
    for (const key of ['thermostat_device', 'nest_thermostat_device', 'nest', ID]) {
      await open({ config: { ignoreDeviceTypes: [key] }, cached: [saved()] })
      x.send([nest()])
      assert.deepStrictEqual(x.events, [`removed ${ID}`], key)
      x.m.destroy()
    }
  })

  it('asks for a new listing when an update names an unknown thermostat, at most once per interval', async function () {
    await open()
    x.send([nest()])
    x.send([patch({}, 'new')])
    await wait(10)
    assert.strictEqual(x.api.streams.length, 2)
    assert.strictEqual(x.api.streams[0].cancelled, true)
    x.send([nest(), nest({}, 'new')])
    assert.deepStrictEqual(x.events, [`added ${ID}`, 'added new'])
    x.send([patch({}, 'other')])
    await wait(10)
    assert.strictEqual(x.api.streams.length, 2)
    await wait(50)
    assert.strictEqual(x.api.streams.length, 3)
  })

  it('reconnects, and marks the values stale only while the connection stays away', async function () {
    await open()
    x.send([nest()])
    x.api.openClimateStream = async () => { throw new VivintGrpcError('s', S.DOWN, 'down') }
    x.last().onEnd(new VivintGrpcError('s', S.DOWN, 'down'))
    assert.strictEqual(x.bound.get(ID).stale, false)
    await wait(60)
    assert.strictEqual(x.bound.get(ID).stale, true)
    assert.strictEqual(x.warnings.length, 1)
  })

  it('renews a refused token once, and does not keep using up refresh tokens', async function () {
    const refused = () => new VivintGrpcError('s', S.UNAUTH, 'no')
    await open({ openErrors: [refused(), refused(), refused()], timings: { retryMaxMs: 15 } })
    await wait(60)
    assert.strictEqual(x.api.renews, 1)
    assert.strictEqual(x.api.streams.length, 1, 'connected in the end')
  })

  it('stops when the refresh token is dead, and after destroy()', async function () {
    x = manager({ openErrors: [Object.assign(new Error('dead'), { permanent: true })] })
    x.m.start()
    await wait(30)
    assert.strictEqual(x.api.streams.length, 0)
    await open()
    x.m.destroy()
    assert.strictEqual(x.last().cancelled, true)
    x.last().onEnd(null)
    await wait(20)
    assert.strictEqual(x.api.streams.length, 1)
  })
})

describe('climate gRPC stream', function () {
  let server, endpoint, calls
  before(async function () {
    calls = []
    server = new grpc.Server()
    server.addService(loadClimateProto().ClimatePublic.service, {
      GetClimateDevicesStreaming(call) {
        calls.push({ request: call.request, metadata: call.metadata.getMap() })
        if (call.metadata.get('authorization')[0] === 'Bearer bad') return call.emit('error', { code: S.UNAUTH, details: 'no' })
        call.write({ climate_devices: [nest()], deleted_device_ids: ['gone'] })
        if (call.metadata.get('authorization')[0] === 'Bearer end') call.end()
      },
      SetHeatSetpoint(call, cb) { calls.push({ request: call.request }); cb(null, {}) },
    })
    const port = await new Promise((resolve, reject) => server.bindAsync('127.0.0.1:0', grpc.ServerCredentials.createInsecure(),
      (err, p) => (err ? reject(err) : resolve(p))))
    endpoint = `127.0.0.1:${port}`
  })
  after(() => server.forceShutdown())

  const run = (accessToken) => new Promise((resolve) => {
    const messages = []
    streamClimateDevices({
      accessToken, systemId: 1234567890123456, endpoint, credentials: grpc.credentials.createInsecure(),
      onMessage: (m) => messages.push(m), onEnd: (err) => resolve({ err, messages }),
    })
  })

  it('decodes devices and reports the end once', async function () {
    const { err, messages } = await run('end')
    assert.strictEqual(err, null)
    assert.strictEqual(toDeviceData(messages[0].climate_devices[0], 13).Value, 21)
    assert.deepStrictEqual(messages[0].deleted_device_ids, ['gone'])
    assert.strictEqual(calls[0].request.system_id, '1234567890123456')
    assert.strictEqual(calls[0].metadata['x-viv-system-id'], '1234567890123456')
  })

  it('reports a refused token without including it, and is silent after cancel()', async function () {
    const { err } = await run('bad')
    assert.strictEqual(err.grpcCode, S.UNAUTH)
    assert.ok(!err.message.includes('bad'))
    let ended = 0
    const stream = streamClimateDevices({
      accessToken: 'ok', systemId: 1, endpoint, credentials: grpc.credentials.createInsecure(),
      onMessage: () => stream.cancel(), onEnd: () => ended++,
    })
    await wait(100)
    assert.strictEqual(ended, 0)
  })

  it('is only used by the API client with the OAuth login', async function () {
    const Api = VivintApiModule({}, { debug() {} })
    const api = Object.assign(Object.create(Api.prototype), { isOAuth: false, panelId: 1 })
    await assert.rejects(api.climateRequest('SetHeatSetpoint', ID, 's', { celsius: 20 }), /requires authMethod "oauth"/)
  })
})
