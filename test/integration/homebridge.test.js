// End-to-end test: runs a real Homebridge process with the packed plugin installed,
// Vivint + PubNub mocked over HTTPS, and drives accessories via the HAP HTTP API.
//
// Requires HB_PROJECT (output of test/integration/setup.js). Run with:
//   npm run test:integration

const assert = require('assert')
const cp = require('child_process')
const fs = require('fs')
const net = require('net')
const os = require('os')
const path = require('path')

const grpc = require('@grpc/grpc-js')
const { MockVivint, MockVivintGrpc, SENTINELS, THUMBNAIL_JPEG, PANEL_ID, PARTITION_ID, SECOND_PANEL_ID, SECOND_PARTITION_ID, SNAPSHOT_TS } = require('./mock-vivint')
const { HapClient, T, tlv, tlvDecode, u8, u16, u32, f32 } = require('./hap-client')

const HB_PROJECT = process.env.HB_PROJECT
const PIN = '031-45-154'
const PLUGIN_DIR = HB_PROJECT && path.join(HB_PROJECT, 'node_modules', '@balansse', 'homebridge-vivint')

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

async function waitFor(fn, { timeout = 20000, interval = 200, message = 'condition' } = {}) {
  const end = Date.now() + timeout
  let lastErr
  while (Date.now() < end) {
    try {
      const v = await fn()
      if (v) return v
    } catch (err) {
      lastErr = err
    }
    await sleep(interval)
  }
  throw new Error(`Timed out waiting for ${message}${lastErr ? `: ${lastErr.message}` : ''}`)
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address()
      srv.close(() => resolve(port))
    })
    srv.on('error', reject)
  })
}

function makeCert(dir) {
  const key = path.join(dir, 'key.pem')
  const cert = path.join(dir, 'cert.pem')
  cp.execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
    '-keyout', key, '-out', cert, '-subj', '/CN=www.vivintsky.com',
    '-addext', 'subjectAltName=DNS:www.vivintsky.com,DNS:id.vivint.com,DNS:grpc.vivintsky.com,DNS:thumbs.vivintsky.com,DNS:ps.pndsn.com,DNS:*.pndsn.com,DNS:*.pubnub.com',
    '-addext', 'basicConstraints=critical,CA:TRUE',
  ], { stdio: 'ignore' })
  return { key, cert }
}

class HomebridgeProcess {
  constructor({ storage, hapPort, mockPort, grpcMockPort, certPath, platformConfig }) {
    this.storage = storage
    this.accessoriesSnapshot = null
    this.hapPort = hapPort
    this.log = ''
    this.exited = null
    fs.writeFileSync(path.join(storage, 'config.json'), JSON.stringify({
      bridge: { name: 'Vivint Test Bridge', username: 'CC:22:3D:E3:CE:31', port: hapPort, pin: PIN },
      platforms: [{ platform: 'Vivint', refreshToken: SENTINELS.refreshToken, ...platformConfig }],
    }, null, 2))
    this.env = {
      ...process.env,
      NODE_OPTIONS: `--require ${path.join(__dirname, 'preload.js')}`,
      NODE_EXTRA_CA_CERTS: certPath,
      VIVINT_MOCK_PORT: String(mockPort),
      ...(grpcMockPort ? { VIVINT_GRPC_MOCK_PORT: String(grpcMockPort) } : {}),
    }
  }

  start() {
    const bin = path.join(HB_PROJECT, 'node_modules', 'homebridge', 'bin', 'homebridge')
    this.child = cp.spawn(process.execPath, [bin, '-I', '-D', '-Q', '-T', '-U', this.storage, '-P', PLUGIN_DIR, '--strict-plugin-resolution'], {
      env: this.env, stdio: ['ignore', 'pipe', 'pipe'],
    })
    const append = (d) => {
      this.log += d.toString()
      if (process.env.HB_LOG) process.stderr.write(d)
    }
    this.child.stdout.on('data', append)
    this.child.stderr.on('data', append)
    this.child.on('exit', (code, signal) => { this.exited = { code, signal } })
  }

  async stop() {
    if (!this.child || this.exited) return this.exited
    this.child.kill('SIGTERM')
    const t0 = Date.now()
    while (!this.exited && Date.now() - t0 < 15000) await sleep(100)
    if (!this.exited) {
      this.child.kill('SIGKILL')
      throw new Error('Homebridge did not exit within 15s of SIGTERM')
    }
    return this.exited
  }

  assertAlive() {
    assert.strictEqual(this.exited, null, `Homebridge exited unexpectedly: ${JSON.stringify(this.exited)}\n${this.tail()}`)
  }

  tail(n = 60) {
    return this.log.split('\n').slice(-n).join('\n')
  }
}

const FATAL_PATTERNS = [/Unhandled( promise)? rejection/i, /uncaughtException/i, /Error while bootstrapping accessories/, /UnhandledPromiseRejection/]

;(HB_PROJECT ? describe : describe.skip)('Homebridge integration (packed plugin, mocked Vivint)', function () {
  this.timeout(120000)

  let tmp, certs, mock, mockPort, hb, hap

  before(async function () {
    assert.ok(fs.existsSync(PLUGIN_DIR), `plugin not installed in ${PLUGIN_DIR}`)
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-it-'))
    certs = makeCert(tmp)
    mock = new MockVivint({ cert: fs.readFileSync(certs.cert), key: fs.readFileSync(certs.key) })
    mockPort = await mock.start()

    const storage = path.join(tmp, 'storage')
    fs.mkdirSync(storage)
    const hapPort = await freePort()
    hb = new HomebridgeProcess({
      storage, hapPort, mockPort, certPath: certs.cert,
      platformConfig: { motionDetectedOccupancySensorMins: 1, lowBatteryLevel: 15, cameraMotionFromDeter: true },
    })
    hb.start()
    hap = new HapClient(hapPort, PIN)

    await waitFor(async () => {
      hb.assertAlive()
      const accs = await hap.accessories()
      return accs.some((a) => a.name === 'Front Door') && accs
    }, { timeout: 60000, message: 'accessories to be published' })
    // Wait for PubNub to subscribe (long-poll pending)
    await waitFor(() => mock.pendingSubscribes.length > 0, { timeout: 20000, message: 'PubNub subscribe' })
  })

  after(async function () {
    if (hb) {
      const exit = await hb.stop().catch((e) => e)
      if (process.env.HB_LOG_FILE) fs.writeFileSync(process.env.HB_LOG_FILE, hb.log)
      if (process.env.HB_LOG_ON_FAIL !== '0' && this.currentTest && this.currentTest.state === 'failed') {
        console.log(hb.tail(200))
      }
      void exit
    }
    if (mock && process.env.MOCK_DUMP) fs.writeFileSync(process.env.MOCK_DUMP, JSON.stringify(mock.requests, null, 2))
    if (mock) await mock.stop()
    if (tmp) fs.rmSync(tmp, { recursive: true, force: true })
  })

  afterEach(function () {
    mock.clearOverrides()
    if (this.currentTest.state === 'failed') console.log('---- Homebridge log tail ----\n' + hb.tail(80))
  })

  describe('bootstrap', function () {
    it('authenticates with the configured refresh token and loads the system', function () {
      const auth = mock.vivintRequests((r) => r.path === '/api/authuser')
      assert.ok(auth.length >= 1, 'authuser called')
      assert.strictEqual(auth[0].headers.cookie, SENTINELS.refreshToken)
      assert.ok(mock.vivintRequests((r) => r.path === `/api/systems/${PANEL_ID}`).length >= 1)
      assert.ok(mock.vivintRequests((r) => r.path === `/api/panel-login/${PANEL_ID}`).length >= 1)
    })

    it('lists every system on the account and uses the first by default (#133)', function () {
      assert.match(hb.log, new RegExp(`Found Vivint system \\[PanelId\\]:${PANEL_ID} \\[Name\\]:Home`))
      assert.match(hb.log, new RegExp(`Found Vivint system \\[PanelId\\]:${SECOND_PANEL_ID} \\[Name\\]:Cabin`))
      assert.match(hb.log, /Using the first Vivint system .*Set "panelId"/)
      assert.strictEqual(mock.vivintRequests((r) => r.path === `/api/systems/${SECOND_PANEL_ID}`).length, 0, 'second system not loaded')
    })

    it('uses the rotated refresh token from Set-Cookie for subsequent calls', function () {
      const sys = mock.vivintRequests((r) => r.path === `/api/systems/${PANEL_ID}`)
      assert.strictEqual(sys[sys.length - 1].headers.cookie, SENTINELS.rotatedToken)
    })

    it('publishes every supported device as a HomeKit accessory', async function () {
      hb.accessoriesSnapshot = await hap.accessories()
      const names = hb.accessoriesSnapshot.map((a) => a.name)
      for (const n of ['Vivint Test Bridge', 'Panel', 'Basement Window', 'Family Room Motion', 'Hallway Smoke', 'Front Door',
        'Upstairs Combo Smoke', 'Upstairs Combo CO', 'Den PIR', 'Garage', 'Hall Thermostat', 'Euro Thermostat', 'Porch Light', 'Kitchen Light', 'Front Doorbell']) {
        assert.ok(names.some((x) => x === n || x.startsWith(`${n} `)), `missing accessory ${n}; have ${names.join(', ')}`)
      }
    })

    it('exposes combo smoke/CO detectors and PIR3 motion with their own service types (#144, #172)', async function () {
      const accs = await hap.accessories()
      for (const [name, svc] of [['Upstairs Combo Smoke', T.SmokeSensor], ['Upstairs Combo CO', T.CarbonMonoxideSensor], ['Den PIR', T.MotionSensor]]) {
        const acc = accs.find((a) => a.name === name)
        const types = acc.services.map((s) => s.type)
        assert.ok(types.includes(svc), `${name} has service ${svc}; has ${types.join(',')}`)
        assert.ok(!types.includes(T.ContactSensor), `${name} must not be a contact sensor`)
      }
    })

    it('reflects the initial snapshot', async function () {
      const v = async (acc, svc, ch) => (await hap.get(await hap.find(acc, svc, ch))).value
      assert.strictEqual(await v('Basement Window', T.ContactSensor, T.ContactSensorState), 0)
      assert.strictEqual(await v('Front Door', T.LockMechanism, T.LockCurrentState), 1)
      assert.strictEqual(await v('Front Door', T.Battery, T.BatteryLevel), 80)
      assert.strictEqual(await v('Panel', T.SecuritySystem, T.SecuritySystemCurrentState), 3)
      assert.strictEqual(await v('Garage', T.GarageDoorOpener, T.CurrentDoorState), 1)
      assert.strictEqual(await v('Hall Thermostat', T.Thermostat, T.TargetHeatingCoolingState), 1)
      assert.strictEqual(await v('Hall Thermostat', T.Thermostat, T.TemperatureDisplayUnits), 1, 'Fahrenheit')
      assert.strictEqual(await v('Euro Thermostat', T.Thermostat, T.TemperatureDisplayUnits), 0, 'Celsius')
      assert.strictEqual(await v('Euro Thermostat', T.Thermostat, T.TargetTemperature), 24)
      assert.strictEqual(await v('Euro Thermostat', T.Thermostat, T.CurrentTemperature), 21.5)
      assert.strictEqual(Number(await v('Porch Light', T.Lightbulb, T.On)), 0)
    })
  })

  describe('commands', function () {
    const lastPut = (suffix) => {
      const puts = mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith(suffix))
      return puts[puts.length - 1]
    }

    it('locks/unlocks a door', async function () {
      const ref = await hap.find('Front Door', T.LockMechanism, T.LockTargetState)
      const res = await hap.set(ref, 0)
      assert.strictEqual(res.status, 0)
      const put = await waitFor(() => lastPut('/locks/24'), { message: 'lock PUT' })
      assert.strictEqual(put.path, `/api/${PANEL_ID}/${PARTITION_ID}/locks/24`)
      assert.deepStrictEqual(JSON.parse(put.body), { _id: 24, s: false })
      assert.strictEqual(put.headers.cookie, SENTINELS.rotatedToken)
    })

    it('reports a failed lock command back to HomeKit', async function () {
      mock.override((r) => r.method === 'PUT' && r.path.endsWith('/locks/24'), { status: 500, body: { msg: 'boom' } })
      const ref = await hap.find('Front Door', T.LockMechanism, T.LockTargetState)
      const res = await hap.set(ref, 1)
      assert.notStrictEqual(res.status, 0, `expected HAP error status, got ${JSON.stringify(res)}`)
      hb.assertAlive()
    })

    it('reports an expired session (401) on a command back to HomeKit', async function () {
      mock.override((r) => r.method === 'PUT' && r.path.endsWith('/door/30'), { status: 401, body: { msg: 'unauthorized' } })
      const ref = await hap.find('Garage', T.GarageDoorOpener, T.TargetDoorState)
      const res = await hap.set(ref, 0)
      assert.notStrictEqual(res.status, 0)
      hb.assertAlive()
    })

    it('opens the garage door', async function () {
      const ref = await hap.find('Garage', T.GarageDoorOpener, T.TargetDoorState)
      const res = await hap.set(ref, 0)
      assert.strictEqual(res.status, 0)
      const put = await waitFor(() => lastPut('/door/30'), { message: 'garage PUT' })
      assert.deepStrictEqual(JSON.parse(put.body), { _id: 30, s: 4 })
    })

    it('hints about OAuth when the legacy garage door endpoint returns HTTP 500 (#186)', async function () {
      const logStart = hb.log.length
      mock.override((r) => r.method === 'PUT' && r.path.endsWith('/door/30'), { status: 500, body: { msg: 'retired' } })
      const ref = await hap.find('Garage', T.GarageDoorOpener, T.TargetDoorState)
      const res = await hap.set(ref, 1)
      assert.notStrictEqual(res.status, 0)
      await waitFor(() => /Switch 'authMethod' to 'oauth'/.test(hb.log.slice(logStart)), { timeout: 5000, message: 'OAuth garage hint' })
      hb.assertAlive()
    })

    it('arms the panel away', async function () {
      const ref = await hap.find('Panel', T.SecuritySystem, T.SecuritySystemTargetState)
      const res = await hap.set(ref, 1)
      assert.strictEqual(res.status, 0)
      const put = await waitFor(() => lastPut('/armedstates'), { message: 'arm PUT' })
      assert.deepStrictEqual(JSON.parse(put.body), { armState: 4, forceArm: false })
    })

    it('reports a failed arm command back to HomeKit', async function () {
      mock.override((r) => r.method === 'PUT' && r.path.endsWith('/armedstates'), { status: 500, body: {}, times: 5 })
      const ref = await hap.find('Panel', T.SecuritySystem, T.SecuritySystemTargetState)
      const res = await hap.set(ref, 0)
      assert.notStrictEqual(res.status, 0)
      hb.assertAlive()
    })

    it('sets the thermostat heat set point', async function () {
      const ref = await hap.find('Hall Thermostat', T.Thermostat, T.TargetTemperature)
      const res = await hap.set(ref, 22)
      assert.strictEqual(res.status, 0)
      const put = await waitFor(() => lastPut('/thermostats/50'), { message: 'thermostat PUT' })
      assert.deepStrictEqual(JSON.parse(put.body), { hsp: 22 })
    })

    it('reports a failed thermostat command without crashing Homebridge', async function () {
      await sleep(2500) // let any debounce window from the previous test close
      mock.override((r) => r.method === 'PUT' && r.path.endsWith('/thermostats/50'), { status: 500, body: {}, times: 5 })
      const ref = await hap.find('Hall Thermostat', T.Thermostat, T.TargetTemperature)
      const res = await hap.set(ref, 23)
      assert.notStrictEqual(res.status, 0, `expected HAP error status, got ${JSON.stringify(res)}`)
      await sleep(1000)
      hb.assertAlive()
    })

    it('coalesces rapid thermostat changes and applies the last value', async function () {
      await sleep(2500)
      const ref = await hap.find('Hall Thermostat', T.Thermostat, T.TargetTemperature)
      const before = mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/thermostats/50')).length
      const results = await Promise.all([20.5, 21, 21.5, 24].map((v) => hap.set(ref, v)))
      results.forEach((r) => assert.strictEqual(r.status, 0))
      await sleep(3000)
      const puts = mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/thermostats/50')).slice(before)
      assert.ok(puts.length >= 1 && puts.length <= 2, `expected 1-2 PUTs, got ${puts.length}`)
      assert.deepStrictEqual(JSON.parse(puts[puts.length - 1].body), { hsp: 24 })
    })

    it('turns a switch on', async function () {
      const ref = await hap.find('Porch Light', T.Lightbulb, T.On)
      const res = await hap.set(ref, true)
      assert.strictEqual(res.status, 0)
      const put = await waitFor(() => lastPut('/switches/60'), { message: 'switch PUT' })
      assert.deepStrictEqual(JSON.parse(put.body), { s: true, _id: 60 })
    })

    it('answers every rapid dimmer brightness change', async function () {
      const ref = await hap.find('Kitchen Light', T.Lightbulb, T.Brightness)
      const t0 = Date.now()
      const results = await Promise.all([10, 20, 30, 40, 50].map((v) => hap.set(ref, v)))
      results.forEach((r) => assert.strictEqual(r.status, 0, JSON.stringify(r)))
      assert.ok(Date.now() - t0 < 5000, `dimmer sets took ${Date.now() - t0}ms`)
      await sleep(1000)
      const puts = mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/switches/61'))
      assert.deepStrictEqual(JSON.parse(puts[puts.length - 1].body), { val: 50, _id: 61 })
    })
  })

  describe('PubNub updates', function () {
    const push = (devices, extra = {}) => mock.pushPubNub({
      _id: `${PANEL_ID}|${PARTITION_ID}`, t: 'account_partition', panid: PANEL_ID, parid: PARTITION_ID, op: 'u',
      da: { plctx: { ts: '2026-11-24T11:00:00.000000' }, d: devices }, ...extra,
    })

    it('updates a contact sensor', async function () {
      const ref = await hap.find('Basement Window', T.ContactSensor, T.ContactSensorState)
      push([{ _id: 42, s: true }])
      await waitFor(async () => (await hap.get(ref)).value === 1, { message: 'contact open' })
      push([{ _id: 42, s: false }])
      await waitFor(async () => (await hap.get(ref)).value === 0, { message: 'contact closed' })
    })

    it('ignores updates for another system on the account with overlapping device ids (#133)', async function () {
      const window = await hap.find('Basement Window', T.ContactSensor, T.ContactSensorState)
      const panel = await hap.find('Panel', T.SecuritySystem, T.SecuritySystemCurrentState)
      const panelState = (await hap.get(panel)).value
      mock.pushPubNub({
        _id: `${SECOND_PANEL_ID}|${SECOND_PARTITION_ID}`, t: 'account_partition', panid: SECOND_PANEL_ID, parid: SECOND_PARTITION_ID, op: 'u',
        da: { plctx: { ts: '2026-11-24T11:00:00.000000' }, d: [{ _id: 42, s: true }] },
      })
      mock.pushPubNub({ _id: SECOND_PANEL_ID, t: 'account_system', panid: SECOND_PANEL_ID, da: { plctx: { ts: '2026-11-24T11:00:01.000000' }, s: 4 } })
      await sleep(1500)
      assert.strictEqual((await hap.get(window)).value, 0, 'Basement Window unchanged')
      assert.strictEqual((await hap.get(panel)).value, panelState, 'Panel unchanged')
      // Our own panel's updates still apply
      push([{ _id: 42, s: true }])
      await waitFor(async () => (await hap.get(window)).value === 1, { message: 'own panel update' })
      push([{ _id: 42, s: false }])
      await waitFor(async () => (await hap.get(window)).value === 0, { message: 'own panel update cleared' })
    })

    it('ignores stale updates older than the snapshot', async function () {
      const ref = await hap.find('Basement Window', T.ContactSensor, T.ContactSensorState)
      mock.pushPubNub({ _id: `${PANEL_ID}|${PARTITION_ID}`, t: 'account_partition', da: { plctx: { ts: '2020-01-01T00:00:00.000000' }, d: [{ _id: 42, s: true }] } })
      await sleep(1500)
      assert.strictEqual((await hap.get(ref)).value, 0)
      void SNAPSHOT_TS
    })

    it('updates the security system state', async function () {
      const ref = await hap.find('Panel', T.SecuritySystem, T.SecuritySystemCurrentState)
      mock.pushPubNub({ _id: PANEL_ID, t: 'account_system', panid: PANEL_ID, da: { plctx: { ts: '2026-11-24T11:00:01.000000' }, s: 3 } })
      await waitFor(async () => (await hap.get(ref)).value === 0, { message: 'panel STAY_ARM' })
    })

    it('marks motion and turns on the occupancy sensor', async function () {
      const motion = await hap.find('Family Room Motion', T.MotionSensor, T.MotionDetected)
      const occupancy = await hap.find('Family Room Motion', T.OccupancySensor, T.OccupancyDetected)
      push([{ _id: 45, s: true }])
      await waitFor(async () => Number((await hap.get(motion)).value) === 1, { message: 'motion detected' })
      await waitFor(async () => (await hap.get(occupancy)).value === 1, { message: 'occupancy detected' })
    })

    it('updates combo smoke/CO detectors and PIR3 motion', async function () {
      const smoke = await hap.find('Upstairs Combo Smoke', T.SmokeSensor, T.SmokeDetected)
      const co = await hap.find('Upstairs Combo CO', T.CarbonMonoxideSensor, T.CarbonMonoxideDetected)
      const pir = await hap.find('Den PIR', T.MotionSensor, T.MotionDetected)
      assert.strictEqual((await hap.get(smoke)).value, 0)
      assert.strictEqual((await hap.get(co)).value, 0)
      push([{ _id: 47, s: true }, { _id: 48, s: true }, { _id: 49, s: true }])
      await waitFor(async () => (await hap.get(smoke)).value === 1, { message: 'smoke detected' })
      await waitFor(async () => (await hap.get(co)).value === 1, { message: 'CO abnormal' })
      await waitFor(async () => Number((await hap.get(pir)).value) === 1, { message: 'PIR3 motion detected' })
      push([{ _id: 47, s: false }, { _id: 48, s: false }, { _id: 49, s: false }])
      await waitFor(async () => (await hap.get(smoke)).value === 0, { message: 'smoke cleared' })
    })

    it('handles numeric lock states from Z-Wave locks (#121)', async function () {
      const current = await hap.find('Front Door', T.LockMechanism, T.LockCurrentState)
      const target = await hap.find('Front Door', T.LockMechanism, T.LockTargetState)
      push([{ _id: 24, s: 0 }])
      await waitFor(async () => (await hap.get(current)).value === 0, { message: 'lock UNSECURED from s:0' })
      assert.strictEqual((await hap.get(target)).value, 0)
      push([{ _id: 24, s: 255 }])
      await waitFor(async () => (await hap.get(current)).value === 1, { message: 'lock SECURED from s:255' })
      assert.strictEqual((await hap.get(target)).value, 1)
      push([{ _id: 24, s: 254 }])
      await waitFor(async () => (await hap.get(current)).value === 3, { message: 'lock UNKNOWN from s:254' })
      assert.strictEqual((await hap.get(target)).value, 1, 'target kept')
      assert.match(hb.log, /Lock 'Front Door' reported an unrecognized state 254; showing it as unknown/)
      push([{ _id: 24, s: true }])
      await waitFor(async () => (await hap.get(current)).value === 1, { message: 'lock SECURED again' })
    })

    it('marks a lock jammed from an inbox alert', async function () {
      const ref = await hap.find('Front Door', T.LockMechanism, T.LockCurrentState)
      mock.pushPubNub({ _id: 'msg1', t: 'inbox_message', da: { sub: 'Alert: Front Door failed to lock' } })
      await waitFor(async () => (await hap.get(ref)).value === 2, { message: 'lock jammed' })
    })

    it('recovers on its own from brief subscribe failures (PubNub retries)', async function () {
      const motion = await hap.find('Family Room Motion', T.MotionSensor, T.MotionDetected)
      push([{ _id: 45, s: false }])
      await waitFor(async () => Number((await hap.get(motion)).value) === 0, { message: 'motion cleared' })
      await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'PubNub long-poll pending' })
      const before = mock.subscribeRequests().length
      mock.failSubscribes(2, 'drop')
      await waitFor(() => mock.subscribeFailures.remaining === 0 && mock.pendingSubscribes.length > 0,
        { timeout: 30000, message: 'PubNub resubscribed after dropped connections' })
      assert.ok(mock.subscribeRequests().length - before >= 2)
      push([{ _id: 45, s: true }])
      await waitFor(async () => Number((await hap.get(motion)).value) === 1, { message: 'motion after recovery' })
    })

    it('reconnects after PubNub gives up, and motion reaches HomeKit again (#172)', async function () {
      this.timeout(90000)
      const motion = await hap.find('Family Room Motion', T.MotionSensor, T.MotionDetected)
      push([{ _id: 45, s: false }])
      await waitFor(async () => Number((await hap.get(motion)).value) === 0, { message: 'motion cleared' })
      await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'PubNub long-poll pending' })
      const logStart = hb.log.length
      // 403 is not retried by PubNub: the client gives up immediately, as it does after exhausting its retries.
      // The first failure kills the long-poll, the second the reconnect handshake (5s later); the reconnect 10s
      // after that succeeds.
      mock.failSubscribes(2, 403)
      await waitFor(() => /PubNub connection lost/.test(hb.log.slice(logStart)), { message: 'connection lost warning' })
      await waitFor(() => /PubNub connection restored/.test(hb.log.slice(logStart)),
        { timeout: 60000, message: 'connection restored after reconnect' })
      await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'PubNub long-poll pending after reconnect' })
      push([{ _id: 45, s: true }])
      await waitFor(async () => Number((await hap.get(motion)).value) === 1, { message: 'motion after reconnect' })
      const lines = hb.log.slice(logStart).split('\n')
      assert.strictEqual(lines.filter((l) => /PubNub connection lost/.test(l)).length, 1, 'one warning per outage')
      assert.strictEqual(lines.filter((l) => /PubNub connection restored/.test(l)).length, 1, 'one recovery line')
      hb.assertAlive()
    })

    it('counts camera motion messages of the enabled kinds only and reports GET=1 while active (#206, #63)', async function () {
      // This instance runs with cameraMotionFromDeter on and cameraMotionFromStatus off.
      const camMotion = await hap.find('Front Doorbell', T.MotionSensor, T.MotionDetected)
      assert.strictEqual(Number((await hap.get(camMotion)).value), 0, 'motion initially off')
      const logStart = hb.log.length
      const push = (ts, device) => mock.pushPubNub({ _id: `${PANEL_ID}|${PARTITION_ID}`, t: 'account_partition', da: { plctx: { ts }, d: [device] } })
      // ODC400 cameras emit deter_on_duty: false on motion when Smart Deter is off
      push('2026-11-24T12:30:00.000000', { _id: 70, deter_on_duty: false, t: 'vivint_odc400_camera_device' })
      await waitFor(() => /\[Front Doorbell\] Motion from a Smart Deter message/.test(hb.log.slice(logStart)), { timeout: 5000, message: 'deter motion' })
      assert.strictEqual(Number((await hap.get(camMotion)).value), 1, 'HAP GET MotionDetected returns 1 during active window')
      push('2026-11-24T12:30:01.000000', { _id: 70, act: 'camera_device', s: 1 })
      await waitFor(() => /Camera \[Front Doorbell\] sent a camera status message \(act\/s\)\. .*"cameraMotionFromStatus"/.test(hb.log.slice(logStart)),
        { timeout: 5000, message: 'status message hint' })
      assert.strictEqual(hb.log.slice(logStart).match(/Motion from a/g).length, 1, 'the status message is not motion')
      // Wait for the camera's 5s motion reset and confirm GET returns 0 again
      await waitFor(async () => Number((await hap.get(camMotion)).value) === 0, { timeout: 8000, message: 'camera motion resets to 0' })
      hb.assertAlive()
    })

    it('survives malformed messages', async function () {
      mock.pushPubNub({ _id: 'msg2', t: 'inbox_message', da: { sub: 'Something failed to lock' } })
      mock.pushPubNub({ _id: 'x', t: 'account_partition', da: { d: [{ _id: 42, s: [true] }] } })
      mock.pushPubNub({ garbage: true })
      await sleep(1500)
      hb.assertAlive()
      const ref = await hap.find('Basement Window', T.ContactSensor, T.ContactSensorState)
      push([{ _id: 42, s: true }])
      await waitFor(async () => (await hap.get(ref)).value === 1, { message: 'contact update after garbage' })
    })
  })

  describe('camera', function () {
    it('answers a snapshot request when the stream is unreachable, without crashing', async function () {
      const accs = await hap.accessories()
      const cam = accs.find((a) => a.name === 'Front Doorbell')
      const logStart = hb.log.length
      const res = await hap.snapshot(cam.aid)
      assert.notStrictEqual(res.status, 200, 'no image expected from an unreachable stream')
      // Snapshots come from the SD stream when the camera has one (#205)
      await waitFor(() => /Snapshot for 'Front Doorbell' from the SD stream/.test(hb.log.slice(logStart)), { timeout: 5000, message: 'SD stream log line' })
      await sleep(500)
      hb.assertAlive()
    })

    it('answers snapshots of a hanging camera at 20s with one ffmpeg, then stops it (#205)', async function () {
      // Garage Camera has only an HD stream, pointing at a server that accepts the connection and never answers
      const cam = (await hap.accessories()).find((a) => a.name === 'Garage Camera')
      const hangUrl = mock.deviceOverrides[71].ciu[0]
      const snapshotFfmpegs = () => cp.execFileSync('ps', ['-A', '-o', 'args='], { encoding: 'utf8' })
        .split('\n').filter((l) => l.includes(hangUrl.replace('rtsp://', '')) && l.includes('image2')).length
      const socketsBefore = mock.hangSockets.length
      const logStart = hb.log.length
      const t0 = Date.now()
      // Two Apple devices asking at the same time
      const [a, b] = await Promise.all([hap.snapshot(cam.aid), sleep(300).then(() => hap.snapshot(cam.aid))])
      const elapsed = Date.now() - t0
      assert.notStrictEqual(a.status, 200)
      assert.notStrictEqual(b.status, 200)
      // Not after 8s as in 2.0.0-beta, and before HomeKit gives up (22s on Homebridge 1.x, 25s on 2.x)
      assert.ok(elapsed >= 19000 && elapsed < 22000, `answered after ${elapsed}ms`)
      const log = hb.log.slice(logStart)
      assert.match(log, /Snapshot for 'Garage Camera' from the HD stream/)
      assert.match(log, /Snapshot for 'Garage Camera' timed out after 20 seconds/)
      assert.strictEqual(log.match(/timed out after 20 seconds/g).length, 1, 'one ffmpeg run for both requests')
      assert.strictEqual(mock.hangSockets.length - socketsBefore, 1, 'one connection to the camera')
      assert.doesNotMatch(log, /didn't respond at all|Snapshot process was killed/)
      await waitFor(() => snapshotFfmpegs() === 0, { timeout: 5000, message: 'snapshot ffmpeg stopped' })
      hb.assertAlive()
    })

    // HomeKit's live-stream setup over HAP: SetupEndpoints, then SelectedRTPStreamConfiguration START
    // HAP ties a stream session to the connection that set it up and ends it when that connection closes,
    // so (like a real controller) every request of a session goes over one keep-alive connection.
    const crypto = require('crypto')
    const http = require('http')
    let streamAgents = []
    afterEach(() => { streamAgents.forEach((a) => a.destroy()); streamAgents = [] })
    const streamSetup = async (cameraName, videoPort) => {
      const agent = new http.Agent({ keepAlive: true, maxSockets: 1 })
      streamAgents.push(agent)
      const hap = new HapClient(hb.hapPort, PIN, { agent })
      const cam = (await hap.accessories()).find((a) => a.name === cameraName)
      const rtp = cam.services.find((s) => s.type === T.CameraRTPStreamManagement)
      const ref = (type) => ({ aid: cam.aid, iid: rtp.characteristics.find((c) => c.type === type).iid })
      const srtp = () => tlv(1, u8(0), 2, crypto.randomBytes(16), 3, crypto.randomBytes(14))
      const setup = async () => {
        const sessionId = crypto.randomBytes(16)
        const value = tlv(1, sessionId, 3, tlv(1, u8(0), 2, '127.0.0.1', 3, u16(videoPort), 4, u16(videoPort + 2)), 4, srtp(), 5, srtp())
        const res = await hap.set(ref(T.SetupEndpoints), value.toString('base64'))
        const status = tlvDecode(Buffer.from((await hap.get(ref(T.SetupEndpoints))).value, 'base64'))[2][0]
        return { res, status, sessionId }
      }
      const start = (sessionId) => hap.set(ref(T.SelectedRTPStreamConfiguration), tlv(
        1, tlv(1, sessionId, 2, u8(1)), // session control: START
        2, tlv( // selected video: H.264 baseline 3.1, 640x360@30
          1, u8(0),
          2, tlv(1, u8(0), 2, u8(0), 3, u8(0)),
          3, tlv(1, u16(640), 2, u16(360), 3, u8(30)),
          4, tlv(1, u8(99), 2, u32(1234), 3, u16(299), 4, f32(0.5), 5, u16(1378)),
        ),
        3, tlv( // selected audio: Opus 16 kHz mono
          1, u8(3),
          2, tlv(1, u8(1), 2, u8(0), 3, u8(1), 4, u8(20)),
          3, tlv(1, u8(110), 2, u32(5678), 3, u16(24), 4, f32(5), 6, u8(13)),
          4, u8(0),
        ),
      ).toString('base64'))
      return { setup, start }
    }
    // Per-run SRTP target ports, so `ps` checks can't see another test run's ffmpeg (e.g. HB1 and HB2 suites in parallel)
    const streamPortBase = 50000 + (process.pid % 2000) * 4
    const streamFfmpegRunning = (videoPort) => cp.execFileSync('ps', ['-A', '-o', 'args='], { encoding: 'utf8' })
      .split('\n').some((l) => l.includes(`srtp://127.0.0.1:${videoPort}?`))

    it('answers a live-stream start immediately and frees the stream slot when the camera is unreachable (#134)', async function () {
      // The mock camera URL (rtsp://127.0.0.1:9) refuses connections: DirectVideoStream answers START right away,
      // fails on ECONNREFUSED, and forceStopStreamingSession frees the HAP slot without spawning FFmpeg.
      const stream = await streamSetup('Front Doorbell', streamPortBase)
      const first = await stream.setup()
      assert.strictEqual(first.res.status, 0)
      assert.strictEqual(first.status, 0, 'SetupEndpoints SUCCESS')

      const logStart = hb.log.length
      const t0 = Date.now()
      const res = await stream.start(first.sessionId)
      assert.strictEqual(res.status, 0, `expected immediate START ack, got ${JSON.stringify(res)}`)
      assert.ok(Date.now() - t0 < 1500, `START answered too slowly (${Date.now() - t0}ms)`)
      await waitFor(
        () => /Direct RTSP->SRTP stream for session \S+ failed before first frame/.test(hb.log.slice(logStart)),
        { timeout: 10000, message: 'unreachable camera failure logged' }
      )
      const log = hb.log.slice(logStart)
      assert.match(log, /\[Front Doorbell\] Starting direct RTSP->SRTP stream for session \S+ \(audio: no, source: panel, stream: HD\)/)

      await waitFor(async () => (await stream.setup()).status === 0, { timeout: 5000, message: 'SetupEndpoints SUCCESS again (not BUSY)' })
      assert.strictEqual(streamFfmpegRunning(streamPortBase), false, 'no FFmpeg video process spawned')
      hb.assertAlive()
    })

    it('answers a live-stream start immediately when the camera hangs, then stops it and releases the slot (#134)', async function () {
      this.timeout(60000)
      const stream = await streamSetup('Garage Camera', streamPortBase + 4000)
      const first = await stream.setup()
      assert.strictEqual(first.status, 0, 'SetupEndpoints SUCCESS')

      const logStart = hb.log.length
      const t0 = Date.now()
      const res = await stream.start(first.sessionId)
      const answeredAfter = Date.now() - t0
      assert.strictEqual(res.status, 0, `START answered with ${JSON.stringify(res)}`)
      assert.ok(answeredAfter < 1500, `answered after ${answeredAfter}ms (immediate, well below HAP 3s warning)`)
      await waitFor(() => mock.hangSockets.length > 0, { timeout: 5000, message: 'DirectVideoStream connected to hanging camera' })

      // Still in use until RTSP DESCRIBE timeout (6s) or first-frame watchdog (15s) fires
      assert.strictEqual((await stream.setup()).status, 1, 'BUSY while the stream is open')
      await waitFor(
        () => /\[Garage Camera\] (?:Direct RTSP->SRTP stream for session \S+ failed before first frame|No video from the camera within 15s; stopping direct stream)/.test(hb.log.slice(logStart)),
        { timeout: 25000, message: 'hanging stream stopped cleanly' }
      )
      await waitFor(async () => (await stream.setup()).status === 0, { timeout: 5000, message: 'stream slot released' })
      assert.strictEqual(streamFfmpegRunning(streamPortBase + 4000), false, 'no FFmpeg video process spawned')
      assert.doesNotMatch(hb.log.slice(logStart), /slow to respond|didn't respond at all/)
      hb.assertAlive()
    })
  })

  describe('hygiene', function () {
    it('never writes credentials or tokens to the log (debug mode)', function () {
      const leaked = Object.entries(SENTINELS)
        .filter(([, v]) => hb.log.includes(v) || hb.log.includes(v.replace(/^s=/, '')) || hb.log.includes(encodeURIComponent(v)))
        .map(([k]) => k)
      const lines = hb.log.split('\n').filter((l) => /SENTINEL_(REFRESH|ROTATED|PANEL_PASSWORD)/.test(l)).slice(0, 5)
      assert.deepStrictEqual(leaked.filter((k) => k !== 'panelUser'), [], `leaked: ${leaked.join(', ')}\n${lines.join('\n')}`)
    })

    it('logs no unhandled errors or plugin identifier warnings', function () {
      const hits = FATAL_PATTERNS.filter((p) => p.test(hb.log)).map(String)
      assert.deepStrictEqual(hits, [], hb.tail(80))
      assert.doesNotMatch(hb.log, /incorrect plugin identifier/, 'registered under scoped @balansse/homebridge-vivint')
    })

    it('makes no unexpected outbound connections', function () {
      const lines = hb.log.split('\n').filter((l) => l.includes('[integration-preload] unexpected outbound'))
      assert.deepStrictEqual(lines, [])
    })

    it('shuts down cleanly on SIGTERM', async function () {
      const t0 = Date.now()
      const exit = await hb.stop()
      assert.ok(exit, 'exited')
      // Homebridge 2.x exits as soon as the event loop is empty, so a fast exit proves the plugin
      // leaves no timers/sockets behind. Homebridge 1.x always waits for a fixed 5s exit timer.
      const hbMajor = Number(require(path.join(HB_PROJECT, 'node_modules', 'homebridge', 'package.json')).version.split('.')[0])
      const limit = hbMajor >= 2 ? 3000 : 6500
      assert.ok(Date.now() - t0 < limit, `shutdown took ${Date.now() - t0}ms (limit ${limit}ms on Homebridge ${hbMajor}.x)`)
    })
  })

  describe('restart', function () {
    let hb2

    afterEach(function () {
      if (hb2 && this.currentTest.state === 'failed') console.log('---- restarted Homebridge log tail ----\n' + hb2.tail(120))
    })

    after(async function () {
      if (hb2) {
        await hb2.stop().catch(() => {})
        if (process.env.HB_LOG_FILE) fs.writeFileSync(process.env.HB_LOG_FILE + '.restart', hb2.log)
      }
    })

    it('reports a smarthomesystem-only account as not supported yet (#82)', async function () {
      mock.override((r) => r.path === '/api/authuser', {
        body: { u: { mbc: 'SENTINEL_CHANNEL_abc', system: [], smarthomesystem: [{ panid: 77 }] } },
      })
      hb2 = new HomebridgeProcess({ storage: hb.storage, hapPort: hb.hapPort, mockPort, certPath: certs.cert, platformConfig: {} })
      hb2.start()
      try {
        await waitFor(() => /This Vivint account type is not supported yet \(smarthomesystem\)/.test(hb2.log),
          { timeout: 60000, message: 'smarthomesystem message' })
        assert.doesNotMatch(hb2.log, /No Vivint system found/)
        await sleep(1000)
        hb2.assertAlive()
        // Logged as "Error while bootstrapping accessories: <message>", but nothing may crash
        assert.ok(![/Unhandled( promise)? rejection/i, /uncaughtException/i].some((p) => p.test(hb2.log)), hb2.tail(80))
      } finally {
        await hb2.stop() // don't leave it holding the HAP port for the next test
      }
    })

    it('restores cached accessories and keeps them working after a restart', async function () {
      const before = await (async () => hb.accessoriesSnapshot)()
      hb2 = new HomebridgeProcess({
        storage: hb.storage, hapPort: hb.hapPort, mockPort, certPath: certs.cert,
        platformConfig: { motionDetectedOccupancySensorMins: 1, lowBatteryLevel: 15 },
      })
      hb2.start()
      const accs = await waitFor(async () => {
        hb2.assertAlive()
        const a = await hap.accessories()
        return a.length === before.length && a
      }, { timeout: 60000, message: 'accessories after restart' })
      assert.deepStrictEqual(accs.map((a) => `${a.aid}:${a.name}`).sort(), before.map((a) => `${a.aid}:${a.name}`).sort(), 'same accessories and aids')
      await waitFor(() => /Adding 0 accessories/.test(hb2.log), { message: 'bootstrap after restart' })
      assert.match(hb2.log, /Removing 0 accessories/)

      const ref = await hap.find('Front Door', T.LockMechanism, T.LockTargetState)
      assert.strictEqual((await hap.set(ref, 1)).status, 0)
      await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'PubNub subscribe after restart' })
      const contact = await hap.find('Basement Window', T.ContactSensor, T.ContactSensorState)
      mock.pushPubNub({ _id: `${PANEL_ID}|${PARTITION_ID}`, t: 'account_partition', da: { plctx: { ts: '2026-11-24T12:00:00.000000' }, d: [{ _id: 42, s: true }] } })
      await waitFor(async () => (await hap.get(contact)).value === 1, { message: 'contact update after restart' })
      assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
    })

    it('re-creates a cached accessory whose device class changed (e.g. contact sensor -> smoke sensor)', async function () {
      // Users upgrading with a 4040/4050/4020 device cached as a ContactSensor hit this path
      await hb2.stop()
      mock.deviceOverrides[42] = { ec: 4040 }
      try {
        hb2 = new HomebridgeProcess({
          storage: hb.storage, hapPort: hb.hapPort, mockPort, certPath: certs.cert,
          platformConfig: { motionDetectedOccupancySensorMins: 1, lowBatteryLevel: 15 },
        })
        hb2.start()
        await waitFor(() => /Adding \d+ accessories/.test(hb2.log), { timeout: 60000, message: 'bootstrap after class change' })
        assert.match(hb2.log, /Removing 1 accessories/)
        assert.match(hb2.log, /Adding 1 accessories/)
        const smoke = await waitFor(() => hap.find('Basement Window', T.SmokeSensor, T.SmokeDetected), { message: 'Basement Window as smoke sensor' })
        const accs = await hap.accessories()
        const matches = accs.filter((a) => a.name === 'Basement Window')
        assert.strictEqual(matches.length, 1, 'exactly one Basement Window accessory (no leftover duplicate)')
        assert.strictEqual(accs.length, hb.accessoriesSnapshot.length, 'accessory count unchanged')
        assert.ok(!matches[0].services.some((s) => s.type === T.ContactSensor), 'old ContactSensor service removed')
        assert.strictEqual((await hap.get(smoke)).value, 0)
        await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'PubNub subscribe after class change' })
        mock.pushPubNub({ _id: `${PANEL_ID}|${PARTITION_ID}`, t: 'account_partition', da: { plctx: { ts: '2026-11-24T13:00:00.000000' }, d: [{ _id: 42, s: true }] } })
        await waitFor(async () => (await hap.get(smoke)).value === 1, { message: 'smoke update after class change' })
        hb2.assertAlive()
        assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
      } finally {
        delete mock.deviceOverrides[42]
      }
    })

    it('reports an expired refresh token clearly without retrying or crashing', async function () {
      await hb2.stop()
      const authBefore = mock.vivintRequests((r) => r.path === '/api/authuser').length
      hb2 = new HomebridgeProcess({
        storage: hb.storage, hapPort: hb.hapPort, mockPort, certPath: certs.cert,
        platformConfig: { refreshToken: 's=EXPIRED_TOKEN' },
      })
      hb2.start()
      await waitFor(() => /Vivint rejected the refresh token \(HTTP 401\)/.test(hb2.log), { timeout: 60000, message: 'auth error message' })
      // Cached accessories are still published but report errors instead of stale values
      const ref = await waitFor(() => hap.find('Front Door', T.LockMechanism, T.LockCurrentState), { message: 'cached lock' })
      const res = await hap.get(ref)
      assert.notStrictEqual(res.status, undefined, `expected an error status, got ${JSON.stringify(res)}`)
      await sleep(3000)
      hb2.assertAlive()
      assert.strictEqual(mock.vivintRequests((r) => r.path === '/api/authuser').length - authBefore, 1, 'no login retries on 401')
      assert.ok(!hb2.log.includes('EXPIRED_TOKEN'), 'token not logged')
      assert.doesNotMatch(hb2.log, /Retrying in/, 'an invalid token is final (#204)')
    })

    // A Vivint error while starting used to leave every accessory at "No Response" until a restart (#204)
    const failSystemFetch = (times) => mock.override((r) => r.path === `/api/systems/${PANEL_ID}`, { status: 500, body: { msg: 'mock failure' }, times })
    const RETRY_LINE = /Could not connect to Vivint \(GET \/api\/systems\/13 failed: HTTP 500\)\. Retrying in 1 minute\./

    it('shuts down promptly while waiting to retry a failed start (#204)', async function () {
      await hb2.stop()
      failSystemFetch(1)
      hb2 = new HomebridgeProcess({
        storage: hb.storage, hapPort: hb.hapPort, mockPort, certPath: certs.cert,
        platformConfig: { motionDetectedOccupancySensorMins: 1, lowBatteryLevel: 15 },
      })
      hb2.start()
      await waitFor(() => RETRY_LINE.test(hb2.log), { timeout: 60000, message: 'retry message' })
      assert.doesNotMatch(hb2.log, /Error while bootstrapping accessories/)
      // The pending retry timer must not keep Homebridge alive (Homebridge 2.x exits once the event loop is empty)
      hb2.assertAlive()
      const t0 = Date.now()
      assert.ok(await hb2.stop(), 'exited')
      const hbMajor = Number(require(path.join(HB_PROJECT, 'node_modules', 'homebridge', 'package.json')).version.split('.')[0])
      const limit = hbMajor >= 2 ? 3000 : 6500
      assert.ok(Date.now() - t0 < limit, `shutdown took ${Date.now() - t0}ms (limit ${limit}ms on Homebridge ${hbMajor}.x)`)
      assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
    })

    it('retries a failed start and recovers without a restart (#204)', async function () {
      failSystemFetch(1)
      hb2 = new HomebridgeProcess({
        storage: hb.storage, hapPort: hb.hapPort, mockPort, certPath: certs.cert,
        platformConfig: { motionDetectedOccupancySensorMins: 1, lowBatteryLevel: 15 },
      })
      hb2.start()
      await waitFor(() => RETRY_LINE.test(hb2.log), { timeout: 60000, message: 'retry message' })
      const systemFetches = () => mock.vivintRequests((r) => r.path === `/api/systems/${PANEL_ID}`).length
      const fetchesBefore = systemFetches()

      // While waiting, cached accessories report errors instead of stale values
      const lock = await waitFor(() => hap.find('Front Door', T.LockMechanism, T.LockCurrentState), { message: 'cached lock' })
      const failing = await hap.get(lock)
      assert.notStrictEqual(failing.status, undefined, `expected an error status, got ${JSON.stringify(failing)}`)

      await waitFor(() => /Connected to Vivint after 2 attempts/.test(hb2.log), { timeout: 75000, message: 'second attempt' })
      assert.strictEqual(systemFetches() - fetchesBefore, 1, 'one more system fetch')
      // (No "Removing 0" check: an earlier test leaves a re-classified accessory in the cache)
      await waitFor(() => /Adding \d+ accessories/.test(hb2.log), { timeout: 10000, message: 'bootstrap after retry' })

      // The accessories answer again (the error handler is gone) and real-time updates arrive
      const ok = await waitFor(async () => {
        const res = await hap.get(lock)
        return res.status === undefined && res
      }, { message: 'lock answers after the retry' })
      assert.strictEqual(ok.value, 1, 'secured')
      await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'PubNub subscribe after retry' })
      const contact = await hap.find('Basement Window', T.ContactSensor, T.ContactSensorState)
      mock.pushPubNub({ _id: `${PANEL_ID}|${PARTITION_ID}`, t: 'account_partition', da: { plctx: { ts: '2026-11-24T16:00:00.000000' }, d: [{ _id: 42, s: true }] } })
      await waitFor(async () => (await hap.get(contact)).value === 1, { message: 'contact update after retry' })
      hb2.assertAlive()
      assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
    })

    // Accessory cache written by Homebridge; strip `panelId` to simulate a cache from a version before 2.0.0-beta.1
    const cacheFile = () => path.join(hb.storage, 'accessories', 'cachedAccessories')
    const readCache = () => JSON.parse(fs.readFileSync(cacheFile(), 'utf8'))
    const stripPanelIds = () => {
      const cache = readCache()
      cache.forEach((acc) => { delete acc.context.panelId })
      fs.writeFileSync(cacheFile(), JSON.stringify(cache))
      return cache.length
    }
    const startHb2 = async (platformConfig) => {
      hb2 = new HomebridgeProcess({ storage: hb.storage, hapPort: hb.hapPort, mockPort, certPath: certs.cert, platformConfig })
      hb2.start()
      await waitFor(() => /Adding \d+ accessories/.test(hb2.log), { timeout: 60000, message: 'bootstrap' })
    }

    it('keeps accessories cached by older versions (no panelId, legacy plugin name) and records their panel', async function () {
      await hb2.stop()
      // Settle the cache first (earlier tests leave a re-classified accessory behind)
      await startHb2({ motionDetectedOccupancySensorMins: 1, lowBatteryLevel: 15 })
      await hb2.stop()
      const cacheBefore = readCache()
      cacheBefore.forEach((acc) => {
        delete acc.context.panelId
        acc.plugin = 'homebridge-vivint'
      })
      fs.writeFileSync(cacheFile(), JSON.stringify(cacheBefore))
      const cached = cacheBefore.length
      assert.ok(cached > 10)
      await startHb2({ motionDetectedOccupancySensorMins: 1, lowBatteryLevel: 15 })
      assert.match(hb2.log, /Removing 0 accessories/)
      assert.match(hb2.log, /Adding 0 accessories/)
      assert.doesNotMatch(hb2.log, /incorrect plugin identifier/)
      await hb2.stop()
      const cache = readCache()
      assert.strictEqual(cache.length, cached)
      assert.deepStrictEqual([...new Set(cache.map((acc) => acc.context.panelId))], [PANEL_ID])
    })

    it('keeps the cached panel when panelId is unset and Vivint returns systems in a different order (#133)', async function () {
      // Cache currently holds PANEL_ID (Home) accessories; reverse authuser order so Cabin (14) comes first
      mock.reverseSystemOrder = true
      try {
        await startHb2({})
        assert.match(hb2.log, new RegExp(`keeping cached system \\[PanelId\\]:${PANEL_ID} \\[Name\\]:Home`))
        assert.match(hb2.log, /Removing 0 accessories/)
        assert.match(hb2.log, /Adding 0 accessories/)
        const accs = await hap.accessories()
        assert.ok(accs.some((a) => a.name === 'Front Door'), 'Home accessories preserved')
        assert.ok(!accs.some((a) => a.name === 'Cabin Door'), 'did not switch to Cabin')
        hb2.assertAlive()
        assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
      } finally {
        mock.reverseSystemOrder = false
      }
    })

    it('does not wipe cached accessories when Vivint returns an empty device list on startup', async function () {
      await hb2.stop()
      const cachedBefore = readCache().length
      assert.ok(cachedBefore > 10)
      mock.override((r) => r.method === 'GET' && r.path === `/api/systems/${PANEL_ID}`, {
        status: 200,
        body: { system: { panid: PANEL_ID, pnlctx: { ts: SNAPSHOT_TS }, par: [{ parid: PARTITION_ID, s: 0, d: [] }] } },
        times: 1,
      })
      hb2 = new HomebridgeProcess({ storage: hb.storage, hapPort: hb.hapPort, mockPort, certPath: certs.cert, platformConfig: {} })
      hb2.start()
      await waitFor(() => /Vivint returned an empty device list for panel 13; keeping \d+ cached accessories.*Retrying in/.test(hb2.log),
        { timeout: 60000, message: 'empty snapshot guarded and retried' })
      assert.doesNotMatch(hb2.log, /Removing \d+ accessories/, 'did not unregister cached accessories')
      await hb2.stop()
      assert.strictEqual(readCache().length, cachedBefore, 'cache preserved on disk')
    })

    it('switches to the configured panelId, replacing the other system\'s accessories (#133)', async function () {
      const cached = stripPanelIds() // legacy accessories belong to the first system
      await startHb2({ panelId: SECOND_PANEL_ID })
      assert.match(hb2.log, new RegExp(`Using Vivint system \\[PanelId\\]:${SECOND_PANEL_ID} \\[Name\\]:Cabin \\(configured panelId\\)`))
      assert.match(hb2.log, new RegExp(`Removing ${cached} accessories`))
      assert.match(hb2.log, /Adding 3 accessories/)

      let lastNames = []
      const accs = await waitFor(async () => {
        const a = await hap.accessories()
        lastNames = a.map((x) => `${x.aid}:${x.name}`)
        return a.some((x) => x.name === 'Cabin Door') && a
      }, { timeout: 40000, message: 'Cabin accessories' }).catch((err) => { throw new Error(`${err.message}; HAP has: ${lastNames.join(', ')}`) })
      const names = accs.map((a) => a.name).filter((n) => !n.startsWith('Vivint Test Bridge')).sort()
      assert.deepStrictEqual(names, ['Cabin Door', 'Cabin Panel', 'Cabin Window'])

      const lock = await hap.find('Cabin Door', T.LockMechanism, T.LockTargetState)
      assert.strictEqual((await hap.set(lock, 1)).status, 0)
      const put = await waitFor(() => mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/locks/24')).pop(), { message: 'lock PUT' })
      assert.strictEqual(put.path, `/api/${SECOND_PANEL_ID}/${SECOND_PARTITION_ID}/locks/24`)

      await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'PubNub subscribe' })
      const window = await hap.find('Cabin Window', T.ContactSensor, T.ContactSensorState)
      mock.pushPubNub({ _id: `${PANEL_ID}|${PARTITION_ID}`, t: 'account_partition', panid: PANEL_ID, da: { plctx: { ts: '2026-11-24T14:00:00.000000' }, d: [{ _id: 42, s: true }] } })
      await sleep(1500)
      assert.strictEqual((await hap.get(window)).value, 0, 'first system\'s update ignored')
      mock.pushPubNub({ _id: `${SECOND_PANEL_ID}|${SECOND_PARTITION_ID}`, t: 'account_partition', panid: SECOND_PANEL_ID, da: { plctx: { ts: '2026-11-24T14:00:01.000000' }, d: [{ _id: 42, s: true }] } })
      await waitFor(async () => (await hap.get(window)).value === 1, { message: 'Cabin Window update' })
      hb2.assertAlive()
      assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
    })

    it('reports an unknown configured panelId clearly', async function () {
      await hb2.stop()
      await new Promise((r) => setTimeout(r, 200))
      hb2 = new HomebridgeProcess({ storage: hb.storage, hapPort: hb.hapPort, mockPort, certPath: certs.cert, platformConfig: { panelId: 99 } })
      hb2.start()
      await waitFor(() => /Configured panelId 99 was not found on this Vivint account\. Available systems: \[PanelId\]:13 \[Name\]:Home, \[PanelId\]:14 \[Name\]:Cabin/.test(hb2.log),
        { timeout: 60000, message: 'unknown panelId error' })
      await sleep(1000)
      hb2.assertAlive()
      assert.ok(!/Error while bootstrapping accessories/.test(hb2.log))
    })

    it('sets up a camera listed in doorbellCameraIds (or advertising Doorbell capability) as a doorbell, and back, without re-creating it (#12, #32)', async function () {
      await hb2.stop()
      // Previous multi-system test left the cache on Cabin (14); explicitly switch back to Home (13) first
      await startHb2({ panelId: PANEL_ID })
      await hb2.stop()
      const services = async (name) => {
        const acc = (await hap.accessories()).find((a) => a.name === name)
        return { aid: acc.aid, types: acc.services.map((s) => s.type) }
      }

      // Lines logged right after "Adding N accessories" can arrive in a later stdout chunk: wait for them
      const waitForLog = (re, message) => waitFor(() => re.test(hb2.log), { timeout: 10000, message })
      await startHb2({ doorbellCameraIds: ['Garage Camera'] })
      await waitForLog(/Camera \[Garage Camera\] \[ID\]:71 is set up as a doorbell/, 'Garage Camera set up as a doorbell')
      await waitForLog(/Camera \[Front Doorbell\] \[ID\]:70 is set up as a doorbell/, 'Front Doorbell set up as a doorbell')
      const asDoorbell = await waitFor(async () => {
        const s = await services('Garage Camera')
        return s.types.includes(T.Doorbell) && s
      }, { message: 'Garage Camera with a Doorbell service' })
      assert.ok(asDoorbell.types.includes(T.ContactSensor), 'doorbell button sensor')

      // CapabilityCategoryType.Doorbell (2) detects a doorbell automatically even without doorbellCameraIds
      await hb2.stop()
      const orig71 = mock.deviceOverrides[71]
      mock.deviceOverrides[71] = { ...orig71, caca: [{ t: 1, ca: [3] }, { t: 2, ca: [4] }] }
      try {
        await startHb2({})
        assert.match(hb2.log, /Removing 0 accessories/)
        assert.match(hb2.log, /Adding 0 accessories/)
        const autoDoorbell = await waitFor(async () => {
          const s = await services('Garage Camera')
          return s.types.includes(T.Doorbell) && s
        }, { message: 'Garage Camera auto-detected as doorbell via CapabilityCategory' })
        assert.strictEqual(autoDoorbell.aid, asDoorbell.aid, 'same accessory on auto doorbell detection')
      } finally {
        mock.deviceOverrides[71] = orig71
      }

      // A ring (DingDong) rings the HomeKit doorbell. HomeKit receives the ring and the button pulse as events,
      // which this HTTP client does not subscribe to, so the log line is checked instead.
      await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'PubNub subscribe' })
      const logStart = hb2.log.length
      mock.pushPubNub({ _id: `${PANEL_ID}|${PARTITION_ID}`, t: 'account_partition', da: { plctx: { ts: '2026-11-24T15:00:00.000000' }, d: [{ _id: 71, dng: true }] } })
      await waitFor(() => /\[Garage Camera\] Doorbell rang/.test(hb2.log.slice(logStart)), { timeout: 5000, message: 'doorbell ring' })

      // Removed from the list: back to a plain camera, same accessory (no re-registration)
      await hb2.stop()
      await startHb2({})
      assert.match(hb2.log, /Removing 0 accessories/)
      assert.match(hb2.log, /Adding 0 accessories/)
      await waitForLog(/Camera \[Garage Camera\] \[ID\]:71 is set up as a camera\. If it is a doorbell, add its name or ID to "doorbellCameraIds"/,
        'Garage Camera set up as a camera')
      const asCamera = await waitFor(async () => {
        const s = await services('Garage Camera')
        return !s.types.includes(T.Doorbell) && s
      }, { message: 'Garage Camera without a Doorbell service' })
      assert.strictEqual(asCamera.aid, asDoorbell.aid, 'same accessory')
      assert.ok(!asCamera.types.includes(T.ContactSensor), 'button sensor removed')
      assert.ok(asCamera.types.includes(T.CameraRTPStreamManagement) && asCamera.types.includes(T.MotionSensor))
      assert.ok((await services('Front Doorbell')).types.includes(T.Doorbell), 'name-based doorbell unchanged')
      hb2.assertAlive()
      assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
    })

    it('enables HomeKit Secure Video in place (with hksvCameraIds filter) and disables it cleanly without re-creating accessories (#63)', async function () {
      await hb2.stop()
      const waitForLog = (re, message) => waitFor(() => re.test(hb2.log), { timeout: 10000, message })
      const getAcc = async (name) => (await hap.accessories()).find((a) => a.name === name)
      const svcTypes = (acc) => acc.services.map((s) => s.type)

      // Baseline: HKSV is off by default; capture Front Doorbell's aid
      await startHb2({})
      const beforeDoorbell = await waitFor(() => getAcc('Front Doorbell'), { message: 'baseline Front Doorbell' })
      assert.ok(!svcTypes(beforeDoorbell).includes(T.CameraRecordingManagement), 'HKSV off by default')
      assert.ok(!svcTypes(beforeDoorbell).includes(T.CameraOperatingMode))
      assert.ok(!svcTypes(beforeDoorbell).includes(T.DataStreamTransportManagement))

      // Enable HKSV on Front Doorbell only (hksvCameraIds filter)
      await hb2.stop()
      await startHb2({ enableHksv: true, hksvCameraIds: ['Front Doorbell'], hksvVideoProcessing: 'copy', hksvMotionTimeoutSecs: 20 })
      assert.match(hb2.log, /Removing 0 accessories/)
      assert.match(hb2.log, /Adding 0 accessories/)
      await waitForLog(/Camera \[Front Doorbell\] \[ID\]:70 has HomeKit Secure Video enabled \(video: copy, stream: HD, motion hold: 20s\)/,
        'HKSV enabled log line')
      await waitForLog(/Camera \[Front Doorbell\] \[HKSV\] Waiting for Apple Home to enable recording/,
        'HKSV waiting-for-Apple-Home hint logged when recording is not yet active')

      const doorbell = await waitFor(async () => {
        const acc = await getAcc('Front Doorbell')
        return acc && svcTypes(acc).includes(T.CameraRecordingManagement) && acc
      }, { message: 'Front Doorbell HKSV services' })
      assert.strictEqual(doorbell.aid, beforeDoorbell.aid, 'same accessory (no re-registration)')
      assert.ok(svcTypes(doorbell).includes(T.CameraOperatingMode), 'CameraOperatingMode present')
      assert.ok(svcTypes(doorbell).includes(T.DataStreamTransportManagement), 'DataStreamTransportManagement present')

      // Confirm api.updatePlatformAccessories flushed the in-place HKSV services to cachedAccessories on disk while still running
      await waitFor(() => {
        const cachedDoorbell = readCache().find((a) => a.context && a.context.id === 70)
        return cachedDoorbell && cachedDoorbell.services.some((s) => /^0*204(-|$)/i.test(s.UUID))
      }, { timeout: 5000, message: 'CameraRecordingManagement persisted to cachedAccessories before shutdown' })

      const garage = await getAcc('Garage Camera')
      assert.ok(!svcTypes(garage).includes(T.CameraRecordingManagement), 'Garage Camera excluded by hksvCameraIds')

      // Verify RecordingManagement links both MotionSensor and DataStreamTransportManagement
      const recSvc = doorbell.services.find((s) => s.type === T.CameraRecordingManagement)
      const motionSvc = doorbell.services.find((s) => s.type === T.MotionSensor)
      const hdsSvc = doorbell.services.find((s) => s.type === T.DataStreamTransportManagement)
      assert.ok(recSvc.linked.includes(motionSvc.iid), `RecordingManagement linked (${recSvc.linked}) includes MotionSensor (${motionSvc.iid})`)
      assert.ok(recSvc.linked.includes(hdsSvc.iid), `RecordingManagement linked (${recSvc.linked}) includes DataStreamTransportManagement (${hdsSvc.iid})`)

      // Verify SupportedCameraRecordingConfiguration TLV8 (prebuffer >= 4000ms, MOTION trigger, fMP4 4000ms)
      const supRecRef = await hap.find('Front Doorbell', T.CameraRecordingManagement, T.SupportedCameraRecordingConfiguration)
      const supRecTlv = tlvDecode(Buffer.from((await hap.get(supRecRef)).value, 'base64'))
      assert.strictEqual(supRecTlv[1].readInt32LE(0), 4000, 'prebufferLength = 4000ms')
      assert.ok((supRecTlv[2].readInt32LE(0) & 0x01) !== 0, 'MOTION event trigger advertised')
      const containerTlv = tlvDecode(supRecTlv[3])
      assert.strictEqual(containerTlv[1][0], 0, 'FRAGMENTED_MP4 container')
      assert.strictEqual(tlvDecode(containerTlv[2])[1].readInt32LE(0), 4000, 'fragmentLength = 4000ms')

      // Verify SupportedVideoRecordingConfiguration & SupportedAudioRecordingConfiguration are populated
      const supRecVal = (await hap.get(supRecRef)).value
      const supVidRef = await hap.find('Front Doorbell', T.CameraRecordingManagement, T.SupportedVideoRecordingConfiguration)
      const supAudRef = await hap.find('Front Doorbell', T.CameraRecordingManagement, T.SupportedAudioRecordingConfiguration)
      const supVidVal = (await hap.get(supVidRef)).value
      const supAudVal = (await hap.get(supAudRef)).value
      assert.ok(Buffer.from(supVidVal, 'base64').length > 0)
      assert.ok(Buffer.from(supAudVal, 'base64').length > 0)

      // HAP-NodeJS marks SelectedCameraRecordingConfiguration / Active / HomeKitCameraActive as adminOnlyAccess,
      // so unauthenticated insecure-mode (-I) writes must be rejected with INSUFFICIENT_PRIVILEGES (-70401).
      const selectedTlv = tlv(
        1, tlv(1, u32(4000), 2, u32(1), 3, tlv(1, u8(0), 2, tlv(1, u32(4000)))),
        2, tlv(1, u8(0), 2, tlv(1, u8(2), 2, u8(2), 3, u32(2000), 4, u32(4000)), 3, tlv(1, u16(1920), 2, u16(1080), 3, u8(30))),
        3, tlv(1, u8(0), 2, tlv(1, u8(1), 2, u8(0), 3, u8(3), 4, u32(32))),
      ).toString('base64')
      const selRef = await hap.find('Front Doorbell', T.CameraRecordingManagement, T.SelectedCameraRecordingConfiguration)
      assert.strictEqual((await hap.set(selRef, selectedTlv)).status, -70401, 'adminOnlyAccess enforced on insecure HAP write')

      // Exercise real RecordingManagement deserialization via HAP-NodeJS ControllerStorage (same format on HB1 & HB2):
      // proves our deterministic configurationHash matches and replays SelectedCameraRecordingConfiguration + Active
      // into CameraRecordingDelegate, and mirrors HomeKitCameraActive -> MotionSensor.StatusActive.
      const crypto = require('crypto')
      const configHash = crypto.createHash('sha256').update(supRecVal).update(supVidVal).update(supAudVal).digest('hex')
      const storageFile = path.join(hb.storage, 'persist', 'ControllerStorage.CC223DE3CE31.json')
      const writeControllerState = (recordingState) => {
        const doorbellUuid = readCache().find((a) => a.context && a.context.id === 70).UUID
        const layout = fs.existsSync(storageFile) ? JSON.parse(fs.readFileSync(storageFile, 'utf8')) : { accessories: {} }
        layout.accessories[doorbellUuid] = [{
          type: 'camera',
          controllerData: {
            data: {
              streamManagements: [{ id: 0, active: true }, { id: 1, active: true }],
              recordingManagement: {
                configurationHash: { algorithm: 'sha256', hash: configHash },
                selectedConfiguration: selectedTlv,
                recordingActive: true,
                recordingAudioActive: true,
                eventSnapshotsActive: true,
                homeKitCameraActive: true,
                periodicSnapshotsActive: true,
                ...recordingState,
              },
            },
          },
        }]
        fs.writeFileSync(storageFile, JSON.stringify(layout))
      }

      // Restart with persisted active HKSV configuration -> delegate receives updateRecordingConfiguration & updateRecordingActive
      await hb2.stop()
      writeControllerState({ recordingActive: true, recordingAudioActive: true, homeKitCameraActive: true })
      await startHb2({ enableHksv: true, hksvCameraIds: ['Front Doorbell'], hksvVideoProcessing: 'copy', hksvMotionTimeoutSecs: 20 })
      await waitForLog(/\[Front Doorbell\] \[HKSV\] Recording configuration updated \(1920x1080x30, 2000kbps, fragment 4000ms\)/,
        'HKSV configuration replayed to delegate')
      await waitForLog(/\[Front Doorbell\] \[HKSV\] Recording active -> true/, 'HKSV active replayed to delegate')
      assert.doesNotMatch(hb2.log, /Waiting for Apple Home to enable recording/, 'waiting hint omitted once recordingActive is restored')
      const activeRef = await hap.find('Front Doorbell', T.CameraRecordingManagement, T.Active)
      const recAudioRef = await hap.find('Front Doorbell', T.CameraRecordingManagement, T.RecordingAudioActive)
      const statusActiveRef = await hap.find('Front Doorbell', T.MotionSensor, T.StatusActive)
      assert.strictEqual((await hap.get(selRef)).value, selectedTlv, 'SelectedCameraRecordingConfiguration restored')
      assert.strictEqual(Number((await hap.get(activeRef)).value), 1)
      assert.strictEqual(Number((await hap.get(recAudioRef)).value), 1)
      assert.strictEqual(Number((await hap.get(statusActiveRef)).value), 1)

      // Clean shutdown timing check (proves no leaked HKSV timers/handles)
      const stopT0 = Date.now()
      assert.ok(await hb2.stop(), 'exited cleanly with HKSV active')
      const hbMajor = Number(require(path.join(HB_PROJECT, 'node_modules', 'homebridge', 'package.json')).version.split('.')[0])
      const limit = hbMajor >= 2 ? 3000 : 6500
      assert.ok(Date.now() - stopT0 < limit, `HKSV shutdown took ${Date.now() - stopT0}ms (limit ${limit}ms)`)
      assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))

      // Restart with HomeKitCameraActive = false -> MotionSensor.StatusActive becomes 0 and snapshots are rejected
      writeControllerState({ homeKitCameraActive: false })
      await startHb2({ enableHksv: true, hksvCameraIds: ['Front Doorbell'] })
      const statusOffRef = await waitFor(() => hap.find('Front Doorbell', T.MotionSensor, T.StatusActive), { message: 'StatusActive ref' })
      assert.strictEqual(Number((await hap.get(statusOffRef)).value), 0, 'MotionSensor StatusActive mirrored from HomeKitCameraActive=false')
      const rejectedSnap = await hap.snapshot(doorbell.aid)
      assert.strictEqual(rejectedSnap.status, 207, 'snapshot rejected when camera is Off')

      // Disable HKSV again: services removed in place without re-registration
      await hb2.stop()
      await startHb2({ enableHksv: false })
      assert.match(hb2.log, /Removing 0 accessories/)
      assert.match(hb2.log, /Adding 0 accessories/)
      const disabledDoorbell = await waitFor(async () => {
        const acc = await getAcc('Front Doorbell')
        return acc && !svcTypes(acc).includes(T.CameraRecordingManagement) && acc
      }, { message: 'HKSV services removed' })
      assert.strictEqual(disabledDoorbell.aid, beforeDoorbell.aid, 'same accessory after disabling HKSV')
      assert.ok(!svcTypes(disabledDoorbell).includes(T.CameraOperatingMode))
      assert.ok(!svcTypes(disabledDoorbell).includes(T.DataStreamTransportManagement))
      assert.ok(svcTypes(disabledDoorbell).includes(T.CameraRTPStreamManagement) && svcTypes(disabledDoorbell).includes(T.MotionSensor))
      hb2.assertAlive()
      assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
    })

    it('adds and removes panel reboot switch (F1, #148) and sensor bypass switches (F2) in place without re-creating accessories', async function () {
      await hb2.stop()
      const getAcc = async (name) => (await hap.accessories()).find((a) => a.name === name)
      const hasSwitch = (acc) => acc.services.some((s) => s.type === T.Switch)

      // Baseline: both switches off by default
      await startHb2({})
      const beforePanel = await waitFor(() => getAcc('Panel'), { message: 'baseline Panel' })
      const beforeWindow = await waitFor(() => getAcc('Basement Window'), { message: 'baseline Basement Window' })
      assert.strictEqual(hasSwitch(beforePanel), false, 'no reboot switch by default')
      assert.strictEqual(hasSwitch(beforeWindow), false, 'no bypass switch by default')

      // Enable both switches -> added in place, same aids
      await hb2.stop()
      await startHb2({ showPanelRebootSwitch: true, showSensorBypassSwitches: true })
      assert.match(hb2.log, /Removing 0 accessories/)
      assert.match(hb2.log, /Adding 0 accessories/)

      const panelAcc = await waitFor(async () => {
        const acc = await getAcc('Panel')
        return acc && hasSwitch(acc) && acc
      }, { message: 'Panel Reboot switch added' })
      const windowAcc = await waitFor(async () => {
        const acc = await getAcc('Basement Window')
        return acc && hasSwitch(acc) && acc
      }, { message: 'Basement Window Bypass switch added' })
      assert.strictEqual(panelAcc.aid, beforePanel.aid, 'Panel not re-created')
      assert.strictEqual(windowAcc.aid, beforeWindow.aid, 'Basement Window not re-created')

      // Trigger panel reboot switch -> POST /api/systems/13/reboot-panel and auto-reset to 0
      const rebootsBefore = mock.vivintRequests((r) => r.method === 'POST' && r.path === `/api/systems/${PANEL_ID}/reboot-panel`).length
      const rebootRef = await hap.find('Panel', T.Switch, T.On)
      assert.strictEqual(Number((await hap.get(rebootRef)).value), 0)
      assert.strictEqual((await hap.set(rebootRef, 1)).status, 0)
      assert.strictEqual(mock.vivintRequests((r) => r.method === 'POST' && r.path === `/api/systems/${PANEL_ID}/reboot-panel`).length, rebootsBefore + 1)
      await waitFor(async () => Number((await hap.get(rebootRef)).value) === 0, { timeout: 5000, message: 'reboot switch auto-resets off' })

      // Toggle sensor bypass switch -> PUT /api/13/1/sensors/42 { _id: 42, b: 2 }, then PubNub clears it
      await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'PubNub subscribe ready for bypass test' })
      const bypassRef = await hap.find('Basement Window', T.Switch, T.On)
      assert.strictEqual(Number((await hap.get(bypassRef)).value), 0)
      assert.strictEqual((await hap.set(bypassRef, 1)).status, 0)
      const bypassPut = mock.vivintRequests((r) => r.method === 'PUT' && r.path === `/api/${PANEL_ID}/${PARTITION_ID}/sensors/42`).pop()
      assert.deepStrictEqual(JSON.parse(bypassPut.body), { _id: 42, b: 2 })
      assert.strictEqual(Number((await hap.get(bypassRef)).value), 1)

      mock.pushPubNub({
        _id: `${PANEL_ID}|${PARTITION_ID}`,
        t: 'account_partition',
        da: { plctx: { ts: '2026-11-24T17:00:00.000000' }, d: [{ _id: 42, b: 0 }] },
      })
      await waitFor(async () => Number((await hap.get(bypassRef)).value) === 0, { timeout: 5000, message: 'bypass cleared via PubNub' })

      // Disable both switches -> removed in place, same aids
      await hb2.stop()
      await startHb2({ showPanelRebootSwitch: false, showSensorBypassSwitches: false })
      assert.match(hb2.log, /Removing 0 accessories/)
      assert.match(hb2.log, /Adding 0 accessories/)
      const afterPanel = await getAcc('Panel')
      const afterWindow = await getAcc('Basement Window')
      assert.strictEqual(afterPanel.aid, beforePanel.aid)
      assert.strictEqual(afterWindow.aid, beforeWindow.aid)
      assert.strictEqual(hasSwitch(afterPanel), false)
      assert.strictEqual(hasSwitch(afterWindow), false)
      hb2.assertAlive()
      assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
    })

    it('shows a dimmer as an outlet in place, sends the chosen fan time, and uses still images for a DBC450', async function () {
      const getAcc = async (name) => (await hap.accessories()).find((a) => a.name === name)
      const svcTypes = (acc) => acc.services.map((s) => s.type)
      const none = ['rtsp://127.0.0.1:9/None']
      await hb2.stop()
      mock.extraDevices = [{ _id: 9005602, t: 'camera_device', act: 'vivint_dbc450_camera_device', n: 'Gen 3', ol: true,
        ciu: none, cius: none, ceu: none, ceus: none, ctd: '2026-12-22T19:59:11Z' }]
      try {
        await startHb2({})
        const before = await waitFor(() => getAcc('Kitchen Light'), { message: 'dimmer' })
        assert.ok(svcTypes(before).includes(T.Lightbulb))
        await hb2.stop()

        await startHb2({ outletDeviceIds: ['Kitchen Light'], thermostatFanOnMode: 103 })
        assert.match(hb2.log, /Removing 0 accessories/)
        const outlet = await waitFor(async () => {
          const acc = await getAcc('Kitchen Light')
          return acc && svcTypes(acc).includes(T.Outlet) && acc
        }, { message: 'dimmer shown as an outlet' })
        assert.strictEqual(outlet.aid, before.aid, 'same accessory')
        assert.ok(!svcTypes(outlet).includes(T.Lightbulb))

        const lastPut = (suffix) => mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith(suffix)).pop()
        await hap.set(await hap.find('Kitchen Light', T.Outlet, T.On), true)
        assert.strictEqual(JSON.parse((await waitFor(() => lastPut('/switches/61'), { message: 'switch PUT' })).body).s, true)
        await hap.set(await hap.find('Hall Thermostat', T.Fan, T.On), true)
        const fan = await waitFor(() => lastPut('/thermostats/50'), { message: 'fan PUT' })
        assert.ok(Object.values(JSON.parse(fan.body)).includes(103), fan.body)

        const image = await hap.snapshot((await getAcc('Gen 3')).aid)
        assert.strictEqual(image.status, 200)
        assert.ok(image.raw.equals(THUMBNAIL_JPEG), 'binary image unchanged')
        const download = mock.requests.find((r) => r.host === 'thumbs.vivintsky.com')
        assert.strictEqual(download.headers.cookie, undefined)
        assert.ok(!hb2.log.includes('SENTINEL_THUMB_SIGNATURE'))
        await hb2.stop()

        await startHb2({})
        const restored = await waitFor(async () => {
          const acc = await getAcc('Kitchen Light')
          return acc && svcTypes(acc).includes(T.Lightbulb) && acc
        }, { message: 'dimmer shown as a light again' })
        assert.strictEqual(restored.aid, before.aid)
        assert.ok(!svcTypes(restored).includes(T.Outlet))
        hb2.assertAlive()
        assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
      } finally {
        mock.extraDevices = []
      }
    })

    it('shows cameras as separate accessories, serves previews over one permanent connection, and bridges them again', async function () {
      const ffmpeg = process.env.FFMPEG_PATH
      if (!ffmpeg) this.skip()
      const { startCamera } = require('./mock-camera')
      const { splitAnnexBIfPresent } = require('../../lib/h264_rtp.js')
      const h264 = cp.execFileSync(ffmpeg, ['-loglevel', 'error', '-f', 'lavfi', '-i', 'testsrc=size=320x180:rate=10:duration=1', '-c:v', 'libx264',
        '-preset', 'ultrafast', '-x264-params', 'sliced-threads=0:slices=1', '-profile:v', 'baseline', '-pix_fmt', 'yuv420p', '-g', '10', '-f', 'h264', 'pipe:1'])
      const nalus = splitAnnexBIfPresent(h264)
      const ofType = (...types) => nalus.filter((n) => types.includes(n[0] & 0x1f))
      const camera = await startCamera({ sps: ofType(7)[0], pps: ofType(8)[0] })
      const frames = ofType(1, 5)
      let n = 0
      const timer = setInterval(() => { camera.frame(frames[n % frames.length], n * 9000); n++ }, 100)

      const names = async (client) => (await client.accessories()).map((a) => a.name)
      await hb2.stop()
      const previous = mock.deviceOverrides[70]
      mock.deviceOverrides[70] = { ...previous, ciu: [camera.url], cius: undefined }
      try {
        await startHb2({ unbridgeCameras: true, prebufferCameraIds: ['Front Doorbell'], snapshotCacheSecs: 0 })
        const port = Number((await waitFor(() => /Front Doorbell.* is running on port (\d+)/.exec(hb2.log), { message: 'separate camera' }))[1])
        const bridged = await waitFor(async () => { const l = await names(hap); return l.length > 1 && l }, { message: 'bridge' })
        assert.ok(!bridged.includes('Front Doorbell') && !bridged.includes('Garage Camera'), bridged.join())
        assert.ok(bridged.includes('Kitchen Light'))
        const own = new HapClient(port, PIN)
        const [doorbell] = await waitFor(() => own.accessories(), { message: 'camera accessory' })
        // HAP-NodeJS adds part of the address to the names of separate accessories
        assert.match(doorbell.name, /^Front Doorbell [0-9A-F]{4}$/)
        await waitFor(() => camera.playing.size === 1, { message: 'connection open without any request' })
        for (let i = 0; i < 2; i++) {
          const image = await own.snapshot(doorbell.aid)
          assert.strictEqual(image.status, 200)
          assert.strictEqual(image.raw.readUInt16BE(0), 0xffd8, 'JPEG')
        }
        assert.strictEqual(camera.connections, 1)
        hb2.assertAlive()
        assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
        await hb2.stop()
        await waitFor(() => camera.sockets.size === 0, { message: 'connection closed on shutdown' })

        await startHb2({})
        assert.ok((await waitFor(async () => { const l = await names(hap); return l.length > 1 && l }, { message: 'bridge' })).includes('Front Doorbell'))
      } finally {
        clearInterval(timer)
        if (previous) mock.deviceOverrides[70] = previous
        else delete mock.deviceOverrides[70]
        await camera.close()
      }
    })

    it('reclassifies water sensors as LeakSensor and adds Z-Wave LR sensors when classifySensorsByType is on (F3)', async function () {
      await hb2.stop()
      const getAcc = async (name) => (await hap.accessories()).find((a) => a.name === name)
      const svcTypes = (acc) => acc.services.map((s) => s.type)

      mock.extraDevices = [
        { _id: 43, t: 'wireless_sensor', ec: 1264, eqt: 8, set: 23, n: 'Basement Water Sensor', s: false, b: 0 },
        { _id: 44, t: 'security_sensor_device', ec: 4021, set: 4, n: 'Hall LR Motion', s: false, b: 0 },
      ]
      try {
        // Off by default: water sensor is ContactSensor, Z-Wave LR sensor is unsupported
        await startHb2({ classifySensorsByType: false })
        const waterContact = await waitFor(() => getAcc('Basement Water Sensor'), { message: 'water sensor as ContactSensor' })
        assert.ok(svcTypes(waterContact).includes(T.ContactSensor))
        assert.ok(!svcTypes(waterContact).includes(T.LeakSensor))
        assert.strictEqual(await getAcc('Hall LR Motion'), undefined)

        // Enable classifySensorsByType: water sensor re-registers as LeakSensor, Z-Wave LR becomes MotionSensor
        await hb2.stop()
        await startHb2({ classifySensorsByType: true })
        await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'PubNub ready for LeakSensor' })
        const waterLeak = await waitFor(async () => {
          const acc = await getAcc('Basement Water Sensor')
          return acc && svcTypes(acc).includes(T.LeakSensor) && acc
        }, { message: 'water sensor reclassified as LeakSensor' })
        assert.ok(!svcTypes(waterLeak).includes(T.ContactSensor))
        const lrMotion = await waitFor(() => getAcc('Hall LR Motion'), { message: 'Z-Wave LR MotionSensor' })
        assert.ok(svcTypes(lrMotion).includes(T.MotionSensor))

        const leakRef = await hap.find('Basement Water Sensor', T.LeakSensor, T.LeakDetected)
        assert.strictEqual(Number((await hap.get(leakRef)).value), 0)
        mock.pushPubNub({
          _id: `${PANEL_ID}|${PARTITION_ID}`,
          t: 'account_partition',
          da: { plctx: { ts: '2026-11-24T17:10:00.000000' }, d: [{ _id: 43, s: true }] },
        })
        await waitFor(async () => Number((await hap.get(leakRef)).value) === 1, { timeout: 5000, message: 'LeakDetected updated to 1' })
        hb2.assertAlive()
        assert.ok(!FATAL_PATTERNS.some((p) => p.test(hb2.log)), hb2.tail(80))
      } finally {
        mock.extraDevices = []
      }
    })
  })

  describe('OAuth + gRPC garage doors (#186, #163)', function () {
    let grpcMock, grpcMockPort, oauthStorage, oauthHapPort, oauthHap, hbOAuth

    before(async function () {
      grpcMock = new MockVivintGrpc({
        cert: fs.readFileSync(certs.cert),
        key: fs.readFileSync(certs.key),
        mockVivint: mock,
      })
      grpcMockPort = await grpcMock.start()
      oauthStorage = path.join(tmp, 'oauth-storage')
      fs.mkdirSync(oauthStorage)
      oauthHapPort = await freePort()
      oauthHap = new HapClient(oauthHapPort, PIN)
    })

    afterEach(async function () {
      grpcMock.clearOverrides()
      mock.clearOverrides()
      if (hbOAuth && this.currentTest.state === 'failed') {
        console.log('---- OAuth Homebridge log tail ----\n' + hbOAuth.tail(120))
      }
    })

    after(async function () {
      if (hbOAuth) await hbOAuth.stop().catch(() => {})
      if (grpcMock) await grpcMock.stop()
    })

    it('authenticates with OAuth, persists rotated refresh token, and controls garage doors and panel via TLS gRPC', async function () {
      mock.securityStatus = 0
      hbOAuth = new HomebridgeProcess({
        storage: oauthStorage,
        hapPort: oauthHapPort,
        mockPort,
        grpcMockPort,
        certPath: certs.cert,
        platformConfig: { authMethod: 'oauth', refreshToken: SENTINELS.oauthRefreshToken },
      })
      hbOAuth.start()

      await waitFor(async () => {
        hbOAuth.assertAlive()
        const accs = await oauthHap.accessories()
        return accs.some((a) => a.name === 'Garage') && accs
      }, { timeout: 60000, message: 'OAuth accessories published' })

      // Persisted token file exists with 0600 permissions and holds the rotated refresh token
      const tokenFile = path.join(oauthStorage, 'vivint-oauth-token.json')
      assert.ok(fs.existsSync(tokenFile), 'vivint-oauth-token.json written')
      assert.strictEqual(fs.statSync(tokenFile).mode & 0o777, 0o600)
      const persisted = JSON.parse(fs.readFileSync(tokenFile, 'utf8'))
      assert.notStrictEqual(persisted.refreshToken, SENTINELS.oauthRefreshToken, 'refresh token rotated')
      assert.match(persisted.refreshToken, /^ory_rt_SENTINEL_OAUTH_REFRESH_\d+$/)

      // REST calls used Authorization: Bearer (not Cookie)
      const bearerAuth = mock.vivintRequests((r) => r.path === '/api/authuser' && /^Bearer SENTINEL_OAUTH_ACCESS_/.test(r.headers.authorization || ''))
      assert.ok(bearerAuth.length >= 1, 'authuser called with Bearer token')

      // Lock command uses Authorization: Bearer
      const lockRef = await oauthHap.find('Front Door', T.LockMechanism, T.LockTargetState)
      assert.strictEqual((await oauthHap.set(lockRef, 0)).status, 0)
      const lockPut = mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/locks/24')).pop()
      assert.match(lockPut.headers.authorization || '', /^Bearer SENTINEL_OAUTH_ACCESS_/)
      assert.strictEqual(lockPut.headers.cookie, undefined)

      // Open & close garage door -> goes through real TLS gRPC (NOT REST PUT .../door/30)
      const doorPutsBefore = mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/door/30')).length
      const garageRef = await oauthHap.find('Garage', T.GarageDoorOpener, T.TargetDoorState)
      assert.strictEqual((await oauthHap.set(garageRef, 0)).status, 0)
      assert.strictEqual((await oauthHap.set(garageRef, 1)).status, 0)

      assert.strictEqual(mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/door/30')).length, doorPutsBefore, 'REST door endpoint not called')
      assert.deepStrictEqual(grpcMock.calls.map((c) => c.method), ['GetAllGarageDoors', 'OpenGarageDoor', 'CloseGarageDoor'])
      assert.strictEqual(grpcMock.calls[0].request.system_id, String(PANEL_ID))
      assert.strictEqual(grpcMock.calls[0].metadata['x-viv-system-id'], String(PANEL_ID))
      assert.match(grpcMock.calls[0].metadata.authorization, /^Bearer SENTINEL_OAUTH_ACCESS_/)
      assert.strictEqual(grpcMock.calls[1].request.vendor_device_id, `urn:vivint:myq:${PANEL_ID}:30`)
      assert.strictEqual(grpcMock.calls[2].request.vendor_device_id, `urn:vivint:myq:${PANEL_ID}:30`)

      // Non-UNIMPLEMENTED gRPC error does NOT fall back to REST and reports error to HomeKit
      grpcMock.override('OpenGarageDoor', { code: grpc.status.PERMISSION_DENIED, details: 'remote open blocked' })
      const denied = await oauthHap.set(garageRef, 0)
      assert.notStrictEqual(denied.status, 0, 'PERMISSION_DENIED surfaced to HomeKit')
      assert.strictEqual(mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/door/30')).length, doorPutsBefore, 'no REST fallback on PERMISSION_DENIED')

      // UNIMPLEMENTED falls back to REST PUT .../door/30
      grpcMock.override('CloseGarageDoor', { code: grpc.status.UNIMPLEMENTED, details: 'not implemented' })
      assert.strictEqual((await oauthHap.set(garageRef, 1)).status, 0)
      assert.strictEqual(mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/door/30')).length, doorPutsBefore + 1, 'REST fallback on UNIMPLEMENTED')

      // UNAUTHENTICATED triggers a single OAuth refresh and retries the gRPC call transparently
      const tokenCallsBefore = mock.oauthRequests((r) => r.path === '/oauth2/token').length
      grpcMock.override('OpenGarageDoor', { code: grpc.status.UNAUTHENTICATED, details: 'token revoked' })
      assert.strictEqual((await oauthHap.set(garageRef, 0)).status, 0)
      assert.strictEqual(mock.oauthRequests((r) => r.path === '/oauth2/token').length, tokenCallsBefore + 1, 'refreshed once on UNAUTHENTICATED')

      // Panel arm/disarm via TLS gRPC securityprotobuf.v1.Security (A3)
      await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'OAuth PubNub subscribe ready' })
      const armedPutsBefore = mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/armedstates')).length
      const secCallsBefore = grpcMock.calls.length
      const panelTargetRef = await oauthHap.find('Panel', T.SecuritySystem, T.SecuritySystemTargetState)
      const panelCurrRef = await oauthHap.find('Panel', T.SecuritySystem, T.SecuritySystemCurrentState)
      // Arm Away (1) -> GetSecurityState + ArmSecurity(ARM_STATE_ARMED_AWAY)
      assert.strictEqual((await oauthHap.set(panelTargetRef, 1)).status, 0)
      mock.pushPubNub({ _id: PANEL_ID, da: { plctx: { ts: '2026-11-24T18:00:00.000000' }, s: 4 } })
      await waitFor(async () => Number((await oauthHap.get(panelCurrRef)).value) === 1, { timeout: 5000, message: 'OAuth panel armed away' })
      // Switch Away -> Stay (0) -> DisarmSecurity + ArmSecurity(ARM_STATE_ARMED_STAY) (reuses cached vendor_device_id)
      assert.strictEqual((await oauthHap.set(panelTargetRef, 0)).status, 0)
      // Disarm (3) -> DisarmSecurity
      assert.strictEqual((await oauthHap.set(panelTargetRef, 3)).status, 0)

      assert.strictEqual(mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/armedstates')).length, armedPutsBefore, 'REST armedstates not called')
      const secCalls = grpcMock.calls.slice(secCallsBefore)
      assert.deepStrictEqual(secCalls.map((c) => c.method), ['GetSecurityState', 'ArmSecurity', 'DisarmSecurity', 'ArmSecurity', 'DisarmSecurity'])
      assert.strictEqual(secCalls[0].request.system_id, String(PANEL_ID))
      assert.strictEqual(secCalls[1].request.arm_state, 'ARM_STATE_ARMED_AWAY')
      assert.strictEqual(secCalls[2].request.vendor_device_id, `urn:vivint:panel:${PANEL_ID}:1`)
      assert.strictEqual(secCalls[3].request.arm_state, 'ARM_STATE_ARMED_STAY')
      assert.strictEqual(secCalls[4].request.vendor_device_id, `urn:vivint:panel:${PANEL_ID}:1`)

      // Non-UNIMPLEMENTED security gRPC error does not fall back to REST
      grpcMock.override('DisarmSecurity', { code: grpc.status.PERMISSION_DENIED, details: 'disarm blocked' })
      assert.notStrictEqual((await oauthHap.set(panelTargetRef, 3)).status, 0)
      assert.strictEqual(mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/armedstates')).length, armedPutsBefore)

      // UNIMPLEMENTED falls back to REST PUT .../armedstates with Bearer token
      grpcMock.override('DisarmSecurity', { code: grpc.status.UNIMPLEMENTED, details: 'unsupported' })
      assert.strictEqual((await oauthHap.set(panelTargetRef, 3)).status, 0)
      assert.strictEqual(mock.vivintRequests((r) => r.method === 'PUT' && r.path.endsWith('/armedstates')).length, armedPutsBefore + 1)

      // Never leaked OAuth secrets and made no unexpected outbound TLS connections
      assert.ok(!hbOAuth.log.includes(SENTINELS.oauthRefreshToken), 'initial OAuth refresh token not logged')
      assert.ok(!hbOAuth.log.includes(SENTINELS.oauthAccessPrefix), 'OAuth access token not logged')
      assert.ok(!hbOAuth.log.includes('ory_rt_SENTINEL_OAUTH_REFRESH_'), 'rotated OAuth refresh token not logged')
      assert.ok(!hbOAuth.log.includes('[integration-preload] unexpected outbound'), 'no unexpected outbound TLS')
      assert.ok(!FATAL_PATTERNS.some((p) => p.test(hbOAuth.log)), hbOAuth.tail(80))

      // Clean shutdown timing check proves gRPC channels were closed with no leaked handles
      const t0 = Date.now()
      assert.ok(await hbOAuth.stop(), 'OAuth Homebridge exited cleanly')
      const hbMajor = Number(require(path.join(HB_PROJECT, 'node_modules', 'homebridge', 'package.json')).version.split('.')[0])
      const limit = hbMajor >= 2 ? 3000 : 6500
      assert.ok(Date.now() - t0 < limit, `OAuth shutdown took ${Date.now() - t0}ms (limit ${limit}ms on Homebridge ${hbMajor}.x)`)
    })

    it('restarts using the persisted rotated refresh token without reusing the consumed config seed', async function () {
      // config.json still has the original (now-consumed!) SENTINELS.oauthRefreshToken; reusing it would 400 invalid_grant
      const grpcBefore = grpcMock.calls.length
      hbOAuth = new HomebridgeProcess({
        storage: oauthStorage,
        hapPort: oauthHapPort,
        mockPort,
        grpcMockPort,
        certPath: certs.cert,
        platformConfig: { authMethod: 'oauth', refreshToken: SENTINELS.oauthRefreshToken },
      })
      hbOAuth.start()

      await waitFor(() => /Adding 0 accessories/.test(hbOAuth.log), { timeout: 60000, message: 'OAuth restart bootstrap' })
      const garageRef = await oauthHap.find('Garage', T.GarageDoorOpener, T.TargetDoorState)
      assert.strictEqual((await oauthHap.set(garageRef, 0)).status, 0)
      assert.deepStrictEqual(grpcMock.calls.slice(grpcBefore).map((c) => c.method), ['GetAllGarageDoors', 'OpenGarageDoor'])
      assert.ok(!FATAL_PATTERNS.some((p) => p.test(hbOAuth.log)), hbOAuth.tail(80))
      await hbOAuth.stop()
    })

    it('shows a linked Nest thermostat, follows its updates, sends changes, and keeps it across restarts (#176)', async function () {
      const id = 'urn:vivint:nest:SENTINEL-NEST'
      const nest = {
        id, name: 'Living Room Nest', is_online: true, temperature_units: 'CELSIUS', nest_thermostat_device: {},
        components: [
          { id: 't', temperature_detection: { current_temperature: 21.5 } },
          { id: 'h', humidity_detection: { value: '44' } },
          { id: 's', setpoints: { heat_setpoint: 20 } },
          { id: 'm', operating_mode_setting: { modes_supported: ['OFF', 'HEAT', 'COOL', 'AUTO'], current_mode: 'HEAT' } },
          { id: 'o', operating_state: { current_state: 'IDLE' } },
          { id: 'f', fan_setting: { modes_supported: ['AUTO_LOW', 'THIRTY_MINUTE'], current_mode: 'AUTO_LOW' } },
        ],
      }
      const start = async () => {
        hbOAuth = new HomebridgeProcess({
          storage: oauthStorage, hapPort: oauthHapPort, mockPort, grpcMockPort, certPath: certs.cert,
          platformConfig: { authMethod: 'oauth', refreshToken: SENTINELS.oauthRefreshToken },
        })
        hbOAuth.start()
        await waitFor(() => /Adding 0 accessories/.test(hbOAuth.log), { timeout: 60000, message: 'OAuth Nest bootstrap' })
      }
      const finish = async () => {
        assert.ok(!FATAL_PATTERNS.some((p) => p.test(hbOAuth.log)), hbOAuth.tail(80))
        assert.ok(!/illegal value|Characteristic .* (expected|was supplied)/i.test(hbOAuth.log), hbOAuth.tail(80))
        assert.ok(!hbOAuth.log.includes(SENTINELS.oauthAccessPrefix), 'OAuth access token not logged')
        assert.ok(await hbOAuth.stop(), 'exited cleanly with the stream open')
      }
      grpcMock.climateDevices = [nest]
      try {
        await start()
        await waitFor(() => /Added Nest thermostat/.test(hbOAuth.log), { message: 'Nest added' })
        assert.strictEqual(grpcMock.climateStreamCalls.at(-1).metadata['x-viv-system-id'], String(PANEL_ID))
        const ref = (type) => oauthHap.find('Living Room Nest', T.Thermostat, type)
        const temperature = await ref(T.CurrentTemperature)
        assert.strictEqual((await oauthHap.get(temperature)).value, 21.5)
        const target = await ref(T.TargetTemperature)
        assert.strictEqual((await oauthHap.get(target)).value, 20)

        // An update only carries what changed
        grpcMock.pushClimate({ climate_devices: [{ id, components: [{ id: 't', temperature_detection: { current_temperature: 23 } }] }] })
        await waitFor(async () => (await oauthHap.get(temperature)).value === 23, { timeout: 5000, message: 'temperature updated' })

        // Changes made together become one mode and one temperature request
        const before = grpcMock.calls.length
        const mode = await ref(T.TargetHeatingCoolingState)
        const results = await Promise.all([oauthHap.set(target, 19), oauthHap.set(mode, 2)])
        assert.deepStrictEqual(results.map((r) => r.status), [0, 0])
        const calls = grpcMock.calls.slice(before)
        assert.deepStrictEqual(calls.map((c) => c.method), ['SetOperatingMode', 'SetCoolSetpoint'])
        assert.strictEqual(calls[0].request.mode, 'COOL')
        assert.strictEqual(calls[1].request.celsius, 19)
        assert.deepStrictEqual([calls[1].request.device_id, calls[1].request.component_id, calls[1].request.system_id], [id, 's', String(PANEL_ID)])

        grpcMock.override('SetOperatingMode', { code: grpc.status.RESOURCE_EXHAUSTED, details: 'rate limited' })
        assert.notStrictEqual((await oauthHap.set(mode, 0)).status, 0, 'a refused change is reported')
        assert.match(hbOAuth.log, /about 5 a minute/)
        await finish()

        // After a restart it is the same accessory, not a new one
        await start()
        await waitFor(async () => (await oauthHap.get(temperature)).value === 21.5, { message: 'Nest restored' })
        assert.ok(!/Added Nest thermostat/.test(hbOAuth.log), 'reused the cached accessory')
        grpcMock.pushClimate({ climate_devices: [], deleted_device_ids: [id] })
        await waitFor(async () => !(await oauthHap.accessories()).some((a) => a.name === 'Living Room Nest'), { timeout: 5000, message: 'Nest removed' })
        await finish()
      } finally {
        grpcMock.climateDevices = []
      }
    })

    it('controls Beam camera switches, wireless sensor chime, panel alarm/update switches, and changed_by history end-to-end', async function () {
      const prevCamOverride = mock.deviceOverrides[70]
      const prevSensorOverride = mock.deviceOverrides[42]
      mock.deviceOverrides[70] = {
        cpri: false,
        cex: false,
        deter_on_duty: false,
        fea: { deter: true },
        caca: [{ t: 1, ca: [15, 36, 45, 62] }],
        cetu: ['rtsp://127.0.0.1:9/tls-hd'],
        cetus: ['rtsp://127.0.0.1:9/tls-sd'],
      }
      mock.deviceOverrides[42] = { che: false, ch: 5 }
      mock.updateAvailable = true
      mock.historyEvents = [{
        icon: 'armed_away',
        me: 'Your home was armed from the Garage Keyfob',
        ts: '2026-12-08T10:00:01.000000',
        pnlctx: { dn: 'Garage Keyfob' },
      }]

      const beamBefore = grpcMock.calls.length
      try {
        hbOAuth = new HomebridgeProcess({
          storage: oauthStorage,
          hapPort: oauthHapPort,
          mockPort,
          grpcMockPort,
          certPath: certs.cert,
          platformConfig: {
            authMethod: 'oauth',
            refreshToken: SENTINELS.oauthRefreshToken,
            cameraStreamSource: 'external',
            showCameraPrivacySwitches: true,
            showCameraDeterSwitches: true,
            showCameraChimeExtenderSwitches: true,
            showCameraRebootSwitches: true,
            showSensorChimeSwitches: true,
            showPanelTriggerAlarmSwitch: true,
            showPanelUpdateSwitch: true,
          },
        })
        hbOAuth.start()

        await waitFor(() => /Adding 0 accessories/.test(hbOAuth.log), { timeout: 60000, message: 'OAuth vivintpy switches bootstrap' })
        await waitFor(() => mock.pendingSubscribes.length > 0, { message: 'OAuth vivintpy PubNub ready' })

        // Helper to locate a specific Switch service by its display name on an accessory
        const findNamedSwitch = async (accName, switchSuffix) => {
          const accs = await oauthHap.accessories()
          const acc = accs.find((a) => a.services.some((s) => s.type === T.AccessoryInformation && s.characteristics.some((c) => c.type === T.Name && c.value === accName)))
          assert.ok(acc, `accessory ${accName} not found`)
          const svc = acc.services.find((s) => s.type === T.Switch && s.characteristics.some((c) => c.type === T.Name && String(c.value).endsWith(switchSuffix)))
          assert.ok(svc, `switch ending with "${switchSuffix}" not found on ${accName}`)
          const onChar = svc.characteristics.find((c) => c.type === T.On)
          return { aid: acc.aid, iid: onChar.iid }
        }

        // Camera Beam gRPC switches
        const privacyRef = await findNamedSwitch('Front Doorbell', 'Privacy Mode')
        const deterRef = await findNamedSwitch('Front Doorbell', 'Deter Mode')
        const chimeExtRef = await findNamedSwitch('Front Doorbell', 'Chime Extender')
        const camRebootRef = await findNamedSwitch('Front Doorbell', 'Reboot')
        assert.strictEqual((await oauthHap.set(privacyRef, true)).status, 0)
        assert.strictEqual((await oauthHap.set(deterRef, true)).status, 0)
        assert.strictEqual((await oauthHap.set(chimeExtRef, true)).status, 0)
        assert.strictEqual((await oauthHap.set(camRebootRef, true)).status, 0)

        const beamCalls = grpcMock.calls.slice(beamBefore)
        assert.deepStrictEqual(beamCalls.map((c) => c.method), [
          'SetCameraPrivacyMode',
          'SetDeterOverride',
          'SetUseAsDoorbellChimeExtender',
          'RebootCamera',
        ])
        assert.strictEqual(beamCalls[0].request.device_id, 70)
        assert.strictEqual(beamCalls[0].request.privacy_mode, true)
        assert.ok(beamCalls[0].metadata.token.startsWith(SENTINELS.oauthAccessPrefix))
        assert.strictEqual(beamCalls[1].request.enabled, true)
        assert.strictEqual(beamCalls[2].request.use_as_doorbell_chime_extender, true)
        assert.strictEqual(beamCalls[3].request.device_type, 'camera_device')

        // Wireless sensor chime switch via sensor-api/v2
        const sensorChimeRef = await findNamedSwitch('Basement Window', 'Chime')
        assert.strictEqual((await oauthHap.set(sensorChimeRef, true)).status, 0)
        assert.strictEqual((await oauthHap.set(sensorChimeRef, false)).status, 0)
        const chimePuts = mock.vivintRequests((r) => r.method === 'PUT' && r.path === `/sensor-api/v2/system/${PANEL_ID}/sensors/42`)
        assert.strictEqual(chimePuts.length, 2)
        assert.deepStrictEqual(JSON.parse(chimePuts[0].body), { chime: 5 })
        assert.deepStrictEqual(JSON.parse(chimePuts[1].body), { chime_enabled: false })

        // Panel Trigger Alarm & Firmware Update switches
        const triggerRef = await findNamedSwitch('Panel', 'Trigger Alarm')
        const updateRef = await findNamedSwitch('Panel', 'Firmware Update')
        assert.strictEqual((await oauthHap.set(triggerRef, true)).status, 0)
        assert.strictEqual((await oauthHap.set(updateRef, true)).status, 0)
        assert.strictEqual(mock.vivintRequests((r) => r.method === 'POST' && r.path === `/api/${PANEL_ID}/${PARTITION_ID}/alarm`).length, 1)
        assert.strictEqual(mock.vivintRequests((r) => r.method === 'GET' && r.path === `/api/systems/${PANEL_ID}/system-update`).length, 1)
        assert.strictEqual(mock.vivintRequests((r) => r.method === 'POST' && r.path === `/api/systems/${PANEL_ID}/system-update`).length, 1)

        // PubNub account_system seca -> resolves keyfob via /history
        mock.pushPubNub({
          t: 'account_system',
          op: 'u',
          panid: PANEL_ID,
          da: { seca: { n: 'panel', s: 4, ts: '2026-12-08T10:00:00' } },
        })
        await waitFor(() => hbOAuth.log.includes('Your home was armed from the Garage Keyfob'), {
          timeout: 5000,
          message: 'history changed_by logged',
        })

        // PubNub firmware version update refreshes AccessoryInformation.FirmwareRevision live
        mock.pushPubNub({
          t: 'account_partition',
          op: 'u',
          panid: PANEL_ID,
          parid: PARTITION_ID,
          da: { d: [{ _id: 1, csv: '3.26.0' }] },
        })
        const panelFwRef = await oauthHap.find('Panel', T.AccessoryInformation, T.FirmwareRevision)
        await waitFor(async () => (await oauthHap.get(panelFwRef)).value === '3.26.0', {
          timeout: 5000,
          message: 'Panel FirmwareRevision updated live via PubNub',
        })

        // Never leaked tokens
        assert.ok(!hbOAuth.log.includes(SENTINELS.oauthAccessPrefix), 'OAuth access token not logged')
        assert.ok(!FATAL_PATTERNS.some((p) => p.test(hbOAuth.log)), hbOAuth.tail(80))
        await hbOAuth.stop()
      } finally {
        if (prevCamOverride === undefined) delete mock.deviceOverrides[70]
        else mock.deviceOverrides[70] = prevCamOverride
        if (prevSensorOverride === undefined) delete mock.deviceOverrides[42]
        else mock.deviceOverrides[42] = prevSensorOverride
        mock.historyEvents = []
      }
    })

    it('streams H.264 directly over SRTP without FFmpeg by default (zero-FFmpeg video)', async function () {
      this.timeout(90000)
      const crypto = require('crypto')
      const dgram = require('dgram')
      const http = require('http')
      const { SrtpSession } = require('../../lib/srtp.js')
      const { buildRtpPacket, packetizeNalu, parseRtpPacket, NAL_TYPE_SPS, NAL_TYPE_PPS, NAL_TYPE_FU_A } = require('../../lib/h264_rtp.js')

      const sampleSps = Buffer.from('6742c01ed900a047fe88', 'hex')
      const samplePps = Buffer.from('68ce3880', 'hex')
      const sampleIdr = Buffer.concat([Buffer.from([0x65]), Buffer.alloc(2400, 0xaa)])
      const receivedMethods = []
      const rtspSockets = new Set()

      const rtspServer = net.createServer((sock) => {
        rtspSockets.add(sock)
        sock.on('close', () => rtspSockets.delete(sock))
        let buf = ''
        sock.on('data', (chunk) => {
          buf += chunk.toString('utf8')
          let idx
          while ((idx = buf.indexOf('\r\n\r\n')) !== -1) {
            const raw = buf.slice(0, idx)
            buf = buf.slice(idx + 4)
            const lines = raw.split('\r\n')
            const [method, uri] = lines[0].split(' ')
            const cseq = (lines.find((l) => /^CSeq:/i.test(l)) || 'CSeq: 1').split(':')[1].trim()
            receivedMethods.push(method)
            if (method === 'DESCRIBE') {
              const sdp = [
                'v=0', 'o=- 0 0 IN IP4 127.0.0.1', 's=E2EDirect', 't=0 0',
                'm=video 0 RTP/AVP 96', 'a=rtpmap:96 H264/90000',
                `a=fmtp:96 packetization-mode=1; sprop-parameter-sets=${sampleSps.toString('base64')},${samplePps.toString('base64')}`,
                'a=control:trackID=0',
              ].join('\r\n') + '\r\n'
              sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nContent-Type: application/sdp\r\nContent-Base: ${uri}/\r\nContent-Length: ${Buffer.byteLength(sdp)}\r\n\r\n${sdp}`)
            } else if (method === 'SETUP') {
              sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: E2E1\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n`)
            } else if (method === 'PLAY') {
              sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: E2E1\r\n\r\n`)
              const frags = packetizeNalu(sampleIdr, 1400)
              frags.forEach((payload, i) => {
                const rtp = buildRtpPacket({
                  payloadType: 96,
                  marker: i === frags.length - 1,
                  sequenceNumber: 1 + i,
                  timestamp: 90000,
                  ssrc: 123,
                  payload,
                })
                const frame = Buffer.allocUnsafe(4 + rtp.length)
                frame[0] = 0x24
                frame[1] = 0
                frame.writeUInt16BE(rtp.length, 2)
                rtp.copy(frame, 4)
                sock.write(frame)
              })
            } else if (method === 'TEARDOWN') {
              sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: E2E1\r\n\r\n`)
            }
          }
        })
      })
      await new Promise((r) => rtspServer.listen(0, '127.0.0.1', r))
      const rtspPort = rtspServer.address().port

      const recvSock = dgram.createSocket('udp4')
      const recvPackets = []
      recvSock.on('message', (msg) => recvPackets.push(Buffer.from(msg)))
      await new Promise((r) => recvSock.bind(0, '127.0.0.1', r))
      const recvPort = recvSock.address().port

      const prevCam70 = mock.deviceOverrides[70]
      mock.deviceOverrides[70] = { ciu: [`rtsp://127.0.0.1:${rtspPort}/Video-70`] }
      const agent = new http.Agent({ keepAlive: true, maxSockets: 1 })
      try {
        hbOAuth = new HomebridgeProcess({
          storage: oauthStorage,
          hapPort: oauthHapPort,
          mockPort,
          grpcMockPort,
          certPath: certs.cert,
        })
        hbOAuth.start()
        const directHap = new HapClient(oauthHapPort, PIN, { agent })
        await waitFor(() => directHap.accessories().then((a) => a.length > 1), { timeout: 60000, message: 'direct HB ready' })

        const cam = (await directHap.accessories()).find((a) => a.name === 'Front Doorbell')
        const rtpSvc = cam.services.find((s) => s.type === T.CameraRTPStreamManagement)
        const ref = (type) => ({ aid: cam.aid, iid: rtpSvc.characteristics.find((c) => c.type === type).iid })

        const srtpKey = crypto.randomBytes(16)
        const srtpSalt = crypto.randomBytes(14)
        const decryptor = new SrtpSession(Buffer.concat([srtpKey, srtpSalt]))
        const sessionId = crypto.randomBytes(16)
        const srtpTlv = tlv(1, u8(0), 2, srtpKey, 3, srtpSalt)
        const setupVal = tlv(1, sessionId, 3, tlv(1, u8(0), 2, '127.0.0.1', 3, u16(recvPort), 4, u16(recvPort + 2)), 4, srtpTlv, 5, srtpTlv)
        assert.strictEqual((await directHap.set(ref(T.SetupEndpoints), setupVal.toString('base64'))).status, 0)
        assert.strictEqual(tlvDecode(Buffer.from((await directHap.get(ref(T.SetupEndpoints))).value, 'base64'))[2][0], 0)

        const startVal = tlv(
          1, tlv(1, sessionId, 2, u8(1)),
          2, tlv(1, u8(0), 2, tlv(1, u8(0), 2, u8(0), 3, u8(0)), 3, tlv(1, u16(1280), 2, u16(720), 3, u8(30)), 4, tlv(1, u8(99), 2, u32(1234), 3, u16(1000), 4, f32(0.5), 5, u16(1200))),
          3, tlv(1, u8(3), 2, tlv(1, u8(1), 2, u8(0), 3, u8(1), 4, u8(20)), 3, tlv(1, u8(110), 2, u32(5678), 3, u16(24), 4, f32(5), 6, u8(13)), 4, u8(0)),
        )
        const t0 = Date.now()
        assert.strictEqual((await directHap.set(ref(T.SelectedRTPStreamConfiguration), startVal.toString('base64'))).status, 0)
        assert.ok(Date.now() - t0 < 1500, 'direct START acked immediately')

        await waitFor(() => recvPackets.length >= 5, { timeout: 5000, message: 'direct SRTP + RTCP SR packets' })
        // Confirm zero FFmpeg video process was spawned for this stream
        const psLines = cp.execFileSync('ps', ['-A', '-o', 'args='], { encoding: 'utf8' }).split('\n')
        assert.ok(!psLines.some((l) => l.includes(`srtp://127.0.0.1:${recvPort}?`)), 'no FFmpeg video process spawned in direct mode')

        const nalTypes = []
        let sawRtcpSr = false
        for (const pkt of recvPackets) {
          if (pkt[1] === 200) {
            assert.strictEqual(decryptor.decryptSrtcp(pkt)[1], 200)
            sawRtcpSr = true
          } else if ((pkt[1] & 0x7f) === 99) {
            const plain = decryptor.decryptRtp(pkt, 0)
            assert.ok(plain.length <= 1200)
            nalTypes.push(parseRtpPacket(plain).payload[0] & 0x1f)
          }
        }
        assert.ok(sawRtcpSr, 'received valid encrypted RTCP SR')
        assert.strictEqual(nalTypes[0], NAL_TYPE_SPS)
        assert.strictEqual(nalTypes[1], NAL_TYPE_PPS)
        assert.ok(nalTypes.slice(2).every((t) => t === NAL_TYPE_FU_A), `expected FU-A IDR fragments, got ${nalTypes}`)

        // STOP sends RTCP BYE + RTSP TEARDOWN
        const stopVal = tlv(1, tlv(1, sessionId, 2, u8(0)))
        assert.strictEqual((await directHap.set(ref(T.SelectedRTPStreamConfiguration), stopVal.toString('base64'))).status, 0)
        await waitFor(() => receivedMethods.includes('TEARDOWN'), { timeout: 5000, message: 'RTSP TEARDOWN sent on STOP' })
        await waitFor(() => recvPackets.some((pkt) => pkt[1] === 203 && decryptor.decryptSrtcp(pkt)[1] === 203), {
          timeout: 5000,
          message: 'encrypted RTCP BYE sent on STOP',
        })
        assert.ok(hbOAuth.log.includes('Starting direct RTSP->SRTP stream'), hbOAuth.tail(40))
        assert.ok(!FATAL_PATTERNS.some((p) => p.test(hbOAuth.log)), hbOAuth.tail(80))
        await hbOAuth.stop()
      } finally {
        agent.destroy()
        recvSock.close()
        for (const s of rtspSockets) s.destroy()
        await new Promise((r) => rtspServer.close(() => r()))
        if (prevCam70 === undefined) delete mock.deviceOverrides[70]
        else mock.deviceOverrides[70] = prevCam70
      }
    })

    it('reports a legacy s=... cookie mismatch clearly when authMethod is oauth', async function () {
      hbOAuth = new HomebridgeProcess({
        storage: oauthStorage,
        hapPort: oauthHapPort,
        mockPort,
        grpcMockPort,
        certPath: certs.cert,
        platformConfig: { authMethod: 'oauth', refreshToken: SENTINELS.refreshToken },
      })
      hbOAuth.start()

      await waitFor(() => /authMethod is set to 'oauth', but refreshToken looks like a legacy session cookie/.test(hbOAuth.log),
        { timeout: 60000, message: 'legacy cookie mismatch error' })
      await sleep(1000)
      assert.doesNotMatch(hbOAuth.log, /Retrying in/, 'config mismatch is not retried')
      hbOAuth.assertAlive()
      await hbOAuth.stop()
    })
  })
})
