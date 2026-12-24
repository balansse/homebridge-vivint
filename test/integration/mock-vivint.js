// Mock Vivint Sky API + id.vivint.com OAuth PKCE + PubNub subscribe endpoint served over HTTPS,
// plus a real @grpc/grpc-js TLS server for garageprotobuf.v1.Garage.
// The Homebridge child process is redirected here by preload.js, so the plugin's real
// HTTP / OAuth / gRPC / PubNub client code is exercised end-to-end.

const crypto = require('crypto')
const https = require('https')
const net = require('net')
const { URL } = require('url')
const grpc = require('@grpc/grpc-js')
const { loadGarageProto, loadSecurityProto, loadBeamProto, loadClimateProto } = require('../../lib/vivint_grpc.js')

const SENTINELS = {
  refreshToken: 's=SENTINEL_REFRESH_TOKEN_9f3a',
  rotatedToken: 's=SENTINEL_ROTATED_TOKEN_77c1',
  oauthRefreshToken: 'ory_rt_SENTINEL_OAUTH_REFRESH_0',
  oauthAccessPrefix: 'SENTINEL_OAUTH_ACCESS_',
  panelUser: 'SENTINEL_PANEL_USER',
  panelPassword: 'SENTINEL_PANEL_PASSWORD_p@ss:w/rd',
  userPassword: 'SENTINEL_USER_PASSWORD',
  loginCookie: 's=SENTINEL_LOGIN_COOKIE_5d2e',
  mfaCode: '424242',
  oauthTotpCode: '737373',
}

function makeMockJwt(expOffsetSec = 3600) {
  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + expOffsetSec })).toString('base64url')
  return `${header}.${body}.SENTINEL_JWT_SIG`
}

const PANEL_ID = 13
const PARTITION_ID = 1
const CHANNEL = 'SENTINEL_CHANNEL_abc'
const SNAPSHOT_TS = '2026-11-24T10:00:00.000000'

// Raw (abbreviated-key) Vivint device payloads
function devices() {
  return [
    { _id: 1, t: 'primary_touch_link_device', n: 'Panel' },
    { _id: 42, t: 'wireless_sensor', ec: 862, n: 'Basement Window', s: false, ser: 192977, ser32: 16970193, lb: false, ta: false },
    { _id: 45, t: 'wireless_sensor', ec: 869, n: 'Family Room Motion', s: false },
    { _id: 46, t: 'wireless_sensor', ec: 589, n: 'Hallway Smoke', s: false },
    { _id: 47, t: 'wireless_sensor', ec: 4040, n: 'Upstairs Combo Smoke', s: false },
    { _id: 48, t: 'wireless_sensor', ec: 4050, n: 'Upstairs Combo CO', s: false },
    { _id: 49, t: 'wireless_sensor', ec: 4020, n: 'Den PIR', s: false },
    { _id: 24, t: 'door_lock_device', n: 'Front Door', s: true, bl: 80 },
    { _id: 30, t: 'garage_door_device', n: 'Garage', s: 1 },
    { _id: 50, t: 'thermostat_device', n: 'Hall Thermostat', val: 21, om: 1, os: 0, hsp: 20, csp: 25, hmdt: 40, tc: false, fs: 0 },
    { _id: 51, t: 'thermostat_device', n: 'Euro Thermostat', val: 21.5, om: 2, os: 2, hsp: 19, csp: 24, hmdt: 45, tc: true, fs: 1 },
    { _id: 60, t: 'binary_switch_device', n: 'Porch Light', s: false },
    { _id: 61, t: 'multilevel_switch_device', n: 'Kitchen Light', s: false, val: 0 },
    {
      _id: 70, t: 'camera_device', n: 'Front Doorbell',
      ciu: ['rtsp://127.0.0.1:9/cam-hd'], cius: ['rtsp://127.0.0.1:9/cam-sd'],
      ceu: ['rtsp://127.0.0.1:9/ext-hd'], ceus: ['rtsp://127.0.0.1:9/ext-sd'],
    },
    // Points at a server that accepts connections and never answers (URL set in MockVivint.start)
    { _id: 71, t: 'camera_device', n: 'Garage Camera', ciu: ['rtsp://127.0.0.1:9/garage'] },
  ]
}

// A second system on the same account (#133). Device ids are panel-local and overlap with the first system's.
const SECOND_PANEL_ID = 14
const SECOND_PARTITION_ID = 2
function secondSystemDevices() {
  return [
    { _id: 1, t: 'primary_touch_link_device', n: 'Cabin Panel' },
    { _id: 42, t: 'wireless_sensor', ec: 862, n: 'Cabin Window', s: false },
    { _id: 24, t: 'door_lock_device', n: 'Cabin Door', s: false, bl: 90 },
  ]
}

function systemInfo(securityStatus = 0, deviceOverrides = {}, extraDevices = []) {
  const d = devices().concat(extraDevices).map((dev) => ({ ...dev, ...deviceOverrides[dev._id] }))
  return {
    system: {
      panid: PANEL_ID,
      pnlctx: { ts: SNAPSHOT_TS },
      par: [{ parid: PARTITION_ID, s: securityStatus, d }],
    },
  }
}

// Starts like a JPEG and has bytes that are not valid UTF-8
const THUMBNAIL_JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x80, 0xc3, 0x28, 0xff, 0xd9])

class MockVivint {
  constructor({ cert, key }) {
    this.requests = []
    this.overrides = [] // { match(req) -> bool, status, body, delayMs, times }
    this.pendingSubscribes = []
    this.pubnubQueue = []
    this.subscribeFailures = { remaining: 0, mode: 500 } // see failSubscribes()
    // Real PubNub timetokens are 10^-7 s since the epoch; pubnub >= 9 drops messages older than its subscription start
    this.timetoken = BigInt(Date.now()) * 10000n
    this.securityStatus = 0
    this.updateAvailable = true
    this.historyEvents = []
    this.reverseSystemOrder = false // simulates Vivint returning u.system in a different order across logins
    this.deviceOverrides = {} // { [deviceId]: partial raw device fields merged into the snapshot }
    this.extraDevices = [] // additional raw devices appended to systemInfo snapshots for targeted tests
    this.mfaRequired = false
    this.mfaValidated = false
    // OAuth PKCE & single-use rotating refresh token state
    this.oauthMfaMode = 'none' // 'none' | 'sms' | 'totp'
    this.oauthSessions = new Map() // sid -> { codeChallenge, code, mfaPending, authenticated }
    this.oauthCodes = new Map() // code -> { codeChallenge }
    this.oauthActiveRefreshTokens = new Set([SENTINELS.oauthRefreshToken])
    this.oauthUsedRefreshTokens = new Set()
    this.oauthValidAccessTokens = new Set()
    this.oauthTokenSeq = 0
    this.server = https.createServer({ cert, key }, (req, res) => this._handle(req, res))
  }

  mintOAuthTokens(expOffsetSec = 3600) {
    this.oauthTokenSeq += 1
    const accessToken = `${SENTINELS.oauthAccessPrefix}${this.oauthTokenSeq}`
    const refreshToken = `ory_rt_SENTINEL_OAUTH_REFRESH_${this.oauthTokenSeq}`
    this.oauthValidAccessTokens.add(accessToken)
    this.oauthActiveRefreshTokens.add(refreshToken)
    return {
      access_token: accessToken,
      id_token: makeMockJwt(expOffsetSec),
      refresh_token: refreshToken,
      token_type: 'bearer',
      expires_in: expOffsetSec,
    }
  }

  oauthRequests(filter = () => true) {
    return this.requests.filter((r) => r.host === 'id.vivint.com' && filter(r))
  }

  async start() {
    // A "camera" that accepts the RTSP connection and never replies
    this.hangSockets = []
    this.hangServer = net.createServer((socket) => {
      this.hangSockets.push(socket)
      socket.on('error', () => {})
    })
    await new Promise((resolve) => this.hangServer.listen(0, '127.0.0.1', resolve))
    this.deviceOverrides[71] = { ciu: [`rtsp://127.0.0.1:${this.hangServer.address().port}/hang`] }
    return new Promise((resolve) => {
      this.server.listen(0, '127.0.0.1', () => resolve(this.server.address().port))
    })
  }

  stop() {
    if (this.hangServer) {
      this.hangSockets.forEach((s) => s.destroy())
      this.hangServer.close()
    }
    for (const res of this.pendingSubscribes) {
      try { res.destroy() } catch (_) {}
    }
    this.pendingSubscribes = []
    if (this.server.closeAllConnections) this.server.closeAllConnections()
    return new Promise((resolve) => this.server.close(() => resolve()))
  }

  /** Make the next `times` requests matching `match` respond with the given status/body (optionally delayed). */
  override(match, { status = 200, body = '', delayMs = 0, times = 1 } = {}) {
    this.overrides.push({ match, status, body, delayMs, times })
  }

  clearOverrides() {
    this.overrides = []
    this.subscribeFailures.remaining = 0
  }

  vivintRequests(filter = () => true) {
    return this.requests.filter((r) => r.host.includes('vivintsky') && filter(r))
  }

  /**
   * Make the next `times` PubNub subscribe requests (including the long-poll that is currently pending) fail.
   * `mode` is an HTTP status code (403 = not retried by PubNub, 5xx = retried) or 'drop' (connection reset).
   */
  failSubscribes(times, mode = 500) {
    this.subscribeFailures = { remaining: times, mode }
    for (const res of this.pendingSubscribes.splice(0)) this._failSubscribe(res)
  }

  subscribeRequests() {
    return this.requests.filter((r) => r.path.startsWith('/v2/subscribe/'))
  }

  _failSubscribe(res) {
    if (this.subscribeFailures.remaining <= 0) return false
    this.subscribeFailures.remaining -= 1
    const mode = this.subscribeFailures.mode
    if (mode === 'drop') {
      res.socket.destroy()
    } else {
      res.writeHead(mode, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ status: mode, error: true, message: 'mock failure', service: 'Access Manager' }))
    }
    return true
  }

  /** Deliver a raw Vivint PubNub message to every subscribed client. */
  pushPubNub(message) {
    this.pubnubQueue.push(message)
    this._flushSubscribes()
  }

  _flushSubscribes() {
    if (this.pubnubQueue.length === 0) return
    const messages = this.pubnubQueue.splice(0)
    const pending = this.pendingSubscribes.splice(0)
    if (pending.length === 0) {
      this.pubnubQueue.push(...messages)
      return
    }
    const now = BigInt(Date.now()) * 10000n
    this.timetoken = now > this.timetoken ? now : this.timetoken + 1n
    const tt = this.timetoken.toString()
    const payload = JSON.stringify({
      t: { t: tt, r: 1 },
      m: messages.map((d, i) => ({
        // Plain messages carry no `e` (event type) field on the wire
        a: '1', f: 0, i: 'vivint', p: { t: tt, r: 1 }, k: 'sub-key', c: `PlatformChannel#${CHANNEL}`, d,
      })),
    })
    for (const res of pending) {
      res.writeHead(200, { 'content-type': 'text/javascript; charset="UTF-8"' })
      res.end(payload)
    }
  }

  async _handle(req, res) {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const body = Buffer.concat(chunks)
    const host = (req.headers.host || '').split(':')[0]
    const url = new URL(req.url, `https://${host}`)
    const record = { method: req.method, host, path: url.pathname, query: url.search, headers: req.headers, body: body.toString('utf8'), at: Date.now() }
    this.requests.push(record)

    if (/pndsn\.com$|pubnub\.com$/.test(host)) return this._handlePubNub(record, url, res)

    const override = this.overrides.find((o) => o.times > 0 && o.match(record))
    if (override) {
      override.times -= 1
      if (override.delayMs) await new Promise((r) => setTimeout(r, override.delayMs))
      res.writeHead(override.status, { 'content-type': 'application/json' })
      return res.end(typeof override.body === 'string' ? override.body : JSON.stringify(override.body))
    }

    if (host === 'id.vivint.com') return this._handleOAuth(req, record, url, res)

    const json = (status, obj, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(obj === undefined ? '' : JSON.stringify(obj))
    }

    const hasValidBearer = () => {
      const auth = req.headers.authorization || ''
      if (!auth.startsWith('Bearer ')) return false
      return this.oauthValidAccessTokens.has(auth.slice('Bearer '.length))
    }

    const p = url.pathname
    if (req.method === 'POST' && p === '/api/login') {
      let creds = {}
      try { creds = JSON.parse(body.toString()) } catch (_) {}
      if (creds.password !== SENTINELS.userPassword) return json(401, { msg: 'bad credentials' })
      this.mfaValidated = false
      return json(200, {}, { 'set-cookie': [`${SENTINELS.loginCookie}; Path=/; HttpOnly`] })
    }
    if (req.method === 'POST' && p === '/platform-user-api/v0/platformusers/2fa/validate') {
      let payload = {}
      try { payload = JSON.parse(body.toString()) } catch (_) {}
      if (req.headers.cookie !== SENTINELS.loginCookie || payload.code !== SENTINELS.mfaCode) return json(401, { msg: 'invalid code' })
      this.mfaValidated = true
      return json(200, {})
    }
    if (req.method === 'GET' && p === '/api/authuser') {
      const systems = this.reverseSystemOrder
        ? [{ panid: SECOND_PANEL_ID, sn: 'Cabin' }, { panid: PANEL_ID, sn: 'Home' }]
        : [{ panid: PANEL_ID, sn: 'Home' }, { panid: SECOND_PANEL_ID, sn: 'Cabin' }]
      if (hasValidBearer()) {
        return json(200, { u: { mbc: CHANNEL, system: systems } })
      }
      if (req.headers.authorization) return json(401, { msg: 'invalid bearer token' })
      const cookie = req.headers.cookie || ''
      if (cookie === SENTINELS.loginCookie && this.mfaRequired && !this.mfaValidated) return json(401, { msg: 'mfa required' })
      if (!cookie.includes('SENTINEL_')) return json(401, { msg: 'unauthorized' })
      return json(200, { u: { mbc: CHANNEL, system: systems } }, {
        'set-cookie': [`${SENTINELS.rotatedToken}; Path=/; HttpOnly; Secure`, 'other=1; Path=/'],
      })
    }
    if (req.headers.authorization && !hasValidBearer()) return json(401, { msg: 'invalid bearer token' })
    if (req.method === 'GET' && p === `/api/systems/${PANEL_ID}`) return json(200, systemInfo(this.securityStatus, this.deviceOverrides, this.extraDevices))
    if (req.method === 'POST' && p === `/api/systems/${PANEL_ID}/reboot-panel`) return json(200, {})
    if (req.method === 'GET' && p === `/api/systems/${PANEL_ID}/system-update`) {
      return json(200, { av: this.updateAvailable, asv: '3.26.0', csv: '3.25.0', rsn: 'Security' })
    }
    if (req.method === 'POST' && p === `/api/systems/${PANEL_ID}/system-update`) return json(200, {})
    if (req.method === 'POST' && p === `/api/${PANEL_ID}/${PARTITION_ID}/alarm`) return json(200, {})
    if (req.method === 'GET' && p === `/api/${PANEL_ID}/${PARTITION_ID}/history`) {
      return json(200, { his: this.historyEvents })
    }
    if (req.method === 'PUT' && p.startsWith(`/sensor-api/v2/system/${PANEL_ID}/sensors/`)) return json(200, {})
    if (req.method === 'GET' && p === `/api/systems/${SECOND_PANEL_ID}`) {
      return json(200, { system: { panid: SECOND_PANEL_ID, pnlctx: { ts: SNAPSHOT_TS }, par: [{ parid: SECOND_PARTITION_ID, s: 0, d: secondSystemDevices() }] } })
    }
    if (req.method === 'GET' && (p === `/api/panel-login/${PANEL_ID}` || p === `/api/panel-login/${SECOND_PANEL_ID}`)) {
      return json(200, { n: SENTINELS.panelUser, pswd: SENTINELS.panelPassword })
    }
    // Camera thumbnails: the API redirects to a signed link on another host
    if (req.method === 'GET' && p.endsWith('/request-camera-thumbnail')) return json(200, {})
    if (req.method === 'GET' && p.endsWith('/camera-thumbnail')) {
      return json(302, undefined, { location: 'https://thumbs.vivintsky.com/still.jpg?sig=SENTINEL_THUMB_SIGNATURE' })
    }
    if (host === 'thumbs.vivintsky.com') {
      res.writeHead(200, { 'content-type': 'image/jpeg' })
      return res.end(THUMBNAIL_JPEG)
    }
    if (req.method === 'PUT' && p.startsWith(`/api/${SECOND_PANEL_ID}/${SECOND_PARTITION_ID}/`)) return json(200, undefined)
    if (req.method === 'PUT' && p.startsWith(`/api/${PANEL_ID}/${PARTITION_ID}/`)) {
      if (p.endsWith('/armedstates')) {
        try { this.securityStatus = JSON.parse(body.toString()).armState } catch (_) {}
      }
      return json(200, undefined)
    }
    return json(404, { msg: 'not mocked' })
  }

  _handleOAuth(req, record, url, res) {
    const json = (status, obj, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(obj === undefined ? '' : JSON.stringify(obj))
    }
    const cookieSid = () => {
      const m = /(?:^|;\s*)idp_sid=([^;]+)/.exec(req.headers.cookie || '')
      return m ? m[1] : null
    }

    const p = url.pathname
    if (req.method === 'GET' && p === '/oauth2/auth') {
      const sid = `sid_${crypto.randomBytes(8).toString('hex')}`
      this.oauthSessions.set(sid, {
        codeChallenge: url.searchParams.get('code_challenge'),
        authenticated: false,
      })
      res.writeHead(302, {
        location: 'https://id.vivint.com/idp/login',
        'set-cookie': [`idp_sid=${sid}; Path=/; HttpOnly`],
      })
      return res.end()
    }

    if (req.method === 'POST' && p === '/idp/api/submit') {
      const sid = cookieSid()
      const session = sid && this.oauthSessions.get(sid)
      if (!session) return json(400, { error: 'invalid_session', msg: 'missing idp session cookie' })
      let payload = {}
      try { payload = JSON.parse(record.body) } catch (_) {}
      if (payload.password !== SENTINELS.userPassword) {
        return json(401, { msg: 'Invalid username and/or password' })
      }
      if ('mfa' in payload) {
        if (payload.mfa !== SENTINELS.oauthTotpCode) return json(401, { message: 'Invalid authenticator code' })
        session.authenticated = true
        return json(200, { url: '/oauth2/continue' })
      }
      if (this.oauthMfaMode === 'sms') return json(200, { validate: true })
      if (this.oauthMfaMode === 'totp') return json(200, { mfa: true })
      session.authenticated = true
      return json(200, { url: '/oauth2/continue' })
    }

    if (req.method === 'POST' && p === '/idp/api/validate') {
      const sid = cookieSid()
      const session = sid && this.oauthSessions.get(sid)
      if (!session) return json(400, { error: 'invalid_session', msg: 'missing idp session cookie' })
      let payload = {}
      try { payload = JSON.parse(record.body) } catch (_) {}
      if (payload.password !== SENTINELS.userPassword || payload.code !== SENTINELS.mfaCode) {
        return json(401, { message: 'Invalid verification code' })
      }
      session.authenticated = true
      return json(200, { url: '/oauth2/continue' })
    }

    if (req.method === 'GET' && p === '/oauth2/continue') {
      const sid = cookieSid()
      const session = sid && this.oauthSessions.get(sid)
      if (!session || !session.authenticated) return json(401, { msg: 'not authenticated' })
      const code = `code_${crypto.randomBytes(8).toString('hex')}`
      this.oauthCodes.set(code, { codeChallenge: session.codeChallenge })
      res.writeHead(302, { location: `vivint://app/oauth_redirect?code=${code}` })
      return res.end()
    }

    if (req.method === 'POST' && p === '/oauth2/token') {
      const params = new URLSearchParams(record.body)
      const grantType = params.get('grant_type')
      if (grantType === 'authorization_code') {
        const code = params.get('code')
        const verifier = params.get('code_verifier') || ''
        const entry = this.oauthCodes.get(code)
        this.oauthCodes.delete(code)
        if (!entry) return json(400, { error: 'invalid_grant', error_description: 'unknown code' })
        const computed = crypto.createHash('sha256').update(verifier).digest('base64url')
        if (computed !== entry.codeChallenge) {
          return json(400, { error: 'invalid_grant', error_description: 'PKCE verifier mismatch' })
        }
        return json(200, this.mintOAuthTokens())
      }
      if (grantType === 'refresh_token') {
        const rt = params.get('refresh_token')
        if (this.oauthUsedRefreshTokens.has(rt)) {
          // Single-use reuse also invalidates all active tokens (matching real Vivint / Ory Hydra)
          this.oauthActiveRefreshTokens.clear()
          return json(400, { error: 'invalid_grant', error_description: 'refresh token already used' })
        }
        if (!this.oauthActiveRefreshTokens.has(rt)) {
          return json(400, { error: 'invalid_grant', error_description: 'unknown, invalid, or expired refresh token' })
        }
        this.oauthActiveRefreshTokens.delete(rt)
        this.oauthUsedRefreshTokens.add(rt)
        return json(200, this.mintOAuthTokens())
      }
      return json(400, { error: 'unsupported_grant_type' })
    }

    return json(404, { msg: 'oauth endpoint not mocked' })
  }

  _handlePubNub(record, url, res) {
    const p = url.pathname
    if (p.startsWith('/time/')) {
      res.writeHead(200, { 'content-type': 'application/json' })
      return res.end(`[${this.timetoken}]`)
    }
    if (p.startsWith('/v2/subscribe/')) {
      if (this._failSubscribe(res)) return
      const tt = url.searchParams.get('tt')
      if (!tt || tt === '0') {
        res.writeHead(200, { 'content-type': 'text/javascript; charset="UTF-8"' })
        return res.end(JSON.stringify({ t: { t: this.timetoken.toString(), r: 1 }, m: [] }))
      }
      this.pendingSubscribes.push(res)
      res.on('close', () => {
        this.pendingSubscribes = this.pendingSubscribes.filter((r) => r !== res)
      })
      return this._flushSubscribes()
    }
    // presence / leave / heartbeat etc.
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ status: 200, message: 'OK', service: 'Presence' }))
  }
}

class MockVivintGrpc {
  constructor({ cert, key, mockVivint }) {
    this.cert = cert
    this.key = key
    this.mockVivint = mockVivint
    this.calls = []
    this.overrides = [] // { method, code, details, times }
    this.doors = [
      {
        vendor_device_id: `urn:vivint:myq:${PANEL_ID}:30`,
        name: 'Garage',
        state: 'GARAGE_DOOR_STATE_CLOSED',
        online: true,
        cannot_remote_close: false,
      },
    ]
    this.securityVendorDeviceId = `urn:vivint:panel:${PANEL_ID}:1`
    this.securityState = 'SECURITY_STATE_DISARMED'
    const { Garage } = loadGarageProto()
    const { Security } = loadSecurityProto()
    const { Beam } = loadBeamProto()
    const { ClimatePublic } = loadClimateProto()
    this.climateDevices = [] // ClimateDevice messages of a listing
    this.climateStreams = new Set()
    this.climateStreamCalls = [] // metadata of every stream opened
    this.server = new grpc.Server()
    const climateSet = (method) => (call, cb) => this._dispatch(method, call, cb, () => ({}))
    this.server.addService(ClimatePublic.service, {
      GetClimateDevicesStreaming: (call) => this._streamClimate(call),
      SetCoolSetpoint: climateSet('SetCoolSetpoint'),
      SetHeatSetpoint: climateSet('SetHeatSetpoint'),
      SetTemperatureSetpoints: climateSet('SetTemperatureSetpoints'),
      SetOperatingMode: climateSet('SetOperatingMode'),
      SetFanMode: climateSet('SetFanMode'),
    })
    this.server.addService(Garage.service, {
      GetAllGarageDoors: (call, cb) => this._dispatch('GetAllGarageDoors', call, cb, () => ({ garage_doors: this.doors })),
      OpenGarageDoor: (call, cb) => this._dispatch('OpenGarageDoor', call, cb, () => ({})),
      CloseGarageDoor: (call, cb) => this._dispatch('CloseGarageDoor', call, cb, () => ({})),
    })
    this.server.addService(Security.service, {
      GetSecurityState: (call, cb) => this._dispatch('GetSecurityState', call, cb, () => ({
        vendor_device_id: this.securityVendorDeviceId,
        security_state: this.securityState,
        ready_to_arm: true,
        zones_in_alarm: [],
      })),
      ArmSecurity: (call, cb) => this._dispatch('ArmSecurity', call, cb, () => {
        this.securityState = call.request.arm_state === 'ARM_STATE_ARMED_STAY'
          ? 'SECURITY_STATE_ARMED_STAY'
          : 'SECURITY_STATE_ARMED_AWAY'
        return { result: true }
      }),
      DisarmSecurity: (call, cb) => this._dispatch('DisarmSecurity', call, cb, () => {
        this.securityState = 'SECURITY_STATE_DISARMED'
        return { result: true }
      }),
      TriggerAlarm: (call, cb) => this._dispatch('TriggerAlarm', call, cb, () => ({})),
    })
    this.server.addService(Beam.service, {
      SetCameraPrivacyMode: (call, cb) => this._dispatchBeam('SetCameraPrivacyMode', call, cb, () => ({ response: {} })),
      SetUseAsDoorbellChimeExtender: (call, cb) => this._dispatchBeam('SetUseAsDoorbellChimeExtender', call, cb, () => ({ response: {} })),
      SetDeterOverride: (call, cb) => this._dispatchBeam('SetDeterOverride', call, cb, () => ({ response: {} })),
      RebootCamera: (call, cb) => this._dispatchBeam('RebootCamera', call, cb, () => ({ response: {} })),
    })
  }

  override(method, { code, details = 'mock grpc error', times = 1 }) {
    this.overrides.push({ method, code, details, times })
  }

  clearOverrides() {
    this.overrides = []
  }

  _streamClimate(call) {
    const metadata = call.metadata.getMap()
    this.climateStreamCalls.push({ request: call.request, metadata })
    const token = (metadata.authorization || '').replace(/^Bearer /, '')
    if (!this.mockVivint.oauthValidAccessTokens.has(token)) {
      return call.emit('error', { code: grpc.status.UNAUTHENTICATED, details: 'invalid or expired access token' })
    }
    this.climateStreams.add(call)
    call.on('cancelled', () => this.climateStreams.delete(call))
    call.write({ climate_devices: this.climateDevices, deleted_device_ids: [] })
  }

  pushClimate(message) {
    this.climateStreams.forEach((call) => call.write(message))
  }

  _dispatch(method, call, cb, handler) {
    const metadata = call.metadata.getMap()
    this.calls.push({ method, request: call.request, metadata, at: Date.now() })

    const auth = metadata.authorization || ''
    const token = auth.startsWith('Bearer ') ? auth.slice('Bearer '.length) : ''
    if (!token || !this.mockVivint.oauthValidAccessTokens.has(token)) {
      return cb({ code: grpc.status.UNAUTHENTICATED, details: 'invalid or expired access token' })
    }
    if (!metadata['x-viv-system-id']) {
      return cb({ code: grpc.status.INVALID_ARGUMENT, details: 'missing x-viv-system-id' })
    }

    const ov = this.overrides.find((o) => o.times > 0 && o.method === method)
    if (ov) {
      ov.times -= 1
      return cb({ code: ov.code, details: ov.details })
    }

    cb(null, handler())
  }

  _dispatchBeam(method, call, cb, handler) {
    const metadata = call.metadata.getMap()
    this.calls.push({ method, request: call.request, metadata, at: Date.now() })

    const token = metadata.token || ''
    if (!token || !this.mockVivint.oauthValidAccessTokens.has(token)) {
      return cb({ code: grpc.status.UNAUTHENTICATED, details: 'invalid or expired beam token' })
    }

    const ov = this.overrides.find((o) => o.times > 0 && o.method === method)
    if (ov) {
      ov.times -= 1
      return cb({ code: ov.code, details: ov.details })
    }

    cb(null, handler())
  }

  start() {
    const creds = grpc.ServerCredentials.createSsl(
      null,
      [{ cert_chain: this.cert, private_key: this.key }],
      false
    )
    return new Promise((resolve, reject) => {
      this.server.bindAsync('127.0.0.1:0', creds, (err, port) => {
        if (err) reject(err)
        else resolve(port)
      })
    })
  }

  stop() {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.server.forceShutdown()
        resolve()
      }, 1000)
      this.server.tryShutdown(() => {
        clearTimeout(timer)
        resolve()
      })
    })
  }
}

module.exports = { MockVivint, MockVivintGrpc, SENTINELS, THUMBNAIL_JPEG, PANEL_ID, PARTITION_ID, SECOND_PANEL_ID, SECOND_PARTITION_ID, CHANNEL, SNAPSHOT_TS }
