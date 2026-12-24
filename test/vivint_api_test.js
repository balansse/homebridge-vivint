const assert = require('assert')
const fs = require('fs')
const os = require('os')
const path = require('path')
const http = require('../lib/http.js')
const VivintApiModule = require('../lib/vivint_api.js')
const { VivintGrpcError, GRPC_STATUS } = require('../lib/vivint_grpc.js')

let script = []
let calls = []

function makeJwt(expOffsetSec) {
  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + expOffsetSec })).toString('base64url')
  return `${header}.${body}.sig`
}

const logs = []
const log = Object.assign((...a) => logs.push(['info', a.join(' ')]), {
  debug: (...a) => logs.push(['debug', a.join(' ')]),
  info: (...a) => logs.push(['info', a.join(' ')]),
  warn: (...a) => logs.push(['warn', a.join(' ')]),
  error: (...a) => logs.push(['error', a.join(' ')]),
})

const authOk = (cookie) => ({ body: { u: { mbc: 'chan', system: [{ panid: 13 }] } }, headers: cookie ? { 'set-cookie': [`${cookie}; Path=/`] } : {} })
const apiError = (status) => new http.VivintApiError(`GET /api/authuser failed: HTTP ${status}`, { status })

describe('VivintApi', function () {
  let VivintApi
  let realHttpRequest

  beforeEach(() => {
    realHttpRequest = http.httpRequest
    script = []
    calls = []
    logs.length = 0
    http.httpRequest = async (opts) => {
      calls.push(opts)
      const next = script.shift()
      if (!next) throw new Error(`unexpected request ${opts.url}`)
      if (next instanceof Error) throw next
      const status = next.status || 200
      const headers = { ...(next.headers || {}) }
      const bodyStr = typeof next.body === 'string' ? next.body : JSON.stringify(next.body || {})
      if (typeof next.body !== 'string' && !headers['content-type']) headers['content-type'] = 'application/json'
      if (opts.throwOnError !== false && (status < 200 || status >= 300)) {
        throw new http.VivintApiError(`${opts.method || 'GET'} ${new URL(opts.url).pathname} failed: HTTP ${status}`, { status })
      }
      return {
        status,
        headers,
        body: bodyStr,
        buffer: next.buffer || Buffer.from(bodyStr),
        json() { return bodyStr.length ? JSON.parse(bodyStr) : undefined },
      }
    }
    VivintApi = VivintApiModule({}, log)
    VivintApi.retryDelayMs = 5
  })

  afterEach(() => { http.httpRequest = realHttpRequest })

  describe('rejected OAuth refresh token', function () {
    const reject = (status, error) => ({ status, body: { error } })

    it('is never sent again once Vivint reports invalid_grant', async function () {
      const Api = VivintApiModule({ authMethod: 'oauth' }, log)
      const creds = { refreshToken: 'dead' }
      script = [reject(400, 'invalid_grant')]
      for (let i = 0; i < 3; i++) {
        await assert.rejects(Api.doAuth(creds, { retry: false, forceRefresh: true }),
          (err) => err instanceof VivintApiModule.VivintAuthError && err.permanent === true)
      }
      assert.strictEqual(calls.length, 1)
    })

    it('is tried again after a rejection that does not say the token is dead', async function () {
      const Api = VivintApiModule({ authMethod: 'oauth' }, log)
      const creds = { refreshToken: 'maybe' }
      script = [reject(400, 'temporarily_unavailable'), { body: { access_token: makeJwt(3600), refresh_token: 'next' } }, authOk()]
      await assert.rejects(Api.doAuth(creds, { retry: false }), (err) => !err.permanent)
      assert.strictEqual((await Api.doAuth(creds, { retry: false })).refreshToken, 'next')
    })
  })

  describe('.doAuth', function () {
    it('uses the refresh token and adopts a rotated session cookie', async function () {
      script = [authOk('s=rotated')]
      const creds = { refreshToken: 's=original' }
      const result = await VivintApi.doAuth(creds)
      assert.strictEqual(calls[0].headers.Cookie, 's=original')
      assert.strictEqual(result.refreshToken, 's=rotated')
      assert.strictEqual(creds.refreshToken, 's=rotated')
      assert.strictEqual(result.sessionInfo.Users.MessageBroadcastChannel, 'chan')
    })

    it('fails fast with VivintAuthError on 401 (no retry loop)', async function () {
      script = [apiError(401)]
      await assert.rejects(VivintApi.doAuth({ refreshToken: 's=old' }), VivintApiModule.VivintAuthError)
      assert.strictEqual(calls.length, 1)
    })

    it('retries transient failures until it succeeds', async function () {
      script = [apiError(502), new http.VivintApiError('GET /api/authuser failed: ECONNRESET', { code: 'ECONNRESET' }), authOk()]
      const result = await VivintApi.doAuth({ refreshToken: 's=tok' })
      assert.strictEqual(calls.length, 3)
      assert.strictEqual(result.refreshToken, 's=tok')
      const errors = logs.filter(([l]) => l === 'error').map(([, m]) => m)
      assert.strictEqual(errors.length, 2)
      assert.ok(errors.every((m) => !m.includes('s=tok')), 'token never logged')
    })

    it('explains an HTTP 403 as a Cloudflare block while retrying (#107)', async function () {
      script = [apiError(403), authOk()]
      await VivintApi.doAuth({ refreshToken: 's=tok' })
      const errors = logs.filter(([l]) => l === 'error').map(([, m]) => m)
      assert.strictEqual(errors.length, 1)
      assert.match(errors[0], /Vivint\/Cloudflare blocked this request \(HTTP 403\)\. Try again later or from another network\./)
    })

    it('rethrows transient failures when retry is disabled', async function () {
      script = [apiError(500)]
      await assert.rejects(VivintApi.doAuth({ refreshToken: 's=tok' }, { retry: false }), /HTTP 500/)
    })
  })

  describe('.login and #renew', function () {
    const systemInfo = { body: { system: { panid: 13, pnlctx: { ts: 't' }, par: [{ parid: 1, d: [] }] } } }
    const panelLogin = { body: { n: 'u', pswd: 'p' } }

    it('logs in, then renews with a single in-flight request', async function () {
      script = [authOk('s=two'), systemInfo, panelLogin]
      const api = await VivintApi.login({ refreshToken: 's=one' })
      assert.strictEqual(api.panelId, 13)
      assert.strictEqual(api.parId, 1)
      assert.strictEqual(api.refreshToken, 's=two')
      assert.strictEqual(calls[1].headers.Cookie, 's=two')

      script = [authOk('s=three')]
      const [a, b] = await Promise.all([api.renew(), api.renew()])
      assert.strictEqual(a, api)
      assert.strictEqual(b, api)
      assert.strictEqual(calls.length, 4, 'one renewal request for two concurrent renew() calls')
      assert.strictEqual(api.refreshToken, 's=three')
    })

    it('renew() rejects instead of scheduling background retries', async function () {
      script = [authOk(), systemInfo, panelLogin]
      const api = await VivintApi.login({ refreshToken: 's=one' })
      script = [apiError(503)]
      await assert.rejects(api.renew(), /HTTP 503/)
      script = [authOk()]
      await api.renew()
      assert.strictEqual(calls.length, 5)
    })

    it('reports an account without systems clearly', async function () {
      script = [{ body: { u: { mbc: 'c', system: [] } } }]
      await assert.rejects(VivintApi.login({ refreshToken: 's=x' }), /No Vivint system found/)
      assert.ok(logs.some(([l, m]) => l === 'debug' && m === 'Vivint account fields: MessageBroadcastChannel, System'),
        JSON.stringify(logs))
    })

    it('reports a smarthomesystem-only account as not supported yet (#82)', async function () {
      script = [{ body: { u: { mbc: 'c', system: [], smarthomesystem: [{ panid: 77 }] } } }]
      await assert.rejects(VivintApi.login({ refreshToken: 's=x' }),
        (err) => err instanceof VivintApiModule.VivintConfigError && // final: the startup is not retried (#204)
          /This Vivint account type is not supported yet \(smarthomesystem\)\. Please comment on https:\/\/github\.com\/balansse\/homebridge-vivint\/issues\/82/.test(err.message))
      assert.strictEqual(calls.length, 1, 'nothing else requested')
    })

    it('prefers a regular system over smarthomesystem', async function () {
      script = [{ body: { u: { mbc: 'c', system: [{ panid: 13 }], smarthomesystem: [{ panid: 77 }] } } }, systemInfo, panelLogin]
      assert.strictEqual((await VivintApi.login({ refreshToken: 's=x' })).panelId, 13)
    })

    describe('with several systems on the account (#133)', function () {
      const twoSystems = (cookie) => ({
        body: { u: { mbc: 'chan', system: [{ panid: 13, sn: 'Home' }, { panid: 14, sn: 'Cabin' }] } },
        headers: cookie ? { 'set-cookie': [`${cookie}; Path=/`] } : {},
      })
      const cabinInfo = { body: { system: { panid: 14, pnlctx: { ts: 't' }, par: [{ parid: 2, d: [] }] } } }

      it('logs every system and uses the first by default', async function () {
        script = [twoSystems(), systemInfo, panelLogin]
        const api = await VivintApi.login({ refreshToken: 's=one' })
        assert.strictEqual(api.panelId, 13)
        assert.strictEqual(api.defaultPanelId, 13)
        assert.strictEqual(calls[1].url, 'https://www.vivintsky.com/api/systems/13')
        const info = logs.filter(([l]) => l === 'info').map(([, m]) => m)
        assert.ok(info.includes('Found Vivint system [PanelId]:13 [Name]:Home'), info.join('\n'))
        assert.ok(info.includes('Found Vivint system [PanelId]:14 [Name]:Cabin'), info.join('\n'))
        assert.ok(info.some((m) => /Using the first Vivint system \[PanelId\]:13.*Set "panelId"/.test(m)), info.join('\n'))
      })

      for (const configured of [14, '14', ' 14 ']) {
        it(`uses the configured panelId (${JSON.stringify(configured)})`, async function () {
          VivintApi = VivintApiModule({ panelId: configured }, log)
          script = [twoSystems(), cabinInfo, panelLogin, { status: 200 }]
          const api = await VivintApi.login({ refreshToken: 's=one' })
          assert.strictEqual(api.panelId, 14)
          assert.strictEqual(api.parId, 2)
          assert.strictEqual(api.defaultPanelId, 13, 'legacy cached accessories still belong to the first system')
          assert.strictEqual(calls[1].url, 'https://www.vivintsky.com/api/systems/14')
          assert.strictEqual(calls[2].url, 'https://www.vivintsky.com/api/panel-login/14')
          await api.setLockState(24, true)
          assert.strictEqual(calls[3].url, 'https://www.vivintsky.com/api/14/2/locks/24')
        })
      }

      it('reports an unknown configured panelId with the available systems, without loading anything', async function () {
        VivintApi = VivintApiModule({ panelId: 99 }, log)
        script = [twoSystems()]
        await assert.rejects(VivintApi.login({ refreshToken: 's=one' }), (err) => {
          assert.ok(err instanceof VivintApiModule.VivintConfigError)
          assert.match(err.message, /panelId 99 was not found.*\[PanelId\]:13 \[Name\]:Home, \[PanelId\]:14 \[Name\]:Cabin/)
          return true
        })
        assert.strictEqual(calls.length, 1)
      })

      it('ignores an empty panelId', async function () {
        VivintApi = VivintApiModule({ panelId: '' }, log)
        script = [twoSystems(), systemInfo, panelLogin]
        assert.strictEqual((await VivintApi.login({ refreshToken: 's=one' })).panelId, 13)
      })

      it('does not suggest panelId for a single system', async function () {
        script = [authOk(), systemInfo, panelLogin]
        await VivintApi.login({ refreshToken: 's=one' })
        assert.ok(!logs.some(([, m]) => /Using the first/.test(m)))
        assert.ok(logs.some(([l, m]) => l === 'info' && m === 'Found Vivint system [PanelId]:13 [Name]:(unnamed)'))
      })

      it('keeps preferredPanelId from cache when panelId is unset and Vivint returns systems in a different order (#133)', async function () {
        VivintApi = VivintApiModule({}, log)
        script = [twoSystems(), { body: { system: { panid: 14, pnlctx: { ts: 't' }, par: [{ parid: 2, d: [] }] } } }, panelLogin]
        const api = await VivintApi.login({ refreshToken: 's=one' }, { preferredPanelId: 14 })
        assert.strictEqual(api.panelId, 14)
        assert.strictEqual(calls[1].url, 'https://www.vivintsky.com/api/systems/14')
        assert.ok(logs.some(([l, m]) => l === 'warn' && /keeping cached system \[PanelId\]:14 \[Name\]:Cabin/.test(m)))
      })

      it('lets explicit config.panelId override preferredPanelId and falls back to first when preferredPanelId is absent', async function () {
        VivintApi = VivintApiModule({ panelId: 13 }, log)
        script = [twoSystems(), systemInfo, panelLogin]
        assert.strictEqual((await VivintApi.login({ refreshToken: 's=one' }, { preferredPanelId: 14 })).panelId, 13)

        VivintApi = VivintApiModule({}, log)
        script = [twoSystems(), systemInfo, panelLogin]
        assert.strictEqual((await VivintApi.login({ refreshToken: 's=one' }, { preferredPanelId: 999 })).panelId, 13)
      })
    })

    it('sends device commands as a raw JSON string with the session cookie', async function () {
      script = [authOk(), systemInfo, panelLogin, { status: 200 }]
      const api = await VivintApi.login({ refreshToken: 's=one' })
      await api.setLockState(24, true)
      const put = calls[3]
      assert.strictEqual(put.method, 'PUT')
      assert.strictEqual(put.url, 'https://www.vivintsky.com/api/13/1/locks/24')
      assert.strictEqual(typeof put.body, 'string')
      assert.deepStrictEqual(JSON.parse(put.body), { _id: 24, s: true })
      assert.strictEqual(put.headers.Cookie, 's=one')
    })
  })

  describe('authMethod: "oauth"', function () {
    const systemInfo = { body: { system: { panid: 13, pnlctx: { ts: 't' }, par: [{ parid: 1, d: [] }] } } }
    const panelLogin = { body: { n: 'u', pswd: 'p' } }
    const tokenOk = (accessToken, refreshToken, expOffsetSec = 3600) => ({
      status: 200,
      body: { access_token: accessToken, id_token: makeJwt(expOffsetSec), refresh_token: refreshToken, expires_in: expOffsetSec },
    })

    let tmp
    beforeEach(() => { tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-oauth-api-')) })
    afterEach(() => { fs.rmSync(tmp, { recursive: true, force: true }) })

    it('rejects a legacy s=... cookie immediately with VivintConfigError', async function () {
      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      await assert.rejects(VivintApi.login({ refreshToken: 's=legacy-cookie' }), (err) => {
        assert.ok(err instanceof VivintApiModule.VivintConfigError)
        assert.match(err.message, /legacy session cookie/)
        return true
      })
      assert.strictEqual(calls.length, 0)
    })

    it('exchanges the OAuth refresh token, persists rotation, and uses Bearer auth', async function () {
      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      script = [tokenOk('AT_1', 'RT_2'), authOk(), systemInfo, panelLogin, { status: 200 }]
      const api = await VivintApi.login({ refreshToken: 'RT_1' })

      assert.strictEqual(api.isOAuth, true)
      assert.strictEqual(api.accessToken, 'AT_1')
      assert.strictEqual(api.refreshToken, 'RT_2')
      assert.strictEqual(calls[0].url, 'https://id.vivint.com/oauth2/token?client_id=ios')
      assert.strictEqual(new URLSearchParams(calls[0].body).get('refresh_token'), 'RT_1')
      assert.strictEqual(calls[1].headers.Authorization, 'Bearer AT_1')
      assert.strictEqual(calls[1].headers.Cookie, undefined)
      assert.strictEqual(calls[2].headers.Authorization, 'Bearer AT_1')
      assert.strictEqual(calls[3].headers.Authorization, 'Bearer AT_1')

      await api.setLockState(24, true)
      assert.strictEqual(calls[4].headers.Authorization, 'Bearer AT_1')
      assert.strictEqual(calls[4].headers.Cookie, undefined)

      // Restart with the original config refreshToken loads the persisted RT_2 instead of reusing RT_1
      const VivintApi2 = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      script = [tokenOk('AT_2', 'RT_3'), authOk(), systemInfo, panelLogin]
      const api2 = await VivintApi2.login({ refreshToken: 'RT_1' })
      assert.strictEqual(new URLSearchParams(calls[5].body).get('refresh_token'), 'RT_2')
      assert.strictEqual(api2.refreshToken, 'RT_3')
    })

    it('fails fast with VivintAuthError on invalid_grant (HTTP 400) without retrying', async function () {
      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      VivintApi.retryDelayMs = 5
      script = [{ status: 400, body: { error: 'invalid_grant', error_description: 'already used' } }]
      await assert.rejects(VivintApi.login({ refreshToken: 'RT_USED' }), (err) => {
        assert.ok(err instanceof VivintApiModule.VivintAuthError)
        assert.match(err.message, /invalid_grant: already used/)
        return true
      })
      assert.strictEqual(calls.length, 1)
    })

    it('retries transient 403/503 errors on /oauth2/token during login', async function () {
      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      VivintApi.retryDelayMs = 5
      script = [{ status: 403, body: 'error code: 1020' }, { status: 503, body: {} }, tokenOk('AT_1', 'RT_2'), authOk(), systemInfo, panelLogin]
      const api = await VivintApi.login({ refreshToken: 'RT_1' })
      assert.strictEqual(api.accessToken, 'AT_1')
      assert.ok(logs.some(([l, m]) => l === 'error' && m.includes('Cloudflare blocked')))
    })

    it('serializes concurrent renew() calls and skips refresh while JWT is still valid', async function () {
      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      script = [tokenOk('AT_1', 'RT_2', 3600), authOk(), systemInfo, panelLogin]
      const api = await VivintApi.login({ refreshToken: 'RT_1' })

      // Still valid -> renew() only calls authuser, no token burn
      script = [authOk()]
      await Promise.all([api.renew(), api.renew()])
      assert.strictEqual(calls.length, 5, 'only one authuser call, zero /oauth2/token calls')
      assert.strictEqual(calls[4].url, 'https://www.vivintsky.com/api/authuser')

      // Expire local JWT -> concurrent renew() refreshes /oauth2/token ONCE
      api.oauthTokens = { ...api.oauthTokens, id_token: makeJwt(-60) }
      api.creds.oauthTokens = api.oauthTokens
      script = [tokenOk('AT_2', 'RT_3', 3600), authOk()]
      await Promise.all([api.renew(), api.renew()])
      const tokenCalls = calls.filter((c) => c.url.includes('/oauth2/token'))
      assert.strictEqual(tokenCalls.length, 2, 'exactly one new /oauth2/token call')
      assert.strictEqual(new URLSearchParams(tokenCalls[1].body).get('refresh_token'), 'RT_2')
      assert.strictEqual(api.accessToken, 'AT_2')
      assert.strictEqual(api.refreshToken, 'RT_3')
    })

    it('recovers from HTTP 401 on renewSystemInfo by forcing a single token refresh', async function () {
      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      script = [tokenOk('AT_1', 'RT_2'), authOk(), systemInfo, panelLogin]
      const api = await VivintApi.login({ refreshToken: 'RT_1' })

      script = [{ status: 401, body: { msg: 'expired' } }, tokenOk('AT_2', 'RT_3'), authOk(), systemInfo]
      await api.renewSystemInfo()
      assert.strictEqual(api.accessToken, 'AT_2')
      assert.strictEqual(calls[calls.length - 1].headers.Authorization, 'Bearer AT_2')
    })

    it('calls garage gRPC with Bearer token and retries once on UNAUTHENTICATED', async function () {
      const grpcCalls = []
      let failUnauthOnce = true
      const grpcCall = async (opts) => {
        grpcCalls.push(opts)
        if (opts.method === 'OpenGarageDoor' && failUnauthOnce) {
          failUnauthOnce = false
          throw new VivintGrpcError('OpenGarageDoor', GRPC_STATUS.UNAUTHENTICATED, 'token revoked')
        }
        if (opts.method === 'GetAllGarageDoors') {
          return { garage_doors: [{ vendor_device_id: 'urn:vivint:myq:13:30', name: 'Garage' }] }
        }
        return {}
      }

      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp, grpcCall })
      script = [tokenOk('AT_1', 'RT_2'), authOk(), systemInfo, panelLogin]
      const api = await VivintApi.login({ refreshToken: 'RT_1' })

      const doors = await api.getGarageDoors()
      assert.strictEqual(doors.length, 1)
      assert.strictEqual(grpcCalls[0].method, 'GetAllGarageDoors')
      assert.strictEqual(grpcCalls[0].accessToken, 'AT_1')
      assert.strictEqual(grpcCalls[0].systemId, 13)

      script = [tokenOk('AT_2', 'RT_3'), authOk()]
      await api.openGarageDoor('urn:vivint:myq:13:30')
      assert.strictEqual(grpcCalls.length, 3)
      assert.strictEqual(grpcCalls[1].accessToken, 'AT_1')
      assert.strictEqual(grpcCalls[2].accessToken, 'AT_2')
    })

    it('calls security gRPC with Bearer token, retries once on UNAUTHENTICATED, and checks result=true', async function () {
      const secCalls = []
      let failUnauthOnce = true
      let returnFalse = false
      const securityGrpcCall = async (opts) => {
        secCalls.push(opts)
        if (opts.method === 'ArmSecurity' && failUnauthOnce) {
          failUnauthOnce = false
          throw new VivintGrpcError('ArmSecurity', GRPC_STATUS.UNAUTHENTICATED, 'token expired')
        }
        if (opts.method === 'GetSecurityState') {
          return { vendor_device_id: 'urn:vivint:panel:13:1', security_state: 'SECURITY_STATE_DISARMED' }
        }
        return { result: !returnFalse }
      }

      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp, securityGrpcCall })
      script = [tokenOk('AT_1', 'RT_2'), authOk(), systemInfo, panelLogin]
      const api = await VivintApi.login({ refreshToken: 'RT_1' })

      const state = await api.getSecurityState()
      assert.strictEqual(state.vendor_device_id, 'urn:vivint:panel:13:1')

      script = [tokenOk('AT_2', 'RT_3'), authOk()]
      await api.armSecurity('urn:vivint:panel:13:1', 'ARM_STATE_ARMED_AWAY')
      assert.strictEqual(secCalls.length, 3)
      assert.strictEqual(secCalls[1].accessToken, 'AT_1')
      assert.strictEqual(secCalls[2].accessToken, 'AT_2')
      assert.strictEqual(secCalls[2].request.disable_entry_delay, false)
      assert.strictEqual(secCalls[2].request.force_arm, false)

      await api.disarmSecurity('urn:vivint:panel:13:1')
      assert.strictEqual(secCalls[3].method, 'DisarmSecurity')

      returnFalse = true
      await assert.rejects(api.armSecurity('urn:vivint:panel:13:1', 'ARM_STATE_ARMED_STAY'), /didn't arm/)
      await assert.rejects(api.disarmSecurity('urn:vivint:panel:13:1'), /didn't disarm/)
    })

    it('reboots the panel via POST /api/systems/{panelId}/reboot-panel and rejects non-admin accounts (#148)', async function () {
      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      script = [
        tokenOk('AT_1', 'RT_2'),
        { status: 200, body: { u: { mbc: 'ch', system: [{ panid: 13, sn: 'Home', ad: true }] } } },
        systemInfo,
        panelLogin,
      ]
      const adminApi = await VivintApi.login({ refreshToken: 'RT_1' })
      assert.strictEqual(adminApi.isAdmin, true)
      script = [{ status: 200, body: {} }]
      await adminApi.rebootPanel()
      const post = calls[calls.length - 1]
      assert.strictEqual(post.method, 'POST')
      assert.strictEqual(post.url, 'https://www.vivintsky.com/api/systems/13/reboot-panel')
      assert.strictEqual(post.headers.Authorization, 'Bearer AT_1')

      // Non-admin account is rejected before sending a POST
      script = [
        tokenOk('AT_2', 'RT_3'),
        { status: 200, body: { u: { mbc: 'ch', system: [{ panid: 13, sn: 'Home', ad: false }] } } },
        systemInfo,
        panelLogin,
      ]
      const nonAdminApi = await VivintApi.login({ refreshToken: 'RT_2' })
      assert.strictEqual(nonAdminApi.isAdmin, false)
      const countBefore = calls.length
      await assert.rejects(nonAdminApi.rebootPanel(), /admin permission/)
      assert.strictEqual(calls.length, countBefore)
    })

    it('sends sensor bypass PUT with _id and ZoneBypass enum value (2/0)', async function () {
      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      script = [tokenOk('AT_1', 'RT_2'), authOk(), systemInfo, panelLogin]
      const api = await VivintApi.login({ refreshToken: 'RT_1' })

      script = [{ status: 200, body: '' }, { status: 200, body: '' }]
      await api.setSensorBypass(42, true)
      assert.strictEqual(calls[calls.length - 1].method, 'PUT')
      assert.strictEqual(calls[calls.length - 1].url, 'https://www.vivintsky.com/api/13/1/sensors/42')
      assert.deepStrictEqual(JSON.parse(calls[calls.length - 1].body), { _id: 42, b: 2 })

      await api.setSensorBypass(42, false)
      assert.deepStrictEqual(JSON.parse(calls[calls.length - 1].body), { _id: 42, b: 0 })
    })

    it('sends sensor chime PUT to sensor-api/v2 and validates sound / status (vivintpy PR #436)', async function () {
      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      script = [tokenOk('AT_1', 'RT_2'), authOk(), systemInfo, panelLogin]
      const api = await VivintApi.login({ refreshToken: 'RT_1' })

      script = [{ status: 200, body: {} }, { status: 200, body: {} }, { status: 204, body: '' }]
      await api.setSensorChime(42, 5)
      let req = calls[calls.length - 1]
      assert.strictEqual(req.method, 'PUT')
      assert.strictEqual(req.url, 'https://www.vivintsky.com/sensor-api/v2/system/13/sensors/42')
      assert.strictEqual(req.headers.Authorization, 'Bearer AT_1')
      assert.strictEqual(req.headers['Content-Type'], 'application/json;charset=utf-8')
      assert.deepStrictEqual(JSON.parse(req.body), { chime: 5 })

      await api.setSensorChime(42, null)
      req = calls[calls.length - 1]
      assert.deepStrictEqual(JSON.parse(req.body), { chime_enabled: false })

      await assert.rejects(api.setSensorChime(42, 0), RangeError)
      await assert.rejects(api.setSensorChime(42, -1), RangeError)
      await assert.rejects(api.setSensorChime(42, 3), /Failed to set sensor chime/)
    })

    it('calls Beam gRPC camera RPCs with OAuth retry on UNAUTHENTICATED and admin checks', async function () {
      const beamCalls = []
      let failOnce = true
      const beamGrpcCall = async (opts) => {
        beamCalls.push(opts)
        if (opts.method === 'SetCameraPrivacyMode' && failOnce) {
          failOnce = false
          throw new VivintGrpcError('SetCameraPrivacyMode', GRPC_STATUS.UNAUTHENTICATED, 'expired')
        }
        return { response: {} }
      }

      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp, beamGrpcCall })
      script = [
        tokenOk('AT_1', 'RT_2'),
        { status: 200, body: { u: { mbc: 'ch', system: [{ panid: 13, sn: 'Home', ad: true }] } } },
        systemInfo,
        panelLogin,
      ]
      const adminApi = await VivintApi.login({ refreshToken: 'RT_1' })

      script = [tokenOk('AT_2', 'RT_3'), authOk()]
      await adminApi.setCameraPrivacyMode(50, true)
      assert.strictEqual(beamCalls.length, 2)
      assert.strictEqual(beamCalls[0].accessToken, 'AT_1')
      assert.strictEqual(beamCalls[1].accessToken, 'AT_2')
      assert.deepStrictEqual(beamCalls[1].request, { panel_id: '13', device_id: 50, privacy_mode: true })

      await adminApi.setCameraDeterMode(50, true)
      assert.deepStrictEqual(beamCalls[2].request, { panel_id: '13', device_id: 50, enabled: true })

      await adminApi.setCameraChimeExtender(50, false)
      assert.deepStrictEqual(beamCalls[3].request, { panel_id: '13', device_id: 50, use_as_doorbell_chime_extender: false })

      await adminApi.rebootCamera(50, 'camera_device')
      assert.deepStrictEqual(beamCalls[4].request, { panel_id: '13', device_id: 50, device_type: 'camera_device' })

      // Non-admin cannot set privacy mode or deter mode, but can still toggle chime extender / reboot
      script = [
        tokenOk('AT_3', 'RT_4'),
        { status: 200, body: { u: { mbc: 'ch', system: [{ panid: 13, sn: 'Home', ad: false }] } } },
        systemInfo,
        panelLogin,
      ]
      const nonAdminApi = await VivintApi.login({ refreshToken: 'RT_3' })
      await assert.rejects(nonAdminApi.setCameraPrivacyMode(50, true), /admin permission/)
      await assert.rejects(nonAdminApi.setCameraDeterMode(50, true), /admin permission/)
      await nonAdminApi.setCameraChimeExtender(50, true)
      assert.strictEqual(beamCalls.length, 6)
    })

    it('supports triggerAlarm, system-update check/install, getHistory, and camera thumbnail APIs', async function () {
      VivintApi = VivintApiModule({ authMethod: 'oauth' }, log, { storagePath: tmp })
      script = [
        tokenOk('AT_1', 'RT_2'),
        { status: 200, body: { u: { mbc: 'ch', system: [{ panid: 13, sn: 'Home', ad: true }] } } },
        systemInfo,
        panelLogin,
      ]
      const api = await VivintApi.login({ refreshToken: 'RT_1' })

      // Trigger alarm
      script = [{ status: 200, body: {} }]
      await api.triggerAlarm()
      assert.strictEqual(calls[calls.length - 1].method, 'POST')
      assert.strictEqual(calls[calls.length - 1].url, 'https://www.vivintsky.com/api/13/1/alarm')

      // System update check + start
      script = [
        { status: 200, body: { av: true, asv: '3.26.0', csv: '3.25.0', rsn: 'Security' } },
        { status: 200, body: {} },
      ]
      const upd = await api.getSystemUpdate()
      assert.strictEqual(upd.Available, true)
      assert.strictEqual(upd.AvailableSoftwareVersion, '3.26.0')
      assert.strictEqual(upd.CurrentSoftwareVersion, '3.25.0')
      await api.updatePanelSoftware()
      assert.strictEqual(calls[calls.length - 1].method, 'POST')
      assert.strictEqual(calls[calls.length - 1].url, 'https://www.vivintsky.com/api/systems/13/system-update')

      // History
      script = [
        { status: 200, body: { his: [{ icon: 'armed_away', me: 'Armed from Keyfob', ts: '2026-12-08T10:00:00', pnlctx: { dn: 'Front Keyfob' } }] } },
        { status: 200, body: { his: null } },
      ]
      const hist = await api.getHistory(5)
      assert.strictEqual(calls[calls.length - 1].url, 'https://www.vivintsky.com/api/13/1/history?lim=5')
      assert.strictEqual(hist.length, 1)
      assert.strictEqual(hist[0].Icon, 'armed_away')
      assert.strictEqual(hist[0].PanelContext.DeviceName, 'Front Keyfob')
      assert.deepStrictEqual(await api.getHistory(), [])

      // Camera thumbnail request + redirect location
      script = [
        { status: 200, body: {} },
        { status: 302, headers: { location: 'https://thumbs.vivintsky.com/img.jpg' }, body: '' },
        { status: 404, headers: {}, body: '' },
      ]
      await api.requestCameraThumbnail(50)
      assert.strictEqual(calls[calls.length - 1].url, 'https://www.vivintsky.com/api/13/1/50/request-camera-thumbnail')
      const thumbUrl = await api.getCameraThumbnailUrl(50, 1767323045000)
      assert.strictEqual(thumbUrl, 'https://thumbs.vivintsky.com/img.jpg')
      assert.strictEqual(calls[calls.length - 1].url, 'https://www.vivintsky.com/api/13/1/50/camera-thumbnail?time=1767323045000')
      assert.strictEqual(await api.getCameraThumbnailUrl(50, 1767323045000), null)

      // Thumbnail download: no Vivint credentials go to the storage host, and only JPEGs are accepted
      const link = { status: 302, headers: { location: 'https://storage.example/img.jpg?sig=secret' }, body: '' }
      const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x80])
      script = [link, { status: 200, buffer: jpeg }]
      assert.ok((await api.getCameraThumbnail(50, 1767323045000)).equals(jpeg))
      assert.strictEqual(calls[calls.length - 1].url, 'https://storage.example/img.jpg?sig=secret')
      assert.strictEqual(calls[calls.length - 1].headers, undefined)
      script = [link, { status: 200, body: '<html>' }]
      await assert.rejects(api.getCameraThumbnail(50, 1767323045000), /not a JPEG/)
      script = [link, { status: 403, body: '' }]
      await assert.rejects(api.getCameraThumbnail(50, 1767323045000), (err) => !/secret/.test(err.message))
      script = [{ status: 404, body: '' }]
      assert.strictEqual(await api.getCameraThumbnail(50, 1767323045000), null)

      // Non-admin blocked from system-update calls
      api.isAdmin = false
      await assert.rejects(api.getSystemUpdate(), /admin permission/)
      await assert.rejects(api.updatePanelSoftware(), /admin permission/)
    })
  })

  describe('O(1) VivintDict reverse lookup (mapObject & getKeyByValueDeep)', function () {
    const VivintDict = require('../lib/vivint_dictionary.json')

    it('matches VivintDict.Fields precedence, nested prefixes, unknown keys, and maps 4,000 keys in well under 200ms', function () {
      assert.strictEqual(VivintApiModule.getKeyByValueDeep(VivintDict.EquipmentCode, 1251), 'DW11_THIN_DOOR_WINDOW')
      assert.strictEqual(VivintApiModule.getKeyByValueDeep(VivintDict, 'nonexistent_sentinel_key'), undefined)

      const mapped = VivintApiModule.mapObject({
        _id: 9005602,
        t: 'camera_device',
        n: 'Doorbell (Test)',
        ciu: ['rtsp://10.0.0.5:8554/None'],
        cetu: ['rtsp://v.vivintsky.com:443/x/8554/None'],
        act: 'vivint_dbc450_camera_device',
        unknown_custom_field: 42,
      }, VivintDict)
      assert.strictEqual(mapped.Id, 9005602)
      assert.strictEqual(mapped.Type, 'camera_device')
      assert.strictEqual(mapped.Name, 'Doorbell (Test)')
      assert.deepStrictEqual(mapped.CameraInternalURL, ['rtsp://10.0.0.5:8554/None'])
      assert.deepStrictEqual(mapped.CameraExternalTLSURL, ['rtsp://v.vivintsky.com:443/x/8554/None'])
      assert.strictEqual(mapped.ActualType, 'vivint_dbc450_camera_device')
      assert.strictEqual(mapped.unknown_custom_field, 42)

      // Benchmark a realistic 4,000-key panel payload (previously took ~5,300ms -> now <5ms)
      const largePayload = {
        system: {
          par: [{
            d: Array.from({ length: 40 }, (_, i) => ({
              _id: i, t: 'camera_device', n: `Cam ${i}`, s: 1, online: true,
              ciu: ['rtsp://x'], cetu: ['rtsp://y'], unknown_a: i, unknown_b: 'v',
              nested: Array.from({ length: 12 }, (_, j) => ({
                power_test_start_ts: j, power_test_done_ts: j, voltage: 25.4,
                error_reason: 0, unknown_c: j, unknown_d: 'y', ts: '2026',
              })),
            })),
          }],
        },
      }
      // Warm index once, then assert repeated 60s refresh speed
      VivintApiModule.mapObject(largePayload, VivintDict)
      const t0 = Date.now()
      const res = VivintApiModule.mapObject(largePayload, VivintDict)
      const elapsedMs = Date.now() - t0
      assert.strictEqual(res.System.Partitions[0].Devices.length, 40)
      assert.ok(elapsedMs < 200, `expected O(1) mapObject < 200ms, took ${elapsedMs}ms`)
    })
  })
})
