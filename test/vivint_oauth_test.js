const assert = require('assert')
const crypto = require('crypto')
const fs = require('fs')
const os = require('os')
const path = require('path')
const http = require('../lib/http.js')
const {
  VivintOAuthLogin,
  OAuthTokenStore,
  CookieJar,
  VivintOAuthTokenError,
  generateCodeChallenge,
  generateState,
  decodeJwtExp,
  isTokenValid,
  refreshOAuthToken,
} = require('../lib/vivint_oauth.js')

function makeJwt(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${header}.${body}.sig`
}

describe('vivint_oauth', function () {
  describe('PKCE & JWT helpers', function () {
    it('generates valid S256 PKCE verifier/challenge pairs and state', function () {
      const { codeVerifier, codeChallenge } = generateCodeChallenge()
      assert.match(codeVerifier, /^[a-zA-Z0-9]+$/)
      assert.ok(codeVerifier.length >= 40)
      assert.ok(!codeChallenge.includes('='))
      const expected = crypto.createHash('sha256').update(codeVerifier).digest('base64url')
      assert.strictEqual(codeChallenge, expected)
      assert.ok(generateState().length >= 40)
    })

    it('validates JWT expiration with leeway and expires_in fallback', function () {
      const now = 1_700_000_000_000
      const nowSec = Math.floor(now / 1000)

      const validId = makeJwt({ exp: nowSec + 120 })
      const nearExpiryId = makeJwt({ exp: nowSec + 10 })
      const expiredId = makeJwt({ exp: nowSec - 60 })

      assert.strictEqual(decodeJwtExp(validId), (nowSec + 120) * 1000)
      assert.strictEqual(decodeJwtExp('not-a-jwt'), null)

      assert.strictEqual(isTokenValid({ access_token: 'a', id_token: validId }, now), true)
      assert.strictEqual(isTokenValid({ access_token: 'a', id_token: nearExpiryId }, now), false, 'within 30s leeway')
      assert.strictEqual(isTokenValid({ access_token: 'a', id_token: expiredId }, now), false)
      assert.strictEqual(isTokenValid({ access_token: 'a', _expiresAtMs: now + 120_000 }, now), true)
      assert.strictEqual(isTokenValid({ access_token: 'a' }, now), false, 'no expiry info')
      assert.strictEqual(isTokenValid({ id_token: validId }, now), false, 'no access_token')
      // Earlier access_token exp wins over later id_token exp
      assert.strictEqual(isTokenValid({
        access_token: makeJwt({ exp: nowSec + 5 }),
        id_token: validId,
      }, now), false)
    })
  })

  describe('CookieJar', function () {
    it('captures, overwrites, and expires cookies', function () {
      const jar = new CookieJar()
      assert.strictEqual(jar.header(), undefined)
      jar.capture({ headers: { 'set-cookie': ['a=1; Path=/; HttpOnly', 'b=2; Path=/'] } })
      assert.strictEqual(jar.header(), 'a=1; b=2')
      jar.capture({ headers: { 'set-cookie': ['a=updated; Path=/', 'b=; Max-Age=0'] } })
      assert.strictEqual(jar.header(), 'a=updated')
    })
  })

  describe('OAuthTokenStore', function () {
    let tmp
    beforeEach(() => { tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-store-')) })
    afterEach(() => { fs.rmSync(tmp, { recursive: true, force: true }) })

    it('seeds from config, persists rotated tokens with 0600 perms, and reloads on restart', function () {
      const logs = []
      const log = { debug: (m) => logs.push(m), info: (m) => logs.push(m), warn: (m) => logs.push(m), error: (m) => logs.push(m) }
      const store1 = new OAuthTokenStore(tmp, 'rt_seed_1', log)
      assert.strictEqual(store1.load(), 'rt_seed_1')
      assert.strictEqual(store1.save('rt_rotated_2'), true)

      const filePath = path.join(tmp, 'vivint-oauth-token.json')
      assert.ok(fs.existsSync(filePath))
      assert.strictEqual(fs.statSync(filePath).mode & 0o777, 0o600)
      assert.deepStrictEqual(fs.readdirSync(tmp), ['vivint-oauth-token.json'], 'no temp files left behind')

      // Restart with same config seed loads rotated token
      const store2 = new OAuthTokenStore(tmp, 'rt_seed_1', log)
      assert.strictEqual(store2.load(), 'rt_rotated_2')

      // Re-login updates config seed -> supersedes old persisted token
      const store3 = new OAuthTokenStore(tmp, 'rt_new_seed_99', log)
      assert.strictEqual(store3.load(), 'rt_new_seed_99')
      assert.ok(logs.every((m) => !m.includes('rt_seed_1') && !m.includes('rt_rotated_2') && !m.includes('rt_new_seed_99')))
    })

    it('falls back to config token when persisted file is corrupt', function () {
      const warnings = []
      const log = { debug() {}, info() {}, warn: (m) => warnings.push(m), error() {} }
      fs.writeFileSync(path.join(tmp, 'vivint-oauth-token.json'), '{not-json')
      const store = new OAuthTokenStore(tmp, 'rt_seed', log)
      assert.strictEqual(store.load(), 'rt_seed')
      assert.strictEqual(warnings.length, 1)
    })

    it('works in memory when storagePath is null', function () {
      const store = new OAuthTokenStore(null, 'rt_seed', {})
      assert.strictEqual(store.load(), 'rt_seed')
      assert.strictEqual(store.save('rt_next'), true)
    })
  })

  describe('VivintOAuthLogin & refreshOAuthToken', function () {
    let realHttpRequest
    let script = []
    let calls = []

    const fakeResp = ({ status = 200, headers = {}, body = '' } = {}) => {
      const text = typeof body === 'string' ? body : JSON.stringify(body)
      const hdrs = { ...headers }
      if (typeof body !== 'string' && !hdrs['content-type']) hdrs['content-type'] = 'application/json'
      return {
        status,
        headers: hdrs,
        body: text,
        json() { return text.length ? JSON.parse(text) : undefined },
      }
    }

    beforeEach(() => {
      realHttpRequest = http.httpRequest
      script = []
      calls = []
      http.httpRequest = async (opts) => {
        calls.push(opts)
        const next = script.shift()
        if (!next) throw new Error(`unexpected request ${opts.method || 'GET'} ${opts.url}`)
        if (next instanceof Error) throw next
        return fakeResp(next)
      }
    })

    afterEach(() => { http.httpRequest = realHttpRequest })

    it('completes PKCE login without 2FA via redirect url and validates S256 challenge', async function () {
      const idToken = makeJwt({ exp: Math.floor(Date.now() / 1000) + 3600 })
      script = [
        { status: 302, headers: { location: 'https://id.vivint.com/idp/login', 'set-cookie': ['idp_sid=cookie1; Path=/'] } },
        { status: 200, body: { url: '/oauth2/continue?step=1' }, headers: { 'set-cookie': ['idp_auth=ok; Path=/'] } },
        { status: 302, headers: { location: 'vivint://app/oauth_redirect?code=AUTH_CODE_1' } },
        { status: 200, body: { access_token: 'AT_1', id_token: idToken, refresh_token: 'RT_1', expires_in: 3600 } },
      ]

      const login = new VivintOAuthLogin()
      const rt = await login.login('user@example.com', 'secret-pw')
      assert.strictEqual(rt, 'RT_1')
      assert.strictEqual(login.using2fa, false)

      // Step 1 sent PKCE params with allowRedirects: false
      const authUrl = new URL(calls[0].url)
      assert.strictEqual(authUrl.pathname, '/oauth2/auth')
      assert.strictEqual(authUrl.searchParams.get('client_id'), 'ios')
      assert.strictEqual(authUrl.searchParams.get('code_challenge_method'), 'S256')
      assert.strictEqual(calls[0].allowRedirects, false)

      // Step 2 sent cookies from Step 1
      assert.strictEqual(calls[1].url, 'https://id.vivint.com/idp/api/submit?client_id=ios')
      assert.strictEqual(calls[1].headers.cookie, 'idp_sid=cookie1')
      assert.deepStrictEqual(calls[1].body, { username: 'user@example.com', password: 'secret-pw' })

      // Step 3 sent combined cookies
      assert.strictEqual(calls[2].url, 'https://id.vivint.com/oauth2/continue?step=1')
      assert.strictEqual(calls[2].headers.cookie, 'idp_sid=cookie1; idp_auth=ok')

      // Step 4 exchanged code with matching PKCE verifier
      assert.strictEqual(calls[3].url, 'https://id.vivint.com/oauth2/token')
      assert.strictEqual(calls[3].headers['content-type'], 'application/x-www-form-urlencoded')
      const params = new URLSearchParams(calls[3].body)
      assert.strictEqual(params.get('grant_type'), 'authorization_code')
      assert.strictEqual(params.get('code'), 'AUTH_CODE_1')
      const expectedChallenge = crypto.createHash('sha256').update(params.get('code_verifier')).digest('base64url')
      assert.strictEqual(expectedChallenge, authUrl.searchParams.get('code_challenge'))
    })

    it('handles SMS/email 2FA (validate) and retries after a wrong code', async function () {
      const idToken = makeJwt({ exp: Math.floor(Date.now() / 1000) + 3600 })
      script = [
        { status: 302, headers: { location: 'https://id.vivint.com/idp/login', 'set-cookie': ['sid=s1'] } },
        { status: 200, body: { validate: true } },
        { status: 401, body: { message: 'Invalid verification code' } },
        { status: 200, body: { url: '/oauth2/done' } },
        { status: 302, headers: { location: 'vivint://app/oauth_redirect?code=SMS_CODE' } },
        { status: 200, body: { access_token: 'AT_SMS', id_token: idToken, refresh_token: 'RT_SMS' } },
      ]

      const login = new VivintOAuthLogin()
      const first = await login.login('user@example.com', 'my-secret')
      assert.strictEqual(first, '')
      assert.strictEqual(login.using2fa, true)
      assert.strictEqual(login.mfaType, 'code')
      assert.match(login.promptFor2fa, /text\/email/i)

      await assert.rejects(login.validateCode('000000'), /Invalid verification code/)
      assert.strictEqual(login.using2fa, true, 'session kept for retry')

      const ok = await login.validateCode('123456')
      assert.strictEqual(ok.refreshToken, 'RT_SMS')
      assert.strictEqual(login.using2fa, false)
      assert.strictEqual(login._password, null, 'password cleared after MFA succeeds')

      assert.strictEqual(calls[2].url, 'https://id.vivint.com/idp/api/validate?client_id=ios')
      assert.deepStrictEqual(calls[3].body, { code: '123456', username: 'user@example.com', password: 'my-secret' })
    })

    it('handles authenticator-app TOTP 2FA (mfa) via /idp/api/submit (#163)', async function () {
      const idToken = makeJwt({ exp: Math.floor(Date.now() / 1000) + 3600 })
      script = [
        { status: 302, headers: { location: 'https://id.vivint.com/idp/login', 'set-cookie': ['sid=s2'] } },
        { status: 200, body: { mfa: true } },
        { status: 200, body: { url: '/oauth2/done' } },
        { status: 302, headers: { location: 'vivint://app/oauth_redirect?code=TOTP_CODE' } },
        { status: 200, body: { access_token: 'AT_TOTP', id_token: idToken, refresh_token: 'RT_TOTP' } },
      ]

      const login = new VivintOAuthLogin()
      await login.login('user@example.com', 'my-secret')
      assert.strictEqual(login.using2fa, true)
      assert.strictEqual(login.mfaType, 'mfa')
      assert.match(login.promptFor2fa, /authenticator app/i)

      const ok = await login.validateCode(' 654321 ')
      assert.strictEqual(ok.refreshToken, 'RT_TOTP')
      assert.strictEqual(calls[2].url, 'https://id.vivint.com/idp/api/submit?client_id=ios')
      assert.deepStrictEqual(calls[2].body, { mfa: '654321', username: 'user@example.com', password: 'my-secret' })
    })

    it('reports Cloudflare 403 and empty-body 401 cleanly without leaking secrets', async function () {
      script = [
        { status: 302, headers: { location: 'https://id.vivint.com/idp/login' } },
        { status: 403, body: 'error code: 1020' },
      ]
      const login = new VivintOAuthLogin()
      await assert.rejects(login.login('user@example.com', 'TOP_SECRET_PW'), /Cloudflare blocked this request/)

      script = [
        { status: 302, headers: { location: 'https://id.vivint.com/idp/login' } },
        { status: 401, body: {} },
      ]
      await assert.rejects(login.login('user@example.com', 'TOP_SECRET_PW'), (err) => {
        assert.match(err.message, /HTTP 401 with no reason/)
        assert.ok(!err.message.includes('TOP_SECRET_PW'))
        return true
      })
    })

    it('rejects a redirect that leaves id.vivint.com', async function () {
      script = [
        { status: 302, headers: { location: 'https://id.vivint.com/idp/login' } },
        { status: 200, body: { url: 'https://evil.example/steal' } },
      ]
      const login = new VivintOAuthLogin()
      await assert.rejects(login.login('user@example.com', 'pw'), /left id\.vivint\.com/)
    })

    it('refreshes OAuth tokens and classifies invalid_grant vs transient failures', async function () {
      const idToken = makeJwt({ exp: Math.floor(Date.now() / 1000) + 3600 })
      script = [
        { status: 200, body: { access_token: 'AT_NEW', id_token: idToken, refresh_token: 'RT_NEW', expires_in: 3600 } },
      ]
      const refreshed = await refreshOAuthToken('RT_OLD')
      assert.strictEqual(calls[0].url, 'https://id.vivint.com/oauth2/token?client_id=ios')
      assert.strictEqual(calls[0].headers['content-type'], 'application/x-www-form-urlencoded')
      assert.strictEqual(new URLSearchParams(calls[0].body).get('refresh_token'), 'RT_OLD')
      assert.strictEqual(refreshed.access_token, 'AT_NEW')
      assert.strictEqual(refreshed.refresh_token, 'RT_NEW')

      // Keeps previous refresh_token if response omits a new one
      script = [{ status: 200, body: { access_token: 'AT_2', id_token: idToken } }]
      const kept = await refreshOAuthToken('RT_NEW')
      assert.strictEqual(kept.refresh_token, 'RT_NEW')

      // HTTP 400 invalid_grant -> VivintOAuthTokenError (non-retryable)
      script = [{ status: 400, body: { error: 'invalid_grant', error_description: 'token already used' } }]
      await assert.rejects(refreshOAuthToken('RT_OLD'), (err) => {
        assert.ok(err instanceof VivintOAuthTokenError)
        assert.match(err.message, /invalid_grant: token already used/)
        return true
      })

      // HTTP 403 Cloudflare -> VivintApiError (retryable, NOT VivintOAuthTokenError)
      script = [{ status: 403, body: 'error code: 1020' }]
      await assert.rejects(refreshOAuthToken('RT_NEW'), (err) => {
        assert.ok(err instanceof http.VivintApiError)
        assert.ok(!(err instanceof VivintOAuthTokenError))
        assert.strictEqual(err.status, 403)
        return true
      })
    })
  })
})
