// Vivint OAuth PKCE authentication and single-use refresh token persistence.
//
// Protocol flow (id.vivint.com, client_id=ios, PKCE S256, SMS/email + authenticator-app 2FA,
// single-use rotating refresh tokens) ported from natekspencer/vivintpy (MIT).
//
// Never logs passwords, MFA codes, cookies, access tokens, id tokens, or refresh tokens.

const crypto = require('crypto')
const fs = require('fs')
const path = require('path')
const http = require('./http.js')
const { VivintApiError, BLOCKED_MESSAGE, describeError } = http

const AUTH_ENDPOINT = 'https://id.vivint.com'
const AUTH_ORIGIN = new URL(AUTH_ENDPOINT).origin
const CLIENT_ID = 'ios'
const REDIRECT_URI = 'vivint://app/oauth_redirect'
const OAUTH_SCOPE = 'openid email devices email_verified'
const TOKEN_FILE_NAME = 'vivint-oauth-token.json'
const MAX_AUTH_REDIRECTS = 5
const DEFAULT_EXPIRY_LEEWAY_MS = 30 * 1000

const JSON_ACCEPT = { accept: 'application/json' }

class VivintOAuthTokenError extends VivintApiError {
  constructor(message, opts = {}) {
    super(message, opts)
    this.name = 'VivintOAuthTokenError'
    // The refresh token itself is dead (expired, revoked or already used): using it again can never succeed
    this.invalidGrant = opts.invalidGrant === true
  }
}

/** Generate a PKCE S256 verifier and challenge (matching vivintpy). */
function generateCodeChallenge() {
  const codeVerifier = crypto.randomBytes(40).toString('base64url').replace(/[^a-zA-Z0-9]+/g, '')
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url')
  return { codeVerifier, codeChallenge }
}

/** Generate an opaque OAuth state parameter. */
function generateState() {
  return crypto.randomBytes(40).toString('base64url')
}

/** Decode a JWT's `exp` claim in milliseconds without verifying its signature, or null if absent/invalid. */
function decodeJwtExp(token) {
  if (typeof token !== 'string') return null
  const parts = token.split('.')
  if (parts.length !== 3) return null
  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    return typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp * 1000 : null
  } catch (_) {
    return null
  }
}

/** Determine when an OAuth token bundle expires (ms since epoch), or null if unknown. */
function getTokenExpiryMs(tokens) {
  if (!tokens || typeof tokens !== 'object') return null
  const exps = [decodeJwtExp(tokens.id_token), decodeJwtExp(tokens.access_token)].filter((v) => v !== null)
  if (exps.length > 0) return Math.min(...exps)
  if (typeof tokens._expiresAtMs === 'number' && Number.isFinite(tokens._expiresAtMs)) {
    return tokens._expiresAtMs
  }
  return null
}

/** Return true if the OAuth token bundle carries a valid, unexpired access token. */
function isTokenValid(tokens, nowMs = Date.now(), leewayMs = DEFAULT_EXPIRY_LEEWAY_MS) {
  if (!tokens || typeof tokens.access_token !== 'string' || tokens.access_token.length === 0) return false
  const expMs = getTokenExpiryMs(tokens)
  if (expMs === null) return false
  return nowMs < expMs - leewayMs
}

/** Minimal in-memory cookie jar scoped to the id.vivint.com login handshake. */
class CookieJar {
  constructor() {
    this.cookies = new Map()
  }

  capture(response) {
    const setCookies = response && response.headers && response.headers['set-cookie']
    if (!Array.isArray(setCookies)) return
    for (const raw of setCookies) {
      if (typeof raw !== 'string') continue
      const segments = raw.split(';')
      const pair = segments[0]
      const eq = pair.indexOf('=')
      if (eq <= 0) continue
      const name = pair.slice(0, eq).trim()
      const value = pair.slice(eq + 1).trim()
      const maxAgeAttr = segments.slice(1).find((s) => /^max-age\s*=/i.test(s.trim()))
      const maxAge = maxAgeAttr ? Number(maxAgeAttr.split('=')[1].trim()) : null
      if (!name) continue
      if (maxAge !== null && Number.isFinite(maxAge) && maxAge <= 0) {
        this.cookies.delete(name)
      } else {
        this.cookies.set(name, value)
      }
    }
  }

  header() {
    if (this.cookies.size === 0) return undefined
    return Array.from(this.cookies.entries()).map(([k, v]) => `${k}=${v}`).join('; ')
  }
}

function parseJsonSafe(response) {
  const ct = (response.headers && response.headers['content-type']) || ''
  if (!response.body || typeof response.body !== 'string') return null
  if (!ct.toLowerCase().includes('application/json') && !response.body.trim().startsWith('{')) return null
  try {
    const parsed = response.json()
    return parsed && typeof parsed === 'object' ? parsed : null
  } catch (_) {
    return null
  }
}

/** Extract safe OAuth/IdP error text without ever exposing tokens or raw HTML. */
function extractAuthErrorReason(response) {
  const data = parseJsonSafe(response)
  if (data) {
    const msg = data.message || data.msg
    if (typeof msg === 'string' && msg.trim()) return msg.trim().slice(0, 200)
    if (typeof data.error === 'string' && data.error.trim()) {
      const err = data.error.trim()
      const desc = typeof data.error_description === 'string' && data.error_description.trim()
        ? `: ${data.error_description.trim()}`
        : ''
      return `${err}${desc}`.slice(0, 200)
    }
  }
  return `HTTP ${response.status} with no reason`
}

function isCloudflareBlock(response) {
  if (!response || response.status !== 403) return false
  const data = parseJsonSafe(response)
  if (!data) return true
  const hasKnownOAuthField = Boolean(data.error || data.error_description || data.msg || data.message)
  return !hasKnownOAuthField
}

function normalizeTokenResponse(data, previousRefreshToken) {
  if (!data || typeof data.access_token !== 'string' || !data.access_token) {
    throw new VivintApiError('Vivint OAuth token response did not include an access_token')
  }
  const expiresIn = Number(data.expires_in)
  const _expiresAtMs = Number.isFinite(expiresIn) && expiresIn > 0 ? Date.now() + expiresIn * 1000 : undefined
  return {
    ...data,
    refresh_token: (typeof data.refresh_token === 'string' && data.refresh_token) || previousRefreshToken || '',
    ...(_expiresAtMs ? { _expiresAtMs } : {}),
  }
}

/**
 * Exchange a Vivint OAuth refresh token for a fresh access/id/refresh token set.
 * Refresh tokens are single-use; callers must serialize calls and persist the rotated token.
 */
async function refreshOAuthToken(refreshToken) {
  const url = `${AUTH_ENDPOINT}/oauth2/token?client_id=${encodeURIComponent(CLIENT_ID)}`
  const body = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
  }).toString()

  const response = await http.httpRequest({
    method: 'POST',
    url,
    headers: {
      ...JSON_ACCEPT,
      'content-type': 'application/x-www-form-urlencoded',
    },
    body,
    throwOnError: false,
  })

  if (response.status === 200) {
    const data = parseJsonSafe(response)
    return normalizeTokenResponse(data, refreshToken)
  }

  if (response.status === 400 || response.status === 401) {
    const reason = extractAuthErrorReason(response)
    const data = parseJsonSafe(response)
    const invalidGrant = Boolean(data && data.error === 'invalid_grant')
    throw new VivintOAuthTokenError(reason, { status: response.status, method: 'POST', path: '/oauth2/token', invalidGrant })
  }

  if (response.status === 403) {
    const data = parseJsonSafe(response)
    if (data && data.error === 'invalid_grant') {
      const reason = extractAuthErrorReason(response)
      throw new VivintOAuthTokenError(reason, { status: 403, method: 'POST', path: '/oauth2/token', invalidGrant: true })
    }
    throw new VivintApiError(`POST /oauth2/token failed: HTTP 403`, { status: 403, method: 'POST', path: '/oauth2/token' })
  }

  throw new VivintApiError(`POST /oauth2/token failed: HTTP ${response.status}`, {
    status: response.status,
    method: 'POST',
    path: '/oauth2/token',
  })
}

/**
 * Interactive OAuth PKCE login flow (supports no-2FA, SMS/email 2FA, and authenticator-app TOTP 2FA).
 * Used by the Homebridge Config UI server and the `npm run mfa` CLI helper.
 */
class VivintOAuthLogin {
  constructor() {
    this.reset()
  }

  reset() {
    this.using2fa = false
    this.mfaType = null // 'code' (SMS/email -> /idp/api/validate) or 'mfa' (authenticator app -> /idp/api/submit)
    this.promptFor2fa = ''
    this.refreshToken = ''
    this.tokens = null
    this._cookieJar = new CookieJar()
    this._codeVerifier = null
    this._email = null
    this._password = null
  }

  async login(email, password) {
    this.reset()
    const { codeVerifier, codeChallenge } = generateCodeChallenge()
    this._codeVerifier = codeVerifier
    const state = generateState()

    const authUrl = new URL(`${AUTH_ENDPOINT}/oauth2/auth`)
    authUrl.searchParams.set('response_type', 'code')
    authUrl.searchParams.set('client_id', CLIENT_ID)
    authUrl.searchParams.set('scope', OAUTH_SCOPE)
    authUrl.searchParams.set('redirect_uri', REDIRECT_URI)
    authUrl.searchParams.set('state', state)
    authUrl.searchParams.set('code_challenge', codeChallenge)
    authUrl.searchParams.set('code_challenge_method', 'S256')

    // Step 1: Signal PKCE to OAuth endpoint to capture IdP session cookies
    let authResp
    try {
      authResp = await http.httpRequest({
        method: 'GET',
        url: authUrl.toString(),
        headers: JSON_ACCEPT,
        allowRedirects: false,
        throwOnError: false,
      })
    } catch (error) {
      throw new Error(`Vivint OAuth login failed: ${describeError(error)}`, { cause: error })
    }
    this._cookieJar.capture(authResp)

    if (authResp.status >= 400) {
      if (isCloudflareBlock(authResp)) throw new Error(BLOCKED_MESSAGE)
      throw new Error(`Vivint OAuth login failed (HTTP ${authResp.status}): ${extractAuthErrorReason(authResp)}`)
    }

    const immediateCode = this._extractCodeFromLocation(authResp.headers && authResp.headers.location)
    if (immediateCode) {
      await this._exchangeAuthCode(immediateCode)
      return this.refreshToken
    }

    // Step 2: Submit username and password to IdP
    const submitHeaders = { ...JSON_ACCEPT }
    const cookie = this._cookieJar.header()
    if (cookie) submitHeaders.cookie = cookie

    let submitResp
    try {
      submitResp = await http.httpRequest({
        method: 'POST',
        url: `${AUTH_ENDPOINT}/idp/api/submit?client_id=${encodeURIComponent(CLIENT_ID)}`,
        headers: submitHeaders,
        body: { username: email, password },
        throwOnError: false,
      })
    } catch (error) {
      throw new Error(`Vivint OAuth login failed: ${describeError(error)}`, { cause: error })
    }
    this._cookieJar.capture(submitResp)

    if (submitResp.status >= 400) {
      if (isCloudflareBlock(submitResp)) throw new Error(BLOCKED_MESSAGE)
      const reason = extractAuthErrorReason(submitResp)
      if (submitResp.status === 400 || submitResp.status === 401) {
        throw new Error(`Vivint login failed (HTTP ${submitResp.status}): ${reason}. Check your email and password.`)
      }
      throw new Error(`Vivint login failed (HTTP ${submitResp.status}): ${reason}`)
    }

    const data = parseJsonSafe(submitResp)
    if (!data) {
      throw new Error(`Vivint login returned an unexpected non-JSON response (HTTP ${submitResp.status})`)
    }

    // Check for 2FA challenges
    if ('validate' in data) {
      this.using2fa = true
      this.mfaType = 'code'
      this.promptFor2fa = 'Please enter the verification code sent to your text/email'
      this._email = email
      this._password = password
      return ''
    }
    if ('mfa' in data) {
      this.using2fa = true
      this.mfaType = 'mfa'
      this.promptFor2fa = 'Please enter the 6-digit code from your authenticator app'
      this._email = email
      this._password = password
      return ''
    }

    // No 2FA required: either a redirect URL to complete authorization, or direct token response
    if (typeof data.url === 'string' && data.url) {
      const authCode = await this._followToAuthCode(data.url)
      await this._exchangeAuthCode(authCode)
      return this.refreshToken
    }
    if (typeof data.refresh_token === 'string' && data.refresh_token) {
      this.tokens = normalizeTokenResponse(data, null)
      this.refreshToken = this.tokens.refresh_token
      return this.refreshToken
    }

    const keys = Object.keys(data).sort().join(', ')
    throw new Error(`Unexpected response from Vivint login (keys: ${keys || 'none'})`)
  }

  async validateCode(code) {
    if (!this.using2fa || !this.mfaType || !this._email || !this._password) {
      throw new Error('No pending 2FA login session. Please sign in again.')
    }
    const trimmed = String(code || '').trim()
    const pathSegment = this.mfaType === 'code' ? 'validate' : 'submit'
    const headers = { ...JSON_ACCEPT }
    const cookie = this._cookieJar.header()
    if (cookie) headers.cookie = cookie

    let resp
    try {
      resp = await http.httpRequest({
        method: 'POST',
        url: `${AUTH_ENDPOINT}/idp/api/${pathSegment}?client_id=${encodeURIComponent(CLIENT_ID)}`,
        headers,
        body: {
          [this.mfaType]: trimmed,
          username: this._email,
          password: this._password,
        },
        throwOnError: false,
      })
    } catch (error) {
      throw new Error(`2FA code verification failed: ${describeError(error)}`, { cause: error })
    }
    this._cookieJar.capture(resp)

    if (resp.status >= 400) {
      if (isCloudflareBlock(resp)) throw new Error(BLOCKED_MESSAGE)
      const reason = extractAuthErrorReason(resp)
      throw new Error(`2FA code was not accepted: ${reason}`)
    }

    const data = parseJsonSafe(resp)
    if (!data) {
      throw new Error(`Vivint 2FA verification returned an unexpected response (HTTP ${resp.status})`)
    }

    if (typeof data.url === 'string' && data.url) {
      const authCode = await this._followToAuthCode(data.url)
      await this._exchangeAuthCode(authCode)
    } else if (typeof data.refresh_token === 'string' && data.refresh_token) {
      this.tokens = normalizeTokenResponse(data, null)
      this.refreshToken = this.tokens.refresh_token
    } else {
      const keys = Object.keys(data).sort().join(', ')
      throw new Error(`Unexpected 2FA response from Vivint (keys: ${keys || 'none'})`)
    }

    // Clear password as soon as MFA succeeds
    this._password = null
    this.using2fa = false
    return { status: 200, refreshToken: this.refreshToken }
  }

  _extractCodeFromLocation(location) {
    if (typeof location !== 'string' || !location) return null
    try {
      const parsed = new URL(location, AUTH_ENDPOINT)
      const err = parsed.searchParams.get('error')
      if (err) {
        const desc = parsed.searchParams.get('error_description')
        throw new Error(`Vivint OAuth authorization error: ${desc ? `${err}: ${desc}` : err}`)
      }
      const code = parsed.searchParams.get('code')
      if (code && (location.startsWith(REDIRECT_URI) || parsed.protocol === 'vivint:')) {
        return code
      }
      return null
    } catch (err) {
      if (err.message && err.message.startsWith('Vivint OAuth authorization error:')) throw err
      return null
    }
  }

  async _followToAuthCode(nextUrl) {
    let currentUrl = new URL(nextUrl, AUTH_ENDPOINT)
    for (let hop = 0; hop < MAX_AUTH_REDIRECTS; hop++) {
      if (currentUrl.origin !== AUTH_ORIGIN) {
        throw new Error('Vivint OAuth redirect left id.vivint.com unexpectedly')
      }
      const headers = { ...JSON_ACCEPT }
      const cookie = this._cookieJar.header()
      if (cookie) headers.cookie = cookie

      const resp = await http.httpRequest({
        method: 'GET',
        url: currentUrl.toString(),
        headers,
        allowRedirects: false,
        throwOnError: false,
      })
      this._cookieJar.capture(resp)

      if (resp.status >= 400) {
        if (isCloudflareBlock(resp)) throw new Error(BLOCKED_MESSAGE)
        throw new Error(`Vivint OAuth redirect failed (HTTP ${resp.status}): ${extractAuthErrorReason(resp)}`)
      }

      const location = resp.headers && resp.headers.location
      if (!location) break

      const code = this._extractCodeFromLocation(location)
      if (code) return code

      // Also accept a code query param on a redirect even if redirect_uri scheme differed
      try {
        const nextParsed = new URL(location, currentUrl)
        const fallbackCode = nextParsed.searchParams.get('code')
        if (fallbackCode && nextParsed.protocol !== 'https:') return fallbackCode
        currentUrl = nextParsed
      } catch (_) {
        break
      }
    }
    throw new Error('Vivint did not return an OAuth authorization code')
  }

  async _exchangeAuthCode(authCode) {
    const headers = {
      ...JSON_ACCEPT,
      'content-type': 'application/x-www-form-urlencoded',
    }
    const cookie = this._cookieJar.header()
    if (cookie) headers.cookie = cookie

    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code: authCode,
      code_verifier: this._codeVerifier,
    }).toString()

    let resp
    try {
      resp = await http.httpRequest({
        method: 'POST',
        url: `${AUTH_ENDPOINT}/oauth2/token`,
        headers,
        body,
        throwOnError: false,
      })
    } catch (error) {
      throw new Error(`Vivint OAuth token exchange failed: ${describeError(error)}`, { cause: error })
    }

    if (resp.status !== 200) {
      if (isCloudflareBlock(resp)) throw new Error(BLOCKED_MESSAGE)
      throw new Error(`Vivint OAuth token exchange failed (HTTP ${resp.status}): ${extractAuthErrorReason(resp)}`)
    }

    const data = parseJsonSafe(resp)
    this.tokens = normalizeTokenResponse(data, null)
    if (!this.tokens.refresh_token) {
      throw new Error('Vivint OAuth token response did not include a refresh_token')
    }
    this.refreshToken = this.tokens.refresh_token
    this._password = null
  }
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token || '')).digest('hex')
}

/**
 * Persists rotated single-use OAuth refresh tokens under Homebridge's storage path.
 * Tracks a SHA-256 hash of `config.refreshToken` so generating a new token in config.json
 * automatically supersedes any older persisted token.
 */
class OAuthTokenStore {
  constructor(storagePath, configRefreshToken, log) {
    this.filePath = storagePath ? path.join(storagePath, TOKEN_FILE_NAME) : null
    this.seedHash = hashToken(configRefreshToken)
    this.configRefreshToken = configRefreshToken
    this.log = log
    this.pendingSaveToken = null
  }

  load() {
    if (!this.filePath) return this.configRefreshToken
    try {
      const raw = fs.readFileSync(this.filePath, 'utf8')
      const parsed = JSON.parse(raw)
      if (parsed && parsed.seedHash === this.seedHash && typeof parsed.refreshToken === 'string' && parsed.refreshToken.length > 0) {
        if (this.log && this.log.debug) this.log.debug('Loaded persisted Vivint OAuth refresh token')
        return parsed.refreshToken
      }
      if (parsed && parsed.seedHash && parsed.seedHash !== this.seedHash) {
        if (this.log && this.log.info) this.log.info('Configured Vivint refresh token changed; using the new token from config')
      }
    } catch (err) {
      if (err.code !== 'ENOENT' && this.log && this.log.warn) {
        this.log.warn(`Could not read persisted OAuth token file (${describeError(err)}); falling back to configured refreshToken`)
      }
    }
    return this.configRefreshToken
  }

  save(refreshToken) {
    if (!this.filePath || !refreshToken) return true
    const payload = JSON.stringify({
      seedHash: this.seedHash,
      refreshToken,
      updatedAt: new Date().toISOString(),
    }, null, 2) + '\n'
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true })
      fs.writeFileSync(tmpPath, payload, { mode: 0o600 })
      fs.chmodSync(tmpPath, 0o600)
      fs.renameSync(tmpPath, this.filePath)
      this.pendingSaveToken = null
      return true
    } catch (err) {
      try { fs.unlinkSync(tmpPath) } catch (_) {}
      this.pendingSaveToken = refreshToken
      if (this.log && this.log.error) {
        this.log.error('Failed to persist rotated Vivint OAuth refresh token; the next restart may require signing in again:', describeError(err))
      }
      return false
    }
  }

  flushPending() {
    if (this.pendingSaveToken) {
      return this.save(this.pendingSaveToken)
    }
    return true
  }
}

module.exports = {
  AUTH_ENDPOINT,
  CLIENT_ID,
  REDIRECT_URI,
  OAUTH_SCOPE,
  TOKEN_FILE_NAME,
  VivintOAuthTokenError,
  VivintOAuthLogin,
  OAuthTokenStore,
  CookieJar,
  generateCodeChallenge,
  generateState,
  decodeJwtExp,
  getTokenExpiryMs,
  isTokenValid,
  refreshOAuthToken,
}
