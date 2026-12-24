const isObject = require("isobject")
const PubNub = require('pubnub')
const http = require('./http.js')
const { sessionCookie, describeError, VivintApiError, BLOCKED_MESSAGE } = http
const {
  OAuthTokenStore,
  VivintOAuthTokenError,
  isTokenValid,
  refreshOAuthToken,
} = require('./vivint_oauth.js')
const {
  DEFAULT_GRPC_ENDPOINT,
  GRPC_STATUS,
  VivintGrpcError,
  callGarageService,
  callSecurityService,
  callBeamService,
  callClimateService,
  streamClimateDevices,
} = require('./vivint_grpc.js')

const VivintDict = require("./vivint_dictionary.json")

const PUBNUB_KEY = 'sub-c-6fb03d68-6a78-11e2-ae8f-12313f022c90'
const VIVINT_URL = 'https://www.vivintsky.com/api'
const SENSOR_API_URL = 'https://www.vivintsky.com/sensor-api/v2'

// Cached O(1) reverse lookup maps for VivintDict (avoids scanning 4,500+ keys per property on every 60s
// system refresh and PubNub message, which previously blocked Node's event loop for 10+ seconds on busy panels).
const singleReverseIndexCache = new WeakMap()
const mapObjectReverseIndexCache = new WeakMap()

function indexDictInto(obj, prefix, target) {
  if (!isObject(obj)) return
  const keys = Object.keys(obj)
  // Match original getKeyByValueDeep precedence: direct primitive entries at this level win before recursing.
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i]
    const v = obj[k]
    if (!isObject(v) && !target.has(v)) {
      target.set(v, prefix + k)
    }
  }
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i]
    const v = obj[k]
    if (isObject(v)) {
      indexDictInto(v, prefix + (k !== 'Fields' ? `${k}_` : ''), target)
    }
  }
}

function getSingleReverseIndex(dict) {
  let index = singleReverseIndexCache.get(dict)
  if (!index) {
    index = new Map()
    indexDictInto(dict, '', index)
    singleReverseIndexCache.set(dict, index)
  }
  return index
}

function getMapObjectReverseIndex(dict) {
  let index = mapObjectReverseIndexCache.get(dict)
  if (!index) {
    index = new Map()
    if (isObject(dict.Fields)) indexDictInto(dict.Fields, '', index)
    indexDictInto(dict, '', index)
    mapObjectReverseIndexCache.set(dict, index)
  }
  return index
}

function getKeyByValueDeep(object, value) {
  if (!isObject(object)) return undefined
  return getSingleReverseIndex(object).get(value)
}

function mapObjectWithIndex(object, rev) {
  if (Array.isArray(object)) {
    return object.map((item) => (isObject(item) || Array.isArray(item) ? mapObjectWithIndex(item, rev) : item))
  }
  const mappedObject = {}
  for (const property in object) {
    if (Object.prototype.hasOwnProperty.call(object, property)) {
      const value = object[property]
      const mappedProperty = rev.get(property) || property
      if (!isObject(value) && !Array.isArray(value)) {
        mappedObject[mappedProperty] = value
      } else if (Array.isArray(value)) {
        mappedObject[mappedProperty] = value.map((item) => (isObject(item) || Array.isArray(item) ? mapObjectWithIndex(item, rev) : item))
      } else {
        mappedObject[mappedProperty] = mapObjectWithIndex(value, rev)
      }
    }
  }
  return mappedObject
}

function mapObject(object, dict) {
  return mapObjectWithIndex(object, getMapObjectReverseIndex(dict))
}

function authHeadersFor(auth) {
  if (typeof auth === 'string') return { Cookie: auth }
  return { ...(auth || {}) }
}

function VivintApiModule(config, log, options = {}) {
  const authMethod = config && config.authMethod === 'oauth' ? 'oauth' : 'legacy'
  const grpcCall = options.grpcCall || callGarageService
  const securityGrpcCall = options.securityGrpcCall || callSecurityService
  const beamGrpcCall = options.beamGrpcCall || callBeamService
  const climateGrpcCall = options.climateGrpcCall || callClimateService
  const climateGrpcStream = options.climateGrpcStream || streamClimateDevices
  const grpcEndpoint = options.grpcEndpoint || DEFAULT_GRPC_ENDPOINT
  const grpcCredentials = options.grpcCredentials || null

  class VivintApi {
    constructor(creds, panelId, refreshToken, sessionInfo, systemInfo, panelLogin, oauthState = null) {
      this.creds = creds
      this.authMethod = authMethod
      this.isOAuth = authMethod === 'oauth'
      this.panelId = panelId
      this.parId = systemInfo.System.Partitions[0].PartitionId
      this.refreshToken = refreshToken
      this.accessToken = oauthState ? oauthState.accessToken : null
      this.oauthTokens = oauthState ? oauthState.oauthTokens : null
      this.sessionInfo = sessionInfo
      this.systemInfo = systemInfo
      this.panelLogin = panelLogin
    }

    _authHeaders() {
      if (this.isOAuth) {
        return { Authorization: `Bearer ${this.accessToken}` }
      }
      return { Cookie: this.refreshToken }
    }

    async _ensureAccessToken() {
      if (!this.isOAuth) return null
      if (!isTokenValid(this.oauthTokens)) {
        await this.renew()
      }
      return this.accessToken
    }

    deviceSnapshot() {
      return this.systemInfo.System.Partitions[0]
    }

    deviceSnapshotTs() {
      return this.systemInfo.System.PanelContext.Timestamp
    }

    /**
     * Re-authenticates with the current refresh token. Concurrent callers share a single
     * in-flight attempt so periodic timers can never stack up parallel login loops or
     * reuse a single-use OAuth refresh token.
     */
    async renew({ force = false } = {}) {
      const prevAccessToken = this.accessToken
      while (this._renewing) {
        await this._renewing
        if (!force || !this.isOAuth || this.accessToken !== prevAccessToken) {
          return this
        }
      }
      this._renewing = VivintApi.doAuth(this.creds, { retry: false, forceRefresh: force })
        .then((result) => {
          this.refreshToken = result.refreshToken
          this.sessionInfo = result.sessionInfo
          if (this.isOAuth) {
            this.accessToken = result.accessToken
            this.oauthTokens = result.oauthTokens
          }
          log.debug("Renewed Vivint API session")
          return this
        })
        .finally(() => { this._renewing = null })
      return this._renewing
    }

    async _withOAuthRetry(fn) {
      await this._ensureAccessToken()
      try {
        return await fn()
      } catch (err) {
        if (this.isOAuth && err instanceof VivintApiError && err.status === 401) {
          await this.renew({ force: true })
          return await fn()
        }
        throw err
      }
    }

    async renewSystemInfo() {
      let sysInfo = await this._withOAuthRetry(() => VivintApi.getSystemInfo(this._authHeaders(), this.panelId))
      this.systemInfo = sysInfo
      return this
    }

    async renewPanelLogin() {
      let panelLogin = await this._withOAuthRetry(() => VivintApi.getPanelLogin(this._authHeaders(), this.panelId))
      this.panelLogin = panelLogin
      return this
    }

    pubNubChannel() {
      return "PlatformChannel#" + this.sessionInfo.Users.MessageBroadcastChannel
    }

    async connectPubNub() {
      let channel = this.pubNubChannel()
      let pubnub = new PubNub({
        subscribeKey : PUBNUB_KEY,
        userId: this.sessionInfo.Users.MessageBroadcastChannel
      })

      pubnub.subscribe({
        channels: [channel]
      })

      return pubnub
    }

    parsePubNub(message) {
      return mapObject(message, VivintDict)
    }

    async setGarageDoorState(garageDoorId, newState) {
      return await this.putDevice('door', garageDoorId, { [VivintDict.Fields.Id]: garageDoorId, [VivintDict.Fields.Status]: newState } )
    }

    async getGarageDoors() {
      const response = await this._garageGrpc('GetAllGarageDoors', { system_id: String(this.panelId) })
      return Array.isArray(response.garage_doors) ? response.garage_doors : []
    }

    async openGarageDoor(vendorDeviceId) {
      await this._garageGrpc('OpenGarageDoor', { vendor_device_id: vendorDeviceId })
    }

    async closeGarageDoor(vendorDeviceId) {
      await this._garageGrpc('CloseGarageDoor', { vendor_device_id: vendorDeviceId })
    }

    async _garageGrpc(method, request) {
      return await this._grpcServiceCall(grpcCall, 'garage', method, request)
    }

    async getSecurityState() {
      return await this._grpcServiceCall(securityGrpcCall, 'security', 'GetSecurityState', {
        system_id: String(this.panelId),
      })
    }

    async armSecurity(vendorDeviceId, armState) {
      const response = await this._grpcServiceCall(securityGrpcCall, 'security', 'ArmSecurity', {
        vendor_device_id: vendorDeviceId,
        arm_state: armState,
        disable_entry_delay: false,
        force_arm: false,
      })
      if (!response.result) {
        throw new VivintApiError("The security service didn't arm the system")
      }
    }

    async disarmSecurity(vendorDeviceId) {
      const response = await this._grpcServiceCall(securityGrpcCall, 'security', 'DisarmSecurity', {
        vendor_device_id: vendorDeviceId,
      })
      if (!response.result) {
        throw new VivintApiError("The security service didn't disarm the system")
      }
    }

    async setCameraPrivacyMode(deviceId, privacyMode) {
      if (this.isAdmin === false) {
        throw new VivintApiError('Cannot set camera privacy mode: this Vivint account does not have admin permission')
      }
      await this._grpcServiceCall(beamGrpcCall, 'beam', 'SetCameraPrivacyMode', {
        panel_id: String(this.panelId),
        device_id: Number(deviceId),
        privacy_mode: Boolean(privacyMode),
      })
    }

    async setCameraDeterMode(deviceId, enabled) {
      if (this.isAdmin === false) {
        throw new VivintApiError('Cannot set camera deter mode: this Vivint account does not have admin permission')
      }
      await this._grpcServiceCall(beamGrpcCall, 'beam', 'SetDeterOverride', {
        panel_id: String(this.panelId),
        device_id: Number(deviceId),
        enabled: Boolean(enabled),
      })
    }

    async setCameraChimeExtender(deviceId, enabled) {
      await this._grpcServiceCall(beamGrpcCall, 'beam', 'SetUseAsDoorbellChimeExtender', {
        panel_id: String(this.panelId),
        device_id: Number(deviceId),
        use_as_doorbell_chime_extender: Boolean(enabled),
      })
    }

    async rebootCamera(deviceId, deviceType = VivintDict.PanelDeviceType.Camera) {
      await this._grpcServiceCall(beamGrpcCall, 'beam', 'RebootCamera', {
        panel_id: String(this.panelId),
        device_id: Number(deviceId),
        device_type: String(deviceType || VivintDict.PanelDeviceType.Camera),
      })
    }

    /** Changes a thermostat of the climate service (Nest). `fields` are the request's own fields. */
    async climateRequest(method, deviceId, componentId, fields) {
      await this._grpcServiceCall(climateGrpcCall, 'climate', method, {
        system_id: String(this.panelId),
        device_id: deviceId,
        component_id: componentId,
        ...fields,
      })
    }

    /** Opens the climate service's stream with a valid access token; see streamClimateDevices for the handlers. */
    async openClimateStream({ onMessage, onEnd }) {
      await this._ensureAccessToken()
      return climateGrpcStream({
        accessToken: this.accessToken,
        systemId: this.panelId,
        endpoint: grpcEndpoint,
        credentials: grpcCredentials,
        onMessage,
        onEnd,
      })
    }

    async _grpcServiceCall(callFn, serviceLabel, method, request) {
      if (!this.isOAuth) {
        throw new VivintApiError(`gRPC ${serviceLabel} method ${method} requires authMethod "oauth"`)
      }
      await this._ensureAccessToken()
      const callOnce = () => callFn({
        method,
        request,
        accessToken: this.accessToken,
        systemId: this.panelId,
        endpoint: grpcEndpoint,
        credentials: grpcCredentials,
      })
      let response
      try {
        response = await callOnce()
      } catch (err) {
        if (err instanceof VivintGrpcError && err.grpcCode === GRPC_STATUS.UNAUTHENTICATED) {
          await this.renew({ force: true })
          response = await callOnce()
        } else {
          throw err
        }
      }
      log.debug(`Response received from ${method}`)
      return response
    }

    async setLockState(lockId, newState) {
      return await this.putDevice('locks', lockId, { [VivintDict.Fields.Id]: lockId, [VivintDict.Fields.Status]: newState } )
    }

    async setPanelState(newState) {
      return await this.putDevice('armedstates', null, { armState: newState, forceArm: false } )
    }

    async rebootPanel() {
      if (this.isAdmin === false) {
        throw new VivintApiError('Cannot reboot panel: this Vivint account does not have admin permission')
      }
      await this._withOAuthRetry(() => http.httpRequest({
        method: 'POST',
        url: `${VIVINT_URL}/systems/${this.panelId}/reboot-panel`,
        headers: this._authHeaders(),
        timeoutMs: 7000,
      }))
    }

    async triggerAlarm() {
      await this._withOAuthRetry(() => http.httpRequest({
        method: 'POST',
        url: `${VIVINT_URL}/${this.panelId}/${this.parId}/alarm`,
        headers: this._authHeaders(),
        timeoutMs: 7000,
      }))
    }

    async getSystemUpdate() {
      if (this.isAdmin === false) {
        throw new VivintApiError('Cannot get panel software update details: this Vivint account does not have admin permission')
      }
      const response = await this._withOAuthRetry(() => http.httpRequest({
        method: 'GET',
        url: `${VIVINT_URL}/systems/${this.panelId}/system-update`,
        headers: {
          ...this._authHeaders(),
          'Cache-Control': 'no-store',
        },
        timeoutMs: 7000,
      }))
      return mapObject(response.json() || {}, VivintDict)
    }

    async updatePanelSoftware() {
      if (this.isAdmin === false) {
        throw new VivintApiError('Cannot update panel software: this Vivint account does not have admin permission')
      }
      await this._withOAuthRetry(() => http.httpRequest({
        method: 'POST',
        url: `${VIVINT_URL}/systems/${this.panelId}/system-update`,
        headers: this._authHeaders(),
        timeoutMs: 7000,
      }))
    }

    async getHistory(limit = 10) {
      const response = await this._withOAuthRetry(() => http.httpRequest({
        method: 'GET',
        url: `${VIVINT_URL}/${this.panelId}/${this.parId}/history?lim=${encodeURIComponent(limit)}`,
        headers: {
          ...this._authHeaders(),
          'Cache-Control': 'no-store',
        },
        timeoutMs: 7000,
      }))
      const raw = response.json()
      const events = raw && typeof raw === 'object' ? raw.his : undefined
      if (events === null) return []
      if (!Array.isArray(events) || !events.every((item) => item && typeof item === 'object')) {
        throw new VivintApiError('Unable to retrieve the history')
      }
      return events.map((item) => mapObject(item, VivintDict))
    }

    async requestCameraThumbnail(deviceId) {
      await this._withOAuthRetry(() => http.httpRequest({
        method: 'GET',
        url: `${VIVINT_URL}/${this.panelId}/${this.parId}/${deviceId}/request-camera-thumbnail`,
        headers: this._authHeaders(),
        timeoutMs: 7000,
      }))
    }

    async getCameraThumbnailUrl(deviceId, timestampMs) {
      const response = await this._withOAuthRetry(async () => {
        const res = await http.httpRequest({
          method: 'GET',
          url: `${VIVINT_URL}/${this.panelId}/${this.parId}/${deviceId}/camera-thumbnail?time=${encodeURIComponent(timestampMs)}`,
          headers: this._authHeaders(),
          allowRedirects: false,
          throwOnError: false,
          timeoutMs: 7000,
        })
        if (res.status === 401) {
          throw new VivintApiError(`GET /api/${this.panelId}/${this.parId}/${deviceId}/camera-thumbnail failed: HTTP 401`, { status: 401 })
        }
        return res
      })
      if (response.status === 302 && response.headers && response.headers.location) {
        return response.headers.location
      }
      return null
    }

    /**
     * Downloads the camera's latest thumbnail as a JPEG, or returns null if Vivint has none. The link is signed and
     * needs no login, so our credentials are not sent to the storage host; errors leave out its query string.
     */
    async getCameraThumbnail(deviceId, timestampMs) {
      const location = await this.getCameraThumbnailUrl(deviceId, timestampMs)
      if (!location) return null
      const { buffer } = await http.httpRequest({ url: new URL(location, VIVINT_URL).toString(), timeoutMs: 7000 })
      const isJpeg = buffer.length > 3 && buffer[0] === 0xff && buffer[1] === 0xd8
      if (!isJpeg) throw new VivintApiError('The camera thumbnail is not a JPEG image')
      return buffer
    }

    async setThermostatFanState(thermostatId, newState) {
      return await this.putDevice('thermostats', thermostatId, { [VivintDict.Fields.FanMode]: newState } )
    }

    async setThermostatState(thermostatId, newState) {
      return await this.putDevice('thermostats', thermostatId, { [VivintDict.Fields.OperatingMode]: newState } )
    }

    async setThermostatHeatSetPoint(thermostatId, newTemperature) {
      return await this.putDevice('thermostats', thermostatId, { [VivintDict.Fields.HeatSetPoint]: newTemperature } )
    }

    async setThermostatCoolSetPoint(thermostatId, newTemperature) {
      return await this.putDevice('thermostats', thermostatId, { [VivintDict.Fields.CoolSetPoint]: newTemperature } )
    }

    async setSensorBypass(id, bypassState) {
      const value = typeof bypassState === 'boolean'
        ? (bypassState ? VivintDict.ZoneBypass.MANUALLY_BYPASSED : VivintDict.ZoneBypass.UNBYPASSED)
        : bypassState
      return await this.putDevice('sensors', id, {
        [VivintDict.Fields.Id]: id,
        [VivintDict.Fields.Bypassed]: value,
      })
    }

    /**
     * Sets the sound a wireless sensor chimes with (`1..N`, which also enables the chime),
     * or turns its chime off when `chime` is `null` (preserving the saved sound on the panel).
     * Endpoint and payload ported from natekspencer/vivintpy PR #436.
     */
    async setSensorChime(id, chime) {
      if (chime !== null && chime !== undefined) {
        const sound = Number(chime)
        if (!Number.isInteger(sound) || sound < 1) {
          throw new RangeError(`${chime} is not a sound the sensor can chime with`)
        }
      }
      const payload = (chime === null || chime === undefined)
        ? { chime_enabled: false }
        : { chime: Number(chime) }
      const response = await this._withOAuthRetry(() => http.httpRequest({
        method: 'PUT',
        url: `${SENSOR_API_URL}/system/${this.panelId}/sensors/${id}`,
        body: JSON.stringify(payload),
        headers: {
          ...this._authHeaders(),
          'Content-Type': 'application/json;charset=utf-8',
        },
        timeoutMs: 7000,
      }))
      if (response.status !== 200) {
        throw new VivintApiError('Failed to set sensor chime', { status: response.status })
      }
    }

    async putDevice(category, id, data) {
      //In case of Alarm panel there is no id because it is treated on the Panel level
      let uriString = id != null ?
        `${category}/${id}` :
        category

      // Sent as a raw string without Content-Type, exactly like the previous request-based client
      await this._withOAuthRetry(() => http.httpRequest({
        method: "PUT",
        url: `${VIVINT_URL}/${this.panelId}/${this.parId}/${uriString}`,
        body: JSON.stringify(data),
        headers: this._authHeaders(),
        // Below HAP's 9s write timeout so failures reach HomeKit as errors, not "No Response"
        timeoutMs: 7000
      }))
    }

    getDictionaryKeyByValue(dictionary, value) {
      return getKeyByValueDeep(dictionary, value)
    }
  }

  // Delay between login attempts while Vivint is unreachable. Kept long on purpose:
  // hammering the endpoint gets the account blocked by Cloudflare for 24h.
  VivintApi.retryDelayMs = 60 * 1000

  function ensureTokenStore(creds) {
    if (!creds._tokenStore) {
      creds._tokenStore = options.tokenStore || new OAuthTokenStore(options.storagePath || null, creds.refreshToken, log)
    }
    if (!creds._tokenLoaded) {
      creds._tokenLoaded = true
      creds.refreshToken = creds._tokenStore.load()
    }
    return creds._tokenStore
  }

  async function refreshOAuthOnce(creds) {
    // Serialize refreshes per credential set: Vivint OAuth refresh tokens are single-use
    // and concurrent reuse invalidates the newest token too.
    // A refresh token Vivint declared dead is never sent again.
    if (creds._rejected) throw creds._rejected
    if (!creds._refreshing) {
      const store = ensureTokenStore(creds)
      creds._refreshing = refreshOAuthToken(creds.refreshToken)
        .then((tokenResp) => {
          creds.oauthTokens = tokenResp
          if (tokenResp.refresh_token && tokenResp.refresh_token !== creds.refreshToken) {
            creds.refreshToken = tokenResp.refresh_token
            store.save(creds.refreshToken)
          } else {
            store.flushPending()
          }
          return tokenResp
        })
        .finally(() => { creds._refreshing = null })
    }
    return creds._refreshing
  }

  async function doOAuthAuth(creds, { retry = true, forceRefresh = false } = {}) {
    if (typeof creds.refreshToken === 'string' && creds.refreshToken.startsWith('s=')) {
      throw new VivintConfigError("authMethod is set to 'oauth', but refreshToken looks like a legacy session cookie ('s=...'). " +
        "Open the plugin settings to generate a new OAuth refresh token (or run `npm run mfa -- --oauth`), then restart Homebridge.")
    }
    ensureTokenStore(creds)

    let shouldRefresh = forceRefresh
    for (;;) {
      let justRefreshed = false
      try {
        if (shouldRefresh || !isTokenValid(creds.oauthTokens)) {
          await refreshOAuthOnce(creds)
          justRefreshed = true
          shouldRefresh = false
        }

        const response = await http.httpRequest({
          url: `${VIVINT_URL}/authuser`,
          headers: { Authorization: `Bearer ${creds.oauthTokens.access_token}` },
        })
        const sessionInfo = mapObject(response.json(), VivintDict)
        return {
          sessionInfo,
          refreshToken: creds.refreshToken,
          accessToken: creds.oauthTokens.access_token,
          oauthTokens: creds.oauthTokens,
        }
      } catch (err) {
        if (err instanceof VivintOAuthTokenError) {
          const authError = new VivintAuthError(`Vivint rejected the OAuth refresh token (${err.message}). ` +
            'It has expired, was revoked, or was already used - generate a new OAuth refresh token ' +
            'in the plugin settings (or with `npm run mfa -- --oauth`) and restart Homebridge.')
          if (err.invalidGrant) {
            authError.permanent = true
            creds._rejected = authError
          }
          throw authError
        }
        if (err instanceof VivintApiError && err.status === 401) {
          if (!justRefreshed) {
            creds.oauthTokens = null
            shouldRefresh = true
            continue
          }
          throw new VivintAuthError('Vivint rejected the OAuth access token (HTTP 401). ' +
            'Generate a new OAuth refresh token in the plugin settings (or with `npm run mfa -- --oauth`) and restart Homebridge.')
        }
        if (err instanceof VivintAuthError || err instanceof VivintConfigError) throw err
        if (!retry) throw err
        const reason = err instanceof VivintApiError && err.status === 403 ? BLOCKED_MESSAGE : describeError(err)
        log.error(`Error occurred during login (${reason}), retrying in ${Math.round(VivintApi.retryDelayMs / 1000)} seconds...`)
        await new Promise(r => setTimeout(r, VivintApi.retryDelayMs))
      }
    }
  }

  /**
   * Authenticates with the refresh token (legacy session cookie or OAuth refresh token).
   * - Invalid/expired/reused token: throws VivintAuthError (retrying cannot help).
   * - Other failures (network, 5xx, Cloudflare 403/429): retried every `retryDelayMs`
   *   when `retry` is true, otherwise rethrown.
   */
  VivintApi.doAuth = async (creds, { retry = true, forceRefresh = false } = {}) => {
    if (authMethod === 'oauth') {
      return await doOAuthAuth(creds, { retry, forceRefresh })
    }
    for (;;) {
      try {
        let response = await http.httpRequest({
          url: `${VIVINT_URL}/authuser`,  //changed to authuser for MFA
          headers: { "Cookie": creds.refreshToken }
        })

        let sessionInfo = mapObject(response.json(), VivintDict)
        let refreshToken = sessionCookie(response)
        if (refreshToken) {
          creds.refreshToken = refreshToken //update creds.refreshToken if vivint sends a new one
        }
        return {sessionInfo: sessionInfo, refreshToken: creds.refreshToken}
      }
      catch (err) {
        if (err instanceof VivintApiError && err.status === 401) {
          throw new VivintAuthError('Vivint rejected the refresh token (HTTP 401). It has expired or was revoked - ' +
            'generate a new one in the plugin settings (or with `npm run mfa`) and restart Homebridge.')
        }
        if (!retry) throw err
        const reason = err instanceof VivintApiError && err.status === 403 ? BLOCKED_MESSAGE : describeError(err)
        log.error(`Error occurred during login (${reason}), retrying in ${Math.round(VivintApi.retryDelayMs / 1000)} seconds...`)
        await new Promise(r => setTimeout(r, VivintApi.retryDelayMs))
      }
    }
  }

  VivintApi.getSystemInfo = async (auth, panelId) => {
    let response = await http.httpRequest({
      "url": `${VIVINT_URL}/systems/${panelId}`,
      "headers": {
        ...authHeadersFor(auth),
        "Cache-Control": "no-store"
      }
    })

    return mapObject(response.json(), VivintDict)
  }

  VivintApi.getPanelLogin = async (auth, panelId) => {
    let response = await http.httpRequest({
      "url": `${VIVINT_URL}/panel-login/${panelId}`,
      "headers": {
        ...authHeadersFor(auth),
        "Cache-Control": "no-store"
      }
    })

    return mapObject(response.json(), VivintDict)
  }

  VivintApi.login = async (creds, { preferredPanelId } = {}) => {
    let authResult = await VivintApi.doAuth(creds)

    let sessionInfo = authResult.sessionInfo
    let refreshToken = authResult.refreshToken
    // System may appear under System (primary/active accounts) or RestrictedSystem (lapsed/secondary accounts)
    let systemList = (sessionInfo.Users.System && sessionInfo.Users.System.length > 0)
      ? sessionInfo.Users.System
      : sessionInfo.Users.RestrictedSystem
    if (!systemList || systemList.length === 0) {
      // Some newer accounts reportedly list their system only under `smarthomesystem` (unverified, #82)
      let smartHomeSystems = sessionInfo.Users.SmarthomeSystem
      if (Array.isArray(smartHomeSystems) && smartHomeSystems.length > 0) {
        // A configuration error, so the startup is not retried (#204)
        throw new VivintConfigError('This Vivint account type is not supported yet (smarthomesystem). ' +
          'Please comment on https://github.com/balansse/homebridge-vivint/issues/82 so support can be added.')
      }
      // Field names only (no values) to help diagnose unknown account types
      log.debug(`Vivint account fields: ${Object.keys(sessionInfo.Users || {}).join(', ')}`)
      throw new Error('No Vivint system found for this account')
    }
    let panelId = VivintApi.selectPanelId(systemList, preferredPanelId)

    const authHeaders = authMethod === 'oauth'
      ? { Authorization: `Bearer ${authResult.accessToken}` }
      : refreshToken
    const [sysInfo, panelLogin] = await Promise.all([
      VivintApi.getSystemInfo(authHeaders, panelId),
      VivintApi.getPanelLogin(authHeaders, panelId),
    ])

    const oauthState = authMethod === 'oauth'
      ? { accessToken: authResult.accessToken, oauthTokens: authResult.oauthTokens }
      : null
    let api = new VivintApi(creds, panelId, refreshToken, sessionInfo, sysInfo, panelLogin, oauthState)
    // Versions before 2.0.0-beta.1 always used the first system; cached accessories without a panel id belong to it
    api.defaultPanelId = systemList[0].PanelId
    const selectedSystem = systemList.find((system) => `${system.PanelId}` === `${panelId}`)
    api.isAdmin = selectedSystem && selectedSystem.Admin !== undefined ? Boolean(selectedSystem.Admin) : null
    return api
  }

  /**
   * Logs every system on the account and returns the PanelId to use:
   * 1. Explicit `config.panelId` (throws VivintConfigError if not found).
   * 2. When multiple systems exist and `config.panelId` is unset, preserves `preferredPanelId` (already cached in
   *    Homebridge) if present in `systemList` — Vivint's `/api/authuser` can return `u.system` in varying order across
   *    logins, so blindly picking `systemList[0]` would wipe HomeKit rooms and automations.
   * 3. Otherwise, the first system in `systemList`.
   */
  VivintApi.selectPanelId = (systemList, preferredPanelId) => {
    const describe = (system) => `[PanelId]:${system.PanelId} [Name]:${system.SystemNickname || system.Name || '(unnamed)'}`
    systemList.forEach((system) => log.info(`Found Vivint system ${describe(system)}`))

    const configured = config.panelId
    if (configured !== undefined && configured !== null && `${configured}`.trim() !== '') {
      const selected = systemList.find((system) => `${system.PanelId}` === `${configured}`.trim())
      if (!selected) {
        throw new VivintConfigError(`Configured panelId ${configured} was not found on this Vivint account. ` +
          `Available systems: ${systemList.map(describe).join(', ')}`)
      }
      log.info(`Using Vivint system ${describe(selected)} (configured panelId)`)
      return selected.PanelId
    }

    if (systemList.length > 1) {
      if (preferredPanelId !== undefined && preferredPanelId !== null && `${preferredPanelId}`.trim() !== '') {
        const cached = systemList.find((system) => `${system.PanelId}` === `${preferredPanelId}`.trim())
        if (cached) {
          log.warn(`Multiple Vivint systems found and "panelId" is not set; keeping cached system ${describe(cached)} ` +
            'so HomeKit accessories are not reset (Vivint can return systems in varying order). Set "panelId" in the plugin settings to pin this system.')
          return cached.PanelId
        }
      }
      log.info(`Using the first Vivint system ${describe(systemList[0])}. Set "panelId" in the plugin settings to pin which system to use (Vivint can return systems in varying order).`)
    }
    return systemList[0].PanelId
  }

  return VivintApi;
}

class VivintAuthError extends Error {
  constructor(message) {
    super(message)
    this.name = 'VivintAuthError'
  }
}

class VivintConfigError extends Error {
  constructor(message) {
    super(message)
    this.name = 'VivintConfigError'
  }
}

VivintApiModule.VivintAuthError = VivintAuthError
VivintApiModule.VivintConfigError = VivintConfigError
VivintApiModule.mapObject = mapObject
VivintApiModule.getKeyByValueDeep = getKeyByValueDeep

module.exports = VivintApiModule
