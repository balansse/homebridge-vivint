// Lightweight pure-JS RTSP / RTSPS (over TCP interleaved) client for H.264 live video streaming.
// Supports Basic and RFC 2617/2069 Digest authentication, SDP H.264 track & `sprop-parameter-sets`
// extraction, interleaved `$` RTP/RTCP demuxing, session keepalive, and graceful RTSP TEARDOWN.

const crypto = require('crypto')
const { EventEmitter } = require('events')
const net = require('net')
const tls = require('tls')
const { parseSpropParameterSets } = require('./h264_rtp.js')
const { verifiedTlsHost } = require('./rtsp_tls.js')

const DEFAULT_CONNECT_TIMEOUT_MS = 8000
const DEFAULT_REQUEST_TIMEOUT_MS = 6000
const DEFAULT_KEEPALIVE_SECS = 25
const TEARDOWN_TIMEOUT_MS = 300
const USER_AGENT = 'homebridge-vivint'

class RtspError extends Error {
	constructor(message, { statusCode, code } = {}) {
		super(message)
		this.name = 'RtspError'
		if (statusCode !== undefined) this.statusCode = statusCode
		if (code !== undefined) this.code = code
	}
}

class UnsupportedCodecError extends RtspError {
	constructor(message) {
		super(message, { code: 'UNSUPPORTED_CODEC' })
		this.name = 'UnsupportedCodecError'
	}
}

/**
 * Parses an rtsp:// or rtsps:// URL, extracting decoded credentials and a clean credential-free request URI.
 */
function parseRtspUrl(rawUrl) {
	if (typeof rawUrl !== 'string' || !/^rtsps?:\/\//i.test(rawUrl)) {
		throw new RtspError('Invalid RTSP URL')
	}
	const isTls = /^rtsps:\/\//i.test(rawUrl)
	let parsed
	try {
		parsed = new URL(rawUrl)
	} catch (_) {
		throw new RtspError('Could not parse RTSP URL')
	}
	const host = parsed.hostname.replace(/^\[|\]$/g, '')
	const defaultPort = isTls ? 322 : 554
	const port = parsed.port ? Number(parsed.port) : defaultPort
	const scheme = isTls ? 'rtsps' : 'rtsp'
	const hostPart = host.includes(':') ? `[${host}]` : host
	const portPart = parsed.port ? `:${port}` : ''
	const pathPart = `${parsed.pathname || '/'}${parsed.search || ''}`
	const cleanUrl = `${scheme}://${hostPart}${portPart}${pathPart}`

	return {
		isTls,
		scheme,
		host,
		port,
		username: parsed.username ? decodeURIComponent(parsed.username) : '',
		password: parsed.password ? decodeURIComponent(parsed.password) : '',
		cleanUrl,
	}
}

/** Parses Digest challenge parameters from a `WWW-Authenticate: Digest ...` header value. */
function parseDigestChallenge(header) {
	const params = {}
	const body = header.replace(/^Digest\s+/i, '')
	const regex = /([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))/g
	let match
	while ((match = regex.exec(body)) !== null) {
		params[match[1].toLowerCase()] = match[2] !== undefined ? match[2] : match[3]
	}
	return params
}

/** Builds an RFC 2617 / RFC 2069 HTTP Digest Authorization header value. */
function buildDigestAuthHeader({ username, password, method, uri, challenge, nc = 1, cnonce }) {
	const algRaw = (challenge.algorithm || 'MD5').toUpperCase()
	const hashAlg = algRaw.startsWith('SHA-256') ? 'sha256' : 'md5'
	const hash = (str) => crypto.createHash(hashAlg).update(str).digest('hex')

	const realm = challenge.realm || ''
	const nonce = challenge.nonce || ''
	let ha1 = hash(`${username}:${realm}:${password}`)
	const clientNonce = cnonce || crypto.randomBytes(8).toString('hex')
	if (algRaw.endsWith('-SESS')) {
		ha1 = hash(`${ha1}:${nonce}:${clientNonce}`)
	}
	const ha2 = hash(`${method}:${uri}`)

	const qopList = (challenge.qop || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)
	const useQopAuth = qopList.includes('auth')
	const ncHex = nc.toString(16).padStart(8, '0')

	const response = useQopAuth
		? hash(`${ha1}:${nonce}:${ncHex}:${clientNonce}:auth:${ha2}`)
		: hash(`${ha1}:${nonce}:${ha2}`)

	const parts = [
		`username="${username}"`,
		`realm="${realm}"`,
		`nonce="${nonce}"`,
		`uri="${uri}"`,
		`response="${response}"`,
	]
	if (challenge.algorithm) parts.push(`algorithm=${challenge.algorithm}`)
	if (challenge.opaque !== undefined) parts.push(`opaque="${challenge.opaque}"`)
	if (useQopAuth) {
		parts.push('qop=auth')
		parts.push(`nc=${ncHex}`)
		parts.push(`cnonce="${clientNonce}"`)
	}
	return `Digest ${parts.join(', ')}`
}

/** Resolves an SDP `a=control:` value against a Content-Base / Content-Location / DESCRIBE URL. */
function resolveControlUrl(control, baseUrl) {
	if (!control || control === '*') return baseUrl
	if (/^rtsps?:\/\//i.test(control)) return control
	const parsedBase = parseRtspUrl(baseUrl)
	const origin = `${parsedBase.scheme}://${parsedBase.host.includes(':') ? `[${parsedBase.host}]` : parsedBase.host}:${parsedBase.port}`
	if (control.startsWith('/')) {
		return `${origin}${control}`
	}
	if (control.startsWith('?')) {
		const withoutQuery = baseUrl.split('?')[0]
		return `${withoutQuery}${control}`
	}
	const withoutQuery = baseUrl.split('?')[0]
	const prefix = withoutQuery.endsWith('/') ? withoutQuery : `${withoutQuery}/`
	return `${prefix}${control}`
}

/**
 * Parses an RTSP SDP description to locate the H.264 video track, its control URL, payload type,
 * and optional out-of-band SPS/PPS (`sprop-parameter-sets`).
 */
function parseSdpVideoTrack(sdp, baseUrl) {
	if (typeof sdp !== 'string' || !sdp.trim()) {
		throw new RtspError('Empty SDP in RTSP DESCRIBE response')
	}
	const lines = sdp.split(/\r?\n/)
	let sessionControl = null
	let sessionTitle = null
	const sections = []
	let current = null

	for (const rawLine of lines) {
		const line = rawLine.trim()
		if (!line) continue
		if (line.startsWith('m=')) {
			const parts = line.slice(2).split(/\s+/)
			current = {
				media: (parts[0] || '').toLowerCase(),
				formats: parts.slice(3),
				rtpmaps: new Map(),
				fmtps: new Map(),
				control: null,
			}
			sections.push(current)
			continue
		}
		if (!current) {
			if (line.startsWith('a=control:')) {
				sessionControl = line.slice('a=control:'.length).trim()
			} else if (line.startsWith('s=')) {
				sessionTitle = line.slice(2).trim() || null
			}
			continue
		}
		if (line.startsWith('a=rtpmap:')) {
			const match = /^a=rtpmap:(\d+)\s+([^/\s]+)(?:\/(\d+))?(?:\/(\d+))?/i.exec(line)
			if (match) {
				current.rtpmaps.set(Number(match[1]), {
					codec: match[2].toUpperCase(),
					clockRate: match[3] ? Number(match[3]) : 90000,
					channels: match[4] ? Number(match[4]) : null,
				})
			}
		} else if (line.startsWith('a=fmtp:')) {
			const match = /^a=fmtp:(\d+)\s+(.+)$/i.exec(line)
			if (match) {
				current.fmtps.set(Number(match[1]), match[2].trim())
			}
		} else if (line.startsWith('a=control:')) {
			current.control = line.slice('a=control:'.length).trim()
		}
	}

	const tracksSummary = []
	let audioFmtp = ''
	for (const sec of sections) {
		if (sec.rtpmaps.size === 0) {
			tracksSummary.push(`${sec.media}:${sec.formats.join(',') || 'unknown'}`)
			continue
		}
		for (const [pt, info] of sec.rtpmaps.entries()) {
			const chPart = info.channels ? `/${info.channels}` : ''
			tracksSummary.push(`${sec.media}:${pt}/${info.codec}/${info.clockRate}${chPart}`)
			if (sec.media === 'audio' && !audioFmtp && sec.fmtps.has(pt)) {
				audioFmtp = sec.fmtps.get(pt)
			}
		}
	}

	const hasAudioTrack = sections.some((s) => s.media === 'audio')
	const sessionBase = sessionControl ? resolveControlUrl(sessionControl, baseUrl) : baseUrl
	let audio = null
	const audioSection = sections.find((s) => s.media === 'audio' && s.rtpmaps.size > 0)
	if (audioSection) {
		const [payloadType, { codec, clockRate, channels }] = audioSection.rtpmaps.entries().next().value
		audio = {
			payloadType, codec, clockRate, channels,
			fmtp: audioSection.fmtps.get(payloadType) || '',
			controlUrl: resolveControlUrl(audioSection.control, sessionBase),
		}
	}
	const videoSections = sections.filter((s) => s.media === 'video')
	if (videoSections.length === 0) {
		throw new UnsupportedCodecError('SDP contains no video track')
	}

	const seenCodecs = []
	for (const sec of videoSections) {
		for (const [pt, info] of sec.rtpmaps.entries()) {
			seenCodecs.push(info.codec)
			if (info.codec === 'H264') {
				const fmtp = sec.fmtps.get(pt) || ''
				const { sps, pps } = parseSpropParameterSets(fmtp)
				const controlUrl = resolveControlUrl(sec.control, sessionBase)
				return {
					payloadType: pt,
					clockRate: info.clockRate || 90000,
					controlUrl,
					sessionControlUrl: sessionBase,
					sps,
					pps,
					fmtp,
					audioFmtp,
					sessionTitle,
					tracksSummary,
					hasAudioTrack,
					audio,
				}
			}
		}
	}

	throw new UnsupportedCodecError(
		seenCodecs.length > 0
			? `Unsupported video codec in SDP (${seenCodecs.join(', ')}; live view requires H264)`
			: 'SDP video track did not advertise an H264 rtpmap'
	)
}

/**
 * Pure-JS RTSP/RTSPS-over-TCP client.
 * Emits `'rtp'` (Buffer), `'rtcp'` (Buffer), `'error'` (Error), and `'close'` (). With the `withAudio` option also
 * `'audioRtp'` and `'audioRtcp'`, if the camera has audio (`track.audio.active`).
 */
class RtspClient extends EventEmitter {
	constructor(rawUrl, options = {}) {
		super()
		this.urlInfo = parseRtspUrl(rawUrl)
		this.connectTimeoutMs = options.connectTimeoutMs || DEFAULT_CONNECT_TIMEOUT_MS
		this.requestTimeoutMs = options.requestTimeoutMs || DEFAULT_REQUEST_TIMEOUT_MS
		this.tlsRejectUnauthorized = verifiedTlsHost(rawUrl) !== null
		this.tlsCa = options.tlsCa // extra trust anchors, for tests
		this.redact = options.redact || ((s) => String(s))

		this.socket = null
		this.buffer = Buffer.alloc(0)
		this.cseq = 0
		this.pending = new Map() // cseq -> { resolve, reject, timer }
		this.auth = null // { type: 'basic' } | { type: 'digest', challenge, nc }
		this.sessionControlUrl = this.urlInfo.cleanUrl
		this.sessionId = null
		this.sessionTimeoutSecs = DEFAULT_KEEPALIVE_SECS * 2
		this.keepaliveTimer = null
		this.rtpChannel = 0
		this.rtcpChannel = 1
		this.withAudio = Boolean(options.withAudio)
		this.audioChannel = null
		this.closed = false
		this.closing = false
	}

	/**
	 * Connects, runs DESCRIBE -> SETUP (video TCP interleaved) -> PLAY, and starts keepalive.
	 * Resolves with `{ payloadType, clockRate, controlUrl, sps, pps, hasAudioTrack, sessionId }`.
	 */
	async start() {
		const tStart = Date.now()
		await this._connect()
		const tConnect = Date.now()

		const describeRes = await this._requestWithAuth('DESCRIBE', this.urlInfo.cleanUrl, {
			Accept: 'application/sdp',
		})
		const tDescribe = Date.now()
		if (describeRes.statusCode !== 200) {
			throw new RtspError(`RTSP DESCRIBE failed with status ${describeRes.statusCode}`, { statusCode: describeRes.statusCode })
		}

		const contentBase = describeRes.headers['content-base'] || describeRes.headers['content-location'] || this.urlInfo.cleanUrl
		const track = parseSdpVideoTrack(describeRes.body, contentBase)
		this.sessionControlUrl = track.sessionControlUrl || this.urlInfo.cleanUrl
		const serverHeader = describeRes.headers.server || track.sessionTitle || null

		const setupRes = await this._requestWithAuth('SETUP', track.controlUrl, {
			Transport: 'RTP/AVP/TCP;unicast;interleaved=0-1',
		})
		const tSetup = Date.now()
		if (setupRes.statusCode !== 200) {
			throw new RtspError(`RTSP SETUP failed with status ${setupRes.statusCode}`, { statusCode: setupRes.statusCode })
		}

		const sessionHeader = setupRes.headers.session
		if (sessionHeader) {
			const [idPart, ...rest] = sessionHeader.split(';')
			this.sessionId = idPart.trim()
			for (const param of rest) {
				const tMatch = /^timeout\s*=\s*(\d+)/i.exec(param.trim())
				if (tMatch) {
					const parsedTimeout = Number(tMatch[1])
					if (Number.isFinite(parsedTimeout) && parsedTimeout > 0) {
						this.sessionTimeoutSecs = parsedTimeout
					}
				}
			}
		}

		const transportHeader = setupRes.headers.transport || ''
		const interleavedMatch = /interleaved=(\d+)(?:-(\d+))?/i.exec(transportHeader)
		if (interleavedMatch) {
			this.rtpChannel = Number(interleavedMatch[1])
			this.rtcpChannel = interleavedMatch[2] !== undefined ? Number(interleavedMatch[2]) : this.rtpChannel + 1
		}

		if (this.withAudio && track.audio) await this._setupAudio(track.audio)

		// Notify listeners before PLAY so repacketizer/RTP listeners are ready if PLAY 200 OK
		// and the first interleaved RTP packets (Keyframe #1) arrive in the same TCP segment.
		this.emit('track', {
			...track,
			server: serverHeader,
			contentBase: this.redact(contentBase),
			sessionId: this.sessionId,
			sessionTimeoutSecs: this.sessionTimeoutSecs,
		})

		const playHeaders = { Range: 'npt=0.000-' }
		if (this.sessionId) playHeaders.Session = this.sessionId
		const playRes = await this._requestWithAuth('PLAY', this.sessionControlUrl, playHeaders)
		const tPlay = Date.now()
		if (playRes.statusCode !== 200) {
			throw new RtspError(`RTSP PLAY failed with status ${playRes.statusCode}`, { statusCode: playRes.statusCode })
		}

		const timing = {
			connectMs: tConnect - tStart,
			describeMs: tDescribe - tConnect,
			setupMs: tSetup - tDescribe,
			playMs: tPlay - tSetup,
			totalHandshakeMs: tPlay - tStart,
			authType: this.auth ? this.auth.type : 'none',
		}

		this._startKeepalive()
		return {
			...track,
			server: serverHeader,
			contentBase: this.redact(contentBase),
			sessionId: this.sessionId,
			sessionTimeoutSecs: this.sessionTimeoutSecs,
			timing,
		}
	}

	/** Adds the audio track to the session. Video goes on without it if the camera refuses. */
	async _setupAudio(audio) {
		const free = [0, 2, 4].find((c) => c > this.rtcpChannel || c + 1 < this.rtpChannel)
		const headers = { Transport: `RTP/AVP/TCP;unicast;interleaved=${free}-${free + 1}` }
		if (this.sessionId) headers.Session = this.sessionId
		const res = await this._requestWithAuth('SETUP', audio.controlUrl, headers)
		if (res.statusCode !== 200) return
		const match = /interleaved=(\d+)/i.exec(res.headers.transport || '')
		this.audioChannel = match ? Number(match[1]) : free
		audio.active = true
	}

	/** Connects and asks for the stream description only, to find out whether this URL works. */
	async probe() {
		try {
			await this._connect()
			const res = await this._requestWithAuth('DESCRIBE', this.urlInfo.cleanUrl, { Accept: 'application/sdp' })
			if (res.statusCode !== 200) throw new RtspError(`RTSP DESCRIBE failed with status ${res.statusCode}`, { statusCode: res.statusCode })
			parseSdpVideoTrack(res.body, this.urlInfo.cleanUrl)
		} finally {
			this.destroy()
		}
	}

	_connect() {
		return new Promise((resolve, reject) => {
			if (this.closed) return reject(new RtspError('RTSP client closed'))
			let settled = false
			const finish = (err) => {
				if (settled) return
				settled = true
				clearTimeout(timer)
				if (err) reject(err)
				else resolve()
			}

			const timer = setTimeout(() => {
				const err = new RtspError(`RTSP connect timed out after ${this.connectTimeoutMs}ms`, { code: 'ETIMEDOUT' })
				if (this.socket) this.socket.destroy()
				finish(err)
			}, this.connectTimeoutMs)

			const tlsOpts = {
				host: this.urlInfo.host,
				port: this.urlInfo.port,
				rejectUnauthorized: this.tlsRejectUnauthorized,
			}
			if (this.tlsCa) tlsOpts.ca = this.tlsCa
			// RFC 6066 prohibits IP literals in TLS SNI (avoids Node DEP0123 warning on IP-based RTSPS URLs)
			if (!net.isIP(this.urlInfo.host)) {
				tlsOpts.servername = this.urlInfo.host
			}
			const sock = this.urlInfo.isTls
				? tls.connect(tlsOpts)
				: net.connect({
					host: this.urlInfo.host,
					port: this.urlInfo.port,
				})

			this.socket = sock
			sock.setNoDelay(true)

			const onReady = () => finish()
			sock.once(this.urlInfo.isTls ? 'secureConnect' : 'connect', onReady)
			sock.on('data', (chunk) => this._onData(chunk))
			sock.on('error', (err) => {
				const wrapped = new RtspError(this.redact(err.message || String(err)), { code: err.code })
				if (!settled) {
					finish(wrapped)
				} else if (!this.closing && !this.closed) {
					this._rejectAllPending(wrapped)
					this.emit('error', wrapped)
				}
			})
			sock.on('close', () => {
				const wasClosed = this.closed
				this.closed = true
				this._stopKeepalive()
				if (!settled) {
					finish(new RtspError('RTSP connection closed before handshake completed'))
				}
				this._rejectAllPending(new RtspError('RTSP connection closed'))
				if (!wasClosed) {
					this.emit('close')
				}
			})
		})
	}

	async _requestWithAuth(method, uri, headers = {}) {
		const first = await this._sendRequest(method, uri, headers)
		if (first.statusCode !== 401) return first

		const challenges = first.wwwAuthenticate || []
		const digestHeader = challenges.find((h) => /^Digest\s+/i.test(h))
		const basicHeader = challenges.find((h) => /^Basic(?:\s+|$)/i.test(h))

		if (digestHeader) {
			this.auth = {
				type: 'digest',
				challenge: parseDigestChallenge(digestHeader),
				nc: 0,
			}
		} else if (basicHeader) {
			this.auth = { type: 'basic' }
		} else {
			throw new RtspError(`RTSP ${method} failed with 401 (no supported WWW-Authenticate header)`, { statusCode: 401 })
		}

		return await this._sendRequest(method, uri, headers)
	}

	_buildAuthHeader(method, uri) {
		if (!this.auth) return null
		if (this.auth.type === 'basic') {
			const encoded = Buffer.from(`${this.urlInfo.username}:${this.urlInfo.password}`).toString('base64')
			return `Basic ${encoded}`
		}
		if (this.auth.type === 'digest') {
			this.auth.nc += 1
			return buildDigestAuthHeader({
				username: this.urlInfo.username,
				password: this.urlInfo.password,
				method,
				uri,
				challenge: this.auth.challenge,
				nc: this.auth.nc,
			})
		}
		return null
	}

	_sendRequest(method, uri, extraHeaders = {}, timeoutMs = this.requestTimeoutMs) {
		return new Promise((resolve, reject) => {
			if (this.closed || !this.socket || this.socket.destroyed) {
				return reject(new RtspError(`Cannot send RTSP ${method}: socket is closed`))
			}
			const cseq = ++this.cseq
			const lines = [
				`${method} ${uri} RTSP/1.0`,
				`CSeq: ${cseq}`,
				`User-Agent: ${USER_AGENT}`,
			]
			const authHeader = this._buildAuthHeader(method, uri)
			if (authHeader) lines.push(`Authorization: ${authHeader}`)
			for (const [k, v] of Object.entries(extraHeaders)) {
				if (v !== undefined && v !== null) lines.push(`${k}: ${v}`)
			}
			lines.push('', '')

			const timer = setTimeout(() => {
				this.pending.delete(cseq)
				reject(new RtspError(`RTSP ${method} timed out after ${timeoutMs}ms`, { code: 'ETIMEDOUT' }))
			}, timeoutMs)

			this.pending.set(cseq, { resolve, reject, timer })
			try {
				this.socket.write(lines.join('\r\n'))
			} catch (err) {
				clearTimeout(timer)
				this.pending.delete(cseq)
				reject(new RtspError(this.redact(err.message || String(err))))
			}
		})
	}

	_onData(chunk) {
		if (this.closed) return
		this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk])

		while (this.buffer.length > 0 && !this.closed) {
			const firstByte = this.buffer[0]

			// Interleaved RTP/RTCP packet: '$' <channel:1> <length:2> <payload:length>
			if (firstByte === 0x24) {
				if (this.buffer.length < 4) return
				const channel = this.buffer[1]
				const length = this.buffer.readUInt16BE(2)
				if (this.buffer.length < 4 + length) return
				const payload = this.buffer.subarray(4, 4 + length)
				this.buffer = this.buffer.subarray(4 + length)

				if (channel === this.rtpChannel) {
					this.emit('rtp', payload)
				} else if (channel === this.rtcpChannel) {
					this.emit('rtcp', payload)
				} else if (this.audioChannel !== null && channel === this.audioChannel) {
					if (payload.length > 12) this.emit('audioRtp', payload)
				} else if (this.audioChannel !== null && channel === this.audioChannel + 1) {
					this.emit('audioRtcp', payload)
				}
				continue
			}

			// RTSP response header block
			if (this.buffer.length >= 5 && this.buffer.subarray(0, 5).toString('ascii') === 'RTSP/') {
				const headerEnd = this.buffer.indexOf('\r\n\r\n')
				if (headerEnd === -1) return
				const headerText = this.buffer.subarray(0, headerEnd).toString('utf8')
				const parsed = this._parseResponseHeaders(headerText)
				const contentLength = parsed.headers['content-length'] ? Number(parsed.headers['content-length']) : 0
				const bodyLen = Number.isFinite(contentLength) && contentLength > 0 ? contentLength : 0
				const totalLen = headerEnd + 4 + bodyLen
				if (this.buffer.length < totalLen) return
				const body = bodyLen > 0 ? this.buffer.subarray(headerEnd + 4, totalLen).toString('utf8') : ''
				this.buffer = this.buffer.subarray(totalLen)
				this._dispatchResponse({ ...parsed, body })
				continue
			}

			// Wait for more bytes if we might have a partial 'RTSP/' prefix
			if (this.buffer.length < 5 && 'RTSP/'.startsWith(this.buffer.toString('ascii'))) {
				return
			}

			// Defensive resync past stray CR/LF or unsolicited text until next '$' or 'RTSP/'
			const nextDollar = this.buffer.indexOf(0x24, 1)
			const nextRtsp = this.buffer.indexOf('RTSP/', 1, 'ascii')
			const nextPos = nextDollar !== -1 && nextRtsp !== -1
				? Math.min(nextDollar, nextRtsp)
				: Math.max(nextDollar, nextRtsp)
			if (nextPos === -1) {
				this.buffer = Buffer.alloc(0)
				return
			}
			this.buffer = this.buffer.subarray(nextPos)
		}
	}

	_parseResponseHeaders(headerText) {
		const lines = headerText.split('\r\n')
		const statusLine = lines[0] || ''
		const statusMatch = /^RTSP\/\d+\.\d+\s+(\d+)/i.exec(statusLine)
		const statusCode = statusMatch ? Number(statusMatch[1]) : 0
		const headers = {}
		const wwwAuthenticate = []
		for (let i = 1; i < lines.length; i++) {
			const idx = lines[i].indexOf(':')
			if (idx === -1) continue
			const key = lines[i].slice(0, idx).trim().toLowerCase()
			const value = lines[i].slice(idx + 1).trim()
			if (key === 'www-authenticate') {
				wwwAuthenticate.push(value)
			}
			headers[key] = value
		}
		return { statusCode, headers, wwwAuthenticate }
	}

	_dispatchResponse(response) {
		const cseq = response.headers.cseq !== undefined ? Number(response.headers.cseq) : null
		let entry
		if (cseq !== null && this.pending.has(cseq)) {
			entry = this.pending.get(cseq)
			this.pending.delete(cseq)
		} else if (this.pending.size > 0) {
			const firstKey = this.pending.keys().next().value
			entry = this.pending.get(firstKey)
			this.pending.delete(firstKey)
		}
		if (entry) {
			clearTimeout(entry.timer)
			entry.resolve(response)
		}
	}

	_startKeepalive() {
		this._stopKeepalive()
		const intervalSecs = Math.max(10, Math.min(60, Math.floor(this.sessionTimeoutSecs / 2)))
		this.keepaliveTimer = setInterval(() => {
			if (this.closed || this.closing) return
			const headers = this.sessionId ? { Session: this.sessionId } : {}
			// Answers a new Digest challenge (expired nonce). Failures are ignored: a dead stream closes its socket or is
			// caught by DirectVideoStream's stall watchdog.
			this._requestWithAuth('OPTIONS', this.sessionControlUrl, headers).catch(() => {})
		}, intervalSecs * 1000)
		if (typeof this.keepaliveTimer.unref === 'function') this.keepaliveTimer.unref()
	}

	_stopKeepalive() {
		if (this.keepaliveTimer) {
			clearInterval(this.keepaliveTimer)
			this.keepaliveTimer = null
		}
	}

	_rejectAllPending(err) {
		for (const [, entry] of this.pending) {
			clearTimeout(entry.timer)
			entry.reject(err)
		}
		this.pending.clear()
	}

	/** Sends a best-effort RTSP TEARDOWN so the Vivint panel frees the stream slot, then closes the socket. */
	async teardown() {
		if (this.closed || this.closing) return
		this.closing = true
		this._stopKeepalive()
		if (this.sessionId && this.socket && !this.socket.destroyed) {
			try {
				await this._sendRequest('TEARDOWN', this.sessionControlUrl, { Session: this.sessionId }, TEARDOWN_TIMEOUT_MS)
			} catch (_) {
				// Ignore teardown timeout/errors; proceed to close socket
			}
		}
		this.destroy()
	}

	/** Immediately destroys the RTSP socket and clears all timers (used on Homebridge shutdown). */
	destroy() {
		this.closing = true
		this._stopKeepalive()
		this._rejectAllPending(new RtspError('RTSP client destroyed'))
		if (this.socket && !this.socket.destroyed) {
			try { this.socket.destroy() } catch (_) { /* ignore */ }
		}
		this.closed = true
	}
}

module.exports = {
	RtspClient,
	RtspError,
	UnsupportedCodecError,
	parseRtspUrl,
	parseDigestChallenge,
	buildDigestAuthHeader,
	resolveControlUrl,
	parseSdpVideoTrack,
}
