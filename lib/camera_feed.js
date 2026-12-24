// One shared RTSP connection per camera stream, with a keyframe buffer (camera Phase 3, opt-in).
//
// A CameraFeed connects once to the camera and keeps the last few seconds of RTP packets, starting at a keyframe. Live
// view (FeedClient), snapshots (latestFrame) and recordings (rtsp_restream.js) read from it, so opening them needs no new
// connection and no wait for the next keyframe. A feed is open while something uses it, for a while after activity
// ("warm"), or all the time ("persistent", `prebufferCameraIds`).

const { EventEmitter } = require('events')
const { RtspClient } = require('./rtsp_client.js')
const {
	H264RtpRepacketizer,
	parseRtpPacket,
	splitAnnexBIfPresent,
	unpackStapA,
	NAL_TYPE_IDR,
	NAL_TYPE_NON_IDR,
	NAL_TYPE_STAP_A,
	NAL_TYPE_FU_A,
} = require('./h264_rtp.js')

const RTP_HEADER_SIZE = 12
const START_CODE = Buffer.from([0, 0, 0, 1])

// HomeKit Secure Video wants 4 s from before the motion. The buffer starts at a keyframe, so it holds up to one keyframe
// interval more than this.
const PREBUFFER_MS = 4500
const MAX_BUFFER_BYTES = 24 * 1024 * 1024

// Feeds that are only kept warm and used by nobody, per Vivint system: the panel can serve a limited number of streams
const MAX_IDLE_WARM_FEEDS = 3
const WARM_PRIORITY = { snapshot: 0, motion: 1, ring: 2 }

const DEFAULT_TIMINGS = { retryMinMs: 5000, retryMaxMs: 300000, stallMs: 15000, connectMs: 15000 }

// Live view starts with everything since the last keyframe. It is sent in small groups (about 65 Mbit/s) so the burst
// isn't lost on Wi-Fi, and its frames get timestamps 2 ms apart so the player catches up instead of lagging behind.
const REPLAY_PACKETS_PER_TICK = 32
const REPLAY_TICK_MS = 5
const REPLAY_FRAME_TICKS = 180

const groups = new WeakMap() // group object (the Vivint API client) -> Set<CameraFeed>

function containsIdr(payload) {
	const type = payload[0] & 0x1f
	const isIdr = (nalu) => nalu.length > 0 && (nalu[0] & 0x1f) === NAL_TYPE_IDR
	if (type === NAL_TYPE_IDR) return true
	if (type === NAL_TYPE_STAP_A) return unpackStapA(payload).some(isIdr)
	if (type === NAL_TYPE_FU_A) return payload.length > 2 && (payload[1] & 0x80) !== 0 && (payload[1] & 0x1f) === NAL_TYPE_IDR
	// Some cameras put SPS, PPS and the keyframe in one unit
	if (type >= 6 && type <= 8) return splitAnnexBIfPresent(payload).some(isIdr)
	return false
}

/** Reads { ntpMs, rtp } from an RTCP packet that starts with a Sender Report, or null. */
function parseSenderReport(rtcp) {
	if (rtcp.length < 28 || rtcp[1] !== 200) return null
	const ntpMs = rtcp.readUInt32BE(8) * 1000 + (rtcp.readUInt32BE(12) / 0x100000000) * 1000
	return ntpMs > 0 ? { ntpMs, rtp: rtcp.readUInt32BE(16) } : null
}

class CameraFeed extends EventEmitter {
	/**
	 * @param {object} opts
	 * @param {string} opts.name for the log
	 * @param {() => (string|undefined|Promise<string|undefined>)} opts.getUrl called for every connection
	 * @param {(err: Error) => void} [opts.onConnectFailed] the connection failed or ended without any video
	 * @param {boolean} [opts.withAudio]
	 * @param {object} opts.group feeds of one group share the limit of idle warm feeds
	 */
	constructor({ name, log, redact = String, getUrl, onConnectFailed = () => {}, withAudio = false, group, timings }) {
		super()
		this.setMaxListeners(0)
		this.name = name
		this.log = log
		this.redact = redact
		this.getUrl = getUrl
		this.onConnectFailed = onConnectFailed
		this.withAudio = withAudio
		this.timings = { ...DEFAULT_TIMINGS, ...timings }
		this.users = 0
		this.warmUntil = 0
		this.priority = 0
		this.persistent = false
		this.destroyed = false
		this.opening = null
		this.client = null
		this.track = null
		this.retryMs = this.timings.retryMinMs
		if (!groups.has(group)) groups.set(group, new Set())
		this.group = groups.get(group)
		this.group.add(this)
		this._clearBuffer()
	}

	get isOpen() {
		return Boolean(this.client && this.track)
	}

	get hasAudio() {
		return Boolean(this.track && this.track.audio && this.track.audio.active)
	}

	/** Keeps the feed open until the returned function is called. */
	acquire() {
		this.users++
		let released = false
		return () => {
			if (released) return
			released = true
			this.users--
			this._settle()
		}
	}

	/** Opens the feed and keeps it open for `ms` after the last call. */
	warm(ms, reason = 'snapshot') {
		if (this.destroyed) return
		const priority = WARM_PRIORITY[reason] || 0
		this.priority = this.warmUntil > Date.now() ? Math.max(this.priority, priority) : priority
		this.warmUntil = Math.max(this.warmUntil, Date.now() + ms)
		this._settle()
		if (this.warmUntil === 0) return // over the limit
		this.open().catch((err) => this.log.debug(`[${this.name}] [Feed] Could not warm up:`, this.redact(err.message)))
	}

	/** Keeps the feed open all the time, reconnecting when it fails. */
	setPersistent() {
		this.persistent = true
		this.open().catch(() => {}) // _connect logs it and schedules the next attempt
	}

	/** Connects if needed. Resolves with the track once packets can arrive; rejects if the connection fails. */
	open() {
		if (this.destroyed) return Promise.reject(new Error('Camera feed closed'))
		if (!this.opening) {
			const attempt = this._connect()
			this.opening = attempt
			attempt.catch(() => { if (this.opening === attempt) this.opening = null })
		}
		return this.opening
	}

	async _connect() {
		const generation = {}
		this.generation = generation
		const startedAt = Date.now()
		clearTimeout(this.retryTimer)
		this.retryTimer = null
		let client
		try {
			const url = await this.getUrl()
			if (!url) throw new Error('No stream URL for this camera')
			if (this.generation !== generation) throw new Error('Camera feed closed')
			client = new RtspClient(url, {
				connectTimeoutMs: this.timings.connectMs,
				requestTimeoutMs: this.timings.connectMs,
				redact: this.redact,
				withAudio: this.withAudio,
			})
			this._clearBuffer()
			this.client = client
			this.track = null
			let track = null
			client.once('track', (t) => { track = t })
			client.on('rtp', (rtp) => { if (this.client === client && track) this._onVideo(rtp, track) })
			client.on('audioRtp', (rtp) => { if (this.client === client) this._push('audio', rtp, rtp.readUInt32BE(4)) })
			client.on('rtcp', (rtcp) => this._onRtcp(client, 'video', rtcp))
			client.on('audioRtcp', (rtcp) => this._onRtcp(client, 'audio', rtcp))
			client.on('error', (err) => this._drop(client, err))
			client.on('close', () => this._drop(client, new Error('RTSP stream closed unexpectedly')))

			const started = await client.start()
			if (this.client !== client) throw new Error('Camera feed closed')
			if (client.closed) throw new Error('RTSP stream closed unexpectedly')
			this.track = started
			this._startStallTimer(client)
			this.log.debug(`[${this.name}] [Feed] Connected in ${Date.now() - startedAt}ms (audio: ${this.hasAudio ? 'yes' : 'no'})`)
			return started
		} catch (err) {
			if (client) {
				if (this.client === client) this.client = null
				client.destroy()
			}
			if (this.generation === generation && !this.destroyed) {
				this.log.debug(`[${this.name}] [Feed] Could not connect:`, this.redact(err.message))
				this.onConnectFailed(err)
				this._scheduleRetry()
			}
			throw err
		}
	}

	_scheduleRetry() {
		if (!this.persistent || this.destroyed || this.retryTimer) return
		this.retryTimer = setTimeout(() => {
			this.retryTimer = null
			this.open().catch(() => {})
		}, this.retryMs)
		if (typeof this.retryTimer.unref === 'function') this.retryTimer.unref()
		this.retryMs = Math.min(this.retryMs * 2, this.timings.retryMaxMs)
	}

	/** An established connection failed. */
	_drop(client, err) {
		if (this.client !== client || !this.track) return // start() reports failures while connecting
		this.log.debug(`[${this.name}] [Feed] Connection lost:`, this.redact(err.message))
		const hadVideo = this.hadVideo
		this._disconnect(true)
		if (!hadVideo) this.onConnectFailed(err) // connected, but useless
		this.emit('down', err)
		this._scheduleRetry()
	}

	_disconnect(immediate) {
		const client = this.client
		this.generation = null
		this.client = null
		this.track = null
		this.opening = null
		clearInterval(this.stallTimer)
		this._clearBuffer()
		if (!client) return
		if (immediate) client.destroy()
		else client.teardown().catch(() => {})
	}

	/** Closes the feed when nothing needs it any more, and applies the limit of idle warm feeds. */
	_settle() {
		clearTimeout(this.idleTimer)
		if (this.destroyed || this.persistent || this.users > 0) return
		const now = Date.now()
		if (this.warmUntil > now) {
			const idle = [...this.group].filter((f) => !f.persistent && f.users === 0 && f.warmUntil > now)
				.sort((a, b) => a.priority - b.priority || a.warmUntil - b.warmUntil)
			idle.slice(0, Math.max(0, idle.length - MAX_IDLE_WARM_FEEDS)).forEach((f) => {
				f.log.debug(`[${f.name}] [Feed] Too many warm cameras; closing this one`)
				f._closeIdle()
			})
			if (this.warmUntil === 0) return
			this.idleTimer = setTimeout(() => this._settle(), this.warmUntil - now + 1)
			if (typeof this.idleTimer.unref === 'function') this.idleTimer.unref()
			return
		}
		this._closeIdle()
	}

	_closeIdle() {
		clearTimeout(this.idleTimer)
		this.warmUntil = 0
		if (this.client || this.opening) this._disconnect(false)
	}

	/** Counts silent checks instead of comparing times, see DirectVideoStream._startStallTimer. */
	_startStallTimer(client) {
		const checks = 6
		let silent = 0
		clearInterval(this.stallTimer)
		this.stallTimer = setInterval(() => {
			silent = this.sawPacket ? 0 : silent + 1
			this.sawPacket = false
			if (silent >= checks) this._drop(client, new Error(`no video received for ${Math.round(this.timings.stallMs / 1000)}s`))
		}, this.timings.stallMs / checks)
		if (typeof this.stallTimer.unref === 'function') this.stallTimer.unref()
	}

	// ---- buffer ----

	_clearBuffer() {
		this.packets = []
		this.base = 0 // absolute index of packets[0]
		this.bytes = 0
		this.gopStarts = [] // absolute indexes
		this.frameTs = null
		this.frameStart = 0
		this.senderReports = {}
		this.sawPacket = false
		this.hadVideo = false
	}

	_onRtcp(client, kind, rtcp) {
		if (this.client !== client) return
		const report = parseSenderReport(rtcp)
		if (report) this.senderReports[kind] = report
	}

	_onVideo(raw, track) {
		const rtp = parseRtpPacket(raw)
		if (!rtp || rtp.payloadType !== track.payloadType) return
		this.sawPacket = true
		if (!this.hadVideo) {
			this.hadVideo = true
			this.retryMs = this.timings.retryMinMs
		}
		if (rtp.timestamp !== this.frameTs) {
			this.frameTs = rtp.timestamp
			this.frameStart = this.base + this.packets.length
		}
		if (containsIdr(rtp.payload) && this.gopStarts[this.gopStarts.length - 1] !== this.frameStart) {
			this.gopStarts.push(this.frameStart)
			this._trim()
		}
		this._push('video', raw, rtp.timestamp, rtp.marker)
		// Nothing before the first keyframe can be decoded
		if (this.gopStarts.length === 0) this._dropUntil(this.frameStart)
	}

	_push(kind, raw, ts, marker = false) {
		// A copy: the client's packets are views into much larger network buffers
		const entry = { kind, rtp: Buffer.from(raw), ts, marker, at: Date.now() }
		if (kind === 'video' || this.gopStarts.length > 0) {
			this.packets.push(entry)
			this.bytes += entry.rtp.length
			if (this.bytes > MAX_BUFFER_BYTES) {
				if (this.gopStarts.length > 1) this._dropUntil(this.gopStarts[1])
				else {
					this.gopStarts = []
					this._dropUntil(this.base + this.packets.length)
				}
			}
		}
		this.emit('packet', entry)
	}

	_trim() {
		const limit = Date.now() - PREBUFFER_MS
		while (this.gopStarts.length > 1) {
			const next = this.packets[this.gopStarts[1] - this.base]
			if (!next || next.at > limit) return
			this._dropUntil(this.gopStarts[1])
		}
	}

	_dropUntil(index) {
		const count = index - this.base
		if (count <= 0) return
		this.packets.splice(0, count).forEach((p) => { this.bytes -= p.rtp.length })
		this.base = index
		while (this.gopStarts.length > 0 && this.gopStarts[0] < index) this.gopStarts.shift()
	}

	/** Buffered packets from the last keyframe ('latest') or the oldest one ('full'). Empty before the first keyframe. */
	replay(mode = 'latest') {
		if (this.gopStarts.length === 0) return []
		const start = mode === 'full' ? this.gopStarts[0] : this.gopStarts[this.gopStarts.length - 1]
		return this.packets.slice(start - this.base)
	}

	/**
	 * Matching points { ntpMs, rtp } on the clocks of both tracks: from the camera's own RTCP reports, or from the arrival
	 * times when it doesn't send them for both.
	 */
	clocks() {
		const { video, audio } = this.senderReports
		if (video && (audio || !this.hasAudio)) return { video, audio }
		const latest = (kind) => {
			for (let i = this.packets.length - 1; i >= 0; i--) {
				if (this.packets[i].kind === kind) return { ntpMs: this.packets[i].at, rtp: this.packets[i].ts }
			}
			return undefined
		}
		return { video: latest('video'), audio: latest('audio') }
	}

	/**
	 * The newest complete picture as H.264 for a decoder: `h264` starts at its keyframe and has `frames` pictures, the last
	 * of which is the newest. Waits up to `waitMs` for the first keyframe. The feed must be acquired.
	 */
	async latestFrame(waitMs) {
		const track = await this.open()
		const build = () => {
			const video = this.replay('latest').filter((p) => p.kind === 'video')
			const end = video.map((p) => p.marker).lastIndexOf(true)
			if (end === -1) return null
			const unpacker = new H264RtpRepacketizer({ ssrc: 0, payloadType: 96, maxPacketSize: MAX_BUFFER_BYTES, sps: track.sps, pps: track.pps })
			const chunks = []
			const frames = new Set()
			video.slice(0, end + 1).forEach((p) => unpacker.pushRtp(p.rtp).forEach(({ packet, timestamp }) => {
				const nalu = packet.subarray(RTP_HEADER_SIZE)
				const type = nalu[0] & 0x1f
				if (type === NAL_TYPE_IDR || type === NAL_TYPE_NON_IDR) frames.add(timestamp)
				chunks.push(START_CODE, nalu)
			}))
			return frames.size > 0 ? { h264: Buffer.concat(chunks), frames: frames.size } : null
		}
		const ready = build()
		if (ready) return ready
		return await new Promise((resolve, reject) => {
			const finish = (err, frame) => {
				clearTimeout(timer)
				this.removeListener('packet', onPacket)
				this.removeListener('down', finish)
				if (err) reject(err)
				else resolve(frame)
			}
			const onPacket = (p) => {
				const frame = p.kind === 'video' && p.marker && build()
				if (frame) finish(null, frame)
			}
			const timer = setTimeout(() => finish(new Error('No keyframe from the camera in time')), waitMs)
			this.on('packet', onPacket)
			this.on('down', finish)
		})
	}

	/** Homebridge shutdown. */
	destroy() {
		if (this.destroyed) return
		this.destroyed = true
		clearTimeout(this.idleTimer)
		clearTimeout(this.retryTimer)
		this._disconnect(true)
		this.group.delete(this)
		this.emit('down', new Error('Camera feed closed'))
	}
}

/** Reads a CameraFeed through the part of RtspClient's interface that DirectVideoStream uses. */
class FeedClient extends EventEmitter {
	constructor(feed) {
		super()
		this.feed = feed
		this.queue = []
		this.closed = false
		this.release = null
		this.onPacket = (p) => {
			if (p.kind !== 'video') return
			if (this.queue.length > 0) this.queue.push(p.rtp)
			else this.emit('rtp', p.rtp)
		}
		this.onDown = (err) => {
			this.destroy()
			this.emit('error', err)
		}
	}

	async start() {
		const startedAt = Date.now()
		this.release = this.feed.acquire()
		if (this.closed) this.destroy()
		let track
		try {
			track = await this.feed.open()
		} catch (err) {
			this.destroy()
			throw err
		}
		if (this.closed) throw new Error('Camera feed closed')
		this.emit('track', track)
		this.queue = FeedClient.catchUp(this.feed.replay('latest').filter((p) => p.kind === 'video'))
		this.feed.on('packet', this.onPacket)
		this.feed.on('down', this.onDown)
		this._pump()
		return { ...track, timing: { totalHandshakeMs: Date.now() - startedAt, authType: 'shared' } }
	}

	/** Copies of the packets with the frames before the last one moved right up to it, see REPLAY_FRAME_TICKS. */
	static catchUp(packets) {
		if (packets.length === 0) return []
		const frames = [...new Set(packets.map((p) => p.ts))]
		const last = frames[frames.length - 1]
		const moved = new Map(frames.map((ts, i) => {
			const behind = Math.min((frames.length - 1 - i) * REPLAY_FRAME_TICKS, (last - ts) >>> 0)
			return [ts, (last - behind) >>> 0]
		}))
		return packets.map((p) => {
			const rtp = Buffer.from(p.rtp)
			rtp.writeUInt32BE(moved.get(p.ts), 4)
			return rtp
		})
	}

	_pump() {
		if (this.closed) return
		for (let i = 0; i < REPLAY_PACKETS_PER_TICK && this.queue.length > 0 && !this.closed; i++) this.emit('rtp', this.queue.shift())
		if (this.queue.length > 0 && !this.closed) this.pumpTimer = setTimeout(() => this._pump(), REPLAY_TICK_MS)
	}

	async teardown() {
		this.destroy()
	}

	destroy() {
		this.closed = true
		clearTimeout(this.pumpTimer)
		this.queue = []
		this.feed.removeListener('packet', this.onPacket)
		this.feed.removeListener('down', this.onDown)
		if (this.release) this.release()
		this.release = null
	}
}

module.exports = { CameraFeed, FeedClient, containsIdr, parseSenderReport, MAX_IDLE_WARM_FEEDS, PREBUFFER_MS }
