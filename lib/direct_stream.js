// Pure-JS RTSP -> SRTP direct H.264 video stream orchestrator.
//
// Bypasses FFmpeg entirely for live-view video: connects directly over RTSP/RTSPS TCP, repacketizes
// H.264 NALUs (injecting SPS+PPS before every IDR keyframe and enforcing HomeKit's negotiated MTU),
// encrypts directly to SRTP (AES_CM_128_HMAC_SHA1_80) with Node's built-in OpenSSL `crypto`,
// emits phase-locked RTCP Sender Reports and RTCP BYE, and optionally runs a decoupled audio-only
// FFmpeg process so audio decoder initialization never blocks or drops Keyframe #1 of video.

const dgram = require('dgram')
const { spawn } = require('child_process')
const { ffmpegTlsArgs } = require('./rtsp_tls.js')
const { RtspClient } = require('./rtsp_client.js')
const { H264RtpRepacketizer } = require('./h264_rtp.js')
const { SrtpSession, buildRtcpSenderReport, buildRtcpBye } = require('./srtp.js')

const DEFAULT_RTCP_INTERVAL_MS = 500
const MIN_RTCP_INTERVAL_MS = 500
const MAX_RTCP_INTERVAL_MS = 5000
const DEFAULT_AUDIO_KILL_GRACE_MS = 2000
const AUDIO_SAMPLE_RATES = [8, 16, 24]
// How long an established stream may stay silent before it is ended, and the number of checks that spans
const DEFAULT_STALL_TIMEOUT_MS = 15000
const STALL_CHECKS = 6

const RTSP_PROBESIZE = '131072'
const RTSP_ANALYZEDURATION = '500000'

/**
 * Pure FFmpeg argument builder for the decoupled audio-only SRTP stream of a live view.
 * Negotiates only the audio RTSP track (`-allowed_media_types audio`) so video flows independently in Node.js.
 */
function buildAudioOnlyStreamArgs({ rtspTransport = 'tcp', rtspUrl, request, session }) {
	const rawSampleRate = Number(request.audio && request.audio.sample_rate)
	const sampleRate = AUDIO_SAMPLE_RATES.includes(rawSampleRate) ? rawSampleRate : 16
	const rawAudioBitrate = Number(request.audio && request.audio.max_bit_rate)
	const audioBitrate = Number.isFinite(rawAudioBitrate) && rawAudioBitrate > 0 ? Math.round(rawAudioBitrate) : 24
	const rawChannels = Number(request.audio && request.audio.channel)
	const audioChannels = Number.isFinite(rawChannels) && rawChannels > 0 ? Math.round(rawChannels) : 1

	const args = [
		'-hide_banner',
		'-loglevel', 'error',
		'-rtsp_transport', rtspTransport,
		'-allowed_media_types', 'audio',
		'-probesize', RTSP_PROBESIZE,
		'-analyzeduration', RTSP_ANALYZEDURATION,
		'-fflags', '+discardcorrupt',
		'-flags', '+low_delay',
		...ffmpegTlsArgs(rtspUrl),
	]
	if (rtspTransport === 'tcp') {
		args.push('-reorder_queue_size', '0')
	}
	args.push(
		'-i', rtspUrl,
		'-map', '0:a:0',
		'-vn',
		'-sn',
		'-dn',
		'-codec:a', 'libfdk_aac',
		'-profile:a', 'aac_eld',
		'-flags', '+global_header',
		'-ar', `${sampleRate}k`,
		'-b:a', `${audioBitrate}k`,
		'-ac', String(audioChannels),
		'-payload_type', String(request.audio.pt),
		'-ssrc', String(session.audioSSRC),
		'-f', 'rtp',
		'-rtpflags', '+send_bye',
		'-srtp_out_suite', 'AES_CM_128_HMAC_SHA1_80',
		'-srtp_out_params', session.audioSRTP.toString('base64'),
		`srtp://${session.address}:${session.audioPort}?rtcpport=${session.audioPort}&localrtcpport=${session.returnAudioPort}&pkt_size=188`,
	)
	return args
}

/**
 * Manages one direct RTSP -> SRTP video session (+ optional decoupled audio-only FFmpeg).
 */
class DirectVideoStream {
	/**
	 * @param {object} opts
	 * @param {string} opts.cameraName
	 * @param {string} opts.sessionId
	 * @param {string} opts.rtspUrl
	 * @param {object} opts.request HomeKit START request
	 * @param {object} opts.session Prepared HomeKit session (address, ports, SSRCs, SRTP keys)
	 * @param {object} opts.log
	 * @param {(text: string) => string} [opts.redact]
	 * @param {boolean} [opts.withAudio=false]
	 * @param {string} [opts.ffmpegPath='ffmpeg']
	 * @param {'tcp'|'udp'} [opts.rtspTransport='tcp']
	 * @param {number} [opts.connectTimeoutMs]
	 * @param {number} [opts.stallTimeoutMs=15000] End the stream when no video arrives for this long after frame 1
	 * @param {number} [opts.streamKillGraceMs=2000]
	 * @param {() => Promise<string>} [opts.resolveUrl] Finds the URL when the stream starts, instead of `rtspUrl`
	 * @param {() => object} [opts.createClient] Replaces RtspClient, to read from a shared CameraFeed
	 * @param {() => Promise<{ url: string, close: () => void }>} [opts.openAudio] Where FFmpeg reads the audio, instead of `rtspUrl`
	 * @param {() => void} [opts.onFirstFrame]
	 * @param {(err?: Error, info?: { hadFirstFrame: boolean }) => void} [opts.onEnded] Called if the stream fails or ends unexpectedly
	 */
	constructor(opts) {
		this.cameraName = opts.cameraName || 'Camera'
		this.sessionId = opts.sessionId
		this.rtspUrl = opts.rtspUrl
		this.request = opts.request
		this.session = opts.session
		this.log = opts.log
		this.redact = opts.redact || ((s) => String(s))
		this.withAudio = Boolean(opts.withAudio && opts.request && opts.request.audio)
		this.ffmpegPath = opts.ffmpegPath || 'ffmpeg'
		this.rtspTransport = opts.rtspTransport || 'tcp'
		this.streamSource = opts.streamSource || 'unknown'
		this.prepareMs = Number.isFinite(opts.prepareMs) ? opts.prepareMs : null
		this.prepareToStartMs = Number.isFinite(opts.prepareToStartMs) ? opts.prepareToStartMs : null
		this.connectTimeoutMs = opts.connectTimeoutMs
		this.requestTimeoutMs = opts.requestTimeoutMs
		this.stallTimeoutMs = opts.stallTimeoutMs || DEFAULT_STALL_TIMEOUT_MS
		this.streamKillGraceMs = opts.streamKillGraceMs || DEFAULT_AUDIO_KILL_GRACE_MS
		this.resolveUrl = opts.resolveUrl
		this.createClient = opts.createClient
		this.openAudio = opts.openAudio
		this.audioInput = null
		this.onFirstFrame = opts.onFirstFrame || (() => {})
		this.onEnded = opts.onEnded || (() => {})

		this.udpSocket = null
		this.rtsp = null
		this.srtp = new SrtpSession(this.session.videoSRTP)
		this.repacketizer = null
		this.rtcpTimer = null
		this.stallTimer = null
		this.rtpSinceStallCheck = false
		this.audioProc = null
		this.audioKillTimer = null
		this.stopping = false
		this.stopped = false
		this.sentFirstFrame = false

		this.packetCount = 0
		this.octetCount = 0
		this.lastTimestamp = 0
		this.lastRtpWallMs = null
		this.videoPayloadType = null

		this.tStart = null
		this.udpBindMs = null
		this.firstRtpMs = null
		this.firstFrameMs = null
		this.rtcpSrCount = 0
		this.handshakeTiming = null
		this.metricsSummaryLogged = false
	}

	_logMetrics(msg) {
		if (this.log && typeof this.log.debug === 'function') this.log.debug(msg)
	}

	async start() {
		if (this.stopping || this.stopped) return
		this.tStart = Date.now()

		try {
			await this._bindUdpSocket()
			this.udpBindMs = Date.now() - this.tStart
			if (this.stopping || this.stopped) return

			if (this.resolveUrl) {
				this.rtspUrl = await this.resolveUrl()
				if (this.stopping || this.stopped) return
			}

			this.rtsp = this.createClient ? this.createClient() : new RtspClient(this.rtspUrl, {
				connectTimeoutMs: this.connectTimeoutMs,
				requestTimeoutMs: this.requestTimeoutMs,
				redact: this.redact,
			})

			this.rtsp.on('error', (err) => this._handleRtspFailure(err))
			this.rtsp.on('close', () => {
				if (!this.stopping && !this.stopped) {
					this._handleRtspFailure(new Error('RTSP stream closed unexpectedly'))
				}
			})

			// Initialize repacketizer and attach RTP listener BEFORE PLAY is sent so interleaved
			// Keyframe #1 packets arriving in the same TCP segment as PLAY 200 OK are never dropped.
			this.rtsp.once('track', (track) => {
				if (this.stopping || this.stopped) return
				this.videoPayloadType = track.payloadType
				const rawMtu = Number(this.request.video && this.request.video.mtu)
				const maxPacketSize = Number.isFinite(rawMtu) && rawMtu >= 188 ? Math.min(Math.floor(rawMtu), 1316) : 1316
				this.repacketizer = new H264RtpRepacketizer({
					ssrc: this.session.videoSSRC,
					payloadType: this.request.video.pt,
					maxPacketSize,
					sps: track.sps,
					pps: track.pps,
				})
			})
			this.rtsp.on('rtp', (rawRtp) => this._onRtpPacket(rawRtp))

			const track = await this.rtsp.start()
			if (this.stopping || this.stopped) return

			this.handshakeTiming = track.timing || null
			const t = track.timing || {}
			const tracksStr = Array.isArray(track.tracksSummary) ? track.tracksSummary.join(',') : `video:${track.payloadType}/H264/90000`
			const serverPart = track.server ? ` server="${this.redact(track.server)}"` : ''
			const fmtpPart = track.fmtp ? ` fmtp="${this.redact(track.fmtp)}"` : ''
			const audioFmtpPart = track.audioFmtp ? ` audioFmtp="${this.redact(track.audioFmtp)}"` : ''
			this._logMetrics(
				`[${this.cameraName}] [StreamMetrics] [direct] session=${this.sessionId} sdp${serverPart} ` +
				`tracks=[${tracksStr}] sdpSps=${track.sps ? 'yes' : 'no'} sdpPps=${track.pps ? 'yes' : 'no'}` +
				`${fmtpPart}${audioFmtpPart} auth=${t.authType || 'none'} ` +
				`handshakeMs=${t.totalHandshakeMs ?? 'n/a'} ` +
				`(udpBind=${this.udpBindMs ?? 'n/a'}ms connect=${t.connectMs ?? 'n/a'}ms describe=${t.describeMs ?? 'n/a'}ms setup=${t.setupMs ?? 'n/a'}ms play=${t.playMs ?? 'n/a'}ms) ` +
				`source=${this.streamSource} url=${this.redact(this.rtspUrl)}`
			)

			if (this.withAudio && track.hasAudioTrack !== false) {
				await this._startAudioFfmpeg()
			}
		} catch (err) {
			if (this.stopping || this.stopped) return
			this._handleRtspFailure(err)
		}
	}

	_bindUdpSocket() {
		const isIpv6 = typeof this.session.address === 'string' && this.session.address.includes(':')
		const socketType = isIpv6 ? 'udp6' : 'udp4'

		const tryBind = (port) => new Promise((resolve, reject) => {
			const sock = dgram.createSocket(socketType)
			sock.once('error', (err) => {
				try { sock.close() } catch (_) { /* ignore */ }
				reject(err)
			})
			sock.bind(port, () => {
				sock.removeAllListeners('error')
				resolve(sock)
			})
		})

		return tryBind(this.session.returnVideoPort)
			.catch(() => tryBind(0))
			.then((sock) => {
				if (this.stopping || this.stopped) {
					try { sock.close() } catch (_) { /* ignore */ }
					return
				}
				this.udpSocket = sock
				try { sock.setSendBufferSize(1024 * 1024) } catch (_) { /* ignore OS buffer limits */ }
				sock.on('error', (err) => {
					this.log.debug(`[${this.cameraName}] [Direct] UDP socket error:`, this.redact(err.message))
				})
				sock.on('message', (msg) => {
					// Inbound HomeKit SRTCP Receiver Reports / keepalives
					try {
						this.srtp.decryptSrtcp(msg)
					} catch (_) {
						// Ignore malformed or non-SRTCP packets
					}
				})
			})
	}

	_onRtpPacket(rawRtp) {
		if (this.stopping || this.stopped || !this.repacketizer || !this.udpSocket) return
		this.rtpSinceStallCheck = true
		if (this.firstRtpMs === null && this.tStart !== null) {
			this.firstRtpMs = Date.now() - this.tStart
		}
		const packets = this.repacketizer.pushRtp(rawRtp, this.videoPayloadType)
		if (packets.length === 0) return

		for (const item of packets) {
			const encrypted = this.srtp.encryptRtp(item.packet)
			try {
				this.udpSocket.send(encrypted, this.session.videoPort, this.session.address)
			} catch (err) {
				this.log.debug(`[${this.cameraName}] [Direct] UDP send failed:`, this.redact(err.message))
				return
			}
			this.packetCount = (this.packetCount + 1) >>> 0
			this.octetCount = (this.octetCount + item.payloadLength) >>> 0
			this.lastTimestamp = item.timestamp >>> 0
			this.lastRtpWallMs = Date.now()

			if (!this.sentFirstFrame) {
				this.sentFirstFrame = true
				this.firstFrameMs = this.tStart !== null ? Date.now() - this.tStart : 0
				const repStats = this.repacketizer.getStats()
				const preIdrWaitMs = this.firstRtpMs !== null ? Math.max(0, this.firstFrameMs - this.firstRtpMs) : 0
				const prepPart = this.prepareMs !== null ? ` prepare=${this.prepareMs}ms` : ''
				const gapPart = this.prepareToStartMs !== null ? ` prepareToStart=${this.prepareToStartMs}ms` : ''
				this._logMetrics(
					`[${this.cameraName}] [StreamMetrics] [direct] session=${this.sessionId} ` +
					`firstFrameMs=${this.firstFrameMs} (firstRtp=${this.firstRtpMs ?? 'n/a'}ms preIdrWait=${preIdrWaitMs}ms ` +
					`skippedPreIdr=${repStats.skippedPreIdrNalus}${prepPart}${gapPart}) ` +
					`source=${this.streamSource} audio=${this.withAudio ? 'yes' : 'no'}`
				)
				this._sendRtcpSr()
				this._startRtcpTimer()
				this._startStallTimer()
				this.onFirstFrame()
			}
		}
	}

	_sendRtcpSr() {
		if (this.stopping || this.stopped || !this.udpSocket || !this.sentFirstFrame) return
		try {
			const nowMs = Date.now()
			// Extrapolate the 90 kHz video RTP clock from the last packet's arrival time so NTP<->RTP
			// mapping stays phase-locked instead of oscillating with the 500 ms RTCP timer phase.
			const elapsedMs = this.lastRtpWallMs !== null ? Math.min(2000, Math.max(0, nowMs - this.lastRtpWallMs)) : 0
			const extrapolatedTs = (this.lastTimestamp + Math.round(elapsedMs * 90)) >>> 0
			const sr = buildRtcpSenderReport({
				ssrc: this.session.videoSSRC,
				rtpTimestamp: extrapolatedTs,
				packetCount: this.packetCount,
				octetCount: this.octetCount,
				nowMs,
			})
			const srtcp = this.srtp.encryptSrtcp(sr)
			this.udpSocket.send(srtcp, this.session.videoPort, this.session.address)
			this.rtcpSrCount++
		} catch (err) {
			this.log.debug(`[${this.cameraName}] [Direct] RTCP SR send failed:`, this.redact(err.message))
		}
	}

	_startRtcpTimer() {
		if (this.rtcpTimer) return
		const reqSecs = Number(this.request.video && this.request.video.rtcp_interval)
		const intervalMs = Number.isFinite(reqSecs) && reqSecs > 0
			? Math.min(MAX_RTCP_INTERVAL_MS, Math.max(MIN_RTCP_INTERVAL_MS, Math.round(reqSecs * 1000)))
			: DEFAULT_RTCP_INTERVAL_MS
		this.rtcpTimer = setInterval(() => this._sendRtcpSr(), intervalMs)
		if (typeof this.rtcpTimer.unref === 'function') this.rtcpTimer.unref()
	}

	/**
	 * Ends the stream when the camera goes silent while the connection stays open, so its HomeKit stream slot is freed.
	 * Counts consecutive silent checks instead of comparing timestamps: after Node itself was blocked, packets that
	 * already arrived are only read after this timer has run, and must not look like a silent camera.
	 */
	_startStallTimer() {
		if (this.stallTimer) return
		let silentChecks = 0
		this.stallTimer = setInterval(() => {
			silentChecks = this.rtpSinceStallCheck ? 0 : silentChecks + 1
			this.rtpSinceStallCheck = false
			if (silentChecks >= STALL_CHECKS) {
				this._handleRtspFailure(new Error(`no video received for ${Math.round(this.stallTimeoutMs / 1000)}s`))
			}
		}, this.stallTimeoutMs / STALL_CHECKS)
		if (typeof this.stallTimer.unref === 'function') this.stallTimer.unref()
	}

	_closeAudioInput() {
		if (this.audioInput) this.audioInput.close()
		this.audioInput = null
	}

	async _startAudioFfmpeg() {
		try {
			if (this.openAudio) {
				const input = await this.openAudio()
				if (this.stopping || this.stopped) return input.close()
				this.audioInput = input
			}
			const args = buildAudioOnlyStreamArgs({
				rtspTransport: this.audioInput ? 'tcp' : this.rtspTransport,
				rtspUrl: this.audioInput ? this.audioInput.url : this.rtspUrl,
				request: this.request,
				session: this.session,
			})
			this.log.debug(`[Direct audio] ${this.redact([this.ffmpegPath, ...args].join(' '))}`)
			const proc = spawn(this.ffmpegPath, args, { env: process.env })
			this.audioProc = proc
			proc.stderr.on('data', (d) => this.log.debug('[Direct audio] ' + this.redact(String(d))))
			proc.on('error', (err) => {
				this.log.debug(`[${this.cameraName}] [Direct] Audio ffmpeg could not start (video continues):`, this.redact(err.message))
				if (this.audioProc === proc) this.audioProc = null
			})
			proc.on('close', (code, signal) => {
				clearTimeout(this.audioKillTimer)
				this.audioKillTimer = null
				if (this.audioProc === proc) this.audioProc = null
				this._closeAudioInput()
				if (!this.stopping && !this.stopped) {
					const how = signal ? `signal ${signal}` : `code ${code}`
					this.log.debug(`[${this.cameraName}] [Direct] Audio ffmpeg exited (${how}); video stream continues`)
				}
			})
		} catch (err) {
			this.log.debug(`[${this.cameraName}] [Direct] Audio ffmpeg spawn failed (video continues):`, this.redact(err.message))
		}
	}

	_stopAudioFfmpeg(immediate = false) {
		const proc = this.audioProc
		if (!proc) return
		const running = proc.exitCode === null && proc.signalCode === null
		if (!running) {
			clearTimeout(this.audioKillTimer)
			this.audioKillTimer = null
			this.audioProc = null
			return
		}
		if (immediate) {
			clearTimeout(this.audioKillTimer)
			this.audioKillTimer = null
			try { proc.kill('SIGKILL') } catch (_) { /* ignore */ }
			this.audioProc = null
			return
		}
		try { proc.kill('SIGTERM') } catch (_) { /* ignore */ }
		if (!this.audioKillTimer) {
			this.audioKillTimer = setTimeout(() => {
				this.audioKillTimer = null
				if (proc.exitCode === null && proc.signalCode === null) {
					try { proc.kill('SIGKILL') } catch (_) { /* ignore */ }
				}
			}, this.streamKillGraceMs)
			if (typeof this.audioKillTimer.unref === 'function') this.audioKillTimer.unref()
		}
	}

	_logSummary(reason) {
		if (this.metricsSummaryLogged || this.tStart === null) return
		this.metricsSummaryLogged = true
		const durationMs = Date.now() - this.tStart
		const s = this.repacketizer
			? this.repacketizer.getStats()
			: {
				idrFrames: 0,
				nonIdrFrames: 0,
				avgGopMs: null,
				maxInputRtpSize: 0,
				maxOutputRtpSize: 0,
				skippedPreIdrNalus: 0,
				droppedOrphanFua: 0,
				inbandSps: 0,
				inbandPps: 0,
			}
		this._logMetrics(
			`[${this.cameraName}] [StreamMetrics] [direct] session=${this.sessionId} ended=${this.redact(reason)} ` +
			`durationMs=${durationMs} firstFrameMs=${this.firstFrameMs ?? 'none'} firstRtpMs=${this.firstRtpMs ?? 'none'} ` +
			`idrFrames=${s.idrFrames} nonIdrFrames=${s.nonIdrFrames} avgGopMs=${s.avgGopMs ?? 'n/a'} ` +
			`srtpPkts=${this.packetCount} srtpBytes=${this.octetCount} ` +
			`maxInRtp=${s.maxInputRtpSize}B maxOutRtp=${s.maxOutputRtpSize}B rtcpSr=${this.rtcpSrCount} ` +
			`skippedPreIdr=${s.skippedPreIdrNalus} orphanFua=${s.droppedOrphanFua} ` +
			`inbandSps=${s.inbandSps} inbandPps=${s.inbandPps}`
		)
	}

	_handleRtspFailure(err) {
		if (this.stopping || this.stopped) return
		const hadFirstFrame = this.sentFirstFrame
		const reason = `error(${err && err.message ? err.message : 'unknown'})`
		this.stop(true, reason)
		this.onEnded(err, { hadFirstFrame })
	}

	/** Stops RTSP, sends RTCP BYE, closes UDP socket, and stops any decoupled audio FFmpeg. */
	stop(immediate = false, reason = 'stopped') {
		if (this.stopped) return
		this.stopping = true
		this._logSummary(reason)
		if (this.rtcpTimer) {
			clearInterval(this.rtcpTimer)
			this.rtcpTimer = null
		}
		clearInterval(this.stallTimer)
		this.stallTimer = null

		if (this.udpSocket) {
			const sock = this.udpSocket
			this.udpSocket = null
			if (this.sentFirstFrame && !immediate) {
				try {
					const bye = buildRtcpBye(this.session.videoSSRC)
					const srtcp = this.srtp.encryptSrtcp(bye)
					sock.send(srtcp, this.session.videoPort, this.session.address, () => {
						try { sock.close() } catch (_) { /* ignore */ }
					})
				} catch (_) {
					try { sock.close() } catch (_) { /* ignore */ }
				}
			} else {
				try { sock.close() } catch (_) { /* ignore */ }
			}
		}

		this._stopAudioFfmpeg(immediate)
		this._closeAudioInput()

		if (this.rtsp) {
			const rtsp = this.rtsp
			if (immediate) {
				this.rtsp = null
				rtsp.destroy()
			} else {
				rtsp.teardown()
					.catch(() => {})
					.finally(() => {
						if (this.rtsp === rtsp) this.rtsp = null
					})
			}
		}

		this.stopped = true
	}

	/** Forces immediate kill of any audio FFmpeg or RTSP teardown socket still exiting (Homebridge shutdown). */
	forceKill() {
		this.stop(true)
		this._stopAudioFfmpeg(true)
		if (this.rtsp) {
			const rtsp = this.rtsp
			this.rtsp = null
			rtsp.destroy()
		}
	}
}

module.exports = {
	DirectVideoStream,
	buildAudioOnlyStreamArgs,
}
