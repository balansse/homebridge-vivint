// Pure-JS RTSP -> SRTP direct H.264 video stream orchestrator (Phase 4 opt-in).
//
// Bypasses FFmpeg entirely for video: connects directly over RTSP/RTSPS TCP, repacketizes
// H.264 NALUs (injecting SPS+PPS before every IDR keyframe and enforcing HomeKit's negotiated MTU),
// encrypts directly to SRTP (AES_CM_128_HMAC_SHA1_80) with Node's built-in OpenSSL `crypto`,
// emits RTCP Sender Reports and RTCP BYE, and optionally runs a decoupled audio-only FFmpeg
// process so audio decoder initialization never blocks or drops Keyframe #1 of video.

const dgram = require('dgram')
const { spawn } = require('child_process')
const { RtspClient } = require('./rtsp_client.js')
const { H264RtpRepacketizer } = require('./h264_rtp.js')
const { SrtpSession, buildRtcpSenderReport, buildRtcpBye } = require('./srtp.js')

const DEFAULT_RTCP_INTERVAL_MS = 500
const MIN_RTCP_INTERVAL_MS = 500
const MAX_RTCP_INTERVAL_MS = 5000
const DEFAULT_AUDIO_KILL_GRACE_MS = 2000
const AUDIO_SAMPLE_RATES = [8, 16, 24]
const RTSP_PROBESIZE = '131072'
const RTSP_ANALYZEDURATION = '500000'

/**
 * Pure FFmpeg argument builder for the decoupled audio-only SRTP stream in `direct` mode.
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
 * Manages one opt-in direct RTSP -> SRTP video session (+ optional decoupled audio-only FFmpeg).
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
	 * @param {number} [opts.streamKillGraceMs=2000]
	 * @param {() => void} [opts.onFirstFrame]
	 * @param {(err: Error) => void} [opts.onFallbackNeeded] Called if direct mode fails before sending frame 1
	 * @param {(err?: Error) => void} [opts.onEnded] Called if stream ends unexpectedly after frame 1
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
		this.connectTimeoutMs = opts.connectTimeoutMs
		this.streamKillGraceMs = opts.streamKillGraceMs || DEFAULT_AUDIO_KILL_GRACE_MS
		this.onFirstFrame = opts.onFirstFrame || (() => {})
		this.onFallbackNeeded = opts.onFallbackNeeded || (() => {})
		this.onEnded = opts.onEnded || (() => {})

		this.udpSocket = null
		this.rtsp = null
		this.srtp = new SrtpSession(this.session.videoSRTP)
		this.repacketizer = null
		this.rtcpTimer = null
		this.audioProc = null
		this.audioKillTimer = null
		this.stopping = false
		this.stopped = false
		this.sentFirstFrame = false

		this.packetCount = 0
		this.octetCount = 0
		this.lastTimestamp = 0
		this.videoPayloadType = null
	}

	async start() {
		if (this.stopping || this.stopped) return

		try {
			await this._bindUdpSocket()
			if (this.stopping || this.stopped) return

			this.rtsp = new RtspClient(this.rtspUrl, {
				connectTimeoutMs: this.connectTimeoutMs,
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

			this.log.debug(
				`[${this.cameraName}] [Direct] RTSP PLAY started for session ${this.sessionId} ` +
				`(H264 pt=${track.payloadType}, sdpSps=${track.sps ? 'yes' : 'no'}, sdpPps=${track.pps ? 'yes' : 'no'})`
			)

			if (this.withAudio && track.hasAudioTrack !== false) {
				this._startAudioFfmpeg()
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

			if (!this.sentFirstFrame) {
				this.sentFirstFrame = true
				this.log.debug(`[${this.cameraName}] [Direct] First H.264 IDR SRTP packet sent for session ${this.sessionId}`)
				this._sendRtcpSr()
				this._startRtcpTimer()
				this.onFirstFrame()
			}
		}
	}

	_sendRtcpSr() {
		if (this.stopping || this.stopped || !this.udpSocket || !this.sentFirstFrame) return
		try {
			const sr = buildRtcpSenderReport({
				ssrc: this.session.videoSSRC,
				rtpTimestamp: this.lastTimestamp,
				packetCount: this.packetCount,
				octetCount: this.octetCount,
			})
			const srtcp = this.srtp.encryptSrtcp(sr)
			this.udpSocket.send(srtcp, this.session.videoPort, this.session.address)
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

	_startAudioFfmpeg() {
		const args = buildAudioOnlyStreamArgs({
			rtspTransport: this.rtspTransport,
			rtspUrl: this.rtspUrl,
			request: this.request,
			session: this.session,
		})
		this.log.debug(`[Direct audio] ${this.redact([this.ffmpegPath, ...args].join(' '))}`)
		try {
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

	_handleRtspFailure(err) {
		if (this.stopping || this.stopped) return
		const hadFirstFrame = this.sentFirstFrame
		this.stop(true)
		if (!hadFirstFrame) {
			this.onFallbackNeeded(err)
		} else {
			this.onEnded(err)
		}
	}

	/** Stops RTSP, sends RTCP BYE, closes UDP socket, and stops any decoupled audio FFmpeg. */
	stop(immediate = false) {
		if (this.stopped) return
		this.stopping = true
		if (this.rtcpTimer) {
			clearInterval(this.rtcpTimer)
			this.rtcpTimer = null
		}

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
