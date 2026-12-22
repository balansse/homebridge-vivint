// HomeKit Secure Video (HKSV) recording delegate and FFmpeg fMP4 pipeline (#63).
//
// Works across Homebridge 1.x (HAP-NodeJS 0.10-0.13, no AbortSignal, skips 0-byte isLast packets)
// and Homebridge 2.x (HAP-NodeJS 1.x/2.x, passes AbortSignal).

const { spawn } = require('child_process')
const { ffmpegTlsArgs } = require('./rtsp_tls.js')
const { Fmp4SegmentAssembler } = require('./fmp4_parser.js')

// Apple HAP spec requires prebufferLength >= 4000ms and typical fragmentLength = 4000ms.
const PREBUFFER_LENGTH_MS = 4000
const FRAGMENT_LENGTH_MS = 4000

// Watchdogs so a hung RTSP stream never wedges an HKSV recording session.
const FIRST_FRAGMENT_TIMEOUT_MS = 15000
const FRAGMENT_TIMEOUT_MS = 10000

// SIGTERM -> SIGKILL grace period when stopping FFmpeg cleanly (lets FFmpeg close the RTSP session on the panel).
const STOP_KILL_GRACE_MS = 2000

// Safety cap so a stuck motion state cannot keep recording indefinitely.
const MAX_RECORDING_DURATION_MS = 180000

// Non-empty 1-byte end-of-stream marker: HAP-NodeJS 0.12.x (Homebridge 1.x) uses `while (offset < fragment.length)`
// and silently drops 0-byte packets with `isLast: true`.
const END_OF_STREAM_MARKER = Buffer.alloc(1, 0)

const HKSV_VIDEO_MODES = ['copy', 'transcode']
const HKSV_STREAMS = ['hd', 'sd']

// HAP enum value -> FFmpeg flag mappings (values match HAP-NodeJS H264Profile / H264Level / AudioRecording*).
const H264_PROFILES = { 0: 'baseline', 1: 'main', 2: 'high' }
const H264_LEVELS = { 0: '3.1', 1: '3.2', 2: '4.0' }
const AUDIO_PROFILES = { 0: 'aac_low', 1: 'aac_eld' }
const AUDIO_SAMPLERATES = { 0: '8k', 1: '16k', 2: '24k', 3: '32k', 4: '44.1k', 5: '48k' }

/** Whether this Homebridge / HAP-NodeJS version exposes the HomeKit Secure Video enums. */
function supportsHksv(hap) {
	return Boolean(
		hap &&
		hap.MediaContainerType &&
		hap.VideoCodecType &&
		hap.AudioRecordingCodecType &&
		hap.AudioRecordingSamplerate &&
		hap.AudioBitrate &&
		hap.EventTriggerOption &&
		hap.H264Profile &&
		hap.H264Level
	)
}

/**
 * Deterministic CameraRecordingOptions passed to HAP-NodeJS CameraController / DoorbellController.
 * Must stay stable across restarts so HAP-NodeJS's SHA-256 configurationHash preserves SelectedCameraRecordingConfiguration.
 */
function buildRecordingOptions(hap) {
	const samplerates = [
		hap.AudioRecordingSamplerate.KHZ_16,
		hap.AudioRecordingSamplerate.KHZ_24,
		hap.AudioRecordingSamplerate.KHZ_32,
		hap.AudioRecordingSamplerate.KHZ_44_1,
		hap.AudioRecordingSamplerate.KHZ_48,
	]

	return {
		prebufferLength: PREBUFFER_LENGTH_MS,
		mediaContainerConfiguration: [
			{
				type: hap.MediaContainerType.FRAGMENTED_MP4,
				fragmentLength: FRAGMENT_LENGTH_MS,
			},
		],
		video: {
			type: hap.VideoCodecType.H264,
			parameters: {
				profiles: [
					hap.H264Profile.BASELINE,
					hap.H264Profile.MAIN,
					hap.H264Profile.HIGH,
				],
				levels: [
					hap.H264Level.LEVEL3_1,
					hap.H264Level.LEVEL3_2,
					hap.H264Level.LEVEL4_0,
				],
			},
			// Apple HKSV requires 1280x720 and 1920x1080 at 15 and 24/30 fps
			resolutions: [
				[640, 360, 15],
				[640, 360, 30],
				[640, 480, 15],
				[640, 480, 30],
				[1280, 720, 15],
				[1280, 720, 30],
				[1280, 960, 15],
				[1280, 960, 30],
				[1600, 1200, 15],
				[1600, 1200, 30],
				[1920, 1080, 15],
				[1920, 1080, 30],
			],
		},
		// HAP-NodeJS requires at least one audio codec even for video-only cameras; actual audio inclusion is
		// controlled per stream via RecordingAudioActive and camera.hasAudio.
		audio: {
			codecs: [
				{
					type: hap.AudioRecordingCodecType.AAC_LC,
					audioChannels: 1,
					bitrateMode: hap.AudioBitrate.VARIABLE,
					samplerate: samplerates,
				},
				{
					type: hap.AudioRecordingCodecType.AAC_ELD,
					audioChannels: 1,
					bitrateMode: hap.AudioBitrate.VARIABLE,
					samplerate: samplerates,
				},
			],
		},
	}
}

/**
 * Pure FFmpeg argument builder for HKSV fragmented MP4 recording (no I/O).
 *
 * @param {object} p
 * @param {string} p.rtspUrl
 * @param {'tcp'|'udp'} [p.rtspTransport='tcp']
 * @param {'copy'|'transcode'} [p.videoProcessing='copy']
 * @param {object} [p.recordingConfig] Selected CameraRecordingConfiguration from HomeKit
 * @param {boolean} [p.includeAudio=false] Must be false when RecordingAudioActive is false or camera has no audio
 * @returns {string[]}
 */
function buildRecordingArgs({
	rtspUrl,
	rtspTransport = 'tcp',
	videoProcessing = 'copy',
	recordingConfig = {},
	includeAudio = false,
}) {
	const args = [
		'-hide_banner',
		'-nostats',
		'-rtsp_transport', rtspTransport,
	]
	if (!includeAudio) {
		args.push('-allowed_media_types', 'video')
	}
	args.push(
		'-probesize', '131072',
		'-analyzeduration', '500000',
		'-fflags', '+discardcorrupt',
		'-flags', '+low_delay',
		'-err_detect', 'ignore_err',
		'-max_delay', '500000',
		...ffmpegTlsArgs(rtspUrl),
	)
	if (rtspTransport === 'tcp') {
		args.push('-reorder_queue_size', '0')
	}
	args.push(
		'-i', rtspUrl,
		'-map', '0:v:0',
		'-sn',
		'-dn',
	)

	if (videoProcessing === 'transcode') {
		const videoCodec = recordingConfig.videoCodec || {}
		const params = videoCodec.parameters || {}
		const resolution = Array.isArray(videoCodec.resolution) ? videoCodec.resolution : [1920, 1080, 30]
		const width = Number(resolution[0]) || 1920
		const height = Number(resolution[1]) || 1080
		const fps = Number(resolution[2]) || 30
		const bitRate = Number(params.bitRate) || 2000
		const iFrameMs = Number(params.iFrameInterval) || FRAGMENT_LENGTH_MS
		const iFrameSecs = Math.max(1, iFrameMs / 1000)
		const gop = Math.max(1, Math.round(fps * iFrameSecs))
		const profile = H264_PROFILES[params.profile] || 'high'
		const level = H264_LEVELS[params.level] || '4.0'

		args.push(
			'-codec:v', 'libx264',
			'-pix_fmt', 'yuv420p',
			'-preset', 'ultrafast',
			'-tune', 'zerolatency',
			'-profile:v', profile,
			'-level:v', level,
			'-vf', `scale=w=${width}:h=${height}:force_original_aspect_ratio=decrease,scale=trunc(iw/2)*2:trunc(ih/2)*2`,
			'-r', String(fps),
			'-b:v', `${bitRate}k`,
			'-maxrate', `${bitRate}k`,
			'-bufsize', `${bitRate * 2}k`,
			'-g', String(gop),
			'-sc_threshold', '0',
			'-force_key_frames', `expr:gte(t,n_forced*${iFrameSecs})`
		)
	} else {
		args.push('-codec:v', 'copy')
	}

	if (includeAudio) {
		const audioCodec = recordingConfig.audioCodec || {}
		const audioProfile = AUDIO_PROFILES[audioCodec.type] || 'aac_low'
		const sampleRate = AUDIO_SAMPLERATES[audioCodec.samplerate] || '32k'
		const bitRate = Number(audioCodec.bitrate) || 32
		const channels = Math.max(1, Number(audioCodec.audioChannels) || 1)

		// Optional map `0:a:0?` ensures FFmpeg never fails if a camera stream drops or lacks an audio track.
		args.push(
			'-map', '0:a:0?',
			'-codec:a', 'libfdk_aac',
			'-profile:a', audioProfile,
			'-ar', sampleRate,
			'-b:a', `${bitRate}k`,
			'-ac', String(channels)
		)
	} else {
		args.push('-an')
	}

	args.push(
		'-movflags', 'default_base_moof+empty_moov+frag_keyframe+skip_sidx+skip_trailer',
		'-flush_packets', '1',
		'-reset_timestamps', '1',
		'-f', 'mp4',
		'pipe:1'
	)

	return args
}

function formatCloseReason(hap, reason) {
	if (reason === undefined) return 'connection closed'
	const enumMap = hap && hap.HDSProtocolSpecificErrorReason
	if (enumMap && enumMap[reason]) return `${enumMap[reason]} (${reason})`
	return String(reason)
}

class CameraRecordingDelegate {
	/**
	 * @param {object} camera Camera instance (provides rtspUrl/recordingSource, ffmpegPath, hasAudio, isMotionActive, etc.)
	 * @param {object} deps
	 * @param {object} deps.log
	 * @param {object} deps.hap
	 * @param {(text: string) => string} deps.redact
	 */
	constructor(camera, { log, hap, redact }) {
		this.camera = camera
		this.log = log
		this.hap = hap
		this.redact = redact || ((s) => String(s))

		this.recordingActive = false
		this.recordingConfig = undefined
		this.activeSession = null
		this.exitingStoppers = new Set()
		this.destroyed = false

		// Overridable timings for unit tests
		this.firstFragmentTimeoutMs = FIRST_FRAGMENT_TIMEOUT_MS
		this.fragmentTimeoutMs = FRAGMENT_TIMEOUT_MS
		this.stopKillGraceMs = STOP_KILL_GRACE_MS
		this.maxRecordingDurationMs = MAX_RECORDING_DURATION_MS
	}

	get cameraName() {
		return (this.camera && this.camera.data && this.camera.data.Name) || this.camera.name || 'Camera'
	}

	updateRecordingActive(active) {
		this.recordingActive = Boolean(active)
		this.log.info(`[${this.cameraName}] [HKSV] Recording active -> ${this.recordingActive}`)
	}

	updateRecordingConfiguration(configuration) {
		this.recordingConfig = configuration
		if (!configuration) {
			this.log.debug(`[${this.cameraName}] [HKSV] Recording configuration cleared`)
			return
		}
		const res = configuration.videoCodec && configuration.videoCodec.resolution
		const bitRate = configuration.videoCodec && configuration.videoCodec.parameters && configuration.videoCodec.parameters.bitRate
		const frag = configuration.mediaContainerConfiguration && configuration.mediaContainerConfiguration.fragmentLength
		this.log.debug(
			`[${this.cameraName}] [HKSV] Recording configuration updated ` +
			`(${res ? res.join('x') : 'unknown'}, ${bitRate || '?'}kbps, fragment ${frag || '?'}ms)`
		)
	}

	async *handleRecordingStreamRequest(streamId, signal) {
		if (this.destroyed || (signal && signal.aborted)) return

		// Snapshot configuration at stream start: HAP requires ongoing streams to finish with their initial config.
		const config = this.recordingConfig
		if (!config) {
			throw new Error('No HomeKit recording configuration selected')
		}

		const source = this.camera.recordingSource || { url: this.camera.rtspUrl, stream: 'hd' }
		if (!source.url) {
			throw new Error('No stream URL for this camera')
		}

		const videoProcessing = this.camera.hksvVideoProcessing || 'copy'
		const rtspTransport = this.camera.rtspTransport || 'tcp'
		const includeAudio = Boolean(this.camera.hasAudio && this.camera.isRecordingAudioActive)

		const args = buildRecordingArgs({
			rtspUrl: source.url,
			rtspTransport,
			videoProcessing,
			recordingConfig: config,
			includeAudio,
		})

		this.log.info(
			`[${this.cameraName}] [HKSV] Starting recording stream ${streamId} ` +
			`(video: ${videoProcessing}, stream: ${source.stream.toUpperCase()}, audio: ${includeAudio ? 'yes' : 'no'}, RTSP over ${rtspTransport})`
		)
		this.log.debug(`[HKSV] ${this.redact([this.camera.ffmpegPath, ...args].join(' '))}`)

		const queue = []
		let wakeWaiter = null
		const wake = () => {
			if (!wakeWaiter) return
			const fn = wakeWaiter
			wakeWaiter = null
			fn()
		}
		const pushItem = (item) => {
			queue.push(item)
			wake()
		}
		const nextItem = () => {
			if (queue.length > 0) return Promise.resolve(queue.shift())
			return new Promise((resolve) => {
				wakeWaiter = () => resolve(queue.shift())
			})
		}

		const session = {
			streamId,
			closed: false,
			stopping: false,
			maxDurationReached: false,
			process: null,
			watchdogTimer: null,
			maxDurationTimer: null,
			stopProcess: null,
			wake,
		}
		this.activeSession = session

		const assembler = new Fmp4SegmentAssembler()
		let ffmpeg
		let killTimer = null

		const isRunning = () => ffmpeg && ffmpeg.exitCode === null && ffmpeg.signalCode === null
		const sendKill = (sig) => {
			if (!isRunning()) return
			try {
				ffmpeg.kill(sig)
			} catch (err) {
				this.log.debug(`[${this.cameraName}] [HKSV] Could not stop recording ffmpeg:`, this.redact(err.message))
			}
		}

		const forceKillNow = () => {
			clearTimeout(killTimer)
			killTimer = null
			sendKill('SIGKILL')
		}

		const stopProcess = (immediate = false) => {
			session.stopping = true
			clearTimeout(session.watchdogTimer)
			session.watchdogTimer = null
			clearTimeout(session.maxDurationTimer)
			session.maxDurationTimer = null
			if (!isRunning()) return
			if (immediate || this.destroyed) {
				forceKillNow()
				return
			}
			sendKill('SIGTERM')
			if (!killTimer) {
				killTimer = setTimeout(() => {
					killTimer = null
					sendKill('SIGKILL')
				}, this.stopKillGraceMs)
			}
		}
		session.stopProcess = stopProcess

		const armWatchdog = (ms, label) => {
			clearTimeout(session.watchdogTimer)
			session.watchdogTimer = setTimeout(() => {
				if (session.closed || session.stopping) return
				this.log.warn(`[${this.cameraName}] [HKSV] Recording stream ${streamId} timed out waiting for ${label} (${Math.round(ms / 1000)}s)`)
				stopProcess(false)
				pushItem({ error: new Error(`Recording timed out waiting for ${label}`) })
			}, ms)
		}

		const onAbort = () => {
			this.log.debug(`[${this.cameraName}] [HKSV] Recording stream ${streamId} aborted by signal`)
			session.closed = true
			stopProcess(false)
			wake()
		}
		if (signal) signal.addEventListener('abort', onAbort, { once: true })

		try {
			ffmpeg = spawn(this.camera.ffmpegPath, args, { env: process.env })
		} catch (err) {
			this.log.error(`[${this.cameraName}] [HKSV] Could not start ffmpeg for recording:`, this.redact(err.message))
			if (signal) signal.removeEventListener('abort', onAbort)
			if (this.activeSession === session) this.activeSession = null
			throw err
		}

		session.process = ffmpeg
		this.exitingStoppers.add(forceKillNow)

		armWatchdog(this.firstFragmentTimeoutMs, 'initial video fragment')
		session.maxDurationTimer = setTimeout(() => {
			if (session.closed || session.stopping) return
			this.log.warn(`[${this.cameraName}] [HKSV] Recording stream ${streamId} reached ${Math.round(this.maxRecordingDurationMs / 1000)}s limit; ending recording`)
			session.maxDurationReached = true
			if (typeof this.camera.clearMotion === 'function') this.camera.clearMotion()
		}, this.maxRecordingDurationMs)

		ffmpeg.stdout.on('data', (chunk) => {
			if (session.closed || session.stopping) return
			try {
				const segments = assembler.push(chunk)
				if (segments.length > 0) {
					armWatchdog(this.fragmentTimeoutMs, 'next video fragment')
					for (const segment of segments) {
						pushItem({ segment })
					}
				}
			} catch (err) {
				this.log.error(`[${this.cameraName}] [HKSV] Error parsing fMP4 output:`, this.redact(err.message))
				stopProcess(false)
				pushItem({ error: err })
			}
		})

		ffmpeg.stderr.on('data', (data) => {
			this.log.debug(`[HKSV] ${this.redact(String(data))}`)
		})

		ffmpeg.on('error', (err) => {
			this.log.error(`[${this.cameraName}] [HKSV] Could not run ffmpeg (${this.camera.ffmpegPath}) for recording:`, this.redact(err.message))
			clearTimeout(killTimer)
			killTimer = null
			this.exitingStoppers.delete(forceKillNow)
			pushItem({ error: new Error('ffmpeg failed to start') })
		})

		ffmpeg.on('close', (code, sig) => {
			clearTimeout(killTimer)
			killTimer = null
			this.exitingStoppers.delete(forceKillNow)
			if (session.stopping || session.closed) {
				pushItem({ eof: true })
				return
			}
			if (code === 0) {
				pushItem({ eof: true })
			} else {
				const how = sig ? `signal ${sig}` : `code ${code}`
				this.log.warn(`[${this.cameraName}] [HKSV] Recording ffmpeg exited unexpectedly (${how})`)
				pushItem({ error: new Error(`Recording ffmpeg exited with ${how}`) })
			}
		})

		let sentInit = false
		let sentFragments = 0
		let sentLast = false

		try {
			while (!session.closed) {
				const item = await nextItem()
				if (session.closed || !item) break

				if (item.error) {
					throw item.error
				}

				if (item.eof) {
					if (sentInit && sentFragments > 0 && !sentLast) {
						sentLast = true
						yield { data: END_OF_STREAM_MARKER, isLast: true }
					} else if (!sentInit) {
						throw new Error('Recording ended before receiving media initialization')
					} else if (sentFragments === 0) {
						throw new Error('Recording ended before receiving any video fragments')
					}
					break
				}

				const { segment } = item
				if (segment.type === 'init') {
					if (sentInit) continue
					sentInit = true
					yield { data: segment.data, isLast: false }
					continue
				}

				if (!sentInit) continue

				sentFragments++
				const shouldEnd = !this.camera.isMotionActive || session.maxDurationReached
				if (shouldEnd) {
					sentLast = true
					yield { data: segment.data, isLast: true }
					break
				}

				yield { data: segment.data, isLast: false }
			}
		} finally {
			if (signal) signal.removeEventListener('abort', onAbort)
			stopProcess(this.destroyed)
			if (this.activeSession === session) this.activeSession = null
			this.log.debug(
				`[${this.cameraName}] [HKSV] Recording stream ${streamId} ended ` +
				`(init: ${sentInit ? 'yes' : 'no'}, fragments: ${sentFragments}, lastSent: ${sentLast ? 'yes' : 'no'}, closed: ${session.closed ? 'yes' : 'no'})`
			)
		}
	}

	acknowledgeStream(streamId) {
		this.log.debug(`[${this.cameraName}] [HKSV] Recording stream ${streamId} acknowledged by HomeKit`)
		if (this.activeSession && this.activeSession.streamId === streamId) {
			this.activeSession.closed = true
			this.activeSession.stopProcess(false)
			this.activeSession.wake()
		}
	}

	closeRecordingStream(streamId, reason) {
		const normalCode = this.hap && this.hap.HDSProtocolSpecificErrorReason
			? this.hap.HDSProtocolSpecificErrorReason.NORMAL
			: 0
		const isAbnormal = reason !== undefined && reason !== normalCode
		if (isAbnormal) {
			this.log.warn(`[${this.cameraName}] [HKSV] HomeKit closed recording stream ${streamId} with reason: ${formatCloseReason(this.hap, reason)}`)
			// Break any HomeKit retry loop if motion is still active while HomeKit rejects the stream.
			if (typeof this.camera.clearMotion === 'function') this.camera.clearMotion()
		} else {
			this.log.debug(`[${this.cameraName}] [HKSV] Closing recording stream ${streamId} (${formatCloseReason(this.hap, reason)})`)
		}

		if (this.activeSession && this.activeSession.streamId === streamId) {
			this.activeSession.closed = true
			this.activeSession.stopProcess(false)
			this.activeSession.wake()
		}
	}

	/** Stop any active or exiting recording FFmpeg processes immediately (Homebridge shutdown). */
	destroy() {
		this.destroyed = true
		if (this.activeSession) {
			this.activeSession.closed = true
			this.activeSession.stopProcess(true)
			this.activeSession.wake()
			this.activeSession = null
		}
		this.exitingStoppers.forEach((killNow) => killNow())
		this.exitingStoppers.clear()
	}
}

module.exports = {
	CameraRecordingDelegate,
	buildRecordingOptions,
	buildRecordingArgs,
	supportsHksv,
	PREBUFFER_LENGTH_MS,
	FRAGMENT_LENGTH_MS,
	FIRST_FRAGMENT_TIMEOUT_MS,
	FRAGMENT_TIMEOUT_MS,
	STOP_KILL_GRACE_MS,
	MAX_RECORDING_DURATION_MS,
	END_OF_STREAM_MARKER,
	HKSV_VIDEO_MODES,
	HKSV_STREAMS,
}
