const assert = require('assert')
const fs = require('fs')
const os = require('os')
const path = require('path')
const Camera = require('../lib/accessories/camera.js')
const {
	CameraRecordingDelegate,
	buildRecordingOptions,
	buildRecordingArgs,
	supportsHksv,
	PREBUFFER_LENGTH_MS,
	FRAGMENT_LENGTH_MS,
	END_OF_STREAM_MARKER,
} = require('../lib/camera_recording.js')

const logLines = []
const log = Object.assign((...a) => logLines.push(a.join(' ')), {
	debug: (...a) => logLines.push(a.join(' ')),
	info: (...a) => logLines.push(a.join(' ')),
	warn: (...a) => logLines.push(a.join(' ')),
	error: (...a) => logLines.push(a.join(' ')),
})

const FAKE_HAP = {
	MediaContainerType: { FRAGMENTED_MP4: 0 },
	VideoCodecType: { H264: 0 },
	H264Profile: { BASELINE: 0, MAIN: 1, HIGH: 2 },
	H264Level: { LEVEL3_1: 0, LEVEL3_2: 1, LEVEL4_0: 2 },
	AudioRecordingCodecType: { AAC_LC: 0, AAC_ELD: 1 },
	AudioRecordingSamplerate: { KHZ_8: 0, KHZ_16: 1, KHZ_24: 2, KHZ_32: 3, KHZ_44_1: 4, KHZ_48: 5 },
	AudioBitrate: { VARIABLE: 0, CONSTANT: 1 },
	EventTriggerOption: { MOTION: 1, DOORBELL: 2 },
	HDSProtocolSpecificErrorReason: { NORMAL: 0, NOT_ALLOWED: 1, BUSY: 2, CANCELLED: 3, UNSUPPORTED: 4, UNEXPECTED_FAILURE: 5, TIMEOUT: 6, 0: 'NORMAL', 5: 'UNEXPECTED_FAILURE', 6: 'TIMEOUT' },
}

const SELECTED_CONFIG = {
	prebufferLength: 4000,
	eventTriggerTypes: [1],
	mediaContainerConfiguration: { type: 0, fragmentLength: 4000 },
	videoCodec: {
		type: 0,
		parameters: { profile: 1, level: 1, bitRate: 1500, iFrameInterval: 4000 },
		resolution: [1280, 720, 24],
	},
	audioCodec: {
		type: 0,
		audioChannels: 1,
		bitrateMode: 0,
		samplerate: 3, // 32kHz
		bitrate: 32,
	},
}

function box(type, payload = Buffer.alloc(0)) {
	const header = Buffer.alloc(8)
	header.writeUInt32BE(8 + payload.length, 0)
	header.write(type, 4, 4, 'ascii')
	return Buffer.concat([header, payload])
}

const argAfter = (args, flag) => args[args.indexOf(flag) + 1]
const alive = (pid) => { try { process.kill(pid, 0); return true } catch (_) { return false } }
const waitDead = async (pid) => { for (let i = 0; i < 80 && alive(pid); i++) await new Promise((r) => setTimeout(r, 25)); return !alive(pid) }

describe('Camera HKSV recording (#63)', function () {
	let tmp
	before(() => { tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-hksv-')) })
	after(() => fs.rmSync(tmp, { recursive: true, force: true }))
	beforeEach(() => { logLines.length = 0 })

	describe('supportsHksv & buildRecordingOptions', function () {
		it('detects HAP HKSV support safely', function () {
			assert.strictEqual(supportsHksv(FAKE_HAP), true)
			assert.strictEqual(supportsHksv({}), false)
			assert.strictEqual(supportsHksv(null), false)
		})

		it('advertises required HKSV resolutions, framerates, prebuffer, and audio codecs', function () {
			const opts = buildRecordingOptions(FAKE_HAP)
			assert.strictEqual(opts.prebufferLength, PREBUFFER_LENGTH_MS)
			assert.ok(opts.prebufferLength >= 4000)
			assert.deepStrictEqual(opts.mediaContainerConfiguration, [{ type: 0, fragmentLength: FRAGMENT_LENGTH_MS }])
			assert.strictEqual(opts.video.type, FAKE_HAP.VideoCodecType.H264)
			const resKeys = opts.video.resolutions.map((r) => r.join('x'))
			for (const required of ['1280x720x15', '1280x720x30', '1920x1080x15', '1920x1080x30']) {
				assert.ok(resKeys.includes(required), `missing required resolution ${required}`)
			}
			assert.ok(opts.audio.codecs.length >= 1)
			assert.strictEqual(opts.audio.codecs[0].type, FAKE_HAP.AudioRecordingCodecType.AAC_LC)
		})
	})

	describe('buildRecordingArgs', function () {
		it('builds copy-mode fMP4 arguments without audio by default', function () {
			const args = buildRecordingArgs({
				rtspUrl: 'rtsp://panel:p%40ss@10.0.0.5:554/hd',
				recordingConfig: SELECTED_CONFIG,
			})
			assert.strictEqual(argAfter(args, '-rtsp_transport'), 'tcp')
			assert.strictEqual(argAfter(args, '-allowed_media_types'), 'video')
			assert.strictEqual(argAfter(args, '-probesize'), '131072')
			assert.strictEqual(argAfter(args, '-analyzeduration'), '500000')
			assert.strictEqual(argAfter(args, '-flags'), '+low_delay')
			assert.strictEqual(argAfter(args, '-reorder_queue_size'), '0')
			assert.strictEqual(argAfter(args, '-i'), 'rtsp://panel:p%40ss@10.0.0.5:554/hd')
			assert.strictEqual(argAfter(args, '-map'), '0:v:0')
			assert.strictEqual(argAfter(args, '-codec:v'), 'copy')
			assert.ok(args.includes('-an'))
			assert.ok(!args.includes('libfdk_aac'))
			assert.ok(!args.includes('libx264'))
			assert.strictEqual(argAfter(args, '-movflags'), 'default_base_moof+empty_moov+frag_keyframe+skip_sidx+skip_trailer')
			assert.strictEqual(argAfter(args, '-f'), 'mp4')
			assert.strictEqual(args[args.length - 1], 'pipe:1')
		})

		it('builds transcode-mode arguments honoring selected resolution, profile, level, bitrate, and iFrameInterval', function () {
			const args = buildRecordingArgs({
				rtspUrl: 'rtsp://panel:pw@10.0.0.5/hd',
				rtspTransport: 'udp',
				videoProcessing: 'transcode',
				recordingConfig: SELECTED_CONFIG,
				includeAudio: false,
			})
			assert.strictEqual(argAfter(args, '-rtsp_transport'), 'udp')
			assert.strictEqual(argAfter(args, '-allowed_media_types'), 'video')
			assert.ok(!args.includes('-reorder_queue_size'), 'UDP keeps reorder queue')
			assert.strictEqual(argAfter(args, '-codec:v'), 'libx264')
			assert.strictEqual(argAfter(args, '-profile:v'), 'main')
			assert.strictEqual(argAfter(args, '-level:v'), '3.2')
			assert.strictEqual(argAfter(args, '-vf'), 'scale=w=1280:h=720:force_original_aspect_ratio=decrease,scale=trunc(iw/2)*2:trunc(ih/2)*2')
			assert.strictEqual(argAfter(args, '-r'), '24')
			assert.strictEqual(argAfter(args, '-b:v'), '1500k')
			assert.strictEqual(argAfter(args, '-maxrate'), '1500k')
			assert.strictEqual(argAfter(args, '-bufsize'), '3000k')
			assert.strictEqual(argAfter(args, '-g'), '96')
			assert.strictEqual(argAfter(args, '-sc_threshold'), '0')
			assert.strictEqual(argAfter(args, '-force_key_frames'), 'expr:gte(t,n_forced*4)')
			assert.ok(args.includes('-an'))
		})

		it('includes optional-mapped AAC audio only when includeAudio is true', function () {
			const argsLc = buildRecordingArgs({
				rtspUrl: 'rtsp://u:p@10.0.0.5/hd',
				recordingConfig: SELECTED_CONFIG,
				includeAudio: true,
			})
			assert.ok(!argsLc.includes('-allowed_media_types'), 'audio enabled negotiates audio+video')
			assert.ok(!argsLc.includes('-an'))
			assert.ok(argsLc.includes('0:a:0?'))
			assert.strictEqual(argAfter(argsLc, '-codec:a'), 'libfdk_aac')
			assert.strictEqual(argAfter(argsLc, '-profile:a'), 'aac_low')
			assert.strictEqual(argAfter(argsLc, '-ar'), '32k')
			assert.strictEqual(argAfter(argsLc, '-b:a'), '32k')
			assert.strictEqual(argAfter(argsLc, '-ac'), '1')

			const argsEld = buildRecordingArgs({
				rtspUrl: 'rtsp://u:p@10.0.0.5/hd',
				recordingConfig: {
					...SELECTED_CONFIG,
					audioCodec: { type: 1, audioChannels: 2, samplerate: 1, bitrate: 24 },
				},
				includeAudio: true,
			})
			assert.strictEqual(argAfter(argsEld, '-profile:a'), 'aac_eld')
			assert.strictEqual(argAfter(argsEld, '-ar'), '16k')
			assert.strictEqual(argAfter(argsEld, '-b:a'), '24k')
			assert.strictEqual(argAfter(argsEld, '-ac'), '2')
		})
	})

	describe('Camera.isHksvEnabled & camera helpers', function () {
		const camInfo = (names, id = 70) => ({ id, names })

		it('is disabled by default or when disableCameras is true', function () {
			assert.strictEqual(Camera.isHksvEnabled(camInfo(['Front Doorbell']), {}), false)
			assert.strictEqual(Camera.isHksvEnabled(camInfo(['Front Doorbell']), { enableHksv: false }), false)
			assert.strictEqual(Camera.isHksvEnabled(camInfo(['Front Doorbell']), { enableHksv: true, disableCameras: true }), false)
		})

		it('enables all cameras when enableHksv is true and hksvCameraIds is empty', function () {
			assert.strictEqual(Camera.isHksvEnabled(camInfo(['Front Doorbell']), { enableHksv: true }), true)
			assert.strictEqual(Camera.isHksvEnabled(camInfo(['Garage Camera'], 71), { enableHksv: true, hksvCameraIds: [] }), true)
		})

		it('filters cameras by ID or name (case/whitespace insensitive) when hksvCameraIds is set', function () {
			const cfg = { enableHksv: true, hksvCameraIds: [' 71 ', 'front doorbell', '', null] }
			assert.strictEqual(Camera.isHksvEnabled(camInfo(['Front Doorbell'], 70), cfg), true)
			assert.strictEqual(Camera.isHksvEnabled(camInfo(['Garage Camera'], 71), cfg), true)
			assert.strictEqual(Camera.isHksvEnabled(camInfo(['Backyard'], 72), cfg), false)
		})

		it('selects HD recording stream by default and SD when configured and available', function () {
			const cam = Object.create(Camera.prototype)
			Object.assign(cam, {
				config: {},
				data: {
					Name: 'Front Doorbell',
					CameraInternalURL: ['rtsp://10.0.0.5/hd'],
					CameraInternalURLStandard: ['rtsp://10.0.0.5/sd'],
				},
				vivintApi: { panelLogin: { Name: 'panel', Password: 'pw' } },
			})
			assert.deepStrictEqual(cam.recordingSource, { url: 'rtsp://panel:pw@10.0.0.5/hd', stream: 'hd' })
			cam.config = { hksvStream: 'sd' }
			assert.deepStrictEqual(cam.recordingSource, { url: 'rtsp://panel:pw@10.0.0.5/sd', stream: 'sd' })
			cam.data.CameraInternalURLStandard = []
			assert.deepStrictEqual(cam.recordingSource, { url: 'rtsp://panel:pw@10.0.0.5/hd', stream: 'hd' })
		})

		it('debounces motion timer, honors HomeKitCameraActive=false, and cleans up in destroy()', async function () {
			const cam = Object.create(Camera.prototype)
			const updates = []
			let cameraActive = true
			Object.assign(cam, {
				log,
				config: { hksvMotionTimeoutSecs: 5 },
				id: 70,
				hksvEnabled: true,
				motionActive: false,
				motionResetTimer: null,
				buttonResetTimer: null,
				ongoingSessions: {},
				pendingSessions: {},
				data: { Id: 70, Name: 'Front Doorbell' },
				Characteristic: { MotionDetected: 'MotionDetected', HomeKitCameraActive: 'HomeKitCameraActive' },
				motionService: { updateCharacteristic: (c, v) => { if (c === 'MotionDetected') updates.push(v) } },
				controller: {
					recordingManagement: {
						operatingModeService: {
							getCharacteristic: () => ({ value: cameraActive }),
						},
					},
				},
			})

			// Clamping & default motion timeout
			assert.strictEqual(cam.motionResetMs, 5000)
			cam.config = {}
			assert.strictEqual(cam.motionResetMs, 15000)
			cam.config = { hksvMotionTimeoutSecs: 2 }
			assert.strictEqual(cam.motionResetMs, 5000)
			cam.config = { hksvMotionTimeoutSecs: 999 }
			assert.strictEqual(cam.motionResetMs, 120000)
			cam.hksvEnabled = false
			assert.strictEqual(cam.motionResetMs, 5000)

			// Suppresses motion when HomeKitCameraActive is false
			cam.hksvEnabled = true
			cameraActive = false
			cam.data.PersonInView = true
			await cam.notify()
			assert.deepStrictEqual(updates, [])
			assert.strictEqual(cam.isMotionActive, false)
			assert.strictEqual(cam.getMotionDetectedState(), false)

			// Debounces and cleans up on clearMotion / destroy
			cameraActive = true
			cam.data.PersonInView = true
			await cam.notify()
			assert.deepStrictEqual(updates, [true])
			assert.strictEqual(cam.isMotionActive, true)
			assert.strictEqual(cam.getMotionDetectedState(), true)
			assert.ok(cam.motionResetTimer)
			const firstTimer = cam.motionResetTimer

			cam.data.PersonInView = true
			await cam.notify()
			assert.notStrictEqual(cam.motionResetTimer, firstTimer, 'previous timer replaced')

			cam.clearMotion()
			assert.strictEqual(cam.isMotionActive, false)
			assert.strictEqual(cam.getMotionDetectedState(), false)
			assert.strictEqual(cam.motionResetTimer, null)
			assert.deepStrictEqual(updates, [true, true, false])

			cam.destroy()
		})
	})

	describe('CameraRecordingDelegate with fake ffmpeg', function () {
		// Node-based fake ffmpeg script so we can write binary MP4 boxes cleanly
		const fakeNode = (name, jsBody) => {
			const file = path.join(tmp, name)
			const script = `#!${process.execPath}\nconst fs = require('fs')\n` +
				`if (process.env.FAKE_REC_ARGS) fs.writeFileSync(process.env.FAKE_REC_ARGS, JSON.stringify(process.argv.slice(2)))\n` +
				`if (process.env.FAKE_REC_PID) fs.writeFileSync(process.env.FAKE_REC_PID, String(process.pid))\n` +
				`function box(t, p = Buffer.alloc(0)) { const h = Buffer.alloc(8); h.writeUInt32BE(8 + p.length, 0); h.write(t, 4, 4, 'ascii'); return Buffer.concat([h, p]) }\n` +
				`${jsBody}\n`
			fs.writeFileSync(file, script, { mode: 0o755 })
			return file
		}

		const makeCamera = (ffmpegPath, overrides = {}) => {
			const cam = {
				name: 'Front Doorbell',
				data: { Name: 'Front Doorbell' },
				ffmpegPath,
				rtspTransport: 'tcp',
				hksvVideoProcessing: 'copy',
				recordingSource: { url: 'rtsp://panel:p%40ss@10.0.0.5:554/hd', stream: 'hd' },
				hasAudio: true,
				isRecordingAudioActive: true,
				isMotionActive: true,
				clearMotionCalls: 0,
				clearMotion() {
					this.clearMotionCalls++
					this.isMotionActive = false
				},
				...overrides,
			}
			return cam
		}

		let argsFile, pidFile
		beforeEach(() => {
			const suffix = `${Date.now()}-${Math.random()}`
			argsFile = path.join(tmp, `rec-args-${suffix}.json`)
			pidFile = path.join(tmp, `rec-pid-${suffix}.txt`)
			process.env.FAKE_REC_ARGS = argsFile
			process.env.FAKE_REC_PID = pidFile
		})
		after(() => {
			delete process.env.FAKE_REC_ARGS
			delete process.env.FAKE_REC_PID
		})

		const readArgs = () => JSON.parse(fs.readFileSync(argsFile, 'utf8'))
		const readPid = () => Number(fs.readFileSync(pidFile, 'utf8'))

		it('streams init then fragments, marks isLast when motion stops, stops ffmpeg, and redacts credentials', async function () {
			const fake = fakeNode('rec-ok.js', `
				process.stdout.write(Buffer.concat([box('ftyp', Buffer.from('iso5')), box('moov', Buffer.from('init'))]))
				let n = 0
				const t = setInterval(() => {
					n++
					process.stdout.write(Buffer.concat([box('moof', Buffer.from('m' + n)), box('mdat', Buffer.from('d' + n))]))
				}, 60)
				process.on('SIGTERM', () => { clearInterval(t); process.exit(0) })
			`)
			const cam = makeCamera(fake)
			const delegate = new CameraRecordingDelegate(cam, { log, hap: FAKE_HAP, redact: Camera.redact })
			delegate.updateRecordingConfiguration(SELECTED_CONFIG)
			delegate.updateRecordingActive(true)

			const packets = []
			for await (const packet of delegate.handleRecordingStreamRequest(1)) {
				packets.push(packet)
				if (packets.length === 2) {
					// Motion stops after first media fragment; the second fragment should carry isLast=true
					cam.isMotionActive = false
				}
			}

			assert.strictEqual(packets.length, 3)
			assert.strictEqual(packets[0].isLast, false)
			assert.deepStrictEqual(packets[0].data, Buffer.concat([box('ftyp', Buffer.from('iso5')), box('moov', Buffer.from('init'))]))
			assert.strictEqual(packets[1].isLast, false)
			assert.deepStrictEqual(packets[1].data, Buffer.concat([box('moof', Buffer.from('m1')), box('mdat', Buffer.from('d1'))]))
			assert.strictEqual(packets[2].isLast, true)
			assert.deepStrictEqual(packets[2].data, Buffer.concat([box('moof', Buffer.from('m2')), box('mdat', Buffer.from('d2'))]))

			assert.ok(await waitDead(readPid()), 'ffmpeg stopped after final fragment')
			const args = readArgs()
			assert.ok(args.includes('rtsp://panel:p%40ss@10.0.0.5:554/hd'))
			assert.ok(args.includes('libfdk_aac'), 'audio included when hasAudio && isRecordingAudioActive')
			assert.ok(logLines.every((l) => !l.includes('p%40ss') && !l.includes('p@ss')), logLines.join('\n'))
		})

		it('omits audio when RecordingAudioActive is false or camera has no audio', async function () {
			const fake = fakeNode('rec-noaudio.js', `
				process.stdout.write(Buffer.concat([
					box('ftyp', Buffer.from('iso5')), box('moov', Buffer.from('init')),
					box('moof', Buffer.from('m1')), box('mdat', Buffer.from('d1')),
				]))
				setTimeout(() => process.exit(0), 100)
			`)
			for (const override of [{ isRecordingAudioActive: false, hasAudio: true }, { isRecordingAudioActive: true, hasAudio: false }]) {
				const cam = makeCamera(fake, { isMotionActive: false, ...override })
				const delegate = new CameraRecordingDelegate(cam, { log, hap: FAKE_HAP, redact: Camera.redact })
				delegate.updateRecordingConfiguration(SELECTED_CONFIG)
				const packets = []
				for await (const p of delegate.handleRecordingStreamRequest(1)) packets.push(p)
				assert.strictEqual(packets.length, 2)
				assert.strictEqual(packets[1].isLast, true)
				const args = readArgs()
				assert.ok(args.includes('-an'), JSON.stringify(override))
				assert.ok(!args.includes('libfdk_aac'), JSON.stringify(override))
			}
		})

		it('closes immediately via closeRecordingStream (HB1 path without AbortSignal) and resets motion on abnormal close', async function () {
			const fake = fakeNode('rec-close.js', `
				process.stdout.write(Buffer.concat([box('ftyp'), box('moov'), box('moof'), box('mdat')]))
				const t = setInterval(() => {}, 1000)
				process.on('SIGTERM', () => { clearInterval(t); process.exit(0) })
			`)
			const cam = makeCamera(fake)
			const delegate = new CameraRecordingDelegate(cam, { log, hap: FAKE_HAP, redact: Camera.redact })
			delegate.updateRecordingConfiguration(SELECTED_CONFIG)

			const packets = []
			const gen = delegate.handleRecordingStreamRequest(7)
			packets.push((await gen.next()).value)
			packets.push((await gen.next()).value)
			// Next pull is awaiting a fragment; HomeKit closes with UNEXPECTED_FAILURE (5)
			const pending = gen.next()
			delegate.closeRecordingStream(7, 5)
			const finalRes = await pending
			assert.strictEqual(finalRes.done, true)
			assert.strictEqual(packets.length, 2)
			assert.strictEqual(cam.clearMotionCalls, 1, 'abnormal close resets motion to prevent restart loops')
			assert.ok(await waitDead(readPid()), 'ffmpeg terminated on closeRecordingStream')
		})

		it('closes immediately via AbortSignal (HB2 path)', async function () {
			const fake = fakeNode('rec-abort.js', `
				process.stdout.write(Buffer.concat([box('ftyp'), box('moov')]))
				setInterval(() => {}, 1000)
			`)
			const cam = makeCamera(fake)
			const delegate = new CameraRecordingDelegate(cam, { log, hap: FAKE_HAP, redact: Camera.redact })
			delegate.updateRecordingConfiguration(SELECTED_CONFIG)

			const ac = new AbortController()
			const gen = delegate.handleRecordingStreamRequest(9, ac.signal)
			const first = await gen.next()
			assert.strictEqual(first.done, false)
			const pending = gen.next()
			ac.abort()
			const next = await pending
			assert.strictEqual(next.done, true)
			assert.ok(await waitDead(readPid()), 'ffmpeg terminated on AbortSignal')
		})

		it('yields a non-empty 1-byte END_OF_STREAM_MARKER on clean EOF after fragments (HB1 compatibility)', async function () {
			const fake = fakeNode('rec-eof.js', `
				process.stdout.write(Buffer.concat([box('ftyp'), box('moov'), box('moof', Buffer.from('1')), box('mdat', Buffer.from('2'))]))
				process.exit(0)
			`)
			const cam = makeCamera(fake, { isMotionActive: true })
			const delegate = new CameraRecordingDelegate(cam, { log, hap: FAKE_HAP, redact: Camera.redact })
			delegate.updateRecordingConfiguration(SELECTED_CONFIG)

			const packets = []
			for await (const p of delegate.handleRecordingStreamRequest(2)) packets.push(p)
			assert.strictEqual(packets.length, 3)
			assert.strictEqual(packets[2].isLast, true)
			assert.strictEqual(packets[2].data.length, 1)
			assert.deepStrictEqual(packets[2].data, END_OF_STREAM_MARKER)
		})

		it('aborts and kills ffmpeg on watchdog timeout when camera hangs', async function () {
			const fake = fakeNode('rec-hang.js', `
				process.on('SIGTERM', () => {}) // ignore SIGTERM to test SIGKILL escalation
				setInterval(() => {}, 1000)
			`)
			const cam = makeCamera(fake)
			const delegate = new CameraRecordingDelegate(cam, { log, hap: FAKE_HAP, redact: Camera.redact })
			delegate.firstFragmentTimeoutMs = 200
			delegate.stopKillGraceMs = 200
			delegate.updateRecordingConfiguration(SELECTED_CONFIG)

			await assert.rejects(async () => {
				for await (const p of delegate.handleRecordingStreamRequest(3)) { void p }
			}, /timed out waiting for initial video fragment/)
			assert.ok(await waitDead(readPid()), 'stubborn ffmpeg killed via SIGKILL')
		})

		it('keeps using the snapshotted configuration if updateRecordingConfiguration runs mid-stream', async function () {
			const fake = fakeNode('rec-snap.js', `
				process.stdout.write(Buffer.concat([box('ftyp'), box('moov'), box('moof'), box('mdat')]))
				process.exit(0)
			`)
			const cam = makeCamera(fake, { hksvVideoProcessing: 'transcode', isMotionActive: false })
			const delegate = new CameraRecordingDelegate(cam, { log, hap: FAKE_HAP, redact: Camera.redact })
			delegate.updateRecordingConfiguration(SELECTED_CONFIG)

			const gen = delegate.handleRecordingStreamRequest(4)
			await gen.next()
			// Update config mid-stream
			delegate.updateRecordingConfiguration({
				...SELECTED_CONFIG,
				videoCodec: { ...SELECTED_CONFIG.videoCodec, resolution: [1920, 1080, 30] },
			})
			await gen.next()
			assert.match(argAfter(readArgs(), '-vf'), /scale=w=1280:h=720/)

			// Next stream picks up the updated 1920x1080 configuration
			for await (const p of delegate.handleRecordingStreamRequest(5)) { void p }
			assert.match(argAfter(readArgs(), '-vf'), /scale=w=1920:h=1080/)
		})

		it('kills active ffmpeg immediately on destroy() (Homebridge shutdown)', async function () {
			const fake = fakeNode('rec-destroy.js', `
				process.on('SIGTERM', () => {})
				process.stdout.write(Buffer.concat([box('ftyp'), box('moov')]))
				setInterval(() => {}, 1000)
			`)
			const cam = makeCamera(fake)
			const delegate = new CameraRecordingDelegate(cam, { log, hap: FAKE_HAP, redact: Camera.redact })
			delegate.updateRecordingConfiguration(SELECTED_CONFIG)

			const gen = delegate.handleRecordingStreamRequest(6)
			await gen.next()
			const pid = readPid()
			const pending = gen.next()
			delegate.destroy()
			const res = await pending
			assert.strictEqual(res.done, true)
			assert.ok(await waitDead(pid), 'ffmpeg killed right away on destroy()')
		})
	})
})
