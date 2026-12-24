// Shared camera connection (camera Phase 3), stream source selection and SD selection (Phase 2). The describe at the end
// runs the bundled ffmpeg against it, like camera_ffmpeg_test.js.

const assert = require('assert')
const cp = require('child_process')
const crypto = require('crypto')
const dgram = require('dgram')
const fs = require('fs')
const net = require('net')
const { startCamera, SPS } = require('./integration/mock-camera.js')
const Camera = require('../lib/accessories/camera.js')
const { CameraFeed, FeedClient, containsIdr, MAX_IDLE_WARM_FEEDS } = require('../lib/camera_feed.js')
const { serveFeed } = require('../lib/rtsp_restream.js')
const { CameraRecordingDelegate, buildRecordingArgs, usableEncoder, VIDEO_ENCODERS } = require('../lib/camera_recording.js')
const { packetizeNalu, parseRtpPacket, splitAnnexBIfPresent } = require('../lib/h264_rtp.js')
const { SrtpSession } = require('../lib/srtp.js')

const wait = (ms) => new Promise((r) => setTimeout(r, ms))
async function until(fn, what, ms = 3000) {
	for (let i = 0; i < ms / 5; i++) {
		if (await fn()) return
		await wait(5)
	}
	assert.fail(`timed out: ${what}`)
}

const nal = (header, size = 100) => Buffer.concat([Buffer.from([header]), Buffer.alloc(size, 0xaa)])
const IDR = nal(0x65, 3000)
const P = nal(0x41)

const lines = []
const log = Object.fromEntries(['debug', 'info', 'warn', 'error'].map((level) => [level, (...a) => lines.push(`${level} ${a.join(' ')}`)]))

describe('shared camera connection', function () {
	let source
	let cleanup
	beforeEach(async () => { cleanup = []; lines.length = 0; source = await startCamera() })
	afterEach(async () => { cleanup.forEach((fn) => fn()); await source.close() })

	const newFeed = (opts = {}) => {
		const feed = new CameraFeed({ name: 'Cam', log, getUrl: () => source.url, group: {}, ...opts })
		cleanup.push(() => feed.destroy())
		return feed
	}

	it('finds keyframes in single, aggregated, fragmented and concatenated units', function () {
		const stapA = Buffer.concat([Buffer.from([0x78]), ...[SPS, IDR.subarray(0, 50)].map((n) => Buffer.concat([Buffer.from([0, n.length]), n]))])
		assert.ok(containsIdr(IDR) && containsIdr(stapA) && containsIdr(Buffer.concat([SPS, Buffer.from([0, 0, 0, 1]), IDR])))
		const [start, middle] = packetizeNalu(IDR, 1200)
		assert.deepStrictEqual([containsIdr(start), containsIdr(middle), containsIdr(P), containsIdr(SPS)], [true, false, false, false])
	})

	it('buffers from a keyframe on, and never without an end', async function () {
		const feed = newFeed()
		feed.warm(5000)
		await feed.open()
		source.frame(P, 1)
		source.frame(IDR, 2)
		source.frame(P, 3)
		await until(() => feed.replay().some((p) => p.ts === 3), 'packets')
		assert.strictEqual(feed.replay()[0].ts, 2, 'nothing before the keyframe')
		// Old packets are dropped a whole keyframe interval at a time
		feed.packets.forEach((p) => { p.at -= 10000 })
		source.frame(IDR, 4)
		await until(() => feed.replay().some((p) => p.ts === 4), 'second keyframe')
		assert.strictEqual(feed.replay('full')[0].ts, 2, 'the old interval still covers the time before the new keyframe')
		feed.packets.forEach((p) => { p.at -= 10000 })
		source.frame(IDR, 5)
		await until(() => feed.replay('full')[0].ts === 4, 'old interval dropped')
		assert.strictEqual(feed.bytes, feed.packets.reduce((sum, p) => sum + p.rtp.length, 0))
	})

	it('gives every reader the last keyframe over one connection, and closes after the last one', async function () {
		const feed = newFeed()
		const read = async () => {
			const client = new FeedClient(feed)
			const got = []
			client.on('rtp', (rtp) => got.push(parseRtpPacket(rtp)))
			client.on('error', () => {})
			await client.start()
			return { client, got }
		}
		const a = await read()
		for (let i = 0; i < 60; i++) source.frame(i === 0 ? IDR : P, 90000 + i * 3000)
		await until(() => a.got.length === 62, 'first reader')
		const b = await read()
		source.frame(P, 90000 + 60 * 3000)
		await until(() => b.got.length === 63, 'second reader')
		assert.strictEqual(source.connections, 1)
		assert.deepStrictEqual(b.got.map((p) => p.sequenceNumber), a.got.map((p) => p.sequenceNumber), 'same order, nothing lost')
		// Catching up: earlier frames move right up to the newest, later ones keep their time
		const times = [...new Set(b.got.map((p) => p.timestamp))]
		assert.strictEqual(times.length, 61)
		assert.ok(times.every((t, i) => i === 0 || t > times[i - 1]))
		assert.strictEqual(times[59] - times[0], 59 * 180)
		assert.strictEqual(times[60] - times[59], 3000)
		await a.client.teardown()
		assert.ok(feed.isOpen)
		await b.client.teardown()
		assert.ok(!feed.isOpen)
		await until(() => source.methods.includes('TEARDOWN'), 'TEARDOWN')
	})

	it('stays open while warm, and closes the least important feed over the limit', async function () {
		const group = {}
		const feeds = Array.from({ length: MAX_IDLE_WARM_FEEDS + 1 }, () => newFeed({ group }))
		feeds[0].warm(5000, 'motion')
		for (const feed of feeds.slice(1)) {
			feed.warm(5000, 'snapshot')
			await wait(3)
		}
		await until(() => feeds.filter((f) => f.isOpen).length === MAX_IDLE_WARM_FEEDS, 'limit')
		assert.deepStrictEqual(feeds.map((f) => f.isOpen), [true, false, true, true])
		const short = newFeed()
		short.warm(60)
		await until(() => short.isOpen, 'open')
		await until(() => !short.isOpen, 'closed when idle')
	})

	it('reconnects a persistent feed, and tells its readers when the connection fails', async function () {
		const feed = newFeed({ timings: { retryMinMs: 10, stallMs: 60 } })
		const down = []
		feed.on('down', (err) => down.push(err.message))
		feed.setPersistent()
		await until(() => feed.isOpen, 'open')
		source.drop()
		await until(() => down.length === 1 && feed.isOpen, 'reconnected')
		await until(() => down.length === 2, 'silent camera')
		assert.match(down[1], /no video received/)
		feed.destroy()
		const { connections } = source
		await wait(40)
		assert.strictEqual(source.connections, connections, 'no reconnect after shutdown')
	})

	it('reports a camera that connects but never sends video, and retries it less and less often', async function () {
		let failures = 0
		const feed = newFeed({ timings: { retryMinMs: 10, stallMs: 30 }, onConnectFailed: () => { failures++ } })
		feed.setPersistent()
		await until(() => failures === 2, 'two silent connections')
		assert.strictEqual(feed.retryMs, 40)
		let timestamp = 0
		await until(() => {
			source.frame(IDR, timestamp++)
			return feed.retryMs === 10
		}, 'reset by video')
	})

	it('goes on without audio when the camera refuses that track', async function () {
		await source.close()
		source = await startCamera({ audio: true, refuseAudio: true })
		const feed = newFeed({ withAudio: true })
		feed.warm(1000)
		await feed.open()
		assert.strictEqual(feed.hasAudio, false)
	})

	it('serves only the random path, on this computer', async function () {
		const feed = newFeed()
		feed.warm(1000)
		await feed.open()
		const served = await serveFeed(feed)
		const ask = (url) => new Promise((resolve) => {
			const socket = net.connect(new URL(url).port, '127.0.0.1', () => socket.write(`DESCRIBE ${url} RTSP/1.0\r\nCSeq: 1\r\n\r\n`))
			socket.once('data', (d) => { socket.destroy(); resolve(String(d).split('\r\n')[0]) })
		})
		assert.match(await ask(served.url), /200/)
		assert.match(await ask(served.url.replace(/\/[^/]*$/, '/guess')), /404/)
		served.close()
		await assert.rejects(new Promise((resolve, reject) => net.connect(new URL(served.url).port, '127.0.0.1', resolve).on('error', reject)))
	})

	describe('in a camera', function () {
		const newCamera = (config, data = {}) => {
			const cam = Object.assign(Object.create(Camera.prototype), {
				log, config, id: 70, name: 'Porch', vivintApi: { panelLogin: { Name: 'u', Password: 'SECRET' } }, ffmpegPath: '/nonexistent',
				data: { Name: 'Porch', CameraInternalURL: [source.url], CameraInternalURLStandard: [`${source.url}-sd`], ...data },
				hap: { StreamRequestTypes: { START: 'start', STOP: 'stop' } }, pendingSessions: {}, released: [],
			})
			cam.controller = { forceStopStreamingSession: (id) => cam.released.push(id) }
			cleanup.push(() => cam.destroy())
			return cam
		}
		const startLive = async (cam, id, video = {}, audio = { packet_time: 20 }) => {
			const socket = dgram.createSocket('udp4')
			const packets = []
			const key = crypto.randomBytes(30)
			const srtp = new SrtpSession(key)
			socket.on('message', (m) => { if ((m[1] & 0x7f) === 99) packets.push(parseRtpPacket(srtp.decryptRtp(m, 0))) })
			await new Promise((r) => socket.bind(0, '127.0.0.1', r))
			cleanup.push(() => socket.close())
			cam.pendingSessions[id] = { address: '127.0.0.1', videoPort: socket.address().port, returnVideoPort: 0, videoSRTP: key, videoSSRC: 5 }
			const err = await new Promise((r) => cam.handleStreamRequest({ type: 'start', sessionID: id, video: { pt: 99, width: 1280, mtu: 1200, ...video }, audio }, r))
			return { packets, err }
		}

		it('uses separate connections by default, as before', function () {
			const cam = newCamera({})
			assert.strictEqual(cam.usesFeeds, false)
			cam.warmUp('motion')
			assert.strictEqual(cam.feeds.size, 0)
			assert.strictEqual(newCamera({ cameraPrewarm: true, disableCameras: true }).usesFeeds, false)
			assert.strictEqual(newCamera({ prebufferCameraIds: [' porch '] }).usesFeeds, true)
			assert.strictEqual(newCamera({ prebufferCameraIds: ['', null, 7] }).usesFeeds, false)
		})

		it('shows a warmed camera at once, to several viewers over one connection', async function () {
			const cam = newCamera({ cameraPrewarm: true })
			cam.warmUp('motion')
			await until(() => cam.feed('hd').isOpen, 'warm')
			source.frame(IDR, 90000)
			source.frame(P, 93000)
			await until(() => cam.feed('hd').replay().some((p) => p.ts === 93000), 'buffered')
			const views = [await startLive(cam, 'a'), await startLive(cam, 'b')]
			for (const { packets, err } of views) {
				assert.ifError(err)
				await until(() => packets.length === 6, 'SPS, PPS, keyframe and P frame without a new one from the camera')
				assert.deepStrictEqual(packets.slice(0, 2).map((p) => p.payload[0] & 0x1f), [7, 8])
			}
			assert.strictEqual(source.connections, 1)
			source.drop()
			await until(() => cam.released.length === 2, 'both HomeKit streams released')
			assert.ok(!lines.some((l) => l.includes('SECRET')))
		})

		it('falls back to a connection of its own when a snapshot cannot use the shared one', async function () {
			const cam = newCamera({ cameraPrewarm: true })
			cam.feed('hd').warm(5000)
			await cam.feed('hd').open()
			source.frame(IDR, 1)
			// ffmpeg doesn't exist here, so both ways fail; the second must be the regular one
			await assert.rejects(cam.takeSnapshot({ width: 320 }), /ffmpeg failed to start/)
			assert.ok(lines.some((l) => l.includes('Snapshot without the shared connection')))
		})

		it('chooses SD for the Apple Watch and slow connections with liveStream auto only', function () {
			const watch = { video: { width: 320 }, audio: { packet_time: 20 } }
			const home = { video: { width: 1280 }, audio: { packet_time: 20 } }
			const away = { video: { width: 1280 }, audio: { packet_time: 60 } }
			const pick = (config, data) => [watch, home, away].map((r) => newCamera(config, data).liveQuality(r)).join()
			assert.strictEqual(pick({}), 'hd,hd,hd')
			assert.strictEqual(pick({ liveStream: 'auto' }), 'sd,hd,sd')
			assert.strictEqual(pick({ liveStream: 'sd' }), 'sd,sd,sd')
			assert.strictEqual(pick({ liveStream: 'auto' }, { CameraInternalURLStandard: undefined }), 'hd,hd,hd')
		})

		it('disableCameraAudio leaves the audio out', function () {
			const data = { CameraInternalAudioURL: ['rtsp://x/a'] }
			assert.strictEqual(newCamera({}, data).hasAudio, true)
			assert.strictEqual(newCamera({ disableCameraAudio: true }, data).hasAudio, false)
		})

		it('cameraStreamSource auto skips a source that does not answer, and remembers one that does', async function () {
			const direct = {
				CameraDirectAvailable: true, CameraIPAddress: '127.0.0.1', CameraIPPort: 1, CameraDirectStreamPath: 'd', Username: 'u', Password: 'p',
				CameraExternalURL: ['rtsp://127.0.0.1:1/ext'],
			}
			const cam = newCamera({ cameraStreamSource: 'auto' }, direct)
			assert.match(cam.rtspUrl, /127\.0\.0\.1:1\/d$/, 'the first one with a URL until it is known')
			await Promise.all([cam.resolveStreamSource(), cam.resolveStreamSource()])
			assert.strictEqual(cam.autoSource.name, 'panel')
			assert.strictEqual(source.connections, 1)
			await cam.resolveStreamSource()
			assert.strictEqual(source.connections, 1, 'remembered')
			const { packets, err } = await startLive(cam, 'a')
			assert.ifError(err)
			await until(() => source.playing.size === 1, 'live view')
			source.frame(IDR, 1)
			await until(() => packets.length > 0, 'video')
			cam.stopStream('a')
			cam.markSourceFailed()
			await cam.resolveStreamSource()
			assert.strictEqual(cam.autoSource.name, 'external', 'both earlier ones are left out for a while')
		})

		it('a recording that HomeKit closes while it is being prepared never starts ffmpeg', async function () {
			const cam = newCamera({ cameraPrewarm: true })
			const delegate = new CameraRecordingDelegate(cam, { log, hap: {} })
			delegate.updateRecordingConfiguration({})
			const next = delegate.handleRecordingStreamRequest(1).next()
			delegate.closeRecordingStream(1)
			assert.strictEqual((await next).done, true)
			assert.ok(!lines.some((l) => l.includes('Starting recording')))
			await until(() => !cam.feed('hd').isOpen, 'connection released')
		})
	})
})

let ffmpegPath = process.env.FFMPEG_PATH
if (!ffmpegPath) {
	try { ffmpegPath = require('ffmpeg-for-homebridge') } catch (_) { ffmpegPath = undefined }
}

;(ffmpegPath && fs.existsSync(ffmpegPath) ? describe : describe.skip)('shared camera connection with the bundled ffmpeg', function () {
	this.timeout(30000)
	const FPS = 15
	const FLASH = 2 // seconds: the picture turns white and a tone starts
	let nalus, sps, pps, sound

	before(function () {
		const run = (args) => cp.execFileSync(ffmpegPath, ['-hide_banner', '-loglevel', 'error', ...args, 'pipe:1'], { maxBuffer: 1 << 26 })
		const h264 = run(['-f', 'lavfi', '-i', `color=black:s=320x180:r=${FPS}:d=9,drawbox=c=white:t=fill:enable='gte(t,${FLASH})'`,
			'-c:v', 'libx264', '-preset', 'ultrafast', '-tune', 'zerolatency', '-x264-params', 'sliced-threads=0:slices=1',
			'-profile:v', 'baseline', '-pix_fmt', 'yuv420p', '-g', String(3 * FPS), '-sc_threshold', '0', '-f', 'h264'])
		const all = splitAnnexBIfPresent(h264).filter((n) => n.length > 0)
		sps = all.find((n) => (n[0] & 0x1f) === 7)
		pps = all.find((n) => (n[0] & 0x1f) === 8)
		nalus = all.filter((n) => [1, 5].includes(n[0] & 0x1f))
		sound = run(['-f', 'lavfi', '-i', `aevalsrc='if(gte(t,${FLASH}),0.5*sin(2764*t),0)':s=8000:d=9`, '-f', 'mulaw'])
	})

	/** Plays the clip in real time. Audio and video timestamps start at unrelated values, like a real camera's. */
	const play = (cam, { reports }) => {
		const startedAt = Date.now()
		let frame = 0
		let chunk = 0
		const timer = setInterval(() => {
			const t = (Date.now() - startedAt) / 1000
			while (frame / FPS <= t && frame < nalus.length) {
				if (reports && frame % FPS === 0) {
					cam.report(1, 4294900000 + frame * (90000 / FPS), startedAt + frame * 1000 / FPS)
					cam.report(3, 777000 + frame * (8000 / FPS), startedAt + frame * 1000 / FPS)
				}
				cam.frame(nalus[frame], (4294900000 + frame * (90000 / FPS)) >>> 0)
				frame++
			}
			for (; chunk * 0.02 <= t && (chunk + 1) * 160 <= sound.length; chunk++) cam.audio(sound.subarray(chunk * 160, (chunk + 1) * 160), 777000 + chunk * 160)
		}, 10)
		return () => clearInterval(timer)
	}

	for (const reports of [true, false]) {
		it(`records from before the motion with sound in sync (${reports ? 'with' : 'without'} RTCP reports), and takes the newest picture`, async function () {
			const source = await startCamera({ sps, pps, audio: true })
			const feed = new CameraFeed({ name: 'Cam', log, getUrl: () => source.url, group: {}, withAudio: true })
			const cam = Object.assign(Object.create(Camera.prototype), {
				log, ffmpegPath, id: 1, config: { cameraPrewarm: true }, vivintApi: {},
				data: { Name: 'Cam', CameraInternalURL: [source.url], CameraInternalAudioURL: ['x'] },
			})
			cam.feeds.set('hd', feed)
			let stop = () => {}
			try {
				feed.warm(60000)
				await feed.open()
				assert.ok(feed.hasAudio)
				stop = play(source, { reports })
				await wait(2600)
				// The keyframe is black, the newest frame white
				const jpeg = await cam.takeSnapshot({ width: 160 })
				const pixel = cp.execFileSync(ffmpegPath, ['-loglevel', 'error', '-f', 'mjpeg', '-i', 'pipe:0', '-vf', 'scale=1:1,format=gray', '-f', 'rawvideo', 'pipe:1'], { input: jpeg })
				assert.ok(pixel[0] > 200, `newest picture expected, brightness ${pixel[0]}`)

				await wait(900) // 3.5 s
				const input = await cam.openRecordingInput()
				assert.strictEqual(input.shared, true)
				const args = buildRecordingArgs({ rtspUrl: input.url, includeAudio: true, recordingConfig: { audioCodec: { type: 0, samplerate: 1, bitrate: 32 } } })
				const proc = cp.spawn(ffmpegPath, args)
				const chunks = []
				let stderr = ''
				proc.stdout.on('data', (d) => chunks.push(d))
				proc.stderr.on('data', (d) => { stderr += d })
				await wait(3000)
				input.close()
				await new Promise((r) => (proc.exitCode === null ? proc.on('close', r) : r()))
				const mp4 = Buffer.concat(chunks)
				assert.ok(mp4.length > 1000, stderr.slice(-1500))
				const report = cp.spawnSync(ffmpegPath, ['-hide_banner', '-f', 'mp4', '-i', 'pipe:0', '-vf', 'blackdetect=d=0.1',
					'-af', 'silencedetect=n=-30dB:d=0.1', '-f', 'null', '-'], { input: mp4 }).stderr.toString()
				const flash = Number((/black_end:([\d.]+)/.exec(report) || [])[1])
				const tone = Number((/silence_end: ([\d.]+)/.exec(report) || [])[1])
				// Recording began 3.5 s into the clip, so the flash at 2 s is only there if the buffer was used
				assert.ok(Math.abs(flash - FLASH) < 0.2, `flash at ${flash}\n${report.slice(-1500)}`)
				assert.ok(Math.abs(tone - flash) < 0.15, `tone at ${tone}, flash at ${flash}`)
				assert.strictEqual(source.connections, 1)
			} finally {
				stop()
				cam.destroy()
				await source.close()
			}
		})
	}

	it('uses a hardware encoder only if it works here, and falls back to libx264', async function () {
		const clip = ['-f', 'lavfi', '-i', 'testsrc=size=1280x720:rate=15:duration=2']
		await Promise.all(Object.keys(VIDEO_ENCODERS).map(async (wanted) => {
			const encoder = await usableEncoder(ffmpegPath, wanted, log)
			assert.ok([wanted, 'libx264'].includes(encoder))
			const args = buildRecordingArgs({ rtspUrl: 'URL', videoProcessing: 'transcode', videoEncoder: encoder, recordingConfig: {} })
			// Everything after the input, plus what the encoder needs before it
			const device = args.indexOf('-vaapi_device')
			const own = [...(device === -1 ? [] : args.slice(device, device + 2)), ...clip, ...args.slice(args.indexOf('URL') + 1)]
			const out = await new Promise((resolve, reject) => cp.execFile(ffmpegPath, own, { encoding: 'buffer', maxBuffer: 1 << 26 },
				(err, stdout, stderr) => (err ? reject(new Error(`${encoder}: ${stderr}`)) : resolve(stdout))))
			assert.ok(out.includes('moof') && out.includes('avc1'), encoder)
		}))
	})
})
