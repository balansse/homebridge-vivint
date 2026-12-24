const assert = require('assert')
const fs = require('fs')
const net = require('net')
const os = require('os')
const path = require('path')
const Camera = require('../lib/accessories/camera.js')

const logLines = []
const log = Object.assign((...a) => logLines.push(a.join(' ')), {
  debug: (...a) => logLines.push(a.join(' ')),
  info: (...a) => logLines.push(a.join(' ')),
  warn: (...a) => logLines.push(a.join(' ')),
  error: (...a) => logLines.push(a.join(' ')),
})

// A Camera instance without the HAP controller setup, for exercising the snapshot/URL logic
function camera({ ffmpegPath, data, panelLogin } = {}) {
  const cam = Object.create(Camera.prototype)
  Object.assign(cam, {
    log,
    config: {},
    data: data || {
      Name: 'Front Doorbell',
      CameraInternalURL: ['rtsp://10.0.0.5:554/hd'], CameraInternalURLStandard: ['rtsp://10.0.0.5:554/sd'],
      CameraExternalURL: ['rtsp://example.com/ext'], CameraExternalURLStandard: ['rtsp://example.com/ext-sd'],
    },
    vivintApi: { panelLogin: panelLogin || { Name: 'panel', Password: 'p@ss:w/rd' } },
    ffmpegPath: ffmpegPath || 'ffmpeg',
  })
  return cam
}

const snapshot = (cam, req = { width: 640, height: 360 }) => new Promise((resolve) => {
  let calls = 0
  cam.handleSnapshotRequest(req, (err, image) => {
    calls++
    setTimeout(() => resolve({ err, image, calls }), 100) // catch double callbacks
  })
})

describe('Camera', function () {
  let tmp
  before(() => { tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-cam-')) })
  after(() => fs.rmSync(tmp, { recursive: true, force: true }))
  beforeEach(() => { logLines.length = 0 })

  it('URL-encodes panel credentials into the RTSP URL', function () {
    const cam = camera()
    assert.strictEqual(cam.rtspUrl, 'rtsp://panel:p%40ss%3Aw%2Frd@10.0.0.5:554/hd')
    cam.config.useExternalVideoStreams = true
    assert.strictEqual(cam.rtspUrl, 'rtsp://panel:p%40ss%3Aw%2Frd@example.com/ext')
  })

  it('uses renewed panel credentials', function () {
    const cam = camera()
    cam.vivintApi.panelLogin = { Name: 'panel', Password: 'new' }
    assert.strictEqual(cam.rtspUrl, 'rtsp://panel:new@10.0.0.5:554/hd')
  })

  it('has no URL when the camera reports none', function () {
    assert.strictEqual(camera({ data: { Name: 'X' } }).rtspUrl, undefined)
  })

  it('redacts credentials and SRTP keys', function () {
    const text = Camera.redact("ffmpeg -i rtsp://panel:p%40ss@10.0.0.5/hd -srtp_out_params c2VjcmV0a2V5 'srtp://x' Error opening rtsp://u:pw@host/a")
    assert.ok(!/p%40ss|c2VjcmV0a2V5|u:pw/.test(text), text)
    assert.match(text, /rtsp:\/\/\*\*\*@10\.0\.0\.5\/hd/)
  })

  it('answers once with an error when ffmpeg is missing, without throwing', async function () {
    const res = await snapshot(camera({ ffmpegPath: path.join(tmp, 'does-not-exist') }))
    assert.ok(res.err instanceof Error)
    assert.strictEqual(res.calls, 1)
    assert.ok(logLines.every((l) => !l.includes('p@ss') && !l.includes('p%40ss')), logLines.join('\n'))
  })

  it('answers once with an error when ffmpeg fails', async function () {
    const fake = path.join(tmp, 'ffmpeg-fail.sh')
    fs.writeFileSync(fake, '#!/bin/sh\necho "Error opening input file $4" >&2\nexit 1\n', { mode: 0o755 })
    const res = await snapshot(camera({ ffmpegPath: fake }))
    assert.match(String(res.err), /exited with code 1/)
    assert.strictEqual(res.calls, 1)
    assert.ok(logLines.every((l) => !l.includes('p%40ss')), logLines.join('\n'))
  })

  it('returns the image from ffmpeg stdout', async function () {
    const fake = path.join(tmp, 'ffmpeg-ok.sh')
    fs.writeFileSync(fake, '#!/bin/sh\nprintf JPEGDATA\n', { mode: 0o755 })
    const res = await snapshot(camera({ ffmpegPath: fake }))
    assert.ifError(res.err)
    assert.strictEqual(res.image.toString(), 'JPEGDATA')
  })

  describe('snapshots (#205)', function () {
    const alive = (pid) => { try { process.kill(pid, 0); return true } catch (_) { return false } }
    const waitDead = async (pid) => { for (let i = 0; i < 100 && alive(pid); i++) await new Promise((r) => setTimeout(r, 20)); return !alive(pid) }
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
    // A fake ffmpeg that records its PID (and each run) before running `body`
    const fakeFfmpeg = (name, body) => {
      const file = path.join(tmp, name)
      fs.writeFileSync(file, `#!/bin/sh\necho $$ > "$0.pid"\necho run >> "$0.runs"\n${body}\n`, { mode: 0o755 })
      return { file, pid: () => Number(fs.readFileSync(`${file}.pid`, 'utf8')), runs: () => fs.readFileSync(`${file}.runs`, 'utf8').trim().split('\n').length }
    }

    it('waits 20 s by default, below the earliest point HAP-NodeJS gives up (22 s)', function () {
      assert.strictEqual(Camera.SNAPSHOT_TIMEOUT_MS, 20000)
      assert.strictEqual(camera().snapshotTimeoutMs, 20000)
      assert.ok(camera().snapshotTimeoutMs + camera().snapshotKillGraceMs <= 22000)
    })

    it('returns the image of a slow camera instead of stopping it early', async function () {
      const fake = fakeFfmpeg('ffmpeg-slow.sh', 'sleep 1\nprintf JPEGDATA')
      const cam = camera({ ffmpegPath: fake.file })
      cam.snapshotTimeoutMs = 3000
      const res = await snapshot(cam)
      assert.ifError(res.err)
      assert.strictEqual(res.image.toString(), 'JPEGDATA')
    })

    it('answers a hung snapshot with a timeout at the deadline, then stops ffmpeg with SIGTERM', async function () {
      const fake = fakeFfmpeg('ffmpeg-hang.sh', 'exec sleep 30')
      const cam = camera({ ffmpegPath: fake.file })
      cam.snapshotTimeoutMs = 400
      cam.snapshotKillGraceMs = 5000
      const t0 = Date.now()
      const res = await snapshot(cam)
      assert.match(String(res.err), /timed out/)
      assert.strictEqual(res.calls, 1)
      assert.ok(Date.now() - t0 < 1500, `answered after ${Date.now() - t0}ms`)
      // `sleep` exits on SIGTERM, long before the SIGKILL grace period ends
      assert.ok(await waitDead(fake.pid()), 'ffmpeg stopped by SIGTERM')
      assert.ok(logLines.some((l) => /Snapshot for 'Front Doorbell' timed out after 0.4 seconds/.test(l)), logLines.join('\n'))
      assert.ok(!logLines.some((l) => /killed with signal/.test(l)), 'our own stop is not reported as an error')
    })

    it('sends SIGKILL when ffmpeg ignores SIGTERM', async function () {
      const fake = fakeFfmpeg('ffmpeg-stubborn.sh', "trap '' TERM\nexec sleep 30")
      const cam = camera({ ffmpegPath: fake.file })
      cam.snapshotTimeoutMs = 300
      cam.snapshotKillGraceMs = 500
      const res = await snapshot(cam)
      assert.match(String(res.err), /timed out/)
      await sleep(150)
      assert.ok(alive(fake.pid()), 'still running during the grace period')
      assert.ok(await waitDead(fake.pid()), 'killed after the grace period')
      assert.strictEqual(cam.snapshotStoppers.size, 0)
    })

    it('runs one ffmpeg for requests that arrive while it runs, and a new one afterwards when cache is disabled', async function () {
      const fake = fakeFfmpeg('ffmpeg-shared.sh', 'sleep 0.5\nprintf JPEGDATA')
      const cam = camera({ ffmpegPath: fake.file })
      cam.snapshotCacheMs = 0
      const results = await Promise.all([snapshot(cam), snapshot(cam), snapshot(cam)])
      results.forEach((res) => {
        assert.ifError(res.err)
        assert.strictEqual(res.image.toString(), 'JPEGDATA')
        assert.strictEqual(res.calls, 1)
      })
      assert.strictEqual(fake.runs(), 1, 'one ffmpeg run for three requests')
      assert.ifError((await snapshot(cam)).err)
      assert.strictEqual(fake.runs(), 2, 'a later request runs ffmpeg again')
    })

    it('caches periodic snapshots for snapshotCacheSecs, bypasses cache for event snapshots or larger widths, and never caches failures', async function () {
      const fake = fakeFfmpeg('ffmpeg-cache.sh', 'printf JPEGDATA')
      const cam = camera({ ffmpegPath: fake.file })
      cam.snapshotCacheMs = 400

      // First periodic snapshot populates cache
      const r1 = await snapshot(cam, { width: 640, height: 360 })
      assert.ifError(r1.err)
      assert.strictEqual(r1.image.toString(), 'JPEGDATA')
      assert.strictEqual(fake.runs(), 1)

      // Second periodic snapshot (same or smaller width) within TTL hits cache
      const r2 = await snapshot(cam, { width: 320, height: 180 })
      assert.ifError(r2.err)
      assert.strictEqual(r2.image.toString(), 'JPEGDATA')
      assert.strictEqual(fake.runs(), 1, 'served from cache')

      // Larger requested width bypasses smaller cached snapshot
      const r3 = await snapshot(cam, { width: 1280, height: 720 })
      assert.ifError(r3.err)
      assert.strictEqual(fake.runs(), 2, 'larger width fetches fresh snapshot')

      // Event snapshot (reason: 1, e.g. doorbell ring) always bypasses cache
      const r4 = await snapshot(cam, { width: 640, height: 360, reason: 1 })
      assert.ifError(r4.err)
      assert.strictEqual(fake.runs(), 3, 'event snapshot bypasses cache')

      // After TTL expiry, periodic snapshot fetches fresh again
      await sleep(450)
      const r5 = await snapshot(cam, { width: 640, height: 360 })
      assert.ifError(r5.err)
      assert.strictEqual(fake.runs(), 4, 'expired cache fetches fresh')

      // Config clamping check
      const cfgCam = camera()
      assert.strictEqual(cfgCam.snapshotCacheMs, 5000)
      cfgCam.config = { snapshotCacheSecs: 0 }
      assert.strictEqual(cfgCam.snapshotCacheMs, 0)
      cfgCam.config = { snapshotCacheSecs: 999 }
      assert.strictEqual(cfgCam.snapshotCacheMs, 60000)
      cfgCam.config = { snapshotCacheSecs: -5 }
      assert.strictEqual(cfgCam.snapshotCacheMs, 0)
    })

    it('builds fast video-only scaled snapshot arguments without +nobuffer', function () {
      const argAfter = (args, flag) => args[args.indexOf(flag) + 1]
      const tcpArgs = Camera.buildSnapshotArgs({ rtspTransport: 'tcp', rtspUrl: 'rtsp://u:p@10.0.0.5/sd', width: 640 })
      assert.strictEqual(argAfter(tcpArgs, '-rtsp_transport'), 'tcp')
      assert.strictEqual(argAfter(tcpArgs, '-allowed_media_types'), 'video')
      assert.strictEqual(argAfter(tcpArgs, '-probesize'), '131072')
      assert.strictEqual(argAfter(tcpArgs, '-analyzeduration'), '500000')
      assert.strictEqual(argAfter(tcpArgs, '-fflags'), '+discardcorrupt')
      assert.strictEqual(argAfter(tcpArgs, '-flags'), '+low_delay')
      assert.strictEqual(argAfter(tcpArgs, '-reorder_queue_size'), '0')
      assert.ok(!tcpArgs.some((a) => String(a).includes('nobuffer')), 'must not use +nobuffer (discards Keyframe #1)')
      assert.ok(tcpArgs.indexOf('-allowed_media_types') < tcpArgs.indexOf('-i'))
      assert.strictEqual(argAfter(tcpArgs, '-i'), 'rtsp://u:p@10.0.0.5/sd')
      assert.strictEqual(argAfter(tcpArgs, '-vf'), 'scale=w=min(iw\\,640):h=-2')
      assert.strictEqual(argAfter(tcpArgs, '-vcodec'), 'mjpeg')
      assert.strictEqual(argAfter(tcpArgs, '-q:v'), '5')
      assert.strictEqual(argAfter(tcpArgs, '-f'), 'image2pipe')

      const udpArgs = Camera.buildSnapshotArgs({ rtspTransport: 'udp', rtspUrl: 'rtsp://u:p@10.0.0.5/sd' })
      assert.strictEqual(argAfter(udpArgs, '-rtsp_transport'), 'udp')
      assert.ok(!udpArgs.includes('-reorder_queue_size'), 'UDP keeps reorder queue')
      assert.ok(!udpArgs.includes('-vf'), 'no scale filter when width is omitted')
    })

    it('shares a failure between waiting requests too', async function () {
      const fake = fakeFfmpeg('ffmpeg-shared-fail.sh', 'sleep 0.3\nexit 1')
      const cam = camera({ ffmpegPath: fake.file })
      const results = await Promise.all([snapshot(cam), snapshot(cam)])
      results.forEach((res) => {
        assert.match(String(res.err), /exited with code 1/)
        assert.strictEqual(res.calls, 1)
      })
      assert.strictEqual(fake.runs(), 1)
    })

    it('reads the SD stream by default, and the HD stream when configured or when there is no SD stream', async function () {
      // Prints the input URL (argument following -i) as the "image"
      const fake = fakeFfmpeg('ffmpeg-url.sh', 'while [ $# -gt 0 ]; do if [ "$1" = "-i" ]; then printf "%s" "$2"; exit 0; fi; shift; done')
      const url = async (cam) => (await snapshot(cam)).image.toString()
      const cam = camera({ ffmpegPath: fake.file })
      cam.snapshotCacheMs = 0
      assert.strictEqual(await url(cam), 'rtsp://panel:p%40ss%3Aw%2Frd@10.0.0.5:554/sd')
      assert.ok(logLines.some((l) => /Snapshot for 'Front Doorbell' from the SD stream/.test(l)))
      cam.config = { snapshotStream: 'hd' }
      assert.strictEqual(await url(cam), 'rtsp://panel:p%40ss%3Aw%2Frd@10.0.0.5:554/hd')
      cam.config = { snapshotStream: 'bogus' }
      assert.strictEqual(await url(cam), 'rtsp://panel:p%40ss%3Aw%2Frd@10.0.0.5:554/sd', 'unknown value: default')
      cam.config = { useExternalVideoStreams: true }
      assert.strictEqual(await url(cam), 'rtsp://panel:p%40ss%3Aw%2Frd@example.com/ext-sd')
      cam.config = { useExternalVideoStreams: true, snapshotStream: 'hd' }
      assert.strictEqual(await url(cam), 'rtsp://panel:p%40ss%3Aw%2Frd@example.com/ext')

      const hdOnly = camera({ ffmpegPath: fake.file, data: { Name: 'Garage', CameraInternalURL: ['rtsp://10.0.0.6/hd'], CameraInternalURLStandard: [] } })
      hdOnly.snapshotCacheMs = 0
      assert.strictEqual(await url(hdOnly), 'rtsp://panel:p%40ss%3Aw%2Frd@10.0.0.6/hd')
      assert.ok(logLines.some((l) => /Snapshot for 'Garage' from the HD stream/.test(l)))
    })

    it('stops a running snapshot on destroy() (Homebridge shutdown)', async function () {
      const fake = fakeFfmpeg('ffmpeg-destroy.sh', "trap '' TERM\nexec sleep 30")
      const cam = camera({ ffmpegPath: fake.file })
      const pending = snapshot(cam)
      await sleep(200)
      const t0 = Date.now()
      cam.destroy()
      const res = await pending
      assert.match(String(res.err), /stopped/)
      assert.strictEqual(res.calls, 1)
      assert.ok(Date.now() - t0 < 500)
      assert.ok(await waitDead(fake.pid()), 'ffmpeg killed right away')
      assert.strictEqual(cam.snapshotStoppers.size, 0)
    })

    it('destroy() also stops an ffmpeg that is still exiting after its deadline', async function () {
      const fake = fakeFfmpeg('ffmpeg-destroy-grace.sh', "trap '' TERM\nexec sleep 30")
      const cam = camera({ ffmpegPath: fake.file })
      cam.snapshotTimeoutMs = 200
      cam.snapshotKillGraceMs = 10000
      assert.match(String((await snapshot(cam)).err), /timed out/)
      assert.ok(alive(fake.pid()), 'in the grace period')
      cam.destroy()
      assert.ok(await waitDead(fake.pid()), 'killed by destroy()')
    })
  })

  describe('camera motion messages (#206)', function () {
    const VivintApiModule = require('../lib/vivint_api.js')
    const VivintApi = VivintApiModule({}, log)
    // The real PubNub field mapping, as applied to every incoming message
    const parse = (raw) => VivintApi.prototype.parsePubNub.call(null, raw)

    // A camera with a stub motion service that records MotionDetected updates
    const motionCamera = (config = {}) => {
      const cam = camera()
      cam.config = config
      cam.id = 70
      cam.data = { Id: 70, Name: 'Front Doorbell', DeterOnDuty: false }
      cam.Characteristic = { MotionDetected: 'MotionDetected' }
      cam.motionUpdates = []
      cam.motionService = { updateCharacteristic: (c, v) => { if (c === 'MotionDetected') cam.motionUpdates.push(v) } }
      return cam
    }
    const DETER = { _id: 70, deter_on_duty: true, t: 'camera_device' }
    const STATUS = { _id: 70, act: 'camera_device', s: 1 }

    // Motion is reset after 5s; keep those timers from holding up the test run
    let realSetTimeout
    beforeEach(() => {
      realSetTimeout = global.setTimeout
      global.setTimeout = (fn, ms, ...args) => (ms === 5000 ? { unref() {} } : realSetTimeout(fn, ms, ...args))
    })
    afterEach(() => { global.setTimeout = realSetTimeout })

    it('recognises the deter and status messages by their exact fields, after the real PubNub mapping', function () {
      assert.deepStrictEqual(parse(DETER), { Id: 70, DeterOnDuty: true, Type: 'camera_device' })
      assert.deepStrictEqual(parse(STATUS), { Id: 70, ActualType: 'camera_device', Status: 1 })
      assert.strictEqual(Camera.motionMessageKind(parse(DETER)), 'deter')
      assert.strictEqual(Camera.motionMessageKind(parse(STATUS)), 'status')
      assert.strictEqual(Camera.motionMessageKind(parse({ ...STATUS, s: 0 })), 'status', 'any status value, as in vivintpy')
      assert.strictEqual(Camera.motionMessageKind(parse({ ...DETER, deter_on_duty: 1 })), 'deter', 'numeric values, like locks sending 0/1 (#121)')
      assert.strictEqual(Camera.motionMessageKind(parse({ ...DETER, deter_on_duty: false })), 'deter', 'ODC400 sends deter_on_duty: false on motion when Smart Deter is off')
      assert.strictEqual(Camera.motionMessageKind(parse({ ...DETER, deter_on_duty: 0 })), 'deter')
      assert.strictEqual(Camera.motionMessageKind(parse({ ...DETER, piv: true })), null, 'extra fields')
      assert.strictEqual(Camera.motionMessageKind(parse({ _id: 70, deter_on_duty: true })), null, 'missing fields')
      assert.strictEqual(Camera.motionMessageKind(parse({ _id: 70, s: 1 })), null)
      assert.strictEqual(Camera.motionMessageKind(undefined), null)
    })

    it('ignores them by default, as before, and logs a hint once per kind', function () {
      const cam = motionCamera()
      cam.handlePatch(parse({ ...DETER, deter_on_duty: false }))
      cam.handlePatch(parse(DETER))
      cam.handlePatch(parse(STATUS))
      assert.deepStrictEqual(cam.motionUpdates, [])
      const hints = logLines.filter((l) => /Camera \[Front Doorbell\] sent a .* Some cameras report motion only this way/.test(l))
      assert.strictEqual(hints.length, 2, hints.join('\n'))
      assert.match(hints[0], /Smart Deter message \(deter_on_duty\).*"cameraMotionFromDeter"/)
      assert.match(hints[1], /camera status message \(act\/s\).*"cameraMotionFromStatus"/)
    })

    it('still reports PersonInView / VisitorDetected motion', function () {
      const cam = motionCamera()
      cam.handlePatch(parse({ _id: 70, piv: true }))
      cam.handlePatch(parse({ _id: 70, vdt: true }))
      assert.deepStrictEqual(cam.motionUpdates, [true, true])
    })

    it('counts deter messages as motion with cameraMotionFromDeter (true or false)', function () {
      const cam = motionCamera({ cameraMotionFromDeter: true })
      cam.handlePatch(parse(DETER))
      assert.deepStrictEqual(cam.motionUpdates, [true])
      cam.handlePatch(parse({ _id: 70, deter_on_duty: false, t: 'vivint_odc400_camera_device' }))
      assert.deepStrictEqual(cam.motionUpdates, [true, true], 'ODC400 deter_on_duty: false motion')
      cam.handlePatch(parse(STATUS))
      assert.deepStrictEqual(cam.motionUpdates, [true, true], 'status messages need their own setting')
      assert.ok(logLines.some((l) => /\[Front Doorbell\] Motion from a Smart Deter message/.test(l)))
    })

    it('counts status messages as motion with cameraMotionFromStatus', function () {
      const cam = motionCamera({ cameraMotionFromStatus: true })
      cam.handlePatch(parse(STATUS))
      cam.handlePatch(parse(DETER))
      assert.deepStrictEqual(cam.motionUpdates, [true])
    })

    it('never counts fields kept from earlier messages or snapshots, and reports active motion on HomeKit reads', function () {
      const cam = motionCamera({ cameraMotionFromDeter: true, cameraMotionFromStatus: true })
      assert.strictEqual(cam.getMotionDetectedState(), false)
      cam.handlePatch(parse(DETER))
      assert.deepStrictEqual(cam.motionUpdates, [true])
      assert.strictEqual(cam.data.DeterOnDuty, true, 'the field stays in the device data')
      // HomeKit reading MotionDetected during the active motion window returns true
      assert.strictEqual(cam.getMotionDetectedState(), true)
      assert.strictEqual(cam.patchMotionKind, null)
      // Once the motion window clears, retained DeterOnDuty/Status fields must not re-trigger motion or keep GET true
      cam.clearMotion()
      assert.strictEqual(cam.getMotionDetectedState(), false)
      // The minute-by-minute snapshot carries the same fields
      cam.handleSnapshot({ Id: 70, Name: 'Front Doorbell', DeterOnDuty: true, ActualType: 'camera_device', Status: 1 })
      // Another, unrelated patch
      cam.handlePatch(parse({ _id: 70, n: 'Front Doorbell' }))
      assert.deepStrictEqual(cam.motionUpdates, [true, false])
      assert.strictEqual(cam.getMotionDetectedState(), false)
      assert.strictEqual(cam.patchMotionKind, null)
    })
  })

  describe('.isDoorbell (#12, #32)', function () {
    const cam = (names, id = 70) => ({ id, names })
    it('detects doorbells by name, as before', function () {
      assert.strictEqual(Camera.isDoorbell(cam(['Front Doorbell'])), true)
      assert.strictEqual(Camera.isDoorbell(cam(['DOORBELL cam'])), true)
      assert.strictEqual(Camera.isDoorbell(cam(['Front Door'])), false)
      assert.strictEqual(Camera.isDoorbell(cam(['Front Door']), {}), false)
    })

    it('detects doorbells listed by ID or name in doorbellCameraIds', function () {
      const config = { doorbellCameraIds: ['71', ' front door ', '', null] }
      assert.strictEqual(Camera.isDoorbell(cam(['Front Door'], 99), config), true, 'by name, case/space-insensitive')
      assert.strictEqual(Camera.isDoorbell(cam(['Garage Camera'], 71), config), true, 'by id')
      assert.strictEqual(Camera.isDoorbell(cam(['Garage Camera'], 72), config), false)
      assert.strictEqual(Camera.isDoorbell(cam(['Garage Camera'], 71), { doorbellCameraIds: [71] }), true, 'numeric id')
      assert.strictEqual(Camera.isDoorbell(cam([undefined, 'Front Door'], 5), config), true, 'sanitized name variant')
      assert.strictEqual(Camera.isDoorbell(cam(['Patio'], 5), { doorbellCameraIds: 'Patio' }), false, 'ignores a non-list value')
    })

    it('detects doorbells automatically from CapabilityCategory (Doorbell=2) and Vivint/Vivotek doorbell models', function () {
      // Field-confirmed DBC350 Doorbell CapabilityCategory includes { Type: 2, Capability: [4] }
      assert.strictEqual(Camera.isDoorbell({
        id: 50,
        names: ['Front Entrance'],
        capabilityCategory: [{ Type: 1, Capability: [3, 5] }, { Type: 2, Capability: [4] }],
      }), true)
      // Indoor/outdoor IDC350/ODC400 cameras only advertise Type 1, 11, 8
      assert.strictEqual(Camera.isDoorbell({
        id: 46,
        names: ['Front Porch'],
        capabilityCategory: [{ Type: 1, Capability: [3, 5] }, { Type: 11, Capability: [61] }, { Type: 8, Capability: [31] }],
        actualType: 'vivint_odc400_camera_device',
      }), false)
      assert.strictEqual(Camera.isDoorbell({ id: 50, names: ['Front Entrance'], actualType: 'vivint_dbc350_camera_device' }), true)
      assert.strictEqual(Camera.isDoorbell({ id: 50, names: ['Front Entrance'], actualType: 'vivint_dbc300_camera_device' }), true)
      assert.strictEqual(Camera.isDoorbell({ id: 50, names: ['Front Entrance'], actualType: 'vivotek_db8332_camera_device' }), true)
      assert.strictEqual(Camera.isDoorbell({ id: 47, names: ['Garage'], actualType: 'vivint_idc350_camera_device' }), false)
    })
  })

  describe('live streaming (#171, #174, #134)', function () {
    const SRTP_KEY = Buffer.alloc(30, 0x42)
    const session = () => ({
      address: '127.0.0.1', videoPort: 50000, returnVideoPort: 0, videoSSRC: 111, videoSRTP: SRTP_KEY,
      audioPort: 50004, returnAudioPort: 0, audioSSRC: 222, audioSRTP: SRTP_KEY,
    })
    const request = (audio = true) => ({
      sessionID: 'S1', type: 'start',
      video: { width: 1280, height: 720, fps: 30, pt: 99 },
      ...(audio ? { audio: { pt: 110 } } : {}),
    })

    describe('prepareStream & UDP port reservation', function () {
      it('reserves distinct non-adjacent UDP ports and returns returnAudioPort to HomeKit (matching ffmpeg localrtcpport)', async function () {
        const ports = await Camera.reserveUdpPorts(2, 'udp4')
        assert.strictEqual(ports.length, 2)
        assert.ok(ports[0] > 0 && ports[1] > 0)
        assert.ok(Math.abs(ports[0] - ports[1]) > 1, `ports ${ports} must be distinct and non-adjacent`)

        const cam = camera()
        cam.pendingSessions = {}
        let ssrcSeq = 1000
        cam.hap = { CameraController: { generateSynchronisationSource: () => ++ssrcSeq } }
        const key = Buffer.alloc(16, 1)
        const salt = Buffer.alloc(14, 2)
        const resp = await new Promise((resolve, reject) => {
          cam.prepareStream({
            sessionID: 'P1',
            targetAddress: '10.0.0.9',
            addressVersion: 'ipv4',
            video: { port: 50000, srtpCryptoSuite: 0, srtp_key: key, srtp_salt: salt },
            audio: { port: 50004, srtpCryptoSuite: 0, srtp_key: key, srtp_salt: salt },
          }, (err, r) => (err ? reject(err) : resolve(r)))
        })
        const pending = cam.pendingSessions.P1
        assert.strictEqual(resp.video.port, pending.returnVideoPort)
        assert.strictEqual(resp.audio.port, pending.returnAudioPort, 'audio RTCP port must match ffmpeg localrtcpport')
        assert.ok(Math.abs(resp.video.port - resp.audio.port) > 1)
      })
    })

    describe('direct live-streaming session lifecycle', function () {
      const streamingCamera = (port, config = {}) => {
        const cam = camera({
          data: {
            Name: 'Front Doorbell',
            CameraInternalURL: [`rtsp://127.0.0.1:${port}/hd`],
          },
        })
        cam.config = config
        cam.hap = { StreamRequestTypes: { START: 'start', STOP: 'stop', RECONFIGURE: 'reconfigure' } }
        cam.forceStopped = []
        cam.controller = { forceStopStreamingSession: (id) => cam.forceStopped.push(id) }
        cam.pendingSessions = {}
        cam.ongoingSessions = {}
        cam.prepare = (id) => { cam.pendingSessions[id] = session() }
        return cam
      }
      const start = (cam, id = 'S1') => new Promise((resolve) => {
        cam.prepare(id)
        let calls = 0
        let first
        cam.handleStreamRequest({ ...request(), sessionID: id, type: 'start' }, (err) => {
          calls++
          if (calls === 1) first = err
          setTimeout(() => resolve({ err: first, calls: () => calls }), 50)
        })
      })
      const stop = (cam, id = 'S1') => new Promise((resolve) => cam.handleStreamRequest({ sessionID: id, type: 'stop' }, resolve))

      it('defaults rtspTransport to tcp for unknown config values', function () {
        const cam = streamingCamera(9, { rtspTransport: 'http' })
        assert.strictEqual(cam.rtspTransport, 'tcp')
      })

      it('answers START immediately and releases the HomeKit stream slot when the camera refuses connections', async function () {
        const cam = streamingCamera(9)
        const t0 = Date.now()
        const res = await start(cam)
        assert.ifError(res.err)
        assert.ok(Date.now() - t0 < 250)
        for (let i = 0; i < 60 && cam.forceStopped.length === 0; i++) await new Promise((r) => setTimeout(r, 25))
        assert.deepStrictEqual(cam.forceStopped, ['S1'], 'HomeKit stream slot released on connect failure')
        assert.deepStrictEqual(cam.ongoingSessions, {})
        assert.strictEqual(res.calls(), 1)
        assert.ok(logLines.some((l) => /Direct RTSP->SRTP stream for session S1 failed before first frame/.test(l)), logLines.join('\n'))
      })

      it('stops a hanging stream after the first-frame watchdog timeout and releases the slot', async function () {
        const sockets = new Set()
        const hangServer = net.createServer((s) => {
          sockets.add(s)
          s.on('close', () => sockets.delete(s))
        })
        await new Promise((r) => hangServer.listen(0, '127.0.0.1', r))
        try {
          const cam = streamingCamera(hangServer.address().port)
          cam.firstFrameTimeoutMs = 350
          const res = await start(cam)
          assert.ifError(res.err)
          for (let i = 0; i < 60 && cam.forceStopped.length === 0; i++) await new Promise((r) => setTimeout(r, 25))
          assert.deepStrictEqual(cam.forceStopped, ['S1'])
          assert.deepStrictEqual(cam.ongoingSessions, {})
          assert.ok(logLines.some((l) => /No video from the camera within \d+s; stopping direct stream for session S1/.test(l)), logLines.join('\n'))
        } finally {
          for (const s of sockets) s.destroy()
          await new Promise((r) => hangServer.close(r))
        }
      })

      it('refuses more than CAMERA_STREAM_COUNT concurrent streams, accepts after STOP, and cleans up on destroy()', async function () {
        const sockets = new Set()
        const hangServer = net.createServer((s) => {
          sockets.add(s)
          s.on('close', () => sockets.delete(s))
        })
        await new Promise((r) => hangServer.listen(0, '127.0.0.1', r))
        try {
          const cam = streamingCamera(hangServer.address().port)
          assert.strictEqual(Camera.CAMERA_STREAM_COUNT, 2)
          assert.ifError((await start(cam, 'A')).err)
          assert.ifError((await start(cam, 'B')).err)
          assert.match(String((await start(cam, 'C')).err), /Too many concurrent streams/)
          await stop(cam, 'A')
          assert.ifError((await start(cam, 'D')).err)
          assert.deepStrictEqual(Object.keys(cam.ongoingSessions).sort(), ['B', 'D'])
          cam.prepare('pending')
          cam.destroy()
          assert.deepStrictEqual(cam.ongoingSessions, {})
          assert.deepStrictEqual(cam.pendingSessions, {})
        } finally {
          for (const s of sockets) s.destroy()
          await new Promise((r) => hangServer.close(r))
        }
      })

      it('answers a START for an unknown session or missing /None URL cleanly', async function () {
        const cam = streamingCamera(9)
        const unknownErr = await new Promise((resolve) => cam.handleStreamRequest({ ...request(), sessionID: 'nope', type: 'start' }, resolve))
        assert.match(String(unknownErr), /Unknown streaming session/)

        const noneCam = camera({
          data: {
            Name: 'Doorbell Test',
            ActualType: 'vivint_dbc450_camera_device',
            CameraInternalURL: ['rtsp://10.0.0.5:8554/None'],
            CameraExternalTLSURL: ['rtsp://v.vivintsky.com:443/10P0P0P5/8554/None'],
          },
        })
        assert.strictEqual(noneCam.rtspUrl, undefined, 'literal /None panel RTSP URL is treated as absent')
        noneCam.config = { cameraStreamSource: 'external' }
        assert.strictEqual(noneCam.rtspUrl, undefined, 'literal /None external RTSP URL is treated as absent')
        noneCam.hap = { StreamRequestTypes: { START: 'start', STOP: 'stop', RECONFIGURE: 'reconfigure' } }
        noneCam.pendingSessions = { N1: session() }
        noneCam.ongoingSessions = {}
        const noUrlErr = await new Promise((resolve) => noneCam.handleStreamRequest({ ...request(), sessionID: 'N1', type: 'start' }, resolve))
        assert.match(String(noUrlErr), /No stream URL/)
      })
    })
  })

  describe('stream sources & thumbnails (vivintpy PR #440)', function () {
    const richCameraData = () => ({
      Id: 50,
      Name: 'Driveway',
      ActualType: 'vivint_odc400_camera_device',
      CameraInternalURL: ['rtsp://10.0.0.5:8554/Video-50'],
      CameraInternalURLStandard: ['rtsp://10.0.0.5:8554/Video-50_SD'],
      CameraExternalURL: ['rtsp://livevid.vivint.com:443/x/Video-50'],
      CameraExternalURLStandard: ['rtsp://livevid.vivint.com:443/x/Video-50_SD'],
      CameraExternalTLSURL: ['rtsp://v.vivintsky.com:443/x/Video-50'],
      CameraExternalTLSURLStandard: ['rtsp://v.vivintsky.com:443/x/Video-50_SD'],
      CameraDirectAvailable: true,
      CameraIPAddress: '192.168.4.89',
      CameraIPPort: '554',
      CameraDirectStreamPath: 'stream1,audio=opus',
      CameraDirectStreamPathStandard: 'stream2,audio=opus',
      Username: 'cam',
      Password: 'c@m:pw/1',
      CameraThumbnailDate: '2026-01-02T03:04:05',
    })

    it('prefers external TLS URLs rewritten to rtsps:// and falls back to plain external URLs', function () {
      const cam = camera({ data: richCameraData() })
      cam.config.useExternalVideoStreams = true
      assert.strictEqual(cam.rtspUrl, 'rtsps://panel:p%40ss%3Aw%2Frd@v.vivintsky.com:443/x/Video-50')
      assert.strictEqual(cam.rtspUrl_SD, 'rtsps://panel:p%40ss%3Aw%2Frd@v.vivintsky.com:443/x/Video-50_SD')

      // Explicit cameraStreamSource overrides legacy useExternalVideoStreams
      cam.config.cameraStreamSource = 'panel'
      assert.strictEqual(cam.rtspUrl, 'rtsp://panel:p%40ss%3Aw%2Frd@10.0.0.5:8554/Video-50')

      // Falls back to plain external URL when CameraExternalTLSURL is absent
      delete cam.data.CameraExternalTLSURL
      delete cam.data.CameraExternalTLSURLStandard
      cam.config.cameraStreamSource = 'external'
      assert.strictEqual(cam.rtspUrl, 'rtsp://panel:p%40ss%3Aw%2Frd@livevid.vivint.com:443/x/Video-50')
      assert.strictEqual(cam.rtspUrl_SD, 'rtsp://panel:p%40ss%3Aw%2Frd@livevid.vivint.com:443/x/Video-50_SD')
    })

    it('uses direct LAN camera RTSP when cameraStreamSource is direct, skipping Ping CS6022 and falling back to panel', function () {
      const cam = camera({ data: richCameraData() })
      cam.config.cameraStreamSource = 'direct'
      assert.strictEqual(cam.rtspUrl, 'rtsp://cam:c%40m%3Apw%2F1@192.168.4.89:554/stream1,audio=opus')
      assert.strictEqual(cam.rtspUrl_SD, 'rtsp://cam:c%40m%3Apw%2F1@192.168.4.89:554/stream2,audio=opus')

      // Ping CS6022 skipped -> falls back to panel URL
      cam.data.ActualType = 'alpha_cs6022_camera_device'
      assert.strictEqual(cam.rtspUrl, 'rtsp://panel:p%40ss%3Aw%2Frd@10.0.0.5:8554/Video-50')

      // CameraDirectAvailable=false -> falls back to panel URL
      cam.data.ActualType = 'vivint_odc400_camera_device'
      cam.data.CameraDirectAvailable = false
      assert.strictEqual(cam.rtspUrl, 'rtsp://panel:p%40ss%3Aw%2Frd@10.0.0.5:8554/Video-50')
    })

    it('parses CameraThumbnailDate in UTC across all vivintpy formats and calls thumbnail API', async function () {
      assert.strictEqual(Camera.parseThumbnailDate('2026-01-02T03:04:05.678000').toISOString(), '2026-01-02T03:04:05.678Z')
      assert.strictEqual(Camera.parseThumbnailDate('2026-01-02T03:04:05.678Z').toISOString(), '2026-01-02T03:04:05.678Z')
      assert.strictEqual(Camera.parseThumbnailDate('2026-01-02T03:04:05').toISOString(), '2026-01-02T03:04:05.000Z')
      assert.strictEqual(Camera.parseThumbnailDate('2026-01-02T03:04:05Z').toISOString(), '2026-01-02T03:04:05.000Z')
      assert.strictEqual(Camera.parseThumbnailDate('not-a-date'), null)
      assert.strictEqual(Camera.parseThumbnailDate(null), null)

      const thumbCalls = []
      const cam = camera({ data: richCameraData() })
      cam.id = 50
      cam.vivintApi = {
        requestCameraThumbnail: async (id) => { thumbCalls.push(['req', id]) },
        getCameraThumbnailUrl: async (id, ts) => { thumbCalls.push(['url', id, ts]); return 'https://thumb/50.jpg' },
      }
      await cam.requestThumbnail()
      const url = await cam.getThumbnailUrl()
      assert.strictEqual(url, 'https://thumb/50.jpg')
      assert.deepStrictEqual(thumbCalls, [['req', 50], ['url', 50, Date.parse('2026-01-02T03:04:05Z')]])

      delete cam.data.CameraThumbnailDate
      assert.strictEqual(await cam.getThumbnailUrl(), null)
    })
  })

  describe('cameras without a stream URL (DBC450)', function () {
    const none = ['rtsp://192.168.1.2:8554/None']
    const dbc450 = (thumbnail = async () => Buffer.from('JPEG')) => {
      const cam = camera({ data: { Id: 9, Name: 'Gen 3', Online: true, CameraInternalURL: none, CameraInternalURLStandard: none,
        CameraThumbnailDate: '2026-12-22T19:59:11Z' } })
      cam.id = 9
      cam.requested = 0
      cam.downloads = []
      cam.vivintApi = {
        requestCameraThumbnail: async () => { cam.requested++ },
        getCameraThumbnail: async (id, ts) => { cam.downloads.push([id, ts]); return thumbnail() },
      }
      return cam
    }

    it("uses Vivint's still image as the snapshot and downloads it again only when it changes", async function () {
      const cam = dbc450()
      for (let i = 0; i < 3; i++) assert.strictEqual(String((await snapshot(cam)).image), 'JPEG')
      assert.deepStrictEqual(cam.downloads, [[9, Date.parse('2026-12-22T19:59:11Z')]])
      assert.strictEqual(cam.requested, 1, 'a new image is requested at most once a minute')

      cam.data.CameraThumbnailDate = '2026-12-22T20:05:00Z'
      cam.thumbnailRequestedAt -= 61000
      await snapshot(cam)
      assert.strictEqual(cam.downloads.length, 2)
      assert.strictEqual(cam.requested, 2)
    })

    it('answers once with an error when there is no still image, it fails, or the camera is offline', async function () {
      const failing = dbc450(async () => { throw new Error('HTTP 500') })
      failing.vivintApi.requestCameraThumbnail = async () => { throw new Error('nope') }
      const missing = dbc450(async () => null)
      const undated = dbc450()
      delete undated.data.CameraThumbnailDate
      const offline = dbc450()
      offline.data.Online = false
      for (const cam of [failing, missing, undated, offline]) {
        const res = await snapshot(cam)
        assert.ok(res.err instanceof Error)
        assert.strictEqual(res.calls, 1)
      }
      assert.strictEqual(offline.requested, 0)
    })

    it('slows down repeated live view requests and logs the reason once', async function () {
      this.timeout(6000)
      const cam = dbc450()
      const start = (id) => new Promise((resolve) => {
        const t = Date.now()
        cam.pendingSessions = { [id]: {} }
        cam.startStream(id, {}, (err) => resolve({ err, ms: Date.now() - t }))
      })
      const waits = []
      for (const id of ['a', 'b', 'c', 'd']) {
        const { err, ms } = await start(id)
        assert.match(String(err), /No stream URL/)
        waits.push(ms)
      }
      assert.ok(waits[0] < 200 && waits[1] >= 450 && waits[2] >= 950 && waits[3] >= 950 && waits[3] < 2000, waits.join())
      assert.strictEqual(logLines.filter((l) => /Cannot start live view/.test(l)).length, 1)

      cam.lastRefusalAt -= 61000
      assert.ok((await start('e')).ms < 200, 'immediate again after a quiet minute')
      assert.strictEqual(cam.pendingRefusals.size, 0)
    })

    it('answers a refusal that is still waiting when HomeKit stops the session or Homebridge shuts down', async function () {
      const cam = dbc450()
      cam.hap = { StreamRequestTypes: { START: 'start', STOP: 'stop', RECONFIGURE: 'reconfigure' } }
      cam.lastRefusalAt = Date.now()
      cam.refusals = 2
      const answers = []
      cam.pendingSessions = { x: {}, y: {} }
      cam.handleStreamRequest({ type: 'start', sessionID: 'x' }, (err) => answers.push(['x', Boolean(err)]))
      cam.handleStreamRequest({ type: 'start', sessionID: 'y' }, (err) => answers.push(['y', Boolean(err)]))
      cam.handleStreamRequest({ type: 'stop', sessionID: 'x' }, () => answers.push(['stop']))
      assert.deepStrictEqual(answers, [['x', true], ['stop']])
      cam.destroy()
      assert.deepStrictEqual(answers[2], ['y', true])
      await new Promise((r) => setTimeout(r, 1100))
      assert.strictEqual(answers.length, 3, 'never answered twice')
    })
  })

  describe('Beam gRPC camera control switches (vivintpy / hacs-vivint)', function () {
    function makeChar() {
      const listeners = {}
      const ch = {
        value: false,
        on(ev, fn) { listeners[ev] = fn; return ch },
        updateValue(v) { ch.value = v; return ch },
        triggerGet: () => new Promise((res, rej) => listeners.get((e, v) => e ? rej(e) : res(v))),
        triggerSet: (v) => new Promise((res, rej) => listeners.set(v, (e) => e ? rej(e) : res())),
      }
      return ch
    }
    class MockSwitch {
      constructor(name, subtype) {
        this.displayName = name
        this.subtype = subtype
        this.chars = new Map()
      }
      getCharacteristic(k) {
        if (!this.chars.has(k)) this.chars.set(k, makeChar())
        return this.chars.get(k)
      }
      updateCharacteristic(k, v) { this.getCharacteristic(k).updateValue(v); return this }
    }
    function makeSwitchHarness(config, dataOverrides = {}, apiOverrides = {}, existingServices = []) {
      const services = [...existingServices]
      const accessory = {
        context: { id: 50, name: 'Porch Cam' },
        getService: () => null,
        getServiceById: (ctor, sub) => services.find((s) => s instanceof ctor && s.subtype === sub),
        addService: (s) => { services.push(s); return s },
        removeService: (s) => { const i = services.indexOf(s); if (i >= 0) services.splice(i, 1) },
      }
      const homebridge = {
        hap: {
          uuid: { generate: (s) => s },
          Service: { Battery: class {}, MotionSensor: class {}, ContactSensor: class {}, Switch: MockSwitch, AccessoryInformation: class {} },
          Characteristic: { On: 'On', MotionDetected: 'MotionDetected', ContactSensorState: 'ContactSensorState' },
          SRTPCryptoSuites: { AES_CM_128_HMAC_SHA1_80: 0 },
          H264Profile: { BASELINE: 0, MAIN: 1, HIGH: 2 },
          H264Level: { LEVEL3_1: 0, LEVEL3_2: 1, LEVEL4_0: 2 },
          AudioStreamingCodecType: { AAC_ELD: 0 },
          AudioStreamingSamplerate: { KHZ_16: 0 },
        },
      }
      const data = {
        Id: 50,
        Name: 'Porch Cam',
        Type: 'camera_device',
        ActualType: 'vivint_odc400_camera_device',
        CameraInternalURL: ['rtsp://10.0.0.5:8554/Video-50'],
        CameraPrivacy: false,
        DeterOnDuty: false,
        CameraExtendChimeEnabled: false,
        Features: { Features_DETER: true },
        CapabilityCategory: [{ Type: 1, Capability: [15, 36, 45, 62] }],
        ...dataOverrides,
      }
      const apiCalls = []
      const vivintApi = {
        isOAuth: true,
        panelLogin: { Name: 'panel', Password: 'pw' },
        setCameraPrivacyMode: async (id, v) => { apiCalls.push(['privacy', id, v]) },
        setCameraDeterMode: async (id, v) => { apiCalls.push(['deter', id, v]) },
        setCameraChimeExtender: async (id, v) => { apiCalls.push(['chimeExt', id, v]) },
        rebootCamera: async (id, t) => { apiCalls.push(['reboot', id, t]) },
        ...apiOverrides,
      }
      const cam = new Camera(accessory, data, { disableCameras: true, ...config }, log, homebridge, vivintApi)
      cam.rebootResetMs = 25
      return { cam, accessory, services, apiCalls }
    }

    it('omits all Beam switches by default and removes stale cached switches in place', function () {
      const stale = [
        new MockSwitch('Porch Cam Privacy Mode', 'privacy-mode'),
        new MockSwitch('Porch Cam Deter Mode', 'deter-mode'),
        new MockSwitch('Porch Cam Chime Extender', 'chime-extender'),
        new MockSwitch('Porch Cam Reboot', 'camera-reboot'),
      ]
      const { cam, services } = makeSwitchHarness({}, {}, {}, stale)
      assert.strictEqual(cam.privacyService, null)
      assert.strictEqual(cam.deterService, null)
      assert.strictEqual(cam.chimeExtenderService, null)
      assert.strictEqual(cam.rebootService, null)
      assert.strictEqual(services.length, 0)
    })

    it('adds capability-gated Privacy, Deter, Chime Extender, and momentary Reboot switches and updates on patches', async function () {
      const { cam, apiCalls } = makeSwitchHarness({
        showCameraPrivacySwitches: true,
        showCameraDeterSwitches: true,
        showCameraChimeExtenderSwitches: true,
        showCameraRebootSwitches: true,
      })
      assert.ok(cam.privacyService)
      assert.ok(cam.deterService)
      assert.ok(cam.chimeExtenderService)
      assert.ok(cam.rebootService)

      await cam.privacyService.getCharacteristic('On').triggerSet(true)
      assert.strictEqual(await cam.privacyService.getCharacteristic('On').triggerGet(), true)

      await cam.deterService.getCharacteristic('On').triggerSet(true)
      assert.strictEqual(await cam.deterService.getCharacteristic('On').triggerGet(), true)

      await cam.chimeExtenderService.getCharacteristic('On').triggerSet(true)
      assert.strictEqual(await cam.chimeExtenderService.getCharacteristic('On').triggerGet(), true)

      await cam.rebootService.getCharacteristic('On').triggerSet(true)
      assert.strictEqual(await cam.rebootService.getCharacteristic('On').triggerGet(), true)
      await new Promise((r) => setTimeout(r, 50))
      assert.strictEqual(await cam.rebootService.getCharacteristic('On').triggerGet(), false)

      assert.deepStrictEqual(apiCalls, [
        ['privacy', 50, true],
        ['deter', 50, true],
        ['chimeExt', 50, true],
        ['reboot', 50, 'camera_device'],
      ])

      // PubNub patch reflects state updates
      cam.handlePatch({ Id: 50, CameraPrivacy: false, DeterOnDuty: false, CameraExtendChimeEnabled: false })
      assert.strictEqual(cam.privacyService.getCharacteristic('On').value, false)
      assert.strictEqual(cam.deterService.getCharacteristic('On').value, false)
      assert.strictEqual(cam.chimeExtenderService.getCharacteristic('On').value, false)
      cam.destroy()
    })

    it('skips switches when the camera lacks the capability/feature and warns when authMethod is not oauth', function () {
      const { cam } = makeSwitchHarness(
        {
          showCameraPrivacySwitches: true,
          showCameraDeterSwitches: true,
          showCameraChimeExtenderSwitches: true,
          showCameraRebootSwitches: true,
        },
        { Features: {}, CapabilityCategory: [{ Type: 1, Capability: [15] }] },
        { isOAuth: false }
      )
      assert.ok(cam.privacyService)
      assert.strictEqual(cam.deterService, null)
      assert.strictEqual(cam.chimeExtenderService, null)
      assert.strictEqual(cam.rebootService, null)
      assert.ok(logLines.some((l) => l.includes('authMethod') && l.includes('oauth')))
      cam.destroy()
    })

    it('logs redacted stream summary by default and dumps full external RTSP URLs only when showCameraConfig is true', function () {
      const AccessoryInformation = class {}
      const infoService = {
        getCharacteristic: () => ({ value: 'Vivint' }),
      }
      const makeAccessory = () => ({
        context: { id: 50, name: 'Porch Cam' },
        getService: (svc) => (svc === AccessoryInformation ? infoService : null),
        getServiceById: () => null,
        addService: (s) => s,
        removeService: () => {},
      })
      const homebridge = {
        hap: {
          uuid: { generate: (s) => s },
          Service: { Battery: class {}, MotionSensor: class {}, ContactSensor: class {}, Switch: MockSwitch, AccessoryInformation },
          Characteristic: { Manufacturer: 'Manufacturer', Model: 'Model', MotionDetected: 'MotionDetected' },
          SRTPCryptoSuites: { AES_CM_128_HMAC_SHA1_80: 0 },
          H264Profile: { BASELINE: 0, MAIN: 1, HIGH: 2 },
          H264Level: { LEVEL3_1: 0, LEVEL3_2: 1, LEVEL4_0: 2 },
          AudioStreamingCodecType: { AAC_ELD: 0 },
          AudioStreamingSamplerate: { KHZ_16: 0 },
        },
      }
      const camData = {
        Id: 50,
        Name: 'Porch Cam',
        Type: 'camera_device',
        ActualType: 'vivint_odc400_camera_device',
        HighDefinitionResolution: '1280x720',
        StandardDefinitionResolution: '720x400',
        CameraInternalURL: ['rtsp://10.0.0.5:8554/Video-50'],
        CameraExternalTLSURL: ['rtsp://v.vivintsky.com:443/10P0P0P5/8554/Video-50'],
        CameraExternalTLSURLStandard: ['rtsp://v.vivintsky.com:443/10P0P0P5/8554/Video-50_SD'],
        CameraExternalURL: ['rtsp://livevid.vivint.com:443/10P0P0P5/8554/Video-50'],
        CameraDirectAvailable: true,
        CameraIPAddress: '192.168.7.191',
        CameraIPPort: 554,
        CameraDirectStreamPath: 'stream2,audio=opus',
        Username: 'camuser',
        Password: 'SecretCamPassword99',
      }
      const api = { panelLogin: { Name: 'paneluser', Password: 'SecretPanelPassword88' } }

      // 1. Default (showCameraConfig off): redacted summary only, zero credentials
      const camDefault = new Camera(makeAccessory(), camData, { disableCameras: true }, log, homebridge, api)
      const defaultJoined = logLines.join('\n')
      assert.ok(defaultJoined.includes('Camera [Porch Cam] streams:'), defaultJoined)
      assert.ok(defaultJoined.includes('panel=rtsp://***@10.0.0.5:8554/Video-50'), defaultJoined)
      assert.ok(defaultJoined.includes('external=rtsps://***@v.vivintsky.com:443/10P0P0P5/8554/Video-50'), defaultJoined)
      assert.ok(defaultJoined.includes('directLan=rtsp://***@192.168.7.191:554/stream2,audio=opus'), defaultJoined)
      assert.ok(!defaultJoined.includes('SecretPanelPassword88'), 'must never leak panel password when showCameraConfig is off')
      assert.ok(!defaultJoined.includes('SecretCamPassword99'), 'must never leak camera password when showCameraConfig is off')
      assert.ok(!defaultJoined.includes('external RTSP URL (HD):'), 'must not dump unredacted external URL when showCameraConfig is off')
      camDefault.destroy()

      // 2. Explicit opt-in (showCameraConfig: true): dumps config without -re + full external URLs
      logLines.length = 0
      const camOptIn = new Camera(makeAccessory(), camData, { disableCameras: true, showCameraConfig: true }, log, homebridge, api)
      const cfgLine = logLines.find((l) => l.includes('Camera [Porch Cam] configuration:'))
      assert.ok(cfgLine, 'logged camera config')
      assert.ok(cfgLine.includes('-rtsp_transport tcp -i rtsp://paneluser:SecretPanelPassword88@10.0.0.5:8554/Video-50'), cfgLine)
      assert.ok(!cfgLine.includes(' -re '), 'must not include -re on live RTSP stream')
      assert.ok(logLines.some((l) => l.includes('Camera [Porch Cam] external RTSP URL (HD): rtsps://paneluser:SecretPanelPassword88@v.vivintsky.com:443/10P0P0P5/8554/Video-50')), logLines.join('\n'))
      assert.ok(logLines.some((l) => l.includes('Camera [Porch Cam] external RTSP URL (SD): rtsps://paneluser:SecretPanelPassword88@v.vivintsky.com:443/10P0P0P5/8554/Video-50_SD')), logLines.join('\n'))
      assert.ok(logLines.some((l) => l.includes('Camera [Porch Cam] external RTSP URL (non-TLS HD): rtsp://paneluser:SecretPanelPassword88@livevid.vivint.com:443/10P0P0P5/8554/Video-50')), logLines.join('\n'))
      camOptIn.destroy()
    })

    it('skips /None placeholders in favour of a real URL, and does not start ffmpeg for offline cameras', async function () {
      const cam = Object.create(Camera.prototype)
      Object.assign(cam, {
        log,
        config: {},
        data: { Name: 'Cam', CameraInternalURL: ['rtsp://10.0.0.5:8554/None', 'rtsp://10.0.0.5:8554/Video-5'] },
        vivintApi: { panelLogin: { Name: 'u', Password: 'p' } },
        ffmpegPath: '/must/not/spawn',
      })
      assert.strictEqual(cam.rtspUrl, 'rtsp://u:p@10.0.0.5:8554/Video-5')
      cam.data.Online = false
      await assert.rejects(cam.takeSnapshot({}), /Camera is offline/)
      cam.data = { Name: 'Cam', CameraInternalURL: ['rtsp://10.0.0.5:8554/None'] }
      assert.strictEqual(cam.rtspUrl, undefined)
      cam.destroy()
    })

    it('logs redacted [StreamMetrics] for snapshots without leaking credentials', async function () {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-metrics-'))
      try {
        const fakeSnap = path.join(tmpDir, 'metrics-snap.sh')
        fs.writeFileSync(fakeSnap, '#!/bin/sh\nprintf "\\377\\330\\377\\331"\n', { mode: 0o755 })

        const cam = Object.create(Camera.prototype)
        Object.assign(cam, {
          log,
          config: { snapshotCacheSecs: 0 },
          data: {
            Name: 'Doorbell',
            CameraInternalURL: ['rtsp://10.0.0.5:8554/Video-50'],
          },
          vivintApi: { panelLogin: { Name: 'paneluser', Password: 'SecretPass99' } },
          ffmpegPath: fakeSnap,
        })

        const img = await cam.takeSnapshot({ width: 640, height: 360 })
        assert.strictEqual(img.length, 4)

        const joined = logLines.join('\n')
        const snapLine = logLines.find((l) => l.includes('[StreamMetrics] [snapshot] durationMs='))
        assert.ok(snapLine && snapLine.includes('bytes=4') && snapLine.includes('dims=640x360'), snapLine)
        assert.ok(snapLine.includes('url=rtsp://***@10.0.0.5:8554/Video-50'), snapLine)
        assert.ok(!joined.includes('SecretPass99'), 'metrics must never leak panel password')
        cam.destroy()
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      }
    })
  })
})
