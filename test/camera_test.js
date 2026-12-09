const assert = require('assert')
const fs = require('fs')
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
    const SRTP_KEY = Buffer.from('0123456789abcdef0123456789abcdef', 'hex')
    const session = () => ({
      address: '10.0.0.9', videoPort: 50000, returnVideoPort: 50002, videoSSRC: 111, videoSRTP: SRTP_KEY,
      audioPort: 50004, returnAudioPort: 50006, audioSSRC: 222, audioSRTP: SRTP_KEY,
    })
    const request = (audio = true) => ({
      sessionID: 'S1', type: 'start',
      video: { width: 1280, height: 720, fps: 30, pt: 99 },
      ...(audio ? { audio: { pt: 110 } } : {}),
    })
    const argAfter = (args, flag) => args[args.indexOf(flag) + 1]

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

    describe('buildStreamArgs', function () {
      const build = (opts) => Camera.buildStreamArgs({ rtspUrl: 'rtsp://u:p@10.0.0.5/hd', request: request(), session: session(), ...opts })

      it('copy mode passes H.264 through with dump_extra=k, low-latency probing (no +nobuffer), and clean RTP/RTCP flags', function () {
        const args = build({ mode: 'copy' })
        assert.strictEqual(argAfter(args, '-codec:v'), 'copy')
        assert.strictEqual(argAfter(args, '-bsf:v'), 'dump_extra=k')
        assert.strictEqual(argAfter(args, '-map'), '0:v:0')
        assert.ok(!args.includes('libx264'))
        assert.ok(!args.includes('rawvideo'), 'no conflicting -f rawvideo')
        assert.ok(!args.includes('-use_wallclock_as_timestamps'), 'no wallclock timestamp mangling')
        assert.ok(!args.some((a) => String(a).includes('nobuffer')), 'must not use +nobuffer (discards Keyframe #1)')
        assert.ok(!args.some((a) => String(a).startsWith('scale=')))
        assert.strictEqual(argAfter(args, '-rtsp_transport'), 'tcp')
        for (const [flag, value] of [
          ['-probesize', '131072'],
          ['-analyzeduration', '500000'],
          ['-fflags', '+discardcorrupt'],
          ['-flags', '+low_delay'],
          ['-reorder_queue_size', '0'],
        ]) {
          assert.ok(args.indexOf(flag) < args.indexOf('-i'), `${flag} is an input option`)
          assert.strictEqual(argAfter(args, flag), value)
        }
        assert.ok(!args.includes('-allowed_media_types'), 'audio is enabled so RTSP negotiates audio+video')
        assert.strictEqual(argAfter(args, '-i'), 'rtsp://u:p@10.0.0.5/hd')
        assert.strictEqual(argAfter(args, '-rtpflags'), '+send_bye')
      })

      it('transcode mode uses low-latency input flags and honors negotiated resolution, bitrate, profile, level, MTU, and 2s GOP', function () {
        const req = {
          sessionID: 'S1',
          type: 'start',
          video: { width: 1280, height: 720, fps: 30, pt: 99, max_bit_rate: 299, mtu: 1200, profile: 1, level: 1 },
          audio: { pt: 110, sample_rate: 24, max_bit_rate: 32, channel: 1 },
        }
        const args = Camera.buildStreamArgs({ mode: 'transcode', rtspUrl: 'rtsp://u:p@10.0.0.5/hd', request: req, session: session() })
        assert.strictEqual(argAfter(args, '-probesize'), '131072')
        assert.strictEqual(argAfter(args, '-analyzeduration'), '500000')
        assert.strictEqual(argAfter(args, '-flags'), '+low_delay')
        assert.strictEqual(argAfter(args, '-reorder_queue_size'), '0')
        assert.strictEqual(argAfter(args, '-codec:v'), 'libx264')
        assert.strictEqual(argAfter(args, '-vf'), 'scale=1280:720')
        assert.strictEqual(argAfter(args, '-r'), 30)
        assert.strictEqual(argAfter(args, '-g'), '60')
        assert.strictEqual(argAfter(args, '-b:v'), '299k')
        assert.strictEqual(argAfter(args, '-bufsize'), '598k')
        assert.strictEqual(argAfter(args, '-maxrate'), '299k')
        assert.strictEqual(argAfter(args, '-profile:v'), 'main')
        assert.strictEqual(argAfter(args, '-level:v'), '3.2')
        assert.strictEqual(argAfter(args, '-x264-params'), 'repeat-headers=1')
        assert.strictEqual(argAfter(args, '-threads'), '1')
        assert.strictEqual(argAfter(args, '-rtsp_transport'), 'tcp')
        assert.ok(args.includes('srtp://10.0.0.9:50000?rtcpport=50000&localrtcpport=50002&pkt_size=1200'))
        assert.strictEqual(argAfter(args, '-ar'), '24k')
        assert.strictEqual(argAfter(args, '-b:a'), '32k')
        assert.strictEqual(argAfter(args, '-ac'), '1')
      })

      it('defaults to copy mode, TCP, 1316 video MTU clamp, and 1000k transcode fallback', function () {
        assert.deepStrictEqual(Camera.buildStreamArgs({ rtspUrl: 'rtsp://x', request: request(), session: session() }), build({ mode: 'copy', rtspTransport: 'tcp', rtspUrl: 'rtsp://x' }))
        const highMtu = Camera.buildStreamArgs({
          mode: 'transcode',
          rtspUrl: 'rtsp://x',
          request: { ...request(), video: { width: 640, height: 360, fps: 15, pt: 99, mtu: 1378 } },
          session: session(),
        })
        assert.strictEqual(argAfter(highMtu, '-b:v'), '1000k')
        assert.strictEqual(argAfter(highMtu, '-g'), '30')
        assert.ok(highMtu.includes('srtp://10.0.0.9:50000?rtcpport=50000&localrtcpport=50002&pkt_size=1316'))
      })

      it('honours UDP transport and omits TCP-only reorder_queue_size on UDP', function () {
        const copyUdp = build({ rtspTransport: 'udp' })
        const transUdp = build({ mode: 'transcode', rtspTransport: 'udp' })
        assert.strictEqual(argAfter(copyUdp, '-rtsp_transport'), 'udp')
        assert.strictEqual(argAfter(transUdp, '-rtsp_transport'), 'udp')
        assert.ok(!copyUdp.includes('-reorder_queue_size'))
        assert.ok(!transUdp.includes('-reorder_queue_size'))
      })

      for (const mode of ['copy', 'transcode']) {
        it(`${mode} mode sends SRTP video and AAC-ELD audio to the negotiated ports`, function () {
          const args = build({ mode })
          assert.strictEqual(argAfter(args, '-progress'), 'pipe:1')
          assert.ok(args.includes('srtp://10.0.0.9:50000?rtcpport=50000&localrtcpport=50002&pkt_size=1316'))
          assert.ok(args.includes('srtp://10.0.0.9:50004?rtcpport=50004&localrtcpport=50006&pkt_size=188'))
          assert.strictEqual(argAfter(args, '-codec:a'), 'libfdk_aac')
          assert.strictEqual(argAfter(args, '-profile:a'), 'aac_eld')
          assert.deepStrictEqual(args.filter((a, i) => args[i - 1] === '-payload_type'), [99, 110])
          assert.deepStrictEqual(args.filter((a, i) => args[i - 1] === '-srtp_out_params'), [SRTP_KEY.toString('base64'), SRTP_KEY.toString('base64')])
          assert.deepStrictEqual(args.filter((a, i) => args[i - 1] === '-rtpflags'), ['+send_bye', '+send_bye'])
          assert.ok(args.every((a) => typeof a === 'string' || typeof a === 'number'))
        })
      }

      it('omits audio and negotiates video-only RTSP when the camera has no audio or HomeKit did not request it', function () {
        // ffmpeg 8 refuses to start when an audio output is requested from a stream without audio
        for (const args of [
          Camera.buildStreamArgs({ rtspUrl: 'rtsp://x', request: request(), session: session(), withAudio: false }),
          Camera.buildStreamArgs({ rtspUrl: 'rtsp://x', request: request(false), session: session() }),
        ]) {
          assert.strictEqual(argAfter(args, '-allowed_media_types'), 'video')
          assert.ok(args.indexOf('-allowed_media_types') < args.indexOf('-i'))
          assert.ok(!args.includes('libfdk_aac'))
          assert.ok(!args.some((a) => String(a).includes(':50004')))
        }
      })
    })

    describe('sessions with a fake ffmpeg', function () {
      let argsFile
      const fake = (name, body) => {
        const file = path.join(tmp, name)
        fs.writeFileSync(file, `#!/bin/sh\nprintf '%s\\n' "$@" > "$FAKE_FFMPEG_ARGS"\n${body}\n`, { mode: 0o755 })
        return file
      }
      // Prints progress like `ffmpeg -progress pipe:1`, then keeps "streaming"
      const STREAMS = 'printf "frame=0\\nprogress=continue\\n"; sleep 0.2; printf "frame=7\\nprogress=continue\\n"; exec sleep 30'
      const SILENT = 'printf "frame=0\\nprogress=continue\\n"; exec sleep 30'

      const streamingCamera = (ffmpegPath, config = {}) => {
        const cam = camera({ ffmpegPath })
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
      const alive = (pid) => { try { process.kill(pid, 0); return true } catch (_) { return false } }
      const waitDead = async (pid) => { for (let i = 0; i < 50 && alive(pid); i++) await new Promise((r) => setTimeout(r, 20)); return !alive(pid) }
      const readArgs = () => fs.readFileSync(argsFile, 'utf8').trim().split('\n')

      beforeEach(() => {
        argsFile = path.join(tmp, `args-${Date.now()}-${Math.random()}`)
        process.env.FAKE_FFMPEG_ARGS = argsFile
      })
      after(() => { delete process.env.FAKE_FFMPEG_ARGS })

      it('answers HomeKit immediately once ffmpeg spawns, using copy mode by default, and stops cleanly with SIGTERM on STOP', async function () {
        const cam = streamingCamera(fake('ffmpeg-stream.sh', STREAMS))
        const t0 = Date.now()
        const res = await start(cam)
        assert.ifError(res.err)
        assert.ok(Date.now() - t0 < 200, 'answered immediately on spawn without waiting for first -progress tick')
        // Give the shell script a moment to flush args and emit frame=7
        await new Promise((r) => setTimeout(r, 300))
        const args = readArgs()
        assert.strictEqual(argAfter(args, '-codec:v'), 'copy')
        assert.strictEqual(argAfter(args, '-rtsp_transport'), 'tcp')
        const pid = cam.ongoingSessions.S1.process.pid
        assert.ok(alive(pid))
        assert.strictEqual(cam.ongoingSessions.S1.started, true, 'watchdog marked stream started on frame>0')
        assert.ok(logLines.some((l) => /Starting stream for session S1 \(video: copy, audio: no, RTSP over tcp\)/.test(l)), logLines.join('\n'))

        await stop(cam)
        assert.ok(await waitDead(pid), 'ffmpeg stopped cleanly by SIGTERM')
        assert.deepStrictEqual(cam.ongoingSessions, {})
        assert.strictEqual(cam.exitingStreamStoppers.size, 0)
        assert.strictEqual(res.calls(), 1)
        assert.deepStrictEqual(cam.forceStopped, [], 'an intentional stop is not reported as a failure')
      })

      it('escalates SIGTERM to SIGKILL on STOP when ffmpeg ignores SIGTERM, and kills immediately on destroy()', async function () {
        const cam = streamingCamera(fake('ffmpeg-stubborn-stream.sh', "trap '' TERM\nexec sleep 30"))
        cam.streamKillGraceMs = 350
        assert.ifError((await start(cam)).err)
        const pid = cam.ongoingSessions.S1.process.pid
        await new Promise((r) => setTimeout(r, 80))
        await stop(cam)
        assert.deepStrictEqual(cam.ongoingSessions, {}, 'stream slot freed immediately on STOP')
        await new Promise((r) => setTimeout(r, 120))
        assert.ok(alive(pid), 'still alive during SIGTERM grace period')
        assert.ok(await waitDead(pid), 'killed by SIGKILL after grace period')
        assert.strictEqual(cam.exitingStreamStoppers.size, 0)

        // destroy() also kills processes still in their SIGTERM grace period immediately
        cam.streamKillGraceMs = 10000
        assert.ifError((await start(cam, 'S2')).err)
        const pid2 = cam.ongoingSessions.S2.process.pid
        await new Promise((r) => setTimeout(r, 80))
        await stop(cam, 'S2')
        assert.ok(alive(pid2), 'still alive in grace period')
        cam.destroy()
        assert.ok(await waitDead(pid2), 'killed immediately by destroy()')
        assert.strictEqual(cam.exitingStreamStoppers.size, 0)
      })

      it('uses transcode mode and UDP when configured', async function () {
        const cam = streamingCamera(fake('ffmpeg-stream2.sh', STREAMS), { videoProcessing: 'transcode', rtspTransport: 'udp' })
        assert.ifError((await start(cam)).err)
        await new Promise((r) => setTimeout(r, 80))
        const args = readArgs()
        assert.strictEqual(argAfter(args, '-codec:v'), 'libx264')
        assert.strictEqual(argAfter(args, '-rtsp_transport'), 'udp')
        await stop(cam)
      })

      it('adds audio only for cameras that report an audio stream', async function () {
        const cam = streamingCamera(fake('ffmpeg-stream-audio.sh', STREAMS))
        cam.data.CameraInternalAudioURL = ['rtsp://10.0.0.5:554/audio']
        assert.ifError((await start(cam)).err)
        await new Promise((r) => setTimeout(r, 80))
        assert.strictEqual(argAfter(readArgs(), '-codec:a'), 'libfdk_aac')
        assert.ok(logLines.some((l) => /\(video: copy, audio: yes, RTSP over tcp\)/.test(l)))
        await stop(cam)
      })

      it('answers HomeKit immediately when the camera is slow, then stops ffmpeg and releases the slot after the first-frame timeout', async function () {
        const cam = streamingCamera(fake('ffmpeg-slow.sh', SILENT))
        cam.firstFrameTimeoutMs = 400
        const t0 = Date.now()
        const res = await start(cam)
        assert.ifError(res.err)
        const answeredAfter = Date.now() - t0
        assert.ok(answeredAfter < 250, `answered after ${answeredAfter}ms`)
        const pid = cam.ongoingSessions.S1.process.pid
        for (let i = 0; i < 60 && cam.forceStopped.length === 0; i++) await new Promise((r) => setTimeout(r, 25))
        assert.deepStrictEqual(cam.forceStopped, ['S1'], 'HomeKit stream slot released')
        assert.ok(await waitDead(pid), 'ffmpeg stopped by watchdog')
        assert.deepStrictEqual(cam.ongoingSessions, {})
        assert.strictEqual(res.calls(), 1, 'START answered once')
        assert.ok(logLines.some((l) => /No video from the camera within \d+s; stopping stream for session S1/.test(l)), logLines.join('\n'))
      })

      it('answers START with an error when ffmpeg cannot be spawned (missing binary)', async function () {
        const cam = streamingCamera(path.join(tmp, 'no-such-ffmpeg'))
        const res = await start(cam)
        assert.ok(res.err instanceof Error)
        assert.strictEqual(res.calls(), 1)
        assert.deepStrictEqual(cam.ongoingSessions, {})
      })

      it('falls back to copy/tcp for unknown config values', function () {
        const cam = streamingCamera('ffmpeg', { videoProcessing: 'bogus', rtspTransport: 'http' })
        assert.strictEqual(cam.videoProcessing, 'copy')
        assert.strictEqual(cam.rtspTransport, 'tcp')
      })

      it('logs an error and releases the HomeKit stream slot when ffmpeg exits before sending video', async function () {
        const cam = streamingCamera(fake('ffmpeg-exit.sh', 'echo "Connection refused" >&2; exit 1'))
        const res = await start(cam)
        assert.ifError(res.err)
        for (let i = 0; i < 50 && cam.forceStopped.length === 0; i++) await new Promise((r) => setTimeout(r, 20))
        assert.deepStrictEqual(cam.forceStopped, ['S1'], 'HomeKit stream slot released on early exit')
        assert.strictEqual(res.calls(), 1)
        assert.deepStrictEqual(cam.ongoingSessions, {})
        assert.ok(logLines.some((l) => /Stream for session S1 failed: ffmpeg exited with code 1 before sending video/.test(l)), logLines.join('\n'))
      })

      it('releases the HomeKit stream slot when the stream dies after starting', async function () {
        const cam = streamingCamera(fake('ffmpeg-dies.sh', 'printf "frame=3\\nprogress=continue\\n"; sleep 0.2; exit 1'))
        assert.ifError((await start(cam)).err)
        for (let i = 0; i < 50 && cam.forceStopped.length === 0; i++) await new Promise((r) => setTimeout(r, 20))
        assert.deepStrictEqual(cam.forceStopped, ['S1'])
        assert.deepStrictEqual(cam.ongoingSessions, {})
      })

      it('refuses more than CAMERA_STREAM_COUNT concurrent streams, and accepts again after one stops', async function () {
        const cam = streamingCamera(fake('ffmpeg-stream3.sh', STREAMS))
        assert.strictEqual(Camera.CAMERA_STREAM_COUNT, 2)
        assert.ifError((await start(cam, 'A')).err)
        assert.ifError((await start(cam, 'B')).err)
        assert.match(String((await start(cam, 'C')).err), /Too many concurrent streams/)
        await stop(cam, 'A')
        assert.ifError((await start(cam, 'D')).err)
        assert.deepStrictEqual(Object.keys(cam.ongoingSessions).sort(), ['B', 'D'])
        cam.destroy()
      })

      it('answers a START for an unknown session instead of leaving HomeKit waiting', async function () {
        const cam = streamingCamera('ffmpeg')
        const err = await new Promise((resolve) => cam.handleStreamRequest({ ...request(), sessionID: 'nope', type: 'start' }, resolve))
        assert.match(String(err), /Unknown streaming session/)
      })

      it('kills every stream on destroy() (Homebridge shutdown)', async function () {
        const cam = streamingCamera(fake('ffmpeg-stream4.sh', STREAMS))
        await start(cam, 'A')
        await start(cam, 'B')
        const pids = Object.values(cam.ongoingSessions).map((s) => s.process.pid)
        assert.strictEqual(pids.length, 2)
        cam.prepare('pending')
        cam.destroy()
        for (const pid of pids) assert.ok(await waitDead(pid), `pid ${pid} killed`)
        assert.deepStrictEqual(cam.ongoingSessions, {})
        assert.deepStrictEqual(cam.pendingSessions, {})
      })

      it('never logs panel credentials or SRTP keys', async function () {
        const cam = streamingCamera(fake('ffmpeg-stream5.sh', STREAMS))
        await start(cam)
        await new Promise((r) => setTimeout(r, 80))
        await stop(cam)
        const args = readArgs()
        assert.ok(args.some((a) => a.includes('p%40ss')), 'credentials are passed to ffmpeg')
        assert.ok(args.includes(SRTP_KEY.toString('base64')), 'SRTP key is passed to ffmpeg')
        const joined = logLines.join('\n')
        assert.ok(!joined.includes('p%40ss') && !joined.includes('p@ss'), joined)
        assert.ok(!joined.includes(SRTP_KEY.toString('base64')), joined)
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

      // 2. Explicit opt-in (showCameraConfig: true): dumps config without -re + full external URLs + warning
      logLines.length = 0
      const camOptIn = new Camera(makeAccessory(), camData, { disableCameras: true, showCameraConfig: true }, log, homebridge, api)
      const cfgLine = logLines.find((l) => l.includes('Camera [Porch Cam] configuration:'))
      assert.ok(cfgLine, 'logged camera config')
      assert.ok(cfgLine.includes('-rtsp_transport tcp -i rtsp://paneluser:SecretPanelPassword88@10.0.0.5:8554/Video-50'), cfgLine)
      assert.ok(!cfgLine.includes(' -re '), 'must not include -re on live RTSP stream')
      assert.ok(logLines.some((l) => l.includes('Camera [Porch Cam] external RTSP URL (HD): rtsps://paneluser:SecretPanelPassword88@v.vivintsky.com:443/10P0P0P5/8554/Video-50')), logLines.join('\n'))
      assert.ok(logLines.some((l) => l.includes('Camera [Porch Cam] external RTSP URL (SD): rtsps://paneluser:SecretPanelPassword88@v.vivintsky.com:443/10P0P0P5/8554/Video-50_SD')), logLines.join('\n'))
      assert.ok(logLines.some((l) => l.includes('Camera [Porch Cam] external RTSP URL (non-TLS HD): rtsp://paneluser:SecretPanelPassword88@livevid.vivint.com:443/10P0P0P5/8554/Video-50')), logLines.join('\n'))
      assert.ok(logLines.some((l) => l.includes('showCameraConfig is enabled') && l.includes('credentials')), logLines.join('\n'))
      camOptIn.destroy()
    })

    it('logs redacted [StreamMetrics] for FFmpeg copy live streams and snapshots', async function () {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-metrics-'))
      try {
        const fakeFfmpeg = path.join(tmp, 'metrics-ffmpeg.sh')
        fs.writeFileSync(
          fakeFfmpeg,
          '#!/bin/sh\n' +
          'cat >&2 <<\'EOF\'\n' +
          'Input #0, rtsp, from \'rtsp://paneluser:SecretPass99@10.0.0.5:8554/Video-50\':\n' +
          '  Metadata:\n' +
          '    title           : LIVE555 Streaming Media v2022.12.01\n' +
          '  Stream #0:0: Video: h264 (Main), yuvj420p(pc, bt709), 512x512, 20 fps, 90k tbn\n' +
          '  Stream #0:1: Audio: opus, 48000 Hz, stereo, fltp\n' +
          '[libfdk_aac] Queue input is backward in time\n' +
          '[aost#1:0] Non-monotonic DTS; previous: 100, current: 90\n' +
          'EOF\n' +
          'printf "frame=1\\nprogress=continue\\nframe=12\\nprogress=continue\\n"\n' +
          'exec sleep 30\n',
          { mode: 0o755 }
        )
        const fakeSnap = path.join(tmp, 'metrics-snap.sh')
        fs.writeFileSync(fakeSnap, '#!/bin/sh\nprintf "\\377\\330\\377\\331"\n', { mode: 0o755 })

        const cam = Object.create(Camera.prototype)
        Object.assign(cam, {
          log,
          config: { videoProcessing: 'copy', snapshotCacheSecs: 0 },
          data: {
            Name: 'Doorbell',
            CameraInternalURL: ['rtsp://10.0.0.5:8554/Video-50'],
            CameraInternalAudioURL: ['rtsp://10.0.0.5:8554/Audio-50'],
          },
          vivintApi: { panelLogin: { Name: 'paneluser', Password: 'SecretPass99' } },
          ffmpegPath: fakeFfmpeg,
          hap: { StreamRequestTypes: { START: 'start', STOP: 'stop', RECONFIGURE: 'reconfigure' } },
          pendingSessions: {
            M1: {
              address: '127.0.0.1',
              prepareMs: 4,
              preparedAt: Date.now() - 10,
              videoPort: 50000,
              returnVideoPort: 50002,
              videoSSRC: 111,
              videoSRTP: Buffer.alloc(30, 1),
              audioPort: 50004,
              returnAudioPort: 50006,
              audioSSRC: 222,
              audioSRTP: Buffer.alloc(30, 2),
            },
          },
          ongoingSessions: {},
          controller: { forceStopStreamingSession: () => {} },
        })

        const startErr = await new Promise((resolve) => cam.handleStreamRequest({
          sessionID: 'M1',
          type: 'start',
          video: { width: 512, height: 512, fps: 20, pt: 99, mtu: 1316 },
          audio: { pt: 110, sample_rate: 16, max_bit_rate: 24, channel: 1 },
        }, resolve))
        assert.ifError(startErr)

        for (let i = 0; i < 60 && !(cam.ongoingSessions.M1 && cam.ongoingSessions.M1.started); i++) {
          await new Promise((r) => setTimeout(r, 25))
        }
        assert.strictEqual(cam.ongoingSessions.M1.started, true)

        await new Promise((resolve) => cam.handleStreamRequest({ sessionID: 'M1', type: 'stop' }, resolve))
        for (let i = 0; i < 40 && !logLines.some((l) => l.includes('[StreamMetrics] [copy] session=M1 ended=stopped')); i++) {
          await new Promise((r) => setTimeout(r, 25))
        }

        // Snapshot metrics too
        cam.ffmpegPath = fakeSnap
        const img = await cam.takeSnapshot({ width: 640, height: 360 })
        assert.strictEqual(img.length, 4)

        const joined = logLines.join('\n')
        const firstLine = logLines.find((l) => l.includes('[StreamMetrics] [copy] session=M1 firstFrameMs='))
        const endLine = logLines.find((l) => l.includes('[StreamMetrics] [copy] session=M1 ended=stopped'))
        const snapLine = logLines.find((l) => l.includes('[StreamMetrics] [snapshot] durationMs='))

        assert.ok(firstLine, joined)
        assert.ok(firstLine.includes('server="LIVE555 Streaming Media v2022.12.01"'), firstLine)
        assert.ok(firstLine.includes('video="h264 (Main), yuvj420p(pc, bt709), 512x512, 20 fps, 90k tbn"'), firstLine)
        assert.ok(firstLine.includes('audioTrack="opus, 48000 Hz, stereo, fltp"'), firstLine)
        assert.ok(firstLine.includes('url=rtsp://***@10.0.0.5:8554/Video-50'), firstLine)
        assert.ok(endLine, joined)
        assert.ok(endLine.includes('frames=12'), endLine)
        assert.ok(endLine.includes('dtsWarnings=1 backwardWarnings=1'), endLine)
        assert.ok(snapLine && snapLine.includes('bytes=4') && snapLine.includes('dims=640x360'), snapLine)
        assert.ok(!joined.includes('SecretPass99'), 'metrics must never leak panel password')
        cam.destroy()
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true })
      }
    })
  })
})
