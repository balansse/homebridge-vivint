// Runs the live-stream arguments from buildStreamArgs() with the bundled ffmpeg (ffmpeg-for-homebridge)
// against a generated local file instead of the camera's RTSP stream, and checks that video frames are reported
// on stdout (-progress) and SRTP packets actually arrive. This proves the argument set is accepted by the ffmpeg
// version we ship; real Vivint RTSP streams still need tester confirmation.

const assert = require('assert')
const cp = require('child_process')
const crypto = require('crypto')
const dgram = require('dgram')
const fs = require('fs')
const net = require('net')
const os = require('os')
const path = require('path')
const Camera = require('../lib/accessories/camera.js')
const { buildRecordingArgs } = require('../lib/camera_recording.js')
const { Mp4BoxParser, Fmp4SegmentAssembler } = require('../lib/fmp4_parser.js')
const { DirectVideoStream } = require('../lib/direct_stream.js')
const { buildRtpPacket, packetizeNalu, splitAnnexBIfPresent, NAL_TYPE_SPS, NAL_TYPE_PPS, NAL_TYPE_IDR } = require('../lib/h264_rtp.js')

// FFMPEG_PATH: set by test/integration/run.js to the ffmpeg installed with the packed plugin (CI's unit job installs
// with --ignore-scripts, so ffmpeg-for-homebridge's binary is only downloaded in the integration setup).
let ffmpegPath = process.env.FFMPEG_PATH
if (!ffmpegPath) {
  try {
    ffmpegPath = require('ffmpeg-for-homebridge')
  } catch (_) {
    ffmpegPath = undefined
  }
}

const available = ffmpegPath && fs.existsSync(ffmpegPath)

;(available ? describe : describe.skip)('Camera streaming with the bundled ffmpeg', function () {
  this.timeout(30000)
  let tmp, withAudioFile, videoOnlyFile

  const generate = (file, withAudio) => {
    const args = ['-hide_banner', '-loglevel', 'error', '-y', '-f', 'lavfi', '-i', 'testsrc=size=640x360:rate=15']
    if (withAudio) args.push('-f', 'lavfi', '-i', 'sine=frequency=440:sample_rate=16000')
    args.push('-t', '5', '-c:v', 'libx264', '-profile:v', 'baseline', '-pix_fmt', 'yuv420p', '-g', '15')
    if (withAudio) args.push('-c:a', 'aac', '-shortest')
    args.push(file)
    cp.execFileSync(ffmpegPath, args, { stdio: 'ignore' })
  }

  before(function () {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-ffmpeg-'))
    withAudioFile = path.join(tmp, 'av.mkv')
    videoOnlyFile = path.join(tmp, 'v.mkv')
    generate(withAudioFile, true)
    generate(videoOnlyFile, false)
  })
  after(() => fs.rmSync(tmp, { recursive: true, force: true }))

  const bind = () => new Promise((resolve) => {
    const socket = dgram.createSocket('udp4')
    socket.packets = 0
    socket.on('message', () => socket.packets++)
    socket.bind(0, '127.0.0.1', () => resolve(socket))
  })

  // A free UDP port for ffmpeg's local RTCP socket (port+1 of a receiving socket may be taken, e.g. by the other one)
  const freeUdpPort = () => new Promise((resolve) => {
    const socket = dgram.createSocket('udp4')
    socket.bind(0, '127.0.0.1', () => {
      const { port } = socket.address()
      socket.close(() => resolve(port))
    })
  })

  // Strip RTSP-demuxer-only options when exercising generated args against a local fixture file
  function adaptRtspArgsForLocalFile(args, file, { realtime = false } = {}) {
    for (const flag of ['-rtsp_transport', '-allowed_media_types', '-reorder_queue_size']) {
      const idx = args.indexOf(flag)
      if (idx !== -1) args.splice(idx, 2)
    }
    const iIdx = args.indexOf('-i')
    if (realtime && iIdx !== -1) args.splice(iIdx, 0, '-re')
    args[args.indexOf('RTSP_URL')] = file
    return args
  }

  /** Streams `file` with the plugin's arguments until video packets arrive (or ffmpeg exits / 10s pass). */
  async function stream({ mode, file, withAudio }) {
    const video = await bind()
    const audio = await bind()
    const returnVideoPort = await freeUdpPort()
    let returnAudioPort = await freeUdpPort()
    while (returnAudioPort === returnVideoPort) returnAudioPort = await freeUdpPort()
    const key = Buffer.alloc(30, 7)
    const args = adaptRtspArgsForLocalFile(Camera.buildStreamArgs({
      mode, rtspTransport: 'tcp', rtspUrl: 'RTSP_URL', withAudio,
      request: { video: { width: 640, height: 360, fps: 30, pt: 99, max_bit_rate: 299, mtu: 1316 }, audio: { pt: 110, sample_rate: 16, max_bit_rate: 24, channel: 1 } },
      session: {
        address: '127.0.0.1', videoPort: video.address().port, returnVideoPort, videoSSRC: 1, videoSRTP: key,
        audioPort: audio.address().port, returnAudioPort, audioSSRC: 2, audioSRTP: key,
      },
    }), file, { realtime: true })

    return new Promise((resolve) => {
      const proc = cp.spawn(ffmpegPath, args)
      let firstFrame = false
      let stderr = ''
      let done = false
      const finish = (exit) => {
        if (done) return
        done = true
        clearInterval(poll)
        clearTimeout(timer)
        proc.kill('SIGKILL')
        // let in-flight UDP packets arrive
        setTimeout(() => {
          video.close()
          audio.close()
          resolve({ firstFrame, videoPackets: video.packets, audioPackets: audio.packets, exit, stderr })
        }, 200)
      }
      proc.stdout.on('data', (d) => {
        const m = /frame=\s*(\d+)/.exec(String(d))
        if (m && Number(m[1]) > 0) firstFrame = true
      })
      proc.stderr.on('data', (d) => { stderr += d })
      // Copy mode uses wall-clock timestamps, so -re does not throttle a file: ffmpeg may finish (exit 0) quickly
      proc.on('close', (code) => finish(code))
      const poll = setInterval(() => {
        if (firstFrame && video.packets > 5 && (!withAudio || audio.packets > 5)) finish('streaming')
      }, 50)
      const timer = setTimeout(() => finish('timeout'), 10000)
    })
  }

  for (const mode of ['copy', 'transcode']) {
    it(`${mode} mode: reports video frames and sends SRTP video and audio`, async function () {
      const res = await stream({ mode, file: withAudioFile, withAudio: true })
      assert.ok(res.exit === 'streaming' || res.exit === 0, `ffmpeg exit ${res.exit}\n${res.stderr.slice(-1500)}`)
      assert.ok(res.firstFrame, 'frame=N>0 reported on stdout')
      assert.ok(res.videoPackets > 5 && res.audioPackets > 5, JSON.stringify({ ...res, stderr: undefined }))
    })
  }

  it('copy mode without audio streams video from a source that has no audio track', async function () {
    const res = await stream({ mode: 'copy', file: videoOnlyFile, withAudio: false })
    assert.ok(res.exit === 'streaming' || res.exit === 0, `ffmpeg exit ${res.exit}\n${res.stderr.slice(-1500)}`)
    assert.ok(res.firstFrame && res.videoPackets > 5, JSON.stringify({ ...res, stderr: undefined }))
    assert.strictEqual(res.audioPackets, 0)
  })

  it('requesting audio from a source without an audio track makes ffmpeg fail (why audio is gated)', async function () {
    const res = await stream({ mode: 'copy', file: videoOnlyFile, withAudio: true })
    assert.ok(res.exit !== 'streaming' && res.exit !== 0, `ffmpeg exit ${res.exit}`)
    assert.ok(!res.firstFrame)
    assert.strictEqual(res.videoPackets, 0)
  })

  it('buildSnapshotArgs produces a valid scaled JPEG with the bundled ffmpeg', function () {
    const args = adaptRtspArgsForLocalFile(
      Camera.buildSnapshotArgs({ rtspTransport: 'tcp', rtspUrl: 'RTSP_URL', width: 320 }),
      withAudioFile
    )
    const res = cp.spawnSync(ffmpegPath, args, { timeout: 10000 })
    assert.strictEqual(res.status, 0, `ffmpeg exit ${res.status}\n${String(res.stderr)}`)
    assert.ok(res.stdout.length > 500, `expected non-empty JPEG, got ${res.stdout.length} bytes`)
    assert.strictEqual(res.stdout.subarray(0, 2).toString('hex'), 'ffd8', 'JPEG SOI marker')
    assert.strictEqual(res.stdout.subarray(-2).toString('hex'), 'ffd9', 'JPEG EOI marker')
  })

  describe('HKSV fragmented MP4 recording (#63)', function () {
    const recordingConfig = {
      prebufferLength: 4000,
      eventTriggerTypes: [1],
      mediaContainerConfiguration: { type: 0, fragmentLength: 4000 },
      videoCodec: {
        type: 0,
        parameters: { profile: 1, level: 1, bitRate: 800, iFrameInterval: 2000 },
        resolution: [640, 360, 15],
      },
      audioCodec: {
        type: 0, // AAC_LC
        audioChannels: 1,
        bitrateMode: 0,
        samplerate: 1, // 16kHz
        bitrate: 24,
      },
    }

    function countMoovTracks(initSegment) {
      const top = new Mp4BoxParser().push(initSegment)
      const moov = top.find((b) => b.type === 'moov')
      assert.ok(moov, 'init segment contains moov')
      const children = new Mp4BoxParser().push(moov.data.subarray(8))
      return children.filter((b) => b.type === 'trak').length
    }

    function recordFile({ videoProcessing, file, includeAudio }) {
      const args = adaptRtspArgsForLocalFile(buildRecordingArgs({
        rtspUrl: 'RTSP_URL',
        rtspTransport: 'tcp',
        videoProcessing,
        recordingConfig,
        includeAudio,
      }), file)

      return new Promise((resolve, reject) => {
        const proc = cp.spawn(ffmpegPath, args)
        const assembler = new Fmp4SegmentAssembler()
        const segments = []
        let stderr = ''
        proc.stdout.on('data', (chunk) => {
          try {
            segments.push(...assembler.push(chunk))
          } catch (err) {
            proc.kill('SIGKILL')
            reject(err)
          }
        })
        proc.stderr.on('data', (d) => { stderr += d })
        proc.on('error', reject)
        proc.on('close', (code) => resolve({ code, segments, stderr }))
      })
    }

    for (const videoProcessing of ['copy', 'transcode']) {
      it(`${videoProcessing} mode with audio produces valid fMP4 init (2 tracks) and moof+mdat fragments`, async function () {
        const res = await recordFile({ videoProcessing, file: withAudioFile, includeAudio: true })
        assert.strictEqual(res.code, 0, `ffmpeg exit ${res.code}\n${res.stderr.slice(-1500)}`)
        assert.ok(res.segments.length >= 3, `expected init + >=2 fragments, got ${res.segments.length}`)
        assert.strictEqual(res.segments[0].type, 'init')
        const initBoxes = new Mp4BoxParser().push(res.segments[0].data).map((b) => b.type)
        assert.ok(initBoxes.includes('ftyp') && initBoxes.includes('moov'), initBoxes.join(','))
        assert.strictEqual(countMoovTracks(res.segments[0].data), 2, 'video + audio tracks')
        for (const frag of res.segments.slice(1)) {
          assert.strictEqual(frag.type, 'fragment')
          const types = new Mp4BoxParser().push(frag.data).map((b) => b.type)
          assert.strictEqual(types[0], 'moof')
          assert.strictEqual(types[types.length - 1], 'mdat')
        }
      })

      it(`${videoProcessing} mode without audio produces video-only fMP4 (1 track, honors RecordingAudioActive=false)`, async function () {
        const res = await recordFile({ videoProcessing, file: withAudioFile, includeAudio: false })
        assert.strictEqual(res.code, 0, `ffmpeg exit ${res.code}\n${res.stderr.slice(-1500)}`)
        assert.ok(res.segments.length >= 3)
        assert.strictEqual(countMoovTracks(res.segments[0].data), 1, 'video-only track')
      })
    }

    it('optional audio mapping (-map 0:a:0?) succeeds cleanly on a video-only source even when includeAudio is true', async function () {
      const res = await recordFile({ videoProcessing: 'copy', file: videoOnlyFile, includeAudio: true })
      assert.strictEqual(res.code, 0, `ffmpeg exit ${res.code}\n${res.stderr.slice(-1500)}`)
      assert.ok(res.segments.length >= 3)
      assert.strictEqual(countMoovTracks(res.segments[0].data), 1, 'falls back to video-only cleanly')
    })
  })

  describe('Phase 4 Direct RTSP->SRTP interoperability with bundled FFmpeg 8 SRTP/H.264 decoder', function () {
    it('streams real H.264 NALUs through DirectVideoStream and FFmpeg 8 independently decrypts SRTP and decodes valid JPEG frames', async function () {
      // 1. Extract real Annex-B H.264 NALUs (SPS, PPS, IDR, P-frames) from our generated 640x360 video
      const annexB = cp.execFileSync(ffmpegPath, [
        '-hide_banner', '-loglevel', 'error', '-i', videoOnlyFile,
        '-c:v', 'copy', '-bsf:v', 'h264_mp4toannexb', '-f', 'h264', 'pipe:1',
      ])
      const allNalus = splitAnnexBIfPresent(annexB).filter((n) => n.length > 0)
      const sps = allNalus.find((n) => (n[0] & 0x1f) === NAL_TYPE_SPS)
      const pps = allNalus.find((n) => (n[0] & 0x1f) === NAL_TYPE_PPS)
      const videoNalus = allNalus.filter((n) => {
        const t = n[0] & 0x1f
        return t === NAL_TYPE_IDR || t === 1
      }).slice(0, 20)
      assert.ok(sps && pps && videoNalus.length >= 10, 'extracted real SPS, PPS, and video slices')

      // 2. Serve those real H.264 NALUs over a local RTSP-over-TCP server (out-of-band SDP sprop-parameter-sets only!)
      let playTimer = null
      const rtspServer = net.createServer((sock) => {
        let buf = ''
        sock.on('data', (chunk) => {
          buf += chunk.toString('utf8')
          let idx
          while ((idx = buf.indexOf('\r\n\r\n')) !== -1) {
            const raw = buf.slice(0, idx)
            buf = buf.slice(idx + 4)
            const lines = raw.split('\r\n')
            const [method, uri] = lines[0].split(' ')
            const cseq = (lines.find((l) => /^CSeq:/i.test(l)) || 'CSeq: 1').split(':')[1].trim()
            if (method === 'DESCRIBE') {
              const sdp = [
                'v=0', 'o=- 0 0 IN IP4 127.0.0.1', 's=RealH264', 't=0 0',
                'm=video 0 RTP/AVP 96', 'a=rtpmap:96 H264/90000',
                `a=fmtp:96 packetization-mode=1; sprop-parameter-sets=${sps.toString('base64')},${pps.toString('base64')}`,
                'a=control:trackID=0',
              ].join('\r\n') + '\r\n'
              sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nContent-Type: application/sdp\r\nContent-Base: ${uri}/\r\nContent-Length: ${Buffer.byteLength(sdp)}\r\n\r\n${sdp}`)
            } else if (method === 'SETUP') {
              sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: S99\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n`)
            } else if (method === 'PLAY') {
              sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: S99\r\n\r\n`)
              // Loop sending real H.264 NALUs at ~25ms intervals so FFmpeg receiver captures frames cleanly
              let seq = 1
              let frameIdx = 0
              playTimer = setInterval(() => {
                if (sock.destroyed) { clearInterval(playTimer); return }
                const nalu = videoNalus[frameIdx % videoNalus.length]
                const ts = (frameIdx * 6000) >>> 0
                frameIdx++
                const frags = packetizeNalu(nalu, 1400)
                frags.forEach((payload, i) => {
                  const rtp = buildRtpPacket({
                    payloadType: 96,
                    marker: i === frags.length - 1,
                    sequenceNumber: seq++ & 0xffff,
                    timestamp: ts,
                    ssrc: 42,
                    payload,
                  })
                  const frame = Buffer.allocUnsafe(4 + rtp.length)
                  frame[0] = 0x24
                  frame[1] = 0
                  frame.writeUInt16BE(rtp.length, 2)
                  rtp.copy(frame, 4)
                  sock.write(frame)
                })
              }, 25)
            } else if (method === 'TEARDOWN') {
              clearInterval(playTimer)
              sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: S99\r\n\r\n`)
            }
          }
        })
      })
      await new Promise((r) => rtspServer.listen(0, '127.0.0.1', r))
      const rtspPort = rtspServer.address().port

      // 3. Start REAL FFmpeg 8.0 as an independent SRTP + H.264 receiver writing a decoded JPEG to stdout!
      const recvPort = await freeUdpPort()
      const returnVideoPort = await freeUdpPort()
      const srtpKey = crypto.randomBytes(30)
      const sdpFile = path.join(tmp, 'srtp-recv.sdp')
      // Intentionally omit sprop-parameter-sets from receiver SDP to prove DirectVideoStream injects inline SPS+PPS!
      fs.writeFileSync(sdpFile, [
        'v=0',
        'o=- 0 0 IN IP4 127.0.0.1',
        's=DirectSrtpVerify',
        'c=IN IP4 127.0.0.1',
        't=0 0',
        `m=video ${recvPort} RTP/SAVP 99`,
        'a=rtpmap:99 H264/90000',
        'a=fmtp:99 packetization-mode=1',
        `a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:${srtpKey.toString('base64')}`,
      ].join('\r\n') + '\r\n')

      const recvProc = cp.spawn(ffmpegPath, [
        '-hide_banner', '-loglevel', 'warning',
        '-protocol_whitelist', 'file,rtp,srtp,udp,crypto',
        '-i', sdpFile,
        '-frames:v', '1',
        '-vcodec', 'mjpeg',
        '-f', 'image2pipe',
        '-',
      ])
      const jpegChunks = []
      let recvStderr = ''
      recvProc.stdout.on('data', (d) => jpegChunks.push(d))
      recvProc.stderr.on('data', (d) => { recvStderr += d })

      const recvDone = new Promise((resolve) => {
        const t = setTimeout(() => { recvProc.kill('SIGKILL'); resolve('timeout') }, 10000)
        recvProc.on('close', (code) => { clearTimeout(t); resolve(code) })
      })

      // Give FFmpeg receiver a brief moment to bind its UDP port
      await new Promise((r) => setTimeout(r, 150))

      const noopLog = Object.assign(() => {}, { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} })
      const direct = new DirectVideoStream({
        cameraName: 'InteropCam',
        sessionId: 'INT1',
        rtspUrl: `rtsp://127.0.0.1:${rtspPort}/live`,
        request: { video: { width: 640, height: 360, fps: 15, pt: 99, mtu: 1200, rtcp_interval: 0.5 } },
        session: {
          address: '127.0.0.1',
          videoPort: recvPort,
          returnVideoPort,
          videoSSRC: 0x13579bdf,
          videoSRTP: srtpKey,
        },
        log: noopLog,
        withAudio: false,
      })
      try {
        await direct.start()
        const exitCode = await recvDone
        const jpeg = Buffer.concat(jpegChunks)
        assert.strictEqual(exitCode, 0, `FFmpeg SRTP receiver exit=${exitCode}\n${recvStderr}`)
        assert.ok(jpeg.length > 1000, `expected valid decoded JPEG from SRTP stream, got ${jpeg.length} bytes`)
        assert.strictEqual(jpeg.subarray(0, 2).toString('hex'), 'ffd8', 'valid JPEG SOI')
        assert.strictEqual(jpeg.subarray(-2).toString('hex'), 'ffd9', 'valid JPEG EOI')
        assert.ok(!/HMAC|authentication|decrypt/i.test(recvStderr), `SRTP crypto warnings: ${recvStderr}`)
      } finally {
        clearInterval(playTimer)
        direct.forceKill()
        await new Promise((r) => rtspServer.close(() => r()))
      }
    })
  })
})
