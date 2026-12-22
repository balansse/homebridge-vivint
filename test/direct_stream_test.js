const assert = require('assert')
const crypto = require('crypto')
const dgram = require('dgram')
const fs = require('fs')
const net = require('net')
const os = require('os')
const path = require('path')
const tls = require('tls')
const cp = require('child_process')

const Camera = require('../lib/accessories/camera.js')
const {
	SrtpSession,
	deriveKey,
	buildRtcpSenderReport,
	buildRtcpBye,
} = require('../lib/srtp.js')
const {
	H264RtpRepacketizer,
	parseRtpPacket,
	buildRtpPacket,
	parseSpropParameterSets,
	packetizeNalu,
	NAL_TYPE_IDR,
	NAL_TYPE_NON_IDR,
	NAL_TYPE_SPS,
	NAL_TYPE_PPS,
	NAL_TYPE_STAP_A,
	NAL_TYPE_FU_A,
} = require('../lib/h264_rtp.js')
const {
	RtspClient,
	UnsupportedCodecError,
	parseRtspUrl,
	parseSdpVideoTrack,
	resolveControlUrl,
} = require('../lib/rtsp_client.js')
const { DirectVideoStream, buildAudioOnlyStreamArgs } = require('../lib/direct_stream.js')

const SAMPLE_SPS = Buffer.from('6742c01ed900a047fe88', 'hex') // NAL type 7
const SAMPLE_PPS = Buffer.from('68ce3880', 'hex') // NAL type 8
const SAMPLE_IDR = Buffer.concat([Buffer.from([0x65]), Buffer.alloc(3000, 0xaa)]) // NAL type 5 (> MTU)
const SAMPLE_P = Buffer.concat([Buffer.from([0x41]), Buffer.alloc(200, 0xbb)]) // NAL type 1

/** Starts a minimal local RTSP-over-TCP (or TLS) server that speaks OPTIONS/DESCRIBE/SETUP/PLAY/TEARDOWN. */
async function startMockRtspServer({
	auth = 'none', // 'none' | 'basic' | 'digest'
	username = 'panel',
	password = 'p@ss:w/rd',
	codec = 'H264',
	sdpSpsPps = true,
	hasAudio = false,
	tlsOpts = null,
	failDescribeStatus = null,
	packetsToSend = null,
	onPlay = null,
} = {}) {
	const receivedMethods = []
	const receivedRequests = []
	const nonce = 'testnonce123456'
	const realm = 'VivintPanel'
	const sockets = new Set()

	const makeSdp = () => {
		const lines = [
			'v=0',
			'o=- 0 0 IN IP4 127.0.0.1',
			's=VivintMock',
			't=0 0',
			'm=video 0 RTP/AVP 96',
			`a=rtpmap:96 ${codec}/90000`,
		]
		if (codec === 'H264' && sdpSpsPps) {
			lines.push(`a=fmtp:96 packetization-mode=1; sprop-parameter-sets=${SAMPLE_SPS.toString('base64')},${SAMPLE_PPS.toString('base64')}`)
		}
		lines.push('a=control:trackID=0')
		if (hasAudio) {
			lines.push('m=audio 0 RTP/AVP 97', 'a=rtpmap:97 MPEG4-GENERIC/16000/1', 'a=control:trackID=1')
		}
		return lines.join('\r\n') + '\r\n'
	}

	const checkAuth = (method, uri, authHeader) => {
		if (auth === 'none') return true
		if (!authHeader) return false
		if (auth === 'basic') {
			const expected = 'Basic ' + Buffer.from(`${username}:${password}`).toString('base64')
			return authHeader === expected
		}
		if (auth === 'digest') {
			if (!authHeader.startsWith('Digest ')) return false
			const params = {}
			const re = /([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))/g
			let m
			while ((m = re.exec(authHeader.slice(7))) !== null) {
				params[m[1].toLowerCase()] = m[2] !== undefined ? m[2] : m[3]
			}
			const md5 = (s) => crypto.createHash('md5').update(s).digest('hex')
			const ha1 = md5(`${username}:${realm}:${password}`)
			const ha2 = md5(`${method}:${params.uri || uri}`)
			const expected = params.qop
				? md5(`${ha1}:${nonce}:${params.nc}:${params.cnonce}:${params.qop}:${ha2}`)
				: md5(`${ha1}:${nonce}:${ha2}`)
			return params.username === username && params.response === expected
		}
		return false
	}

	const sendInterleaved = (sock, channel, payload) => {
		if (sock.destroyed) return
		const frame = Buffer.allocUnsafe(4 + payload.length)
		frame[0] = 0x24
		frame[1] = channel
		frame.writeUInt16BE(payload.length, 2)
		payload.copy(frame, 4)
		sock.write(frame)
	}

	const handler = (sock) => {
		sockets.add(sock)
		sock.on('close', () => sockets.delete(sock))
		let buf = ''
		sock.on('data', (chunk) => {
			buf += chunk.toString('utf8')
			let idx
			while ((idx = buf.indexOf('\r\n\r\n')) !== -1) {
				const raw = buf.slice(0, idx)
				buf = buf.slice(idx + 4)
				const lines = raw.split('\r\n')
				const [method, uri] = lines[0].split(' ')
				const headers = {}
				for (let i = 1; i < lines.length; i++) {
					const colon = lines[i].indexOf(':')
					if (colon !== -1) headers[lines[i].slice(0, colon).trim().toLowerCase()] = lines[i].slice(colon + 1).trim()
				}
				const cseq = headers.cseq || '1'
				receivedMethods.push(method)
				receivedRequests.push({ method, uri })

				if (!checkAuth(method, uri, headers.authorization)) {
					const challenge = auth === 'basic'
						? `Basic realm="${realm}"`
						: `Digest realm="${realm}", nonce="${nonce}", qop="auth"`
					sock.write(`RTSP/1.0 401 Unauthorized\r\nCSeq: ${cseq}\r\nWWW-Authenticate: ${challenge}\r\n\r\n`)
					continue
				}

				if (method === 'OPTIONS') {
					sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n`)
				} else if (method === 'DESCRIBE') {
					if (failDescribeStatus) {
						sock.write(`RTSP/1.0 ${failDescribeStatus} Error\r\nCSeq: ${cseq}\r\n\r\n`)
						continue
					}
					const sdp = makeSdp()
					sock.write(
						`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nContent-Type: application/sdp\r\n` +
						`Content-Base: ${uri.endsWith('/') ? uri : uri + '/'}\r\n` +
						`Content-Length: ${Buffer.byteLength(sdp)}\r\n\r\n${sdp}`
					)
				} else if (method === 'SETUP') {
					sock.write(
						`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: SESS42;timeout=30\r\n` +
						'Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n'
					)
				} else if (method === 'PLAY') {
					sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: SESS42\r\n\r\n`)
					if (onPlay) {
						onPlay(sock, sendInterleaved)
					} else {
						const pkts = packetsToSend || (() => {
							// Send an orphan P-frame first (must be dropped), then FU-A IDR, then P-frame
							const list = []
							let seq = 100
							list.push(buildRtpPacket({ payloadType: 96, marker: true, sequenceNumber: seq++, timestamp: 87000, ssrc: 99, payload: SAMPLE_P }))
							const idrFrags = packetizeNalu(SAMPLE_IDR, 1400)
							idrFrags.forEach((p, i) => {
								list.push(buildRtpPacket({
									payloadType: 96,
									marker: i === idrFrags.length - 1,
									sequenceNumber: seq++,
									timestamp: 90000,
									ssrc: 99,
									payload: p,
								}))
							})
							list.push(buildRtpPacket({ payloadType: 96, marker: true, sequenceNumber: seq++, timestamp: 96000, ssrc: 99, payload: SAMPLE_P }))
							return list
						})()
						for (const p of pkts) sendInterleaved(sock, 0, p)
					}
				} else if (method === 'TEARDOWN') {
					sock.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: SESS42\r\n\r\n`)
				}
			}
		})
	}

	const server = tlsOpts ? tls.createServer(tlsOpts, handler) : net.createServer(handler)
	await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
	const { port } = server.address()

	return {
		port,
		receivedMethods,
		receivedRequests,
		close: () => new Promise((resolve) => {
			for (const s of sockets) s.destroy()
			server.close(() => resolve())
		}),
	}
}

describe('Phase 4 Direct RTSP->SRTP Pipeline', function () {
	describe('RFC 3711 SRTP / SRTCP (lib/srtp.js)', function () {
		it('matches official IETF RFC 3711 Appendix B.3 AES-128-CM key derivation test vector', function () {
			const masterKey = Buffer.from('E1F97A0D3E018BE0D64FA32C06DE4139', 'hex')
			const masterSalt = Buffer.from('0EC675AD498AFEEBB6960B3AABE6', 'hex')

			assert.strictEqual(deriveKey(masterKey, masterSalt, 0x00, 16).toString('hex').toUpperCase(), 'C61E7A93744F39EE10734AFE3FF7A087')
			assert.strictEqual(deriveKey(masterKey, masterSalt, 0x01, 20).toString('hex').toUpperCase(), 'CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4')
			assert.strictEqual(deriveKey(masterKey, masterSalt, 0x02, 14).toString('hex').toUpperCase(), '30CBBC08863D8C85D49DB34A9AE1')
		})

		it('encrypts and decrypts SRTP packets, handles 16-bit sequence ROC wraparound, and rejects tampered tags', function () {
			const keyMaterial = crypto.randomBytes(30)
			const sender = new SrtpSession(keyMaterial)
			const receiver = new SrtpSession(keyMaterial)

			const seqs = [0xfffe, 0xffff, 0x0000, 0x0001]
			const expectedRocs = [0, 0, 1, 1]
			seqs.forEach((seq, idx) => {
				const rtp = buildRtpPacket({
					payloadType: 99,
					marker: idx === seqs.length - 1,
					sequenceNumber: seq,
					timestamp: 90000 + idx * 3000,
					ssrc: 0x12345678,
					payload: Buffer.from(`payload-${idx}`),
				})
				const srtp = sender.encryptRtp(rtp)
				assert.strictEqual(srtp.length, rtp.length + 10)
				assert.deepStrictEqual(srtp.subarray(0, 12), rtp.subarray(0, 12), 'RTP header stays plaintext')
				assert.notDeepStrictEqual(srtp.subarray(12, rtp.length), rtp.subarray(12), 'RTP payload is encrypted')

				const decrypted = receiver.decryptRtp(srtp, expectedRocs[idx])
				assert.deepStrictEqual(decrypted, rtp)

				// Tamper with auth tag -> must throw
				const tampered = Buffer.from(srtp)
				tampered[tampered.length - 1] ^= 0xff
				assert.throws(() => receiver.decryptRtp(tampered, expectedRocs[idx]), /authentication tag mismatch/)
			})
		})

		it('builds, encrypts, and decrypts SRTCP Sender Reports and BYE packets', function () {
			const keyMaterial = crypto.randomBytes(30)
			const sender = new SrtpSession(keyMaterial)
			const receiver = new SrtpSession(keyMaterial)

			const sr = buildRtcpSenderReport({
				ssrc: 0xdeadbeef,
				rtpTimestamp: 90000,
				packetCount: 42,
				octetCount: 12345,
				nowMs: Date.UTC(2026, 11, 8, 12, 0, 0),
			})
			assert.strictEqual(sr.length, 28)
			assert.strictEqual(sr[1], 200)
			assert.strictEqual(sr.readUInt32BE(4), 0xdeadbeef)
			assert.strictEqual(sr.readUInt32BE(20), 42)
			assert.strictEqual(sr.readUInt32BE(24), 12345)

			const encSr = sender.encryptSrtcp(sr)
			assert.deepStrictEqual(receiver.decryptSrtcp(encSr), sr)

			const bye = buildRtcpBye(0xdeadbeef)
			assert.strictEqual(bye.length, 8)
			assert.strictEqual(bye[1], 203)
			const encBye = sender.encryptSrtcp(bye)
			assert.deepStrictEqual(receiver.decryptSrtcp(encBye), bye)

			const bad = Buffer.from(encSr)
			bad[bad.length - 1] ^= 0x01
			assert.throws(() => receiver.decryptSrtcp(bad), /authentication tag mismatch/)
		})
	})

	describe('RFC 6184 H.264 RTP Repacketizer (lib/h264_rtp.js)', function () {
		it('parses RTP packets with CSRC, extension headers, and padding', function () {
			const base = Buffer.alloc(12 + 4 + 8 + 5 + 3) // 1 CSRC (4B) + ext (8B) + 5B payload + 3B padding
			base[0] = 0xb1 // V=2, P=1, X=1, CC=1
			base[1] = 0x80 | 96 // M=1, PT=96
			base.writeUInt16BE(555, 2)
			base.writeUInt32BE(90000, 4)
			base.writeUInt32BE(1234, 8)
			base.writeUInt16BE(1, 18) // ext length = 1 word (4B)
			Buffer.from('HELLO').copy(base, 24)
			base[base.length - 1] = 3 // 3 bytes padding

			const parsed = parseRtpPacket(base)
			assert.strictEqual(parsed.marker, true)
			assert.strictEqual(parsed.payloadType, 96)
			assert.strictEqual(parsed.sequenceNumber, 555)
			assert.strictEqual(parsed.payload.toString(), 'HELLO')
		})

		it('parses SDP sprop-parameter-sets into SPS and PPS buffers', function () {
			const { sps, pps } = parseSpropParameterSets(
				`packetization-mode=1; sprop-parameter-sets=${SAMPLE_SPS.toString('base64')},${SAMPLE_PPS.toString('base64')}; profile-level-id=42C01E`
			)
			assert.deepStrictEqual(sps, SAMPLE_SPS)
			assert.deepStrictEqual(pps, SAMPLE_PPS)
		})

		it('drops orphan P-frames before first IDR, injects SPS/PPS before IDR, and re-fragments FU-A to HomeKit MTU', function () {
			const rep = new H264RtpRepacketizer({
				ssrc: 777,
				payloadType: 99,
				maxPacketSize: 1200,
				sps: SAMPLE_SPS,
				pps: SAMPLE_PPS,
				startSeq: 10,
			})

			// 1. Orphan P-frame before first IDR -> dropped
			const orphanP = buildRtpPacket({ payloadType: 96, marker: true, sequenceNumber: 1, timestamp: 87000, ssrc: 1, payload: SAMPLE_P })
			assert.deepStrictEqual(rep.pushRtp(orphanP, 96), [])

			// 2. Incoming FU-A fragmented IDR at 1400B source MTU -> re-fragmented to <= 1200B HomeKit MTU with SPS+PPS prepended
			const srcFrags = packetizeNalu(SAMPLE_IDR, 1400)
			assert.ok(srcFrags.length === 3)
			let emitted = []
			srcFrags.forEach((frag, i) => {
				const pkt = buildRtpPacket({
					payloadType: 96,
					marker: i === srcFrags.length - 1,
					sequenceNumber: 2 + i,
					timestamp: 90000,
					ssrc: 1,
					payload: frag,
				})
				emitted.push(...rep.pushRtp(pkt, 96))
			})
			// SPS + PPS + ceil((3000) / (1188 - 2)) = 2 + 3 = 5 packets
			assert.strictEqual(emitted.length, 5)
			assert.ok(emitted.every((e) => e.packet.length <= 1200), 'every packet respects 1200B MTU')
			assert.strictEqual(parseRtpPacket(emitted[0].packet).payload[0] & 0x1f, NAL_TYPE_SPS)
			assert.strictEqual(parseRtpPacket(emitted[1].packet).payload[0] & 0x1f, NAL_TYPE_PPS)
			const firstIdr = parseRtpPacket(emitted[2].packet)
			assert.strictEqual(firstIdr.payload[0] & 0x1f, NAL_TYPE_FU_A)
			assert.strictEqual(firstIdr.payload[1] & 0x80, 0x80, 'FU-A start bit')
			assert.strictEqual(firstIdr.payload[1] & 0x1f, NAL_TYPE_IDR)
			const lastIdr = parseRtpPacket(emitted[4].packet)
			assert.strictEqual(lastIdr.payload[1] & 0x40, 0x40, 'FU-A end bit')
			assert.strictEqual(lastIdr.marker, true, 'marker set on final IDR fragment')
			assert.deepStrictEqual(emitted.map((e) => parseRtpPacket(e.packet).sequenceNumber), [10, 11, 12, 13, 14])
			assert.ok(emitted.every((e) => parseRtpPacket(e.packet).ssrc === 777 && parseRtpPacket(e.packet).payloadType === 99))

			// 3. Subsequent P-frame now flows through
			const nextP = buildRtpPacket({ payloadType: 96, marker: true, sequenceNumber: 5, timestamp: 96000, ssrc: 1, payload: SAMPLE_P })
			const outP = rep.pushRtp(nextP, 96)
			assert.strictEqual(outP.length, 1)
			assert.strictEqual(parseRtpPacket(outP[0].packet).payload[0] & 0x1f, NAL_TYPE_NON_IDR)
			assert.strictEqual(parseRtpPacket(outP[0].packet).sequenceNumber, 15)
		})

		it('unpacks STAP-A containing SPS, PPS, and small IDR cleanly and tracks GOP/packet telemetry stats', function () {
			const smallIdr = Buffer.from([0x65, 0x88, 0x84, 0x00, 0x10])
			const lenBuf = (b) => { const l = Buffer.alloc(2); l.writeUInt16BE(b.length, 0); return l }
			const stapA = Buffer.concat([
				Buffer.from([NAL_TYPE_STAP_A]),
				lenBuf(SAMPLE_SPS), SAMPLE_SPS,
				lenBuf(SAMPLE_PPS), SAMPLE_PPS,
				lenBuf(smallIdr), smallIdr,
			])
			const rep = new H264RtpRepacketizer({ ssrc: 1, payloadType: 99, maxPacketSize: 1316 })
			// Pre-IDR orphan P-frame (skipped) + STAP-A IDR at t=1000 + P-frame + second IDR 2000ms later (180000 ticks)
			assert.deepStrictEqual(rep.pushRtp(buildRtpPacket({ payloadType: 96, marker: true, sequenceNumber: 0, timestamp: 500, ssrc: 2, payload: SAMPLE_P }), 96), [])
			const out = rep.pushRtp(buildRtpPacket({ payloadType: 96, marker: true, sequenceNumber: 1, timestamp: 1000, ssrc: 2, payload: stapA }), 96)
			assert.strictEqual(out.length, 3)
			assert.strictEqual(parseRtpPacket(out[0].packet).payload[0] & 0x1f, NAL_TYPE_SPS)
			assert.strictEqual(parseRtpPacket(out[1].packet).payload[0] & 0x1f, NAL_TYPE_PPS)
			assert.strictEqual(parseRtpPacket(out[2].packet).payload[0] & 0x1f, NAL_TYPE_IDR)
			assert.strictEqual(parseRtpPacket(out[2].packet).marker, true)
			rep.pushRtp(buildRtpPacket({ payloadType: 96, marker: true, sequenceNumber: 2, timestamp: 4000, ssrc: 2, payload: SAMPLE_P }), 96)
			rep.pushRtp(buildRtpPacket({ payloadType: 96, marker: true, sequenceNumber: 3, timestamp: 181000, ssrc: 2, payload: smallIdr }), 96)
			const st = rep.getStats()
			assert.strictEqual(st.skippedPreIdrNalus, 1)
			assert.strictEqual(st.stapAUnpacked, 1)
			assert.strictEqual(st.idrFrames, 2)
			assert.strictEqual(st.nonIdrFrames, 1)
			assert.strictEqual(st.avgGopMs, 2000)
			assert.ok(st.maxInputRtpSize > 0 && st.maxOutputRtpSize <= 1316)
		})
	})

	describe('RTSP Client (lib/rtsp_client.js)', function () {
		it('parses RTSP/RTSPS URLs and resolves SDP video tracks cleanly', function () {
			const u = parseRtspUrl('rtsps://panel:p%40ss%3Aw%2Frd@v.vivintsky.com:443/x/Video-50?foo=1')
			assert.strictEqual(u.isTls, true)
			assert.strictEqual(u.username, 'panel')
			assert.strictEqual(u.password, 'p@ss:w/rd')
			assert.strictEqual(u.cleanUrl, 'rtsps://v.vivintsky.com:443/x/Video-50?foo=1')

			assert.strictEqual(resolveControlUrl('trackID=0', 'rtsp://10.0.0.5:8554/Video-50'), 'rtsp://10.0.0.5:8554/Video-50/trackID=0')
			assert.strictEqual(resolveControlUrl('trackID=0', 'rtsp://10.0.0.5:8554/Video-50/'), 'rtsp://10.0.0.5:8554/Video-50/trackID=0')
			assert.strictEqual(resolveControlUrl('/video', 'rtsp://10.0.0.5:8554/Video-50'), 'rtsp://10.0.0.5:8554/video')
			assert.strictEqual(resolveControlUrl('rtsp://10.0.0.5:8554/abs', 'rtsp://10.0.0.5:8554/Video-50'), 'rtsp://10.0.0.5:8554/abs')

			assert.throws(() => parseSdpVideoTrack('v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H265/90000\r\n', 'rtsp://10.0.0.5/hd'), UnsupportedCodecError)
		})

		it('completes DESCRIBE/SETUP/PLAY with Digest auth, receives interleaved RTP, and sends TEARDOWN', async function () {
			const server = await startMockRtspServer({ auth: 'digest' })
			try {
				const client = new RtspClient(`rtsp://panel:p%40ss%3Aw%2Frd@127.0.0.1:${server.port}/Video-50`)
				const received = []
				client.on('rtp', (pkt) => received.push(pkt))
				const track = await client.start()
				assert.strictEqual(track.payloadType, 96)
				assert.deepStrictEqual(track.sps, SAMPLE_SPS)
				assert.deepStrictEqual(track.pps, SAMPLE_PPS)
				for (let i = 0; i < 40 && received.length < 5; i++) await new Promise((r) => setTimeout(r, 20))
				assert.strictEqual(received.length, 5)
				await client.teardown()
				assert.ok(server.receivedMethods.includes('TEARDOWN'), `methods: ${server.receivedMethods}`)
				assert.strictEqual(server.receivedMethods.filter((m) => m === 'DESCRIBE').length, 2, 'initial 401 + Digest retry')
				const expectedBase = `rtsp://127.0.0.1:${server.port}/Video-50/`
				assert.strictEqual(track.sessionControlUrl, expectedBase)
				const playReq = server.receivedRequests.find((r) => r.method === 'PLAY')
				const teardownReq = server.receivedRequests.find((r) => r.method === 'TEARDOWN')
				assert.strictEqual(playReq.uri, expectedBase, 'PLAY uses resolved Content-Base session control URL')
				assert.strictEqual(teardownReq.uri, expectedBase, 'TEARDOWN uses resolved Content-Base session control URL')
			} finally {
				await server.close()
			}
		})

		it('streams over TLS (rtsps://) with Basic auth without DEP0123 IP-SNI warning', async function () {
			const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-rtsps-'))
			const warnings = []
			const onWarning = (w) => warnings.push(w)
			process.on('warning', onWarning)
			try {
				const keyPath = path.join(tmp, 'k.pem')
				const certPath = path.join(tmp, 'c.pem')
				cp.execFileSync('openssl', [
					'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
					'-keyout', keyPath, '-out', certPath, '-days', '1', '-subj', '/CN=127.0.0.1',
				], { stdio: 'ignore' })
				const server = await startMockRtspServer({
					auth: 'basic',
					tlsOpts: { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) },
				})
				try {
					const client = new RtspClient(`rtsps://panel:p%40ss%3Aw%2Frd@127.0.0.1:${server.port}/Video-50`)
					const received = []
					client.on('rtp', (pkt) => received.push(pkt))
					const track = await client.start()
					assert.strictEqual(track.payloadType, 96)
					for (let i = 0; i < 40 && received.length < 5; i++) await new Promise((r) => setTimeout(r, 20))
					assert.strictEqual(received.length, 5)
					await client.teardown()
					assert.strictEqual(
						warnings.filter((w) => w && w.code === 'DEP0123').length,
						0,
						'must not pass IP literal as TLS SNI servername'
					)
				} finally {
					await server.close()
				}
			} finally {
				process.removeListener('warning', onWarning)
				fs.rmSync(tmp, { recursive: true, force: true })
			}
		})
	})

	describe('Camera direct RTSP->SRTP integration', function () {
		let tmp
		const logLines = []
		const log = Object.assign((...a) => logLines.push(a.join(' ')), {
			debug: (...a) => logLines.push(a.join(' ')),
			info: (...a) => logLines.push(a.join(' ')),
			warn: (...a) => logLines.push(a.join(' ')),
			error: (...a) => logLines.push(a.join(' ')),
		})
		before(() => { tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-direct-')) })
		after(() => fs.rmSync(tmp, { recursive: true, force: true }))
		beforeEach(() => { logLines.length = 0 })

		const bindUdp = () => new Promise((resolve) => {
			const sock = dgram.createSocket('udp4')
			sock.packets = []
			sock.on('message', (msg) => sock.packets.push(Buffer.from(msg)))
			sock.bind(0, '127.0.0.1', () => resolve(sock))
		})

		function makeDirectCamera({ port, ffmpegPath, hasAudio = false } = {}) {
			const cam = Object.create(Camera.prototype)
			Object.assign(cam, {
				log,
				config: {},
				data: {
					Name: 'Front Doorbell',
					CameraInternalURL: [`rtsp://127.0.0.1:${port}/Video-70`],
					...(hasAudio ? { CameraInternalAudioURL: [`rtsp://127.0.0.1:${port}/Audio-70`] } : {}),
				},
				vivintApi: { panelLogin: { Name: 'panel', Password: 'p@ss:w/rd' } },
				ffmpegPath: ffmpegPath || path.join(tmp, 'must-not-spawn-ffmpeg'),
				hap: { StreamRequestTypes: { START: 'start', STOP: 'stop', RECONFIGURE: 'reconfigure' } },
				pendingSessions: {},
				ongoingSessions: {},
				forceStopped: [],
				controller: { forceStopStreamingSession: (id) => cam.forceStopped.push(id) },
			})
			return cam
		}

		it('streams encrypted SRTP H.264 video + RTCP SR + RTCP BYE directly without spawning FFmpeg, and never leaks secrets', async function () {
			const server = await startMockRtspServer({ auth: 'digest' })
			const receiverSock = await bindUdp()
			const srtpKey = crypto.randomBytes(30)
			const decryptor = new SrtpSession(srtpKey)
			try {
				const cam = makeDirectCamera({ port: server.port })
				const [rvp, rap] = await Camera.reserveUdpPorts(2, 'udp4')
				cam.pendingSessions.D1 = {
					address: '127.0.0.1',
					videoPort: receiverSock.address().port,
					returnVideoPort: rvp,
					videoSSRC: 0x11223344,
					videoSRTP: srtpKey,
					audioPort: 54990,
					returnAudioPort: rap,
					audioSSRC: 0x55667788,
					audioSRTP: srtpKey,
				}
				const err = await new Promise((resolve) => cam.handleStreamRequest({
					sessionID: 'D1',
					type: 'start',
					video: { width: 1280, height: 720, fps: 30, pt: 99, mtu: 1200, rtcp_interval: 0.5 },
				}, resolve))
				assert.ifError(err)

				// Expect: SPS + PPS + 3 FU-A IDR + 1 P-frame = 6 SRTP packets + at least 1 SRTCP SR = 7 packets
				for (let i = 0; i < 60 && receiverSock.packets.length < 7; i++) {
					await new Promise((r) => setTimeout(r, 25))
				}
				assert.ok(receiverSock.packets.length >= 7, `received ${receiverSock.packets.length} UDP packets`)
				assert.strictEqual(cam.ongoingSessions.D1.started, true, 'watchdog marked direct stream started')

				let rtpDecoded = 0
				let rtcpSrDecoded = 0
				for (const pkt of receiverSock.packets) {
					const ptByte = pkt[1] & 0x7f
					if (pkt[1] === 200) {
						const plainRtcp = decryptor.decryptSrtcp(pkt)
						assert.strictEqual(plainRtcp[1], 200)
						assert.strictEqual(plainRtcp.readUInt32BE(4), 0x11223344)
						rtcpSrDecoded++
					} else if (ptByte === 99) {
						const plainRtp = decryptor.decryptRtp(pkt, 0)
						assert.ok(plainRtp.length <= 1200)
						rtpDecoded++
					}
				}
				assert.strictEqual(rtpDecoded, 6, 'SPS + PPS + 3 IDR frags + 1 P-frame')
				assert.ok(rtcpSrDecoded >= 1, 'at least one valid encrypted RTCP SR received')

				// STOP sends encrypted RTCP BYE + RTSP TEARDOWN
				const countBeforeStop = receiverSock.packets.length
				await new Promise((resolve) => cam.handleStreamRequest({ sessionID: 'D1', type: 'stop' }, resolve))
				for (let i = 0; i < 40 && !server.receivedMethods.includes('TEARDOWN'); i++) {
					await new Promise((r) => setTimeout(r, 25))
				}
				assert.ok(server.receivedMethods.includes('TEARDOWN'), 'RTSP TEARDOWN sent on STOP')
				const postStopPackets = receiverSock.packets.slice(countBeforeStop)
				const hasBye = postStopPackets.some((pkt) => {
					if (pkt[1] !== 203) return false
					return decryptor.decryptSrtcp(pkt)[1] === 203
				})
				assert.ok(hasBye, 'encrypted RTCP BYE sent on STOP')
				assert.deepStrictEqual(cam.ongoingSessions, {})
				assert.deepStrictEqual(cam.forceStopped, [])

				const joined = logLines.join('\n')
				assert.ok(joined.includes('[StreamMetrics] [direct] session=D1 sdp'), joined)
				assert.ok(joined.includes('tracks=[video:96/H264/90000]'), joined)
				assert.ok(joined.includes('[StreamMetrics] [direct] session=D1 firstFrameMs='), joined)
				assert.ok(joined.includes('skippedPreIdr=1'), joined)
				assert.ok(joined.includes('[StreamMetrics] [direct] session=D1 ended=stopped'), joined)
				assert.ok(joined.includes('idrFrames=1 nonIdrFrames=1'), joined)
				assert.ok(!joined.includes('p@ss') && !joined.includes('p%40ss'), 'credentials redacted')
				assert.ok(!joined.includes(srtpKey.toString('base64')), 'SRTP key redacted')
			} finally {
				receiverSock.close()
				await server.close()
			}
		})

		const pending = async (receiverPort) => {
			const [rvp, rap] = await Camera.reserveUdpPorts(2, 'udp4')
			const key = crypto.randomBytes(30)
			return {
				address: '127.0.0.1', videoPort: receiverPort, returnVideoPort: rvp, videoSSRC: 1, videoSRTP: key,
				audioPort: 54990, returnAudioPort: rap, audioSSRC: 2, audioSRTP: key,
			}
		}
		const startRequest = (sessionID) => ({ sessionID, type: 'start', video: { width: 1280, height: 720, fps: 30, pt: 99, mtu: 1200 } })

		it('ends a stream that goes silent while the connection stays open, but not because Node was blocked', async function () {
			const { DirectVideoStream } = require('../lib/direct_stream.js')
			const server = await startMockRtspServer()
			const receiverSock = await bindUdp()
			try {
				const ended = []
				const stream = new DirectVideoStream({
					sessionId: 'S', rtspUrl: `rtsp://127.0.0.1:${server.port}/Video-70`, request: startRequest('S'),
					session: await pending(receiverSock.address().port), log, stallTimeoutMs: 600,
					onEnded: (err, info) => ended.push([err.message, info.hadFirstFrame]),
				})
				await stream.start()
				for (let i = 0; i < 40 && !stream.sentFirstFrame; i++) await new Promise((r) => setTimeout(r, 5))
				assert.ok(stream.sentFirstFrame)
				const blockedUntil = Date.now() + 900
				while (Date.now() < blockedUntil) { /* block the event loop for longer than the stall timeout */ }
				await new Promise((r) => setTimeout(r, 50))
				assert.deepStrictEqual(ended, [], 'a blocked event loop is not a silent camera')
				for (let i = 0; i < 60 && ended.length === 0; i++) await new Promise((r) => setTimeout(r, 25))
				assert.deepStrictEqual(ended, [['no video received for 1s', true]])
				assert.strictEqual(stream.stallTimer, null)
			} finally {
				receiverSock.close()
				await server.close()
			}
		})

		it('gives a slow camera the whole first-frame window', async function () {
			const cam = makeDirectCamera({ port: 9 })
			cam.firstFrameTimeoutMs = 4321
			cam.pendingSessions.W1 = await pending(54980)
			await new Promise((resolve) => cam.handleStreamRequest(startRequest('W1'), resolve))
			const { directStream } = cam.ongoingSessions.W1
			assert.strictEqual(directStream.connectTimeoutMs, 4321)
			assert.strictEqual(directStream.requestTimeoutMs, 4321)
			cam.destroy()
		})

		it('logs an error and releases the HomeKit stream slot when the RTSP stream uses an unsupported codec (e.g. H265)', async function () {
			const server = await startMockRtspServer({ codec: 'H265', sdpSpsPps: false })
			const srtpKey = crypto.randomBytes(30)
			try {
				const cam = makeDirectCamera({ port: server.port })
				const [rvp, rap] = await Camera.reserveUdpPorts(2, 'udp4')
				cam.pendingSessions.U1 = {
					address: '127.0.0.1',
					videoPort: 54980,
					returnVideoPort: rvp,
					videoSSRC: 111,
					videoSRTP: srtpKey,
					audioPort: 54982,
					returnAudioPort: rap,
					audioSSRC: 222,
					audioSRTP: srtpKey,
				}
				const err = await new Promise((resolve) => cam.handleStreamRequest({
					sessionID: 'U1',
					type: 'start',
					video: { width: 1280, height: 720, fps: 30, pt: 99 },
				}, resolve))
				assert.ifError(err)

				for (let i = 0; i < 60 && cam.forceStopped.length === 0; i++) {
					await new Promise((r) => setTimeout(r, 25))
				}
				assert.deepStrictEqual(cam.forceStopped, ['U1'], 'HomeKit stream slot released on unsupported codec')
				assert.deepStrictEqual(cam.ongoingSessions, {})
				assert.ok(logLines.some((l) => /Unsupported video codec.*H265/.test(l)), logLines.join('\n'))
				cam.destroy()
			} finally {
				await server.close()
			}
		})

		it('extrapolates 90 kHz RTP timestamp in periodic RTCP Sender Reports to stay phase-locked with wall clock', async function () {
			const server = await startMockRtspServer({ auth: 'none' })
			const receiverSock = await bindUdp()
			const srtpKey = crypto.randomBytes(30)
			const decryptor = new SrtpSession(srtpKey)
			try {
				const [rvp, rap] = await Camera.reserveUdpPorts(2, 'udp4')
				const direct = new DirectVideoStream({
					cameraName: 'Front Doorbell',
					sessionId: 'SR1',
					rtspUrl: `rtsp://127.0.0.1:${server.port}/Video-70`,
					request: { video: { width: 1280, height: 720, fps: 30, pt: 99, mtu: 1316, rtcp_interval: 0.5 } },
					session: {
						address: '127.0.0.1',
						videoPort: receiverSock.address().port,
						returnVideoPort: rvp,
						videoSSRC: 0x11223344,
						videoSRTP: srtpKey,
						audioPort: 54996,
						returnAudioPort: rap,
						audioSSRC: 2,
						audioSRTP: srtpKey,
					},
					log,
					withAudio: false,
				})
				await direct.start()
				// Wait for initial RTCP SR + second 500ms timer RTCP SR
				const srs = () => receiverSock.packets
					.filter((p) => p[1] === 200)
					.map((p) => decryptor.decryptSrtcp(p).readUInt32BE(16))
				for (let i = 0; i < 60 && srs().length < 2; i++) await new Promise((r) => setTimeout(r, 25))
				const tsList = srs()
				assert.ok(tsList.length >= 2, `expected >= 2 RTCP SRs, got ${tsList.length}`)
				const deltaTicks = (tsList[1] - tsList[0]) >>> 0
				// ~500 ms at 90 kHz ~= 45,000 ticks (allow wide CI scheduling margin: 15,000..90,000)
				assert.ok(deltaTicks >= 15000 && deltaTicks <= 90000, `expected extrapolated 90kHz RTCP SR delta ~45000, got ${deltaTicks}`)
				direct.forceKill()
			} finally {
				receiverSock.close()
				await server.close()
			}
		})

		it('builds decoupled audio-only FFmpeg arguments cleanly and keeps video running if audio FFmpeg fails', async function () {
			const srtpKey = crypto.randomBytes(30)
			const audioArgs = buildAudioOnlyStreamArgs({
				rtspTransport: 'tcp',
				rtspUrl: 'rtsp://u:p@10.0.0.5/hd',
				request: { audio: { pt: 110, sample_rate: 16, max_bit_rate: 24, channel: 1 } },
				session: { address: '10.0.0.9', audioPort: 50004, returnAudioPort: 50006, audioSSRC: 222, audioSRTP: srtpKey },
			})
			assert.strictEqual(audioArgs[audioArgs.indexOf('-allowed_media_types') + 1], 'audio')
			assert.ok(audioArgs.includes('-vn'))
			assert.strictEqual(audioArgs[audioArgs.indexOf('-map') + 1], '0:a:0')
			assert.strictEqual(audioArgs[audioArgs.indexOf('-codec:a') + 1], 'libfdk_aac')
			assert.strictEqual(audioArgs[audioArgs.indexOf('-rtpflags') + 1], '+send_bye')

			// Audio ffmpeg exits with code 1 while direct video continues smoothly
			const server = await startMockRtspServer({ hasAudio: true })
			const receiverSock = await bindUdp()
			const failingAudioFfmpeg = path.join(tmp, 'fail-audio.sh')
			fs.writeFileSync(failingAudioFfmpeg, '#!/bin/sh\nexit 1\n', { mode: 0o755 })
			try {
				const [rvp, rap] = await Camera.reserveUdpPorts(2, 'udp4')
				let firstFrame = false
				let ended = false
				const direct = new DirectVideoStream({
					cameraName: 'Front Doorbell',
					sessionId: 'DA1',
					rtspUrl: `rtsp://127.0.0.1:${server.port}/Video-70`,
					request: {
						video: { width: 1280, height: 720, fps: 30, pt: 99, mtu: 1316 },
						audio: { pt: 110, sample_rate: 16, max_bit_rate: 24, channel: 1 },
					},
					session: {
						address: '127.0.0.1',
						videoPort: receiverSock.address().port,
						returnVideoPort: rvp,
						videoSSRC: 1,
						videoSRTP: srtpKey,
						audioPort: 54994,
						returnAudioPort: rap,
						audioSSRC: 2,
						audioSRTP: srtpKey,
					},
					log,
					withAudio: true,
					ffmpegPath: failingAudioFfmpeg,
					onFirstFrame: () => { firstFrame = true },
					onEnded: () => { ended = true },
				})
				await direct.start()
				for (let i = 0; i < 40 && !firstFrame; i++) await new Promise((r) => setTimeout(r, 25))
				await new Promise((r) => setTimeout(r, 150))
				assert.strictEqual(firstFrame, true, 'video still delivered frame 1')
				assert.strictEqual(ended, false, 'failing audio ffmpeg must not kill direct video stream')
				direct.forceKill()
			} finally {
				receiverSock.close()
				await server.close()
			}
		})
	})
})
