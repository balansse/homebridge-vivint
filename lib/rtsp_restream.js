// Lets FFmpeg read a CameraFeed: a minimal RTSP server on 127.0.0.1 with a random path, for one recording or one live
// audio process. RTSP keeps the camera's timestamps, which a raw H.264 pipe would lose, so video from before the motion
// is recorded at its real speed and stays in sync with the audio.

const crypto = require('crypto')
const net = require('net')
const { buildRtcpSenderReport } = require('./srtp.js')

const MAX_PENDING_BYTES = 32 * 1024 * 1024
const CHANNELS = { video: 0, audio: 2 }

function buildSdp(track, hasAudio) {
	const lines = [
		'v=0', 'o=- 0 0 IN IP4 127.0.0.1', 's=homebridge-vivint', 'c=IN IP4 127.0.0.1', 't=0 0', 'a=control:*',
		`m=video 0 RTP/AVP ${track.payloadType}`, `a=rtpmap:${track.payloadType} H264/${track.clockRate}`,
	]
	if (track.fmtp) lines.push(`a=fmtp:${track.payloadType} ${track.fmtp}`)
	lines.push('a=control:video')
	if (hasAudio) {
		const { payloadType, codec, clockRate, channels, fmtp } = track.audio
		lines.push(`m=audio 0 RTP/AVP ${payloadType}`, `a=rtpmap:${payloadType} ${codec}/${clockRate}${channels ? `/${channels}` : ''}`)
		if (fmtp) lines.push(`a=fmtp:${payloadType} ${fmtp}`)
		lines.push('a=control:audio')
	}
	return lines.join('\r\n') + '\r\n'
}

/** Sends the feed to one RTSP client. */
class Session {
	constructor(socket, feed, { path, preroll }) {
		this.socket = socket
		this.feed = feed
		this.path = path
		this.preroll = preroll
		this.input = Buffer.alloc(0)
		this.channels = {}
		this.playing = false
		this.begun = false
		this.onPacket = (p) => {
			if (this.begun) this.sendRtp(p)
			else this.begin()
		}
		socket.setNoDelay(true)
		socket.on('data', (chunk) => this.onData(chunk))
		socket.on('error', () => socket.destroy())
		socket.on('close', () => feed.removeListener('packet', this.onPacket))
	}

	onData(chunk) {
		this.input = Buffer.concat([this.input, chunk])
		for (;;) {
			if (this.input.length > 0 && this.input[0] === 0x24) {
				// The client's RTCP receiver reports
				if (this.input.length < 4) return
				const end = 4 + this.input.readUInt16BE(2)
				if (this.input.length < end) return
				this.input = this.input.subarray(end)
				continue
			}
			const end = this.input.indexOf('\r\n\r\n')
			if (end === -1) {
				if (this.input.length > 65536) this.socket.destroy()
				return
			}
			const request = this.input.subarray(0, end).toString('utf8').trimStart()
			this.input = this.input.subarray(end + 4)
			this.onRequest(request)
		}
	}

	onRequest(request) {
		const lines = request.split('\r\n')
		const [method, uri = ''] = lines[0].split(' ')
		const header = (name) => {
			const line = lines.find((l) => l.toLowerCase().startsWith(`${name}:`))
			return line ? line.slice(name.length + 1).trim() : ''
		}
		const reply = (status, headers = [], body = '') => this.socket.write(
			[`RTSP/1.0 ${status}`, `CSeq: ${header('cseq')}`, 'Session: 1', ...headers, '', ''].join('\r\n') + body)

		if (!uri.includes(this.path) || !this.feed.isOpen) {
			reply('404 Not Found')
			return this.socket.end()
		}
		switch (method) {
			case 'OPTIONS':
				return reply('200 OK', ['Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN'])
			case 'DESCRIBE': {
				const sdp = buildSdp(this.feed.track, this.feed.hasAudio)
				return reply('200 OK', [
					'Content-Type: application/sdp', `Content-Base: ${uri}/`, `Content-Length: ${Buffer.byteLength(sdp)}`,
				], sdp)
			}
			case 'SETUP': {
				const kind = uri.endsWith('/audio') ? 'audio' : 'video'
				if (!/RTP\/AVP\/TCP/i.test(header('transport'))) return reply('461 Unsupported Transport')
				const wanted = /interleaved=(\d+)/.exec(header('transport'))
				const channel = wanted ? Number(wanted[1]) : CHANNELS[kind]
				this.channels[kind] = channel
				return reply('200 OK', [`Transport: RTP/AVP/TCP;unicast;interleaved=${channel}-${channel + 1}`])
			}
			case 'PLAY':
				reply('200 OK')
				if (!this.playing) {
					this.playing = true
					this.feed.on('packet', this.onPacket)
					this.begin()
				}
				return undefined
			case 'TEARDOWN':
				reply('200 OK')
				return this.socket.end()
			default:
				return reply('501 Not Implemented')
		}
	}

	/** Starts at a buffered keyframe, or with the first one that arrives. */
	begin() {
		if (this.channels.video === undefined) {
			this.begun = true // audio only: from now on
			return
		}
		const packets = this.feed.replay(this.preroll)
		const first = packets.find((p) => p.kind === 'video')
		if (!first) return
		this.begun = true
		this.sendClocks(first)
		packets.forEach((p) => this.sendRtp(p))
	}

	/** One RTCP report per track for the moment of the first video packet, so FFmpeg can line the tracks up. */
	sendClocks(first) {
		const { video, audio } = this.feed.clocks()
		const { track } = this.feed
		if (this.channels.audio === undefined || !video || !audio) return
		const startMs = video.ntpMs + (((first.ts - video.rtp) | 0) / track.clockRate) * 1000
		const report = (kind, rtpTimestamp) => this.sendFrame(this.channels[kind] + 1, buildRtcpSenderReport({
			ssrc: 1, rtpTimestamp: rtpTimestamp >>> 0, packetCount: 0, octetCount: 0, nowMs: startMs,
		}))
		report('video', first.ts)
		report('audio', audio.rtp + Math.round(((startMs - audio.ntpMs) / 1000) * track.audio.clockRate))
	}

	sendRtp({ kind, rtp }) {
		if (this.channels[kind] !== undefined) this.sendFrame(this.channels[kind], rtp)
	}

	sendFrame(channel, payload) {
		if (this.socket.destroyed || this.socket.writableEnded) return
		if (this.socket.writableLength > MAX_PENDING_BYTES) return this.socket.destroy() // the reader hangs
		const header = Buffer.from([0x24, channel, payload.length >> 8, payload.length & 0xff])
		this.socket.write(Buffer.concat([header, payload]))
	}
}

/**
 * Serves an open feed until `close()` is called or the feed goes down.
 *
 * @param {'latest'|'full'} [options.preroll] start at the last buffered keyframe, or at the oldest
 * @returns {Promise<{ url: string, close: () => void }>}
 */
async function serveFeed(feed, { preroll = 'latest' } = {}) {
	const release = feed.acquire()
	const path = `/${crypto.randomBytes(16).toString('hex')}`
	const sockets = new Set()
	const server = net.createServer((socket) => {
		sockets.add(socket)
		socket.on('close', () => sockets.delete(socket))
		new Session(socket, feed, { path, preroll })
	})
	const close = () => {
		feed.removeListener('down', close)
		server.close()
		sockets.forEach((s) => s.destroy())
		release()
	}
	try {
		await new Promise((resolve, reject) => {
			server.once('error', reject)
			server.listen(0, '127.0.0.1', resolve)
		})
	} catch (err) {
		release()
		throw err
	}
	server.on('error', () => {})
	server.unref()
	feed.on('down', close)
	return { url: `rtsp://127.0.0.1:${server.address().port}${path}`, close }
}

module.exports = { serveFeed, buildSdp }
