// An RTSP camera for tests that sends the frames it is given.
const net = require('net')
const { buildRtpPacket, packetizeNalu } = require('../../lib/h264_rtp.js')
const { buildRtcpSenderReport } = require('../../lib/srtp.js')

const SPS = Buffer.from('6742c01ed900a047fe88', 'hex')
const PPS = Buffer.from('68ce3880', 'hex')

/** A camera: frame(nalu) and audio(payload) send to every connection that is playing. */
async function startCamera({ sps = SPS, pps = PPS, audio = false, refuseAudio = false } = {}) {
	const cam = { connections: 0, methods: [], playing: new Set(), sockets: new Set(), seq: 0, audioSeq: 0 }
	const send = (channel, payload) => cam.playing.forEach((s) => {
		s.write(Buffer.concat([Buffer.from([0x24, channel, payload.length >> 8, payload.length & 255]), payload]))
	})
	cam.frame = (nalu, timestamp) => {
		const parts = packetizeNalu(nalu, 1200)
		parts.forEach((payload, i) => send(0, buildRtpPacket({
			payloadType: 96, marker: i === parts.length - 1, sequenceNumber: cam.seq++, timestamp, ssrc: 1, payload,
		})))
	}
	cam.audio = (payload, timestamp) => send(2, buildRtpPacket({ payloadType: 0, marker: false, sequenceNumber: cam.audioSeq++, timestamp, ssrc: 2, payload }))
	cam.report = (channel, rtpTimestamp, nowMs) => send(channel, buildRtcpSenderReport({ ssrc: 1, rtpTimestamp, packetCount: 1, octetCount: 1, nowMs }))
	const server = net.createServer((socket) => {
		cam.connections++
		cam.sockets.add(socket)
		socket.setNoDelay(true) // Linux would hold back small packets for up to 40 ms
		socket.on('error', () => {})
		socket.on('close', () => { cam.sockets.delete(socket); cam.playing.delete(socket) })
		let input = ''
		socket.on('data', (chunk) => {
			input += chunk
			for (let end; (end = input.indexOf('\r\n\r\n')) !== -1;) {
				const request = input.slice(0, end)
				input = input.slice(end + 4)
				const [method, uri] = request.split(' ')
				const cseq = /CSeq: (\d+)/.exec(request)[1]
				cam.methods.push(method)
				const reply = (status, headers = '', body = '') => socket.write(`RTSP/1.0 ${status}\r\nCSeq: ${cseq}\r\nSession: 7\r\n${headers}\r\n${body}`)
				if (method === 'DESCRIBE') {
					const sdp = ['v=0', 's=x', 'm=video 0 RTP/AVP 96', 'a=rtpmap:96 H264/90000',
						`a=fmtp:96 packetization-mode=1; sprop-parameter-sets=${sps.toString('base64')},${pps.toString('base64')}`, 'a=control:v',
						...(audio ? ['m=audio 0 RTP/AVP 0', 'a=rtpmap:0 PCMU/8000', 'a=control:a'] : []), ''].join('\r\n')
					reply('200 OK', `Content-Base: ${uri}/\r\nContent-Length: ${sdp.length}\r\n`, sdp)
				} else if (method === 'SETUP') {
					if (uri.endsWith('/a') && refuseAudio) reply('461 Unsupported Transport')
					else reply('200 OK', `Transport: RTP/AVP/TCP;unicast;interleaved=${uri.endsWith('/a') ? '2-3' : '0-1'}\r\n`)
				} else {
					reply('200 OK')
					if (method === 'PLAY') cam.playing.add(socket)
				}
			}
		})
	})
	await new Promise((r) => server.listen(0, '127.0.0.1', r))
	cam.port = server.address().port
	cam.url = `rtsp://127.0.0.1:${cam.port}/cam`
	cam.drop = () => cam.sockets.forEach((s) => s.destroy())
	cam.close = () => { cam.drop(); return new Promise((r) => server.close(r)) }
	return cam
}

module.exports = { startCamera, SPS, PPS }
