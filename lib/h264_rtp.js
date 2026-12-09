// RFC 6184 H.264 RTP depacketizer and HomeKit MTU-aware repacketizer.
//
// Handles Single NAL units (1..23), STAP-A (24), and FU-A (28), caches SPS (7) and PPS (8)
// from SDP `sprop-parameter-sets` and/or in-band NALUs, waits for the first IDR keyframe (5)
// so HomeKit never attempts to decode leading orphan P-frames, injects SPS+PPS before every
// IDR keyframe, and fragments any NALU exceeding `maxPayloadSize` into RFC 6184 FU-A packets.

const NAL_TYPE_NON_IDR = 1
const NAL_TYPE_IDR = 5
const NAL_TYPE_SEI = 6
const NAL_TYPE_SPS = 7
const NAL_TYPE_PPS = 8
const NAL_TYPE_AUD = 9
const NAL_TYPE_STAP_A = 24
const NAL_TYPE_FU_A = 28

const RTP_HEADER_SIZE = 12
const FU_A_HEADER_SIZE = 2
const DEFAULT_MAX_PACKET_SIZE = 1316

/**
 * Parses a raw RTP packet buffer (RFC 3550), stripping CSRC, extension headers, and padding.
 * Returns null if the packet is malformed or has an empty payload.
 */
function parseRtpPacket(buf) {
	if (!Buffer.isBuffer(buf) || buf.length < RTP_HEADER_SIZE) return null
	const first = buf[0]
	if ((first >>> 6) !== 2) return null

	const hasPadding = Boolean(first & 0x20)
	const hasExtension = Boolean(first & 0x10)
	const csrcCount = first & 0x0f

	let payloadStart = RTP_HEADER_SIZE + csrcCount * 4
	if (payloadStart > buf.length) return null

	if (hasExtension) {
		if (payloadStart + 4 > buf.length) return null
		const extWords = buf.readUInt16BE(payloadStart + 2)
		payloadStart += 4 + extWords * 4
		if (payloadStart > buf.length) return null
	}

	let payloadEnd = buf.length
	if (hasPadding) {
		const padLen = buf[buf.length - 1]
		if (padLen === 0 || payloadEnd - padLen < payloadStart) return null
		payloadEnd -= padLen
	}

	if (payloadEnd <= payloadStart) return null

	const second = buf[1]
	return {
		marker: Boolean(second & 0x80),
		payloadType: second & 0x7f,
		sequenceNumber: buf.readUInt16BE(2),
		timestamp: buf.readUInt32BE(4),
		ssrc: buf.readUInt32BE(8),
		payload: buf.subarray(payloadStart, payloadEnd),
	}
}

/**
 * Serializes a 12-byte RFC 3550 RTP header + payload.
 */
function buildRtpPacket({ payloadType, marker, sequenceNumber, timestamp, ssrc, payload }) {
	const header = Buffer.alloc(RTP_HEADER_SIZE)
	header[0] = 0x80 // V=2, P=0, X=0, CC=0
	header[1] = (marker ? 0x80 : 0) | (payloadType & 0x7f)
	header.writeUInt16BE(sequenceNumber & 0xffff, 2)
	header.writeUInt32BE(timestamp >>> 0, 4)
	header.writeUInt32BE(ssrc >>> 0, 8)
	return Buffer.concat([header, payload])
}

/**
 * Decodes `sprop-parameter-sets=<b64>[,<b64>...]` from an SDP fmtp attribute into { sps, pps }.
 */
function parseSpropParameterSets(fmtp) {
	if (typeof fmtp !== 'string') return { sps: null, pps: null }
	const match = /sprop-parameter-sets=([^;\s]+)/i.exec(fmtp)
	if (!match) return { sps: null, pps: null }

	let sps = null
	let pps = null
	for (const part of match[1].split(',')) {
		const trimmed = part.trim()
		if (!trimmed) continue
		const nalu = Buffer.from(trimmed, 'base64')
		if (nalu.length === 0) continue
		const type = nalu[0] & 0x1f
		if (type === NAL_TYPE_SPS) sps = nalu
		else if (type === NAL_TYPE_PPS) pps = nalu
	}
	return { sps, pps }
}

/**
 * Unpacks RFC 6184 STAP-A (type 24) aggregated NAL units.
 */
function unpackStapA(payload) {
	const nalus = []
	let offset = 1 // skip STAP-A header byte
	while (offset + 2 <= payload.length) {
		const size = payload.readUInt16BE(offset)
		offset += 2
		if (size === 0 || offset + size > payload.length) break
		nalus.push(payload.subarray(offset, offset + size))
		offset += size
	}
	return nalus
}

/**
 * Splits a buffer on 3-byte (00 00 01) or 4-byte (00 00 00 01) Annex-B start codes if a camera
 * non-compliantly concatenates SPS/PPS/IDR inside one RTP NALU/FU-A. Fast-paths normal NALUs.
 */
function splitAnnexBIfPresent(nalu) {
	const nalus = []
	let start = 0
	let i = 0
	while (i <= nalu.length - 3) {
		if (nalu[i] === 0 && nalu[i + 1] === 0) {
			let scLen = 0
			if (nalu[i + 2] === 1) scLen = 3
			else if (i <= nalu.length - 4 && nalu[i + 2] === 0 && nalu[i + 3] === 1) scLen = 4
			if (scLen > 0) {
				if (i > start) nalus.push(nalu.subarray(start, i))
				i += scLen
				start = i
				continue
			}
		}
		i++
	}
	if (nalus.length === 0) return [nalu]
	if (start < nalu.length) nalus.push(nalu.subarray(start))
	return nalus
}

/**
 * Fragments a single H.264 NALU into RFC 6184 FU-A payloads if it exceeds `maxPayloadSize`.
 * Returns an array of RTP payload Buffers (length 1 if no fragmentation is needed).
 */
function packetizeNalu(nalu, maxPayloadSize) {
	if (nalu.length <= maxPayloadSize) return [nalu]

	const fnri = nalu[0] & 0xe0 // F + NRI bits
	const nalType = nalu[0] & 0x1f
	const fuIndicator = fnri | NAL_TYPE_FU_A
	const maxFragData = Math.max(1, maxPayloadSize - FU_A_HEADER_SIZE)

	const payloads = []
	let offset = 1 // skip original 1-byte NAL header
	while (offset < nalu.length) {
		const isStart = offset === 1
		const end = Math.min(offset + maxFragData, nalu.length)
		const isEnd = end === nalu.length
		const fuHeader = (isStart ? 0x80 : 0) | (isEnd ? 0x40 : 0) | nalType
		const frag = Buffer.allocUnsafe(FU_A_HEADER_SIZE + (end - offset))
		frag[0] = fuIndicator
		frag[1] = fuHeader
		nalu.copy(frag, FU_A_HEADER_SIZE, offset, end)
		payloads.push(frag)
		offset = end
	}
	return payloads
}

/**
 * Stateful H.264 RTP repacketizer for one HomeKit live-view video stream.
 *
 * Guarantees:
 * - Drops leading P/B slices until the first IDR keyframe arrives so iOS decodes cleanly on frame 1.
 * - Prepends cached SPS and PPS (from SDP or in-band) immediately before every IDR keyframe.
 * - Rewrites payload type, SSRC, and monotonic sequence numbers to HomeKit's negotiated values.
 * - Enforces `maxPacketSize` (default 1316 bytes) by repacketizing oversized NALUs as RFC 6184 FU-A.
 */
class H264RtpRepacketizer {
	/**
	 * @param {object} opts
	 * @param {number} opts.ssrc HomeKit negotiated video SSRC
	 * @param {number} opts.payloadType HomeKit negotiated video payload type (e.g. 99)
	 * @param {number} [opts.maxPacketSize=1316] Max RTP packet size (header + payload)
	 * @param {Buffer|null} [opts.sps=null] Initial SPS from SDP sprop-parameter-sets
	 * @param {Buffer|null} [opts.pps=null] Initial PPS from SDP sprop-parameter-sets
	 * @param {number} [opts.startSeq=1] Initial outbound RTP sequence number
	 */
	constructor({ ssrc, payloadType, maxPacketSize = DEFAULT_MAX_PACKET_SIZE, sps = null, pps = null, startSeq = 1 }) {
		this.ssrc = ssrc >>> 0
		this.payloadType = payloadType & 0x7f
		this.maxPayloadSize = Math.max(64, maxPacketSize - RTP_HEADER_SIZE)
		this.sps = sps ? Buffer.from(sps) : null
		this.pps = pps ? Buffer.from(pps) : null
		this.seq = startSeq & 0xffff

		this.seenIdr = false
		this.lastParamTimestamp = null
		this.lastIdrTimestamp = null
		this.fuaChunks = null
		this.fuaHeader = 0
		this.fuaTimestamp = 0

		this.stats = {
			inputRtpPackets: 0,
			outputRtpPackets: 0,
			maxInputRtpSize: 0,
			maxOutputRtpSize: 0,
			inbandSps: 0,
			inbandPps: 0,
			idrFrames: 0,
			nonIdrFrames: 0,
			skippedPreIdrNalus: 0,
			fuaReassembled: 0,
			stapAUnpacked: 0,
			droppedOrphanFua: 0,
			idrIntervalsMs: [],
		}
	}

	/** Returns a snapshot of packet/frame/GOP telemetry counters for metrics logging. */
	getStats() {
		const intervals = this.stats.idrIntervalsMs
		const avgGopMs = intervals.length > 0
			? Math.round(intervals.reduce((a, b) => a + b, 0) / intervals.length)
			: null
		return {
			...this.stats,
			avgGopMs,
		}
	}

	/**
	 * Processes one incoming raw RTP packet (from RTSP interleaved channel) and returns 0 or more
	 * outbound RTP packet Buffers ready for SRTP encryption.
	 *
	 * @param {Buffer} rawRtp
	 * @param {number|null} [expectedPayloadType=null] If set, ignores packets with other payload types
	 * @returns {Array<{ packet: Buffer, timestamp: number, payloadLength: number, isKeyFrame: boolean }>}
	 */
	pushRtp(rawRtp, expectedPayloadType = null) {
		const rtp = parseRtpPacket(rawRtp)
		if (!rtp) return []
		if (expectedPayloadType !== null && rtp.payloadType !== expectedPayloadType) return []

		this.stats.inputRtpPackets++
		if (rawRtp.length > this.stats.maxInputRtpSize) {
			this.stats.maxInputRtpSize = rawRtp.length
		}

		const payload = rtp.payload
		const nalType = payload[0] & 0x1f

		if (nalType === NAL_TYPE_FU_A) {
			return this._handleFuA(rtp)
		}

		// Any non-FU-A packet resets an incomplete FU-A assembly
		this.fuaChunks = null

		if (nalType === NAL_TYPE_STAP_A) {
			this.stats.stapAUnpacked++
			const nalus = unpackStapA(payload)
			return this._emitNaluList(nalus, rtp.timestamp, rtp.marker)
		}

		if (nalType >= 1 && nalType <= 23) {
			const nalus = splitAnnexBIfPresent(payload)
			return this._emitNaluList(nalus, rtp.timestamp, rtp.marker)
		}

		return []
	}

	_handleFuA(rtp) {
		const payload = rtp.payload
		if (payload.length <= FU_A_HEADER_SIZE) return []

		const fuIndicator = payload[0]
		const fuHeader = payload[1]
		const isStart = Boolean(fuHeader & 0x80)
		const isEnd = Boolean(fuHeader & 0x40)
		const origType = fuHeader & 0x1f
		const origNalHeader = (fuIndicator & 0xe0) | origType
		const body = payload.subarray(FU_A_HEADER_SIZE)

		if (isStart) {
			this.fuaHeader = origNalHeader
			this.fuaTimestamp = rtp.timestamp
			this.fuaChunks = [Buffer.from([origNalHeader]), Buffer.from(body)]
		} else {
			if (!this.fuaChunks || rtp.timestamp !== this.fuaTimestamp) {
				// Orphan continuation fragment; discard until next Start fragment
				this.stats.droppedOrphanFua++
				this.fuaChunks = null
				return []
			}
			this.fuaChunks.push(Buffer.from(body))
		}

		if (!isEnd) return []

		this.stats.fuaReassembled++
		const fullNalu = Buffer.concat(this.fuaChunks)
		this.fuaChunks = null
		const nalus = splitAnnexBIfPresent(fullNalu)
		return this._emitNaluList(nalus, rtp.timestamp, rtp.marker)
	}

	_emitNaluList(nalus, timestamp, finalMarker) {
		const out = []
		for (let i = 0; i < nalus.length; i++) {
			const nalu = nalus[i]
			if (!nalu || nalu.length === 0) continue
			const isLastNalu = i === nalus.length - 1
			const type = nalu[0] & 0x1f

			if (type === NAL_TYPE_SPS) {
				this.sps = Buffer.from(nalu)
				this.stats.inbandSps++
				continue
			}
			if (type === NAL_TYPE_PPS) {
				this.pps = Buffer.from(nalu)
				this.stats.inbandPps++
				continue
			}
			if (type === NAL_TYPE_AUD) {
				continue
			}

			if (type === NAL_TYPE_IDR) {
				if (this.lastIdrTimestamp !== timestamp) {
					if (this.lastIdrTimestamp !== null) {
						const deltaTicks = (timestamp - this.lastIdrTimestamp) >>> 0
						const gopMs = Math.round(deltaTicks / 90)
						if (gopMs > 0 && gopMs <= 60000) {
							this.stats.idrIntervalsMs.push(gopMs)
							if (this.stats.idrIntervalsMs.length > 32) this.stats.idrIntervalsMs.shift()
						}
					}
					this.lastIdrTimestamp = timestamp
					this.stats.idrFrames++
				}
				this.seenIdr = true
				this._emitParamSets(out, timestamp)
				this._emitSingleNalu(out, nalu, timestamp, isLastNalu && finalMarker, true)
				continue
			}

			// Drop non-IDR frames until our first IDR keyframe has arrived
			if (!this.seenIdr) {
				this.stats.skippedPreIdrNalus++
				continue
			}

			if (type === NAL_TYPE_NON_IDR) {
				this.stats.nonIdrFrames++
			}
			this._emitSingleNalu(out, nalu, timestamp, isLastNalu && finalMarker, false)
		}
		return out
	}

	_emitParamSets(out, timestamp) {
		if (this.lastParamTimestamp === timestamp) return
		this.lastParamTimestamp = timestamp
		if (this.sps) {
			this._emitSingleNalu(out, this.sps, timestamp, false, true)
		}
		if (this.pps) {
			this._emitSingleNalu(out, this.pps, timestamp, false, true)
		}
	}

	_emitSingleNalu(out, nalu, timestamp, markerOnLast, isKeyFrame) {
		const payloads = packetizeNalu(nalu, this.maxPayloadSize)
		for (let i = 0; i < payloads.length; i++) {
			const p = payloads[i]
			const isLast = i === payloads.length - 1
			const packet = buildRtpPacket({
				payloadType: this.payloadType,
				marker: isLast && markerOnLast,
				sequenceNumber: this.seq,
				timestamp,
				ssrc: this.ssrc,
				payload: p,
			})
			this.seq = (this.seq + 1) & 0xffff
			this.stats.outputRtpPackets++
			if (packet.length > this.stats.maxOutputRtpSize) {
				this.stats.maxOutputRtpSize = packet.length
			}
			out.push({
				packet,
				timestamp,
				payloadLength: p.length,
				isKeyFrame,
			})
		}
	}
}

module.exports = {
	H264RtpRepacketizer,
	parseRtpPacket,
	buildRtpPacket,
	parseSpropParameterSets,
	unpackStapA,
	splitAnnexBIfPresent,
	packetizeNalu,
	NAL_TYPE_NON_IDR,
	NAL_TYPE_IDR,
	NAL_TYPE_SEI,
	NAL_TYPE_SPS,
	NAL_TYPE_PPS,
	NAL_TYPE_STAP_A,
	NAL_TYPE_FU_A,
}
