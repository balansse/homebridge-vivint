// Pure Node.js RFC 3711 SRTP / SRTCP implementation for AES_CM_128_HMAC_SHA1_80
// (HomeKit's standard SRTPCryptoSuites.AES_CM_128_HMAC_SHA1_80) plus RFC 3550 RTCP SR/BYE builders.
// Uses only Node's built-in OpenSSL-accelerated `crypto` module (zero native or third-party deps).

const crypto = require('crypto')

const SRTP_MASTER_KEY_LEN = 16
const SRTP_MASTER_SALT_LEN = 14
const SRTP_AUTH_TAG_LEN = 10
const SRTCP_AUTH_TAG_LEN = 10

// RFC 3711 Section 4.3.1 / 4.3.2 key derivation labels
const LABEL_SRTP_ENC = 0x00
const LABEL_SRTP_AUTH = 0x01
const LABEL_SRTP_SALT = 0x02
const LABEL_SRTCP_ENC = 0x03
const LABEL_SRTCP_AUTH = 0x04
const LABEL_SRTCP_SALT = 0x05

// NTP epoch offset between 1900-01-01 and Unix epoch 1970-01-01 (seconds)
const NTP_EPOCH_OFFSET = 2208988800

/**
 * Derives an SRTP/SRTCP session key or salt per RFC 3711 Section 4.3.1 (key_derivation_rate = 0).
 *
 * @param {Buffer} masterKey 16-byte AES-128 master key
 * @param {Buffer} masterSalt 14-byte master salt
 * @param {number} label 8-bit RFC 3711 label (0x00..0x05)
 * @param {number} length output byte length (16 for AES-128 key, 20 for HMAC-SHA1 key, 14 for salt)
 * @returns {Buffer}
 */
function deriveKey(masterKey, masterSalt, label, length) {
	if (!Buffer.isBuffer(masterKey) || masterKey.length !== SRTP_MASTER_KEY_LEN) {
		throw new Error(`SRTP masterKey must be ${SRTP_MASTER_KEY_LEN} bytes`)
	}
	if (!Buffer.isBuffer(masterSalt) || masterSalt.length !== SRTP_MASTER_SALT_LEN) {
		throw new Error(`SRTP masterSalt must be ${SRTP_MASTER_SALT_LEN} bytes`)
	}
	// key_id = <label (8b)> || <r (48b = 0)>, right-aligned in 14 bytes => XOR label into byte 7
	const iv = Buffer.alloc(16, 0)
	masterSalt.copy(iv, 0, 0, SRTP_MASTER_SALT_LEN)
	iv[7] ^= label & 0xff
	const cipher = crypto.createCipheriv('aes-128-ctr', masterKey, iv)
	return Buffer.concat([cipher.update(Buffer.alloc(length, 0)), cipher.final()])
}

/**
 * Computes the 16-byte AES-CM IV for SRTP (RFC 3711 Section 4.1.1):
 * IV = (sessionSalt * 2^16) XOR (SSRC * 2^64) XOR (packetIndex * 2^16), where packetIndex = (roc << 16) | seq.
 */
function buildSrtpIv(sessionSalt, ssrc, roc, seq) {
	const iv = Buffer.alloc(16, 0)
	sessionSalt.copy(iv, 0, 0, SRTP_MASTER_SALT_LEN)
	iv[4] ^= (ssrc >>> 24) & 0xff
	iv[5] ^= (ssrc >>> 16) & 0xff
	iv[6] ^= (ssrc >>> 8) & 0xff
	iv[7] ^= ssrc & 0xff
	iv[8] ^= (roc >>> 24) & 0xff
	iv[9] ^= (roc >>> 16) & 0xff
	iv[10] ^= (roc >>> 8) & 0xff
	iv[11] ^= roc & 0xff
	iv[12] ^= (seq >>> 8) & 0xff
	iv[13] ^= seq & 0xff
	return iv
}

/**
 * Computes the 16-byte AES-CM IV for SRTCP (RFC 3711 Section 4.1.1 & 3.4):
 * IV = (srtcpSalt * 2^16) XOR (SSRC * 2^64) XOR (srtcpIndex * 2^16).
 */
function buildSrtcpIv(srtcpSalt, ssrc, srtcpIndex) {
	const iv = Buffer.alloc(16, 0)
	srtcpSalt.copy(iv, 0, 0, SRTP_MASTER_SALT_LEN)
	iv[4] ^= (ssrc >>> 24) & 0xff
	iv[5] ^= (ssrc >>> 16) & 0xff
	iv[6] ^= (ssrc >>> 8) & 0xff
	iv[7] ^= ssrc & 0xff
	iv[10] ^= (srtcpIndex >>> 24) & 0x7f
	iv[11] ^= (srtcpIndex >>> 16) & 0xff
	iv[12] ^= (srtcpIndex >>> 8) & 0xff
	iv[13] ^= srtcpIndex & 0xff
	return iv
}

/**
 * Returns the byte length of an RTP packet header (including CSRCs and optional extension header).
 * Throws if the packet is malformed or truncated.
 */
function rtpHeaderLength(packet) {
	if (!Buffer.isBuffer(packet) || packet.length < 12) {
		throw new Error('RTP packet shorter than 12 bytes')
	}
	const first = packet[0]
	const cc = first & 0x0f
	let offset = 12 + cc * 4
	if (offset > packet.length) {
		throw new Error('RTP packet truncated in CSRC list')
	}
	if (first & 0x10) {
		if (offset + 4 > packet.length) {
			throw new Error('RTP packet truncated in extension header')
		}
		const extWords = packet.readUInt16BE(offset + 2)
		offset += 4 + extWords * 4
		if (offset > packet.length) {
			throw new Error('RTP packet truncated in extension body')
		}
	}
	return offset
}

/**
 * Builds a 28-byte RFC 3550 RTCP Sender Report (SR) packet with RC=0.
 *
 * @param {object} p
 * @param {number} p.ssrc 32-bit unsigned SSRC
 * @param {number} p.rtpTimestamp 32-bit unsigned RTP timestamp
 * @param {number} p.packetCount 32-bit unsigned sent RTP packet count
 * @param {number} p.octetCount 32-bit unsigned sent RTP payload byte count
 * @param {number} [p.nowMs=Date.now()] wall-clock time in ms since Unix epoch
 * @returns {Buffer}
 */
function buildRtcpSenderReport({ ssrc, rtpTimestamp, packetCount, octetCount, nowMs = Date.now() }) {
	const buf = Buffer.alloc(28)
	buf[0] = 0x80 // V=2, P=0, RC=0
	buf[1] = 200 // PT = SR
	buf.writeUInt16BE(6, 2) // length in 32-bit words minus one: (28/4) - 1 = 6
	buf.writeUInt32BE(ssrc >>> 0, 4)

	const secs = Math.floor(nowMs / 1000)
	const ms = nowMs - secs * 1000
	const ntpSec = (secs + NTP_EPOCH_OFFSET) >>> 0
	const ntpFrac = Math.floor((ms / 1000) * 0x100000000) >>> 0
	buf.writeUInt32BE(ntpSec, 8)
	buf.writeUInt32BE(ntpFrac, 12)
	buf.writeUInt32BE(rtpTimestamp >>> 0, 16)
	buf.writeUInt32BE(packetCount >>> 0, 20)
	buf.writeUInt32BE(octetCount >>> 0, 24)
	return buf
}

/**
 * Builds an 8-byte RFC 3550 RTCP BYE packet for a single SSRC.
 *
 * @param {number} ssrc 32-bit unsigned SSRC
 * @returns {Buffer}
 */
function buildRtcpBye(ssrc) {
	const buf = Buffer.alloc(8)
	buf[0] = 0x81 // V=2, P=0, SC=1
	buf[1] = 203 // PT = BYE
	buf.writeUInt16BE(1, 2) // (8/4) - 1 = 1
	buf.writeUInt32BE(ssrc >>> 0, 4)
	return buf
}

/**
 * Stateful RFC 3711 AES_CM_128_HMAC_SHA1_80 SRTP + SRTCP context for one HomeKit media direction.
 * HomeKit uses symmetric master key + salt (30 bytes = 16B key + 14B salt) for both sending SRTP/SRTCP
 * and receiving SRTCP Receiver Reports on the same session.
 */
class SrtpSession {
	/**
	 * @param {Buffer|{ masterKey: Buffer, masterSalt: Buffer }} keyMaterial
	 */
	constructor(keyMaterial) {
		let masterKey
		let masterSalt
		if (Buffer.isBuffer(keyMaterial)) {
			if (keyMaterial.length !== SRTP_MASTER_KEY_LEN + SRTP_MASTER_SALT_LEN) {
				throw new Error(`SRTP key+salt buffer must be ${SRTP_MASTER_KEY_LEN + SRTP_MASTER_SALT_LEN} bytes`)
			}
			masterKey = keyMaterial.subarray(0, SRTP_MASTER_KEY_LEN)
			masterSalt = keyMaterial.subarray(SRTP_MASTER_KEY_LEN)
		} else if (keyMaterial && Buffer.isBuffer(keyMaterial.masterKey) && Buffer.isBuffer(keyMaterial.masterSalt)) {
			masterKey = keyMaterial.masterKey
			masterSalt = keyMaterial.masterSalt
		} else {
			throw new Error('Invalid SRTP key material')
		}

		this.srtpEncKey = deriveKey(masterKey, masterSalt, LABEL_SRTP_ENC, 16)
		this.srtpAuthKey = deriveKey(masterKey, masterSalt, LABEL_SRTP_AUTH, 20)
		this.srtpSalt = deriveKey(masterKey, masterSalt, LABEL_SRTP_SALT, 14)

		this.srtcpEncKey = deriveKey(masterKey, masterSalt, LABEL_SRTCP_ENC, 16)
		this.srtcpAuthKey = deriveKey(masterKey, masterSalt, LABEL_SRTCP_AUTH, 20)
		this.srtcpSalt = deriveKey(masterKey, masterSalt, LABEL_SRTCP_SALT, 14)

		this.roc = 0
		this.lastSeq = null
		this.srtcpIndex = 0
	}

	/**
	 * Updates and returns the current Rollover Counter (ROC) for an outbound sequence number.
	 * Detects 16-bit sequence wraparound cleanly when sending monotonic packets.
	 */
	_rocForOutboundSeq(seq) {
		if (this.lastSeq !== null) {
			if (this.lastSeq > 0xc000 && seq < 0x4000) {
				this.roc = (this.roc + 1) >>> 0
			}
		}
		this.lastSeq = seq
		return this.roc
	}

	/**
	 * Encrypts and authenticates an outbound RTP packet into SRTP (`AES_CM_128_HMAC_SHA1_80`).
	 *
	 * @param {Buffer} rtpPacket complete RTP packet (header + payload)
	 * @returns {Buffer}
	 */
	encryptRtp(rtpPacket) {
		const headerLen = rtpHeaderLength(rtpPacket)
		const seq = rtpPacket.readUInt16BE(2)
		const ssrc = rtpPacket.readUInt32BE(8)
		const roc = this._rocForOutboundSeq(seq)

		const header = rtpPacket.subarray(0, headerLen)
		const payload = rtpPacket.subarray(headerLen)
		const iv = buildSrtpIv(this.srtpSalt, ssrc, roc, seq)

		const cipher = crypto.createCipheriv('aes-128-ctr', this.srtpEncKey, iv)
		const encryptedPayload = payload.length > 0
			? Buffer.concat([cipher.update(payload), cipher.final()])
			: Buffer.alloc(0)

		const rocBuf = Buffer.alloc(4)
		rocBuf.writeUInt32BE(roc, 0)

		const hmac = crypto.createHmac('sha1', this.srtpAuthKey)
		hmac.update(header)
		hmac.update(encryptedPayload)
		hmac.update(rocBuf)
		const tag = hmac.digest().subarray(0, SRTP_AUTH_TAG_LEN)

		return Buffer.concat([header, encryptedPayload, tag])
	}

	/**
	 * Decrypts and verifies an SRTP packet (`AES_CM_128_HMAC_SHA1_80`). Primarily used for testing/verification.
	 *
	 * @param {Buffer} srtpPacket
	 * @param {number} [roc=0]
	 * @returns {Buffer}
	 */
	decryptRtp(srtpPacket, roc = 0) {
		if (!Buffer.isBuffer(srtpPacket) || srtpPacket.length < 12 + SRTP_AUTH_TAG_LEN) {
			throw new Error('SRTP packet too short')
		}
		const authPortion = srtpPacket.subarray(0, srtpPacket.length - SRTP_AUTH_TAG_LEN)
		const receivedTag = srtpPacket.subarray(srtpPacket.length - SRTP_AUTH_TAG_LEN)

		const rocBuf = Buffer.alloc(4)
		rocBuf.writeUInt32BE(roc >>> 0, 0)
		const expectedTag = crypto.createHmac('sha1', this.srtpAuthKey)
			.update(authPortion)
			.update(rocBuf)
			.digest()
			.subarray(0, SRTP_AUTH_TAG_LEN)
		if (!crypto.timingSafeEqual(receivedTag, expectedTag)) {
			throw new Error('SRTP authentication tag mismatch')
		}

		const headerLen = rtpHeaderLength(authPortion)
		const seq = authPortion.readUInt16BE(2)
		const ssrc = authPortion.readUInt32BE(8)
		const header = authPortion.subarray(0, headerLen)
		const ciphertext = authPortion.subarray(headerLen)
		const iv = buildSrtpIv(this.srtpSalt, ssrc, roc >>> 0, seq)
		const decipher = crypto.createDecipheriv('aes-128-ctr', this.srtpEncKey, iv)
		const plaintext = ciphertext.length > 0
			? Buffer.concat([decipher.update(ciphertext), decipher.final()])
			: Buffer.alloc(0)
		return Buffer.concat([header, plaintext])
	}

	/**
	 * Encrypts and authenticates an outbound RTCP packet into SRTCP (`AES_CM_128_HMAC_SHA1_80`).
	 *
	 * @param {Buffer} rtcpPacket complete RTCP packet (>= 8 bytes)
	 * @returns {Buffer}
	 */
	encryptSrtcp(rtcpPacket) {
		if (!Buffer.isBuffer(rtcpPacket) || rtcpPacket.length < 8) {
			throw new Error('RTCP packet shorter than 8 bytes')
		}
		const index = this.srtcpIndex & 0x7fffffff
		this.srtcpIndex = (index + 1) & 0x7fffffff

		const ssrc = rtcpPacket.readUInt32BE(4)
		const header = rtcpPacket.subarray(0, 8)
		const body = rtcpPacket.subarray(8)
		const iv = buildSrtcpIv(this.srtcpSalt, ssrc, index)

		const cipher = crypto.createCipheriv('aes-128-ctr', this.srtcpEncKey, iv)
		const encryptedBody = body.length > 0
			? Buffer.concat([cipher.update(body), cipher.final()])
			: Buffer.alloc(0)

		const eAndIndex = Buffer.alloc(4)
		eAndIndex.writeUInt32BE((0x80000000 | index) >>> 0, 0)

		const hmac = crypto.createHmac('sha1', this.srtcpAuthKey)
		hmac.update(header)
		hmac.update(encryptedBody)
		hmac.update(eAndIndex)
		const tag = hmac.digest().subarray(0, SRTCP_AUTH_TAG_LEN)

		return Buffer.concat([header, encryptedBody, eAndIndex, tag])
	}

	/**
	 * Verifies and decrypts an inbound SRTCP packet (e.g. HomeKit Receiver Reports).
	 *
	 * @param {Buffer} srtcpPacket
	 * @returns {Buffer} plaintext RTCP packet
	 */
	decryptSrtcp(srtcpPacket) {
		if (!Buffer.isBuffer(srtcpPacket) || srtcpPacket.length < 8 + 4 + SRTCP_AUTH_TAG_LEN) {
			throw new Error('SRTCP packet too short')
		}
		const authPortion = srtcpPacket.subarray(0, srtcpPacket.length - SRTCP_AUTH_TAG_LEN)
		const receivedTag = srtcpPacket.subarray(srtcpPacket.length - SRTCP_AUTH_TAG_LEN)

		const expectedTag = crypto.createHmac('sha1', this.srtcpAuthKey)
			.update(authPortion)
			.digest()
			.subarray(0, SRTCP_AUTH_TAG_LEN)
		if (!crypto.timingSafeEqual(receivedTag, expectedTag)) {
			throw new Error('SRTCP authentication tag mismatch')
		}

		const header = authPortion.subarray(0, 8)
		const body = authPortion.subarray(8, authPortion.length - 4)
		const eAndIndex = authPortion.readUInt32BE(authPortion.length - 4)
		const isEncrypted = Boolean(eAndIndex & 0x80000000)
		if (!isEncrypted || body.length === 0) {
			return Buffer.concat([header, body])
		}

		const index = eAndIndex & 0x7fffffff
		const ssrc = header.readUInt32BE(4)
		const iv = buildSrtcpIv(this.srtcpSalt, ssrc, index)
		const decipher = crypto.createDecipheriv('aes-128-ctr', this.srtcpEncKey, iv)
		const decryptedBody = Buffer.concat([decipher.update(body), decipher.final()])
		return Buffer.concat([header, decryptedBody])
	}
}

module.exports = {
	SrtpSession,
	deriveKey,
	buildSrtpIv,
	buildSrtcpIv,
	rtpHeaderLength,
	buildRtcpSenderReport,
	buildRtcpBye,
	SRTP_MASTER_KEY_LEN,
	SRTP_MASTER_SALT_LEN,
	SRTP_AUTH_TAG_LEN,
	SRTCP_AUTH_TAG_LEN,
}
