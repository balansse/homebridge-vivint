// Pure streaming ISO BMFF (fragmented MP4) box parser and HKSV segment assembler.
// Splits an fMP4 byte stream (e.g. FFmpeg stdout with `-movflags default_base_moof+empty_moov+frag_keyframe`)
// into discrete HomeKit Secure Video segments:
//   - one `init` segment (`ftyp` + `moov`)
//   - repeating `fragment` segments (`moof` + `mdat`)

const BOX_HEADER_SIZE = 8
const EXTENDED_HEADER_SIZE = 16
const DEFAULT_MAX_BOX_SIZE = 16 * 1024 * 1024 // 16 MiB safety bound per box

class Mp4BoxParser {
	constructor({ maxBoxSize = DEFAULT_MAX_BOX_SIZE } = {}) {
		this.maxBoxSize = maxBoxSize
		this.pending = Buffer.alloc(0)
	}

	/**
	 * Feed a Buffer chunk and return all complete ISO BMFF boxes parsed so far.
	 * @param {Buffer} chunk
	 * @returns {Array<{ type: string, data: Buffer }>}
	 */
	push(chunk) {
		if (!chunk || chunk.length === 0) return []
		const buf = this.pending.length > 0 ? Buffer.concat([this.pending, chunk]) : chunk
		const boxes = []
		let offset = 0

		while (offset + BOX_HEADER_SIZE <= buf.length) {
			let size = buf.readUInt32BE(offset)

			if (size === 1) {
				// 64-bit extended box size immediately follows the 8-byte header
				if (offset + EXTENDED_HEADER_SIZE > buf.length) break
				const bigSize = buf.readBigUInt64BE(offset + BOX_HEADER_SIZE)
				if (bigSize < BigInt(EXTENDED_HEADER_SIZE)) {
					this.pending = Buffer.alloc(0)
					throw new Error(`Invalid fMP4 extended box size: ${bigSize}`)
				}
				if (bigSize > BigInt(this.maxBoxSize)) {
					this.pending = Buffer.alloc(0)
					throw new Error(`fMP4 box size ${bigSize} exceeds limit (${this.maxBoxSize})`)
				}
				size = Number(bigSize)
			} else if (size < BOX_HEADER_SIZE) {
				this.pending = Buffer.alloc(0)
				throw new Error(`Invalid fMP4 box size: ${size}`)
			} else if (size > this.maxBoxSize) {
				this.pending = Buffer.alloc(0)
				throw new Error(`fMP4 box size ${size} exceeds limit (${this.maxBoxSize})`)
			}

			if (offset + size > buf.length) break

			const type = buf.toString('ascii', offset + 4, offset + 8)
			const slice = buf.subarray(offset, offset + size)
			// Copy when extracting a sub-slice so retaining a box cannot pin a larger parent buffer
			const data = (offset === 0 && size === buf.length) ? slice : Buffer.from(slice)
			boxes.push({ type, data })
			offset += size
		}

		this.pending = offset < buf.length ? Buffer.from(buf.subarray(offset)) : Buffer.alloc(0)
		return boxes
	}
}

class Fmp4SegmentAssembler {
	constructor(options) {
		this.parser = new Mp4BoxParser(options)
		this.initSent = false
		this.inFragment = false
		this.pendingBoxes = []
	}

	/**
	 * Feed a Buffer chunk and return completed HKSV segments:
	 *   - `{ type: 'init', data: Buffer }` (`ftyp` + `moov`)
	 *   - `{ type: 'fragment', data: Buffer }` (`moof` + `mdat`)
	 * @param {Buffer} chunk
	 * @returns {Array<{ type: 'init'|'fragment', data: Buffer }>}
	 */
	push(chunk) {
		const segments = []
		for (const box of this.parser.push(chunk)) {
			if (!this.initSent) {
				if (box.type === 'moof') {
					throw new Error('Received fMP4 moof box before moov initialization box')
				}
				this.pendingBoxes.push(box.data)
				if (box.type === 'moov') {
					segments.push({ type: 'init', data: Buffer.concat(this.pendingBoxes) })
					this.pendingBoxes = []
					this.initSent = true
				}
				continue
			}

			if (box.type === 'moof') {
				this.pendingBoxes = [box.data]
				this.inFragment = true
			} else if (this.inFragment) {
				this.pendingBoxes.push(box.data)
				if (box.type === 'mdat') {
					segments.push({ type: 'fragment', data: Buffer.concat(this.pendingBoxes) })
					this.pendingBoxes = []
					this.inFragment = false
				}
			}
		}
		return segments
	}
}

module.exports = {
	BOX_HEADER_SIZE,
	EXTENDED_HEADER_SIZE,
	DEFAULT_MAX_BOX_SIZE,
	Mp4BoxParser,
	Fmp4SegmentAssembler,
}
