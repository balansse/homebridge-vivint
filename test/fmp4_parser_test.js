const assert = require('assert')
const { Mp4BoxParser, Fmp4SegmentAssembler } = require('../lib/fmp4_parser.js')

function box(type, payload = Buffer.alloc(0)) {
	const header = Buffer.alloc(8)
	header.writeUInt32BE(8 + payload.length, 0)
	header.write(type, 4, 4, 'ascii')
	return Buffer.concat([header, payload])
}

function extendedBox(type, payload = Buffer.alloc(0)) {
	const header = Buffer.alloc(16)
	header.writeUInt32BE(1, 0)
	header.write(type, 4, 4, 'ascii')
	header.writeBigUInt64BE(BigInt(16 + payload.length), 8)
	return Buffer.concat([header, payload])
}

describe('fmp4_parser', function () {
	describe('Mp4BoxParser', function () {
		it('parses multiple boxes in a single chunk', function () {
			const parser = new Mp4BoxParser()
			const ftyp = box('ftyp', Buffer.from('iso5'))
			const moov = box('moov', Buffer.from('meta'))
			const boxes = parser.push(Buffer.concat([ftyp, moov]))
			assert.strictEqual(boxes.length, 2)
			assert.strictEqual(boxes[0].type, 'ftyp')
			assert.deepStrictEqual(boxes[0].data, ftyp)
			assert.strictEqual(boxes[1].type, 'moov')
			assert.deepStrictEqual(boxes[1].data, moov)
		})

		it('reassembles boxes split across arbitrary 1-byte chunks', function () {
			const parser = new Mp4BoxParser()
			const ftyp = box('ftyp', Buffer.from('iso5mp41'))
			const moov = box('moov', Buffer.from('0123456789'))
			const stream = Buffer.concat([ftyp, moov])
			const parsed = []
			for (let i = 0; i < stream.length; i++) {
				parsed.push(...parser.push(stream.subarray(i, i + 1)))
			}
			assert.strictEqual(parsed.length, 2)
			assert.deepStrictEqual(parsed[0], { type: 'ftyp', data: ftyp })
			assert.deepStrictEqual(parsed[1], { type: 'moov', data: moov })
		})

		it('supports 64-bit extended box sizes (size === 1)', function () {
			const parser = new Mp4BoxParser()
			const mdat = extendedBox('mdat', Buffer.from('abcdef'))
			// Split across the 16-byte extended header boundary
			assert.deepStrictEqual(parser.push(mdat.subarray(0, 10)), [])
			const boxes = parser.push(mdat.subarray(10))
			assert.strictEqual(boxes.length, 1)
			assert.strictEqual(boxes[0].type, 'mdat')
			assert.deepStrictEqual(boxes[0].data, mdat)
		})

		it('rejects invalid box sizes (< 8 or extended < 16)', function () {
			const parser = new Mp4BoxParser()
			const zeroSize = Buffer.from([0, 0, 0, 0, 0x66, 0x74, 0x79, 0x70])
			assert.throws(() => parser.push(zeroSize), /Invalid fMP4 box size: 0/)

			const smallSize = Buffer.from([0, 0, 0, 4, 0x66, 0x74, 0x79, 0x70])
			assert.throws(() => parser.push(smallSize), /Invalid fMP4 box size: 4/)

			const badExt = Buffer.alloc(16)
			badExt.writeUInt32BE(1, 0)
			badExt.write('mdat', 4, 4, 'ascii')
			badExt.writeBigUInt64BE(12n, 8)
			assert.throws(() => parser.push(badExt), /Invalid fMP4 extended box size: 12/)
		})

		it('rejects boxes exceeding maxBoxSize before buffering them', function () {
			const parser = new Mp4BoxParser({ maxBoxSize: 1024 })
			const huge = Buffer.alloc(8)
			huge.writeUInt32BE(2048, 0)
			huge.write('mdat', 4, 4, 'ascii')
			assert.throws(() => parser.push(huge), /exceeds limit/)

			const hugeExt = Buffer.alloc(16)
			hugeExt.writeUInt32BE(1, 0)
			hugeExt.write('mdat', 4, 4, 'ascii')
			hugeExt.writeBigUInt64BE(5000n, 8)
			assert.throws(() => parser.push(hugeExt), /exceeds limit/)
		})
	})

	describe('Fmp4SegmentAssembler', function () {
		it('emits ftyp+moov as init, then each moof+mdat pair as a fragment, ignoring inter-fragment boxes', function () {
			const assembler = new Fmp4SegmentAssembler()
			const ftyp = box('ftyp', Buffer.from('iso5'))
			const free = box('free', Buffer.from('pad'))
			const moov = box('moov', Buffer.from('tracks'))
			const styp = box('styp', Buffer.from('msdh'))
			const moof1 = box('moof', Buffer.from('hdr1'))
			const mdat1 = box('mdat', Buffer.from('samples1'))
			const moof2 = box('moof', Buffer.from('hdr2'))
			const mdat2 = box('mdat', Buffer.from('samples2'))
			const mfra = box('mfra', Buffer.from('trailer'))

			const stream = Buffer.concat([ftyp, free, moov, styp, moof1, mdat1, moof2, mdat2, mfra])
			const segments = []
			for (let i = 0; i < stream.length; i += 7) {
				segments.push(...assembler.push(stream.subarray(i, i + 7)))
			}

			assert.strictEqual(segments.length, 3)
			assert.strictEqual(segments[0].type, 'init')
			assert.deepStrictEqual(segments[0].data, Buffer.concat([ftyp, free, moov]))
			assert.strictEqual(segments[1].type, 'fragment')
			assert.deepStrictEqual(segments[1].data, Buffer.concat([moof1, mdat1]))
			assert.strictEqual(segments[2].type, 'fragment')
			assert.deepStrictEqual(segments[2].data, Buffer.concat([moof2, mdat2]))
		})

		it('throws if moof arrives before moov', function () {
			const assembler = new Fmp4SegmentAssembler()
			assert.throws(() => assembler.push(box('moof', Buffer.from('x'))), /moof box before moov/)
		})
	})
})
