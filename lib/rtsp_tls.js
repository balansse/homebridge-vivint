// TLS certificate checks for rtsps:// camera streams, shared by the pure-JS RTSP client and FFmpeg.
//
// Streams from Vivint's cloud use a hostname with a publicly trusted certificate, so it is verified before the
// camera login is sent. Local devices are addressed by IP and can only offer self-signed certificates.

const fs = require('fs')
const net = require('net')
const os = require('os')
const path = require('path')
const tls = require('tls')

let caFile = null

/** Host of an rtsps:// URL whose certificate must be verified, or null when there is nothing to verify. */
function verifiedTlsHost(rtspUrl) {
	if (!/^rtsps:\/\//i.test(String(rtspUrl))) return null
	let host
	try {
		host = new URL(rtspUrl).hostname.replace(/^\[|\]$/g, '')
	} catch (_) {
		return null
	}
	return host && !net.isIP(host) ? host : null
}

/** Writes Node's bundled root certificates to a private temporary file: FFmpeg has no reliable default CA store. */
function rootCertificatesFile() {
	if (caFile && fs.existsSync(caFile)) return caFile
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'homebridge-vivint-ca-'))
	caFile = path.join(dir, 'roots.pem')
	fs.writeFileSync(caFile, tls.rootCertificates.join('\n') + '\n', { mode: 0o600 })
	process.once('exit', () => fs.rmSync(dir, { recursive: true, force: true }))
	return caFile
}

/** FFmpeg input options (placed before `-i`) that verify the server of an rtsps:// URL; empty when not needed. */
function ffmpegTlsArgs(rtspUrl) {
	const host = verifiedTlsHost(rtspUrl)
	if (!host) return []
	return ['-tls_verify', '1', '-ca_file', rootCertificatesFile(), '-verifyhost', host]
}

module.exports = { verifiedTlsHost, ffmpegTlsArgs }
