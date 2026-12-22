const assert = require('assert')
const cp = require('child_process')
const fs = require('fs')
const os = require('os')
const path = require('path')
const tls = require('tls')

const { verifiedTlsHost, ffmpegTlsArgs } = require('../lib/rtsp_tls.js')
const { RtspClient } = require('../lib/rtsp_client.js')

describe('rtsp_tls', function () {
  it('verifies rtsps:// hostnames, but not IP addresses or plain rtsp://', function () {
    assert.strictEqual(verifiedTlsHost('rtsps://u:p@v.vivintsky.com:443/x'), 'v.vivintsky.com')
    for (const url of ['rtsps://u:p@192.168.1.2:322/x', 'rtsps://[fe80::1]/x', 'rtsp://v.vivintsky.com/x', undefined]) {
      assert.strictEqual(verifiedTlsHost(url), null)
      assert.deepStrictEqual(ffmpegTlsArgs(url), [])
    }
  })

  it('gives ffmpeg a readable root certificate file and the expected host', function () {
    const args = ffmpegTlsArgs('rtsps://u:p@v.vivintsky.com:443/x')
    assert.deepStrictEqual([args[0], args[1], args[2], args[4], args[5]], ['-tls_verify', '1', '-ca_file', '-verifyhost', 'v.vivintsky.com'])
    assert.ok(fs.readFileSync(args[3], 'utf8').includes('BEGIN CERTIFICATE'))
    assert.strictEqual(ffmpegTlsArgs('rtsps://v.vivintsky.com/x')[3], args[3], 'file is written once')
  })

  describe('against a server with an untrusted certificate', function () {
    let server, port, cert, tmp, requests

    before(function (done) {
      tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hbv-rtsptls-'))
      const file = (name) => path.join(tmp, name)
      cp.execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-keyout', file('k'), '-out', file('c'),
        '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: 'ignore' })
      cert = file('c')
      server = tls.createServer({ key: fs.readFileSync(file('k')), cert: fs.readFileSync(cert) }, (sock) => {
        sock.on('error', () => {})
        sock.on('data', (data) => {
          requests.push(String(data))
          const cseq = /CSeq: (\d+)/i.exec(String(data))
          sock.write(`RTSP/1.0 404 Not Found\r\nCSeq: ${cseq ? cseq[1] : 1}\r\n\r\n`)
        })
      })
      server.on('tlsClientError', () => {})
      server.listen(0, '127.0.0.1', () => { port = server.address().port; done() })
    })

    beforeEach(() => { requests = [] })

    after(function (done) {
      server.close(() => { fs.rmSync(tmp, { recursive: true, force: true }); done() })
    })

    const start = (host, options) => {
      const client = new RtspClient(`rtsps://u:p@${host}:${port}/x`, options)
      return client.start().finally(() => client.destroy())
    }

    it('the live view client sends nothing to an untrusted hostname, and connects when it is trusted or an IP', async function () {
      await assert.rejects(start('localhost'), /self.signed/i)
      assert.deepStrictEqual(requests, [])
      await assert.rejects(start('localhost', { tlsCa: fs.readFileSync(cert) }), /DESCRIBE failed with status 404/)
      await assert.rejects(start('127.0.0.1'), /DESCRIBE failed with status 404/)
    })

    it('ffmpeg accepts the options, refuses the untrusted server, and connects to a trusted one', async function () {
      const ffmpeg = process.env.FFMPEG_PATH || require('ffmpeg-for-homebridge')
      if (!ffmpeg || !fs.existsSync(ffmpeg)) return this.skip()
      this.timeout(20000)
      const run = (host, tlsArgs) => new Promise((resolve) => {
        const url = `rtsps://u:p@${host}:${port}/x`
        cp.execFile(ffmpeg, ['-hide_banner', '-rtsp_transport', 'tcp', ...(tlsArgs || ffmpegTlsArgs(url)), '-i', url, '-f', 'null', '-'],
          { timeout: 8000 }, (err, out, stderr) => resolve(stderr))
      })
      const refused = await run('localhost')
      assert.ok(!/Unrecognized option|Option .* not found/.test(refused), refused)
      assert.deepStrictEqual(requests, [], refused)
      assert.match(await run('localhost', ['-tls_verify', '1', '-ca_file', cert, '-verifyhost', 'localhost']), /404/)
      assert.ok(requests.length > 0)
      requests = []
      await run('localhost', ['-tls_verify', '1', '-ca_file', cert, '-verifyhost', 'other.example'])
      assert.deepStrictEqual(requests, [], 'wrong hostname refused')
    })
  })
})
