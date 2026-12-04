// Loaded into the Homebridge child process via NODE_OPTIONS=--require.
// Redirects TLS connections for Vivint / PubNub hosts to the local mock HTTPS server,
// and redirects grpc.vivintsky.com:50051 to the local mock gRPC TLS server
// (certificate is trusted via NODE_EXTRA_CA_CERTS). Any other outbound TLS host is
// logged so unexpected network access shows up in test output.

const dns = require('dns')
const net = require('net')
const tls = require('tls')

const MOCK_PORT = Number(process.env.VIVINT_MOCK_PORT)
const GRPC_MOCK_PORT = Number(process.env.VIVINT_GRPC_MOCK_PORT)
const REDIRECT = /(^|\.)vivintsky\.com$|^id\.vivint\.com$|(^|\.)pndsn\.com$|(^|\.)pubnub\.com$/
const GRPC_HOST = 'grpc.vivintsky.com'
const GRPC_PORT = 50051

// Avoid real DNS queries for grpc.vivintsky.com from @grpc/grpc-js's DNS resolver
const originalLookup = dns.promises.lookup
dns.promises.lookup = async function patchedLookup(hostname, options) {
  if (hostname === GRPC_HOST && GRPC_MOCK_PORT) {
    if (options && options.all) return [{ address: '127.0.0.1', family: 4 }]
    return { address: '127.0.0.1', family: 4 }
  }
  return originalLookup.apply(this, arguments)
}

const originalResolveTxt = dns.promises.resolveTxt
dns.promises.resolveTxt = async function patchedResolveTxt(hostname) {
  if (hostname === GRPC_HOST && GRPC_MOCK_PORT) {
    const err = new Error(`queryTxt ENOTFOUND ${hostname}`)
    err.code = 'ENOTFOUND'
    throw err
  }
  return originalResolveTxt.apply(this, arguments)
}

// Redirect @grpc/grpc-js's TCP connection for grpc.vivintsky.com:50051 to the local mock gRPC server
const originalNetConnect = net.connect
net.connect = function patchedNetConnect(...args) {
  if (GRPC_MOCK_PORT && typeof args[0] === 'object' && args[0] !== null &&
      args[0].port === GRPC_PORT && (args[0].host === '127.0.0.1' || args[0].host === GRPC_HOST)) {
    args[0] = { ...args[0], host: '127.0.0.1', port: GRPC_MOCK_PORT }
  }
  return originalNetConnect.apply(this, args)
}

const originalConnect = tls.connect

tls.connect = function patchedConnect(...args) {
  let options
  if (typeof args[0] === 'object' && args[0] !== null) {
    options = { ...args[0] }
    args[0] = options
  } else if (typeof args[0] === 'number' || typeof args[0] === 'string') {
    // (port[, host][, options][, callback])
    const port = args.shift()
    const host = typeof args[0] === 'string' ? args.shift() : undefined
    const opts = typeof args[0] === 'object' && args[0] !== null ? args.shift() : {}
    options = { ...opts, port, host: host || opts.host }
    args.unshift(options)
  } else {
    return originalConnect.apply(this, args)
  }

  const target = options.servername || options.host || options.hostname
  if (options.socket && target === GRPC_HOST && GRPC_MOCK_PORT) {
    // @grpc/grpc-js upgrades the already-redirected TCP socket to TLS with SNI grpc.vivintsky.com
    return originalConnect.apply(this, args)
  }
  if (target && REDIRECT.test(target)) {
    options.servername = target
    options.host = '127.0.0.1'
    options.hostname = '127.0.0.1'
    options.port = MOCK_PORT
  } else if (target && target !== '127.0.0.1' && target !== 'localhost') {
    process.stderr.write(`[integration-preload] unexpected outbound TLS connection to ${target}\n`)
  }
  return originalConnect.apply(this, args)
}
