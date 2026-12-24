// Vivint gRPC clients for garage doors (garageprotobuf.v1.Garage), security arm/disarm
// (securityprotobuf.v1.Security), camera controls (beam.Beam), and linked Nest thermostats (climate.ClimatePublic) on
// grpc.vivintsky.com:50051.
//
// Protocol, metadata (`authorization: Bearer <access_token>` + `x-viv-system-id` for Garage/Security/Climate,
// `token: <access_token>` for Beam), and error classification ported from natekspencer/vivintpy (MIT).
//
// Never includes access tokens in error messages or logs.

const path = require('path')
const grpc = require('@grpc/grpc-js')
const protoLoader = require('@grpc/proto-loader')
const { VivintApiError } = require('./http.js')

const DEFAULT_GRPC_ENDPOINT = 'grpc.vivintsky.com:50051'
// Below HAP's 9s write timeout so failures reach HomeKit as errors, not "No Response"
const DEFAULT_GRPC_TIMEOUT_MS = 7000
const GARAGE_PROTO_PATH = path.join(__dirname, 'proto', 'garage.proto')
const SECURITY_PROTO_PATH = path.join(__dirname, 'proto', 'security.proto')
const BEAM_PROTO_PATH = path.join(__dirname, 'proto', 'beam.proto')
const CLIMATE_PROTO_PATH = path.join(__dirname, 'proto', 'climate.proto')

// The thermostat stream can be silent for hours, so keepalive pings detect a dead connection
const CLIMATE_STREAM_OPTIONS = {
  'grpc.keepalive_time_ms': 60000,
  'grpc.keepalive_timeout_ms': 20000,
  'grpc.keepalive_permit_without_calls': 1,
}

const PROTO_LOAD_OPTIONS = {
  keepCase: true,
  longs: String,
  enums: String,
  defaults: true,
  oneofs: true,
}

const SECURITY_ARM_STATE = {
  ARMED_STAY: 'ARM_STATE_ARMED_STAY',
  ARMED_AWAY: 'ARM_STATE_ARMED_AWAY',
}

const GRPC_STATUS = grpc.status
const STATUS_NAMES = Object.fromEntries(
  Object.entries(grpc.status).map(([name, code]) => [code, name])
)

let cachedGarageProto = null
let cachedSecurityProto = null
let cachedBeamProto = null
let cachedClimateProto = null

function loadGarageProto() {
  if (!cachedGarageProto) {
    const packageDefinition = protoLoader.loadSync(GARAGE_PROTO_PATH, PROTO_LOAD_OPTIONS)
    cachedGarageProto = grpc.loadPackageDefinition(packageDefinition).garageprotobuf.v1
  }
  return cachedGarageProto
}

function loadSecurityProto() {
  if (!cachedSecurityProto) {
    const packageDefinition = protoLoader.loadSync(SECURITY_PROTO_PATH, PROTO_LOAD_OPTIONS)
    cachedSecurityProto = grpc.loadPackageDefinition(packageDefinition).securityprotobuf.v1
  }
  return cachedSecurityProto
}

function loadBeamProto() {
  if (!cachedBeamProto) {
    const packageDefinition = protoLoader.loadSync(BEAM_PROTO_PATH, PROTO_LOAD_OPTIONS)
    cachedBeamProto = grpc.loadPackageDefinition(packageDefinition).beam
  }
  return cachedBeamProto
}

function loadClimateProto() {
  if (!cachedClimateProto) {
    const packageDefinition = protoLoader.loadSync(CLIMATE_PROTO_PATH, PROTO_LOAD_OPTIONS)
    cachedClimateProto = grpc.loadPackageDefinition(packageDefinition).climate
  }
  return cachedClimateProto
}

class VivintGrpcError extends VivintApiError {
  constructor(method, grpcCode, details) {
    const codeName = STATUS_NAMES[grpcCode] || String(grpcCode)
    const cleanDetails = typeof details === 'string' && details.trim() ? details.trim() : 'no details'
    super(`${method} failed: ${codeName}: ${cleanDetails}`, { method, code: codeName })
    this.name = 'VivintGrpcError'
    this.grpcCode = grpcCode
    this.details = cleanDetails
  }
}

function callMetadata({ accessToken, systemId, authHeaderMode }) {
  const metadata = new grpc.Metadata()
  if (authHeaderMode === 'beam_token') {
    metadata.set('token', String(accessToken))
  } else {
    metadata.set('authorization', `Bearer ${accessToken}`)
    metadata.set('x-viv-system-id', String(systemId))
  }
  return metadata
}

/**
 * Sends a unary RPC to a Vivint gRPC service and closes the client channel afterwards so no idle
 * HTTP/2 sockets or timers remain open.
 */
function callUnaryService(ClientCtor, {
  method,
  request,
  accessToken,
  systemId,
  authHeaderMode = 'bearer',
  endpoint = DEFAULT_GRPC_ENDPOINT,
  credentials = null,
  timeoutMs = DEFAULT_GRPC_TIMEOUT_MS,
  channelOptions = undefined,
}) {
  const creds = credentials || grpc.credentials.createSsl()
  const client = new ClientCtor(endpoint, creds, channelOptions)

  const metadata = callMetadata({ accessToken, systemId, authHeaderMode })

  const deadline = new Date(Date.now() + timeoutMs)

  return new Promise((resolve, reject) => {
    client[method](request, metadata, { deadline }, (err, response) => {
      try {
        client.close()
      } catch (_) {}
      if (err) {
        const grpcCode = typeof err.code === 'number' ? err.code : GRPC_STATUS.UNKNOWN
        const details = err.details || err.message || 'no details'
        return reject(new VivintGrpcError(method, grpcCode, details))
      }
      resolve(response || {})
    })
  })
}

function callGarageService(opts) {
  const { Garage } = loadGarageProto()
  return callUnaryService(Garage, opts)
}

function callSecurityService(opts) {
  const { Security } = loadSecurityProto()
  return callUnaryService(Security, opts)
}

function callBeamService(opts) {
  const { Beam } = loadBeamProto()
  return callUnaryService(Beam, { ...opts, authHeaderMode: 'beam_token' })
}

function callClimateService(opts) {
  const { ClimatePublic } = loadClimateProto()
  return callUnaryService(ClimatePublic, opts)
}

/**
 * Opens the stream of thermostat updates. `onEnd` is called once, with a VivintGrpcError or null, unless the returned
 * `cancel` was called first. The channel is closed in every case.
 */
function streamClimateDevices({
  accessToken,
  systemId,
  onMessage,
  onEnd,
  endpoint = DEFAULT_GRPC_ENDPOINT,
  credentials = null,
}) {
  const method = 'GetClimateDevicesStreaming'
  const { ClimatePublic } = loadClimateProto()
  const client = new ClimatePublic(endpoint, credentials || grpc.credentials.createSsl(), CLIMATE_STREAM_OPTIONS)
  const call = client[method]({ system_id: String(systemId) }, callMetadata({ accessToken, systemId }))

  let done = false
  const finish = (err, notify) => {
    if (done) return
    done = true
    client.close()
    if (notify) onEnd(err)
  }
  call.on('data', (message) => { if (!done) onMessage(message) })
  call.on('end', () => finish(null, true))
  call.on('error', (err) => {
    const code = typeof err.code === 'number' ? err.code : GRPC_STATUS.UNKNOWN
    finish(new VivintGrpcError(method, code, err.details || err.message), true)
  })
  return {
    cancel() {
      finish(null, false)
      call.cancel()
    },
  }
}

module.exports = {
  DEFAULT_GRPC_ENDPOINT,
  DEFAULT_GRPC_TIMEOUT_MS,
  GARAGE_PROTO_PATH,
  SECURITY_PROTO_PATH,
  BEAM_PROTO_PATH,
  CLIMATE_PROTO_PATH,
  SECURITY_ARM_STATE,
  GRPC_STATUS,
  VivintGrpcError,
  loadGarageProto,
  loadSecurityProto,
  loadBeamProto,
  loadClimateProto,
  callGarageService,
  callSecurityService,
  callBeamService,
  callClimateService,
  streamClimateDevices,
}
