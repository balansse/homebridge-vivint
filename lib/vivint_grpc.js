// Vivint gRPC client for the garage door service (garageprotobuf.v1.Garage on grpc.vivintsky.com:50051).
//
// Protocol, metadata (`authorization: Bearer <access_token>` and `x-viv-system-id`), and error
// classification ported from natekspencer/vivintpy (MIT, PR #423).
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

const GRPC_STATUS = grpc.status
const STATUS_NAMES = Object.fromEntries(
  Object.entries(grpc.status).map(([name, code]) => [code, name])
)

let cachedGarageProto = null

function loadGarageProto() {
  if (!cachedGarageProto) {
    const packageDefinition = protoLoader.loadSync(GARAGE_PROTO_PATH, {
      keepCase: true,
      longs: String,
      enums: String,
      defaults: true,
      oneofs: true,
    })
    cachedGarageProto = grpc.loadPackageDefinition(packageDefinition).garageprotobuf.v1
  }
  return cachedGarageProto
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

/**
 * Sends a unary RPC to Vivint's garageprotobuf.v1.Garage service and closes the client channel
 * afterwards so no idle HTTP/2 sockets or timers remain open.
 */
function callGarageService({
  method,
  request,
  accessToken,
  systemId,
  endpoint = DEFAULT_GRPC_ENDPOINT,
  credentials = null,
  timeoutMs = DEFAULT_GRPC_TIMEOUT_MS,
  channelOptions = undefined,
}) {
  const { Garage } = loadGarageProto()
  const creds = credentials || grpc.credentials.createSsl()
  const client = new Garage(endpoint, creds, channelOptions)

  const metadata = new grpc.Metadata()
  metadata.set('authorization', `Bearer ${accessToken}`)
  metadata.set('x-viv-system-id', String(systemId))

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

module.exports = {
  DEFAULT_GRPC_ENDPOINT,
  DEFAULT_GRPC_TIMEOUT_MS,
  GARAGE_PROTO_PATH,
  GRPC_STATUS,
  VivintGrpcError,
  loadGarageProto,
  callGarageService,
}
