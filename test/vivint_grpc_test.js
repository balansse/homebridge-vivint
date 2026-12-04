const assert = require('assert')
const grpc = require('@grpc/grpc-js')
const { describeError } = require('../lib/http.js')
const {
  GRPC_STATUS,
  VivintGrpcError,
  loadGarageProto,
  callGarageService,
} = require('../lib/vivint_grpc.js')

describe('vivint_grpc (garageprotobuf.v1.Garage)', function () {
  let server
  let endpoint
  let received = []
  let handlers = {}

  before(async function () {
    const { Garage } = loadGarageProto()
    server = new grpc.Server()
    server.addService(Garage.service, {
      GetAllGarageDoors(call, callback) {
        received.push({ method: 'GetAllGarageDoors', request: call.request, metadata: call.metadata.getMap() })
        if (handlers.GetAllGarageDoors) return handlers.GetAllGarageDoors(call, callback)
        callback(null, {
          garage_doors: [
            {
              vendor_device_id: 'urn:vivint:myq:1234567890123456:9001998',
              name: 'Main Garage',
              state: 'GARAGE_DOOR_STATE_CLOSED',
              online: true,
              cannot_remote_close: false,
            },
          ],
        })
      },
      OpenGarageDoor(call, callback) {
        received.push({ method: 'OpenGarageDoor', request: call.request, metadata: call.metadata.getMap() })
        if (handlers.OpenGarageDoor) return handlers.OpenGarageDoor(call, callback)
        callback(null, {})
      },
      CloseGarageDoor(call, callback) {
        received.push({ method: 'CloseGarageDoor', request: call.request, metadata: call.metadata.getMap() })
        if (handlers.CloseGarageDoor) return handlers.CloseGarageDoor(call, callback)
        callback(null, {})
      },
    })

    const port = await new Promise((resolve, reject) => {
      server.bindAsync('127.0.0.1:0', grpc.ServerCredentials.createInsecure(), (err, boundPort) => {
        if (err) reject(err)
        else resolve(boundPort)
      })
    })
    endpoint = `127.0.0.1:${port}`
  })

  beforeEach(() => {
    received = []
    handlers = {}
  })

  after(async function () {
    if (server) {
      await new Promise((resolve) => server.tryShutdown(() => resolve()))
    }
  })

  it('sends GetAllGarageDoors with 16-digit int64 system_id and Bearer/system metadata', async function () {
    const res = await callGarageService({
      method: 'GetAllGarageDoors',
      request: { system_id: '1234567890123456' },
      accessToken: 'SECRET_ACCESS_TOKEN',
      systemId: 1234567890123456,
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })

    assert.strictEqual(res.garage_doors.length, 1)
    assert.strictEqual(res.garage_doors[0].vendor_device_id, 'urn:vivint:myq:1234567890123456:9001998')
    assert.strictEqual(received[0].request.system_id, '1234567890123456')
    assert.strictEqual(received[0].metadata.authorization, 'Bearer SECRET_ACCESS_TOKEN')
    assert.strictEqual(received[0].metadata['x-viv-system-id'], '1234567890123456')
  })

  it('sends OpenGarageDoor and CloseGarageDoor with vendor_device_id', async function () {
    const vendorId = 'urn:vivint:panel:13:45'
    await callGarageService({
      method: 'OpenGarageDoor',
      request: { vendor_device_id: vendorId },
      accessToken: 'AT_1',
      systemId: 13,
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })
    await callGarageService({
      method: 'CloseGarageDoor',
      request: { vendor_device_id: vendorId },
      accessToken: 'AT_1',
      systemId: 13,
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })

    assert.strictEqual(received[0].method, 'OpenGarageDoor')
    assert.strictEqual(received[0].request.vendor_device_id, vendorId)
    assert.strictEqual(received[1].method, 'CloseGarageDoor')
    assert.strictEqual(received[1].request.vendor_device_id, vendorId)
  })

  it('wraps gRPC errors in VivintGrpcError with status code and safe description', async function () {
    handlers.OpenGarageDoor = (call, cb) => {
      cb({ code: GRPC_STATUS.PERMISSION_DENIED, details: 'remote close disabled' })
    }
    await assert.rejects(
      callGarageService({
        method: 'OpenGarageDoor',
        request: { vendor_device_id: 'urn:vivint:panel:13:45' },
        accessToken: 'SUPER_SECRET_TOKEN',
        systemId: 13,
        endpoint,
        credentials: grpc.credentials.createInsecure(),
      }),
      (err) => {
        assert.ok(err instanceof VivintGrpcError)
        assert.strictEqual(err.grpcCode, GRPC_STATUS.PERMISSION_DENIED)
        assert.strictEqual(err.code, 'PERMISSION_DENIED')
        assert.strictEqual(err.method, 'OpenGarageDoor')
        const desc = describeError(err)
        assert.strictEqual(desc, 'OpenGarageDoor failed: PERMISSION_DENIED: remote close disabled')
        assert.ok(!desc.includes('SUPER_SECRET_TOKEN'))
        return true
      }
    )
  })
})
