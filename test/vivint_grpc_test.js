const assert = require('assert')
const grpc = require('@grpc/grpc-js')
const { describeError } = require('../lib/http.js')
const {
  GRPC_STATUS,
  SECURITY_ARM_STATE,
  VivintGrpcError,
  loadGarageProto,
  loadSecurityProto,
  loadBeamProto,
  callGarageService,
  callSecurityService,
  callBeamService,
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

describe('vivint_grpc (securityprotobuf.v1.Security)', function () {
  let server
  let endpoint
  let received = []
  let handlers = {}

  before(async function () {
    const { Security } = loadSecurityProto()
    server = new grpc.Server()
    server.addService(Security.service, {
      GetSecurityState(call, callback) {
        received.push({ method: 'GetSecurityState', request: call.request, metadata: call.metadata.getMap() })
        if (handlers.GetSecurityState) return handlers.GetSecurityState(call, callback)
        callback(null, {
          vendor_device_id: 'urn:vivint:panel:1234567890123456:1',
          security_state: 'SECURITY_STATE_DISARMED',
          ready_to_arm: true,
          last_updated: { seconds: '1700000000', nanos: 0 },
          zones_in_alarm: [],
        })
      },
      ArmSecurity(call, callback) {
        received.push({ method: 'ArmSecurity', request: call.request, metadata: call.metadata.getMap() })
        if (handlers.ArmSecurity) return handlers.ArmSecurity(call, callback)
        callback(null, { result: true })
      },
      DisarmSecurity(call, callback) {
        received.push({ method: 'DisarmSecurity', request: call.request, metadata: call.metadata.getMap() })
        if (handlers.DisarmSecurity) return handlers.DisarmSecurity(call, callback)
        callback(null, { result: true })
      },
      TriggerAlarm(call, callback) {
        received.push({ method: 'TriggerAlarm', request: call.request, metadata: call.metadata.getMap() })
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

  it('sends GetSecurityState with 16-digit int64 system_id and Bearer/system metadata', async function () {
    const res = await callSecurityService({
      method: 'GetSecurityState',
      request: { system_id: '1234567890123456' },
      accessToken: 'SECRET_SEC_TOKEN',
      systemId: 1234567890123456,
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })

    assert.strictEqual(res.vendor_device_id, 'urn:vivint:panel:1234567890123456:1')
    assert.strictEqual(res.security_state, 'SECURITY_STATE_DISARMED')
    assert.strictEqual(res.ready_to_arm, true)
    assert.strictEqual(received[0].request.system_id, '1234567890123456')
    assert.strictEqual(received[0].metadata.authorization, 'Bearer SECRET_SEC_TOKEN')
    assert.strictEqual(received[0].metadata['x-viv-system-id'], '1234567890123456')
  })

  it('sends ArmSecurity (STAY=2, AWAY=3) and DisarmSecurity with vendor_device_id', async function () {
    const proto = loadSecurityProto()
    const armEnum = proto.ArmSecurityRequest.type.enumType.find((e) => e.name === 'ArmState')
    assert.strictEqual(armEnum.value.find((v) => v.name === 'ARM_STATE_ARMED_STAY').number, 2)
    assert.strictEqual(armEnum.value.find((v) => v.name === 'ARM_STATE_ARMED_AWAY').number, 3)

    const vendorId = 'urn:vivint:panel:13:1'
    const stayRes = await callSecurityService({
      method: 'ArmSecurity',
      request: {
        vendor_device_id: vendorId,
        arm_state: SECURITY_ARM_STATE.ARMED_STAY,
        disable_entry_delay: false,
        force_arm: false,
      },
      accessToken: 'AT_1',
      systemId: 13,
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })
    assert.strictEqual(stayRes.result, true)

    const awayRes = await callSecurityService({
      method: 'ArmSecurity',
      request: {
        vendor_device_id: vendorId,
        arm_state: SECURITY_ARM_STATE.ARMED_AWAY,
        disable_entry_delay: false,
        force_arm: false,
      },
      accessToken: 'AT_1',
      systemId: 13,
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })
    assert.strictEqual(awayRes.result, true)

    const disarmRes = await callSecurityService({
      method: 'DisarmSecurity',
      request: { vendor_device_id: vendorId },
      accessToken: 'AT_1',
      systemId: 13,
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })
    assert.strictEqual(disarmRes.result, true)

    assert.strictEqual(received[0].method, 'ArmSecurity')
    assert.strictEqual(received[0].request.arm_state, 'ARM_STATE_ARMED_STAY')
    assert.strictEqual(received[0].request.disable_entry_delay, false)
    assert.strictEqual(received[0].request.force_arm, false)
    assert.strictEqual(received[1].request.arm_state, 'ARM_STATE_ARMED_AWAY')
    assert.strictEqual(received[2].method, 'DisarmSecurity')
    assert.strictEqual(received[2].request.vendor_device_id, vendorId)
  })

  it('wraps security gRPC errors in VivintGrpcError without leaking tokens', async function () {
    handlers.ArmSecurity = (call, cb) => {
      cb({ code: GRPC_STATUS.FAILED_PRECONDITION, details: 'zone open' })
    }
    await assert.rejects(
      callSecurityService({
        method: 'ArmSecurity',
        request: { vendor_device_id: 'urn:vivint:panel:13:1', arm_state: SECURITY_ARM_STATE.ARMED_AWAY },
        accessToken: 'TOP_SECRET_ACCESS_TOKEN',
        systemId: 13,
        endpoint,
        credentials: grpc.credentials.createInsecure(),
      }),
      (err) => {
        assert.ok(err instanceof VivintGrpcError)
        assert.strictEqual(err.grpcCode, GRPC_STATUS.FAILED_PRECONDITION)
        assert.ok(!describeError(err).includes('TOP_SECRET_ACCESS_TOKEN'))
        return true
      }
    )
  })
})

describe('vivint_grpc (beam.Beam)', function () {
  let server
  let endpoint
  let received = []
  let handlers = {}

  before(async function () {
    const { Beam } = loadBeamProto()
    server = new grpc.Server()
    server.addService(Beam.service, {
      SetCameraPrivacyMode(call, callback) {
        received.push({ method: 'SetCameraPrivacyMode', request: call.request, metadata: call.metadata.getMap() })
        if (handlers.SetCameraPrivacyMode) return handlers.SetCameraPrivacyMode(call, callback)
        callback(null, { response: { timestamp: { seconds: '1700000000', nanos: 0 } } })
      },
      SetUseAsDoorbellChimeExtender(call, callback) {
        received.push({ method: 'SetUseAsDoorbellChimeExtender', request: call.request, metadata: call.metadata.getMap() })
        if (handlers.SetUseAsDoorbellChimeExtender) return handlers.SetUseAsDoorbellChimeExtender(call, callback)
        callback(null, { response: {} })
      },
      SetDeterOverride(call, callback) {
        received.push({ method: 'SetDeterOverride', request: call.request, metadata: call.metadata.getMap() })
        if (handlers.SetDeterOverride) return handlers.SetDeterOverride(call, callback)
        callback(null, { response: {} })
      },
      RebootCamera(call, callback) {
        received.push({ method: 'RebootCamera', request: call.request, metadata: call.metadata.getMap() })
        if (handlers.RebootCamera) return handlers.RebootCamera(call, callback)
        callback(null, { response: {} })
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

  it('sends Beam RPCs with `token` metadata (no Bearer prefix) and exact wire fields', async function () {
    const panelId = '2702903985135123'
    await callBeamService({
      method: 'SetCameraPrivacyMode',
      request: { panel_id: panelId, device_id: 50, privacy_mode: true },
      accessToken: 'BEAM_TOKEN_1',
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })
    await callBeamService({
      method: 'SetUseAsDoorbellChimeExtender',
      request: { panel_id: panelId, device_id: 50, use_as_doorbell_chime_extender: true },
      accessToken: 'BEAM_TOKEN_1',
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })
    await callBeamService({
      method: 'SetDeterOverride',
      request: { panel_id: panelId, device_id: 271, enabled: true },
      accessToken: 'BEAM_TOKEN_1',
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })
    await callBeamService({
      method: 'RebootCamera',
      request: { panel_id: panelId, device_id: 50, device_type: 'camera_device' },
      accessToken: 'BEAM_TOKEN_1',
      endpoint,
      credentials: grpc.credentials.createInsecure(),
    })

    assert.strictEqual(received.length, 4)
    assert.strictEqual(received[0].metadata.token, 'BEAM_TOKEN_1')
    assert.strictEqual(received[0].metadata.authorization, undefined)
    assert.strictEqual(received[0].request.panel_id, panelId)
    assert.strictEqual(received[0].request.device_id, 50)
    assert.strictEqual(received[0].request.privacy_mode, true)

    assert.strictEqual(received[1].request.use_as_doorbell_chime_extender, true)
    assert.strictEqual(received[2].request.device_id, 271)
    assert.strictEqual(received[2].request.enabled, true)
    assert.strictEqual(received[3].request.device_type, 'camera_device')
  })

  it('wraps Beam gRPC errors in VivintGrpcError without leaking tokens', async function () {
    handlers.RebootCamera = (call, cb) => {
      cb({ code: GRPC_STATUS.UNAUTHENTICATED, details: 'expired beam token' })
    }
    await assert.rejects(
      callBeamService({
        method: 'RebootCamera',
        request: { panel_id: '13', device_id: 50, device_type: 'camera_device' },
        accessToken: 'SECRET_BEAM_TOKEN',
        endpoint,
        credentials: grpc.credentials.createInsecure(),
      }),
      (err) => {
        assert.ok(err instanceof VivintGrpcError)
        assert.strictEqual(err.grpcCode, GRPC_STATUS.UNAUTHENTICATED)
        assert.ok(!describeError(err).includes('SECRET_BEAM_TOKEN'))
        return true
      }
    )
  })
})
