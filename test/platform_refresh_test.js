const assert = require('assert')
const VivintApiModule = require('../lib/vivint_api.js')

/** Loads index.js with a minimal Homebridge and returns the platform class. */
function loadPlatform() {
  let Platform
  const homebridge = { hap: { Service: {}, Characteristic: {} }, registerPlatform: (plugin, name, cls) => { Platform = cls } }
  require('../index.js')(homebridge)
  return Platform
}

function makeLog() {
  const lines = []
  const add = (level) => (...args) => lines.push([level, args.join(' ')])
  return { lines, debug: add('debug'), info: add('info'), warn: add('warn'), error: add('error') }
}

describe('platform refresh timers', function () {
  function start(renewSystemInfo) {
    const platform = Object.create(loadPlatform().prototype)
    const log = makeLog()
    const api = { unregisterPlatformAccessories() {}, registerPlatformAccessories() {}, updatePlatformAccessories() {} }
    Object.assign(platform, { log, config: {}, api, cachedAccessories: [], timers: [] })
    const pubNub = { addListener() {}, unsubscribeAll() {}, stop() {} }
    const vivintApi = {
      deviceSnapshot: () => ({ Devices: [] }), deviceSnapshotTs: () => '2026-01-01T00:00:00', pubNubChannel: () => 'c',
      renew: async () => vivintApi, renewPanelLogin: async () => vivintApi, renewSystemInfo,
    }
    platform.bootstrap(vivintApi, pubNub, 0.2) // system info every 10 ms
    return { platform, errors: () => log.lines.filter(([level]) => level === 'error').map(([, msg]) => msg) }
  }

  it('stops polling and logs once when the refresh token is dead', async function () {
    let polls = 0
    const { platform, errors } = start(async () => {
      polls++
      throw Object.assign(new VivintApiModule.VivintAuthError('token is dead.'), { permanent: true })
    })
    await new Promise((resolve) => setTimeout(resolve, 150))
    platform.shutdown()
    assert.strictEqual(polls, 1)
    assert.strictEqual(errors().length, 1)
    assert.match(errors()[0], /token is dead\. Until then, commands will fail/)
  })

  it('keeps polling after errors that can go away', async function () {
    let polls = 0
    const { platform, errors } = start(async () => { polls++; throw new Error('ECONNRESET') })
    await new Promise((resolve) => setTimeout(resolve, 150))
    platform.shutdown()
    assert.ok(polls > 2)
    assert.ok(errors().every((msg) => msg.startsWith('Error getting system info:')))
  })
})

describe('retired videoProcessing setting', function () {
  const messages = (config) => {
    const log = makeLog()
    new (loadPlatform())(log, config, { on() {} })
    return log.lines.filter(([, msg]) => msg.includes('videoProcessing')).map(([level]) => level)
  }

  it('warns for transcode, mentions other values, and says nothing when unset', function () {
    assert.deepStrictEqual(messages({ videoProcessing: 'transcode' }), ['warn'])
    assert.deepStrictEqual(messages({ videoProcessing: 'copy' }), ['info'])
    assert.deepStrictEqual(messages({}), [])
  })
})
