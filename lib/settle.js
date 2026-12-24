/**
 * Collects rapid changes and passes them on together, for a service that limits how often it can be called.
 *
 * Unlike coalesce(), nothing is sent until no change has arrived for `quietMs` (or the first one has waited `maxMs`),
 * and changes to different fields are merged: { heat: 20 } and { cool: 24 } become one call with both.
 * Every caller gets the outcome of the call that carried its change. Calls never overlap.
 *
 * @param {(changes: object) => Promise<any>} fn
 */
function settle(fn, quietMs, maxMs) {
  let batch = null // { changes, startedAt, timer, promise, run }
  let last = Promise.resolve()

  return function add(changes) {
    if (!batch) {
      const current = { changes: {}, startedAt: Date.now() }
      current.promise = new Promise((resolve, reject) => {
        current.run = () => {
          batch = null
          last = last.then(() => fn(current.changes)).then(resolve, reject)
        }
      })
      batch = current
    }
    Object.assign(batch.changes, changes)
    clearTimeout(batch.timer)
    const waited = Date.now() - batch.startedAt
    batch.timer = setTimeout(batch.run, Math.max(0, Math.min(quietMs, maxMs - waited)))
    return batch.promise
  }
}

module.exports = settle
