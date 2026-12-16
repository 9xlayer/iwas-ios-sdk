import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { readFileSync, statSync, writeFileSync, readdirSync, renameSync, unlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import assert from 'node:assert/strict'

const folder = process.argv[2]
const subjectRef = 'sim-' + randomUUID()
const records = new Map()
function load(path) {
  const info = statSync(path)
  assert.equal(info.uid, process.getuid())
  assert.equal(info.mode & 0o077, 0, 'Sandbox config must be private')
  const {app, key} = JSON.parse(readFileSync(path, 'utf8'))
  assert(app && key)
  return {app, key}
}
const tenants = new Map([['a', load(process.env.IWAS_SANDBOX_A)], ['b', load(process.env.IWAS_SANDBOX_B)]])
assert.notEqual(tenants.get('a').app, tenants.get('b').app)

async function call(t, path, expected, body, method = 'POST', operation = randomUUID()) {
  // Leave quota for the subsequent SDK request as well as the host grant request.
  const spacingMs = 2200
  await sleep(spacingMs)
  for (let attempt = 0; ; attempt++) {
    const response = await fetch('https://staging.getiwas.com/api/v1/passpoint/' + path, {
      method, redirect: 'error', signal: AbortSignal.timeout(20000),
      headers: {Authorization: 'Bearer ' + t.key, 'Idempotency-Key': operation, 'Content-Type': 'application/json'},
      body: JSON.stringify(body),
    })
    const data = await response.json()
    if (response.status === expected) return data
    const wait = Number(response.headers.get('retry-after'))
    if (response.status === 429 && attempt < 2 && wait > 0 && wait <= 60) {
      await sleep((wait + 1) * 1000)
      continue
    }
    throw Error('Unexpected HTTP ' + response.status + ' ' + (data.code ?? ''))
  }
}
async function mint(t, purpose, enrollmentId, expected = 201, subject = t.subject ?? subjectRef) {
  const data = await call(t, 'enrollment-tokens', expected, {
    subjectRef: subject, installationKey: t.jwk, purpose, enrollmentId,
    ...(['account_switch', 'recovery_add', 'recovery_list', 'recovery_replace'].includes(purpose) ? {stepUpAt: new Date(Date.now() - 3000).toISOString()} : {}),
    ...(purpose === 'account_switch' ? {confirmed: true} : {}),
  })
  if (expected === 201) {
    assert(data.accessToken && data.tokenType === 'DPoP')
    return data.accessToken
  }
  assert.equal(data.code, 'RESOURCE_NOT_FOUND')
}
async function revoke(id) {
  const item = records.get(id)
  assert(item)
  if (!item.revoked) {
    await call(item.owner, 'enrollments/' + id + '/revoke', 202, undefined, 'POST', item.operation)
    item.revoked = true
  }
}
async function isolate() {
  for (const [id, {owner}] of records) {
    const peer = [...tenants.values()].find(t => t !== owner)
    // Vary one binding at a time while holding the other two constant.
    await mint({...peer, jwk: owner.jwk}, 'manage', id, 404)
    await mint({...owner, jwk: peer.jwk}, 'manage', id, 404)
    await mint(owner, 'manage', id, 404, 'other-' + subjectRef)
    const path = 'enrollments/' + id + '/organization-access'
    const denied = await call(peer, path, 404, undefined, 'PUT')
    assert.equal(denied.code, 'RESOURCE_NOT_FOUND')
    for (let i = 0; i < 2; ++i) {
      const allowed = await call(owner, path, 200, undefined, 'PUT')
      assert.equal(allowed.enrollmentId, id)
      assert.equal(allowed.decision, 'ALLOW')
    }
  }
}
async function handle({tenant, action, key, id}) {
  const t = tenants.get(tenant)
  assert(t)
  if (id) assert(/^[\w-]{10,128}$/.test(id))
  if (key) {
    assert(key.kty === 'EC' && key.crv === 'P-256' && !key.d)
    t.jwk ??= key
    assert.deepEqual(key, t.jwk)
  }
  if (action === 'recovery_list') {
    assert(tenant === 'restored' && !id && key)
    return mint(t, action)
  }
  if (action === 'recovery_replace' || action === 'replaced') {
    const source = tenants.get('a')
    assert(tenant === 'restored' && records.get(id)?.owner === source && !records.get(id).revoked)
    assert.notDeepEqual(source.jwk, t.jwk)
    if (action === 'recovery_replace') {
      assert(key)
      await mint({...tenants.get('b'), jwk: key}, action, id, 404)
      return mint(t, action, id)
    }
    await mint(t, 'manage', id)
    records.get(id).owner = t
    await mint(source, 'manage', id, 404)
    return 'ok'
  }
  if (action === 'recovery_add') {
    assert(tenant === 'added' && key && !id)
    assert.notDeepEqual(key, tenants.get('a').jwk)
    return mint(t, action)
  }
  if (action === 'account_switch') {
    const source = tenants.get('added')
    assert(tenant === 'incoming' && records.get(id)?.owner === source)
    assert.deepEqual(source.jwk, key)
    await mint({...tenants.get('b'), jwk: key}, action, id, 404, t.subject)
    await mint(tenants.get('a'), action, id, 404, t.subject)
    await mint(source, action, id, 404)
    return mint(t, action, id)
  }
  if (action === 'switched') {
    assert(tenant === 'added' && records.get(id)?.owner === t)
    records.get(id).revoked = true
    const target = [...records].find(([, item]) => item.owner === tenants.get('incoming'))
    assert(target)
    await mint(t, 'manage', target[0], 404)
    return 'ok'
  }
  if (action === 'app') return t.app
  if (action === 'issue') {
    assert(!id && key)
    return mint(t, 'issue')
  }
  if (action === 'register') {
    assert(id && !records.has(id) && records.size < 5)
    // Prove the ID is bound to this run's random subject and installation before any write.
    await mint(t, 'manage', id)
    records.set(id, {owner: t, operation: randomUUID(), revoked: false})
  } else if (action === 'isolation') {
    assert.equal(records.size, 2)
    assert.equal(new Set([...records.values()].map(item => item.owner)).size, 2)
    assert.notDeepEqual(tenants.get('a').jwk, tenants.get('b').jwk)
    await isolate()
    tenants.set('restored', {...tenants.get('a'), jwk: undefined})
    tenants.set('added', {...tenants.get('a'), jwk: undefined})
    tenants.set('incoming', {...tenants.get('a'), jwk: undefined, subject: 'new-' + subjectRef})
  } else if (action !== 'earlyRenewalPassed') {
    assert(records.get(id)?.owner === t)
    if (action === 'revoke') await revoke(id)
    else {
      assert(['manage', 'status'].includes(action))
      return mint(t, action, id)
    }
  }
  return 'ok'
}

async function run() {
  let restarted = false
  const deadline = Date.now() + 420000
  while (Date.now() < deadline) {
    for (const name of readdirSync(folder)) {
      const path = join(folder, name)
      if (name === 'result') {
        const result = readFileSync(path, 'utf8')
        assert.equal(result, 'PASS')
        assert(restarted)
        assert.equal(records.size, 5)
        assert([...records.values()].every(r => r.revoked))
        console.log('PASS: shared EAP, isolation, early renewal, add, switch, revoke, reissue, list, replace and cold start')
        return
      }
      if (!/^[0-9a-f-]{36}\.request$/i.test(name)) continue
      const request = JSON.parse(readFileSync(path, 'utf8'))
      unlinkSync(path)
      console.log(request.tenant, request.action)
      if (request.action === 'restart') {
        assert(!restarted && request.tenant === 'restored')
        assert(records.get(request.id)?.owner === tenants.get('restored'))
        const [, , , sim, bundle] = process.argv
        assert(/^com\.getiwas\.sdk\.staging\.p[a-f0-9]{16}$/.test(bundle))
        restarted = true
        for (const action of ['terminate', 'launch']) {
          execFileSync('xcrun', ['simctl', action, sim, bundle], {timeout: 30000})
        }
        continue
      }
      if (restarted) assert(['app', 'status', 'revoke'].includes(request.action))
      const reply = await handle(request)
      writeFileSync(path + '.tmp', reply, {mode: 0o600, flag: 'wx'})
      renameSync(path + '.tmp', path.replace(/\.request$/, '.reply'))
    }
    await sleep(100)
  }
  throw Error('Simulator timed out')
}
try {
  await run()
} catch (error) {
  console.error('Regression failed:', error.message)
  process.exitCode = 1
} finally {
  const results = await Promise.allSettled([...records.keys()].map(revoke))
  if (results.some(r => r.status === 'rejected')) {
    const filename = join(tmpdir(), 'iwas-revoke-' + randomUUID() + '.json')
    const outstanding = [...records].filter(([, item]) => !item.revoked)
      .map(([id, item]) => ({id, app: item.owner.app, operation: item.operation}))
    writeFileSync(filename, JSON.stringify(outstanding), {mode: 0o600, flag: 'wx'})
    throw Error('Sandbox revocation incomplete. Retry using the private operation list at ' + filename)
  }
  console.log('Revoked registered enrollments:', records.size)
}
