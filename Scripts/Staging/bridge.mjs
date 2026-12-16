import { randomUUID } from 'node:crypto'
import { readFileSync, statSync, writeFileSync, readdirSync, renameSync, unlinkSync } from 'node:fs'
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
  const response = await fetch('https://staging.getiwas.com/api/v1/passpoint/' + path, {
    method, redirect: 'error', signal: AbortSignal.timeout(12000),
    headers: {Authorization: 'Bearer ' + t.key, 'Idempotency-Key': operation, 'Content-Type': 'application/json'},
    body: JSON.stringify(body),
  })
  const data = await response.json()
  if (response.status !== expected) throw Error('Unexpected HTTP ' + response.status + ' ' + (data.code ?? ''))
  return data
}
async function mint(t, purpose, enrollmentId, expected = 201, subject = subjectRef) {
  const data = await call(t, 'enrollment-tokens', expected, {
    subjectRef: subject, installationKey: t.jwk, purpose, enrollmentId,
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
  if (action === 'app') return t.app
  if (action === 'issue') {
    assert(!id && key)
    return mint(t, 'issue')
  }
  if (action === 'register') {
    assert(id && !records.has(id) && records.size < 3)
    // Prove the ID is bound to this run's random subject and installation before any write.
    await mint(t, 'manage', id)
    records.set(id, {owner: t, operation: randomUUID(), revoked: false})
  } else if (action === 'isolation') {
    assert.equal(records.size, 2)
    assert.equal(new Set([...records.values()].map(item => item.owner)).size, 2)
    assert.notDeepEqual(tenants.get('a').jwk, tenants.get('b').jwk)
    await isolate()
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
  const deadline = Date.now() + 180000
  while (Date.now() < deadline) {
    for (const name of readdirSync(folder)) {
      const path = join(folder, name)
      if (name === 'result') {
        const result = readFileSync(path, 'utf8')
        assert.equal(result, 'PASS')
        assert.equal(records.size, 3)
        assert([...records.values()].every(r => r.revoked))
        console.log('PASS: shared EAP, isolation, early renewal, revoke and reissue')
        return
      }
      if (!/^[0-9a-f-]{36}\.request$/i.test(name)) continue
      const request = JSON.parse(readFileSync(path, 'utf8'))
      unlinkSync(path)
      console.log(request.tenant, request.action)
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
} finally {
  const results = await Promise.allSettled([...records.keys()].map(revoke))
  assert(results.every(r => r.status === 'fulfilled'), 'Sandbox revocation failed')
  console.log('Revoked registered enrollments:', records.size)
}
