import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { issueGrant, issuePolicy } from '../clearance/decisions.js';
import { configure, openVault } from '../intake/database.js';
import { installPolicy } from '../intake/lifecycle.js';
import { admit, receive } from '../intake/stage.js';
import { release } from '../intake/release.js';
import { pack } from '../publication/seal.js';
import { objectHash } from '../protocol/value.js';
import { arrange, files, grantTerms, policyTerms } from '../scripts/demonstration.js';

export function prepare(t) {
  const root = mkdtempSync(join(tmpdir(), 'vault-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const setup = arrange(root);
  const { config, keys, trust, source } = setup;
  const policy = issuePolicy(config, policyTerms(), keys.authority);
  const open = new Set();
  t.after(() => { for (const db of open) db.close(); });
  const close = db => {
    db.close();
    open.delete(db);
  };
  const load = path => {
    const db = openVault(path);
    open.add(db);
    return db;
  };
  function vault(id = 'institute', limits = { bytes: 20000, transfers: 4 }, insert = true) {
    const path = join(root, id + '.sqlite');
    const db = openVault(path, true);
    open.add(db);
    configure(db, config, id, trust, limits);
    if (insert) installPolicy(db, policy, 10);
    return { db, path };
  }
  const grant = (caseId, overrides) => issueGrant(config, grantTerms(caseId, overrides), keys.authority);
  const next = (before, revoked, effective) =>
    issuePolicy(config, policyTerms(before, revoked, effective), keys.authority);
  function draft(caseId, overrides = {}, document = policy, selection = files, now = 20) {
    const permit = grant(caseId, overrides);
    const bundle = pack(config, { grant: permit, policy: document, now, directory: source,
      files: selection, signingKey: keys[permit.body.sender] });
    return { ...bundle, hash: objectHash(bundle.manifest) };
  }
  function accept(db, bundle, now = 21) {
    return admit(db, bundle.manifest, bundle.grant, now);
  }
  function all(db, bundle, now = 22, order = bundle.packets) {
    return order.map(packet => receive(db, packet, now, keys[bundle.grant.body.receiver + 'Box']));
  }
  function done(db, bundle, now = 23) {
    const id = bundle.grant.body.receiver;
    return release(db, bundle.hash, now, { box: keys[id + 'Box'], sign: keys[id] });
  }
  return { ...setup, root, policy, vault, load, close, grant, next, draft, accept, all, done };
}

export function refused(fn, code) {
  assert.throws(fn, error => error.code === code);
}
