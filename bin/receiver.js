import { writeFileSync } from 'node:fs';
import { configure, openVault } from '../intake/database.js';
import { inventory, pendingPlan } from '../intake/inventory.js';
import { cancel, installPolicy, reap } from '../intake/lifecycle.js';
import { admit, receive } from '../intake/stage.js';
import { release } from '../intake/release.js';
import { overview, progress, readReleased, trail } from '../intake/view.js';
import { exchangeLedger } from '../proof/ledger.js';
import { audit, exportEvidence } from '../proof/archive.js';
import { readOffer, readPacket, receiveFolder } from '../publication/transport.js';
import { digest, loadJson, saveJson } from '../protocol/value.js';

function withVault(path, fn, create = false) {
  const db = openVault(path, create);
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

export const receiver = {
  init: {
    args: ['db', 'registry', 'trust', 'receiver', 'limits'],
    run: ([path, config, trust, id, limits]) => withVault(path,
      db => configure(db, loadJson(config), id, trust, loadJson(limits)), true)
  },
  install: {
    args: ['db', 'policy', 'now'],
    run: ([path, file, now], moment) => withVault(path, db => installPolicy(db, loadJson(file), moment(now)))
  },
  admit: {
    args: ['db', 'offer-directory', 'now'],
    run: ([path, offer, now], moment) => {
      const { manifest, grant } = readOffer(offer);
      return withVault(path, db => admit(db, manifest, grant, moment(now)));
    }
  },
  receive: {
    args: ['db', 'packet', 'now', 'box-key'],
    run: ([path, packet, now, key], moment) => withVault(path,
      db => receive(db, readPacket(packet), moment(now), loadJson(key).key))
  },
  'receive-folder': {
    args: ['db', 'folder', 'manifest', 'now', 'box-key', 'from', 'limit'],
    run: ([path, offer, manifest, now, key, from, limit], moment) => withVault(path, db =>
      receiveFolder(db, offer, moment(now), loadJson(key).key, digest(manifest), moment(from), moment(limit)))
  },
  release: {
    args: ['db', 'manifest', 'now', 'box-key', 'sign-key'],
    run: ([path, manifest, now, box, sign], moment) => withVault(path, db => release(
      db, manifest, moment(now), { box: loadJson(box).key, sign: loadJson(sign).key }))
  },
  cancel: {
    args: ['db', 'manifest', 'now'],
    run: ([path, manifest, now], moment) => withVault(path, db => cancel(db, manifest, moment(now)))
  },
  reap: {
    args: ['db', 'now'],
    run: ([path, now], moment) => withVault(path, db => reap(db, moment(now)))
  },
  inventory: {
    args: ['db', 'filters'],
    run: ([path, filters]) => withVault(path, db => inventory(db, loadJson(filters)))
  },
  pending: {
    args: ['db', 'now'],
    run: ([path, now], moment) => withVault(path, db => pendingPlan(db, moment(now)))
  },
  overview: {
    args: ['db'],
    run: ([path]) => withVault(path, overview)
  },
  progress: {
    args: ['db', 'manifest'],
    run: ([path, manifest]) => withVault(path, db => progress(db, manifest))
  },
  history: {
    args: ['db', 'after', 'limit'],
    run: ([path, after, limit], moment) => withVault(path, db => trail(db, moment(after), moment(limit)))
  },
  extract: {
    args: ['db', 'manifest', 'filename', 'out'],
    run: ([path, manifest, name, out]) => {
      const data = withVault(path, db => readReleased(db, manifest, name));
      try {
        writeFileSync(out, data, { mode: 0o600, flag: 'wx' });
        return { bytes: data.length };
      } finally {
        data.fill(0);
      }
    }
  },
  evidence: {
    args: ['db', 'manifest', 'out'],
    run: ([path, manifest, out]) => {
      const proof = withVault(path, db => exportEvidence(db, manifest));
      saveJson(out, proof);
      return { manifest, epoch: proof.receipt.body.epoch };
    }
  },
  ledger: {
    args: ['db'],
    run: ([path]) => withVault(path, exchangeLedger)
  },
  audit: {
    args: ['db'],
    run: ([path]) => withVault(path, audit)
  }
};
