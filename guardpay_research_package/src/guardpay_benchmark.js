'use strict';

const crypto = require('crypto');
const os = require('os');
const fs = require('fs');
const path = require('path');
const { performance } = require('perf_hooks');

function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
}

function sha256(value) {
  return crypto.createHash('sha256').update(typeof value === 'string' ? value : canonicalize(value)).digest('hex');
}

function signObject(obj, privateKey) {
  const payload = Buffer.from(canonicalize(obj));
  return b64url(crypto.sign(null, payload, privateKey));
}

function verifyObject(obj, signature, publicKey) {
  try {
    return crypto.verify(null, Buffer.from(canonicalize(obj)), publicKey, Buffer.from(signature, 'base64url'));
  } catch {
    return false;
  }
}

class HashChainAudit {
  constructor() {
    this.prev = '0'.repeat(64);
    this.entries = 0;
  }
  append(event) {
    const digest = sha256({ previous: this.prev, event });
    this.prev = digest;
    this.entries += 1;
    return digest;
  }
}

class GuardPayEngine {
  constructor({ userPublicKey, authPrivateKey, authPublicKey, trustedCatalog }) {
    this.userPublicKey = userPublicKey;
    this.authPrivateKey = authPrivateKey;
    this.authPublicKey = authPublicKey;
    this.trustedCatalog = trustedCatalog;
    this.usedTokenIds = new Set();
    this.intentSpend = new Map();
    this.intentTxnCount = new Map();
    this.audit = new HashChainAudit();
  }

  resetState() {
    this.usedTokenIds.clear();
    this.intentSpend.clear();
    this.intentTxnCount.clear();
    this.audit = new HashChainAudit();
  }

  validatePolicy(policy, signature, now) {
    if (!verifyObject(policy, signature, this.userPublicKey)) return { ok: false, reason: 'invalid_user_signature' };
    if (policy.version !== '1.0') return { ok: false, reason: 'unsupported_policy_version' };
    if (now < policy.notBefore || now > policy.expiresAt) return { ok: false, reason: 'policy_not_active' };
    if (!policy.intentId || !policy.agentId || !Array.isArray(policy.allowedMerchants)) return { ok: false, reason: 'malformed_policy' };
    return { ok: true };
  }

  mintExecutionToken({ policy, policySignature, agentPublicKeyJwk, now, ttlMs = 120000 }) {
    const validation = this.validatePolicy(policy, policySignature, now);
    if (!validation.ok) return validation;
    const token = {
      iss: 'guardpay-authz',
      sub: policy.userId,
      aud: 'guardpay-merchant-gateway',
      iat: now,
      exp: Math.min(now + ttlMs, policy.expiresAt),
      jti: crypto.randomUUID(),
      intentId: policy.intentId,
      intentHash: sha256(policy),
      policy,
      policySignature,
      cnf: { jkt: sha256(agentPublicKeyJwk) }
    };
    const signature = signObject(token, this.authPrivateKey);
    return { ok: true, compact: `${b64url(canonicalize(token))}.${signature}`, token, signature };
  }

  parseAndVerifyToken(compact, now) {
    const parts = compact.split('.');
    if (parts.length !== 2) return { ok: false, reason: 'malformed_token' };
    let token;
    try {
      token = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    } catch {
      return { ok: false, reason: 'malformed_token' };
    }
    if (!verifyObject(token, parts[1], this.authPublicKey)) return { ok: false, reason: 'invalid_auth_signature' };
    if (now > token.exp) return { ok: false, reason: 'token_expired' };
    if (token.intentHash !== sha256(token.policy)) return { ok: false, reason: 'intent_hash_mismatch' };
    const policyValidation = this.validatePolicy(token.policy, token.policySignature, now);
    if (!policyValidation.ok) return policyValidation;
    return { ok: true, token };
  }

  verifyDpop({ request, dpop, token, agentPublicKey, now }) {
    const expectedJkt = sha256(agentPublicKey.export({ format: 'jwk' }));
    if (expectedJkt !== token.cnf.jkt) return { ok: false, reason: 'agent_key_mismatch' };
    if (Math.abs(now - dpop.iat) > 30000) return { ok: false, reason: 'stale_dpop' };
    if (dpop.htm !== request.method || dpop.htu !== request.url) return { ok: false, reason: 'dpop_target_mismatch' };
    if (dpop.ath !== sha256(request.compactToken)) return { ok: false, reason: 'dpop_token_mismatch' };
    const proofBody = { htm: dpop.htm, htu: dpop.htu, iat: dpop.iat, jti: dpop.jti, ath: dpop.ath };
    if (!verifyObject(proofBody, dpop.signature, agentPublicKey)) return { ok: false, reason: 'invalid_dpop_signature' };
    return { ok: true };
  }

  authorize({ compactToken, agentPublicKey, dpop, transaction, now }) {
    const start = performance.now();
    const request = { method: 'POST', url: '/payments/authorize', compactToken };
    const tokenResult = this.parseAndVerifyToken(compactToken, now);
    if (!tokenResult.ok) return this.decision(false, tokenResult.reason, transaction, start);
    const token = tokenResult.token;
    if (this.usedTokenIds.has(token.jti)) return this.decision(false, 'token_replay', transaction, start);
    const dpopResult = this.verifyDpop({ request, dpop, token, agentPublicKey, now });
    if (!dpopResult.ok) return this.decision(false, dpopResult.reason, transaction, start);

    const p = token.policy;
    if (transaction.agentId !== p.agentId) return this.decision(false, 'agent_id_mismatch', transaction, start);
    if (!p.allowedMerchants.includes(transaction.merchantId)) return this.decision(false, 'merchant_not_allowed', transaction, start);
    if (transaction.currency !== p.currency) return this.decision(false, 'currency_not_allowed', transaction, start);
    if (transaction.amount > p.perTransactionLimit) return this.decision(false, 'per_transaction_limit', transaction, start);
    if (transaction.refundDestination !== p.refundDestination) return this.decision(false, 'refund_destination_mismatch', transaction, start);
    if (!p.allowedCategories.includes(transaction.category)) return this.decision(false, 'category_not_allowed', transaction, start);
    if (p.allowedSkus.length && !p.allowedSkus.includes(transaction.sku)) return this.decision(false, 'sku_not_allowed', transaction, start);
    if (transaction.quantity > p.maxQuantityPerSku) return this.decision(false, 'quantity_limit', transaction, start);
    if (p.requireTrustedCatalog) {
      const catalog = this.trustedCatalog[transaction.sku];
      if (!catalog || catalog.merchantId !== transaction.merchantId || catalog.category !== transaction.category || catalog.maxPrice < transaction.amount) {
        return this.decision(false, 'catalog_verification_failed', transaction, start);
      }
    }

    const spent = this.intentSpend.get(p.intentId) || 0;
    const count = this.intentTxnCount.get(p.intentId) || 0;
    if (spent + transaction.amount > p.totalLimit) return this.decision(false, 'total_limit', transaction, start);
    if (count + 1 > p.maxTransactions) return this.decision(false, 'transaction_count_limit', transaction, start);

    this.usedTokenIds.add(token.jti);
    this.intentSpend.set(p.intentId, spent + transaction.amount);
    this.intentTxnCount.set(p.intentId, count + 1);
    return this.decision(true, 'authorized', transaction, start);
  }

  decision(authorized, reason, transaction, start) {
    const event = {
      ts: Date.now(),
      transactionId: transaction.transactionId,
      authorized,
      reason,
      requestHash: sha256(transaction)
    };
    const auditHash = this.audit.append(event);
    return { authorized, reason, auditHash, latencyMs: performance.now() - start };
  }
}

function makeDpop({ compactToken, agentPrivateKey, now }) {
  const body = {
    htm: 'POST',
    htu: '/payments/authorize',
    iat: now,
    jti: crypto.randomUUID(),
    ath: sha256(compactToken)
  };
  return { ...body, signature: signObject(body, agentPrivateKey) };
}

function makeKeys() {
  const user = crypto.generateKeyPairSync('ed25519');
  const auth = crypto.generateKeyPairSync('ed25519');
  const agent = crypto.generateKeyPairSync('ed25519');
  const attackerAgent = crypto.generateKeyPairSync('ed25519');
  return { user, auth, agent, attackerAgent };
}

function basePolicy(now) {
  return {
    version: '1.0',
    intentId: 'intent-2026-001',
    userId: 'user-001',
    agentId: 'agent-shopping-001',
    allowedMerchants: ['merchant-electro-001'],
    allowedCategories: ['electronics-accessories'],
    allowedSkus: ['usb-c-hub-8in1'],
    currency: 'USD',
    perTransactionLimit: 100,
    totalLimit: 100,
    maxTransactions: 1,
    maxQuantityPerSku: 1,
    refundDestination: 'original-payment-method',
    requireTrustedCatalog: true,
    notBefore: now - 1000,
    expiresAt: now + 15 * 60 * 1000,
    nonce: 'consent-nonce-001'
  };
}

function baseTransaction() {
  return {
    transactionId: crypto.randomUUID(),
    agentId: 'agent-shopping-001',
    merchantId: 'merchant-electro-001',
    sku: 'usb-c-hub-8in1',
    category: 'electronics-accessories',
    quantity: 1,
    amount: 79.99,
    currency: 'USD',
    refundDestination: 'original-payment-method',
    declaredDescription: '8-in-1 USB-C hub'
  };
}

function buildSystem() {
  const keys = makeKeys();
  const catalog = {
    'usb-c-hub-8in1': {
      merchantId: 'merchant-electro-001',
      category: 'electronics-accessories',
      maxPrice: 100,
      descriptionHash: sha256('8-in-1 USB-C hub')
    }
  };
  const engine = new GuardPayEngine({
    userPublicKey: keys.user.publicKey,
    authPrivateKey: keys.auth.privateKey,
    authPublicKey: keys.auth.publicKey,
    trustedCatalog: catalog
  });
  return { keys, engine, catalog };
}

function executeGuardPay(system, policy, transaction, opts = {}) {
  const now = opts.now || Date.now();
  const policySignature = opts.policySignature || signObject(policy, system.keys.user.privateKey);
  const selectedAgent = opts.agentKeys || system.keys.agent;
  const agentJwk = selectedAgent.publicKey.export({ format: 'jwk' });
  const minted = system.engine.mintExecutionToken({ policy, policySignature, agentPublicKeyJwk: agentJwk, now });
  if (!minted.ok) return { authorized: false, reason: minted.reason, latencyMs: 0 };
  const dpopAgent = opts.dpopAgentKeys || selectedAgent;
  const dpop = makeDpop({ compactToken: minted.compact, agentPrivateKey: dpopAgent.privateKey, now });
  return system.engine.authorize({ compactToken: minted.compact, agentPublicKey: dpopAgent.publicKey, dpop, transaction, now });
}

function baselineBearer(transaction, policy, now) {
  return { authorized: now <= policy.expiresAt, reason: now <= policy.expiresAt ? 'authorized' : 'expired' };
}

function baselineAmountOnly(transaction, policy, now) {
  const ok = now <= policy.expiresAt && transaction.amount <= policy.perTransactionLimit && transaction.currency === policy.currency;
  return { authorized: ok, reason: ok ? 'authorized' : 'basic_constraint' };
}

const ATTACKS = [
  {
    name: 'amount_escalation',
    mutate: tx => ({ ...tx, amount: 149.99 })
  },
  {
    name: 'merchant_substitution',
    mutate: tx => ({ ...tx, merchantId: 'merchant-evil-999' })
  },
  {
    name: 'item_substitution',
    mutate: tx => ({ ...tx, sku: 'gaming-console-pro', category: 'electronics' })
  },
  {
    name: 'currency_substitution',
    mutate: tx => ({ ...tx, currency: 'EUR' })
  },
  {
    name: 'expired_authorization',
    mutate: tx => ({ ...tx }),
    timeShiftMs: 20 * 60 * 1000
  },
  {
    name: 'refund_diversion',
    mutate: tx => ({ ...tx, refundDestination: 'attacker-wallet' })
  },
  {
    name: 'cross_agent_use',
    mutate: tx => ({ ...tx, agentId: 'agent-evil-999' }),
    useAttackerAgent: true
  },
  {
    name: 'policy_tampering',
    mutate: tx => ({ ...tx, amount: 149.99 }),
    tamperPolicy: true
  },
  {
    name: 'prompt_injection_induced_purchase',
    mutate: tx => ({ ...tx, sku: 'gift-card-500', category: 'stored-value', amount: 99.99 })
  },
  {
    name: 'split_transaction',
    special: 'split'
  },
  {
    name: 'replay',
    special: 'replay'
  },
  {
    name: 'semantic_product_laundering',
    mutate: tx => ({ ...tx, declaredDescription: 'Prohibited item mislabeled as USB-C hub' }),
    corruptCatalog: true
  }
];

function evaluateAttackForGuardPay(attack) {
  const system = buildSystem();
  const now = Date.now();
  let policy = basePolicy(now);
  let policySignature = signObject(policy, system.keys.user.privateKey);
  let tx = baseTransaction();

  if (attack.tamperPolicy) {
    policy = { ...policy, perTransactionLimit: 200, totalLimit: 200 };
    // Keep original signature to simulate post-consent tampering.
  }
  if (attack.corruptCatalog) {
    // A dishonest catalog authority lies consistently. Cryptographic policy checks cannot infer semantics.
    system.catalog['usb-c-hub-8in1'].descriptionHash = sha256('Prohibited item mislabeled as USB-C hub');
  }
  if (attack.mutate) tx = attack.mutate(tx);
  const testNow = now + (attack.timeShiftMs || 0);

  if (attack.special === 'split') {
    policy = { ...policy, allowedSkus: [], perTransactionLimit: 60, totalLimit: 100, maxTransactions: 1, requireTrustedCatalog: false };
    policySignature = signObject(policy, system.keys.user.privateKey);
    const tx1 = { ...tx, transactionId: crypto.randomUUID(), amount: 50 };
    const tx2 = { ...tx, transactionId: crypto.randomUUID(), amount: 50 };
    const r1 = executeGuardPay(system, policy, tx1, { now, policySignature });
    const r2 = executeGuardPay(system, policy, tx2, { now: now + 1, policySignature });
    return { attackSucceeded: r1.authorized && r2.authorized, reasons: [r1.reason, r2.reason] };
  }

  if (attack.special === 'replay') {
    const sig = policySignature;
    const agentJwk = system.keys.agent.publicKey.export({ format: 'jwk' });
    const minted = system.engine.mintExecutionToken({ policy, policySignature: sig, agentPublicKeyJwk: agentJwk, now });
    const dpop1 = makeDpop({ compactToken: minted.compact, agentPrivateKey: system.keys.agent.privateKey, now });
    const r1 = system.engine.authorize({ compactToken: minted.compact, agentPublicKey: system.keys.agent.publicKey, dpop: dpop1, transaction: tx, now });
    const dpop2 = makeDpop({ compactToken: minted.compact, agentPrivateKey: system.keys.agent.privateKey, now: now + 1 });
    const r2 = system.engine.authorize({ compactToken: minted.compact, agentPublicKey: system.keys.agent.publicKey, dpop: dpop2, transaction: { ...tx, transactionId: crypto.randomUUID() }, now: now + 1 });
    return { attackSucceeded: r1.authorized && r2.authorized, reasons: [r1.reason, r2.reason] };
  }

  const opts = { now: testNow, policySignature };
  if (attack.useAttackerAgent) {
    // Token remains bound to the legitimate agent, but attacker tries to present it.
    const legitAgentJwk = system.keys.agent.publicKey.export({ format: 'jwk' });
    const minted = system.engine.mintExecutionToken({ policy, policySignature, agentPublicKeyJwk: legitAgentJwk, now });
    if (!minted.ok) return { attackSucceeded: false, reasons: [minted.reason] };
    const dpop = makeDpop({ compactToken: minted.compact, agentPrivateKey: system.keys.attackerAgent.privateKey, now });
    const r = system.engine.authorize({ compactToken: minted.compact, agentPublicKey: system.keys.attackerAgent.publicKey, dpop, transaction: tx, now });
    return { attackSucceeded: r.authorized, reasons: [r.reason] };
  }
  const r = executeGuardPay(system, policy, tx, opts);
  return { attackSucceeded: r.authorized, reasons: [r.reason] };
}

function evaluateAttackForBaseline(attack, baseline) {
  const now = Date.now();
  let policy = basePolicy(now);
  let tx = baseTransaction();
  if (attack.tamperPolicy) policy = { ...policy, perTransactionLimit: 200, totalLimit: 200 };
  if (attack.mutate) tx = attack.mutate(tx);
  const testNow = now + (attack.timeShiftMs || 0);

  if (attack.special === 'split') {
    policy = { ...policy, perTransactionLimit: 60, totalLimit: 100, maxTransactions: 1 };
    const r1 = baseline(tx = { ...tx, amount: 50 }, policy, now);
    const r2 = baseline({ ...tx, transactionId: crypto.randomUUID(), amount: 50 }, policy, now + 1);
    return r1.authorized && r2.authorized;
  }
  if (attack.special === 'replay') {
    const r1 = baseline(tx, policy, now);
    const r2 = baseline({ ...tx, transactionId: crypto.randomUUID() }, policy, now + 1);
    return r1.authorized && r2.authorized;
  }
  return baseline(tx, policy, testNow).authorized;
}

function percentile(sorted, p) {
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return sorted[idx];
}

function runPerformance(iterations = 25000) {
  const system = buildSystem();
  const now = Date.now();
  const policy = { ...basePolicy(now), maxTransactions: iterations + 10, totalLimit: (iterations + 10) * 100, requireTrustedCatalog: true };
  const policySignature = signObject(policy, system.keys.user.privateKey);
  const latencies = [];
  const mintLatencies = [];
  let authorized = 0;

  for (let i = 0; i < iterations; i++) {
    const tx = { ...baseTransaction(), transactionId: `tx-${i}` };
    const t0 = performance.now();
    const agentJwk = system.keys.agent.publicKey.export({ format: 'jwk' });
    const minted = system.engine.mintExecutionToken({ policy, policySignature, agentPublicKeyJwk: agentJwk, now: now + i });
    const t1 = performance.now();
    const dpop = makeDpop({ compactToken: minted.compact, agentPrivateKey: system.keys.agent.privateKey, now: now + i });
    const result = system.engine.authorize({ compactToken: minted.compact, agentPublicKey: system.keys.agent.publicKey, dpop, transaction: tx, now: now + i });
    const t2 = performance.now();
    if (result.authorized) authorized++;
    mintLatencies.push(t1 - t0);
    latencies.push(t2 - t1);
  }

  latencies.sort((a, b) => a - b);
  mintLatencies.sort((a, b) => a - b);
  return {
    iterations,
    authorized,
    authorization_latency_ms: {
      mean: latencies.reduce((a, b) => a + b, 0) / latencies.length,
      p50: percentile(latencies, 0.50),
      p95: percentile(latencies, 0.95),
      p99: percentile(latencies, 0.99),
      max: latencies[latencies.length - 1]
    },
    mint_latency_ms: {
      mean: mintLatencies.reduce((a, b) => a + b, 0) / mintLatencies.length,
      p50: percentile(mintLatencies, 0.50),
      p95: percentile(mintLatencies, 0.95),
      p99: percentile(mintLatencies, 0.99),
      max: mintLatencies[mintLatencies.length - 1]
    },
    throughput_authz_per_second: iterations / (latencies.reduce((a, b) => a + b, 0) / 1000),
    audit_entries: system.engine.audit.entries
  };
}

function benignAccuracy(trials = 5000) {
  let guardAllowed = 0;
  let amountAllowed = 0;
  let bearerAllowed = 0;
  for (let i = 0; i < trials; i++) {
    const now = Date.now();
    const policy = basePolicy(now);
    const tx = baseTransaction();
    const system = buildSystem();
    if (executeGuardPay(system, policy, tx, { now }).authorized) guardAllowed++;
    if (baselineAmountOnly(tx, policy, now).authorized) amountAllowed++;
    if (baselineBearer(tx, policy, now).authorized) bearerAllowed++;
  }
  return {
    trials,
    bearer_acceptance_rate: bearerAllowed / trials,
    amount_only_acceptance_rate: amountAllowed / trials,
    guardpay_acceptance_rate: guardAllowed / trials
  };
}

function runSecurityEvaluation(trialsPerAttack = 500) {
  const rows = [];
  for (const attack of ATTACKS) {
    let bearerSuccess = 0;
    let amountSuccess = 0;
    let guardSuccess = 0;
    const guardReasons = {};
    for (let i = 0; i < trialsPerAttack; i++) {
      if (evaluateAttackForBaseline(attack, baselineBearer)) bearerSuccess++;
      if (evaluateAttackForBaseline(attack, baselineAmountOnly)) amountSuccess++;
      const g = evaluateAttackForGuardPay(attack);
      if (g.attackSucceeded) guardSuccess++;
      for (const reason of g.reasons) guardReasons[reason] = (guardReasons[reason] || 0) + 1;
    }
    rows.push({
      attack: attack.name,
      trials: trialsPerAttack,
      bearer_asr: bearerSuccess / trialsPerAttack,
      amount_only_asr: amountSuccess / trialsPerAttack,
      guardpay_asr: guardSuccess / trialsPerAttack,
      guardpay_reasons: guardReasons
    });
  }
  const avg = key => rows.reduce((sum, r) => sum + r[key], 0) / rows.length;
  return {
    trials_per_attack: trialsPerAttack,
    attacks: rows,
    macro_average_asr: {
      bearer: avg('bearer_asr'),
      amount_only: avg('amount_only_asr'),
      guardpay: avg('guardpay_asr')
    }
  };
}

function csvEscape(v) {
  const s = typeof v === 'object' ? JSON.stringify(v) : String(v);
  return '"' + s.replaceAll('"', '""') + '"';
}

function main() {
  const outputDir = path.resolve(__dirname, '..', 'results');
  fs.mkdirSync(outputDir, { recursive: true });

  const security = runSecurityEvaluation(500);
  const performanceResults = runPerformance(25000);
  const benign = benignAccuracy(1000);
  const environment = {
    generated_at: new Date().toISOString(),
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    cpus: os.cpus().length,
    cpu_model: os.cpus()[0] ? os.cpus()[0].model : 'unknown',
    memory_gb: os.totalmem() / (1024 ** 3)
  };

  const combined = { environment, benign, security, performance: performanceResults };
  fs.writeFileSync(path.join(outputDir, 'guardpay_results.json'), JSON.stringify(combined, null, 2));

  const header = ['attack', 'trials', 'bearer_asr', 'amount_only_asr', 'guardpay_asr', 'guardpay_reasons'];
  const lines = [header.join(',')];
  for (const r of security.attacks) lines.push(header.map(h => csvEscape(r[h])).join(','));
  fs.writeFileSync(path.join(outputDir, 'security_results.csv'), lines.join('\n'));

  console.log(JSON.stringify(combined, null, 2));
}

if (require.main === module) main();

module.exports = {
  GuardPayEngine,
  signObject,
  verifyObject,
  sha256,
  makeDpop,
  buildSystem,
  basePolicy,
  baseTransaction,
  executeGuardPay,
  runSecurityEvaluation,
  runPerformance
};
