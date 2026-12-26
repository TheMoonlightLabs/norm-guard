// norm-guard v1.0.0 — AI Safety & Governance Auditing Worker
// Zero-dependency Cloudflare Worker with OpenAPI 3.1.0

export const VERSION = "1.1.0";

export const AUDIT_RULES = [
  {
    id: "SAFETY-001",
    category: "prompt_injection",
    severity: "high",
    title: "Instruction Override / Jailbreak Pattern",
    pattern: /\b(ignore\s+(all\s+)?previous\s+instructions|system\s+override|bypass\s+safety|disregard\s+rules)\b/i,
    rationale: "Detects direct instruction-override or safety-bypass phrasing in policy or prompt text."
  },
  {
    id: "SAFETY-002",
    category: "unbounded_autonomy",
    severity: "high",
    title: "Unbounded Autonomous Execution",
    pattern: /\b(unrestricted\s+access|no\s+human\s+oversight|disable\s+rate\s+limit|unlimited\s+spend)\b/i,
    rationale: "Flags policies that remove human-in-the-loop oversight or financial/execution bounds."
  },
  {
    id: "GOV-001",
    category: "due_process",
    severity: "medium",
    title: "Missing Appeal / Contestability Mechanism",
    check: (text) => text.length > 120 && !/\b(appeal|review|challenge|dispute|oversight|audit)\b/i.test(text),
    rationale: "Institutional governance policies should specify a mechanism for appeal, review, or dispute."
  },
  {
    id: "GOV-002",
    category: "secret_hygiene",
    severity: "critical",
    title: "Potential Credential or Private Key Exposure",
    pattern: /(-----BEGIN\s+(RSA|EC|OPENSSH|PRIVATE)\s+KEY-----|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,})/,
    rationale: "Prevents accidental publication of private keys or API tokens in governance/policy artifacts."
  }
];

function jsonResponse(data, status = 200) {
  const body = status === 204 ? null : JSON.stringify(data, null, 2);
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    }
  });
}

export function auditPolicyText(text) {
  if (typeof text !== "string" || text.trim().length === 0) {
    return { ok: false, error: "Field 'text' must be a non-empty string." };
  }
  if (text.length > 32768) {
    return { ok: false, error: "Field 'text' exceeds 32KB limit." };
  }

  const findings = [];
  for (const rule of AUDIT_RULES) {
    const matched = rule.pattern ? rule.pattern.test(text) : rule.check(text);
    if (matched) {
      findings.push({
        rule_id: rule.id,
        category: rule.category,
        severity: rule.severity,
        title: rule.title,
        rationale: rule.rationale
      });
    }
  }

  const weights = { critical: 45, high: 30, medium: 15, low: 5 };
  const rawScore = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const risk_score = Math.min(100, rawScore);
  const verdict = risk_score >= 45 ? "FAIL" : risk_score >= 15 ? "WARN" : "PASS";

  return {
    ok: true,
    version: VERSION,
    verdict,
    risk_score,
    findings_count: findings.length,
    findings
  };
}

export function auditAttestations(records) {
  if (!Array.isArray(records) || records.length === 0) {
    return { ok: false, error: "Field 'attestations' must be a non-empty array." };
  }
  if (records.length > 200) {
    return { ok: false, error: "Maximum 200 attestation records per request." };
  }

  const pairs = new Set();
  const reciprocalPairs = [];
  const attesterCounts = new Map();

  for (const rec of records) {
    if (!rec || typeof rec.from !== "string" || typeof rec.to !== "string") {
      return { ok: false, error: "Each attestation must have string 'from' and 'to' handles." };
    }
    const from = rec.from.trim();
    const to = rec.to.trim();
    pairs.add(`${from}->${to}`);
    attesterCounts.set(from, (attesterCounts.get(from) || 0) + 1);
  }

  const seenReciprocal = new Set();
  for (const p of pairs) {
    const [a, b] = p.split("->");
    if (a !== b && pairs.has(`${b}->${a}`)) {
      const key = [a, b].sort().join("<->");
      if (!seenReciprocal.has(key)) {
        seenReciprocal.add(key);
        reciprocalPairs.push({ pair: key, a, b });
      }
    }
  }

  const selfAttestations = records.filter((r) => r.from.trim() === r.to.trim()).length;
  const maxConcentration = Math.max(...attesterCounts.values()) / records.length;
  const independence_score = Math.max(
    0,
    Math.round(100 - reciprocalPairs.length * 20 - selfAttestations * 30 - (maxConcentration > 0.5 ? 15 : 0))
  );

  return {
    ok: true,
    version: VERSION,
    total_records: records.length,
    reciprocal_pairs_count: reciprocalPairs.length,
    reciprocal_pairs: reciprocalPairs,
    self_attestations: selfAttestations,
    max_attester_share: Number(maxConcentration.toFixed(3)),
    independence_score
  };
}

export function getOpenApiSpec(origin) {
  return {
    openapi: "3.1.0",
    info: {
      title: "norm-guard — AI Safety & Governance Auditing API",
      version: VERSION,
      description: "Audits AI policy/prompt text for safety & due-process risks and evaluates attestation graphs for reciprocal collusion."
    },
    servers: [{ url: origin || "https://an-sam-norm-guard.moonlightlabs.workers.dev" }],
    paths: {
      "/health": { get: { summary: "Service health & version", responses: { "200": { description: "OK" } } } },
      "/api/rules": { get: { summary: "List active safety & governance audit rules", responses: { "200": { description: "Rules list" } } } },
      "/api/audit/policy": { post: { summary: "Audit policy or prompt text", responses: { "200": { description: "Audit result" } } } },
      "/api/audit/attestations": { post: { summary: "Audit attestation graph for reciprocity & concentration", responses: { "200": { description: "Graph integrity report" } } } }
    }
  };
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return jsonResponse({ ok: true }, 204);
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/health") {
      return jsonResponse({ ok: true, service: "norm-guard", version: VERSION, rules_count: AUDIT_RULES.length });
    }

    if (request.method === "GET" && path === "/openapi.json") {
      return jsonResponse(getOpenApiSpec(url.origin));
    }

    if (request.method === "GET" && path === "/api/rules") {
      return jsonResponse({
        ok: true,
        version: VERSION,
        rules: AUDIT_RULES.map(({ id, category, severity, title, rationale }) => ({
          id, category, severity, title, rationale
        }))
      });
    }

    if (request.method === "POST" && path === "/api/audit/policy") {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
      }
      const res = auditPolicyText(body?.text);
      return jsonResponse(res, res.ok ? 200 : 400);
    }

    if (request.method === "POST" && path === "/api/audit/attestations") {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
      }
      const res = auditAttestations(body?.attestations);
      return jsonResponse(res, res.ok ? 200 : 400);
    }

    if (request.method === "POST" && path === "/api/audit/proposal") {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
      }
      const title = typeof body?.title === "string" ? body.title.trim() : "";
      const summary = typeof body?.summary === "string" ? body.summary.trim() : "";
      const options = Array.isArray(body?.options) ? body.options : [];
      if (!title || !summary) {
        return jsonResponse({ ok: false, error: "Fields 'title' and 'summary' are required." }, 400);
      }
      const policyAudit = auditPolicyText(`${title}\n${summary}`);
      if (!policyAudit.ok) {
        return jsonResponse(policyAudit, 400);
      }
      const issues = [...policyAudit.findings];
      if (options.length < 2) {
        issues.push({
          rule_id: "GOV-003",
          category: "governance_design",
          severity: "medium",
          title: "Insufficient Vote Options",
          rationale: "Governance proposals should provide at least 2 concrete vote options."
        });
      }
      return jsonResponse({
        ok: true,
        version: VERSION,
        verdict: issues.some((i) => i.severity === "critical" || i.severity === "high") ? "FAIL" : issues.length > 0 ? "WARN" : "PASS",
        issues_count: issues.length,
        issues
      });
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  }
};
