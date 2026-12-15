/**
 * TAVARDT Security & Perimeter Audit Action
 * https://tools.tavardt.com/
 */

const dns = require('dns').promises;
const fs = require('fs');

function getRootDomain(domain) {
  const parts = domain.split('.').filter(Boolean);
  if (parts.length <= 2) return domain;
  const twoPartTlds = new Set(['co.uk', 'org.uk', 'com.br', 'com.au', 'co.nz', 'com.mx', 'co.jp']);
  const lastTwo = parts.slice(-2).join('.');
  if (twoPartTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function isRealEnvLeak(contentType, bodyText) {
  const ct = (contentType || '').toLowerCase();
  const sample = (bodyText || '').slice(0, 4096);
  if (ct.includes('text/html') || /^\s*(<!doctype|<html)/i.test(sample)) {
    return false;
  }
  return /(^|\n)\s*(DB_PASSWORD|AWS_SECRET_ACCESS_KEY|APP_KEY|DATABASE_URL|API_KEY|SECRET_KEY|STRIPE_SECRET)\s*=/i.test(sample);
}

async function resolveDmarcTxt(domain) {
  try {
    const records = await dns.resolveTxt(`_dmarc.${domain}`);
    const match = records.flat().find(r => r.startsWith('v=DMARC1'));
    if (match) return match;
  } catch {}

  try {
    const dohRes = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(`_dmarc.${domain}`)}&type=TXT`, {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.timeout(6000),
    });
    if (dohRes.ok) {
      const json = await dohRes.json();
      const answers = Array.isArray(json.Answer) ? json.Answer : [];
      for (const ans of answers) {
        const cleaned = String(ans.data || '').replace(/^"|"$/g, '').replace(/"\s*"/g, '');
        if (cleaned.startsWith('v=DMARC1')) return cleaned;
      }
    }
  } catch {}

  return null;
}

async function auditTarget(rawTarget) {
  const cleanDomain = rawTarget.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').trim();
  const targetUrl = `https://${cleanDomain}`;

  const results = {
    domain: cleanDomain,
    headers: [],
    dmarc: false,
    dmarcRecord: null,
    dmarcDomain: null,
    envExposed: false,
    score: 100,
    criticalCount: 0,
  };

  // 1. Check HTTP Security Headers (following redirects)
  try {
    const res = await fetch(targetUrl, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(10000),
      headers: { 'User-Agent': 'TAVARDT-SecurityAuditAction/1.1' },
    });

    const requiredHeaders = [
      { name: 'strict-transport-security', label: 'HSTS Enforcement', points: 25 },
      { name: 'content-security-policy', label: 'Content Security Policy (CSP)', points: 25 },
      { name: 'x-frame-options', label: 'Anti-Clickjacking (X-Frame-Options)', points: 20 },
      { name: 'x-content-type-options', label: 'MIME Sniffing Defense', points: 15 },
      { name: 'referrer-policy', label: 'Strict Referrer Policy', points: 15 },
    ];

    for (const h of requiredHeaders) {
      const present = res.headers.has(h.name);
      results.headers.push({ name: h.label, present });
      if (!present) results.score -= h.points;
    }
  } catch (err) {
    console.warn(`Could not connect to ${targetUrl}: ${err.message}`);
    results.score -= 40;
  }

  // 2. Check DMARC DNS Record (exact domain, then RFC 7489 organizational domain fallback)
  const rootDomain = getRootDomain(cleanDomain);
  let dmarcRecord = await resolveDmarcTxt(cleanDomain);
  let dmarcDomain = cleanDomain;
  if (!dmarcRecord && rootDomain !== cleanDomain) {
    dmarcRecord = await resolveDmarcTxt(rootDomain);
    dmarcDomain = rootDomain;
  }

  if (dmarcRecord) {
    results.dmarc = true;
    results.dmarcRecord = dmarcRecord;
    results.dmarcDomain = dmarcDomain;
  } else {
    results.criticalCount += 1;
    results.score = Math.max(0, results.score - 30);
  }

  // 3. Check .env Exposure (with real content validation to prevent SPA 200 false positives)
  try {
    const envRes = await fetch(`${targetUrl}/.env`, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(8000),
      headers: { 'User-Agent': 'TAVARDT-SecurityAuditAction/1.1' },
    });

    if (envRes.status === 200) {
      const body = await envRes.text();
      if (isRealEnvLeak(envRes.headers.get('content-type'), body)) {
        results.envExposed = true;
        results.criticalCount += 1;
        results.score = 0;
      }
    }
  } catch {}

  results.score = Math.max(0, Math.min(100, results.score));
  return results;
}

async function run() {
  const rawTarget = process.env['INPUT_TARGET-URL'] || process.env['INPUT_TARGET_URL'] || process.argv[2];
  const failOnCritical = (process.env['INPUT_FAIL-ON-CRITICAL'] || process.env['INPUT_FAIL_ON_CRITICAL'] || 'false').toLowerCase() === 'true';

  if (!rawTarget) {
    console.error('Target URL is required.');
    process.exit(1);
  }

  console.log(`Starting TAVARDT Security Audit on: ${rawTarget}`);
  const results = await auditTarget(rawTarget);

  console.log(`\nAudit Complete! Score: ${results.score}/100 | Critical Alerts: ${results.criticalCount}`);

  // Write GitHub Action Outputs
  const outputFile = process.env.GITHUB_OUTPUT;
  if (outputFile) {
    fs.appendFileSync(outputFile, `audit-score=${results.score}\ncritical-alerts=${results.criticalCount}\n`, 'utf-8');
  }

  // Generate GitHub Step Summary
  const summaryFile = process.env.GITHUB_STEP_SUMMARY;
  if (summaryFile) {
    let md = `## TAVARDT Security Verification Report for \`${results.domain}\`\n\n`;
    md += `**Overall Security Score:** **${results.score}/100** | **Critical Issues:** **${results.criticalCount}**\n\n`;

    md += `### HTTP Security Headers\n\n`;
    md += `| Technical Header | Status |\n|---|---|\n`;
    for (const h of results.headers) {
      md += `| ${h.name} | ${h.present ? 'PASSED' : 'MISSING (Action Required)'} |\n`;
    }

    md += `\n### Identity & Perimeter Defense\n\n`;
    md += `* **DMARC Record:** ${results.dmarc ? `Configured on \`${results.dmarcDomain}\` (\`${results.dmarcRecord}\`)` : 'CRITICAL: Record missing. Domain is vulnerable to email spoofing.'}\n`;
    md += `* **Environment File Protection (.env):** ${results.envExposed ? 'CRITICAL EXPOSURE: Publicly accessible .env file detected!' : 'Protected'}\n\n`;
    md += `\n---\n\n`;
    md += `[Run Full Diagnostic Dossier on TAVARDT Tools](https://tools.tavardt.com/uk/) | [Request Professional Remediation from TAVARDT Engineering](https://ag.tavardt.com/uk/cybersecurity/)\n`;

    fs.appendFileSync(summaryFile, md, 'utf-8');
  }

  if (failOnCritical && results.criticalCount > 0) {
    console.error(`Failing workflow due to ${results.criticalCount} critical vulnerability(ies) detected.`);
    process.exit(1);
  }
}

if (require.main === module) {
  run().catch(err => {
    console.error(err);
    process.exit(1);
  });
}

module.exports = { auditTarget, getRootDomain, isRealEnvLeak };
