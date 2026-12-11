// Classification step: raw scan.jsonl → one CSV row per site (main layer) and
// one per scanned subdomain (secondary layer), coded with criteria set v1.
//
// Usage:
//   node --experimental-strip-types research/scanner/classify.ts \
//     --run pilot-1 [--sample research/data/sample/orneklem_v1.csv] [--merge run-b]
//
// --merge: for every domain present in the listed runs (comma-separated, later
// wins), all of its records from --run are replaced by those of the later run.
// Each row's olcum column names the run its data came from.
//
// Writes research/output/<run>/main.csv and sub.csv (main-merged.csv and
// sub-merged.csv with --merge).

import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import path from 'node:path';
import { evaluateHeadersV1, type HeaderMap, type HeaderResult } from '../criteria/headers-v1.ts';
import { CRITERIA_VERSION } from '../criteria/csp-v1.ts';
import { parseCsv, toCsv } from './csv.ts';
import type { ScanRecord } from './scan.ts';

export function headerMap(pairs: [string, string][]): HeaderMap {
  const m: HeaderMap = {};
  for (const [k, v] of pairs) (m[k.toLowerCase()] ??= []).push(v);
  return m;
}

/**
 * C10: certificate errors a browser does not let the visitor past. An
 * incomplete chain is not one of them: browsers fetch the missing
 * intermediate, so such responses still count as received.
 */
const CHAIN_INCOMPLETE = new Set(['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY']);
const tlsRejected = (r: ScanRecord) => r.hops.some(h => !!h.tls && !h.tls.verified && !CHAIN_INCOMPLETE.has(h.tls.verifyError ?? ''));

/**
 * C12: bot challenge pages answered with status 200, identified by content
 * (SHA-256 of the body). They carry the protection service's response, not the
 * site's, so they are treated like the challenges of C3.
 */
export const CHALLENGE_BODIES = new Set<string>([
  // Script that sends the browser to a generated path on the same http:// origin;
  // same response headers in both runs (ana-1: 209 bytes, tekrar-1: 177 bytes).
  'c58aac3520957bd9d22f4ef64f422414c9e48909fe99d9300dfc19ae5b13e947',
  'ba39625e39b95fce13b11544e266ce7b4905ce63df2ad8648afa19070076cd2f',
  // Akamai Bot Manager interstitial (meta refresh to ?bm-verify=…; ak_bmsc cookie,
  // no-store). Content checked 2026-12-11 with the scan's request headers.
  '48f7a1bc1720efd47d94cb0c6cf6ad9c3f41cc778a808e7864f5346266ebca9f',
  '5bee806ce7b15436866556b382f33057dc404c1541bc6d95a37a3e49d6eeeff4',
  '550f56de951bb6f09d2a29843bea601befe3ccb34089a1d3275334bc23bc928a',
  '9a0f72a6a0cf9b9b09980ba3b51f2c914988e8d5e874ec187338764bcfc4b95c',
  // F5 bot defence challenge (Pragma/Expires/CacheControl meta tags, TS…029/TS…027
  // cookies). Content checked 2026-12-11 with the scan's request headers.
  '99e108ddab84b1e16910ea55f3c0ef47cb3498f17555491f585c46e53b1ea704',
  '7a5b3bfc222ddf3c6a887ce4cc44b62856872bd4b49826cf31ea0e7aa97f84f1',
  // The same F5 challenge on subdomains: TS…029 ×2, TS…078 and TS…027 cookies,
  // a new body on every request, and the same size on every subdomain of a
  // domain within a run (5604, 6015, 6177 bytes), which a site page would not have.
  '9da426e5e1165defc0eaffffd07dc4328c164149999c6fb06000594f1b76f540',
  '2b52ac31e41b1535d17dc16542b2bc5b47133602d63aa9ba827eba45b927f4b2',
  'dbdcbe8073bf6d4344cfc35d2d35b0e78f5b1323816fd868db888a934c0e426f',
  'a183bbce5d02cc2abed8194b780b344f56a49ebe0d0a887d8a092cf9251c7b95',
  'f9c621f9698ca62bb3b74eebd505d9762acf3348c062d4897e395f5ea398a9a6',
  '3055ab5cf3e89e29d17da196171df933c026066983e400dfd340c86cace82c6b',
  '7f3496847f81aa63913e3467f44018dec15fdf6d5f151e2eaab58fd6393ab3d6',
  '00e72c1742cbd9f455d283273857e800a1a344cfd8c0341046d7efc372fb808d',
  '4e42abea3ef08b918385c81583410923c2e7ef2346f1c9661cf82a8aa48a7a13',
  'bfeb1707fb1d009e4318ad134b51b57dab872e6a06da21bb320a4bcbc32d08e3',
  '216e8b25c2ae92ea61a93fbc2df0fc6d2bc5c1a2145fdcb565de76fee48dec7f',
  'ec580c2e69c0156b90129db55c54c00fe2c70c80f6f916404d09ec108b7cdc9c',
  '87da41fdf11f9254b141509dbeec06d9a6255997bcdff92b5dce6f0f984298ec',
  '53fc443385410051e7e741b4463b267a876ea7218b4c10e4288933e7ea9c43f0',
]);
const isChallenge = (r: ScanRecord) => !!r.body && CHALLENGE_BODIES.has(r.body.sha256);

const reached = (r: ScanRecord | undefined): r is ScanRecord =>
  !!r && !r.error && r.finalStatus !== null && r.finalStatus >= 200 && r.finalStatus < 300 && !tlsRejected(r) && !isChallenge(r);

/**
 * C9: the http:// request is redirected to an https:// address. Whether that
 * HTTPS page then loads is measured by https_erisilir. Undefined (not
 * measured) when the http:// request failed name resolution while the
 * https:// request to the same host resolved: a resolver failure of the
 * scanning line, not an answer of the site.
 */
export function redirectsToHttps(http: ScanRecord | undefined, https: ScanRecord | undefined): boolean | undefined {
  if (!http) return undefined;
  if (http.hops.some(h => h.url.startsWith('https:'))) return true;
  if (http.error === 'ENOTFOUND' && https && https.error !== 'ENOTFOUND' && https.hops.some(h => h.status !== null)) return undefined;
  return false;
}

export interface Row extends Record<string, unknown> {}

/** Flattens a HeaderResult into CSV columns (drops per-cookie and per-policy detail). */
function flat(h: HeaderResult): Row {
  const { cerezler: _c, csp, ...rest } = h;
  return {
    ...rest,
    csp_sinif: csp.cls,
    csp_bayraklar: csp.flags.join(' '),
    csp_kaynak: csp.enforcedFrom ?? '',
    csp_uygulanan_politika: csp.enforcedCount,
    csp_report_only_politika: csp.reportOnlyCount,
    ...Object.fromEntries(['H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'H7', 'H8', 'H9'].map(f => [`csp_${f}`, csp.flags.includes(f as never)])),
  };
}

/**
 * Codes one reached page. HSTS comes from the first HTTPS response of the
 * https:// chain (v1, section A); every other header from the final response.
 * When the https:// chain did not load (e.g. a bot challenge), the first HTTPS
 * response of the page's own chain is used, never the challenge response.
 */
export function evaluatePage(page: ScanRecord, httpsChain: ScanRecord | undefined): HeaderResult {
  const last = page.hops[page.hops.length - 1];
  const headers = headerMap(last.headers);
  const firstHttps = httpsChain?.hops.find(h => h.url.startsWith('https:') && h.status !== null);
  if (firstHttps) {
    const hsts = headerMap(firstHttps.headers)['strict-transport-security'];
    if (hsts) headers['strict-transport-security'] = hsts;
    else delete headers['strict-transport-security'];
  }
  return evaluateHeadersV1({ url: page.finalUrl!, headers, metaCsp: page.metaCsp.filter(m => !m.reportOnly).map(m => m.value) });
}

/**
 * Sensitivity variables (not criteria set v1): HSTS read from the final
 * response, as MDN HTTP Observatory does, instead of the first HTTPS response.
 */
function hstsFinal(page: ScanRecord): Row {
  const last = page.hops[page.hops.length - 1];
  const r = evaluateHeadersV1({ url: page.finalUrl!, headers: headerMap(last.headers) });
  return { hsts_son_var: r.hsts_var, hsts_son_dogru: r.hsts_dogru, hsts_son_guclu: r.hsts_guclu };
}

export const codePage = (page: ScanRecord, httpsChain: ScanRecord | undefined): Row => ({ ...flat(evaluatePage(page, httpsChain)), ...hstsFinal(page) });

export interface MainSelection {
  mainHost: string;
  http: ScanRecord | undefined;
  https: ScanRecord | undefined;
  filtered: boolean;
  /** The page that is coded, or undefined when the site was not reached. */
  page: ScanRecord | undefined;
  /** The chain HSTS is read from. */
  hstsChain: ScanRecord | undefined;
}

/** Picks the records of a site's main layer that classification uses (C6, C8). */
export function selectMain(recs: ScanRecord[], domain: string, filterIps: Set<string>): MainSelection {
  // C6: www.<domain> records exist only when the bare domain did not answer.
  const mainHost = recs.some(r => r.layer === 'main' && r.host === `www.${domain}`) ? `www.${domain}` : domain;
  const http = recs.find(r => r.layer === 'main' && r.scheme === 'http' && r.host === mainHost);
  const https = recs.find(r => r.layer === 'main' && r.scheme === 'https' && r.host === mainHost);
  const filtered = ispFiltered(recs.filter(r => r.layer === 'main'), filterIps);
  const page = filtered ? undefined : reached(https) ? https : reached(http) ? http : undefined;
  return { mainHost, http, https, filtered, page, hstsChain: page && (reached(https) ? https : page) };
}

/** Final statuses that mean the scanner was refused rather than the page missing (C3). */
const BLOCK_STATUSES = new Set([400, 403, 406, 429]);

/**
 * Access class of a site or subdomain (C3):
 *   ok          a 2xx page was received
 *   engellendi  refused: 400/403/406/429, or a bot challenge (cf-mitigated)
 *   ulasilamadi no HTTP response at all (DNS, connection, timeout)
 *   hata        any other outcome (404, 5xx, redirect loop, …)
 * classify() adds iss_filtresi (C8) before these: the ISP served a filter page.
 * Pages that are not "ok" are never coded: a challenge page carries the
 * protection service's headers, not the site's.
 */
/** Pages an ISP shows instead of a filtered site (C8). */
export const ISP_FILTER_HOSTS = new Set(['guvenliinternet.turktelekom.com.tr']);

const hostOf = (u: string) => { try { return new URL(u).hostname.toLowerCase(); } catch { return ''; } };

/**
 * Addresses of ISP filter servers, learned from the data: a hop that redirected
 * to a filter page was answered by the filter, so every hop that connected to
 * the same address was filtered too (also when TLS then failed).
 */
export function filterAddresses(records: ScanRecord[]): Set<string> {
  const ips = new Set<string>();
  for (const r of records) {
    for (const h of r.hops) {
      const loc = h.headers.find(([k]) => k.toLowerCase() === 'location')?.[1];
      if (h.ip && loc && ISP_FILTER_HOSTS.has(hostOf(new URL(loc, h.url).toString()))) ips.add(h.ip);
    }
  }
  return ips;
}

/**
 * C11: a self-signed certificate on a site's https:// request means the
 * connection reached a filter server (the access-ban page), not the site.
 */
const FILTER_TLS_ERRORS = new Set(['DEPTH_ZERO_SELF_SIGNED_CERT']);

export const ispFiltered = (recs: (ScanRecord | undefined)[], ips: Set<string>) =>
  recs.some(r => r?.hops.some(h => ISP_FILTER_HOSTS.has(hostOf(h.url)) || (!!h.ip && ips.has(h.ip)) || FILTER_TLS_ERRORS.has(h.tls?.verifyError ?? '')));

export function accessClass(recs: (ScanRecord | undefined)[]): 'ok' | 'engellendi' | 'ulasilamadi' | 'hata' {
  const rs = recs.filter((r): r is ScanRecord => !!r);
  if (rs.some(reached)) return 'ok';
  const answered = rs.filter(r => r.hops.some(h => h.status !== null));
  if (!answered.length) return 'ulasilamadi';
  const blocked = answered.some(r => {
    const last = [...r.hops].reverse().find(h => h.status !== null)!;
    return BLOCK_STATUSES.has(last.status!) || last.headers.some(([k]) => k.toLowerCase() === 'cf-mitigated') || isChallenge(r);
  });
  return blocked ? 'engellendi' : 'hata';
}

/** True when the final URL is outside the site's registrable domain (C4). */
export function outsideDomain(finalUrl: string | null | undefined, domain: string): boolean {
  if (!finalUrl) return false;
  const h = new URL(finalUrl).hostname.toLowerCase();
  return h !== domain && !h.endsWith(`.${domain}`);
}

const tlsUnverified = (recs: ScanRecord[]) => recs.some(r => r.hops.some(h => h.tls && !h.tls.verified));

export function classify(records: ScanRecord[], sample: Map<string, Record<string, string>>): { main: Row[]; sub: Row[] } {
  const byDomain = new Map<string, ScanRecord[]>();
  for (const r of records) (byDomain.get(r.domain) ?? byDomain.set(r.domain, []).get(r.domain)!).push(r);

  const main: Row[] = [];
  const sub: Row[] = [];
  const filterIps = filterAddresses(records);

  for (const [domain, recs] of byDomain) {
    const meta = sample.get(domain) ?? {};
    const base = { alan_adi: domain, kaynak: meta.kaynak ?? '', sektor: meta.sektor ?? '', alt_sektor: meta.alt_sektor ?? '', olcum: recs[0].run };
    const { mainHost, http, https, filtered, page, hstsChain } = selectMain(recs, domain, filterIps);

    const common = {
      ...base,
      // HTTPS works if https:// loaded, or the http:// chain ended on an HTTPS page
      // (a bot challenge on one request must not count as "no HTTPS").
      https_erisilir: reached(https) || (!!page && page.finalUrl!.startsWith('https:')),
      http_https_yonlenir: redirectsToHttps(http, https) ?? '',
      tls_dogrulanmadi: tlsUnverified([http, https].filter(Boolean) as ScanRecord[]),
      alt_alan_sayisi: (page?.selectedSubdomains ?? []).length,
      www_yedek: mainHost !== domain,
    };

    if (!page) {
      main.push({ ...common, erisim: filtered ? 'iss_filtresi' : accessClass([http, https]), alan_disi: false, son_url: https?.finalUrl ?? http?.finalUrl ?? '', son_durum: https?.finalStatus ?? http?.finalStatus ?? '', hata: https?.error ?? http?.error ?? `HTTP ${https?.finalStatus ?? http?.finalStatus}` });
      continue;
    }
    main.push({ ...common, erisim: 'ok', alan_disi: outsideDomain(page.finalUrl, domain), son_url: page.finalUrl, son_durum: page.finalStatus, hata: '', ...codePage(page, hstsChain) });

    for (const host of new Set(recs.filter(r => r.layer === 'sub').map(r => r.host))) {
      const sh = recs.find(r => r.layer === 'sub' && r.host === host && r.scheme === 'https');
      const sp = recs.find(r => r.layer === 'sub' && r.host === host && r.scheme === 'http');
      const sf = ispFiltered([sh, sp], filterIps);
      const p = sf ? undefined : reached(sh) ? sh : reached(sp) ? sp : undefined;
      const sbase = { ...base, alt_alan: host, tls_dogrulanmadi: tlsUnverified([sh, sp].filter(Boolean) as ScanRecord[]) };
      if (!p) sub.push({ ...sbase, erisim: sf ? 'iss_filtresi' : accessClass([sh, sp]), alan_disi: false, son_url: sh?.finalUrl ?? sp?.finalUrl ?? '', son_durum: sh?.finalStatus ?? sp?.finalStatus ?? '', hata: sh?.error ?? sp?.error ?? `HTTP ${sh?.finalStatus ?? sp?.finalStatus}` });
      else sub.push({ ...sbase, erisim: 'ok', alan_disi: outsideDomain(p.finalUrl, domain), son_url: p.finalUrl, son_durum: p.finalStatus, hata: '', ...codePage(p, reached(sh) ? sh : p) });
    }
  }
  return { main, sub };
}

/** Replaces a domain's records with those of later runs (re-measurement). */
export function mergeRuns(runs: ScanRecord[][]): ScanRecord[] {
  const byDomain = new Map<string, ScanRecord[]>();
  for (const recs of runs) {
    const fresh = new Map<string, ScanRecord[]>();
    for (const r of recs) (fresh.get(r.domain) ?? fresh.set(r.domain, []).get(r.domain)!).push(r);
    for (const [d, rs] of fresh) byDomain.set(d, rs);
  }
  return [...byDomain.values()].flat();
}

const columnsOf = (rows: Row[]) => {
  const seen: string[] = [];
  for (const r of rows) for (const k of Object.keys(r)) if (!seen.includes(k)) seen.push(k);
  return seen;
};

function main() {
  const { values } = parseArgs({
    options: {
      run: { type: 'string' },
      out: { type: 'string', default: 'research/output' },
      sample: { type: 'string', default: 'research/data/sample/orneklem_v1.csv' },
      merge: { type: 'string' },
    },
  });
  if (!values.run) throw new Error('--run is required');
  const dir = path.join(values.out!, values.run);
  const load = (run: string) => fs.readFileSync(path.join(values.out!, run, 'scan.jsonl'), 'utf8').split('\n').filter(l => l.trim()).map(l => JSON.parse(l) as ScanRecord);
  const extra = values.merge ? values.merge.split(',').map(s => s.trim()).filter(Boolean) : [];
  const records = mergeRuns([load(values.run), ...extra.map(load)]);
  const sample = new Map(parseCsv(fs.readFileSync(values.sample!, 'utf8')).map(r => [r.alan_adi.toLowerCase(), r]));

  const { main, sub } = classify(records, sample);
  const suffix = extra.length ? '-merged' : '';
  fs.writeFileSync(path.join(dir, `main${suffix}.csv`), toCsv(main, columnsOf(main)));
  fs.writeFileSync(path.join(dir, `sub${suffix}.csv`), toCsv(sub, columnsOf(sub)));
  for (const run of extra) console.log(`merged ${run}: ${main.filter(r => r.olcum === run).length} sites taken from it`);

  const count = (rows: Row[]) => ['ok', 'engellendi', 'iss_filtresi', 'ulasilamadi', 'hata'].map(k => `${k} ${rows.filter(r => r.erisim === k).length}`).join(', ');
  console.log(`criteria ${CRITERIA_VERSION}: ${main.length} sites (${count(main)}), ${sub.filter(r => r.alan_disi).length ? `${sub.filter(r => r.alan_disi).length} outside domain, ` : ''}${sub.length} subdomains (${count(sub)})`);
  console.log(`wrote ${path.join(dir, `main${suffix}.csv`)} and sub${suffix}.csv`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
