# research/

Measurement code for a study of HTTP security headers and Content Security Policy
(CSP) deployment on websites in Türkiye: how widely the headers are used and whether
the CSP policies actually protect against script injection.

## Türkçe özet

Bu klasör, "Türkiye’deki web sitelerinde HTTP güvenlik başlıklarının ve içerik güvenlik
politikası (CSP) uygulamalarının güncel durumunun ve etkinliğinin incelenmesi" başlıklı
dönem projesinde kullanılan ölçüm kodunu ve ölçütleri içermektedir. Site listesi, ham
taramalar ve sonuç dosyaları (`data/`, `output/`) depoya yüklenmemektedir.

### Başlık ölçütleri (ölçüt seti v1, `criteria/headers-v1.ts`)

| Gösterge | Ölçüt |
| --- | --- |
| HTTPS ile erişim | Ana sayfaya HTTPS üzerinden geçerli sertifikayla yanıt alınması |
| HTTP isteğinin HTTPS’e yönlendirilmesi | `http://` isteğinin bir `https://` adresine yönlendirilmesi |
| HSTS başlığı var | Başlığın kullanıcının yazdığı alan adının ilk HTTPS yanıtında bulunması |
| HSTS max-age en az 6 ay (doğru yapılandırma) | `max-age` ≥ 15 768 000 saniye |
| HSTS max-age en az 1 yıl ve includeSubDomains (önerilen yapılandırma) | `max-age` ≥ 31 536 000 saniye ve `includeSubDomains` |
| X-Frame-Options DENY veya SAMEORIGIN | Başlığın tüm değerleri aynı ve `DENY` ya da `SAMEORIGIN` |
| Tıklama korsanlığı koruması | X-Frame-Options doğru ya da CSP başlığında `*`, `https:` veya `http:` içermeyen `frame-ancestors` kuralı |
| X-Content-Type-Options nosniff | Başlık değerinin `nosniff` olması |
| Referrer-Policy güvenli değerde | Tarayıcının uyguladığı değerin `unsafe-url` ve `no-referrer-when-downgrade` dışında olması |

Her başlık için kullanım (`_var`) ve doğru yapılandırma (`_dogru`) ayrı ayrı kodlanmaktadır.

### CSP etkinlik sınıfları (`criteria/csp-v1.ts`)

Kurallar sırayla uygulanmakta, ilk uyan kural sınıfı belirlemektedir.

| Sınıf | Kural |
| --- | --- |
| Yok | Sitede CSP bulunmamaktadır |
| Uygulanmıyor | Yalnızca `Content-Security-Policy-Report-Only` bulunmaktadır |
| XSS kapsamı yok | Politikada `script-src` ve `default-src` kurallarının ikisi de yoktur |
| Atlatılabilir | Aşağıdaki H1, H2, H3 ya da H4 hatalarından biri bulunmaktadır |
| Etkili | Nonce ya da hash kullanılmakta, izin listesi yalnızca `'strict-dynamic'` ile birlikte bulunmakta, `object-src 'none'` ve `base-uri 'none'` ya da `'self'` tanımlıdır |
| Kısmen etkili | Diğer tüm politikalar |

### CSP yapılandırma hataları

| Kod | Hata |
| --- | --- |
| H1 | `unsafe-inline` nonce ya da hash olmadan kullanılmış |
| H2 | Joker karakter (`*`) ya da yalnızca şema (`https:` gibi) ile izin verilmiş |
| H3 | `data:` kaynağına izin verilmiş |
| H4 | Atlatma için kullanılabildiği bilinen alan adlarına izin verilmiş (Google CSP Evaluator’ın JSONP ve AngularJS listesi) |
| H5 | `object-src` kısıtlanmamış |
| H6 | `base-uri` kuralı tanımlanmamış |
| H7 | `unsafe-eval` kullanılmış |
| H8 | Yalnızca Report-Only politika gönderilmiş |
| H9 | Betikleri sınırlayan `script-src` ya da `default-src` kuralı yok |

`'strict-dynamic'` bulunan politikalarda tarayıcılar alan adı ve şema kaynaklarını dikkate
almadığı için H2, H3 ve H4 uygulanmamaktadır.

### Raporda kullanılan çıktılar

Dönem projesi raporunda yalnızca site sayıları ve yüzdeler kullanılmıştır. `analysis/analyze.py`
dosyasının ürettiği güven aralıkları, sektör farkı testleri ve McNemar testi raporda
kullanılmamıştır. CSP sınıflandırması,
uygulanan CSP politikası bulunan 139 ana sayfanın tamamında Google CSP Evaluator ile, diğer
başlıklar ise 30 sitelik bir doğrulama örnekleminde MDN HTTP Observatory ile karşılaştırılmıştır
(`validation/`).

### Ölçüt sürümü

`criteria/` klasörü, veri toplanmadan önce 17 Ekim 2026’da dondurulan ölçüt seti v1’i
uygulamaktadır. Sonraki her değişiklik tarihi ve gerekçesiyle aşağıda listelenmiştir.
Çalışmada HeaderLab’in A–F notu değil, kural tabanlı sınıflar raporlanmaktadır.

### Ölçüt değişiklikleri

| Tarih | Değişiklik | Gerekçe |
| --- | --- | --- |
| 2026-10-17 | v1 donduruldu | Veri toplanmadan önce |
| 2026-10-19 | C1: `'strict-dynamic'` bulunan politikalarda `data:` H3 hatası sayılmaz | Tarayıcılar `'strict-dynamic'` altında şema kaynaklarını dikkate almaz. v1 bunu `*`, `https:`, `http:` ve riskli alan adları için zaten belirtiyordu |
| 2026-10-19 | C2: Betik kuralı yalnızca `'none'` olan politika *etkili* sınıfının “nonce ya da hash” koşulunu karşılar | Bu politikada hiçbir betik çalışamaz |
| 2026-10-25 | C3: Erişim sınıfları `ok`, `engellendi` (400, 403, 406, 429 ya da bot doğrulama sayfası), `ulasilamadi` (yanıt yok) ve `hata` olarak ayrıldı. Yalnızca `ok` sayfalar kodlanır, koruma hiçbir zaman aşılmaya çalışılmaz | Pilot taramada bot doğrulama sayfalarının koruma hizmetinin kendi başlıklarıyla döndüğü görüldü |
| 2026-10-25 | C4: Son adresi sitenin kayıtlı alan adı dışında kalan sayfa `alan_disi` olarak işaretlenir. Bu alt alan adları alt alan adı oranlarına katılmaz | Pilot taramada bir alt alan adı başka bir alan adına yönlendi |
| 2026-10-25 | C5: Ana taramadan sonra ana sayfa erişimi `ok` olmayan, bir alt alan adında ağ düzeyinde hata alan ya da ISS filtre sayfasına yönlendirilen siteler bir kez daha ölçülür (`--only-file`). İkinci ölçüm esas alınır (`classify --merge`) | Ana taramada yaklaşık 10 dakika süren ad çözümleme (DNS) hataları |
| 2026-10-25 | C6: Alan adı iki şemada da HTTP yanıtı vermezse `www.<alan adı>` ölçülür (`www_yedek`) | Bazı sitelerin yalın alan adı için DNS kaydı yok. Örneklem `www` içeren CrUX kaynaklarından geliyor |
| 2026-10-25 | C7: Bir yönlendirme zincirinde ayarlanan çerezler aynı zincirin sonraki isteklerinde gönderilir (Domain ve Secure dikkate alınır, zincirler arasında çerez tutulmaz) | DDoS korumaları çerez ayarlayıp aynı adrese yönlendiriyor. Çerez gönderilmezse zincir döngüye giriyor |
| 2026-10-25 | C8: ISS filtre sayfasıyla yanıt verdiğinde ya da istek bu sayfayı sunan adrese bağlandığında erişim sınıfı `iss_filtresi` olur, sayfa kodlanmaz | Ana taramada tarama hattının ISS’si bazı siteleri filtreliyordu |
| 2026-10-25 | Sonucu C6–C8 ile değişebilecek siteler bir kez daha ölçüldü (`ana-1c`) ve `ana-1b`’den sonra birleştirildi | C6–C8’i yalnızca etkilenen sitelere uygulamak |
| 2026-10-25 | Tarama aracı Chrome’un sayfa açma istek başlıklarını (`Sec-Fetch-*`, `Upgrade-Insecure-Requests`) gönderir. User-Agent yine tarama aracını belirtir | Ziyaretçinin aldığı yanıtı ölçmek |
| 2026-12-11 | C9: `http://` isteği bir `https://` adresine yönlendirildiğinde `http_https_yonlenir` doğru kabul edilir. HTTPS sayfasının ardından açılıp açılmadığı `https_erisilir` ile ölçülür. Yalnızca `http://` isteğinde ad çözümleme hatası alınırsa gösterge boş bırakılır (ölçülemedi) | Ana taramanın gözden geçirilmesi. Altı site HTTPS’e yönlendirdiği halde zincirdeki HTTPS adımı hata vermiş, birkaç saniye sonra yapılan doğrudan HTTPS isteği ise başarılı olmuştu (doğrulama örneklemindeki bir site için MDN HTTP Observatory de aynı sonucu veriyor). İki site C5’teki ad çözümleme hatası aralığına denk geldi |
| 2026-12-11 | C10: Tarayıcının kabul etmediği bir sertifikayla (süresi dolmuş, kendinden imzalı ya da alan adıyla uyuşmayan) alınan yanıt sayfa sayılmaz. Eksik ara sertifika durumunda yanıt sayılmaya devam eder, çünkü tarayıcılar eksik ara sertifikayı kendileri tamamlar | Gözden geçirme. Süresi dolmuş bir sertifika nedeniyle bir barındırma paneli giriş sayfası sitenin HTTPS ana sayfası olarak kodlanmıştı. Bir site, sertifikası uyuşmayan bir adres üzerinden ilgisiz bir alan adına yönleniyordu |
| 2026-12-11 | C11: Sitenin `https://` isteğinde kendinden imzalı sertifika alınırsa site `iss_filtresi` olarak işaretlenir | Gözden geçirme. Bir site HTTPS’te kendinden imzalı sertifika, HTTP’de erişim engeli sayfası döndürmüştü ve engel sayfası site gibi kodlanmıştı |
| 2026-12-11 | C12: 200 durum koduyla dönen bot doğrulama sayfaları gövdelerinin SHA-256 özetiyle listelenir (`CHALLENGE_BODIES`) ve `engellendi` sayılır. Listedeki her sayfa içeriğine ya da doğrulama sayfasının sabit şablonuna bakılarak kontrol edilmiştir (`classify.ts` içindeki açıklamalar) | Gözden geçirme. Üç site ve altı alt alan adı, sitenin sayfası yerine bir betik doğrulama sayfasından kodlanmıştı (bir DDoS koruma sayfası, bir Akamai Bot Manager ara sayfası, bir F5 bot koruma sayfası) |
| 2026-12-11 | C13: Başlık adıyla başlayan CSP değeri tarayıcıların ayrıştırdığı gibi ayrıştırılır (ilk kural yok sayılır) | Gözden geçirme. İki sayfa değer olarak `Content-Security-Policy: frame-ancestors …` gönderiyordu. Ortak ayrıştırıcı bu öneki kaldırıp tarayıcıların uygulamadığı bir korumayı saymıştı |
| 2026-12-11 | Yüzdeler yarımlarda yukarı yuvarlanır (31,25 → 31,3) | Gözden geçirme. Python’un varsayılan biçimlendirmesi tam yarımları çift sayıya yuvarlıyordu |
| 2026-12-12 | Raporda kullanılmayan dört karşılaştırma değişkeni ve bunlara dayanan karşılaştırma analizi kaldırıldı. Tekrar ölçüm uyumu bu nedenle 13 yerine 12 gösterge üzerinden hesaplanır | Bu değişkenler çalışmanın kendi ölçütleri değildi. Diğer bütün göstergelerin değerleri değişmedi |

## English

The website (`src/`) and this folder share one CSP parser (`src/lib/csp-evaluator.ts`)
and one list of known CSP bypass hosts (`src/lib/csp-bypass-hosts.ts`). Everything
else here is research-only and is not deployed.

## Layout

| Path | What it is |
| --- | --- |
| `criteria/csp-v1.ts` | CSP effectiveness classes and error flags H1–H9 |
| `criteria/headers-v1.ts` | Header validity rules and cookie variables |
| `tests/` | Unit tests. `csp-v1.test.ts` starts with the reference examples of criteria set v1 |
| `scanner/scan.ts` | Bulk scanner: raw redirect chains and headers → `scan.jsonl` |
| `scanner/classify.ts` | `scan.jsonl` → `main.csv` / `sub.csv`, coded with criteria set v1 |
| `scanner/seal.ts` | RFC 3161 timestamp for `scan.jsonl` (no openssl needed) |
| `validation/` | Comparison with MDN HTTP Observatory and Google CSP Evaluator (own `package.json`) |
| `analysis/retest.py` | Test-retest agreement between a re-measured subsample and the main results |
| `analysis/analyze.py` | Rates with Wilson intervals and sector tests (Python; `analysis/requirements.txt`) |
| `data/`, `output/` | Site lists, raw scans and results. **Git-ignored; never committed** |

## Criteria version

`criteria/` implements **criteria set v1 (ölçüt seti v1)**, frozen on 2026-10-17
before any data was collected. Every later change is listed below with its date
and reason.

The study reports these rule-based classes, **not** HeaderLab's A–F grade.

### Criteria changelog

| Date | Change | Reason |
| --- | --- | --- |
| 2026-10-17 | v1 frozen | Before data collection |
| 2026-10-19 | C1: under `'strict-dynamic'`, `data:` does not trigger H3 | Browsers ignore scheme sources under `'strict-dynamic'`; v1 already said so for `*`, `https:`, `http:` and risky hosts |
| 2026-10-19 | C2: a script policy of exactly `'none'` meets the "nonce or hash" condition of the *etkili* class | No script can run under it |
| 2026-10-25 | C3: access classes `ok` / `engellendi` (400, 403, 406, 429 or a bot challenge) / `ulasilamadi` (no response) / `hata`; only `ok` pages are coded, protection is never bypassed | Pilot: bot challenges answered with the protection service's own headers |
| 2026-10-25 | C4: `alan_disi` flags a page whose final URL is outside the site's registrable domain; such subdomains are left out of subdomain-layer rates | Pilot: a subdomain redirected to another domain |
| 2026-10-25 | C5: after the main run, sites whose main access was not `ok`, that had a network-level error on a subdomain, or that were redirected to an ISP filter page are measured once more (`--only-file`); the second measurement is final (`classify --merge`) | Main run: resolver failures for about 10 minutes |
| 2026-10-25 | C6: if the bare domain gives no HTTP response on either scheme, `www.<domain>` is measured instead (`www_yedek`) | Some sites have no DNS record for the bare domain; the sample came from CrUX origins, which carry `www` |
| 2026-10-25 | C7: cookies set during a redirect chain are sent on the following requests of that chain (Domain, Secure honoured; nothing kept between chains) | DDoS protections set a cookie and redirect to the same URL; without it the chain loops |
| 2026-10-25 | C8: access class `iss_filtresi` when the ISP answered with its filter page, or a request connected to the address that served it; not coded | Main run: the scanning line's ISP filters some sites |
| 2026-10-25 | Sites whose result could change under C6–C8 are measured once more (`ana-1c`), merged after `ana-1b` | Apply C6–C8 to the affected sites only |
| 2026-10-25 | Scanner sends Chrome's navigation request headers (`Sec-Fetch-*`, `Upgrade-Insecure-Requests`); the User-Agent still names the scanner | Measure what a visitor receives |
| 2026-12-11 | C9: `http_https_yonlenir` is true when the `http://` request is redirected to an `https://` address; whether that HTTPS page then loads is `https_erisilir`. Left empty (not measured) when only the `http://` request failed name resolution | Review of the main run: six sites redirected to HTTPS but the HTTPS hop failed during the chain while a direct HTTPS request a few seconds later succeeded (MDN HTTP Observatory agrees for the one in the validation sample); two sites fell in the resolver-failure window of C5 |
| 2026-12-11 | C10: a response whose certificate a browser rejects (expired, self-signed, wrong name) is not a received page; an incomplete chain still is, because browsers fetch the missing intermediate | Review: an expired certificate led to a hosting panel login page being coded as a site's HTTPS home page; one site redirected to an unrelated domain through a host with a mismatched certificate |
| 2026-12-11 | C11: a self-signed certificate on a site's `https://` request marks the site `iss_filtresi` | Review: one site answered with a self-signed certificate on HTTPS and an access-ban page on HTTP; the ban page had been coded as the site |
| 2026-12-11 | C12: bot challenge pages answered with status 200 are listed by body SHA-256 (`CHALLENGE_BODIES`) and treated as `engellendi`; each listed page was checked by content or by the challenge's fixed template (see the comments in `classify.ts`) | Review: three sites and six subdomains had been coded from a script challenge (a DDoS protection page, an Akamai Bot Manager interstitial, an F5 bot defence page) instead of the site's page |
| 2026-12-11 | C13: a CSP value that begins with the header name is parsed as browsers parse it (the first directive is ignored) | Review: two pages sent `Content-Security-Policy: frame-ancestors …` as the value; the shared parser stripped the prefix and counted a protection browsers do not apply |
| 2026-12-11 | Percentages are rounded half up (31.25 → 31.3) | Review: Python's default formatting rounded exact halves to even |
| 2026-12-12 | Four comparison variables not used in the report, and the comparison analysis based on them, were removed. Test-retest agreement is therefore computed over 12 measures instead of 13 | These variables were not the study's own criteria. The values of all other measures are unchanged |

## Running the tests

```sh
npm run test:research
```

Requires Node.js 22 or later (type stripping).

## Scanning

Run on a machine with a Turkish internet connection (not a corporate network,
not a cloud host): the study measures what a visitor in Türkiye receives.

```sh
npm ci
# pilot: first 20 sites of the sample
npm run scan -- --input research/data/sample/orneklem_v1.csv --run pilot-1 --limit 20
npm run classify -- --run pilot-1
```

- Output goes to `research/output/<run>/`: `scan.jsonl` (raw), `manifest.json`
  (parameters, tool commit, input and output hashes), `main.csv`, `sub.csv`.
- Interrupted runs resume: run the same command again; finished sites are skipped.
- `--only a.com.tr,b.com` or `--only-file list.txt` scans selected sites; `--concurrency`, `--gap`,
  `--timeout`, `--max-subdomains` change the defaults (4, 2000 ms, 15000 ms, 10).
- Domains listed one per line in `research/data/opt-out.txt` are never scanned.
- Set the Chrome version in `--ua` (or `DEFAULT_UA` in `scan.ts`) to the one
  installed on the scanning machine.

Re-measurement (rule C5): scan the listed sites into a new run, then classify
the main run with the new one merged in; each row's `olcum` column names its run.

```sh
npm run scan -- --run ana-1b --only-file research/data/tekrar_ana-1.txt
npm run classify -- --run ana-1 --merge ana-1b,ana-1c   # later runs win → main-merged.csv, sub-merged.csv
```

Behaviour is described publicly at <https://headerlab.dev/research>.

### Sealing the raw data

Right after a run, timestamp `scan.jsonl` with an RFC 3161 TSA so it can later
be shown that the data was not changed after collection. `seal.ts` needs only
Node.js (default TSA: FreeTSA; any RFC 3161 TSA works via `--tsa`):

```sh
npm run seal -- --run <run>
```

It writes `scan.tsq` (request) and `scan.tsr` (signed response), checks that the
response carries the file's hash and the request's nonce, and records the time in
`manifest.json`. Verify the signature later on any machine with openssl
(`cacert.pem` and `tsa.crt` from the TSA's website):

```sh
cd research/output/<run>
openssl ts -reply -in scan.tsr -text          # shows the time and the hash
openssl ts -verify -data scan.jsonl -in scan.tsr -CAfile cacert.pem -untrusted tsa.crt
```

Keep `scan.jsonl`, `scan.tsq`, `scan.tsr` and `manifest.json` together.

## Analysis

```sh
pip install -r research/analysis/requirements.txt
python3 research/analysis/analyze.py --main <main-merged.csv> --sub <sub-merged.csv> --out <dir>
```

Writes CSV tables and a summary (`ozet.md`). The term project report uses only counts and
percentages; the intervals and tests produced here are not used in it. A sensitivity section repeats the
HSTS measures with HSTS read from the final response (MDN HTTP Observatory's
rule; columns `hsts_son_*`, not part of criteria set v1) and tests the paired
difference with an exact McNemar test. The Monte Carlo p-values use a
fixed seed, so reruns give identical output.

## Validation

The classification is compared with two independent tools (`research/validation`,
own dependencies: `npm install` there; Node.js 24+):

- **Google CSP Evaluator**, offline on every enforced policy in the raw data:
  `csp-evaluator.ts` maps the error flags to Evaluator findings and reports
  agreement and Cohen's kappa.
- **MDN HTTP Observatory**, on a validation sample scanned at the same time as
  the research scanner from the same connection: `observatory.ts` runs the
  Observatory's open-source scanner for each host and stores its JSON output;
  `compare_observatory.py` reports agreement, Cohen's kappa and every
  disagreeing site.

```sh
node --experimental-strip-types research/validation/csp-evaluator.ts --out <output dir> --run ana-1 --merge ana-1b,ana-1c --dest <dir>
node --experimental-strip-types research/validation/observatory.ts --hosts list.txt --dest <run dir> --ua "<User-Agent>"
python3 research/validation/compare_observatory.py --run-dir <run dir> --dest <dir>
```

## Third-party data

`src/lib/csp-bypass-hosts.ts` contains URL lists copied from Google's
[CSP Evaluator](https://github.com/google/csp-evaluator) (Apache License 2.0); the
upstream commit and licence notice are in the file header.
