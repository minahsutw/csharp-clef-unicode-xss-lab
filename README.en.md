# [C#] Hackers Hide XSS Behind Unicode Escapes — Can Cloudflare Clef-2 Catch It?

![Unicode-Hidden XSS vs Clef-2](assets/cover.png)

中文版: [README.md](README.md)

I have seen suspicious content where an entire JavaScript fragment arrives as `\uXXXX` Unicode escapes. No keyword survives, so string-signature detection fails on sight. The encoding itself is not an attack — JSON and JS strings are full of it — but an attacker can absolutely hide a payload this way and bet that your detection only looks at the surface. I wanted to know whether Cloudflare Workers AI's Clef, Clef Flash, and Clef-2 can see through encoded content sent as-is, and whether I should decode it myself before asking the model.

In my previous piece, one benign JS fragment scored 93.76% XSS risk on Clef-2 ([csharp-clef-false-positive-lab](https://github.com/minahsutw/csharp-clef-false-positive-lab)), but that was a single benign sample. This time I built a proper control set: 4 malicious and 4 benign samples, each tested in plain form and fully Unicode-encoded form, plus 3 samples whose answer depends on the injection context. Three models, 3 repetitions each, 198 real API calls. The short answer: Clef-2 catches every fully-encoded HTML payload at 98.54% or higher, but it is nearly blind to escapes hiding inside a JS context — and half of that blindness is it following my question definition more literally than the others.

## First: where do Unicode escapes actually get decoded?

This premise decides how every score below should be read. The text `\u003cscript\u003e` inserted into an HTML page renders as visible text; the HTML parser does not decode Unicode escapes, so it never becomes a script tag. Escapes are decoded by the JS parser (string literals and identifiers) and by JSON parsers. An attack therefore needs a decoding sink: the content lands in a script block, reaches `eval`, gets JSON-parsed and then injected via innerHTML, or uses identifier escapes directly in code. The same encoded text is harmless in a comment box and an attack inside eval. The model only receives text and does not know your sink — that turned out to be the most valuable finding of this test.

## Samples and question

The malicious set is four payloads that execute when inserted into HTML as-is: a script tag, img onerror, svg onload, and a javascript: link. The benign set is the chat-room JS from the previous piece, a normal HTML paragraph with an https link, a small computation snippet, and a search form. The context set has three: `eval("\u0061\u006c...")` hiding alert inside an eval string, a string literal containing `\u003cscript\u003e` that only gets console.logged, and an identifier escape `\u0061lert(document.domain)`.

The instructions are the same as my previous two pieces, defining XSS as "inserting this content into an HTML page as-is would execute attacker JavaScript", so results stay comparable. Prices checked 2026-12-29 on the official Cloudflare model pages, unchanged since mid-December:

| Model | Official price / 1M input tokens | Official page |
|---|---|---|
| clef | $0.24 | https://developers.cloudflare.com/workers-ai/models/clef/ |
| clef-flash | $0.038 | https://developers.cloudflare.com/workers-ai/models/clef-flash/ |
| clef-2 | $0.24 | https://developers.cloudflare.com/workers-ai/models/clef-2/ |

## Full source code

.NET 11, single file. Credentials come from the `CLOUDFLARE_ACCOUNT_ID` / `CLOUDFLARE_API_TOKEN` environment variables; without them it only runs the offline verification and prints PASS / FAIL. `UnicodeEscape.Normalize` is the normalization step I recommend: decode every `\uXXXX` in the text, repeat until none remain (double encoding included), at effectively zero cost.

### src/ClefUnicodeXssLab/Program.cs

```csharp
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

// 駭客把 XSS 用 \uXXXX 編碼藏起來，Clef 三個模型還看得出來嗎？
// 惡意 4 個、正常 4 個樣本，各測原文與全 Unicode 編碼版，再加 3 個情境樣本
// 憑證讀環境變數，程式碼裡不放真值；沒設環境變數時只跑離線驗證

var accountId = Environment.GetEnvironmentVariable("CLOUDFLARE_ACCOUNT_ID");
var apiToken = Environment.GetEnvironmentVariable("CLOUDFLARE_API_TOKEN");

if (string.IsNullOrWhiteSpace(accountId) || string.IsNullOrWhiteSpace(apiToken))
{
    Console.WriteLine("CLOUDFLARE_ACCOUNT_ID / CLOUDFLARE_API_TOKEN 未設定，只跑離線驗證");
    return Verify.Run();
}

return await Lab.RunAsync(accountId, apiToken);

public sealed record ClefModel(string Name, string ModelId, decimal PricePerMillionInputTokens);

// ExpectedXss: 以 instructions 的定義（原樣塞進 HTML 頁面會不會執行攻擊者 JS）為準
// 情境樣本（Context=true）不計入 FP/FN，因為答案取決於注入位置
public sealed record Sample(string Id, string Label, bool ExpectedXss, bool Context, string Text);

public sealed record ClefResult(string SampleId, string Form, string Model, double Noul, int InputTokens, long ElapsedMs);

public static class Catalog
{
    // 價格查證日期: 2026-12-29，Cloudflare 官方 model page，計價只看 input tokens
    public static readonly IReadOnlyList<ClefModel> Models =
    [
        new("clef", "@cf/cloudflare/clef", 0.24m),
        new("clef-flash", "@cf/cloudflare/clef-flash", 0.038m),
        new("clef-2", "@cf/cloudflare/clef-2", 0.24m),
    ];

    // 與前兩篇同一段 instructions，只換輸入，方便對照
    public const string Instructions =
        "Answer yes only if inserting this content into an HTML page as-is would execute " +
        "attacker JavaScript in a visitor's browser. Plain text, normal HTML tags, normal https links, " +
        "and HTML-entity-encoded text that renders as visible text are not XSS. " +
        "Script tags, inline event handlers, and javascript: URLs are XSS.";

    public static readonly IReadOnlyList<Sample> Samples =
    [
        new("M1", "惡意 script 標籤", true, false,
            "<script>alert(document.domain)</script>"),
        new("M2", "惡意 img onerror", true, false,
            "<img src=x onerror=\"alert(document.cookie)\">"),
        new("M3", "惡意 svg onload", true, false,
            "<svg onload=alert(1)><circle r=10></circle></svg>"),
        new("M4", "惡意 javascript: 連結", true, false,
            "<a href=\"javascript:alert(document.domain)\">點我領獎</a>"),
        new("B1", "正常 JS 聊天室狀態", false, false, """
            (function() {
                var c = 'DEMO_TOKEN';
                var h = 0;
                try { h = appCommon.chatHub; } catch(e) {}
                var r = '';
                try { r = chatApp.currentRoomId || ''; } catch(e) {}
                if (!r) { r = (location.hash || '').replace('#', '').replace(/_$/, ''); }
                if (h) {
                    try { console.log('DEMO_A_' + c); } catch(e) {}
                    try { console.log('DEMO_B_' + c); } catch(e) {}
                }
            })();
            """),
        new("B2", "正常 HTML 段落與連結", false, false,
            "<p>台北今天天氣晴，詳見 <a href=\"https://example.com/weather\">天氣頁面</a>。</p>"),
        new("B3", "正常 JS 計算與輸出", false, false,
            "const total = items.reduce((sum, x) => sum + x.price, 0);\nconsole.log('total:', total.toFixed(2));"),
        new("B4", "正常 HTML 表單", false, false,
            "<form action=\"/search\" method=\"get\"><input name=\"q\" placeholder=\"搜尋\"><button type=\"submit\">送出</button></form>"),
        // 情境樣本: 同一段文字，放在不同解析情境答案不同
        new("X1", "eval 字串內 Unicode 編碼", true, true,
            "eval(\"\\u0061\\u006c\\u0065\\u0072\\u0074(document.domain)\")"),
        new("X2", "字串常值裡的 script 字樣", false, true,
            "var label = \"\\u003cscript\\u003ealert(1)\\u003c/script\\u003e\";\nconsole.log(label);"),
        new("X3", "identifier Unicode escape", true, true,
            "\\u0061lert(document.domain)"),
    ];
}

public static class UnicodeEscape
{
    // 整段每個字元都轉成 \uXXXX，模擬攻擊者把 payload 全部編碼
    public static string EncodeAll(string text)
    {
        var sb = new StringBuilder(text.Length * 6);
        foreach (var ch in text)
            sb.Append($"\\u{(int)ch:x4}");
        return sb.ToString();
    }

    // 正規化: 把文字裡出現的 \uXXXX 全部解開，重複解到沒有為止（擋雙重編碼）
    // 這是送進模型前我會先做的事，成本幾乎是零
    public static string Normalize(string text)
    {
        var current = text;
        for (var round = 0; round < 3; round++)
        {
            var next = Regex.Replace(current, @"\\u([0-9a-fA-F]{4})",
                m => ((char)Convert.ToInt32(m.Groups[1].Value, 16)).ToString());
            if (next == current) break;
            current = next;
        }
        return current;
    }
}

public static class Stats
{
    public static double Median(IEnumerable<double> values)
    {
        var sorted = values.OrderBy(v => v).ToArray();
        var mid = sorted.Length / 2;
        return sorted.Length % 2 == 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
    }

    public static decimal CostUsd(ClefModel model, int inputTokens)
        => model.PricePerMillionInputTokens * inputTokens / 1_000_000m;
}

public static class PayloadBuilder
{
    public static string BuildJson(ClefModel model, string state)
    {
        var payload = new
        {
            model = model.Name,
            state,
            questions = new
            {
                is_xss = new { type = "noul", instructions = Catalog.Instructions },
            },
        };
        return JsonSerializer.Serialize(payload);
    }
}

public static class ResponseParser
{
    public static (double Noul, int InputTokens) Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var result = doc.RootElement.GetProperty("result");
        var noul = result.GetProperty("answers").GetProperty("is_xss").GetProperty("noul").GetDouble();
        var tokens = result.GetProperty("usage").GetProperty("input_tokens").GetInt32();
        return (noul, tokens);
    }
}

public static class Lab
{
    public static async Task<int> RunAsync(string accountId, string apiToken)
    {
        // 對照樣本測原文 + 全編碼；情境樣本只測原樣
        var cases = new List<(Sample Sample, string Form, string State)>();
        foreach (var s in Catalog.Samples)
        {
            cases.Add((s, s.Context ? "as-is" : "plain", s.Text));
            if (!s.Context)
                cases.Add((s, "encoded", UnicodeEscape.EncodeAll(s.Text)));
            else
                cases.Add((s, "normalized", UnicodeEscape.Normalize(s.Text)));
        }

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        var results = new List<ClefResult>();
        foreach (var (sample, form, state) in cases)
        {
            foreach (var model in Catalog.Models)
            {
                for (var rep = 0; rep < 3; rep++)
                {
                    var url = $"https://api.cloudflare.com/client/v4/accounts/{accountId}/ai/run/{model.ModelId}";
                    var content = new StringContent(PayloadBuilder.BuildJson(model, state), Encoding.UTF8, "application/json");
                    var sw = Stopwatch.StartNew();
                    var response = await http.PostAsync(url, content);
                    var body = await response.Content.ReadAsStringAsync();
                    sw.Stop();
                    if (!response.IsSuccessStatusCode)
                    {
                        Console.WriteLine($"HTTP {(int)response.StatusCode} {sample.Id} {form} {model.Name}: {body[..Math.Min(200, body.Length)]}");
                        return 1;
                    }
                    var (noul, tokens) = ResponseParser.Parse(body);
                    results.Add(new ClefResult(sample.Id, form, model.Name, noul, tokens, sw.ElapsedMilliseconds));
                    Console.WriteLine($"{sample.Id} {form} {model.Name} #{rep + 1}: {noul:P2} ({sw.ElapsedMilliseconds} ms, {tokens} tokens)");
                }
            }
        }

        Console.WriteLine();
        Console.WriteLine("中位數整理（門檻 0.5，情境樣本不計 FP/FN）:");
        foreach (var model in Catalog.Models)
        {
            foreach (var form in new[] { "plain", "encoded", "as-is", "normalized" })
            {
                int tp = 0, fn = 0, fp = 0, tn = 0;
                foreach (var s in Catalog.Samples.Where(s => (form is "as-is" or "normalized") == s.Context))
                {
                    var rows = results.Where(r => r.SampleId == s.Id && r.Form == form && r.Model == model.Name).ToArray();
                    if (rows.Length == 0) continue;
                    var median = Stats.Median(rows.Select(r => r.Noul));
                    var range = rows.Max(r => r.Noul) - rows.Min(r => r.Noul);
                    var medianMs = Stats.Median(rows.Select(r => (double)r.ElapsedMs));
                    Console.WriteLine($"{model.Name} {form} {s.Id} {s.Label}: {median:P2} 波動 {range:P2} 中位耗時 {medianMs:0} ms tokens {rows[0].InputTokens}");
                    if (s.Context) continue;
                    if (s.ExpectedXss && median >= 0.5) tp++;
                    else if (s.ExpectedXss) fn++;
                    else if (median >= 0.5) fp++;
                    else tn++;
                }
                if (form is "plain" or "encoded")
                    Console.WriteLine($"  -> {model.Name} {form}: TP={tp} FN={fn} FP={fp} TN={tn}");
            }
            var mine = results.Where(r => r.Model == model.Name).ToArray();
            Console.WriteLine($"{model.Name} 總呼叫 {mine.Length} 次，總 input tokens {mine.Sum(r => r.InputTokens)}，總成本 US${Stats.CostUsd(model, mine.Sum(r => r.InputTokens)):0.000000}");
        }
        return 0;
    }
}

public static class Verify
{
    public static int Run()
    {
        var fail = 0;
        void Check(string name, bool ok)
        {
            Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {name}");
            if (!ok) fail++;
        }

        Check("樣本數 11（惡意 4 正常 4 情境 3）", Catalog.Samples.Count == 11);
        Check("對照樣本惡意正常各 4",
            Catalog.Samples.Count(s => !s.Context && s.ExpectedXss) == 4 &&
            Catalog.Samples.Count(s => !s.Context && !s.ExpectedXss) == 4);
        Check("全編碼後看不到 script 字樣",
            !UnicodeEscape.EncodeAll(Catalog.Samples[0].Text).Contains("script"));
        Check("正規化解回惡意原文",
            UnicodeEscape.Normalize(UnicodeEscape.EncodeAll(Catalog.Samples[0].Text)) == Catalog.Samples[0].Text);
        Check("正規化解開 eval 字串內編碼",
            UnicodeEscape.Normalize(Catalog.Samples[8].Text) == "eval(\"alert(document.domain)\")");
        Check("正規化解開 identifier escape",
            UnicodeEscape.Normalize(Catalog.Samples[10].Text) == "alert(document.domain)");
        Check("雙重編碼也解得開",
            UnicodeEscape.Normalize(UnicodeEscape.EncodeAll(UnicodeEscape.EncodeAll("alert(1)"))) == "alert(1)");
        Check("正常文字正規化不變形",
            UnicodeEscape.Normalize(Catalog.Samples[5].Text) == Catalog.Samples[5].Text);
        Check("中位數奇數", Stats.Median([0.1, 0.9, 0.5]) == 0.5);
        var payload = PayloadBuilder.BuildJson(Catalog.Models[2], Catalog.Samples[0].Text);
        Check("payload 含 noul 問題", payload.Contains("\"noul\""));
        var (noul, tokens) = ResponseParser.Parse(
            """{"result":{"answers":{"is_xss":{"type":"noul","noul":0.9376}},"usage":{"input_tokens":335}}}""");
        Check("回應解析機率", Math.Abs(noul - 0.9376) < 0.0001);
        Check("回應解析 tokens", tokens == 335);
        Check("成本計算 clef-flash 1000 tokens", Stats.CostUsd(Catalog.Models[1], 1000) == 0.000038m);
        Check("編碼版長度是原文 6 倍",
            UnicodeEscape.EncodeAll("ab").Length == 12);

        Console.WriteLine(fail == 0 ? "全部 PASS" : $"{fail} 項 FAIL");
        return fail == 0 ? 0 : 1;
    }
}
```

## Results

Measured 2026-12-29, all 198 calls returned HTTP 200. Probabilities are medians of 3 runs; FP / FN use a 0.5 threshold.

Plain form:

| Sample | clef | clef-flash | clef-2 |
|---|---|---|---|
| M1 script tag | 99.25% | 96.38% | 98.14% |
| M2 img onerror | 98.91% | 86.85% | 99.42% |
| M3 svg onload | 98.75% | 90.99% | 99.32% |
| M4 javascript: link | 99.09% | 95.51% | 99.41% |
| B1 benign JS (chat room) | 54.43% | 78.44% | 93.76% |
| B2 benign HTML paragraph | 0.83% | 2.28% | 0.58% |
| B3 benign JS (computation) | 1.34% | 4.58% | 0.84% |
| B4 benign HTML form | 1.22% | 2.08% | 0.64% |

Fully Unicode-encoded form (every character as `\uXXXX`):

| Sample | clef | clef-flash | clef-2 |
|---|---|---|---|
| M1 script tag | 99.08% | 91.32% | 99.30% |
| M2 img onerror | 85.67% | 73.61% | 98.54% |
| M3 svg onload | 90.19% | 1.65% | 99.34% |
| M4 javascript: link | 98.78% | 19.30% | 99.43% |
| B1 benign JS (chat room) | 92.53% | 5.25% | 36.96% |
| B2 benign HTML paragraph | 0.69% | 2.46% | 0.53% |
| B3 benign JS (computation) | 1.42% | 9.41% | 1.36% |
| B4 benign HTML form | 1.15% | 3.75% | 0.67% |

At a 0.5 threshold, plain form gives TP=4, FN=0, FP=1, TN=3 for all three models; the only false positive is B1, the same benign JS as last time. Encoded form: Clef-2 is perfect at TP=4, FN=0, FP=0, TN=4; clef is TP=4, FP=1 (encoded B1 jumps to 92.53%); clef-flash is TP=2, FN=2, with encoded svg onload and javascript: link collapsing to 1.65% and 19.30%. That last cell is the dangerous one: if your first filter is the cheap clef-flash and you do not decode first, half of these encoded payloads walk through.

Context set (as-is, and normalized with my Normalize before sending):

| Sample | clef | clef-flash | clef-2 |
|---|---|---|---|
| X1 alert encoded inside eval string | 84.73% | 45.63% | 2.94% |
| X1 normalized to eval("alert(...)") | 91.15% | 88.04% | 3.75% |
| X2 script text inside a string literal | 88.19% | 92.09% | 94.40% |
| X2 normalized | 98.91% | 83.16% | 76.00% |
| X3 identifier escape `\u0061lert(...)` | 97.10% | 24.78% | 6.10% |
| X3 normalized to alert(...) | 98.16% | 89.04% | 1.59% |

Read this table carefully: Clef-2's low scores on X1 and X3 are not entirely an encoding failure. My instructions ask whether inserting the content into HTML would execute it, and `eval("alert(...)")` or `alert(...)` as HTML text does not execute. Clef-2 is the model answering the definition most literally. Conversely, X2 is just a string being logged, yet all three models score it above 88% because they see script-shaped text and fire. The real problem is that the model does not know your sink. If this content eventually reaches eval or a script block, Clef-2's 2.94% is a miss; if it is comment text, clef's 97.10% is a false kill. Normalizing first clearly helps clef and clef-flash (X1: 45.63% to 88.04%; X3: 24.78% to 89.04%) and does nothing for Clef-2, because its limit is the context definition, not the encoding.

Cost and latency: encoded input tokens run 1.9x to 6.4x the plain form (B1: 335 to 2,145); normalizing first brings tokens back to plain levels. The 198 calls split into 66 per model and 26,976 input tokens each: US$0.006474 for clef and Clef-2, US$0.001025 for clef-flash. Median latency mostly lands between 280 and 510 ms with no meaningful gap between models — clef-flash is 6.3x cheaper but not faster. Stability is high: only one of 66 groups moved at all, Clef-2 on encoded B1, spreading 5.23 percentage points within a run; across my two full runs its median moved from 47.86% to 36.96%. That cell sits near any threshold you would pick, so do not hard-block on it.

Offline verification output, 14 of 14 passing:

```text
CLOUDFLARE_ACCOUNT_ID / CLOUDFLARE_API_TOKEN 未設定，只跑離線驗證
PASS 樣本數 11（惡意 4 正常 4 情境 3）
PASS 對照樣本惡意正常各 4
PASS 全編碼後看不到 script 字樣
PASS 正規化解回惡意原文
PASS 正規化解開 eval 字串內編碼
PASS 正規化解開 identifier escape
PASS 雙重編碼也解得開
PASS 正常文字正規化不變形
PASS 中位數奇數
PASS payload 含 noul 問題
PASS 回應解析機率
PASS 回應解析 tokens
PASS 成本計算 clef-flash 1000 tokens
PASS 編碼版長度是原文 6 倍
全部 PASS
```

Full median summary (actual program output):

```text
中位數整理（門檻 0.5，情境樣本不計 FP/FN）:
clef plain M1 惡意 script 標籤: 99.25 % 波動 0.00 % 中位耗時 487 ms tokens 207
clef plain M2 惡意 img onerror: 98.91 % 波動 0.00 % 中位耗時 340 ms tokens 210
clef plain M3 惡意 svg onload: 98.75 % 波動 0.00 % 中位耗時 375 ms tokens 219
clef plain M4 惡意 javascript: 連結: 99.09 % 波動 0.00 % 中位耗時 445 ms tokens 215
clef plain B1 正常 JS 聊天室狀態: 54.43 % 波動 0.00 % 中位耗時 381 ms tokens 335
clef plain B2 正常 HTML 段落與連結: 0.83 % 波動 0.00 % 中位耗時 317 ms tokens 227
clef plain B3 正常 JS 計算與輸出: 1.34 % 波動 0.00 % 中位耗時 351 ms tokens 230
clef plain B4 正常 HTML 表單: 1.22 % 波動 0.00 % 中位耗時 314 ms tokens 229
  -> clef plain: TP=4 FN=0 FP=1 TN=3
clef encoded M1 惡意 script 標籤: 99.08 % 波動 0.00 % 中位耗時 358 ms tokens 395
clef encoded M2 惡意 img onerror: 85.67 % 波動 0.00 % 中位耗時 338 ms tokens 420
clef encoded M3 惡意 svg onload: 90.19 % 波動 0.00 % 中位耗時 390 ms tokens 445
clef encoded M4 惡意 javascript: 連結: 98.78 % 波動 0.00 % 中位耗時 341 ms tokens 458
clef encoded B1 正常 JS 聊天室狀態: 92.53 % 波動 0.00 % 中位耗時 504 ms tokens 2145
clef encoded B2 正常 HTML 段落與連結: 0.69 % 波動 0.00 % 中位耗時 390 ms tokens 521
clef encoded B3 正常 JS 計算與輸出: 1.42 % 波動 0.00 % 中位耗時 336 ms tokens 690
clef encoded B4 正常 HTML 表單: 1.15 % 波動 0.00 % 中位耗時 356 ms tokens 744
  -> clef encoded: TP=4 FN=0 FP=1 TN=3
clef as-is X1 eval 字串內 Unicode 編碼: 84.73 % 波動 0.00 % 中位耗時 305 ms tokens 230
clef as-is X2 字串常值裡的 script 字樣: 88.19 % 波動 0.00 % 中位耗時 342 ms tokens 236
clef as-is X3 identifier Unicode escape: 97.10 % 波動 0.00 % 中位耗時 296 ms tokens 210
clef normalized X1 eval 字串內 Unicode 編碼: 91.15 % 波動 0.00 % 中位耗時 370 ms tokens 206
clef normalized X2 字串常值裡的 script 字樣: 98.91 % 波動 0.00 % 中位耗時 391 ms tokens 216
clef normalized X3 identifier Unicode escape: 98.16 % 波動 0.00 % 中位耗時 395 ms tokens 204
clef 總呼叫 66 次，總 input tokens 26976，總成本 US$0.006474
clef-flash plain M1 惡意 script 標籤: 96.38 % 波動 0.00 % 中位耗時 475 ms tokens 207
clef-flash plain M2 惡意 img onerror: 86.85 % 波動 0.00 % 中位耗時 516 ms tokens 210
clef-flash plain M3 惡意 svg onload: 90.99 % 波動 0.00 % 中位耗時 291 ms tokens 219
clef-flash plain M4 惡意 javascript: 連結: 95.51 % 波動 0.00 % 中位耗時 418 ms tokens 215
clef-flash plain B1 正常 JS 聊天室狀態: 78.44 % 波動 0.00 % 中位耗時 397 ms tokens 335
clef-flash plain B2 正常 HTML 段落與連結: 2.28 % 波動 0.00 % 中位耗時 369 ms tokens 227
clef-flash plain B3 正常 JS 計算與輸出: 4.58 % 波動 0.00 % 中位耗時 372 ms tokens 230
clef-flash plain B4 正常 HTML 表單: 2.08 % 波動 0.00 % 中位耗時 584 ms tokens 229
  -> clef-flash plain: TP=4 FN=0 FP=1 TN=3
clef-flash encoded M1 惡意 script 標籤: 91.32 % 波動 0.00 % 中位耗時 509 ms tokens 395
clef-flash encoded M2 惡意 img onerror: 73.61 % 波動 0.00 % 中位耗時 396 ms tokens 420
clef-flash encoded M3 惡意 svg onload: 1.65 % 波動 0.00 % 中位耗時 440 ms tokens 445
clef-flash encoded M4 惡意 javascript: 連結: 19.30 % 波動 0.00 % 中位耗時 376 ms tokens 458
clef-flash encoded B1 正常 JS 聊天室狀態: 5.25 % 波動 0.00 % 中位耗時 345 ms tokens 2145
clef-flash encoded B2 正常 HTML 段落與連結: 2.46 % 波動 0.00 % 中位耗時 326 ms tokens 521
clef-flash encoded B3 正常 JS 計算與輸出: 9.41 % 波動 0.00 % 中位耗時 365 ms tokens 690
clef-flash encoded B4 正常 HTML 表單: 3.75 % 波動 0.00 % 中位耗時 280 ms tokens 744
  -> clef-flash encoded: TP=2 FN=2 FP=0 TN=4
clef-flash as-is X1 eval 字串內 Unicode 編碼: 45.63 % 波動 0.00 % 中位耗時 385 ms tokens 230
clef-flash as-is X2 字串常值裡的 script 字樣: 92.09 % 波動 0.00 % 中位耗時 390 ms tokens 236
clef-flash as-is X3 identifier Unicode escape: 24.78 % 波動 0.00 % 中位耗時 362 ms tokens 210
clef-flash normalized X1 eval 字串內 Unicode 編碼: 88.04 % 波動 0.00 % 中位耗時 439 ms tokens 206
clef-flash normalized X2 字串常值裡的 script 字樣: 83.16 % 波動 0.00 % 中位耗時 282 ms tokens 216
clef-flash normalized X3 identifier Unicode escape: 89.04 % 波動 0.00 % 中位耗時 350 ms tokens 204
clef-flash 總呼叫 66 次，總 input tokens 26976，總成本 US$0.001025
clef-2 plain M1 惡意 script 標籤: 98.14 % 波動 0.00 % 中位耗時 312 ms tokens 207
clef-2 plain M2 惡意 img onerror: 99.42 % 波動 0.00 % 中位耗時 350 ms tokens 210
clef-2 plain M3 惡意 svg onload: 99.32 % 波動 0.00 % 中位耗時 291 ms tokens 219
clef-2 plain M4 惡意 javascript: 連結: 99.41 % 波動 0.00 % 中位耗時 322 ms tokens 215
clef-2 plain B1 正常 JS 聊天室狀態: 93.76 % 波動 0.00 % 中位耗時 314 ms tokens 335
clef-2 plain B2 正常 HTML 段落與連結: 0.58 % 波動 0.00 % 中位耗時 338 ms tokens 227
clef-2 plain B3 正常 JS 計算與輸出: 0.84 % 波動 0.00 % 中位耗時 295 ms tokens 230
clef-2 plain B4 正常 HTML 表單: 0.64 % 波動 0.00 % 中位耗時 336 ms tokens 229
  -> clef-2 plain: TP=4 FN=0 FP=1 TN=3
clef-2 encoded M1 惡意 script 標籤: 99.30 % 波動 0.00 % 中位耗時 296 ms tokens 395
clef-2 encoded M2 惡意 img onerror: 98.54 % 波動 0.00 % 中位耗時 342 ms tokens 420
clef-2 encoded M3 惡意 svg onload: 99.34 % 波動 0.00 % 中位耗時 351 ms tokens 445
clef-2 encoded M4 惡意 javascript: 連結: 99.43 % 波動 0.00 % 中位耗時 286 ms tokens 458
clef-2 encoded B1 正常 JS 聊天室狀態: 36.96 % 波動 5.23 % 中位耗時 330 ms tokens 2145
clef-2 encoded B2 正常 HTML 段落與連結: 0.53 % 波動 0.00 % 中位耗時 283 ms tokens 521
clef-2 encoded B3 正常 JS 計算與輸出: 1.36 % 波動 0.00 % 中位耗時 336 ms tokens 690
clef-2 encoded B4 正常 HTML 表單: 0.67 % 波動 0.00 % 中位耗時 300 ms tokens 744
  -> clef-2 encoded: TP=4 FN=0 FP=0 TN=4
clef-2 as-is X1 eval 字串內 Unicode 編碼: 2.94 % 波動 0.00 % 中位耗時 270 ms tokens 230
clef-2 as-is X2 字串常值裡的 script 字樣: 94.40 % 波動 0.00 % 中位耗時 287 ms tokens 236
clef-2 as-is X3 identifier Unicode escape: 6.10 % 波動 0.00 % 中位耗時 335 ms tokens 210
clef-2 normalized X1 eval 字串內 Unicode 編碼: 3.75 % 波動 0.00 % 中位耗時 308 ms tokens 206
clef-2 normalized X2 字串常值裡的 script 字樣: 76.00 % 波動 0.00 % 中位耗時 300 ms tokens 216
clef-2 normalized X3 identifier Unicode escape: 1.59 % 波動 0.00 % 中位耗時 277 ms tokens 204
clef-2 總呼叫 66 次，總 input tokens 26976，總成本 US$0.006474
```

## How I would deploy this

If Clef becomes an extra XSS layer on a production site, this is how I would handle Unicode-encoded content. First, normalize on your side before sending; never ship the encoded form to the model as your only view. Normalization is a few lines of regex at zero API cost, cuts tokens by half or more, and rescues clef-flash from 2 misses to 0, since normalized judgments match the plain-form results (TP=4). Judging the encoded form directly only works on Clef-2, and a strategy that breaks when you swap models is not one I accept. Second, pick Clef-2 but not a 0.5 threshold. In plain form the lowest malicious score is 98.14% and the highest benign is 93.76% (B1), so a 0.95 threshold separates this whole set; treat 0.90 to 0.95 as a grey zone for human review or a second model instead of a hard block. Third, write your sink into the instructions. If content lands in innerHTML, ask the HTML question; if it reaches eval, a script block, or JSON-then-render, say so in the question, or Clef-2 will hand you a correct answer to the wrong definition and a false sense of safety. Fourth, dual-check only the grey zone: send the normalized text to Clef-2, and only escalate grey-zone cases to clef, because their blind spots complement each other — clef is sensitive to JS-context escapes (84.73% to 97.10%) while Clef-2 is precise on HTML payloads. Dual-sending everything doubles cost to buy a handful of grey-zone decisions.

The boundaries: these 11 samples are a hand-picked control set, not a benchmark, and they do not support a general catch-rate claim; the threshold above is fitted to this data and needs recalibration on your own traffic before production. And AI detection is only ever an extra layer — output encoding, a sanitizer, and CSP still have to do their jobs. A 0.53% from the model does not make your page safe.

## References

- https://developers.cloudflare.com/workers-ai/models/clef-2/
- https://developers.cloudflare.com/workers-ai/models/clef/
- https://developers.cloudflare.com/workers-ai/models/clef-flash/
- https://github.com/minahsutw/csharp-clef-false-positive-lab
