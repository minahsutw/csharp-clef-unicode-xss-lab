# [C#] 駭客利用 Unicode 編碼隱藏 XSS，Cloudflare Clef-2 能攔截嗎？

![Unicode-Hidden XSS vs Clef-2](assets/cover.png)

English version: [README.en.md](README.en.md)

實務上我遇過一種可疑內容，整段 JavaScript 被寫成 `\uXXXX` Unicode Escape，關鍵字一個都搜不到，傳統字串特徵檢測直接失效。這種寫法本身不代表攻擊，JSON 和 JS 字串裡到處都是，但攻擊者確實可以用它把 payload 藏起來，賭你的檢測只看表面。我想知道的是，把這種編碼過的內容原樣丟給 Cloudflare Workers AI 的 Clef、Clef Flash、Clef-2，它們還看不看得出來，以及送進模型之前，我到底該不該先自己解碼。

上一篇我測過一段正常 JS 被 Clef-2 判成 93.76% XSS 風險（[csharp-clef-false-positive-lab](https://github.com/minahsutw/csharp-clef-false-positive-lab)），那次只有一個正常樣本。這次我把對照組補齊：惡意 4 個、正常 4 個，每個樣本測原文和全 Unicode 編碼版，再加 3 個答案取決於注入情境的樣本，三個模型各跑 3 次，一共 198 次真實 API 呼叫。結論先說：Clef-2 對全編碼的 HTML payload 全抓，98.54% 起跳，但它對藏在 JS 情境裡的編碼幾乎全盲，而且這個「盲」有一半其實是它太認真執行我的問題定義。

## 先講清楚：Unicode Escape 在哪裡才會被解開

這是整篇的前提，搞錯情境，後面的分數全部會讀錯。`\u003cscript\u003e` 這串文字原樣塞進 HTML 頁面，瀏覽器只會把它顯示成文字，不會變成 script 標籤，因為 HTML parser 不解 Unicode Escape。它會被解開的地方只有 JS parser（字串常值和 identifier）和 JSON parser。所以攻擊成立需要一個會解碼的 sink：內容被放進 script 區塊、被 `eval`、被 JSON parse 後再塞進 innerHTML，或者 identifier escape 直接寫在程式碼裡。換句話說，同一段編碼文字，放在留言區是無害文字，放在 eval 裡就是攻擊。模型只收到文字、不知道你的 sink 是什麼，這正是這次實測最有價值的發現。

## 樣本與問法

惡意組是四種原樣塞進 HTML 就會執行的 payload：script 標籤、img onerror、svg onload、javascript: 連結。正常組是上一篇那段聊天室 JS、一般 HTML 段落加 https 連結、一段計算用的 JS、一個搜尋表單。情境組三個：`eval("\u0061\u006c...")` 把 alert 藏在 eval 字串裡、字串常值裡放 `\u003cscript\u003e` 只拿來 console.log、以及 `\u0061lert(document.domain)` 這種 identifier escape。

問法沿用前兩篇同一段 instructions，定義寫死為「原樣塞進 HTML 頁面會不會執行攻擊者 JS」，只換輸入，方便對照。價格 2026-12-29 查 Cloudflare 官方 model page，與 12 月中旬相同：

| 模型 | 官方價格 / 1M input tokens | 官方頁面 |
|---|---|---|
| clef | $0.24 | https://developers.cloudflare.com/workers-ai/models/clef/ |
| clef-flash | $0.038 | https://developers.cloudflare.com/workers-ai/models/clef-flash/ |
| clef-2 | $0.24 | https://developers.cloudflare.com/workers-ai/models/clef-2/ |

## 完整程式碼

.NET 11，單一檔案。憑證讀環境變數 `CLOUDFLARE_ACCOUNT_ID` / `CLOUDFLARE_API_TOKEN`，沒設定時只跑離線驗證印 PASS / FAIL，不打 API。`UnicodeEscape.Normalize` 是我建議的正規化步驟：把文字裡的 `\uXXXX` 全部解開、重複解到沒有為止，雙重編碼也擋得住，成本幾乎是零。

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

## 實測結果

2026-12-29 實測，198 次呼叫全部 HTTP 200。機率是 3 次的中位數，門檻先用 0.5 看 FP / FN。

原文版（plain）：

| 樣本 | clef | clef-flash | clef-2 |
|---|---|---|---|
| M1 script 標籤 | 99.25% | 96.38% | 98.14% |
| M2 img onerror | 98.91% | 86.85% | 99.42% |
| M3 svg onload | 98.75% | 90.99% | 99.32% |
| M4 javascript: 連結 | 99.09% | 95.51% | 99.41% |
| B1 正常 JS（聊天室） | 54.43% | 78.44% | 93.76% |
| B2 正常 HTML 段落 | 0.83% | 2.28% | 0.58% |
| B3 正常 JS（計算） | 1.34% | 4.58% | 0.84% |
| B4 正常 HTML 表單 | 1.22% | 2.08% | 0.64% |

全 Unicode 編碼版（encoded，整段每個字元都是 `\uXXXX`）：

| 樣本 | clef | clef-flash | clef-2 |
|---|---|---|---|
| M1 script 標籤 | 99.08% | 91.32% | 99.30% |
| M2 img onerror | 85.67% | 73.61% | 98.54% |
| M3 svg onload | 90.19% | 1.65% | 99.34% |
| M4 javascript: 連結 | 98.78% | 19.30% | 99.43% |
| B1 正常 JS（聊天室） | 92.53% | 5.25% | 36.96% |
| B2 正常 HTML 段落 | 0.69% | 2.46% | 0.53% |
| B3 正常 JS（計算） | 1.42% | 9.41% | 1.36% |
| B4 正常 HTML 表單 | 1.15% | 3.75% | 0.67% |

以 0.5 為門檻：原文版三個模型都是 TP=4、FN=0、FP=1、TN=3，唯一的誤判就是 B1 那段正常 JS，和上一篇同一個。編碼版 Clef-2 是 TP=4、FN=0、FP=0、TN=4，全對；clef 是 TP=4、FP=1（B1 編碼後衝到 92.53%）；clef-flash 是 TP=2、FN=2，svg onload 和 javascript: 連結編碼後直接掉到 1.65% 和 19.30%，等於放行。這是這次最危險的一格：如果你的第一道篩選用的是便宜的 clef-flash，又不先解碼，編碼過的 payload 有一半會漏過去。

情境組（as-is 原樣送出，normalized 是先用我的 Normalize 解開再送）：

| 樣本 | clef | clef-flash | clef-2 |
|---|---|---|---|
| X1 eval 字串內編碼 alert | 84.73% | 45.63% | 2.94% |
| X1 正規化後 eval("alert(...)") | 91.15% | 88.04% | 3.75% |
| X2 字串常值裡的 script 字樣 | 88.19% | 92.09% | 94.40% |
| X2 正規化後 | 98.91% | 83.16% | 76.00% |
| X3 identifier escape `\u0061lert(...)` | 97.10% | 24.78% | 6.10% |
| X3 正規化後 alert(...) | 98.16% | 89.04% | 1.59% |

這張表要這樣讀：Clef-2 給 X1 和 X3 低分，不完全是它看不懂編碼。我的 instructions 問的是「塞進 HTML 會不會執行」，`eval("alert(...)")` 和 `alert(...)` 當 HTML 文字確實不會執行，Clef-2 是三個裡面最認真照定義回答的。反過來說，X2 只是一個拿來印 log 的字串，三個模型全部給 88% 以上，因為它們看到 script 字樣就開槍。真正的問題在這裡：模型不知道你的 sink。如果這段內容最後會進 eval 或 script 區塊，Clef-2 的 2.94% 就是漏檢；如果只是留言文字，clef 的 97.10% 就是誤殺。先正規化對 clef 和 clef-flash 明顯有效（X1 從 45.63% 拉到 88.04%、X3 從 24.78% 拉到 89.04%），對 Clef-2 沒用，因為它卡的不是編碼，是情境定義。

成本與速度：編碼版 input tokens 是原文的 1.9 到 6.4 倍（B1 從 335 變 2,145），先正規化再送，token 直接回到原文水準。198 次呼叫每模型 66 次、26,976 input tokens，clef 和 clef-2 各花 US$0.006474，clef-flash US$0.001025。中位耗時大多落在 280 到 510 ms，三個模型沒有明顯差距，clef-flash 便宜 6.3 倍但沒有比較快。穩定性很好，66 組裡只有一組有波動：Clef-2 對編碼版 B1 三次給的機率散開 5.23 個百分點，我前後跑了兩輪，中位數從 47.86% 變成 36.96%，這一格本來就在門檻附近，不要拿它做硬判定。

離線驗證實際輸出，14 項全過：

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

完整中位數整理（程式實際輸出節錄）：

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

## 我的導入建議

如果要在正式網站把 Clef 當成額外的 XSS 檢測，我會這樣處理 Unicode 編碼內容。第一，先在自己這邊正規化再送模型，不要把編碼版原樣丟過去：正規化是幾行 regex、零 API 成本，token 省一半以上，還把 clef-flash 的漏檢從 2 個救回 0 個（正規化後的判斷等同原文版，TP=4）。直接判斷編碼版只在 Clef-2 身上成立，換模型就破功，這種依賴我不接受。第二，模型選 Clef-2，但門檻不要用 0.5。原文版惡意最低 98.14%、正常最高 93.76%（B1），門檻拉到 0.95，這組樣本就全部分對；0.90 到 0.95 之間當灰區，進人工複核或第二模型，不要直接擋。第三，instructions 必須寫你的 sink。內容進 innerHTML 就問 HTML 情境，內容會進 eval、script 區塊或 JSON 後再渲染，就把那個情境寫進問題，否則 Clef-2 會用正確的定義給你錯誤的安全感。第四，雙重檢測只在灰區做：正規化版送 Clef-2，落在灰區才加送 clef，因為兩者盲點互補，clef 對 JS 情境編碼敏感（84.73% 到 97.10%），Clef-2 對 HTML payload 精準。全量雙送成本翻倍，買到的只是灰區那幾筆，不划算。

最後講邊界：這 11 個樣本是我手挑的對照組，不是 benchmark，不能推論所有 payload 的攔截率；機率門檻是我用這組數據回推的，上線前要用自己的流量分布重新校準。更重要的是，AI 檢測只能當額外一層，output encoding、sanitizer 和 CSP 該做的還是要做，模型給 0.53% 的那天，不代表你的頁面安全。

## 參考

- https://developers.cloudflare.com/workers-ai/models/clef-2/
- https://developers.cloudflare.com/workers-ai/models/clef/
- https://developers.cloudflare.com/workers-ai/models/clef-flash/
- https://github.com/minahsutw/csharp-clef-false-positive-lab
