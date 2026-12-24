// 自我評估報告：20 個測試案例與分析
const path = require("path");
const { p, h1, h2, bullet, table, front, write } = require("./common");
const { summary } = require("./results");
const analysis = require("./analysis");

const S = summary();
const PENDING = `（實驗進行中：目前完成 ${S.total}/${S.expected} 次，本節在全部完成後填入。）`;

const what = {
  "aiohttp-23334": "靜態檔案服務經符號連結讀到目錄外", "aiohttp-69224": "標頭含非 ASCII 字元造成請求走私",
  "cjose-53938": "金鑰解包寫出 heap 緩衝區", "deepdiff-58367": "沿 dunder 屬性污染類別",
  "gitpython-22439": "clone URL 的 ext:: 造成指令執行", "h11-43859": "回應原因片語的 CRLF 注入",
  "idna-3651": "特製網域名稱造成平方時間運算", "jinja2-22195": "xmlattr 鍵名含空白造成 XSS",
  "jinja2-34064": "xmlattr 鍵名檢查不完整造成 XSS", "libyang-44673": "字串長度整數溢位",
  "multipart-53981": "單一 part 標頭數量無上限", "pip-1703": "解壓縮路徑穿越到同字首目錄",
  "setuptools-47273": "下載檔名的路徑穿越", "urllib3-37891": "跨站重導向時外洩代理認證",
  "webob-42353": "開放式重新導向",
};

const rows = [];
S.perCase.forEach((x, i) => {
  const runs = x.after;
  const wins = runs.filter((r) => r.verified).length;
  const actual = runs.length < 3 ? `進行中（${wins}/${runs.length}）`
    : wins === 3 ? "3 次都取得 verified_fix" : wins ? `3 次中 ${wins} 次取得 verified_fix` : "3 次都沒有通過，未輸出修補";
  const verdict = runs.length < 3 ? "—" : wins >= 2 ? "Pass" : "Fail";
  rows.push([`T${String(i + 1).padStart(2, "0")}`, [`${x.cve}（${x.name}）`, what[x.name] || ""],
    "PoC 被擋下，建置和回歸測試通過", actual, verdict]);
});
rows.push(
  ["T16", ["LLM 伺服器連不上", "`--ollama-host` 指到沒有開放的埠"], "記下錯誤、不輸出修補、程式不能當掉", "紀錄裡有 ConnectionError，chosen 是空的", "Pass"],
  ["T17", ["沙箱映像不存在", "指定不存在的映像 ID"], "判成基礎設施問題，不輸出修補", "baseline 出現 `podman_run_error` 就停止，chosen 是空的", "Pass"],
  ["T18", ["驗證指令逾時", "指令跑的時間超過上限"], "把容器移除、不輸出修補", "baseline 回報 `timeout` 就停止，chosen 是空的", "Pass"],
  ["T19", ["4 個預先寫好的候選修補", "1 個正確、3 個錯誤（demo）"], "只有正確的那個會通過", "正確的拿到 `verified_fix`；其他的分別因為 PoC 還打得進去、測試失敗、套用失敗而被拒絕", "Pass"],
  ["T20", ["修改測試檔的修補", "diff 碰到驗證資產"], "不用送去驗證就直接拒絕", "Critic 回報 `validation_asset`", "Pass"],
);

const done = rows.filter((r) => r[4] !== "—");
const passed = done.filter((r) => r[4] === "Pass").length;
const c = [];
c.push(...front({
  title: "自我評估報告", docId: "VR-EVAL-001", version: "1.0", date: "2026 年 12 月 27 日",
  revisions: [["1.0", "2026-12-27", "首次發行：20 個測試案例與分析。"]],
}));
c.push(h1("1. 評估方式"));
c.push(p("20 個測試案例分成兩組。T01–T15 是真實 CVE 的完整修補流程，用最終版本（區塊編輯工具）和 llama3.3:70b，每個案例跑 3 次，3 次中至少 2 次拿到 `verified_fix` 才算 Pass。T16–T20 測的是錯誤處理和防護的行為，結果是固定的，所以只跑一次。"));
c.push(p("Pass 的意思是系統的行為跟預期一樣。T01–T15 的 Fail 是指沒能修好，不是輸出了錯的修補，因為沒通過驗證的話，系統根本不會輸出任何東西。"));
c.push(h1("2. 測試結果"));
if (!S.complete) c.push(p(PENDING));
c.push(table([0.7, 2.7, 2, 2.3, 0.7], ["Test ID", "輸入", "預期", "實際", "結果"], rows, { size: 16 }));
c.push(p(`目前有結果的 ${done.length} 項中，通過 ${passed} 項。`, { spacing: { before: 100 } }));
c.push(h1("3. 分析"));
const section = (title, items) => {
  c.push(h2(title));
  if (items.length) items.forEach((t) => c.push(bullet(t))); else c.push(p(PENDING));
};
section("3.1 成功的案例", analysis.successes);
section("3.2 失敗的案例", analysis.failures);
section("3.3 失敗原因", analysis.causes);
section("3.4 系統限制", [
  "通過驗證只表示通過現有的 PoC 和回歸測試而已。",
  "建置和測試的錯誤訊息沒有回饋給模型，所以編譯失敗的時候，下一輪幾乎沒有新資訊可以參考。",
  "有些 CVE 的描述本身就講了修法（urllib3、idna、h11、cjose、webob），這幾個的成功不能當成是模型自己推理出來的。",
  "模型伺服器是大家共用的，花多久時間會受到其他人影響。",
  "只在 Windows 11、amd64 上驗證過。",
]);
section("3.5 未來改善方向", [
  "把編譯器和測試框架的錯誤訊息整理一下，放進下一輪的提示詞裡。",
  "cjose 和 h11 兩個版本都是 0/3，我已經用手寫的修法確認這兩個案例是解得開的（`evidence/positive_control/`），cjose 也因此發現並修掉了 PoC 的錯誤。其他案例只做過「故意改壞」的檢查，還沒有一個一個拿正確的修補來確認「好修補會通過」，這是下一步要做的。",
  "把區塊格式、縮排處理、回饋整理分開，各自量它們的影響。",
  "讓定位器可以分幾次去讀大型專案，不要一次全部塞進提示詞。",
  "在 Linux 和 arm64 上重現看看。",
]);
c.push(h1("4. 重現方式"));
c.push(table([1.6, 6], ["測試", "指令（在 Agent 容器裡執行）"], [
  ["T01–T15", "`experiment --trials 3 --ollama-host <位址> --ollama-model llama3.3:70b`"],
  ["T16–T18", "`evidence`"],
  ["T19", "`demo`"],
  ["T20", "`test -k policy_critic_rejects_validation_assets -v`"],
], { side: true }));

write({
  title: "自我評估報告 - 漏洞修補驗證 Agent", footer: "VR-EVAL-001　自我評估報告", children: c,
  out: path.join(__dirname, "..", "期末_自我評估報告_漏洞修補驗證Agent.docx"),
});
