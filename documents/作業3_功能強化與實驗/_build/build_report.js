const fs = require("fs");
const path = require("path");
const DOCX = path.join(__dirname, "..", "..", "作業1_專案規劃文件", "_build", "node_modules", "docx");
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, HeadingLevel, AlignmentType,
  WidthType, ShadingType, BorderStyle, LevelFormat, Footer, PageNumber,
} = require(DOCX);

const EV = path.join(__dirname, "..", "evidence");
const EXP = path.join(EV, "experiment");
const read = (file) => fs.readFileSync(file, "utf8").replace(/\r/g, "");

const FONT = { ascii: "Calibri", hAnsi: "Calibri", eastAsia: "Microsoft JhengHei", cs: "Calibri" };
const MONO = { ascii: "Consolas", hAnsi: "Consolas", eastAsia: "Microsoft JhengHei", cs: "Consolas" };
const GRAY = "A6A6A6", HEAD_FILL = "D9E2F3";

const run = (text, o = {}) => new TextRun({ text, font: FONT, ...o });
const runs = (text, base = {}) => text.split(/(`[^`]+`)/).filter(Boolean).map((t) =>
  t.startsWith("`")
    ? new TextRun({ text: t.slice(1, -1), font: MONO, ...base, size: (base.size || 19) - 1 })
    : run(t, base));
const p = (text, o = {}) => new Paragraph({ spacing: { before: 40, after: 70, line: 288 }, ...o, children: runs(text, o.run || {}) });
const h1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, spacing: { before: 220, after: 80 }, children: [run(t, { bold: true, size: 26, color: "1F3864" })] });
const h2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, spacing: { before: 120, after: 50 }, children: [run(t, { bold: true, size: 21, color: "2F5597" })] });
const bullet = (t) => new Paragraph({ numbering: { reference: "bul", level: 0 }, spacing: { before: 20, after: 20, line: 276 }, children: runs(t) });
const note = (t) => p(t, { run: { size: 17, color: "595959" } });

const border = { style: BorderStyle.SINGLE, size: 4, color: GRAY };
const borders = { top: border, bottom: border, left: border, right: border };
function cell(text, w, o = {}) {
  const lines = Array.isArray(text) ? text : [text];
  return new TableCell({
    width: { size: w, type: WidthType.DXA }, borders,
    shading: o.fill ? { fill: o.fill, type: ShadingType.CLEAR, color: "auto" } : undefined,
    margins: { top: 50, bottom: 50, left: 90, right: 90 },
    children: lines.map((l) => new Paragraph({ spacing: { before: 0, after: 20, line: 260 },
      alignment: o.center ? AlignmentType.CENTER : AlignmentType.LEFT, children: runs(l, { size: o.size || 18, bold: !!o.bold }) })),
  });
}
function table(widths, header, rows, o = {}) {
  const total = widths.reduce((a, b) => a + b, 0);
  const trs = [];
  if (header) trs.push(new TableRow({ tableHeader: true, children: header.map((h, i) => cell(h, widths[i], { fill: HEAD_FILL, bold: true, center: true })) }));
  rows.forEach((r) => trs.push(new TableRow({ cantSplit: !o.splitRows,
    children: r.map((c, i) => cell(c, widths[i], { fill: i === 0 && o.firstColFill ? "F2F2F2" : undefined, bold: i === 0 && o.firstColBold, center: o.centerFrom !== undefined && i >= o.centerFrom })) })));
  return new Table({ width: { size: total, type: WidthType.DXA }, columnWidths: widths, rows: trs });
}
function codeBox(text, size = 16) {
  const lines = text.replace(/\n+$/, "").split("\n");
  return new Table({ width: { size: 9638, type: WidthType.DXA }, columnWidths: [9638], rows: [new TableRow({ children: [new TableCell({
    width: { size: 9638, type: WidthType.DXA }, borders,
    shading: { fill: "F7F7F7", type: ShadingType.CLEAR, color: "auto" }, margins: { top: 60, bottom: 60, left: 110, right: 110 },
    children: lines.map((l) => new Paragraph({ spacing: { before: 0, after: 0, line: 240 },
      children: [new TextRun({ text: l === "" ? " " : l, font: MONO, size })] })) })] })] });
}
const gap = () => new Paragraph({ spacing: { after: 60 }, children: [] });

// ---------- 讀實驗資料，所有數字都從 results.jsonl 算出來，不手抄 ----------
const rows = read(path.join(EXP, "results.jsonl")).trim().split("\n").map((l) => JSON.parse(l));
const run1 = read(path.join(EV, "run1_after_with_blank_context_bug", "results.jsonl")).trim().split("\n").map((l) => JSON.parse(l));
const mean = (xs) => xs.reduce((a, b) => a + b, 0) / (xs.length || 1);
const pick = (rs, v) => rs.filter((r) => r.variant === v);
function stats(rs) {
  const wins = rs.filter((r) => r.verified);
  const calls = rs.reduce((a, r) => a + r.model_calls, 0);
  const failed = rs.reduce((a, r) => a + r.format_failures, 0);
  return {
    n: rs.length, wins: wins.length,
    rate: `${wins.length}/${rs.length}（${Math.round((100 * wins.length) / rs.length)}%）`,
    rounds: mean(rs.map((r) => r.rounds)).toFixed(2),
    roundsOk: mean(wins.map((r) => r.rounds)).toFixed(2),
    calls: mean(rs.map((r) => r.model_calls)).toFixed(2),
    tool: `${Math.round((100 * (calls - failed)) / calls)}%`,
    wall: Math.round(mean(rs.map((r) => r.wall_seconds))),
    wallOk: Math.round(mean(wins.map((r) => r.wall_seconds))),
  };
}
const B = stats(pick(rows, "before")), A = stats(pick(rows, "after")), A1 = stats(pick(run1, "after"));
const CASES = [
  ["urllib3-37891", "urllib3", "CVE-2024-37891", "CWE-522", "類別常數，2 行"],
  ["deepdiff-58367", "deepdiff", "CVE-2025-58367", "CWE-915", "`_get_nested_obj`，6 行"],
  ["pip-1703", "pip", "CVE-2026-1703", "CWE-22", "`is_within_directory`，9 行"],
  ["webob-42353", "webob", "CVE-2024-42353", "CWE-601", "`_HTTPMove.__call__`，11 行"],
  ["idna-3651", "idna", "CVE-2024-3651", "CWE-407", "`valid_contextj`，約 40 行迴圈"],
];
const ok = (rs, v, c) => rs.filter((r) => r.variant === v && r.case === c);
const frac = (rs, v, c) => `${ok(rs, v, c).filter((r) => r.verified).length}/${ok(rs, v, c).length}`;
const secs = (rs, v, c) => Math.round(mean(ok(rs, v, c).map((r) => r.wall_seconds)));
function reasons(v, c) {
  const cnt = {};
  for (const r of ok(rows, v, c)) {
    for (const [k, n] of Object.entries(r.oracle_rejections)) cnt[k] = (cnt[k] || 0) + n;
    for (const [k, n] of Object.entries(r.format_reasons)) cnt[`LLM 呼叫失敗/${k}`] = (cnt[`LLM 呼叫失敗/${k}`] || 0) + n;
  }
  return cnt;
}
const NAMES = {
  "candidate.test.0/nonzero_exit": "修補後回歸測試失敗",
  "candidate.poc/patched_exploit_persists": "修補後漏洞仍可利用",
  "LLM 呼叫失敗/overlapping_edits": "修改範圍互相重疊（格式檢查擋下）",
};
const reasonText = (v, c) => {
  const e = Object.entries(reasons(v, c));
  return e.length ? e.map(([k, n]) => `${NAMES[k] || k} ${n} 次`).join("；") : "無";
};
const totalReasons = (v) => {
  const t = {};
  for (const c of CASES) for (const [k, n] of Object.entries(reasons(v, c[0]))) t[k] = (t[k] || 0) + n;
  return t;
};

// 具體差異例子：webob 第 1 次，Before 與 After 各自產生的第一個候選
const firstDiff = (v, c) => JSON.parse(read(path.join(EXP, "runs", v, `${c}-t1.result.json`))).all_candidates[0].diff;
const tail = (d) => d.split("\n").filter((l) => !l.startsWith("diff --git") && !l.startsWith("index ")).join("\n");
const testSummary = fs.existsSync(path.join(EV, "test_summary.txt")) ? read(path.join(EV, "test_summary.txt")).trim() : "";

const c = [];

// ---------- 標題 ----------
c.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 40 }, children: [run("指定作業 3：Agent 功能強化與實驗", { bold: true, size: 34, color: "1F3864" })] }));
c.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 120 }, children: [run("漏洞修補驗證 Agent（vulnrepair）", { bold: true, size: 26, color: "2F5597" })] }));
c.push(table([1800, 7838], null, [
  ["姓名／學號", "＿＿＿＿＿＿＿＿＿＿　／　＿＿＿＿＿＿＿＿＿＿"],
  ["繳交日期", "2026 年 12 月 6 日"],
  ["GitHub Repository", "https://github.com/curls0206/AI-Agent-Homework"],
  ["選用的技術", "Tool 輸入格式強化（跨行區塊替換），搭配 Error Handling（保留失敗原因碼）"],
  ["執行環境", "Windows 11、Podman 6.0.2（WSL2 machine）。Agent 與驗證沙箱都在 Podman 容器內，LLM server 是校內的 Ollama（llama3.3:70b）。"],
], { firstColFill: true, firstColBold: true }));

// ---------- 概述 ----------
c.push(h1("概述"));
c.push(p("作業 2 的 Agent 已經有完整流程：基準驗證、定位、產生修補、容器內驗證。老師的回饋是流程完整、證據充分，主要的改善方向有兩個：跨行程式碼的替換能力，以及目前沒修成功的漏洞案例，另外要持續保留失敗原因，不要把沒驗證過的修補當成功。這次作業就照這三點做。"));
c.push(p("我選的技術是改進 Tool 的輸入格式（讓 LLM 可以用行號範圍整段替換），並且在格式出錯時回報明確的原因碼（Error Handling）。是否成功仍然只由原本的 Oracle 判定，也就是修補要通過 baseline 比對的 build、回歸測試和攻擊檢查才算 `verified_fix`，新的格式不會讓任何修補更容易過關。"));

// ---------- 1 ----------
c.push(h1("1. 更新後程式碼（Updated Source Code）"));
c.push(p("原始碼在 https://github.com/curls0206/AI-Agent-Homework，作業 3 新增或修改的部分如下，執行方式寫在 `README.md` 的 3.6。"));
c.push(table([3300, 6338], ["檔案", "內容"], [
  ["`src/vulnrepair/block_edit.py`（新增）", "區塊編輯的 Tool：LLM 回傳 JSON，列出要替換的行號範圍和新的程式碼；Tool 檢查後自己產生 unified diff。包含所有格式錯誤的原因碼。"],
  ["`src/vulnrepair/cve_cases.py`（新增）", "載入 `cases/` 裡的真實 CVE 案例，建立 Git 基準版本並填入 harness 的 SHA-256。"],
  ["`src/vulnrepair/cli.py`", "`--generator` 新增 `ollama-block`。原本的 `ollama-replacement` 沒有改。"],
  ["`scripts/run_experiment.py`（新增）", "Before／After 實驗腳本：同一案例交錯執行兩版、逐次寫入結果、可中斷續跑、崩潰也會記錄。"],
  ["`cases/`（新增）", "5 個真實 CVE 案例（原始碼、PoC、回歸測試、scenario）。"],
  ["`sandbox/Containerfile.cve`（新增）", "這些案例的回歸測試需要 pytest 等套件，這個映像把它們裝好，驗證時仍然沒有網路。"],
  ["`tests/test_block_edit.py`、`tests/test_cve_cases.py`（新增）", "區塊編輯 20 項、案例檢查 5 項。每個產生的 diff 都用 `git apply` 實際套用來驗證。"],
], { splitRows: true }));
c.push(note(testSummary ? `全部測試在 Agent 容器內執行的結果：${testSummary}` : "全部測試在 Agent 容器內執行。"));

// ---------- 2 ----------
c.push(h1("2. 測試集（Test Dataset）"));
c.push(p("測試集是 5 個真實的 Python CVE，原始碼和 PoC、回歸測試都取自各專案的受影響版本。我挑的是修補範圍小、不需要編譯、也不依賴外部服務的案例，從只改 2 行到需要重寫約 40 行的迴圈都有。每個案例的 scenario 只給 CVE 描述和「問題在哪個函式、哪幾行」，不給修法。"));
c.push(table([1500, 1700, 1100, 1700, 3638], ["案例", "CVE", "CWE", "要改的位置", "Oracle 的判斷依據"], [
  ["urllib3", "CVE-2024-37891", "CWE-522", "類別常數，2 行", "跨網域轉址時，Proxy-Authorization 標頭不可被帶到新主機"],
  ["deepdiff", "CVE-2025-58367", "CWE-915", "`_get_nested_obj`，6 行", "路徑不可經由 `__dunder__` 屬性走到模組層級物件"],
  ["pip", "CVE-2026-1703", "CWE-22", "`is_within_directory`，9 行", "壓縮檔內與安裝目錄同字首的兄弟目錄不可通過檢查"],
  ["webob", "CVE-2024-42353", "CWE-601", "`_HTTPMove.__call__`，11 行", "`//attacker.com` 不可變成指向外部主機的轉址，一般路徑照常運作"],
  ["idna", "CVE-2024-3651", "CWE-407", "`valid_contextj`，約 40 行迴圈", "超長標籤的處理時間要回到線性，合法標籤的結果不變"],
], { splitRows: true }));
c.push(p("每個案例 × 3 次 × 2 個版本，共 30 次執行。Before 和 After 用同一個模型（llama3.3:70b）、同樣的提示詞上下文、同樣的預算（最多 3 輪、每輪 1 個候選）和同一個 Oracle，兩版交錯執行以避免順序造成偏差。", { spacing: { before: 80, after: 40 } }));
c.push(h2("測試集的限制"));
c.push(bullet("案例只有 5 個，比規範建議的 10 個少，所以用重複 3 次補足樣本，但這不等於 10 個不同的漏洞。"));
c.push(bullet("原本的 webob 定位說明最後一句寫了修法（應該拒絕 `//` 開頭的位置），這是修法層級的提示，我刪掉了那一句，其餘照原樣。"));
c.push(bullet("idna 的 CVE 描述本身就寫了 `else: break`，等於把修法講出來，這個案例拿到的資訊比其他案例多。我保留它，但解讀時要考慮這點。"));
c.push(bullet("案例原始碼是 Windows 檢出的 CRLF 換行，模型寫的 diff 是 LF，第一次試跑 10 次全部在套用修補時失敗。我把案例統一轉成 LF，Agent 本身沒有處理 CRLF，這是目前的限制。"));

// ---------- 3 ----------
c.push(h1("3. 改進前／改進後差異"));
c.push(table([1300, 4169, 4169], ["", "Before（作業 2，`ollama-replacement`）", "After（作業 3，`ollama-block`）"], [
  ["LLM 的輸出", "`old_stripped` / `new_stripped`：只能指定「某一行文字」換成「另一段文字」", "`start_line`、`end_line`、`old_first_line`、`new_lines`：指定行號範圍，整段換成多行新程式碼"],
  ["跨行替換", "舊文字必須剛好是檔案裡的一整行，多行敘述對不上就回報「no valid changes」；想加入新的 `if` 區塊時，模型只好把多個敘述硬塞進同一行", "可以刪除、插入、換成任意行數；新程式碼只取相對縮排，第一行對齊被替換範圍的縮排"],
  ["錯誤處理", "對不上就是一般例外，原因混在訊息裡", "固定的原因碼：`invalid_json`、`no_edits`、`bad_edit`、`missing_anchor`、`anchor_mismatch`、`out_of_context`、`bad_range`、`overlapping_edits`、`no_change`，都寫進追蹤"],
  ["驗證", "Critic 預審、Podman 容器內的 build／回歸／PoC", "完全相同，沒有任何放寬"],
], { splitRows: true, firstColBold: true }));
c.push(p("兩版差異不只是「格式」一項。After 還有兩個附帶的修改：新程式碼只取相對縮排（試跑時發現模型會整段多縮排 4 格），以及提示詞裡的失敗回饋改成乾淨的清單（Before 的提示詞會把「- none」這類字串當成上一輪的失敗原因）。Before 為了和作業 2 繳交的版本一致，這兩處我沒有動。", { spacing: { before: 80, after: 40 } }));
c.push(h2("一個具體的例子：webob 的同一個修補"));
c.push(p("下面是 webob 第 1 次執行時，兩版各自產生的第一個候選修補（節錄）。Before 要在原本那一行的位置加入一個 `if`，但格式只能換掉一行，所以模型把整個敘述擠在一行裡，還多寫了一個 `:`，結果是語法錯誤的 Python，Oracle 在回歸測試就拒絕了，它重試 3 輪都沒成功。After 直接插入兩行，1 輪就通過 Oracle。"));
c.push(p("Before：", { spacing: { before: 40, after: 20 }, run: { bold: true } }));
c.push(codeBox(tail(firstDiff("before", "webob-42353")).split("\n").slice(3).join("\n")));
c.push(p("After：", { spacing: { before: 60, after: 20 }, run: { bold: true } }));
c.push(codeBox(tail(firstDiff("after", "webob-42353")).split("\n").slice(3).join("\n")));
c.push(gap());

// ---------- 4 ----------
c.push(h1("4. 實驗報告（Experiment Report）"));
c.push(h2("4.1 問題（Problem）"));
c.push(p("作業 2 的 Agent 有兩個案例沒修成功。cwe78（命令注入）查證據發現原因不在模型不會修，而在 Tool 的輸入格式：要修的敘述橫跨三行時，單行格式根本比對不到，模型即使想出正確的修法也寫不進去。cwe22（路徑穿越，強化 PoC）則是模型寫的修補太弱，被 Oracle 拒絕，那是修補品質的問題，不是格式問題，這次的強化解決不了它。老師的回饋也指向跨行替換的能力。所以這次要處理的問題是：Agent 沒辦法表達跨行的修補。"));
c.push(h2("4.2 功能強化（Technical Enhancement）"));
c.push(p("我把 LLM 的輸出改成行號範圍的區塊編輯。流程是：LLM 看到帶行號的原始碼，回傳 `{\"edits\":[{\"start_line\", \"end_line\", \"old_first_line\", \"new_lines\"}]}`；Tool 先確認範圍合法、`old_first_line` 真的對得上那一行（防止模型看錯行號）、各段之間沒有重疊，然後自己算出 unified diff，再交給原本的 Critic 和 Oracle。任何一項不合就丟出原因碼，不會猜著套用。這個設計用到的是規範列的 Tool 輸入格式（Tool Selection 的延伸）和 Error Handling。"));
c.push(h2("4.3 實驗設計"));
c.push(bullet("自變數：產生修補的 Tool 格式（Before／After），其他條件相同，見第 2 節。"));
c.push(bullet("成功的唯一標準：被選用的候選取得 Oracle 的 `verified_fix`。例外、崩潰、沒有候選一律算失敗並記錄原因。"));
c.push(bullet("指標：成功率、平均輪數、平均 LLM 呼叫數、延遲、Tool 成功率（LLM 的呼叫是否產出能通過預審的 diff）。每個 run 的呼叫數就是輪數，因為每輪呼叫一次。"));
c.push(h2("4.4 結果"));
c.push(table([4000, 2819, 2819], ["指標", "Before", "After"], [
  ["成功率（`verified_fix`）", B.rate, A.rate],
  ["平均輪數（全部）", B.rounds, A.rounds],
  ["平均輪數（成功的 run）", B.roundsOk, A.roundsOk],
  ["平均 LLM 呼叫數", B.calls, A.calls],
  ["Tool 成功率", B.tool, A.tool],
  ["每個 run 平均耗時（秒）", String(B.wall), String(A.wall)],
  ["成功的 run 平均耗時（秒）", String(B.wallOk), String(A.wallOk)],
], { firstColBold: true, centerFrom: 1 }));
c.push(p("各案例成功次數（3 次中）與平均耗時：", { spacing: { before: 100, after: 40 } }));
c.push(table([1700, 1300, 1300, 1500, 1500, 2338], ["案例", "Before", "After", "Before 耗時（秒）", "After 耗時（秒）", "要改的位置"], CASES.map((k) => [
  k[1], frac(rows, "before", k[0]), frac(rows, "after", k[0]), String(secs(rows, "before", k[0])), String(secs(rows, "after", k[0])), k[4],
]), { firstColBold: true, centerFrom: 1 }));
c.push(p("沒成功的原因（Oracle 拒絕時的第一個失敗階段，加上 LLM 呼叫失敗）：", { spacing: { before: 100, after: 40 } }));
c.push(table([1700, 3969, 3969], ["案例", "Before", "After"], CASES.filter((k) => ok(rows, "before", k[0]).some((r) => !r.verified) || ok(rows, "after", k[0]).some((r) => !r.verified)).map((k) => [
  k[1], reasonText("before", k[0]), reasonText("after", k[0]),
]), { firstColBold: true, splitRows: true }));
c.push(h2("4.5 分析"));
c.push(bullet(`**成功率**：After ${A.rate}，Before ${B.rate}。差距全部來自 pip 和 webob，這兩個都要改多行或加一段判斷。urllib3 和 deepdiff 只改單行或幾行，兩版都 3/3，格式不構成差別。`.replace(/\*\*/g, "")));
c.push(bullet(`**輪數與延遲**：成功時 After 平均 ${A.roundsOk} 輪，Before ${B.roundsOk} 輪。整體耗時下降（${B.wall} → ${A.wall} 秒）主要是因為 Before 失敗時會用滿 3 輪。這不是模型變快，是少重試。`));
c.push(bullet("**Tool 成功率**：After 比 Before 低（" + A.tool + " 對 " + B.tool + "），因為 After 的檢查更嚴，範圍重疊或行號對不上會直接擋下並留下原因。Before 的 100% 並不代表修補是對的，上面 webob 的例子裡 Before 的 diff 也通過了預審，但內容是語法錯誤。所以這個指標只能說明格式有沒有出錯，不能代表修補品質。"));
c.push(bullet("**沒解決的案例**：idna 兩版都只有 1/3。After 失敗的 2 次，共 4 個候選都在回歸測試被 Oracle 擋下，其中一次還有 1 次 LLM 呼叫因為修改範圍重疊被格式檢查擋下。例如第 1 次的候選在 `if ...:` 後面直接接 `elif`，是語法錯誤的程式，沒有被當成成功。這個案例要重寫迴圈的邏輯，格式只是讓修補寫得進去，寫得對不對還是看模型，從失敗內容看這部分是模型這邊的限制。"));
c.push(bullet("**未驗證的修補沒有被當成成功**：兩版所有失敗的 run 都留下 Oracle 的拒絕階段或 LLM 呼叫的原因碼，沒有任何一個 run 在沒有 `verified_fix` 的情況下被算成功。"));
c.push(h2("4.6 這個實驗不能證明的事（效度）"));
c.push(bullet("樣本小：5 個案例，每邊 15 次執行，我沒有做顯著性檢定。「87% 對 53%」是這批資料的結果，不能直接推廣。LLM 本來就有隨機性，idna 這類案例的 1/3 或許只是運氣。"));
c.push(bullet("改變的不只一項：格式、相對縮排、乾淨的失敗回饋三件事同時改，我沒有逐項拿掉來測，所以不能把全部進步歸功於「跨行替換」。從 webob 和 pip 的失敗內容看，格式限制是主因，但這是觀察，不是控制實驗的結論。"));
c.push(bullet(`After 的設計不是一次定案：我先在作業 2 的 cwe78 範例上試跑，發現縮排問題後才加入相對縮排；第一輪正式實驗後又發現一個 bug（diff 結尾有空白行時，hunk 的行數標頭會多算，被 Critic 判定行數不符，deepdiff 因此 0/3）。修正前 After 是 ${A1.rate}，修正後是 ${A.rate}。修正前的結果保留在 \`evidence/run1_after_with_blank_context_bug/\`。這個 bug 是我的實作錯誤，不是技術的限制，但這代表 After 有為了這批案例而調整過，Before 沒有。`));
c.push(bullet("只用一個模型（llama3.3:70b），換成較小的模型結果可能不同；我沒有驗證。"));

// ---------- 5 ----------
c.push(h1("5. 結論（Conclusion）"));
c.push(p(`這次的強化針對作業 2 看到的限制：Agent 沒辦法表達跨行修補。把 Tool 的輸入格式從單行替換改成行號範圍的區塊編輯之後，在 5 個真實 CVE、每案 3 次的實驗中，成功率從 ${B.rate} 上升到 ${A.rate}，成功的 run 平均從 ${B.roundsOk} 輪降到 ${A.roundsOk} 輪。進步集中在 pip 和 webob 這類需要多行修補的案例；單行就能修的案例沒有差別。`));
c.push(p("結果要保守解讀。樣本只有 30 次執行，三項修改沒有分開測，After 也有為了案例調整過的痕跡。我能確定的是：改了格式之後，之前因為寫不進去而失敗的案例有一部分能修成功，而且所有成功都經過原本的 Oracle 驗證，沒有放寬標準。"));
c.push(p("還沒做到的部分：idna 這類需要重寫邏輯的案例仍然不穩定；Agent 沒有處理 CRLF 換行；案例數量比規範建議的少。作業 4 會補更多案例（包含編譯型的 C 案例），並考慮把三項修改拆開測，另外評估讓 LLM 根據 Oracle 的失敗證據先寫出根因再重寫（Self-Reflection），看能不能改善 idna 這類案例。"));

const doc = new Document({
  creator: "vulnrepair", title: "指定作業 3：Agent 功能強化與實驗",
  styles: {
    default: { document: { run: { font: FONT, size: 19 } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true, run: { font: FONT, size: 26, bold: true }, paragraph: { spacing: { before: 220, after: 80 }, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true, run: { font: FONT, size: 21, bold: true }, paragraph: { spacing: { before: 120, after: 50 }, outlineLevel: 1 } },
    ],
  },
  numbering: { config: [{ reference: "bul", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 420, hanging: 260 } } } }] }] },
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1134, right: 1134 } } },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [
      run("指定作業 3　｜　第 ", { size: 16, color: "7F7F7F" }),
      new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 16, color: "7F7F7F" }), run(" 頁", { size: 16, color: "7F7F7F" })] })] }) },
    children: c,
  }],
});
const out = path.join(__dirname, "..", "作業3_功能強化與實驗報告_漏洞修補驗證Agent.docx");
Packer.toBuffer(doc).then((b) => { fs.writeFileSync(out, b); console.log("wrote", out); });
