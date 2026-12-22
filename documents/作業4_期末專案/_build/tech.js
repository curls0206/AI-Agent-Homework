// B. 技術文件（How）
const path = require("path");
const { p, h1, h2, bullet, table, code, gap, figure, front, write } = require("./common");
const { summary } = require("./results");
const analysis = require("./analysis");

const S = summary();
const B = S.byVariant.before, A = S.byVariant.after;
const PENDING = `（實驗進行中：目前完成 ${S.total}/${S.expected} 次，本節在全部完成後填入。）`;
const after = { spacing: { before: 100, after: 100 } };
const c = [];

c.push(...front({
  title: "技術文件", docId: "VR-TECH-001", version: "1.0（期末正式版）", date: "2026 年 12 月 27 日",
  revisions: [["1.0", "2026-12-27", "首次發行：架構、設計、部署、評估與操作說明。"]],
  tocRange: "1-1",
}));

// 1
c.push(h1("1. 系統概述（System Overview）"));
c.push(p("vulnrepair 接收一筆漏洞資料，輸出經過驗證的修補。它的特點是生成與驗證分開：LLM 只提出修改內容，修補能不能用，由容器裡實際執行的建置、回歸測試和 PoC 決定。"));
c.push(table([1.4, 6], null, [
  ["輸入", "scenario JSON：CVE、CWE、描述、repository、位置提示（選填）、build／test／PoC 指令、預算"],
  ["輸出", "`repair-result.json`、`trace.jsonl`，成功時另有 `chosen.diff`"],
  ["成功定義", "候選修補取得 `verified_fix`：修補前 PoC 可利用、修補後被擋下，且建置與回歸測試通過"],
  ["執行形式", "Podman 容器內的 CLI；LLM 由外部 Ollama 提供"],
  ["實作語言", "Python 3.13；執行期只用標準函式庫"],
], { side: true }));
c.push(p("本文件描述 1.0 版的實作。需求、目標與規劃見《專案規劃文件》（VR-PLAN-001）。", after));

// 2
c.push(h1("2. 系統架構（System Architecture）"));
c.push(p("系統有三個執行層次。主機只負責啟動 Agent 容器；Agent 容器內含自己的 Podman，負責決策、呼叫 LLM 和保存紀錄；每一條驗證指令則在一個新建的沙箱容器裡執行，結束後刪除。會執行到不受信任程式碼（目標專案、模型寫的修補）的只有沙箱層。"));
c.push(...figure("deployment.png", 590, "圖 1　部署架構"));
c.push(table([1.6, 3.2, 2.6], ["邊界", "跨越的資料", "控管方式"], [
  ["Agent ↔ LLM server", "漏洞描述、原始碼片段、前次失敗摘要；回傳 JSON", "回應一律當作不可信任的資料解析"],
  ["Agent ↔ 沙箱", "工作目錄與驗證腳本（唯讀）；回傳結束碼與輸出", "無網路、資源上限、輸出上限"],
  ["主機 ↔ Agent", "CLI 參數；結果寫到掛載的 `/out`", "只掛載輸出目錄與映像儲存區"],
]));
c.push(p("用巢狀 Podman 而不是把主機的 Podman socket 掛進容器，原因是 Agent 只需要「能跑 privileged 容器」這一個前提，不依賴主機的路徑、Python 版本或 socket 設定。", after));

// 3
c.push(h1("3. 元件架構（Component Architecture）"));
c.push(p("各元件透過 `ports.py` 定義的介面（Protocol）互相呼叫，Orchestrator 只認介面。測試時可以換成固定輸出的假元件，不需要 LLM。"));
c.push(table([1.5, 2.1, 4.4], ["元件", "模組", "責任"], [
  ["CLI", "`cli.py`", "解析參數、載入 scenario、組裝各元件"],
  ["Orchestrator", "`orchestrator.py`", "回合迴圈、時間與次數預算、候選排序、決策追蹤"],
  ["Localizer", "`adapters.py`、`ollama_localizer.py`", "回傳可疑位置：直接使用 scenario，或請 LLM 閱讀原始碼"],
  ["Generator", "`models.py`、`ollama_client.py`、`block_edit.py`", "組提示詞、呼叫模型、把回應轉成 unified diff"],
  ["Critic", "`patches.py`（PatchPolicy）", "不執行程式，只檢查 diff 的格式與可修改範圍"],
  ["Oracle", "`oracle.py`", "建立 baseline、套用修補、依序執行驗證、給出判定"],
  ["Snapshot", "`snapshot.py`", "從 Git 指定版本匯出乾淨的工作目錄"],
  ["Harness", "`harness.py`", "以 SHA-256 綁定 PoC 與回歸測試，執行前後檢查是否被改動"],
  ["Runner", "`runners.py`", "啟動沙箱容器、限制資源、收集輸出、清除容器"],
  ["Run store／Trace", "`store.py`、`trace_view.py`", "寫出結果與事件；遮蔽類似金鑰的字串；轉成可讀追蹤"],
  ["Cases", "`cve_cases.py`", "把 `cases/` 轉成可執行的 scenario，必要時建置案例專用映像"],
]));

// 4
c.push(h1("4. Agent 工作流程（Agent Workflow）"));
c.push(...figure("workflow.png", 430, "圖 2　單一任務的執行流程"));
c.push(h2("4.1 步驟說明"));
c.push(bullet("Baseline：先在未修補的版本上跑一次。建置和測試要通過、PoC 要回報「可利用」，否則任務到此結束，因為之後無法分辨修補有沒有效。"));
c.push(bullet("定位：取得檔案與行號範圍。第二輪起，如果上一輪 PoC 有輸出，會連同失敗資訊請定位器重新判斷（只影響由 LLM 定位的情況）。"));
c.push(bullet("生成：每個位置向模型要一個候選。模型回覆格式不對時不會中斷，只要回合和呼叫次數還有剩就進下一輪。"));
c.push(bullet("預審：政策不通過的 diff 直接丟棄，不進容器。"));
c.push(bullet("驗證：同一個候選用兩個全新的工作目錄，一個跑建置與回歸測試，另一個跑 PoC，避免前面步驟留下的檔案影響安全判定。"));
c.push(bullet("收斂：有 `verified_fix` 就停；多個通過時選改動檔案和行數最少的。"));
c.push(h2("4.2 追蹤輸出"));
c.push(p("每次執行可用 `show-trace` 看到依序的步驟，格式如下（節錄）："));
c.push(code(`1  Input        使用者提供漏洞任務 demo-cwe-79
2  Action       Tool Call: Oracle.baseline → Podman 容器執行 build / regression / PoC
3  Observation  baseline 可用：baseline vulnerability evidence established`));

// 5
c.push(h1("5. LLM 設定（LLM Configuration）"));
c.push(table([2, 2.8, 2.8], ["項目", "定位（Localizer）", "修補生成（Generator）"], [
  ["模型", "llama3.3:70b", "llama3.3:70b"],
  ["服務", "Ollama `/api/chat`（容器外）", "同左"],
  ["temperature", "0.0", "0.7"],
  ["輸出上限（num_predict）", "600 tokens", "2048 tokens"],
  ["回應格式", "`format: json`", "`format: json`"],
  ["串流", "關閉", "關閉"],
  ["單次逾時", "900 秒（評估時的設定）", "900 秒（評估時的設定）"],
], { side: true }));
c.push(p("模型位址、名稱和金鑰由 `--ollama-host`、`--ollama-model`、`--ollama-api-key` 指定。整個任務另有上限：回合數、候選數、驗證次數、模型呼叫次數和總時間。評估時設定最多 3 輪、總時間 5400 秒。", after));
c.push(p("選 llama3.3:70b 是因為它是可用的自架模型中寫程式能力較好、又能在共用伺服器上執行的選擇；漏洞資訊不需要送到外部服務。"));

// 6
c.push(h1("6. 工具設計（Tool Design）"));
c.push(p("Agent 的工具有兩類：把模型意圖轉成修改的工具，以及執行程式取得事實的工具。兩類的結果都會影響下一步決策。"));
c.push(h2("6.1 區塊編輯工具（最終系統使用）"));
c.push(p("模型看到帶行號的目標範圍（函式前後各 3 行），回覆要把哪幾行換成什麼："));
c.push(code(`{"edits": [{"start_line": 79, "end_line": 87,
            "old_first_line": "<第 79 行的原文>",
            "new_lines": ["<新程式碼第 1 行>", "    <新程式碼第 2 行>"]}]}`));
c.push(p("工具不讓模型自己寫 diff。行號、縮排和 hunk 標頭都由程式計算，檢查失敗時回報固定的原因碼：", after));
c.push(table([2.2, 5.4], ["原因碼", "發生條件"], [
  ["`invalid_json`、`no_edits`、`bad_edit`", "回覆不是 JSON、沒有編輯、欄位型別錯誤"],
  ["`missing_anchor`、`anchor_mismatch`", "沒有附起始行原文，或與該行實際內容不符"],
  ["`out_of_context`、`bad_range`", "行號超出給模型看的範圍，或起訖顛倒"],
  ["`overlapping_edits`", "兩個編輯範圍重疊"],
  ["`no_change`", "套用後和原始碼相同"],
  ["`no_context`", "提示詞裡沒有可用的原始碼清單"],
]));
c.push(p("縮排只取模型回覆中各行的相對關係，整段平移到原本第一行的位置。起始行原文是防呆：模型常把行號算錯一兩行，沒有這個檢查就會改到別的地方。", after));
c.push(h2("6.2 單行替換工具（比較基準）"));
c.push(p("模型回覆 `{\"changes\": [{\"old_stripped\": ..., \"new_stripped\": ...}]}`，工具逐行比對去掉縮排後的內容再替換。它無法表達跨行敘述或插入區塊，保留下來只作為評估的對照組。"));
c.push(h2("6.3 沙箱執行工具（Podman Runner）"));
c.push(p("輸入是一條指令（argv 陣列、逾時秒數）和工作目錄，輸出是結束碼、標準輸出、原因碼與判定。指令不經過 shell 字串拼接。每次啟動容器固定帶下列限制："));
c.push(table([2.4, 5.2], ["限制", "設定"], [
  ["網路", "`--network none`"],
  ["檔案系統", "`--read-only`；`/tmp` 為 noexec 的 tmpfs"],
  ["權限", "`--cap-drop ALL`、`no-new-privileges`、使用者 10001"],
  ["資源", "記憶體 512 MB、64 個行程、1 顆 CPU"],
  ["輸出與時間", "輸出超過 1 MB 截斷並判為失敗；逾時強制移除容器"],
  ["映像", "以 `sha256:` 映像 ID 指定，不接受浮動標籤"],
  ["工作目錄", "含符號連結或硬連結時拒絕執行"],
], { side: true }));
c.push(h2("6.4 驗證指令（由案例提供）"));
c.push(p("以 pip 案例為例，回歸測試和 PoC 都放在唯讀的 `/harness`："));
c.push(code(`"test_commands": [{"name": "regression", "timeout_seconds": 60,
  "argv": ["python", "-m", "pytest", "/harness/test_regression_cve_2026_1703.py",
           "-q", "--tb=short", "-p", "no:cacheprovider"]}],
"poc_command": {"name": "pip-path-traversal-poc", "timeout_seconds": 30,
  "argv": ["python", "/harness/poc.py"]}`));

// 7
c.push(h1("7. 記憶設計（Memory Design）"));
c.push(p("只有任務內的短期記憶（`InMemoryRepairMemory`）。任務結束即丟棄，不跨任務、不寫入資料庫。"));
c.push(table([1.6, 6], null, [
  ["寫入時機", "候選經 Oracle 驗證但沒有通過"],
  ["內容", "任務 ID、候選 ID、整體判定、判定摘要、PoC 輸出前 400 字元"],
  ["讀取時機", "下一輪生成前；定位器只取 PoC 輸出"],
  ["容量", "提示詞最多帶最近 6 筆；同一候選只記一次"],
  ["不記錄", "格式錯誤而沒有產生 diff 的回覆、被 Critic 擋下的候選"],
], { side: true }));
c.push(p("限制：判定摘要是固定句子（例如「建置或回歸測試未通過」），編譯器和測試框架的錯誤訊息沒有回饋給模型。PoC 只在建置與測試都通過後才執行，所以建置失敗的那一輪，模型拿到的資訊很少。", after));

// 8
c.push(h1("8. RAG 設計（RAG Design）"));
c.push(p("本系統未使用 RAG。修補需要的內容是目標函式本身和漏洞描述，兩者都能直接取得：位置由行號指定，依行號讀檔即可，沒有需要向量檢索的知識庫。定位階段需要看較大範圍的原始碼時，用的是程式化的篩選而不是檢索模型：依描述中的套件名稱排序檔案、依函式名稱過濾，再加上依 CWE 類型的樣式預掃描，總量上限 160,000 bytes。若未來加入「類似漏洞的歷史修補」作為參考，才有引入檢索的理由。"));

// 9
c.push(h1("9. 提示詞與 Agent 邏輯（Prompt / Agent Logic）"));
c.push(h2("9.1 控制流程由程式決定"));
c.push(p("LLM 不能自行決定要不要呼叫工具、何時結束或是否成功。它只回答兩種問題：漏洞在哪裡、要改哪幾行。其餘（是否重試、是否驗證、能否算成功）都是 Orchestrator 和 Oracle 的固定規則。這樣做犧牲了彈性，換到可重現的行為和可稽核的紀錄。"));
c.push(h2("9.2 修補生成提示詞"));
c.push(p("系統訊息規定輸出格式與規則（6.1 的 JSON、行號取自清單、不得重疊、只改必要的部分）。使用者訊息的結構如下："));
c.push(code(`CVE: <cve_id>  CWE: <cwe_id>
Vulnerability: <漏洞描述>

Vulnerable code in <檔案> (the number before ':' is the line number ...):
<帶行號的原始碼>

Fix the security vulnerability described above. Keep the function's normal,
legitimate behavior working: only change what is needed to remove the vulnerability.

Previously rejected patches (do not repeat these):   <- 只在第二輪之後出現
- <候選 ID>: <判定>: <摘要>
  PoC stdout: <輸出>

Reply with the JSON object described in the system message.`));
c.push(h2("9.3 定位提示詞"));
c.push(p("系統訊息要求只輸出 JSON。使用者訊息包含漏洞描述、CWE 預掃描結果、建議的四步分析順序和帶行號的原始碼，要求回傳 `file_path`、`function_name`、`start_line`、`end_line`、`confidence` 和一句理由。", after));
c.push(h2("9.4 位置提示的規則"));
c.push(p("scenario 裡的位置理由只能描述「哪裡、缺少哪種檢查」，不寫具體修法、參數或數值。漏洞描述則沿用公開的 CVE 內容，其中幾筆本身就帶有修法線索，列在第 14 節。"));

// 10
c.push(h1("10. 容器與部署（Container / Deployment）"));
c.push(table([1.9, 3.1, 2.6], ["映像", "基底與內容", "用途"], [
  ["`vulnrepair-agent`", "quay.io/podman/stable 5.8.9（digest 固定）＋ Python 3.13、git", "Agent 本體與巢狀 Podman"],
  ["`vulnrepair-sandbox`", "python:3.11-alpine（digest 固定），非 root", "demo 與範例的驗證"],
  ["`vulnrepair-sandbox-cve`", "同上＋固定版本的 pytest、orderly-set、markupsafe", "多數 Python 案例"],
  ["案例專用映像（6 個）", "`cases/<名稱>/Containerfile`：aiohttp ×2、GitPython、setuptools；cjose、libyang 用 ubuntu:22.04 與建置工具鏈", "需要特定套件版本或編譯環境的案例"],
]));
c.push(p("Agent 映像用根目錄的 `Containerfile` 建置；其他映像由 Agent 容器在第一次使用時建置，存在 `vulnrepair-store` 磁碟區。建置需要網路，驗證執行時沒有網路。", after));
c.push(h2("10.1 啟動時的檢查"));
c.push(p("入口腳本先把 cgroup 的 cpu、memory、pids 控制權委派給子群組。做不到（通常是少了 `--privileged`）就直接結束，不會在沒有資源限制的情況下執行。"));
c.push(h2("10.2 安全取捨"));
c.push(p("`--privileged` 是巢狀 Podman 的必要條件，代表 Agent 容器本身權限很大。可接受的理由是 Agent 容器只執行本專案的程式；不受信任的內容只進內層沙箱。正式環境建議把整個 Agent 放在專用的虛擬機。"));

// 11
c.push(h1("11. 錯誤處理（Error Handling）"));
c.push(p("原則是失敗要有名字，而且任何失敗都不能變成成功（fail-closed）。"));
c.push(table([2.4, 3.2, 2], ["狀況", "處理", "最終判定"], [
  ["LLM 連不上或逾時（生成）", "記錄 `provider_errors`；回合與次數有剩就重試", "無修補"],
  ["回覆格式錯誤", "原因碼寫入追蹤，不產生候選", "無修補"],
  ["diff 違反政策", "Critic 拒絕並記錄原因碼", "不送驗證"],
  ["diff 套不上", "Oracle 在套用階段停止", "`rejected`"],
  ["建置或回歸測試失敗", "不執行 PoC", "`rejected`"],
  ["PoC 仍可利用", "記入 Memory 供下一輪", "`rejected`"],
  ["指令逾時", "強制移除容器", "`inconclusive`"],
  ["映像不存在、runner 異常", "停止驗證", "`infra_error`"],
  ["驗證腳本被改動", "雜湊不符即停止", "`infra_error`"],
  ["Baseline 不成立", "不生成修補", "無修補"],
  ["總時間用盡", "停止目前步驟，保存已有紀錄", "無修補"],
]));
c.push(p("政策檢查拒絕的內容包括：路徑穿越、符號連結、二進位 patch、改名或複製、修改 `.git`、測試檔、建置設定與 `poc_`／`scanner_` 開頭的檔案。", after));
c.push(h2("11.1 開發中遇到並修掉的問題"));
c.push(bullet("diff 結尾的空白內容行被去除，導致 hunk 行數對不上。作業 3 時第一次處理，期末擴充案例時在 h11 上再次出現，這次改在 `models.py` 的根源修正。"));
c.push(bullet("C 專案建置後產生符號連結，runner 拒絕執行。沒有放寬 runner 的限制，改在建置指令最後把連結換成一般檔案。"));
c.push(bullet("urllib3 案例原本沒有任何回歸測試，等於只檢查 PoC。期末補寫 4 個測試，並把作業 3 通過的 6 個修補重驗一次（全部仍通過）。作業 3 報告中「案例皆通過回歸測試」的敘述在當時並不正確。"));
c.push(bullet("cjose 的 PoC 讓任何修補都通不過。PoC 的 C 程式沒有釋放自己配置的記憶體，ASAN 的洩漏偵測在程式結束時以結束碼 1 離開，而 `poc.py` 把結束碼 1 一律當成堆積溢位。這個問題是手寫該 CVE 的修法、丟進 Oracle 對照時才發現的（破壞檢查只驗證「壞修補會被擋」，看不出「好修補也被擋」）。修法是在執行 PoC 時關閉洩漏偵測，只保留溢位偵測；原本 cjose 的 6 次結果作廢，重新跑過。"));

// 12
c.push(h1("12. 評估（Evaluation）"));
c.push(h2("12.1 方法"));
c.push(p("15 個真實 CVE，每案每版本執行 3 次，共 90 次。Before 使用單行替換工具，After 使用區塊編輯工具；模型、程式碼範圍、預算和 Oracle 相同，兩版交錯執行。跑模型之前，先用 `check-cases` 確認每個案例的驗證是有效的：未修補版本能重現漏洞，且故意插入語法錯誤的修補會被擋下（15/15 通過）。"));
c.push(h2("12.2 整體結果"));
if (!S.complete) c.push(p(PENDING));
c.push(table([3.2, 2.2, 2.2], ["指標", "Before（單行替換）", "After（區塊編輯）"], [
  ["成功率（verified_fix）", B.rate, A.rate],
  ["　有給位置的案例", S.located.before.rate, S.located.after.rate],
  ["　Agent 自行定位的案例", S.agent.before.rate, S.agent.after.rate],
  ["平均輪數（全部／成功者）", `${B.rounds} / ${B.roundsWin}`, `${A.rounds} / ${A.roundsWin}`],
  ["平均 LLM 生成呼叫數", B.calls, A.calls],
  ["Tool 成功率（回覆能轉成 diff）", B.tool, A.tool],
], { side: true, centerFrom: 1 }));
c.push(h2("12.3 各案例結果"));
c.push(table([2.4, 1.9, 0.8, 1.1, 1, 1], ["案例", "CVE", "CWE", "位置", "Before", "After"], S.perCase.map((x) => {
  const cell = (list) => (list.length ? `${list.filter((r) => r.verified).length}/${list.length}` : "—");
  return [x.name + (x.language === "c" ? "（C）" : ""), x.cve, x.cwe.replace("CWE-", ""), x.located ? "給定" : "自行定位", cell(x.before), cell(x.after)];
}), { centerFrom: 2, size: 17 }));
c.push(h2("12.4 分析"));
if (analysis.evaluation.length) analysis.evaluation.forEach((t) => c.push(p(t)));
else c.push(p(PENDING));
c.push(h2("12.5 失敗分布"));
const names = { before: "Before", after: "After" };
const join = (list, cut) => list.map(([k, n]) => `${k.slice(0, cut)} ${n}`).join("；") || "無";
const failRows = ["before", "after"].map((v) => [names[v], join(S.rejections[v], 60), join(S.formats[v], 40)]);
c.push(table([1.1, 4.2, 3.2], ["版本", "Oracle 拒絕（第一個失敗的階段與次數）", "回覆無法轉成 diff（原因與次數）"], failRows, { size: 16 }));

// 13
c.push(h1("13. 效能（Performance）"));
c.push(table([3.2, 2.2, 2.2], ["每次執行耗時（秒）", "Before", "After"], [
  ["平均", String(B.latency), String(A.latency)],
  ["中位數", String(B.latencyMedian), String(A.latencyMedian)],
  ["成功者平均", String(B.latencyWin), String(A.latencyWin)],
  ["最長", String(B.latencyMax), String(A.latencyMax)],
], { side: true, centerFrom: 1 }));
c.push(p("耗時幾乎都花在等模型。評估期間使用的是與他人共用的 Ollama 伺服器：伺服器上有其他模型在使用時，llama3.3:70b 需要重新載入，實測單次呼叫的載入時間在 111 到 283 秒之間，生成速度約每秒 4.7 個 token。因此這裡的耗時反映當時的伺服器狀況，不能當作系統本身的效能，也不能和作業 3 的數字直接比較。", after));
analysis.performance.forEach((t) => c.push(p(t)));
c.push(p("改善方向：使用專用的模型伺服器或設定 `keep_alive` 讓模型常駐；把同一任務的多個候選平行送出；建置結果快取，避免 C 專案每個候選都重新 configure。"));

// 14
c.push(h1("14. 限制（Limitations）"));
c.push(h2("14.1 系統限制"));
c.push(bullet("`verified_fix` 只代表通過這支 PoC 和這組測試，不代表漏洞的所有變形都已封住。"));
c.push(bullet("回歸測試涵蓋度不一。破壞檢查只能證明測試有載入目標檔案，不能證明涵蓋了被修改的分支。"));
c.push(bullet("一次只處理一個位置範圍內的修改；需要跨多個檔案的修補不在本期範圍。"));
c.push(bullet("建置與測試的錯誤訊息沒有回饋給模型。"));
c.push(bullet("區塊編輯只驗證過 LF 換行的原始碼。"));
c.push(bullet("只在 Windows 11 ＋ WSL2、amd64 上實測。"));
c.push(h2("14.2 評估的解讀限制"));
c.push(bullet("部分 CVE 描述本身就指出修法：urllib3（缺少的標頭名稱）、idna（缺少 `else: break`）、h11（沒有呼叫 `validate()`）、cjose（長度上限的算式）、webob（說明修補必須擋下 `//` 開頭的位置）。這些案例的成功不能解讀成模型自己推理出修法。"));
c.push(bullet("區塊編輯工具是看過作業 3 案例的結果後才調整的（縮排處理、hunk 行數），單行替換沒有得到同等的調整。"));
c.push(bullet("urllib3 的回歸測試由本專案補寫，其餘取自各案例原有的測試。"));
c.push(bullet("libming（CVE-2026-24146）原本也要納入，但取得的原始碼不完整、PoC 用的是預先編好的執行檔，無法測到修補，因此移除。"));
c.push(bullet("每案只有 3 次，單一案例的差異可能只是隨機性。"));

// 15
c.push(h1("15. 安裝與操作（Installation & Operation）"));
c.push(h2("15.1 需求"));
c.push(p("Podman（實測 6.0.2）、可執行 privileged 容器、建置時可連網、可連到提供 llama3.3:70b 的 Ollama。主機不需要安裝 Python 或 Git。建議虛擬機可用記憶體 4 GiB 以上。"));
c.push(h2("15.2 安裝與建置"));
c.push(code(`git clone https://github.com/curls0206/AI-Agent-Homework.git
cd AI-Agent-Homework
podman machine init
podman machine start
podman build --network=host -t vulnrepair-agent -f Containerfile .
podman volume create vulnrepair-store`));
c.push(h2("15.3 操作（PowerShell）"));
c.push(code(`# 共用參數
$run = "run --rm --privileged --network=host -v vulnrepair-store:/var/lib/containers -v \${PWD}\\out:/out" -split " "
New-Item -ItemType Directory -Force out | Out-Null

podman @run vulnrepair-agent demo                      # 離線示範，不需要 LLM
podman @run vulnrepair-agent test                      # 全部測試
podman @run vulnrepair-agent check-cases               # 檢查 15 個案例
podman @run vulnrepair-agent experiment --cases pip-1703 --trials 1 \`
  --ollama-timeout-seconds 900 --ollama-host http://<位址>:11434 --ollama-model llama3.3:70b`));
c.push(h2("15.4 輸出與除錯"));
c.push(table([3.2, 4.4], ["現象", "處理"], [
  ["`cgroup v2 is not writable`", "加上 `--privileged`"],
  ["`netavark ... nftables error`", "建置與執行都加 `--network=host`"],
  ["LLM `unreachable`", "Windows／macOS 上 `127.0.0.1` 指虛擬機；改用主機位址（見 README 3.3）"],
  ["單次呼叫要數分鐘", "模型正在重新載入；把 `--ollama-timeout-seconds` 調到 900"],
  ["評估中斷", "重跑同一指令，會跳過已完成的項目"],
  ["判定為 `infra_error`", "看 `trace.jsonl`；這不代表修補好壞"],
]));
c.push(p("完整步驟、環境變數與預期輸出見專案的 `README.md`。", after));

write({
  title: "技術文件 - 漏洞修補驗證 Agent", footer: "VR-TECH-001　技術文件", children: c,
  out: path.join(__dirname, "..", "期末_技術文件_漏洞修補驗證Agent.docx"),
});
