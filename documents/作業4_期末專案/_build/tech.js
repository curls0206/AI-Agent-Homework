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
c.push(p("vulnrepair 會拿一筆漏洞資料，輸出一個驗證過的修補。它最大的特點是「寫修補」和「驗證修補」是分開的：LLM 只負責提出要改什麼，修補到底能不能用，要看容器裡實際跑出來的建置、回歸測試和 PoC。"));
c.push(table([1.4, 6], null, [
  ["輸入", "scenario JSON：CVE、CWE、描述、repository、位置提示（可有可無）、build／test／PoC 指令、預算"],
  ["輸出", "`repair-result.json`、`trace.jsonl`，成功的話還會有 `chosen.diff`"],
  ["成功定義", "候選修補拿到 `verified_fix`：修補前 PoC 打得進去、修補後被擋下，而且建置和回歸測試都通過"],
  ["執行形式", "跑在 Podman 容器裡的 CLI；LLM 由外部的 Ollama 提供"],
  ["實作語言", "Python 3.13，執行時只用標準函式庫"],
], { side: true }));
c.push(p("這份文件講的是 1.0 版實際做出來的東西。需求、目標和規劃請看《專案規劃文件》（VR-PLAN-001）。", after));

// 2
c.push(h1("2. 系統架構（System Architecture）"));
c.push(p("系統有三層。主機只負責把 Agent 容器啟動起來；Agent 容器裡面有自己的 Podman，負責做決策、呼叫 LLM 和存紀錄；每一條驗證指令都在一個新開的沙箱容器裡跑，跑完就刪掉。真正會執行到不能信任的程式（目標專案的程式、模型寫的修補）的，只有最裡面的沙箱。"));
c.push(...figure("deployment.png", 590, "圖 1　部署架構"));
c.push(table([1.6, 3.2, 2.6], ["邊界", "跨越的資料", "控管方式"], [
  ["Agent ↔ LLM server", "送出去的是漏洞描述、原始碼片段和上一輪失敗的摘要；回來的是 JSON", "回來的內容一律當作不可信任的資料來解析"],
  ["Agent ↔ 沙箱", "給它工作目錄和驗證腳本（唯讀）；拿回結束碼和輸出", "沒有網路、有資源上限、輸出也有上限"],
  ["主機 ↔ Agent", "CLI 參數；結果寫到掛載進去的 `/out`", "只掛載輸出目錄和映像儲存區"],
]));
c.push(p("我們選擇在容器裡再跑一層 Podman，而不是把主機的 Podman socket 掛進去，原因是這樣 Agent 只要求「能跑 privileged 容器」這一件事，不用管主機的路徑、Python 版本或 socket 怎麼設。", after));

// 3
c.push(h1("3. 元件架構（Component Architecture）"));
c.push(p("各個元件都是用 `ports.py` 裡定義的介面（Protocol）互相呼叫，Orchestrator 只認介面，所以測試的時候可以換成輸出固定的假元件，不用真的接 LLM。"));
c.push(table([1.5, 2.1, 4.4], ["元件", "模組", "責任"], [
  ["CLI", "`cli.py`", "解析參數、載入 scenario、把各元件組起來"],
  ["Orchestrator", "`orchestrator.py`", "跑回合迴圈、管時間和次數的預算、替候選排序、記錄決策過程"],
  ["Localizer", "`adapters.py`、`ollama_localizer.py`", "給出可疑的位置：直接用 scenario 給的，或是請 LLM 讀原始碼"],
  ["Generator", "`models.py`、`ollama_client.py`、`block_edit.py`", "組提示詞、呼叫模型、把回應轉成 unified diff"],
  ["Critic", "`patches.py`（PatchPolicy）", "不執行任何程式，只檢查 diff 的格式和能改的範圍"],
  ["Oracle", "`oracle.py`", "建立 baseline、套用修補、依序跑各項驗證、給出判定"],
  ["Snapshot", "`snapshot.py`", "從 Git 指定的版本匯出乾淨的工作目錄"],
  ["Harness", "`harness.py`", "用 SHA-256 綁住 PoC 和回歸測試，執行前後都檢查有沒有被改動"],
  ["Runner", "`runners.py`", "啟動沙箱容器、限制資源、收集輸出、用完清掉容器"],
  ["Run store／Trace", "`store.py`、`trace_view.py`", "寫出結果和事件、把像金鑰的字串遮掉、轉成讀得懂的執行紀錄"],
  ["Cases", "`cve_cases.py`", "把 `cases/` 裡的案例轉成可以執行的 scenario，需要的話順便建案例專用的映像"],
]));

// 4
c.push(h1("4. Agent 工作流程（Agent Workflow）"));
c.push(...figure("workflow.png", 430, "圖 2　單一任務的執行流程"));
c.push(h2("4.1 步驟說明"));
c.push(bullet("Baseline：先在還沒修補的版本上跑一次。建置和測試要過，PoC 要回報「打得進去」，不然任務就到這裡結束，因為少了這個基準，之後就沒辦法判斷修補有沒有效。"));
c.push(bullet("定位：拿到檔案和行號範圍。從第二輪開始，如果上一輪 PoC 有輸出，會連同失敗資訊一起請定位器重新判斷（這只影響由 LLM 定位的情況）。"));
c.push(bullet("生成：每個位置跟模型要一個候選。模型回的格式不對也不會直接中斷，只要回合數和呼叫次數還有剩，就進下一輪再試。"));
c.push(bullet("預審：政策檢查沒過的 diff 直接丟掉，不會送進容器。"));
c.push(bullet("驗證：同一個候選會用兩個全新的工作目錄，一個跑建置和回歸測試，另一個跑 PoC，這樣前面步驟留下來的檔案就不會影響安全方面的判定。"));
c.push(bullet("收斂：只要有 `verified_fix` 就停；如果有好幾個都通過，就挑改動檔案和行數最少的。"));
c.push(h2("4.2 追蹤輸出"));
c.push(p("每次執行完都可以用 `show-trace` 照順序看每個步驟，格式像下面這樣（節錄）："));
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
c.push(p("模型的位址、名稱和金鑰用 `--ollama-host`、`--ollama-model`、`--ollama-api-key` 指定。整個任務還有幾個上限：回合數、候選數、驗證次數、模型呼叫次數和總時間。評估的時候設成最多 3 輪、總時間 5400 秒。", after));
c.push(p("會選 llama3.3:70b，是因為在我們能用的自架模型裡，它寫程式的能力算比較好，又剛好能在共用的伺服器上跑，而且漏洞資料不用送到外面的服務。"));

// 6
c.push(h1("6. 工具設計（Tool Design）"));
c.push(p("Agent 用到的工具分兩種：一種是把模型的想法轉成實際修改的工具，另一種是真的去執行程式、拿到事實的工具。兩種的結果都會影響下一步怎麼做。"));
c.push(h2("6.1 區塊編輯工具（最終系統使用）"));
c.push(p("模型會看到帶行號的目標範圍（目標函式再往前、往後各 3 行），然後回答「要把哪幾行換成什麼」："));
c.push(code(`{"edits": [{"start_line": 79, "end_line": 87,
            "old_first_line": "<第 79 行的原文>",
            "new_lines": ["<新程式碼第 1 行>", "    <新程式碼第 2 行>"]}]}`));
c.push(p("這個工具不讓模型自己寫 diff。行號、縮排和 hunk 標頭都是程式算的，檢查沒過的話會回報固定的原因碼：", after));
c.push(table([2.2, 5.4], ["原因碼", "發生條件"], [
  ["`invalid_json`、`no_edits`、`bad_edit`", "回覆不是 JSON、沒有任何編輯，或欄位的型別不對"],
  ["`missing_anchor`、`anchor_mismatch`", "沒附起始行的原文，或跟那一行實際的內容對不起來"],
  ["`out_of_context`、`bad_range`", "行號超出給模型看的範圍，或起始行比結束行大"],
  ["`overlapping_edits`", "兩個編輯的範圍重疊了"],
  ["`no_change`", "套用之後跟原本的程式一樣"],
  ["`no_context`", "提示詞裡沒有可用的原始碼清單"],
]));
c.push(p("縮排的部分，我們只看模型回覆裡各行之間的相對關係，再把整段移到原本第一行的位置。起始行原文是一個防呆的設計：模型常常把行號算錯一兩行，沒有這個檢查的話，就會改到不對的地方。", after));
c.push(h2("6.2 單行替換工具（比較基準）"));
c.push(p("模型回覆 `{\"changes\": [{\"old_stripped\": ..., \"new_stripped\": ...}]}`，工具會逐行把去掉縮排的內容拿來比對，對上了就替換。它沒辦法表達跨好幾行的敘述，也不能插入一整個區塊，所以只留著當評估時的對照組。"));
c.push(h2("6.3 沙箱執行工具（Podman Runner）"));
c.push(p("輸入是一條指令（argv 陣列和逾時秒數）加上工作目錄，輸出是結束碼、標準輸出、原因碼和判定。指令不會經過 shell 字串拼接。每次啟動容器都固定帶下面這些限制："));
c.push(table([2.4, 5.2], ["限制", "設定"], [
  ["網路", "`--network none`"],
  ["檔案系統", "`--read-only`；`/tmp` 為 noexec 的 tmpfs"],
  ["權限", "`--cap-drop ALL`、`no-new-privileges`、使用者 10001"],
  ["資源", "記憶體 512 MB、64 個行程、1 顆 CPU"],
  ["輸出與時間", "輸出超過 1 MB 就截斷並判為失敗；逾時就強制移除容器"],
  ["映像", "用 `sha256:` 的映像 ID 指定，不接受會變動的標籤"],
  ["工作目錄", "裡面有符號連結或硬連結就拒絕執行"],
], { side: true }));
c.push(h2("6.4 驗證指令（由案例提供）"));
c.push(p("拿 pip 的案例當例子，回歸測試和 PoC 都放在唯讀的 `/harness`："));
c.push(code(`"test_commands": [{"name": "regression", "timeout_seconds": 60,
  "argv": ["python", "-m", "pytest", "/harness/test_regression_cve_2026_1703.py",
           "-q", "--tb=short", "-p", "no:cacheprovider"]}],
"poc_command": {"name": "pip-path-traversal-poc", "timeout_seconds": 30,
  "argv": ["python", "/harness/poc.py"]}`));

// 7
c.push(h1("7. 記憶設計（Memory Design）"));
c.push(p("只有同一個任務內的短期記憶（`InMemoryRepairMemory`）。任務結束就丟掉，不跨任務，也不寫進資料庫。"));
c.push(table([1.6, 6], null, [
  ["寫入時機", "候選修補送去 Oracle 驗證，但沒有通過的時候"],
  ["內容", "任務 ID、候選 ID、整體判定、判定摘要，還有 PoC 輸出的前 400 個字元"],
  ["讀取時機", "下一輪生成之前；定位器只會拿 PoC 的輸出"],
  ["容量", "提示詞最多帶最近 6 筆；同一個候選只記一次"],
  ["不記錄", "格式錯誤、沒能產生 diff 的回覆，以及被 Critic 擋下的候選"],
], { side: true }));
c.push(p("限制：判定摘要都是固定的句子（例如「建置或回歸測試未通過」），編譯器和測試框架吐出來的錯誤訊息並沒有回饋給模型。而且 PoC 要等建置和測試都通過才會跑，所以建置失敗的那一輪，模型能拿到的資訊很少。", after));

// 8
c.push(h1("8. RAG 設計（RAG Design）"));
c.push(p("這個系統沒有用 RAG。寫修補需要的資料就是目標函式本身和漏洞描述，這兩樣都能直接拿到：位置是用行號指定的，照行號讀檔就好，並沒有什麼需要做向量檢索的知識庫。定位的時候如果要看比較大範圍的原始碼，用的是程式寫死的篩選規則，不是檢索模型：先照描述裡的套件名稱幫檔案排序、再照函式名稱過濾，最後依 CWE 類型做一次樣式預掃描，總量上限是 160,000 bytes。如果以後想把「類似漏洞的歷史修補」拿來當參考，那時候才有引入檢索的理由。"));

// 9
c.push(h1("9. 提示詞與 Agent 邏輯（Prompt / Agent Logic）"));
c.push(h2("9.1 控制流程由程式決定"));
c.push(p("LLM 不能自己決定要不要呼叫工具、什麼時候結束，或是算不算成功。它只回答兩種問題：漏洞在哪裡、要改哪幾行。其他的事（要不要重試、要不要驗證、能不能算成功）都是 Orchestrator 和 Oracle 照固定規則做的。這樣做少了一點彈性，但換來的是每次行為都一樣、紀錄也查得到。"));
c.push(h2("9.2 修補生成提示詞"));
c.push(p("系統訊息裡規定了輸出的格式和規則（6.1 那種 JSON、行號要照清單上的、範圍不能重疊、只改必要的地方）。使用者訊息的結構長這樣："));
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
c.push(p("系統訊息要求只輸出 JSON。使用者訊息裡有漏洞描述、CWE 預掃描的結果、建議的四步分析順序和帶行號的原始碼，要模型回傳 `file_path`、`function_name`、`start_line`、`end_line`、`confidence` 和一句理由。", after));
c.push(h2("9.4 位置提示的規則"));
c.push(p("scenario 裡寫的位置理由只能說「問題在哪裡、少了哪種檢查」，不能寫具體要怎麼修，也不能寫參數或數值。漏洞描述是直接用公開的 CVE 內容，其中有幾筆本身就已經透露了修法，這些列在第 14 節。"));

// 10
c.push(h1("10. 容器與部署（Container / Deployment）"));
c.push(table([1.9, 3.1, 2.6], ["映像", "基底與內容", "用途"], [
  ["`vulnrepair-agent`", "quay.io/podman/stable 5.8.9（digest 固定）＋ Python 3.13、git", "Agent 本體，還有裡面的 Podman"],
  ["`vulnrepair-sandbox`", "python:3.11-alpine（digest 固定），非 root", "demo 和範例用的驗證"],
  ["`vulnrepair-sandbox-cve`", "同上＋固定版本的 pytest、orderly-set、markupsafe", "大部分的 Python 案例"],
  ["案例專用映像（6 個）", "`cases/<名稱>/Containerfile`：aiohttp ×2、GitPython、setuptools；cjose、libyang 用 ubuntu:22.04 與建置工具鏈", "需要特定套件版本，或需要編譯環境的案例"],
]));
c.push(p("Agent 映像是用根目錄的 `Containerfile` 建的；其他映像由 Agent 容器在第一次用到的時候才建，存在 `vulnrepair-store` 這個磁碟區裡。建置的時候需要網路，但實際跑驗證時沒有網路。", after));
c.push(h2("10.1 啟動時的檢查"));
c.push(p("入口腳本一開始會先把 cgroup 的 cpu、memory、pids 控制權交給子群組。如果做不到（通常是忘了加 `--privileged`），就直接結束，不會在沒有資源限制的情況下硬跑。"));
c.push(h2("10.2 安全取捨"));
c.push(p("`--privileged` 是在容器裡再跑 Podman 一定要的，也就是說 Agent 容器本身的權限很大。我們覺得這可以接受，是因為 Agent 容器裡只跑我們自己的程式，不能信任的東西只會進到裡面那層沙箱。真的要用在正式環境的話，建議把整個 Agent 放在專用的虛擬機裡。"));

// 11
c.push(h1("11. 錯誤處理（Error Handling）"));
c.push(p("原則有兩個：每種失敗都要有名字，而且任何失敗都不能變成成功（fail-closed）。"));
c.push(table([2.4, 3.2, 2], ["狀況", "處理", "最終判定"], [
  ["LLM 連不上或逾時（生成）", "記下 `provider_errors`；回合和次數還有剩就重試", "無修補"],
  ["回覆格式錯誤", "原因碼寫進紀錄，不產生候選", "無修補"],
  ["diff 違反政策", "Critic 拒絕，並記下原因碼", "不送驗證"],
  ["diff 套不上", "Oracle 在套用這一步就停止", "`rejected`"],
  ["建置或回歸測試失敗", "不執行 PoC", "`rejected`"],
  ["PoC 仍可利用", "記進 Memory，下一輪用", "`rejected`"],
  ["指令逾時", "強制移除容器", "`inconclusive`"],
  ["映像不存在、runner 異常", "停止驗證", "`infra_error`"],
  ["驗證腳本被改動", "雜湊對不上就停止", "`infra_error`"],
  ["Baseline 不成立", "不生成修補", "無修補"],
  ["總時間用盡", "停止目前的步驟，把已有的紀錄存起來", "無修補"],
]));
c.push(p("政策檢查會拒絕的有：路徑穿越、符號連結、二進位 patch、改名或複製檔案，以及想改 `.git`、測試檔、建置設定和 `poc_`／`scanner_` 開頭檔案的修補。", after));
c.push(h2("11.1 開發中遇到並修掉的問題"));
c.push(bullet("diff 結尾的空白內容行被去掉，造成 hunk 的行數對不上。作業 3 的時候處理過一次，這次期末加案例時在 h11 又出現了，所以這次改成在 `models.py` 從根本修掉。"));
c.push(bullet("C 專案建置完會產生符號連結，runner 會因此拒絕執行。我們沒有放寬 runner 的限制，而是在建置指令的最後把連結換成一般檔案。"));
c.push(bullet("urllib3 這個案例原本完全沒有回歸測試，等於只檢查了 PoC。期末我補寫了 4 個測試，也把作業 3 通過的 6 個修補重新驗證一次（全部還是通過）。作業 3 報告裡寫「案例都通過回歸測試」，當時其實是不對的。"));
c.push(bullet("cjose 的 PoC 會讓任何修補都過不了。原因是 PoC 的 C 程式沒有釋放自己配置的記憶體，ASAN 的洩漏偵測在程式結束時會以結束碼 1 離開，而 `poc.py` 把結束碼 1 一律當成堆積溢位。這個問題是我自己手寫了該 CVE 的修法、丟給 Oracle 對照時才發現的（因為「故意改壞」的檢查只能證明壞修補會被擋，看不出好修補也被擋）。我的修法是執行 PoC 時關掉洩漏偵測，只留溢位偵測，原本 cjose 的 6 次結果作廢，重新跑過。"));

// 12
c.push(h1("12. 評估（Evaluation）"));
c.push(h2("12.1 方法"));
c.push(p("一共 15 個真實 CVE，每個案例每個版本跑 3 次，總共 90 次。Before 用單行替換工具，After 用區塊編輯工具；兩邊用的模型、程式碼範圍、預算和 Oracle 都一樣，而且兩個版本是交錯著跑的。在跑模型之前，我先用 `check-cases` 確認每個案例的驗證本身是有效的：沒修補的版本要能重現漏洞，而且故意塞進語法錯誤的修補要會被擋下來（15 個案例全部通過）。"));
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
c.push(p("時間幾乎都花在等模型。評估時用的是跟別人共用的 Ollama 伺服器，只要伺服器上有別的模型在用，llama3.3:70b 就得重新載入，我量到單次呼叫光是載入就要 111 到 283 秒，生成速度大約每秒 4.7 個 token。所以這裡的耗時比較像是當時伺服器的狀況，不能當成系統本身的效能，也不能直接跟作業 3 的數字比。", after));
analysis.performance.forEach((t) => c.push(p(t)));
c.push(p("可以改善的方向：換成專用的模型伺服器，或設定 `keep_alive` 讓模型一直留在記憶體裡；把同一個任務的多個候選平行送出去；把建置結果快取起來，這樣 C 專案就不用每個候選都重新 configure。"));

// 14
c.push(h1("14. 限制（Limitations）"));
c.push(h2("14.1 系統限制"));
c.push(bullet("`verified_fix` 只表示通過這支 PoC 和這組測試，不代表這個漏洞所有的變形都被封住了。"));
c.push(bullet("各案例的回歸測試涵蓋程度不一樣。「故意改壞」的檢查只能證明測試有載入到目標檔案，不能證明被修改的那個分支有被測到。"));
c.push(bullet("一次只處理一個位置範圍裡的修改，需要跨好幾個檔案的修補這次沒有做。"));
c.push(bullet("建置和測試的錯誤訊息沒有回饋給模型。"));
c.push(bullet("區塊編輯只驗證過用 LF 換行的原始碼。"));
c.push(bullet("只在 Windows 11 ＋ WSL2、amd64 上實測。"));
c.push(h2("14.2 評估的解讀限制"));
c.push(bullet("有些 CVE 的描述本身就提到修法了：urllib3（缺少哪個標頭名稱）、idna（少了 `else: break`）、h11（沒有呼叫 `validate()`）、cjose（長度上限的算式）、webob（說修補要擋掉 `//` 開頭的位置）。這幾個案例的成功，不能解讀成模型自己推理出修法。"));
c.push(bullet("區塊編輯工具是我看過作業 3 的結果之後才調整的（縮排處理、hunk 行數），單行替換沒有得到同樣的調整，這對 Before 不太公平。"));
c.push(bullet("urllib3 的回歸測試是我自己補寫的，其他案例用的都是它們原本就有的測試。"));
c.push(bullet("libming（CVE-2026-24146）本來也想放進來，但拿到的原始碼不完整，PoC 用的又是事先編好的執行檔，測不到修補有沒有效，所以拿掉了。"));
c.push(bullet("每個案例只跑了 3 次，單一案例的差異有可能只是運氣。"));

// 15
c.push(h1("15. 安裝與操作（Installation & Operation）"));
c.push(h2("15.1 需求"));
c.push(p("需要 Podman（我是用 6.0.2 測的），而且要能執行 privileged 容器；建置的時候要連得上網路，也要連得到提供 llama3.3:70b 的 Ollama。主機上不用裝 Python 或 Git。虛擬機建議有 4 GiB 以上的可用記憶體。"));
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
  ["LLM `unreachable`", "在 Windows／macOS 上，`127.0.0.1` 指的是虛擬機；要改用主機的位址（見 README 3.3）"],
  ["單次呼叫要數分鐘", "模型正在重新載入，把 `--ollama-timeout-seconds` 調到 900"],
  ["評估中斷", "把同一個指令再跑一次，已經完成的項目會自動跳過"],
  ["判定為 `infra_error`", "看 `trace.jsonl`；這不代表修補好不好"],
]));
c.push(p("完整的步驟、環境變數和預期的輸出，請看專案裡的 `README.md`。", after));

write({
  title: "技術文件 - 漏洞修補驗證 Agent", footer: "VR-TECH-001　技術文件", children: c,
  out: path.join(__dirname, "..", "期末_技術文件_漏洞修補驗證Agent.docx"),
});
