// Prose that interprets the experiment. Numbers quoted here come from
// evidence/experiment/results.jsonl (90 runs: 15 cases x 2 variants x 3 trials).
module.exports = {
  // tech document §12.4
  evaluation: [
    "整體來看，兩個版本各跑 45 次，單行取代（Before）有 20 次取得 verified_fix，區塊編輯（After）有 29 次，成功率是 44% 對 64%。逐案比較，After 比較好的有 7 個案例，Before 比較好的有 2 個（gitpython-22439 與 jinja2-22195），另外 6 個案例兩邊一樣。7 比 2 看起來偏向 After，但只有 9 個案例分得出高下，做符號檢定的雙尾 p 值約 0.18，每個案例也只重複 3 次，所以這份結果只能說是一個趨勢，不能當成已經證明區塊編輯比較好。",
    "把案例依「有沒有給位置」分開看，差異才比較清楚。scenario 給了漏洞位置的 9 個案例（27 次），Before 成功 9 次、After 成功 20 次；沒有給位置、要 Agent 自己定位的 6 個案例（18 次），Before 成功 11 次、After 成功 9 次，反而是 After 稍低。也就是說，區塊編輯的好處主要出現在位置已知、模型只需要專心寫修補的時候。",
    "Before 的失敗大多是修補有送進驗證，但被回歸測試（37 次）或 PoC（23 次）擋下來，代表模型寫出了格式正確、內容卻不對的單行修補；另外有 12 次連 diff 都沒產生（回覆裡找不到合法的修改）。After 的失敗結構不同：被 Oracle 拒絕的次數少了很多（回歸測試 23 次、PoC 5 次，部分原因是有些回覆根本沒走到驗證），但有 23 次回覆根本無法轉成 diff，其中 `anchor_mismatch`（模型抄錯了要修改的那一行）就有 16 次。這些原因我只看了統計與部分案例，沒有逐筆檢視每個修補，所以「為什麼單行修補容易被擋下」目前只是推測：很多漏洞需要同時改好幾行，單行取代做不到。",
    "兩個版本都沒有解出來的是 cjose-53938 與 h11-43859。我另外手寫了這兩個 CVE 的修法，丟進同一個 Oracle 都得到 verified_fix，所以案例本身是可解的，失敗是模型沒修好。cjose 的 After 多半卡在 C 語言編譯錯誤；h11 的 Before 九次呼叫都沒有產生合法的 diff。順帶一提，cjose 的 PoC 原本有個錯誤（驗證程式自己沒釋放記憶體，被 ASAN 的洩漏偵測誤判為漏洞仍在），連正確的修法也通不過，這是用手寫修法做對照時才發現的，修好後這個案例的 6 次重新跑過。",
  ],
  // tech document §13
  performance: [
    "After 的平均耗時（458 秒）比 Before（419 秒）高，但中位數反而較低（350 秒對 445 秒）。平均被少數很長的執行拉高：After 最長的一次是 2000 秒（h11-43859），原因我沒有逐筆追查，推測與共用伺服器的負載有關。這個差異不能解讀成區塊編輯比較慢，因為兩個版本交錯執行，都受到同樣的伺服器狀況影響，而且每個案例只有 3 次。",
    "成功的執行比較快：Before 成功的平均 278 秒，After 成功的 322 秒；失敗的執行大多是用完 3 輪才結束，耗時自然比較長。",
  ],
  // self-evaluation report §3.1
  successes: [
    "T01–T15 之中有 10 個案例在 3 次裡至少 2 次取得 verified_fix：aiohttp-23334、aiohttp-69224、deepdiff-58367、jinja2-34064、libyang-44673、multipart-53981、pip-1703、setuptools-47273、urllib3-37891、webob-42353。其中 deepdiff、setuptools、urllib3、aiohttp-69224、jinja2-34064、pip、webob 在 After 三次都成功。",
    "pip-1703 與 webob-42353 兩個案例，Before 6 次全部失敗，After 6 次全部成功，是區塊編輯差異最明顯的例子。",
    "T16–T20 的錯誤處理與防護測試都符合預期：LLM 連不上、沙箱映像不存在、驗證逾時都沒有輸出修補（逾時的情況容器也有被移除）；修改測試檔的修補在送去驗證前就被擋下。",
  ],
  // self-evaluation report §3.2
  failures: [
    "T01–T15 之中有 5 個案例 3 次裡成功不到 2 次（記為 Fail）：cjose-53938（0 次）、h11-43859（0 次）、jinja2-22195（0 次）、gitpython-22439（1 次）、idna-3651（1 次）。這些案例失敗時系統沒有輸出任何修補，不會把沒通過驗證的修補當成結果。",
    "jinja2-22195 與 gitpython-22439 在 Before 反而是 3/3，After 掉到 0/3 與 1/3。這兩個案例都沒有給位置，需要 Agent 自己找；它們是區塊編輯版本明顯比單行取代差的地方。",
  ],
  // self-evaluation report §3.3
  causes: [
    "區塊格式本身的錯誤：After 共有 23 次回覆無法轉成 diff：`anchor_mismatch` 16 次（模型抄錯錨點那一行）、`invalid_json` 4 次、`overlapping_edits` 3 次。jinja2-22195 的 After 有 6 次是 `anchor_mismatch`，這很可能是它失敗的主因。",
    "修補內容不對：Before 有 37 次被回歸測試、23 次被 PoC 擋下，代表模型改了，但沒有真的修好或改壞了別的功能。",
    "C 語言案例的編譯錯誤：libyang-44673 的失敗幾乎都是建置階段失敗，cjose-53938 的 After 也多半如此，編譯器的錯誤訊息目前沒有回饋給模型，下一輪幾乎沒有新資訊可用。",
  ],
};
