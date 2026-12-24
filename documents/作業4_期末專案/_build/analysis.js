// Prose that interprets the experiment. Numbers quoted here come from
// evidence/experiment/results.jsonl (90 runs: 15 cases x 2 variants x 3 trials).
module.exports = {
  // tech document §12.4
  evaluation: [
    "先看整體：兩個版本各跑 45 次，單行取代（Before）有 20 次拿到 verified_fix，區塊編輯（After）有 29 次，成功率是 44% 對 64%。一個案例一個案例比的話，After 比較好的有 7 個，Before 比較好的有 2 個（gitpython-22439 和 jinja2-22195），另外 6 個兩邊一樣。7 比 2 看起來是偏向 After，但真正分得出高下的只有 9 個案例，我做了符號檢定，雙尾 p 值大約 0.18，再加上每個案例只重複 3 次，所以我覺得這只能算是一個趨勢，不能說已經證明區塊編輯比較好。",
    "如果把案例依「有沒有給位置」分開看，差異就比較明顯了。scenario 有給漏洞位置的 9 個案例（27 次），Before 成功 9 次、After 成功 20 次；沒給位置、要 Agent 自己去找的 6 個案例（18 次），Before 成功 11 次、After 反而只有 9 次，稍微低一點。所以區塊編輯的好處，主要是在位置已經知道、模型只需要專心寫修補的時候才看得出來。",
    "Before 失敗的時候，多半是修補有送進去驗證，但被回歸測試（37 次）或 PoC（23 次）擋下來，也就是模型寫的單行修補格式沒問題，可是內容不對；另外還有 12 次連 diff 都沒產生（回覆裡找不到合法的修改）。After 的失敗情況就不太一樣：被 Oracle 拒絕的次數少很多（回歸測試 23 次、PoC 5 次，有一部分是因為有些回覆根本沒走到驗證那一步），但有 23 次回覆沒辦法轉成 diff，其中 `anchor_mismatch`（模型把要改的那一行抄錯）就佔了 16 次。這些原因我只看了統計數字和幾個案例，沒有一筆一筆去檢查每個修補，所以「為什麼單行修補比較容易被擋」現在只是我的推測：很多漏洞要同時改好幾行，而單行取代做不到這件事。",
    "兩個版本都沒解出來的是 cjose-53938 和 h11-43859。我自己另外手寫了這兩個 CVE 的修法，丟進同一個 Oracle 都能拿到 verified_fix，所以案例本身是解得開的，是模型沒修好。cjose 的 After 大多卡在 C 語言的編譯錯誤；h11 的 Before 九次呼叫都沒有產生合法的 diff。順便一提，cjose 的 PoC 原本有個錯誤：驗證程式自己沒有釋放記憶體，被 ASAN 的洩漏偵測當成漏洞還在，結果連正確的修法也過不了。這是我拿手寫修法來對照時才發現的，修好之後這個案例的 6 次也都重新跑過了。",
  ],
  // tech document §13
  performance: [
    "After 的平均耗時（458 秒）比 Before（419 秒）高，但中位數反而比較低（350 秒對 445 秒）。平均會比較高，是被少數特別久的執行拉上去的：After 最久的一次是 2000 秒（h11-43859），我沒有一筆一筆去查原因，猜可能跟共用伺服器當時的負載有關。這個差異不能解讀成區塊編輯比較慢，因為兩個版本是交錯著跑的，碰到的伺服器狀況差不多，而且每個案例也只有 3 次。",
    "成功的執行比較快：Before 成功的平均 278 秒，After 成功的 322 秒；失敗的那些大多是 3 輪都用完才結束，花的時間當然比較長。",
  ],
  // self-evaluation report §3.1
  successes: [
    "T01–T15 裡面有 10 個案例，3 次中至少有 2 次拿到 verified_fix：aiohttp-23334、aiohttp-69224、deepdiff-58367、jinja2-34064、libyang-44673、multipart-53981、pip-1703、setuptools-47273、urllib3-37891、webob-42353。其中 deepdiff、setuptools、urllib3、aiohttp-69224、jinja2-34064、pip、webob 在 After 是 3 次全部成功。",
    "pip-1703 和 webob-42353 這兩個案例，Before 是 3 次全部失敗，After 是 3 次全部成功，是區塊編輯差異最明顯的例子。",
    "T16–T20 的錯誤處理和防護測試結果都跟預期一樣：LLM 連不上、沙箱映像不存在、驗證逾時，這些情況都沒有輸出修補（逾時的時候容器也有被移除）；想修改測試檔的修補，在送去驗證之前就被擋掉了。",
  ],
  // self-evaluation report §3.2
  failures: [
    "T01–T15 裡有 5 個案例，3 次中成功不到 2 次（記為 Fail）：cjose-53938（0 次）、h11-43859（0 次）、jinja2-22195（0 次）、gitpython-22439（1 次）、idna-3651（1 次）。這些案例失敗的時候，系統沒有輸出任何修補，不會把沒通過驗證的修補當成結果交出去。",
    "jinja2-22195 和 gitpython-22439 在 Before 反而是 3/3，到了 After 掉成 0/3 和 1/3。這兩個案例都沒有給位置，要 Agent 自己去找，是區塊編輯版本明顯比單行取代差的地方。",
  ],
  // self-evaluation report §3.3
  causes: [
    "區塊格式本身的錯誤：After 一共有 23 次回覆沒辦法轉成 diff：`anchor_mismatch` 16 次（模型把錨點那一行抄錯）、`invalid_json` 4 次、`overlapping_edits` 3 次。jinja2-22195 的 After 就有 6 次是 `anchor_mismatch`，我覺得這很可能就是它失敗的主要原因。",
    "修補內容不對：Before 有 37 次被回歸測試擋下、23 次被 PoC 擋下，表示模型是有改，但沒有真的修好，或是把別的功能改壞了。",
    "C 語言案例的編譯錯誤：libyang-44673 失敗的那幾次幾乎都是建置階段就失敗，cjose-53938 的 After 也大多是這樣。編譯器的錯誤訊息目前沒有回饋給模型，所以下一輪模型幾乎拿不到新的資訊可以用。",
  ],
};
