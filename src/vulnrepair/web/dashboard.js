// 唯讀的執行結果儀表板（前端）。
// 從後端的 /api/runs 取得執行清單與每次執行的詳細結果，顯示：
//   左側執行清單、KPI 統計、基準線、各候選的驗證矩陣、驗證證據、事件軌跡與 diff。
// 所有內容都用 textContent 填入、不把字串當 HTML 解析，避免被結果檔裡的字串注入腳本。
"use strict";

// 常數：自動刷新間隔 10 秒、diff 最多顯示 4000 行、單段輸出最多顯示 30000 字元（避免頁面被超大內容拖垮）
const REFRESH_INTERVAL_MS = 10000;
const MAX_DIFF_LINES = 4000;
const MAX_OUTPUT_CHARS = 30000;

// 整個頁面的狀態：執行清單、目前選中的執行與候選、詳細資料、自動刷新設定，
// 以及進行中請求的 AbortController（新請求開始時可取消舊的，避免舊資料覆蓋新資料）
const state = {
  runs: [],
  selectedRunId: null,
  selectedCandidateId: null,
  detail: null,
  autoRefresh: true,
  timer: null,
  listController: null,
  detailController: null,
  refreshing: false,
  currentDiff: "",
};

// 頁面元素的快取（啟動時由 cacheElements 填入）
const elements = {};

// 依 id 取元素
function byId(id) {
  return document.getElementById(id);
}

// 建立元素的小工具：指定標籤、樣式類別與文字（用 textContent，不會解析 HTML）
function node(tag, className, text) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (text !== undefined && text !== null) item.textContent = String(text);
  return item;
}

// 設定元素文字；值是空的就顯示備用文字
function setText(target, value, fallback = "-") {
  target.textContent = value === undefined || value === null || value === "" ? fallback : String(value);
}

// 確保拿到陣列（資料不合預期時退回空陣列，不會讓頁面壞掉）
function asArray(value) {
  return Array.isArray(value) ? value : [];
}

// 確保拿到物件
function asObject(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

// 轉成有限數字，失敗用備用值
function numeric(value, fallback = 0) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

// 取得數量：陣列取長度，數字取數值
function countOf(value) {
  return Array.isArray(value) ? value.length : Math.max(0, numeric(value));
}

// 超過長度就截斷並註明
function truncate(value, limit) {
  const text = value === undefined || value === null ? "" : String(value);
  return text.length > limit ? `${text.slice(0, limit)}\n[output truncated in dashboard]` : text;
}

// 把長編號縮短顯示
function shortId(value, size = 12) {
  const text = value === undefined || value === null ? "" : String(value);
  return text.length > size ? `${text.slice(0, size)}...` : text || "-";
}

// 金額格式（四位小數）
function formatMoney(value) {
  return `$${numeric(value).toFixed(4)}`;
}

// 耗時格式：毫秒、秒、或「分 秒」
function formatDuration(value) {
  const seconds = numeric(value);
  if (seconds < 1) return `${Math.round(seconds * 1000)}ms`;
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 2 : 1)}s`;
  const minutes = Math.floor(seconds / 60);
  return `${minutes}m ${Math.round(seconds % 60)}s`;
}

// 整數加千分位
function formatInteger(value) {
  return Math.max(0, Math.round(numeric(value))).toLocaleString();
}

// 日期時間格式（台灣時區習慣，24 小時制）；無法解析就原樣顯示
function formatDate(value) {
  if (!value) return "時間未知";
  const normalized = typeof value === "number" && value < 1000000000000 ? value * 1000 : value;
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat("zh-TW", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(date);
}

// 狀態代碼對應的中文說明
const STATUS_COPY = {
  verified_fix: "已驗證修復",
  rejected: "已拒絕",
  inconclusive: "證據不足",
  infra_error: "基礎設施錯誤",
  pass: "通過",
  passed: "通過",
  fail: "失敗",
  failed: "失敗",
  error: "錯誤",
  skipped: "略過",
  not_run: "未執行",
  clean: "乾淨",
  blocked: "已阻擋",
  vulnerable: "仍有漏洞",
  finding_present: "發現仍存在",
  harness_error: "驗證工具錯誤",
  not_available: "無法取得",
  timeout: "逾時",
};

// 狀態統一轉小寫；沒有值視為 inconclusive
function normalizeStatus(value) {
  return String(value || "inconclusive").toLowerCase();
}

// 取得狀態的顯示文字
function statusLabel(value) {
  const key = normalizeStatus(value);
  return STATUS_COPY[key] || key.replaceAll("_", " ");
}

// 狀態對應的樣式：通過類（綠）、失敗類（紅）、不確定類（黃）
function statusClass(value) {
  const key = normalizeStatus(value);
  if (["verified_fix", "pass", "passed", "clean", "blocked"].includes(key)) return "status-verified";
  if (["rejected", "fail", "failed", "error", "infra_error", "vulnerable", "finding_present", "harness_error", "timeout"].includes(key)) return "status-rejected";
  if (["inconclusive", "skipped", "not_run", "not_available"].includes(key)) return "status-inconclusive";
  return "";
}

// 建立狀態徽章元素
function badge(value) {
  return node("span", `status-badge ${statusClass(value)}`, statusLabel(value));
}

// 把訊息放進螢幕閱讀器專用的播報區（無障礙）
function announce(message) {
  setText(elements.announcer, message, "");
}

// 更新頂端的連線狀態指示（上線／離線／警告）
function setConnection(mode, label) {
  elements.connectionStatus.classList.remove("is-online", "is-offline", "is-warning");
  if (mode) elements.connectionStatus.classList.add(mode);
  setText(elements.connectionLabel, label);
}

// 切換左側清單的顯示狀態：載入中、沒有資料、錯誤、搜尋無結果，或正常顯示清單
function setRailState(name, message = "") {
  [elements.railLoading, elements.railEmpty, elements.railError, elements.railNoResults].forEach((item) => {
    item.hidden = true;
  });
  elements.runList.hidden = name === "loading" || name === "empty" || name === "error";
  if (name === "loading") elements.railLoading.hidden = false;
  if (name === "empty") elements.railEmpty.hidden = false;
  if (name === "error") {
    elements.railError.hidden = false;
    setText(elements.railErrorMessage, message, "API 暫時無法使用。");
  }
  if (name === "no-results") elements.railNoResults.hidden = false;
}

// 取得 JSON 的共用函式：不快取、可被取消；回應不是合法 JSON 或狀態碼不是 2xx 都丟出錯誤
async function requestJson(url, controller) {
  const response = await fetch(url, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal: controller.signal,
  });
  let payload;
  try {
    payload = await response.json();
  } catch (error) {
    throw new Error(`伺服器回傳無效 JSON (${response.status})`);
  }
  if (!response.ok) {
    const detail = asObject(payload).error || asObject(payload).message || `HTTP ${response.status}`;
    throw new Error(String(detail));
  }
  return payload;
}

// 從清單中找出某次執行的摘要
function getSummary(runId = state.selectedRunId) {
  return state.runs.find((run) => String(run.run_id) === String(runId)) || {};
}

// 決定執行的整體狀態：優先用後端算好的；否則有選定修補就是已驗證，其餘依驗證結果推斷
function inferRunStatus(run, summary = {}) {
  if (summary.status) return normalizeStatus(summary.status);
  if (run.chosen) return "verified_fix";
  const verdicts = asArray(run.validations).map((validation) => normalizeStatus(validation.overall));
  if (verdicts.includes("infra_error")) return "infra_error";
  if (verdicts.length && verdicts.every((verdict) => verdict === "rejected")) return "rejected";
  return "inconclusive";
}

// 畫出左側執行清單：先依搜尋文字與狀態篩選，再逐項建立按鈕（點擊即切換到該次執行）
function renderRunList() {
  const query = elements.runSearch.value.trim().toLowerCase();
  const filter = elements.verdictFilter.value;
  const filtered = state.runs.filter((run) => {
    const haystack = `${run.task_id || ""} ${run.run_id || ""}`.toLowerCase();
    return (!query || haystack.includes(query)) && (filter === "all" || normalizeStatus(run.status) === filter);
  });

  elements.runList.replaceChildren();
  setText(elements.runCount, filtered.length);
  if (!filtered.length && state.runs.length) {
    setRailState("no-results");
    return;
  }
  setRailState("ready");

  const fragment = document.createDocumentFragment();
  filtered.forEach((run) => {
    const button = node("button", "run-item");
    button.type = "button";
    const runId = String(run.run_id || "");
    const selected = runId === String(state.selectedRunId || "");
    button.classList.toggle("is-selected", selected);
    if (selected) button.setAttribute("aria-current", "true");
    button.setAttribute("aria-label", `${run.task_id || "未命名任務"}, ${statusLabel(run.status)}`);

    const top = node("span", "run-item-top");
    top.append(node("span", "run-task", run.task_id || "未命名任務"), badge(run.status));
    const id = node("code", "run-id", runId || "run id unavailable");
    const meta = node("span", "run-item-meta");
    const counts = `${countOf(run.candidates)} candidates / ${countOf(run.validations)} validations`;
    meta.append(node("span", "", counts), node("span", "", formatDate(run.updated_at)));
    button.append(top, id, meta);
    button.addEventListener("click", () => selectRun(runId));
    fragment.append(button);
  });
  elements.runList.append(fragment);
}

// 重新載入執行清單：取消舊請求、更新連線狀態、排序（新的在前）；
// 如果目前選的執行不在清單中就改選第一個，最後載入它的詳細資料。
// quiet 模式用於背景自動刷新，不會讓畫面閃一下載入中。
async function refreshRuns(options = {}) {
  if (state.refreshing && !options.force) return;
  state.refreshing = true;
  elements.refreshButton.disabled = true;
  elements.refreshButton.textContent = "刷新中";
  elements.runList.setAttribute("aria-busy", "true");
  if (!state.runs.length) setRailState("loading");
  if (state.listController) state.listController.abort();
  const controller = new AbortController();
  state.listController = controller;

  try {
    const payload = await requestJson("/api/runs", controller);
    const runs = asArray(asObject(payload).runs).slice();
    runs.sort((a, b) => {
      const left = new Date(a.updated_at || 0).getTime();
      const right = new Date(b.updated_at || 0).getTime();
      return right - left;
    });
    state.runs = runs;
    const invalidRuns = Math.max(0, numeric(asObject(payload).invalid_runs));
    const truncated = asObject(payload).truncated === true;
    if (invalidRuns || truncated) {
      const notices = [];
      if (invalidRuns) notices.push(`${invalidRuns} 筆無效資料`);
      if (truncated) notices.push("清單已截斷");
      setConnection("is-warning", `API 已連線 / ${notices.join(" / ")}`);
    } else {
      setConnection("is-online", "API 已連線");
    }
    setText(elements.lastSynced, new Intl.DateTimeFormat("zh-TW", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(new Date()));
    if (!runs.length) {
      state.selectedRunId = null;
      state.detail = null;
      elements.runList.replaceChildren();
      setText(elements.runCount, 0);
      setRailState("empty");
      showPlaceholder();
      return;
    }
    if (!runs.some((run) => String(run.run_id) === String(state.selectedRunId))) {
      state.selectedRunId = String(runs[0].run_id || "");
    }
    renderRunList();
    await loadDetail(state.selectedRunId, { quiet: Boolean(options.quiet) });
  } catch (error) {
    if (error.name === "AbortError") return;
    setConnection("is-offline", "API 無法連線");
    if (!state.runs.length) setRailState("error", error.message);
    announce(`刷新失敗: ${error.message}`);
  } finally {
    if (state.listController === controller) state.listController = null;
    state.refreshing = false;
    elements.runList.removeAttribute("aria-busy");
    elements.refreshButton.disabled = false;
    elements.refreshButton.textContent = "立即刷新";
  }
}

// 選擇一次執行：更新狀態、重畫清單並載入詳細資料
async function selectRun(runId) {
  if (!runId) return;
  state.selectedRunId = runId;
  state.selectedCandidateId = null;
  renderRunList();
  await loadDetail(runId);
}

// 顯示「請選擇執行」的提示畫面
function showPlaceholder() {
  elements.dashboard.hidden = true;
  elements.detailError.hidden = true;
  elements.detailPlaceholder.hidden = false;
}

// 顯示詳細資料載入失敗的畫面
function showDetailError(message) {
  elements.dashboard.hidden = true;
  elements.detailPlaceholder.hidden = true;
  elements.detailError.hidden = false;
  setText(elements.detailErrorMessage, message, "API 暫時無法使用。");
}

// 載入單次執行的完整資料。若使用者在等待期間又換了選擇，就丟棄這次結果；
// 背景刷新失敗時保留目前畫面，只顯示警告。
async function loadDetail(runId, options = {}) {
  if (!runId) return;
  if (!options.quiet) {
    elements.detailError.hidden = true;
    elements.detailPlaceholder.hidden = false;
    elements.detailPlaceholder.setAttribute("aria-busy", "true");
  }
  if (state.detailController) state.detailController.abort();
  const controller = new AbortController();
  state.detailController = controller;
  try {
    const payload = await requestJson(`/api/runs/${encodeURIComponent(runId)}`, controller);
    if (String(state.selectedRunId) !== String(runId)) return;
    const run = asObject(asObject(payload).run);
    if (!run.run_id) throw new Error("回應缺少 run_id");
    state.detail = run;
    renderDetail(run);
    announce(`已載入任務 ${run.task_id || run.run_id}`);
  } catch (error) {
    if (error.name === "AbortError") return;
    if (String(state.selectedRunId) === String(runId)) {
      if (options.quiet && state.detail) {
        setConnection("is-warning", "API 已連線 / 細節刷新失敗");
        announce(`細節刷新失敗，保留目前畫面: ${error.message}`);
      } else {
        showDetailError(error.message);
      }
    }
  } finally {
    elements.detailPlaceholder.removeAttribute("aria-busy");
    if (state.detailController === controller) state.detailController = null;
  }
}

// 把一次執行的資料畫到頁面各區塊（標題、KPI、中繼資料、基準線、矩陣、證據、軌跡）；
// 沒有選候選時預設選用被採用的那個，否則第一個
function renderDetail(run) {
  const summary = getSummary(run.run_id);
  const candidates = asArray(run.all_candidates);
  const validations = asArray(run.validations);
  const chosen = asObject(run.chosen);
  const chosenId = chosen.candidate_id || asObject(summary.chosen).candidate_id;
  const stillExists = candidates.some((candidate) => String(candidate.candidate_id) === String(state.selectedCandidateId));
  if (!stillExists) state.selectedCandidateId = chosenId || (candidates[0] && candidates[0].candidate_id) || null;

  elements.detailPlaceholder.hidden = true;
  elements.detailError.hidden = true;
  elements.dashboard.hidden = false;

  setText(elements.selectedTaskTitle, run.task_id, "未命名任務");
  setText(elements.selectedRunId, run.run_id);
  const runStatus = inferRunStatus(run, summary);
  elements.selectedStatus.className = `status-badge ${statusClass(runStatus)}`;
  setText(elements.selectedStatus, statusLabel(runStatus));

  renderKpis(run, candidates, validations);
  renderMeta(run);
  renderBaseline(run);
  renderMatrix(candidates, validations, chosenId);
  renderCandidateInspection(candidates, validations);
  renderTrace(asArray(run.trace));
}

// 畫 KPI：候選數、驗證數、模型呼叫與 token、耗時與輪數、費用
function renderKpis(run, candidates, validations) {
  const cost = asObject(run.cost);
  const budget = asObject(run.budget);
  const passing = validations.filter((item) => normalizeStatus(item.overall) === "verified_fix").length;
  setText(elements.kpiCandidates, candidates.length);
  setText(elements.kpiCandidatesNote, `${formatInteger(cost.candidates_seen || candidates.length)} seen`);
  setText(elements.kpiValidations, validations.length);
  setText(elements.kpiValidationsNote, `${passing} verified`);
  setText(elements.kpiModelCalls, formatInteger(cost.model_calls));
  setText(elements.kpiTokenNote, `${formatInteger(numeric(cost.prompt_tokens) + numeric(cost.completion_tokens))} tokens`);
  setText(elements.kpiElapsed, formatDuration(cost.elapsed_seconds));
  setText(elements.kpiRoundsNote, `${formatInteger(cost.rounds)} rounds`);
  setText(elements.kpiCost, formatMoney(cost.cost_usd));
  setText(elements.kpiCostNote, budget.max_cost_usd !== undefined ? `${formatMoney(budget.max_cost_usd)} budget` : "預算未設定");
}

// 畫中繼資料：任務、執行編號、輸入指紋、commit 與目錄樹雜湊、輪數
function renderMeta(run) {
  const snapshot = asObject(asObject(run.baseline).snapshot);
  setText(elements.metaTaskId, run.task_id);
  setText(elements.metaRunId, run.run_id);
  setText(elements.metaFingerprint, run.input_fingerprint);
  setText(elements.metaCommit, snapshot.commit, "尚無快照");
  setText(elements.metaTree, snapshot.tree_digest, "尚無快照");
  setText(elements.metaAttempts, formatInteger(run.attempts));
}

// 在定義清單（dl）加一組「名稱：值」
function addDefinition(list, term, value) {
  const row = node("div");
  row.append(node("dt", "", term), node("dd", "", value));
  list.append(row);
}

// 畫基準線狀態與各項預算的使用情形（已用／上限）
function renderBaseline(run) {
  const baseline = asObject(run.baseline);
  const usable = baseline.usable === true;
  elements.baselineBadge.className = `status-badge ${usable ? "status-verified" : "status-inconclusive"}`;
  setText(elements.baselineBadge, usable ? "基準線可用" : "基準線不可用");
  setText(elements.baselineSummary, baseline.summary, usable ? "基準線已建立。" : "沒有可用的基準線資料。");
  elements.budgetList.replaceChildren();
  const budget = asObject(run.budget);
  const cost = asObject(run.cost);
  if (!Object.keys(budget).length) {
    addDefinition(elements.budgetList, "Budget", "未設定");
    return;
  }
  addDefinition(elements.budgetList, "Rounds", `${formatInteger(cost.rounds)} / ${formatInteger(budget.max_rounds)}`);
  addDefinition(elements.budgetList, "Candidates", `${formatInteger(cost.candidates_seen)} / ${formatInteger(budget.max_candidates)}`);
  addDefinition(elements.budgetList, "Validations", `${formatInteger(cost.candidates_validated)} / ${formatInteger(budget.max_validations)}`);
  addDefinition(elements.budgetList, "Model calls", `${formatInteger(cost.model_calls)} / ${formatInteger(budget.max_model_calls)}`);
  addDefinition(elements.budgetList, "Elapsed", `${formatDuration(cost.elapsed_seconds)} / ${formatDuration(budget.max_elapsed_seconds)}`);
}

// 找出某個候選對應的驗證結果
function validationFor(validations, candidateId) {
  return validations.find((item) => String(item.candidate_id) === String(candidateId)) || null;
}

// 畫驗證矩陣：每列一個候選，欄位是各驗證階段（建置、測試、PoC…）的結果與原因代碼；
// 點候選可切換下方的證據與 diff。
function renderMatrix(candidates, validations, chosenId) {
  elements.validationMatrix.replaceChildren();
  setText(elements.matrixSummary, `${candidates.length} CANDIDATES`);
  if (!candidates.length) {
    elements.validationMatrix.append(node("div", "matrix-empty", "此任務沒有產生候選修補。"));
    return;
  }

  const stageNames = [];
  validations.forEach((validation) => {
    asArray(validation.stages).forEach((stage) => {
      if (stage.stage && !stageNames.includes(String(stage.stage))) stageNames.push(String(stage.stage));
    });
  });
  const table = node("table", "validation-table");
  table.append(node("caption", "sr-only", "候選修補的驗證階段與結果"));
  const head = node("thead");
  const headRow = node("tr");
  ["候選", "生成器", "總結", ...stageNames].forEach((label) => {
    const header = node("th", "", label);
    header.scope = "col";
    headRow.append(header);
  });
  head.append(headRow);
  table.append(head);
  const body = node("tbody");

  candidates.forEach((candidate) => {
    const candidateId = String(candidate.candidate_id || "");
    const validation = validationFor(validations, candidateId);
    const row = node("tr", candidateId === String(state.selectedCandidateId) ? "is-selected" : "");
    row.setAttribute("aria-selected", candidateId === String(state.selectedCandidateId) ? "true" : "false");
    const first = node("td");
    const select = node("button", "candidate-select", shortId(candidateId, 18));
    select.type = "button";
    select.title = candidateId;
    select.setAttribute("aria-label", `檢視候選 ${candidateId}`);
    select.addEventListener("click", () => {
      state.selectedCandidateId = candidateId;
      renderMatrix(candidates, validations, chosenId);
      renderCandidateInspection(candidates, validations);
    });
    first.append(select);
    if (candidateId === String(chosenId || "")) first.append(node("div", "run-id", "SELECTED"));
    row.append(first, node("td", "candidate-model", candidate.generated_by || "unknown"));
    const overallCell = node("td");
    overallCell.append(badge(validation ? validation.overall : "not_run"));
    row.append(overallCell);
    stageNames.forEach((stageName) => {
      const stage = validation && asArray(validation.stages).find((item) => String(item.stage) === stageName);
      const cell = node("td");
      const stack = node("div", "stage-cell");
      stack.append(badge(stage ? stage.verdict : "not_run"));
      stack.append(node("small", "", stage ? stage.reason_code || "no reason code" : "not scheduled"));
      cell.append(stack);
      row.append(cell);
    });
    body.append(row);
  });
  table.append(body);
  elements.validationMatrix.append(table);
}

// 取得目前選中的候選
function selectedCandidate(candidates) {
  return candidates.find((candidate) => String(candidate.candidate_id) === String(state.selectedCandidateId)) || null;
}

// 畫選中候選的證據與 diff
function renderCandidateInspection(candidates, validations) {
  const candidate = selectedCandidate(candidates);
  const validation = candidate ? validationFor(validations, candidate.candidate_id) : null;
  const baselineStages = asArray(asObject(asObject(state.detail).baseline).stages);
  renderEvidence(candidate, validation, baselineStages);
  renderDiff(candidate);
}

// 畫證據清單：先是基準線的階段，再是這個候選的階段
function renderEvidence(candidate, validation, baselineStages) {
  elements.evidenceList.replaceChildren();
  const stages = validation ? asArray(validation.stages) : [];
  setText(elements.evidenceCandidate, candidate ? `Candidate ${shortId(candidate.candidate_id, 18)}` : "尚未選擇候選");
  setText(elements.evidenceCount, `${baselineStages.length + stages.length} STAGES`);
  appendEvidenceGroup("BASELINE EVIDENCE", baselineStages, true);
  if (!candidate) {
    elements.evidenceList.append(node("div", "content-empty", "選擇一筆候選修補以檢視候選證據。"));
    return;
  }
  appendEvidenceGroup("CANDIDATE EVIDENCE", stages, false);
  if (!validation || !stages.length) {
    elements.evidenceList.append(node("div", "content-empty", "此候選尚未產生驗證證據。"));
  }
}

// 畫一組階段證據。每個階段是可展開的卡片，第一個或失敗的預設展開；
// 內容有訊息、結束碼、耗時、執行的指令、stdout／stderr 與附件。
function appendEvidenceGroup(label, stages, baseline) {
  const heading = node("div", "evidence-group-heading");
  heading.append(node("strong", "", label), node("span", "", `${stages.length} STAGES`));
  elements.evidenceList.append(heading);
  if (!stages.length) {
    elements.evidenceList.append(node("p", "evidence-group-empty", baseline ? "沒有基準線階段證據。" : "沒有候選階段證據。"));
    return;
  }
  stages.forEach((stage, index) => {
    const details = node("details", "stage-card");
    const verdict = normalizeStatus(stage.verdict);
    details.open = index === 0 || !["pass", "passed"].includes(verdict);
    const summary = node("summary");
    const title = node("span", "stage-title");
    title.append(node("strong", "", stage.stage || "未命名階段"), badge(stage.verdict));
    summary.append(title);
    details.append(summary);
    const body = node("div", "stage-body");
    if (stage.message) body.append(node("p", "stage-message", stage.message));
    const facts = node("p", "stage-facts");
    facts.append(node("span", "", `reason=${stage.reason_code || "none"}`));
    if (stage.security_outcome) facts.append(node("span", "", `security=${stage.security_outcome}`));
    const command = asObject(stage.command_result);
    if (Object.keys(command).length) {
      facts.append(node("span", "", `returncode=${command.returncode === null || command.returncode === undefined ? "none" : command.returncode}`));
      facts.append(node("span", "", `duration=${formatDuration(command.duration_seconds)}`));
      if (command.truncated) facts.append(node("span", "", "output=truncated"));
    }
    body.append(facts);
    const commandText = formatCommand(command.command);
    if (commandText) body.append(node("code", "command-line", `$ ${commandText}`));
    addOutput(body, "stdout", command.stdout);
    addOutput(body, "stderr", command.stderr);
    const artifacts = asArray(stage.artifacts);
    if (artifacts.length) {
      const list = node("ul", "artifact-list");
      artifacts.forEach((artifact) => {
        const item = node("li");
        item.append(node("code", "", artifact));
        list.append(item);
      });
      body.append(list);
    }
    details.append(body);
    elements.evidenceList.append(details);
  });
}

// 把指令格式化成一行字串（相容多種資料形狀）
function formatCommand(value) {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map(String).join(" ");
  const command = asObject(value);
  if (Array.isArray(command.argv)) return command.argv.map(String).join(" ");
  if (command.name) return String(command.name);
  if (command.executable) return String(command.executable);
  return "";
}

// 加入可摺疊的輸出區塊（超過上限會截斷）
function addOutput(parent, label, value) {
  if (value === undefined || value === null || String(value) === "") return;
  const details = node("details", "stage-output");
  details.append(node("summary", "", label));
  details.append(node("pre", "", truncate(value, MAX_OUTPUT_CHARS)));
  parent.append(details);
}

// 把事件屬性統一成 [key, value] 陣列
function attributePairs(value) {
  if (Array.isArray(value)) {
    return value.flatMap((item) => Array.isArray(item) && item.length >= 2 ? [[item[0], item[1]]] : []);
  }
  return Object.entries(asObject(value));
}

// 畫事件軌跡：依序號排序，每個事件顯示名稱、訊息、候選與屬性
function renderTrace(events) {
  elements.traceList.replaceChildren();
  const sorted = events.slice().sort((a, b) => numeric(a.sequence) - numeric(b.sequence));
  setText(elements.traceCount, `${sorted.length} EVENTS`);
  if (!sorted.length) {
    const item = node("li", "content-empty", "此任務沒有執行軌跡。" );
    elements.traceList.append(item);
    return;
  }
  sorted.forEach((event) => {
    const item = node("li", "trace-event");
    item.append(node("span", "trace-sequence", String(Math.max(0, numeric(event.sequence))).padStart(4, "0")));
    const copy = node("div", "trace-copy");
    copy.append(node("strong", "", event.event || "unknown_event"));
    if (event.message) copy.append(node("p", "", event.message));
    const meta = node("div", "trace-meta");
    if (event.candidate_id) meta.append(node("span", "", `candidate=${shortId(event.candidate_id, 16)}`));
    attributePairs(event.attributes).forEach(([key, value]) => meta.append(node("span", "", `${key}=${value}`)));
    if (meta.childNodes.length) copy.append(meta);
    item.append(copy);
    elements.traceList.append(item);
  });
}

// 畫 diff：統計新增與刪除行數，依內容上色（hunk 標頭、檔案標頭、新增、刪除），並啟用複製按鈕
function renderDiff(candidate) {
  elements.diffViewer.replaceChildren();
  elements.diffContext.replaceChildren();
  elements.copyDiff.disabled = true;
  state.currentDiff = "";
  setText(elements.diffCandidate, candidate ? `Candidate ${shortId(candidate.candidate_id, 18)}` : "尚未選擇候選");
  if (!candidate || !candidate.diff) {
    elements.diffViewer.append(node("div", "content-empty", "此候選沒有可顯示的 diff。"));
    setText(elements.diffStats, "+0 / -0");
    return;
  }
  const diff = String(candidate.diff);
  state.currentDiff = diff;
  const allLines = diff.split("\n");
  const visibleLines = allLines.slice(0, MAX_DIFF_LINES);
  let additions = 0;
  let deletions = 0;
  visibleLines.forEach((line) => {
    if (line.startsWith("+") && !line.startsWith("+++")) additions += 1;
    if (line.startsWith("-") && !line.startsWith("---")) deletions += 1;
  });
  setText(elements.diffStats, `+${additions} / -${deletions}`);
  elements.diffContext.append(node("span", "", "Generator "), node("code", "", candidate.generated_by || "unknown"));
  if (candidate.rationale) elements.diffContext.append(node("span", "", candidate.rationale));

  const fragment = document.createDocumentFragment();
  visibleLines.forEach((line, index) => {
    let className = "diff-line";
    if (line.startsWith("@@")) className += " diff-hunk";
    else if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff ") || line.startsWith("index ")) className += " diff-meta";
    else if (line.startsWith("+")) className += " diff-add";
    else if (line.startsWith("-")) className += " diff-delete";
    const row = node("div", className);
    row.append(node("span", "diff-line-number", index + 1), node("span", "diff-line-code", line || " "));
    fragment.append(row);
  });
  elements.diffViewer.append(fragment);
  if (allLines.length > MAX_DIFF_LINES) {
    elements.diffViewer.append(node("div", "diff-truncated", `顯示前 ${MAX_DIFF_LINES} 行，共 ${allLines.length} 行。`));
  }
  elements.copyDiff.disabled = false;
}

// 複製 diff 到剪貼簿；瀏覽器不支援或 1.5 秒內沒回應就顯示失敗
async function copyDiff() {
  const value = state.currentDiff;
  if (!value) return;
  try {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      throw new Error("clipboard unavailable");
    }
    await Promise.race([
      navigator.clipboard.writeText(value),
      new Promise((_, reject) => window.setTimeout(() => reject(new Error("clipboard timeout")), 1500)),
    ]);
    elements.copyDiff.textContent = "已複製";
    announce("diff 已複製到剪貼簿");
    window.setTimeout(() => { elements.copyDiff.textContent = "複製 diff"; }, 1600);
  } catch (error) {
    elements.copyDiff.textContent = "複製失敗";
    announce("瀏覽器不允許存取剪貼簿");
    window.setTimeout(() => { elements.copyDiff.textContent = "複製 diff"; }, 1600);
  }
}

// 設定自動刷新計時器；分頁在背景時不刷新，節省資源
function scheduleRefresh() {
  if (state.timer) window.clearInterval(state.timer);
  state.timer = null;
  if (!state.autoRefresh) return;
  state.timer = window.setInterval(() => {
    if (!document.hidden) refreshRuns({ quiet: true });
  }, REFRESH_INTERVAL_MS);
}

// 啟動時把所有用到的元素一次取好；id 的 kebab-case 轉成 camelCase 當作 key
function cacheElements() {
  const ids = [
    "announcer", "connection-status", "connection-label", "auto-refresh", "refresh-button", "run-count",
    "run-search", "verdict-filter", "rail-loading", "rail-empty", "rail-error", "rail-error-message",
    "rail-no-results", "rail-retry", "run-list", "last-synced", "detail-placeholder", "detail-error",
    "detail-error-message", "detail-retry", "dashboard", "selected-task-title", "selected-run-id", "selected-status",
    "kpi-candidates", "kpi-candidates-note", "kpi-validations", "kpi-validations-note", "kpi-model-calls",
    "kpi-token-note", "kpi-elapsed", "kpi-rounds-note", "kpi-cost", "kpi-cost-note", "meta-task-id",
    "meta-run-id", "meta-fingerprint", "meta-commit", "meta-tree", "meta-attempts", "baseline-badge",
    "baseline-summary", "budget-list", "matrix-summary", "validation-matrix", "evidence-candidate",
    "evidence-count", "evidence-list", "trace-count", "trace-list", "diff-candidate", "diff-stats",
    "copy-diff", "diff-context", "diff-viewer",
  ];
  ids.forEach((id) => {
    const key = id.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
    elements[key] = byId(id);
  });
}

// 綁定按鈕、搜尋、篩選與自動刷新開關的事件
function bindEvents() {
  elements.refreshButton.addEventListener("click", () => refreshRuns({ force: true }));
  elements.railRetry.addEventListener("click", () => refreshRuns({ force: true }));
  elements.detailRetry.addEventListener("click", () => loadDetail(state.selectedRunId));
  elements.runSearch.addEventListener("input", renderRunList);
  elements.verdictFilter.addEventListener("change", renderRunList);
  elements.autoRefresh.addEventListener("change", () => {
    state.autoRefresh = elements.autoRefresh.checked;
    scheduleRefresh();
    announce(state.autoRefresh ? "自動刷新已啟用" : "自動刷新已停用");
  });
  elements.copyDiff.addEventListener("click", copyDiff);
}

// 頁面啟動：快取元素、綁事件、設定自動刷新並立刻載入一次
function start() {
  cacheElements();
  bindEvents();
  scheduleRefresh();
  refreshRuns({ force: true });
}

// DOM 還沒載入完就等 DOMContentLoaded，否則直接啟動
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", start, { once: true });
} else {
  start();
}
