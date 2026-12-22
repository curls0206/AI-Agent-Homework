"""Versioned data contracts shared by every framework component.

The module intentionally uses only the standard library.  Persisted contracts
are immutable, reject unknown fields, and round-trip through JSON without
silently accepting a schema written by a newer implementation.
"""

from __future__ import annotations

import hashlib
import json
import math
import types
import unicodedata
from dataclasses import MISSING, dataclass, fields, is_dataclass
from enum import Enum
from typing import Any, ClassVar, TypeVar, Union, get_args, get_origin, get_type_hints

# 資料格式版本。序列化出去的 JSON 都帶這個版本號，讀回來時版本不符就拒絕，避免悄悄吃下新版格式
SCHEMA_VERSION = "1.0"


# 所有「資料格式不合法」錯誤的共同父類別
class ContractError(ValueError):
    """Base exception for malformed or unsupported contract data."""


# 輸入的 JSON 帶了我們不認得的欄位（拼錯或來自新版）
class UnknownFieldError(ContractError):
    """Raised when serialized input contains an unrecognized field."""


# 輸入的 schema_version 與目前程式不相容
class SchemaVersionError(ContractError):
    """Raised when serialized input uses an unsupported schema version."""


# 單一驗證階段（建置、測試、PoC 等）的結果
class StageVerdict(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    TIMEOUT = "timeout"
    INFRA_ERROR = "infra_error"
    SKIPPED = "skipped"


# 安全面的結果：PoC 還能不能打成功（vulnerable）、被擋下（blocked）、掃描乾淨（clean）等
class SecurityOutcome(str, Enum):
    VULNERABLE = "vulnerable"
    BLOCKED = "blocked"
    CLEAN = "clean"
    FINDING_PRESENT = "finding_present"
    HARNESS_ERROR = "harness_error"
    NOT_AVAILABLE = "not_available"


# 一個候選修補的最終判定。只有 verified_fix 才算修補成功；
# inconclusive 代表證據不足（例如基準線不可用），infra_error 代表環境壞了而不是修補的問題
class OverallVerdict(str, Enum):
    VERIFIED_FIX = "verified_fix"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"
    INFRA_ERROR = "infra_error"


# Critic（靜態審查）的結果：通過才會送去沙箱驗證
class CritiqueVerdict(str, Enum):
    PASS = "pass"
    REJECT = "reject"


# 讓 from_dict / from_json 回傳「呼叫它的那個子類別」的型別
TContract = TypeVar("TContract", bound="JsonContract")


# 檢查字串欄位不可為空白
def _require_nonempty(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ContractError(f"{name} must be a non-empty string")


# 檢查是 64 個小寫十六進位字元（SHA-256 的格式）
def _require_sha256(value: str, name: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ContractError(f"{name} must be 64 lowercase hexadecimal characters")


# 拒絕 JSON 中的 NaN / Infinity，這些不是合法 JSON，也會讓雜湊結果不穩定
def _reject_json_constant(value: str) -> Any:
    raise ContractError(f"non-finite JSON number is not allowed: {value}")


# 把資料契約轉成可序列化的純 Python 結構：Enum 取值、dataclass 轉 dict、tuple 轉 list
def _encode_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, JsonContract):
        return {field.name: _encode_value(getattr(value, field.name)) for field in fields(value)}
    if is_dataclass(value):
        return {field.name: _encode_value(getattr(value, field.name)) for field in fields(value)}
    if isinstance(value, tuple):
        return [_encode_value(item) for item in value]
    if isinstance(value, list):
        return [_encode_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _encode_value(item) for key, item in value.items()}
    return value


# 依型別註記把 JSON 值還原成 Python 物件，同時嚴格檢查型別。
# 逐一處理 Union、tuple、list、dict、巢狀契約、Enum 與基本型別；對不上就丟 ContractError 並指出欄位路徑。
def _decode_value(annotation: Any, value: Any, path: str) -> Any:
    if annotation is Any:
        return value

    origin = get_origin(annotation)
    args = get_args(annotation)

    # Union / Optional：依序嘗試每個選項，全部失敗才報錯（None 直接放行）
    if origin in (Union, types.UnionType):
        if value is None and type(None) in args:
            return None
        failures: list[str] = []
        for option in args:
            if option is type(None):
                continue
            try:
                return _decode_value(option, value, path)
            except (UnknownFieldError, SchemaVersionError):
                raise
            except (ContractError, TypeError, ValueError) as exc:
                failures.append(str(exc))
        raise ContractError(f"{path} does not match any allowed type: {'; '.join(failures)}")

    # tuple：可能是 tuple[X, ...]（不定長度）或固定長度的 tuple
    if origin is tuple:
        if not isinstance(value, (list, tuple)):
            raise ContractError(f"{path} must be an array")
        if len(args) == 2 and args[1] is Ellipsis:
            return tuple(_decode_value(args[0], item, f"{path}[]") for item in value)
        if len(value) != len(args):
            raise ContractError(f"{path} must contain exactly {len(args)} items")
        return tuple(
            _decode_value(kind, item, f"{path}[]") for kind, item in zip(args, value, strict=True)
        )

    if origin is list:
        if not isinstance(value, list):
            raise ContractError(f"{path} must be an array")
        return [_decode_value(args[0], item, f"{path}[]") for item in value]

    if origin is dict:
        if not isinstance(value, dict):
            raise ContractError(f"{path} must be an object")
        return {
            _decode_value(args[0], key, f"{path}.key"): _decode_value(
                args[1], item, f"{path}.{key}"
            )
            for key, item in value.items()
        }

    if isinstance(annotation, type) and issubclass(annotation, JsonContract):
        if not isinstance(value, dict):
            raise ContractError(f"{path} must be an object")
        return annotation.from_dict(value)

    if isinstance(annotation, type) and issubclass(annotation, Enum):
        try:
            return annotation(value)
        except (TypeError, ValueError) as exc:
            allowed = ", ".join(repr(member.value) for member in annotation)
            raise ContractError(f"{path} must be one of {allowed}") from exc

    # 以下是基本型別：用 type(value) is 而不是 isinstance，
    # 避免 True 被當成整數 1、或 1 被當成布林值
    if annotation is bool:
        if type(value) is not bool:
            raise ContractError(f"{path} must be a boolean")
        return value
    if annotation is int:
        if type(value) is not int:
            raise ContractError(f"{path} must be an integer")
        return value
    if annotation is float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ContractError(f"{path} must be a number")
        decoded = float(value)
        if not math.isfinite(decoded):
            raise ContractError(f"{path} must be finite")
        return decoded
    if annotation is str:
        if not isinstance(value, str):
            raise ContractError(f"{path} must be a string")
        return value
    if annotation is type(None):
        if value is not None:
            raise ContractError(f"{path} must be null")
        return None
    return value


# 所有資料契約的共同基底：不可變（frozen）、嚴格驗證、帶版本號、可來回轉成 JSON。
# 子類別只要宣告欄位，並在 __post_init__ 補上自己的檢查。
@dataclass(frozen=True, slots=True, kw_only=True)
class JsonContract:
    """Mixin for strict, versioned JSON dataclasses."""

    schema_version: str = SCHEMA_VERSION
    CURRENT_SCHEMA_VERSION: ClassVar[str] = SCHEMA_VERSION

    # 建立物件時立刻檢查版本號，不合格就不讓物件存在
    def __post_init__(self) -> None:
        if self.schema_version != self.CURRENT_SCHEMA_VERSION:
            raise SchemaVersionError(
                f"unsupported schema_version {self.schema_version!r}; "
                f"expected {self.CURRENT_SCHEMA_VERSION!r}"
            )

    # 轉成 dict（遞迴）
    def to_dict(self) -> dict[str, Any]:
        return _encode_value(self)

    # 轉成 JSON 字串；鍵排序、不允許 NaN，確保相同內容得到相同輸出（雜湊才會穩定）
    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            indent=indent,
            sort_keys=True,
            separators=None if indent is not None else (",", ":"),
            allow_nan=False,
        )

    # 從 dict 還原成契約物件。依序檢查：是 dict、沒有未知欄位、版本號正確、必填欄位齊全，
    # 最後逐欄位依型別解碼。
    @classmethod
    def from_dict(cls: type[TContract], payload: dict[str, Any]) -> TContract:
        if not isinstance(payload, dict):
            raise ContractError(f"{cls.__name__} payload must be an object")
        # 合法欄位名稱集合
        expected = {field.name for field in fields(cls)}
        unknown = set(payload) - expected
        if unknown:
            raise UnknownFieldError(
                f"unknown field(s) for {cls.__name__}: {', '.join(sorted(unknown))}"
            )
        if "schema_version" not in payload:
            raise SchemaVersionError(f"{cls.__name__} requires schema_version")
        if payload["schema_version"] != cls.CURRENT_SCHEMA_VERSION:
            raise SchemaVersionError(
                f"unsupported schema_version {payload['schema_version']!r}; "
                f"expected {cls.CURRENT_SCHEMA_VERSION!r}"
            )

        # 沒有預設值又沒提供的欄位就是缺漏
        missing = [
            field.name
            for field in fields(cls)
            if field.init
            and field.name not in payload
            and field.default is MISSING
            and field.default_factory is MISSING
        ]
        if missing:
            raise ContractError(
                f"missing field(s) for {cls.__name__}: {', '.join(sorted(missing))}"
            )

        # 取得型別註記（字串形式的註記會在這裡被解析）
        hints = get_type_hints(cls)
        values = {
            field.name: _decode_value(hints[field.name], payload[field.name], field.name)
            for field in fields(cls)
            if field.init and field.name in payload
        }
        return cls(**values)

    # 從 JSON 字串還原；JSON 語法錯誤統一轉成 ContractError
    @classmethod
    def from_json(cls: type[TContract], payload: str) -> TContract:
        try:
            decoded = json.loads(payload, parse_constant=_reject_json_constant)
        except json.JSONDecodeError as exc:
            raise ContractError(f"invalid JSON for {cls.__name__}: {exc.msg}") from exc
        return cls.from_dict(decoded)


# 把 diff 統一成標準格式：NFC 正規化、去掉 BOM、換行統一成 \n、結尾補換行。
# 候選修補的 ID 是對這個標準格式取雜湊，所以格式不同但內容相同的 diff 會得到同一個 ID。
def normalize_diff(diff: str) -> str:
    """Return the canonical diff representation used for IDs and persistence."""

    if not isinstance(diff, str):
        raise ContractError("diff must be a string")
    normalized = unicodedata.normalize("NFC", diff.lstrip("\ufeff"))
    normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")
    if normalized and not normalized.endswith("\n"):
        normalized += "\n"
    return normalized


# 候選 ID = 標準化後 diff 的 SHA-256
def derive_candidate_id(diff: str) -> str:
    return hashlib.sha256(normalize_diff(diff).encode("utf-8")).hexdigest()


# 要在沙箱裡執行的一條指令：名稱、參數列、逾時、是否必須成功、工作目錄
@dataclass(frozen=True, slots=True, kw_only=True)
class CommandSpec(JsonContract):
    name: str
    argv: tuple[str, ...]
    timeout_seconds: float = 120.0
    required: bool = True
    cwd: str = "."

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(CommandSpec, self).__post_init__()
        _require_nonempty(self.name, "name")
        if not self.argv or any(not isinstance(item, str) or not item for item in self.argv):
            raise ContractError("argv must contain one or more non-empty strings")
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ContractError("timeout_seconds must be finite and greater than zero")
        _require_nonempty(self.cwd, "cwd")


# 一條指令的執行結果：判定、回傳碼、輸出（可能被截斷）與耗時
@dataclass(frozen=True, slots=True, kw_only=True)
class CommandResult(JsonContract):
    command: CommandSpec
    verdict: StageVerdict
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float = 0.0
    truncated: bool = False
    reason_code: str = ""

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(CommandResult, self).__post_init__()
        if not math.isfinite(self.duration_seconds) or self.duration_seconds < 0:
            raise ContractError("duration_seconds must be finite and non-negative")


# 受信任的測試與 PoC 資產：目錄位置加內容雜湊。
# 雜湊用來確保執行驗證時用的檔案沒有被候選修補動過手腳
@dataclass(frozen=True, slots=True, kw_only=True)
class TrustedHarness(JsonContract):
    root: str
    digest_sha256: str

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(TrustedHarness, self).__post_init__()
        _require_nonempty(self.root, "root")
        _require_sha256(self.digest_sha256, "digest_sha256")


# 驗證計畫：建置指令、測試指令、PoC、掃描器與受信任資產。
# 有 PoC 或掃描器就必須有 harness，否則無從確認這些檔案可信
@dataclass(frozen=True, slots=True, kw_only=True)
class ValidationPlan(JsonContract):
    build_commands: tuple[CommandSpec, ...] = ()
    test_commands: tuple[CommandSpec, ...] = ()
    poc_command: CommandSpec | None = None
    scanner_command: CommandSpec | None = None
    harness: TrustedHarness | None = None
    target_finding: str | None = None

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(ValidationPlan, self).__post_init__()
        if (
            self.poc_command is not None or self.scanner_command is not None
        ) and self.harness is None:
            raise ContractError("PoC and scanner commands require a trusted harness")
        if self.target_finding is not None:
            _require_nonempty(self.target_finding, "target_finding")


# 一個要修補的漏洞任務：CVE／CWE 編號、描述、原始碼位置、語言與受影響版本
@dataclass(frozen=True, slots=True, kw_only=True)
class VulnTask(JsonContract):
    task_id: str
    cve_id: str | None
    cwe_id: str
    description: str
    repo_path: str
    language: str
    affected_versions: str
    references: tuple[str, ...] = ()
    base_ref: str = "HEAD"

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(VulnTask, self).__post_init__()
        for name in (
            "task_id",
            "cwe_id",
            "description",
            "repo_path",
            "language",
            "affected_versions",
            "base_ref",
        ):
            _require_nonempty(getattr(self, name), name)
        if self.cve_id is not None:
            _require_nonempty(self.cve_id, "cve_id")
        if any(not isinstance(reference, str) or not reference for reference in self.references):
            raise ContractError("references must contain non-empty strings")


# 評估用的對照資料（例如官方修補的 commit）。只用在事後評分，不會交給 LLM
@dataclass(frozen=True, slots=True, kw_only=True)
class EvaluationMetadata(JsonContract):
    task_id: str
    fixing_commit: str | None
    source: str | None = None

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(EvaluationMetadata, self).__post_init__()
        _require_nonempty(self.task_id, "task_id")
        if self.fixing_commit is not None:
            _require_nonempty(self.fixing_commit, "fixing_commit")
        if self.source is not None:
            _require_nonempty(self.source, "source")


# 程式碼中的一個可疑位置：檔案、函式、行範圍、信心值與判斷理由
@dataclass(frozen=True, slots=True, kw_only=True)
class CodeLocation(JsonContract):
    file_path: str
    function_name: str | None
    start_line: int
    end_line: int
    confidence: float
    rationale: str

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(CodeLocation, self).__post_init__()
        _require_nonempty(self.file_path, "file_path")
        if self.function_name is not None:
            _require_nonempty(self.function_name, "function_name")
        if self.start_line < 1 or self.end_line < self.start_line:
            raise ContractError("line range must be positive and ordered")
        if not math.isfinite(self.confidence) or not 0.0 <= self.confidence <= 1.0:
            raise ContractError("confidence must be finite and between 0 and 1")
        _require_nonempty(self.rationale, "rationale")


# 定位器的輸出：依信心排序的候選位置
@dataclass(frozen=True, slots=True, kw_only=True)
class LocalizationResult(JsonContract):
    task_id: str
    candidates: tuple[CodeLocation, ...] = ()

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(LocalizationResult, self).__post_init__()
        _require_nonempty(self.task_id, "task_id")


# 一個候選修補（unified diff）。建立時會把 diff 標準化，
# 並用它的 SHA-256 當 candidate_id；若呼叫端自己帶了 ID 但對不上就拒絕。
@dataclass(frozen=True, slots=True, kw_only=True)
class PatchCandidate(JsonContract):
    task_id: str
    diff: str
    target_location: CodeLocation | None = None
    generated_by: str = "static"
    rationale: str = ""
    candidate_id: str = ""

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(PatchCandidate, self).__post_init__()
        _require_nonempty(self.task_id, "task_id")
        _require_nonempty(self.generated_by, "generated_by")
        canonical = normalize_diff(self.diff)
        if not canonical.strip():
            raise ContractError("diff must not be empty")
        expected = derive_candidate_id(canonical)
        if self.candidate_id and self.candidate_id != expected:
            raise ContractError("candidate_id does not match normalized diff SHA-256")
        # 物件是 frozen 的，要在初始化時改值只能繞過 __setattr__
        object.__setattr__(self, "diff", canonical)
        object.__setattr__(self, "candidate_id", expected)


# Critic 對某個候選的審查結果與被拒絕的理由
@dataclass(frozen=True, slots=True, kw_only=True)
class CritiqueResult(JsonContract):
    candidate_id: str
    verdict: CritiqueVerdict
    issues: tuple[str, ...] = ()

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(CritiqueResult, self).__post_init__()
        _require_nonempty(self.candidate_id, "candidate_id")
        if any(not isinstance(issue, str) or not issue for issue in self.issues):
            raise ContractError("issues must contain non-empty strings")


# 原始碼快照的指紋：commit、目錄樹雜湊與封存檔雜湊，用來證明驗證用的是哪一份程式碼
@dataclass(frozen=True, slots=True, kw_only=True)
class SnapshotMetadata(JsonContract):
    commit: str
    tree_digest: str
    archive_sha256: str

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(SnapshotMetadata, self).__post_init__()
        for name in ("commit", "tree_digest", "archive_sha256"):
            _require_nonempty(getattr(self, name), name)


# 驗證流程中某一個階段的結果（例如 baseline.build、candidate.poc）及其原因代碼
@dataclass(frozen=True, slots=True, kw_only=True)
class StageResult(JsonContract):
    stage: str
    verdict: StageVerdict
    reason_code: str
    message: str = ""
    command_result: CommandResult | None = None
    security_outcome: SecurityOutcome | None = None
    artifacts: tuple[str, ...] = ()

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(StageResult, self).__post_init__()
        _require_nonempty(self.stage, "stage")
        _require_nonempty(self.reason_code, "reason_code")


# 基準線結果：在未修補的原始碼上確認漏洞可重現、既有測試通過。
# 基準線不可用時，後面所有驗證都沒有意義
@dataclass(frozen=True, slots=True, kw_only=True)
class BaselineResult(JsonContract):
    task_id: str
    snapshot: SnapshotMetadata | None
    stages: tuple[StageResult, ...]
    usable: bool
    summary: str = ""

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(BaselineResult, self).__post_init__()
        _require_nonempty(self.task_id, "task_id")
        if self.usable and self.snapshot is None:
            raise ContractError("usable baseline requires snapshot metadata")


# 一個候選修補經過各階段驗證後的結果與最終判定
@dataclass(frozen=True, slots=True, kw_only=True)
class ValidationResult(JsonContract):
    candidate_id: str
    stages: tuple[StageResult, ...]
    overall: OverallVerdict
    summary: str = ""
    snapshot: SnapshotMetadata | None = None

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(ValidationResult, self).__post_init__()
        _require_nonempty(self.candidate_id, "candidate_id")


# 記憶用的失敗紀錄：哪個候選為何失敗；poc_detail 保留 PoC 的原始輸出，讓 LLM 下一輪看得到
@dataclass(frozen=True, slots=True, kw_only=True)
class FailureRecord(JsonContract):
    task_id: str
    candidate_id: str
    overall: OverallVerdict
    reason: str
    poc_detail: str | None = None  # raw PoC stdout for richer generator feedback

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(FailureRecord, self).__post_init__()
        _require_nonempty(self.task_id, "task_id")
        _require_nonempty(self.candidate_id, "candidate_id")
        _require_nonempty(self.reason, "reason")


# 資源預算：輪數、候選數、驗證數、模型呼叫數、費用與牆鐘時間上限
@dataclass(frozen=True, slots=True, kw_only=True)
class Budget(JsonContract):
    max_rounds: int = 1
    max_candidates: int = 20
    max_validations: int = 20
    max_model_calls: int = 20
    max_cost_usd: float = 5.0
    max_elapsed_seconds: float = 600.0
    batch_size: int = 1

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(Budget, self).__post_init__()
        for name in ("max_rounds", "max_candidates", "max_validations", "batch_size"):
            if getattr(self, name) <= 0:
                raise ContractError(f"{name} must be greater than zero")
        if self.max_model_calls < 0:
            raise ContractError("max_model_calls cannot be negative")
        if not math.isfinite(self.max_cost_usd) or self.max_cost_usd < 0:
            raise ContractError("max_cost_usd must be a finite non-negative number")
        if not math.isfinite(self.max_elapsed_seconds) or self.max_elapsed_seconds <= 0:
            raise ContractError("max_elapsed_seconds must be finite and greater than zero")


# 實際花費的統計；存檔時間算作預留成本，不是 I/O 量測值
@dataclass(frozen=True, slots=True, kw_only=True)
class CostSummary(JsonContract):
    """Budget-accounted usage; persistence is a charged reserve, not I/O telemetry."""

    rounds: int = 0
    candidates_seen: int = 0
    candidates_validated: int = 0
    elapsed_seconds: float = 0.0
    persistence_seconds: float = 0.0
    model_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(CostSummary, self).__post_init__()
        for name in (
            "rounds",
            "candidates_seen",
            "candidates_validated",
            "model_calls",
            "prompt_tokens",
            "completion_tokens",
        ):
            if getattr(self, name) < 0:
                raise ContractError(f"{name} cannot be negative")
        if (
            not math.isfinite(self.elapsed_seconds)
            or not math.isfinite(self.persistence_seconds)
            or self.elapsed_seconds < 0
            or self.persistence_seconds < 0
        ):
            raise ContractError("elapsed durations must be finite and non-negative")
        if self.persistence_seconds > self.elapsed_seconds + 1e-12:
            raise ContractError("persistence_seconds cannot exceed elapsed_seconds")
        if not math.isfinite(self.cost_usd) or self.cost_usd < 0:
            raise ContractError("cost_usd must be finite and non-negative")


# 追蹤事件：一次執行過程中依序發生的一件事，用於稽核與除錯
@dataclass(frozen=True, slots=True, kw_only=True)
class TraceEvent(JsonContract):
    sequence: int
    event: str
    task_id: str
    candidate_id: str | None = None
    message: str = ""
    attributes: tuple[tuple[str, str], ...] = ()

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(TraceEvent, self).__post_init__()
        if self.sequence < 0:
            raise ContractError("sequence cannot be negative")
        _require_nonempty(self.event, "event")
        _require_nonempty(self.task_id, "task_id")
        if self.candidate_id is not None:
            _require_nonempty(self.candidate_id, "candidate_id")
        if any(
            not key or not isinstance(key, str) or not isinstance(value, str)
            for key, value in self.attributes
        ):
            raise ContractError("attributes must contain non-empty string keys and string values")


# 整個修補流程的最終結果。
# 建構時會檢查一致性：選定的候選必須屬於同一任務，且必須有可用的基準線支持。
@dataclass(frozen=True, slots=True, kw_only=True)
class RepairResult(JsonContract):
    run_id: str
    input_fingerprint: str
    task_id: str
    baseline: BaselineResult | None
    chosen: PatchCandidate | None
    all_candidates: tuple[PatchCandidate, ...]
    validations: tuple[ValidationResult, ...]
    attempts: int
    cost: CostSummary
    trace: tuple[TraceEvent, ...] = ()
    budget: Budget | None = None

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        super(RepairResult, self).__post_init__()
        _require_nonempty(self.run_id, "run_id")
        _require_sha256(self.input_fingerprint, "input_fingerprint")
        _require_nonempty(self.task_id, "task_id")
        if self.baseline is not None and self.baseline.task_id != self.task_id:
            raise ContractError("baseline belongs to a different task")
        if self.attempts < 0:
            raise ContractError("attempts cannot be negative")
        if self.chosen is not None and self.chosen.task_id != self.task_id:
            raise ContractError("chosen candidate belongs to a different task")
        if self.chosen is not None and (self.baseline is None or not self.baseline.usable):
            raise ContractError("a chosen candidate requires a usable persisted baseline")
        if any(candidate.task_id != self.task_id for candidate in self.all_candidates):
            raise ContractError("all candidates must belong to the repair task")
