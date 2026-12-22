#!/bin/sh
# Entrypoint of the vulnrepair Agent image.
#   demo                         built-in offline CWE-79 demo (fixed candidates, no LLM)
#   solve <case> [repair options]   let an LLM repair one vulnerable app (12 cases, see README)
#   experiment [options]         assignment 3: single-line replacement vs block edits on the real CVE cases
#   test [unittest options]      run the whole test suite (incl. nested-Podman isolation tests)
#   evidence                     re-run the three failure cases and write traces to $OUT_DIR/evidence
#   shell                        interactive shell
#   <anything else>              passed to `python3 -m vulnrepair`
set -eu

# 預設沙箱映像的標籤，以及輸出目錄（可用環境變數 VULNREPAIR_OUT 覆寫，預設 /out）
SANDBOX_TAG="vulnrepair-sandbox:local"
OUT_DIR="${VULNREPAIR_OUT:-/out}"

# 把訊息印到 stderr，避免混進指令的正常輸出
log() { echo "[agent] $*" >&2; }

# Nested Podman can only enforce pids / memory / cpu limits when the controllers are delegated
# to child cgroups. Fail closed instead of silently running the sandbox without limits.
# 確認並設定 cgroup：巢狀 Podman 要在子 cgroup 中限制行程數、記憶體與 CPU，
# 前提是這些控制器已被委派下來。做不到就直接失敗，而不是悄悄在沒有資源限制的情況下執行沙箱。
# 做法：先把目前所有行程搬到 agent-init 子群組（cgroup v2 規定有行程的群組不能再開子控制器），再開啟 cpu／memory／pids。
setup_cgroups() {
    if [ ! -f /sys/fs/cgroup/cgroup.controllers ] || [ ! -w /sys/fs/cgroup ]; then
        log "ERROR: cgroup v2 is not writable. Run the container with --privileged."
        exit 2
    fi
    mkdir -p /sys/fs/cgroup/agent-init
    for pid in $(cat /sys/fs/cgroup/cgroup.procs); do
        echo "$pid" > /sys/fs/cgroup/agent-init/cgroup.procs 2>/dev/null || true
    done
    if ! echo "+cpu +memory +pids" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null; then
        log "ERROR: cannot delegate cpu/memory/pids controllers; sandbox limits would not apply."
        exit 2
    fi
}

# 確認沙箱映像存在，沒有就建置（只在第一次）；並把它的 sha256 ID 匯出成 VULNREPAIR_SANDBOX_IMAGE。
# 預設映像不需要網路；CVE 映像要安裝幾個固定版本的套件，所以建置時需要網路（執行驗證時一律無網路）。
ensure_sandbox_image() {
    tag="${1:-$SANDBOX_TAG}"; containerfile="${2:-/app/sandbox/Containerfile}"
    # the default image needs no network to build; the CVE image installs a few pinned packages
    net="--network=none"; [ "$tag" = "$SANDBOX_TAG" ] || net="--network=host"
    if ! podman image exists "$tag"; then
        log "building sandbox image $tag (first run only; needs network access)"
        podman build --isolation=oci $net -t "$tag" -f "$containerfile" /app/sandbox >&2
    fi
    VULNREPAIR_SANDBOX_IMAGE="sha256:$(podman image inspect "$tag" --format '{{.Id}}')"
    export VULNREPAIR_SANDBOX_IMAGE
}

# solve 子命令：讓 LLM 修補一個測試用的漏洞程式，並在結束時印出決策軌跡
solve() {
    if [ "$#" -lt 1 ]; then
        log "usage: solve <case> [vulnrepair repair options]  (list the cases: vulnrepair fixture --help)"
        exit 2
    fi
    name="$1"; shift
    mkdir -p "$OUT_DIR"
    fixtures="$(mktemp -d /work/fixtures.XXXXXX)"
    python3 -m vulnrepair fixture "$name" --out "$fixtures" --mode "${VULNREPAIR_MODE:-located}" >/dev/null
    set +e
    python3 -m vulnrepair repair "$fixtures/$name/scenario.json" \
        --runner podman --harness-dir "$fixtures/$name/harness" --output "$OUT_DIR" "$@" \
        > "$fixtures/summary.json"
    status=$?
    set -e
    cat "$fixtures/summary.json"
    run_dir="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['artifact_dir'])" "$fixtures/summary.json" 2>/dev/null || true)"
    if [ -n "$run_dir" ]; then
        echo
        python3 -m vulnrepair show-trace "$run_dir"
    fi
    exit "$status"
}

# 第一個參數是子命令，沒給就跑 demo；其餘參數原樣傳給對應的程式
command="${1:-demo}"
[ "$#" -gt 0 ] && shift

# 依子命令分派；每個都先設好 cgroup 並確認映像，再用 exec 換成實際要跑的程式
case "$command" in
    shell)
        setup_cgroups; ensure_sandbox_image
        exec sh
        ;;
    demo)
        setup_cgroups; ensure_sandbox_image
        mkdir -p "$OUT_DIR"
        exec python3 -m vulnrepair demo --runner podman --output "$OUT_DIR" "$@"
        ;;
    solve)
        setup_cgroups; ensure_sandbox_image
        solve "$@"
        ;;
    evidence)
        setup_cgroups; ensure_sandbox_image
        exec python3 /app/scripts/collect_failure_evidence.py --out "$OUT_DIR/evidence" "$@"
        ;;
    experiment)
        setup_cgroups; ensure_sandbox_image vulnrepair-sandbox-cve:local /app/sandbox/Containerfile.cve
        exec python3 /app/scripts/run_experiment.py --out "$OUT_DIR/experiment" "$@"
        ;;
    revalidate)
        setup_cgroups; ensure_sandbox_image vulnrepair-sandbox-cve:local /app/sandbox/Containerfile.cve
        exec python3 /app/scripts/revalidate.py "$@"
        ;;
    check-cases)
        setup_cgroups; ensure_sandbox_image vulnrepair-sandbox-cve:local /app/sandbox/Containerfile.cve
        exec python3 /app/scripts/check_cases.py "$@"
        ;;
    test)
        setup_cgroups; ensure_sandbox_image
        export VULNREPAIR_PODMAN_IMAGE="$VULNREPAIR_SANDBOX_IMAGE"
        exec python3 -m unittest discover -s /app/tests "$@"
        ;;
    *)
        setup_cgroups; ensure_sandbox_image
        exec python3 -m vulnrepair "$command" "$@"
        ;;
esac
