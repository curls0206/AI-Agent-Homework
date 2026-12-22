# vulnrepair Agent image.
# The Agent runs inside this container and starts its own Podman engine (nested) to run the
# build / regression / PoC sandbox, so the whole run is reproducible on any platform that can
# run a privileged Podman container.
#
#   podman build --network=host -t vulnrepair-agent -f Containerfile .
#   podman run --rm --privileged --network=host vulnrepair-agent demo
# Multi-platform index digest of quay.io/podman/stable v5.8.9 (amd64, arm64, ppc64le, s390x).
# 基底映像：Podman 官方映像，用內容雜湊（sha256）固定版本，確保每次建置都是同一個基底
FROM quay.io/podman/stable@sha256:55d98815a34b8f796d9bc3130e7ea5eb070ec388c64124d12e876d07df8b7834

# 映像的標題與說明（OCI 標準標籤）
LABEL org.opencontainers.image.title="vulnrepair agent" \
      org.opencontainers.image.description="Generate-and-verify vulnerability repair agent with a nested Podman sandbox"

# 安裝套件需要 root 權限
USER root
# Python 3.13 is the version the project is tested with (3.14 changes asyncio internals).
# 安裝 Python 3.13 與 git；git 用來取得快照與套用修補。
# 不安裝非必要的相依套件，保持映像精簡
RUN dnf install -y --setopt=install_weak_deps=False python3.13 git-core \
    && ln -sf /usr/bin/python3.13 /usr/local/bin/python3 \
    && dnf clean all

# The base image disables cgroups for nested containers; the sandbox needs them to enforce
# its pids / memory / cpu limits.
# 基底映像預設關掉巢狀容器的 cgroup；沙箱要靠它限制行程數、記憶體與 CPU，所以改成啟用
RUN mkdir -p /etc/containers/containers.conf.d \
    && printf '[containers]\ncgroups="enabled"\ncgroupns="private"\n' \
       > /etc/containers/containers.conf.d/99-vulnrepair.conf

# 把專案程式碼複製進映像（先放不常變動的設定檔，再放原始碼、案例、測試與腳本）
WORKDIR /app
COPY pyproject.toml LICENSE README.md ./
COPY src ./src
COPY sandbox ./sandbox
COPY cases ./cases
COPY tests ./tests
COPY scripts ./scripts
# 安裝進入點腳本；Windows 編輯過的檔案可能帶 CRLF 換行，這裡統一轉成 LF 並加上執行權限
COPY container/entrypoint.sh /usr/local/bin/vulnrepair-entrypoint
RUN sed -i 's/\r$//' /usr/local/bin/vulnrepair-entrypoint \
    && chmod +x /usr/local/bin/vulnrepair-entrypoint

# 環境變數：讓 Python 找得到 vulnrepair 套件、強制 UTF-8、不產生 .pyc
ENV PYTHONPATH=/app/src \
    PYTHONUTF8=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/root

# 預設工作目錄，執行時的暫存資料放在這裡
WORKDIR /work
# 進入點是 entrypoint.sh；沒給參數時預設執行 demo
ENTRYPOINT ["/usr/local/bin/vulnrepair-entrypoint"]
CMD ["demo"]
