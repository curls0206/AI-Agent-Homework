"""Draw the two diagrams used by the final documents (run from anywhere)."""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

font_manager.fontManager.addfont(r"C:\Windows\Fonts\msjh.ttc")
plt.rcParams["font.family"] = "Microsoft JhengHei"
OUT = Path(__file__).resolve().parents[1] / "figures"
OUT.mkdir(exist_ok=True)


def canvas(width, height, xmax, ymax):
    fig, ax = plt.subplots(figsize=(width, height), dpi=200)
    ax.set_xlim(0, xmax)
    ax.set_ylim(0, ymax)
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text, fc="#EAF1FB", ec="#2F5597", fs=9, bold=False, ls="-"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.2,rounding_size=0.8",
                                fc=fc, ec=ec, lw=1.2, ls=ls))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs,
            fontweight="bold" if bold else "normal", linespacing=1.45)


def frame(ax, x, y, w, h, title, ec, fc):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.2,rounding_size=1.0",
                                fc=fc, ec=ec, lw=1.6))
    ax.text(x + 1.5, y + h - 2.0, title, fontsize=9.5, fontweight="bold", color=ec)


def arrow(ax, start, end, label="", color="#333333", ls="-", dx=0, dy=1.2):
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=11, lw=1.2,
                                 color=color, ls=ls, shrinkA=0, shrinkB=0))
    if label:
        ax.text((start[0] + end[0]) / 2 + dx, (start[1] + end[1]) / 2 + dy, label,
                ha="center", fontsize=8, color=color)


# ---------- deployment view ----------
fig, ax = canvas(10, 6.0, 100, 60)
frame(ax, 1, 1, 98, 48, "使用者主機：Podman（Windows 上為 WSL2 虛擬機）", "#595959", "#F7F7F7")
frame(ax, 4, 4, 92, 39, "Agent 容器 vulnrepair-agent（--privileged，內含 Podman）", "#2F5597", "#EEF3FB")
box(ax, 7, 30, 18, 7, "CLI\nrepair／experiment\ncheck-cases", fc="#E2F0D9", ec="#548235")
box(ax, 30, 30, 20, 7, "Orchestrator\n回合、預算、追蹤", bold=True)
box(ax, 55, 30, 18, 7, "Localizer\nGenerator")
box(ax, 77, 30, 16, 7, "Critic\n（PatchPolicy）")
box(ax, 30, 19, 20, 7, "Verification Oracle\nbaseline 與修補後比對", fc="#FFF2CC", ec="#BF9000")
box(ax, 55, 19, 18, 7, "Memory\n任務內失敗紀錄", fc="#F2E7F7", ec="#7030A0")
box(ax, 77, 19, 16, 7, "Run store\ntrace／result JSON", fc="#EDEDED", ec="#595959")
frame(ax, 7, 6, 86, 10, "沙箱容器（每條指令一個，用完即刪）：無網路、非 root、唯讀根目錄", "#C55A11", "#FFF4E5")
box(ax, 10, 7, 24, 4.8, "build", fc="#FBE5D6", ec="#C55A11")
box(ax, 38, 7, 24, 4.8, "regression tests", fc="#FBE5D6", ec="#C55A11")
box(ax, 66, 7, 24, 4.8, "PoC（/harness 唯讀掛載）", fc="#FBE5D6", ec="#C55A11")
box(ax, 55, 52, 26, 6, "LLM server（容器外）\nOllama：llama3.3:70b", fc="#EDEDED", ec="#595959", ls=(0, (4, 2)))
arrow(ax, (25, 33.5), (30, 33.5))
arrow(ax, (50, 33.5), (55, 33.5))
arrow(ax, (73, 33.5), (77, 33.5))
arrow(ax, (64, 37), (66, 52), "HTTP /api/chat", ls="--", dx=8, dy=0)
arrow(ax, (40, 30), (40, 26))
arrow(ax, (50, 22.5), (55, 22.5))
arrow(ax, (40, 19), (40, 16), "podman run", color="#C55A11", dx=7, dy=-0.6)
fig.savefig(OUT / "deployment.png", bbox_inches="tight", pad_inches=0.05)
plt.close(fig)

# ---------- workflow ----------
fig, ax = canvas(8.4, 8.2, 84, 82)
B = dict(fc="#EAF1FB", ec="#2F5597")
box(ax, 22, 74, 32, 6, "讀入 scenario\nCVE 描述、repo、驗證計畫、預算", fc="#E2F0D9", ec="#548235")
box(ax, 22, 64, 32, 6, "建立 baseline（容器內）\nbuild、測試通過，且 PoC 重現漏洞", fc="#FFF2CC", ec="#BF9000")
box(ax, 22, 54, 32, 6, "定位（Thought）\nscenario 給位置，或 LLM 閱讀原始碼", **B)
box(ax, 22, 44, 32, 6, "生成（Action）\nLLM 回傳區塊編輯，Tool 產生 diff", **B)
box(ax, 22, 34, 32, 6, "Critic 預審\ndiff 格式與政策檢查", **B)
box(ax, 22, 24, 32, 6, "Oracle 驗證（Observation）\n全新 snapshot：build、測試、PoC", fc="#FFF2CC", ec="#BF9000")
box(ax, 26, 13, 24, 6, "verified_fix？", fc="#FFFFFF", ec="#333333", bold=True)
box(ax, 22, 2, 32, 6, "輸出修補 diff、追蹤與成本", fc="#E2F0D9", ec="#548235")
box(ax, 61, 34, 22, 8, "記下失敗原因\n（Memory）\n含 PoC 輸出", fc="#F2E7F7", ec="#7030A0")
box(ax, 61, 2, 22, 6, "不選任何修補\nchosen = 無", fc="#FBE5D6", ec="#C55A11")
for top, bottom in ((74, 70), (64, 60), (54, 50), (44, 40), (34, 30), (24, 19), (13, 8)):
    arrow(ax, (38, top), (38, bottom))
ax.text(40, 10.2, "是", fontsize=9)
arrow(ax, (50, 16), (72, 34), "否", dx=2, dy=-1)
arrow(ax, (72, 42), (54, 57), "還有回合：回到定位", color="#7030A0", dx=9, dy=1)
arrow(ax, (64, 34), (64, 8), color="#C55A11", ls="--")
ax.text(65, 22, "回合或時間\n預算用盡", fontsize=8, color="#C55A11")
fig.savefig(OUT / "workflow.png", bbox_inches="tight", pad_inches=0.05)
plt.close(fig)
print("figures written to", OUT)
