// Shared layout for the final-project documents: A4, numbered headings, cover, TOC, tables.
const fs = require("fs");
const path = require("path");
const DOCX = path.join(__dirname, "..", "..", "作業1_專案規劃文件", "_build", "node_modules", "docx");
const d = require(DOCX);

const FONT = { ascii: "Calibri", hAnsi: "Calibri", eastAsia: "Microsoft JhengHei", cs: "Calibri" };
const MONO = { ascii: "Consolas", hAnsi: "Consolas", eastAsia: "Microsoft JhengHei", cs: "Consolas" };
const WIDTH = 9638; // A4 text width with 20 mm margins
const GRAY = "BFBFBF", HEAD = "D9E2F3", SIDE = "F2F2F2";

const run = (text, o = {}) => new d.TextRun({ text, font: FONT, ...o });
// `code` spans in backticks
const runs = (text, base = {}) => String(text).split(/(`[^`]+`)/).filter(Boolean).map((t) =>
  t.startsWith("`")
    ? new d.TextRun({ text: t.slice(1, -1), font: MONO, ...base, size: (base.size || 20) - 2 })
    : run(t, base));

const p = (text, o = {}) => new d.Paragraph({
  spacing: { before: 40, after: 100, line: 300 }, ...o, children: runs(text, o.run || {}),
});
const h1 = (text) => new d.Paragraph({ heading: d.HeadingLevel.HEADING_1, children: [run(text)] });
const h2 = (text) => new d.Paragraph({ heading: d.HeadingLevel.HEADING_2, children: [run(text)] });
const bullet = (text) => new d.Paragraph({
  numbering: { reference: "bul", level: 0 }, spacing: { before: 10, after: 30, line: 288 }, children: runs(text),
});

const line = { style: d.BorderStyle.SINGLE, size: 4, color: GRAY };
const borders = { top: line, bottom: line, left: line, right: line };
function cell(text, width, o = {}) {
  const lines = Array.isArray(text) ? text : [text];
  return new d.TableCell({
    width: { size: width, type: d.WidthType.DXA }, borders,
    shading: o.fill ? { fill: o.fill, type: d.ShadingType.CLEAR, color: "auto" } : undefined,
    margins: { top: 50, bottom: 50, left: 90, right: 90 },
    children: lines.map((l) => new d.Paragraph({
      spacing: { before: 0, after: 10, line: 260 },
      alignment: o.center ? d.AlignmentType.CENTER : d.AlignmentType.LEFT,
      children: runs(l, { size: o.size || 18, bold: !!o.bold }),
    })),
  });
}

// widths are relative; they are scaled to the text width.
function table(ratio, header, rows, o = {}) {
  const sum = ratio.reduce((a, b) => a + b, 0);
  const widths = ratio.map((r) => Math.floor((WIDTH * r) / sum));
  const trs = [];
  if (header) {
    trs.push(new d.TableRow({ tableHeader: true, cantSplit: true,
      children: header.map((h, i) => cell(h, widths[i], { fill: HEAD, bold: true, center: true, size: o.size })) }));
  }
  for (const row of rows) {
    trs.push(new d.TableRow({ cantSplit: true, children: row.map((c, i) => cell(c, widths[i], {
      size: o.size,
      fill: i === 0 && o.side ? SIDE : undefined,
      bold: i === 0 && o.side,
      center: o.centerFrom !== undefined && i >= o.centerFrom,
    })) }));
  }
  return new d.Table({ width: { size: widths.reduce((a, b) => a + b, 0), type: d.WidthType.DXA }, columnWidths: widths, rows: trs });
}

function code(text) {
  const lines = text.replace(/\n+$/, "").split("\n");
  return new d.Table({ width: { size: WIDTH, type: d.WidthType.DXA }, columnWidths: [WIDTH], rows: [new d.TableRow({
    children: [new d.TableCell({
      width: { size: WIDTH, type: d.WidthType.DXA }, borders,
      shading: { fill: "F7F7F7", type: d.ShadingType.CLEAR, color: "auto" },
      margins: { top: 60, bottom: 60, left: 110, right: 110 },
      children: lines.map((l) => new d.Paragraph({ spacing: { before: 0, after: 0, line: 240 },
        children: [new d.TextRun({ text: l === "" ? " " : l, font: MONO, size: 16 })] })),
    })],
  })] });
}

const gap = () => new d.Paragraph({ spacing: { before: 0, after: 60 }, children: [] });
const caption = (text) => new d.Paragraph({ alignment: d.AlignmentType.CENTER, spacing: { before: 40, after: 140 },
  children: [run(text, { size: 17, color: "595959" })] });

function figure(file, width, text) {
  const data = fs.readFileSync(path.join(__dirname, "..", "figures", file));
  const w = data.readUInt32BE(16), h = data.readUInt32BE(20); // PNG IHDR
  return [
    new d.Paragraph({ alignment: d.AlignmentType.CENTER, keepNext: true, spacing: { before: 80, after: 0 },
      children: [new d.ImageRun({ type: "png", data, transformation: { width, height: Math.round((width * h) / w) },
        altText: { title: text, description: text, name: file } })] }),
    caption(text),
  ];
}

// Cover block, revision history and table of contents (Word fills the TOC when fields are updated).
function front({ title, docId, version, date, revisions, tocRange = "1-2" }) {
  return [
    new d.Paragraph({ spacing: { before: 2400, after: 120 }, alignment: d.AlignmentType.CENTER,
      children: [run("漏洞修補驗證 Agent（vulnrepair）", { size: 30, color: "2F5597", bold: true })] }),
    new d.Paragraph({ spacing: { after: 900 }, alignment: d.AlignmentType.CENTER,
      children: [run(title, { size: 52, bold: true, color: "1F3864" })] }),
    table([1, 3], null, [
      ["文件編號", docId], ["版本", version], ["發行日期", date],
      ["撰寫人（姓名／學號）", "＿＿＿＿＿＿＿＿　／　＿＿＿＿＿＿＿＿"],
      ["原始碼", "https://github.com/curls0206/AI-Agent-Homework"],
    ], { side: true }),
    new d.Paragraph({ spacing: { before: 500, after: 80 }, children: [run("修訂紀錄", { bold: true, size: 22 })] }),
    table([1, 1.4, 5], ["版本", "日期", "內容"], revisions, { centerFrom: undefined }),
    new d.Paragraph({ pageBreakBefore: true, spacing: { after: 160 }, children: [run("目錄", { bold: true, size: 30, color: "1F3864" })] }),
    new d.TableOfContents("目錄", { hyperlink: true, headingStyleRange: tocRange }),
    new d.Paragraph({ children: [new d.PageBreak()] }),
  ];
}

function write({ title, children, out, footer }) {
  const heading = (id, name, size, color, before, after, level) => ({
    id, name, basedOn: "Normal", next: "Normal", quickFormat: true,
    run: { font: FONT, size, bold: true, color },
    paragraph: { spacing: { before, after }, outlineLevel: level, keepNext: true },
  });
  const doc = new d.Document({
    creator: "vulnrepair", title, // the TOC is filled by render.ps1; no "update fields?" prompt on open
    styles: {
      default: { document: { run: { font: FONT, size: 20 } } },
      paragraphStyles: [
        heading("Heading1", "Heading 1", 28, "1F3864", 260, 120, 0),
        heading("Heading2", "Heading 2", 22, "2F5597", 160, 80, 1),
        { id: "TOC1", name: "toc 1", basedOn: "Normal", next: "Normal",
          run: { font: FONT, size: 20, bold: true }, paragraph: { spacing: { before: 60, after: 10 }, tabStops: [{ type: "right", position: WIDTH, leader: "dot" }] } },
        { id: "TOC2", name: "toc 2", basedOn: "Normal", next: "Normal",
          run: { font: FONT, size: 18 }, paragraph: { indent: { left: 360 }, spacing: { after: 0 }, tabStops: [{ type: "right", position: WIDTH, leader: "dot" }] } },
      ],
    },
    numbering: { config: [{ reference: "bul", levels: [{ level: 0, format: d.LevelFormat.BULLET, text: "•",
      alignment: d.AlignmentType.LEFT, style: { paragraph: { indent: { left: 420, hanging: 260 } } } }] }] },
    sections: [{
      properties: { titlePage: true, page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1134, right: 1134 } } },
      footers: {
        first: new d.Footer({ children: [new d.Paragraph({ children: [] })] }),
        default: new d.Footer({ children: [new d.Paragraph({ alignment: d.AlignmentType.CENTER, children: [
          run(`${footer}　｜　第 `, { size: 16, color: "7F7F7F" }),
          new d.TextRun({ children: [d.PageNumber.CURRENT], font: FONT, size: 16, color: "7F7F7F" }),
          run(" 頁", { size: 16, color: "7F7F7F" })] })] }),
      },
      children,
    }],
  });
  return d.Packer.toBuffer(doc).then((b) => { fs.writeFileSync(out, b); console.log("wrote", out); });
}

module.exports = { p, h1, h2, bullet, table, code, gap, caption, figure, front, write };
