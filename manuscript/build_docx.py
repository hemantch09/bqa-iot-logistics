"""
Builds a publication-grade Microsoft Word (.docx) manuscript directly from
MANUSCRIPT.md and results/figures/*.png.

Features:
  - Academic Times New Roman typography, 0.85-in margins, justified body text
  - Styled Title, Authors, Abstract, Index Terms, Section/Subsection headings
  - Clean Unicode rendering of inline/display math (no raw LaTeX '$' leakage)
  - Real clickable Word hyperlinks for DOI/arXiv URLs
  - Booktabs-styled Word tables with dark-navy headers, striping, and right-aligned numbers
  - Bordered academic Algorithm 1 pseudocode box
  - All 7 high-resolution 300-DPI PNG figures embedded with centered captions
  - Running header and PAGE field footer (suppressed on first page)
"""

from __future__ import annotations

import os
import re
from typing import List, Tuple

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MS_DIR = os.path.join(ROOT, "manuscript")
MD_PATH = os.path.join(MS_DIR, "MANUSCRIPT.md")
OUT_DOCX = os.path.join(MS_DIR, "BQA_IoT_Logistics_Manuscript.docx")

NAVY = RGBColor(0x1F, 0x38, 0x64)
SLATE = RGBColor(0x33, 0x41, 0x55)
LINK_BLUE = RGBColor(0x05, 0x63, 0xC1)
TEXT_DARK = RGBColor(0x11, 0x11, 0x11)


# ---------------------------------------------------------------------------
# XML Helpers
# ---------------------------------------------------------------------------
def set_cell_shading(cell, fill_hex: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def set_cell_margins(cell, top=60, bottom=60, left=85, right=85) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for side, val in [("top", top), ("bottom", bottom), ("left", left), ("right", right)]:
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def set_table_booktabs_borders(table) -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        '  <w:top w:val="single" w:sz="10" w:space="0" w:color="1F3864"/>'
        '  <w:bottom w:val="single" w:sz="10" w:space="0" w:color="1F3864"/>'
        '  <w:insideH w:val="single" w:sz="4" w:space="0" w:color="D1D5DB"/>'
        '  <w:left w:val="none"/>'
        '  <w:right w:val="none"/>'
        '  <w:insideV w:val="none"/>'
        '</w:tblBorders>'
    )
    tblPr.append(borders)


def prevent_row_split(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))


def repeat_header_row(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:tblHeader"))


def add_bottom_border(paragraph, color_hex: str = "1F3864", sz: str = "8") -> None:
    pPr = paragraph._p.get_or_add_pPr()
    pBdr = parse_xml(
        f'<w:pBdr {nsdecls("w")}>'
        f'  <w:bottom w:val="single" w:sz="{sz}" w:space="3" w:color="{color_hex}"/>'
        '</w:pBdr>'
    )
    pPr.append(pBdr)


def add_box_borders_and_shading(paragraph, fill_hex: str = "F4F6F9", border_hex: str = "1F3864", left_only: bool = False) -> None:
    pPr = paragraph._p.get_or_add_pPr()
    if left_only:
        pBdr = parse_xml(
            f'<w:pBdr {nsdecls("w")}>'
            f'  <w:left w:val="single" w:sz="16" w:space="8" w:color="{border_hex}"/>'
            '  <w:top w:val="none"/><w:right w:val="none"/><w:bottom w:val="none"/>'
            '</w:pBdr>'
        )
    else:
        pBdr = parse_xml(
            f'<w:pBdr {nsdecls("w")}>'
            f'  <w:top w:val="single" w:sz="6" w:space="6" w:color="{border_hex}"/>'
            f'  <w:bottom w:val="single" w:sz="6" w:space="6" w:color="{border_hex}"/>'
            f'  <w:left w:val="single" w:sz="6" w:space="8" w:color="{border_hex}"/>'
            f'  <w:right w:val="single" w:sz="6" w:space="8" w:color="{border_hex}"/>'
            '</w:pBdr>'
        )
    pPr.append(pBdr)
    pPr.append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>'))


def add_page_number_field(paragraph) -> None:
    run = paragraph.add_run()
    run.font.name = "Times New Roman"
    run.font.size = Pt(9)
    run.font.color.rgb = SLATE
    fld1 = parse_xml(r'<w:fldChar %s w:fldCharType="begin"/>' % nsdecls("w"))
    instr = parse_xml(r'<w:instrText %s xml:space="preserve"> PAGE </w:instrText>' % nsdecls("w"))
    fld2 = parse_xml(r'<w:fldChar %s w:fldCharType="separate"/>' % nsdecls("w"))
    fld3 = parse_xml(r'<w:fldChar %s w:fldCharType="end"/>' % nsdecls("w"))
    run._r.extend([fld1, instr, fld2, fld3])


def add_hyperlink(paragraph, text: str, url: str, font_size: float = 9.0) -> None:
    part = paragraph.part
    r_id = part.relate_to(
        url,
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
        is_external=True,
    )
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("r:id"), r_id)
    new_run = OxmlElement("w:r")
    rPr = OxmlElement("w:rPr")
    rFonts = parse_xml(f'<w:rFonts {nsdecls("w")} w:ascii="Times New Roman" w:hAnsi="Times New Roman"/>')
    color = parse_xml(f'<w:color {nsdecls("w")} w:val="0563C1"/>')
    u = parse_xml(f'<w:u {nsdecls("w")} w:val="single"/>')
    sz = parse_xml(f'<w:sz {nsdecls("w")} w:val="{int(font_size * 2)}"/>')
    rPr.extend([rFonts, color, u, sz])
    new_run.append(rPr)
    t = OxmlElement("w:t")
    t.text = text
    new_run.append(t)
    hyperlink.append(new_run)
    paragraph._p.append(hyperlink)


# ---------------------------------------------------------------------------
# LaTeX Math -> Clean Readable Unicode
# ---------------------------------------------------------------------------
def clean_math(expr: str) -> str:
    s = expr.strip()
    replacements = [
        (r"\mathrm{SHA\text{-}256}", "SHA-256"),
        (r"\mathrm{Sign}", "Sign"),
        (r"\mathrm{Verify}", "Verify"),
        (r"\mathrm{Encap}", "Encap"),
        (r"\mathrm{Decap}", "Decap"),
        (r"\mathrm{HGB}", "HGB"),
        (r"\mathrm{IForest}", "IForest"),
        (r"\mathrm{nodes}", "nodes"),
        (r"\mathrm{updatePQCKey}", "updatePQCKey"),
        (r"\mathrm{flagAnomalyAndSuspend}", "flagAnomalyAndSuspend"),
        (r"\mathrm{rekeyAndReactivateNode}", "rekeyAndReactivateNode"),
        (r"\mathrm{hyb}", "hyb"),
        (r"\mathrm{sup}", "sup"),
        (r"\mathrm{iso}", "iso"),
        (r"\mathrm{susp}", "susp"),
        (r"\mathrm{crit}", "crit"),
        (r"\mathrm{kem}", "kem"),
        (r"\mathrm{sig}", "sig"),
        (r"\mathrm{expected}", "expected"),
        (r"\mathrm{ML\text{-}KEM}", "ML-KEM"),
        (r"\mathrm{X25519}", "X25519"),
        (r"\text{score\_samples}", "score_samples"),
        (r"\mathcal{L}", "L"),
        (r"\mathbb{R}", "ℝ"),
        (r"\mathbb{1}", "𝟙"),
        (r"\left(", "("),
        (r"\right)", ")"),
        (r"\leftarrow", "←"),
        (r"\rightarrow", "→"),
        (r"\to", "→"),
        (r"\in", "∈"),
        (r"\ge", "≥"),
        (r"\le", "≤"),
        (r"\pm", "±"),
        (r"\circ", "°"),
        (r"^{\circ}", "°"),
        (r"\cdot", "·"),
        (r"\|", "||"),
        (r"\,", " "),
        (r"\;", " "),
        (r"\!", ""),
        (r"\sigma", "σ"),
        (r"\tau", "τ"),
        (r"\alpha", "α"),
        (r"\beta", "β"),
        (r"\theta", "θ"),
        (r"\Delta", "Δ"),
        (r"\log", "log"),
        (r"\max", "max"),
        (r"\min", "min"),
        (r"\frac", " "),
        (r"\{", "{"),
        (r"\}", "}"),
    ]
    for a, b in replacements:
        s = s.replace(a, b)
    # Remove remaining simple braces around single/short tokens
    s = re.sub(r"_\{([^}]+)\}", r"_\1", s)
    s = re.sub(r"\^\{([^}]+)\}", r"^\1", s)
    s = s.replace("{", "").replace("}", "")
    s = s.replace("\\", "")
    return s.strip()


# ---------------------------------------------------------------------------
# Inline Markdown Renderer
# ---------------------------------------------------------------------------
TOKEN_RE = re.compile(
    r"(\[[^\]]+\]\([^)]+\)|`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\$[^$]+\$)"
)


def append_rich_text(paragraph, text: str, base_size: float = 10.0, base_color=TEXT_DARK, base_italic: bool = False) -> None:
    pos = 0
    for m in TOKEN_RE.finditer(text):
        if m.start() > pos:
            r = paragraph.add_run(text[pos : m.start()])
            r.font.name = "Times New Roman"
            r.font.size = Pt(base_size)
            r.font.color.rgb = base_color
            r.italic = base_italic
        tok = m.group(0)
        if tok.startswith("["):
            lm = re.match(r"\[([^\]]+)\]\(([^)]+)\)", tok)
            if lm:
                add_hyperlink(paragraph, lm.group(1), lm.group(2), font_size=base_size)
        elif tok.startswith("`"):
            r = paragraph.add_run(tok[1:-1])
            r.font.name = "Consolas"
            r.font.size = Pt(max(base_size - 1.1, 7.5))
            r.font.color.rgb = RGBColor(0x1E, 0x29, 0x3B)
        elif tok.startswith("**"):
            r = paragraph.add_run(tok[2:-2])
            r.font.name = "Times New Roman"
            r.font.size = Pt(base_size)
            r.font.color.rgb = base_color
            r.bold = True
            r.italic = base_italic
        elif tok.startswith("*"):
            r = paragraph.add_run(tok[1:-1])
            r.font.name = "Times New Roman"
            r.font.size = Pt(base_size)
            r.font.color.rgb = base_color
            r.italic = True
        elif tok.startswith("$"):
            r = paragraph.add_run(clean_math(tok[1:-1]))
            r.font.name = "Cambria Math"
            r.font.size = Pt(base_size)
            r.font.color.rgb = base_color
            r.italic = True
        pos = m.end()
    if pos < len(text):
        r = paragraph.add_run(text[pos:])
        r.font.name = "Times New Roman"
        r.font.size = Pt(base_size)
        r.font.color.rgb = base_color
        r.italic = base_italic


def _is_numeric_cell(val: str) -> bool:
    v = val.replace(",", "").replace("%", "").replace("±", "").replace("*", "").replace("ms", "").strip()
    return bool(re.match(r"^[-+]?\d+(\.\d+)?(\s+\d+(\.\d+)?)?$", v))


def add_styled_table(doc: Document, rows: List[List[str]]) -> None:
    if len(rows) < 2:
        return
    headers = rows[0]
    data_rows = rows[1:]
    ncols = len(headers)

    # Determine column alignment from data rows
    col_align = []
    for c in range(ncols):
        num_cnt = sum(1 for r in data_rows if c < len(r) and _is_numeric_cell(r[c]))
        if c == 0:
            col_align.append(WD_ALIGN_PARAGRAPH.LEFT)
        elif num_cnt >= max(1, len(data_rows) // 2):
            col_align.append(WD_ALIGN_PARAGRAPH.RIGHT)
        else:
            col_align.append(WD_ALIGN_PARAGRAPH.LEFT)

    table = doc.add_table(rows=1 + len(data_rows), cols=ncols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True
    set_table_booktabs_borders(table)

    # Header row
    hrow = table.rows[0]
    repeat_header_row(hrow)
    prevent_row_split(hrow)
    for c, htxt in enumerate(headers):
        cell = hrow.cells[c]
        set_cell_shading(cell, "1F3864")
        set_cell_margins(cell, top=65, bottom=65, left=65, right=65)
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        p = cell.paragraphs[0]
        p.alignment = col_align[c]
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(htxt.replace("**", "").strip())
        r.font.name = "Times New Roman"
        r.font.size = Pt(8.5 if ncols >= 7 else 9.0)
        r.font.bold = True
        r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

    # Data rows
    for idx, drow in enumerate(data_rows):
        row = table.rows[idx + 1]
        prevent_row_split(row)
        bg = "F3F6FA" if idx % 2 == 1 else "FFFFFF"
        for c in range(ncols):
            val = drow[c] if c < len(drow) else ""
            cell = row.cells[c]
            set_cell_shading(cell, bg)
            set_cell_margins(cell, top=48, bottom=48, left=65, right=65)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p = cell.paragraphs[0]
            p.alignment = col_align[c]
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            append_rich_text(p, val.strip(), base_size=8.0 if ncols >= 9 else 8.6)

    sp = doc.add_paragraph()
    sp.paragraph_format.space_before = Pt(0)
    sp.paragraph_format.space_after = Pt(6)


def add_equation(doc: Document, expr: str, eq_num: int) -> None:
    tbl = doc.add_table(rows=1, cols=2)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    # Remove borders
    tblPr = tbl._tbl.tblPr
    tblPr.append(
        parse_xml(
            f'<w:tblBorders {nsdecls("w")}>'
            '<w:top w:val="none"/><w:bottom w:val="none"/>'
            '<w:left w:val="none"/><w:right w:val="none"/>'
            '<w:insideH w:val="none"/><w:insideV w:val="none"/>'
            '</w:tblBorders>'
        )
    )
    row = tbl.rows[0]
    c_eq, c_no = row.cells[0], row.cells[1]
    c_eq.width = Inches(5.9)
    c_no.width = Inches(0.6)
    p1 = c_eq.paragraphs[0]
    p1.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p1.paragraph_format.space_before = Pt(4)
    p1.paragraph_format.space_after = Pt(4)
    r1 = p1.add_run(clean_math(expr))
    r1.font.name = "Cambria Math"
    r1.font.size = Pt(10.0)
    r1.italic = True

    p2 = c_no.paragraphs[0]
    p2.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    p2.paragraph_format.space_before = Pt(4)
    p2.paragraph_format.space_after = Pt(4)
    r2 = p2.add_run(f"({eq_num})")
    r2.font.name = "Times New Roman"
    r2.font.size = Pt(9.5)


def build_docx() -> None:
    with open(MD_PATH, "r", encoding="utf-8") as f:
        raw_lines = f.read().splitlines()

    doc = Document()

    # Page setup: Letter, clean 0.85 in margins (6.8 in content width)
    sec = doc.sections[0]
    sec.page_width = Inches(8.5)
    sec.page_height = Inches(11.0)
    sec.top_margin = Inches(0.80)
    sec.bottom_margin = Inches(0.80)
    sec.left_margin = Inches(0.80)
    sec.right_margin = Inches(0.80)
    sec.different_first_page_header_footer = True

    # Running header & footer (pages 2+)
    hdr = sec.header.paragraphs[0]
    hdr.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    rh = hdr.add_run("Hash-Anchored Post-Quantum Transport for Transportation and Logistics IoT")
    rh.font.name = "Times New Roman"
    rh.font.size = Pt(8.5)
    rh.font.italic = True
    rh.font.color.rgb = SLATE

    ftr = sec.footer.paragraphs[0]
    ftr.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_page_number_field(ftr)

    # First-page footer
    fp_ftr = sec.first_page_footer.paragraphs[0]
    fp_ftr.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_page_number_field(fp_ftr)

    # Base Normal style
    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(10.0)
    normal.font.color.rgb = TEXT_DARK

    i = 0
    n = len(raw_lines)
    eq_counter = 0
    in_refs = False
    in_algo = False
    algo_lines: List[str] = []

    def flush_algo():
        nonlocal algo_lines, in_algo
        if not algo_lines:
            in_algo = False
            return
        tbl = doc.add_table(rows=1, cols=1)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        tblPr = tbl._tbl.tblPr
        tblPr.append(
            parse_xml(
                f'<w:tblBorders {nsdecls("w")}>'
                '<w:top w:val="single" w:sz="10" w:space="0" w:color="1F3864"/>'
                '<w:bottom w:val="single" w:sz="10" w:space="0" w:color="1F3864"/>'
                '<w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
                '<w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
                '</w:tblBorders>'
            )
        )
        cell = tbl.rows[0].cells[0]
        prevent_row_split(tbl.rows[0])
        set_cell_shading(cell, "F8FAFC")
        set_cell_margins(cell, top=80, bottom=80, left=130, right=120)
        for idx, al in enumerate(algo_lines):
            p = cell.paragraphs[0] if idx == 0 else cell.add_paragraph()
            p.paragraph_format.space_before = Pt(1.5 if idx > 0 else 0)
            p.paragraph_format.space_after = Pt(1.5)
            p.paragraph_format.line_spacing = 1.12
            append_rich_text(p, al, base_size=9.0)
        sp = doc.add_paragraph()
        sp.paragraph_format.space_before = Pt(0)
        sp.paragraph_format.space_after = Pt(6)
        algo_lines = []
        in_algo = False

    while i < n:
        line = raw_lines[i].rstrip()
        stripped = line.strip()

        # Skip horizontal rules
        if stripped == "---":
            if in_algo:
                flush_algo()
            i += 1
            continue

        # Blank line
        if not stripped:
            if in_algo:
                flush_algo()
            i += 1
            continue

        # Algorithm block capture
        if stripped.startswith("**Algorithm 1:"):
            in_algo = True
            algo_lines.append(stripped)
            i += 1
            continue
        if in_algo:
            algo_lines.append(stripped)
            i += 1
            continue

        # Main Title (# ...)
        if stripped.startswith("# "):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(10)
            r = p.add_run(stripped[2:].strip())
            r.font.name = "Times New Roman"
            r.font.size = Pt(16.5)
            r.font.bold = True
            r.font.color.rgb = NAVY
            i += 1
            continue

        # Author / Affiliation metadata block lines right under title
        if stripped.startswith(("**Authors:**", "**Affiliation:**", "**Corresponding Author:**", "**Artifact Repository:**")):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(1.5)
            append_rich_text(p, stripped, base_size=9.5, base_color=SLATE)
            i += 1
            continue

        # Section Heading (## ...)
        if stripped.startswith("## "):
            heading_txt = stripped[3:].strip()
            in_refs = heading_txt.lower() == "references"
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(13)
            p.paragraph_format.space_after = Pt(5)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(heading_txt)
            r.font.name = "Times New Roman"
            r.font.size = Pt(12.0)
            r.font.bold = True
            r.font.color.rgb = NAVY
            if heading_txt not in ("Abstract",):
                add_bottom_border(p, "CBD5E1", "4")
            i += 1
            continue

        # Subsection Heading (### ...)
        if stripped.startswith("### "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(9)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(stripped[4:].strip())
            r.font.name = "Times New Roman"
            r.font.size = Pt(10.5)
            r.font.bold = True
            r.font.color.rgb = SLATE
            i += 1
            continue

        # Display equation ($$ ... $$)
        if stripped.startswith("$$") and stripped.endswith("$$"):
            eq_counter += 1
            add_equation(doc, stripped[2:-2].strip(), eq_counter)
            i += 1
            continue

        # Image (![caption](relpath))
        img_m = re.match(r"!\[([^\]]*)\]\(([^)]+)\)", stripped)
        if img_m:
            caption = img_m.group(1).strip()
            rel_path = img_m.group(2).strip()
            abs_img = os.path.normpath(os.path.join(MS_DIR, rel_path))
            if os.path.exists(abs_img):
                p_img = doc.add_paragraph()
                p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p_img.paragraph_format.space_before = Pt(8)
                p_img.paragraph_format.space_after = Pt(3)
                p_img.paragraph_format.keep_with_next = True
                # Wide figures get 6.5 in, compact figures get 5.7 in
                w_in = 6.55 if ("fig0_" in abs_img or "fig3_" in abs_img) else 5.85
                p_img.add_run().add_picture(abs_img, width=Inches(w_in))

                p_cap = doc.add_paragraph()
                p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p_cap.paragraph_format.space_before = Pt(0)
                p_cap.paragraph_format.space_after = Pt(9)
                r_cap = p_cap.add_run(caption)
                r_cap.font.name = "Times New Roman"
                r_cap.font.size = Pt(8.8)
                r_cap.font.italic = True
                r_cap.font.color.rgb = SLATE
            i += 1
            continue

        # Table caption (**Table N: ...**)
        if stripped.startswith("**Table "):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_before = Pt(8)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.keep_with_next = True
            append_rich_text(p, stripped, base_size=9.5, base_color=NAVY)
            i += 1
            continue

        # Markdown Table (| ... |)
        if stripped.startswith("|"):
            t_rows: List[List[str]] = []
            while i < n and raw_lines[i].strip().startswith("|"):
                rline = raw_lines[i].strip()
                cells = [c.strip() for c in rline.strip("|").split("|")]
                # Skip separator row (|---|---|)
                if not all(re.match(r"^:?-+:?$", c.replace(" ", "")) for c in cells):
                    t_rows.append(cells)
                i += 1
            add_styled_table(doc, t_rows)
            continue

        # Bullet list (- ...)
        if stripped.startswith("- "):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Inches(0.28)
            p.paragraph_format.first_line_indent = Inches(-0.14)
            p.paragraph_format.space_before = Pt(1.5)
            p.paragraph_format.space_after = Pt(2.5)
            p.paragraph_format.line_spacing = 1.15
            rb = p.add_run("•  ")
            rb.font.name = "Times New Roman"
            rb.font.size = Pt(10.0)
            rb.font.bold = True
            rb.font.color.rgb = NAVY
            append_rich_text(p, stripped[2:].strip(), base_size=9.8)
            i += 1
            continue

        # Numbered list (1. ...)
        nm = re.match(r"^(\d+)\.\s+(.*)$", stripped)
        if nm:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Inches(0.30)
            p.paragraph_format.first_line_indent = Inches(-0.18)
            p.paragraph_format.space_before = Pt(1.5)
            p.paragraph_format.space_after = Pt(2.5)
            p.paragraph_format.line_spacing = 1.15
            rn = p.add_run(f"{nm.group(1)}. ")
            rn.font.name = "Times New Roman"
            rn.font.size = Pt(9.8)
            rn.font.bold = True
            append_rich_text(p, nm.group(2).strip(), base_size=9.8)
            i += 1
            continue

        # Reference entry ([N] ...)
        if in_refs and re.match(r"^\[\d+\]\s+", stripped):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Inches(0.32)
            p.paragraph_format.first_line_indent = Inches(-0.32)
            p.paragraph_format.space_before = Pt(1.0)
            p.paragraph_format.space_after = Pt(2.5)
            p.paragraph_format.line_spacing = 1.10
            append_rich_text(p, stripped, base_size=8.8)
            i += 1
            continue

        # Abstract / Index Terms highlight box
        if stripped.startswith("**Index Terms:**"):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Inches(0.18)
            p.paragraph_format.right_indent = Inches(0.18)
            p.paragraph_format.space_before = Pt(3)
            p.paragraph_format.space_after = Pt(8)
            p.paragraph_format.line_spacing = 1.12
            append_rich_text(p, stripped, base_size=9.3, base_color=SLATE)
            i += 1
            continue

        # Italic table footnote
        if stripped.startswith("*\\*") or (stripped.startswith("*") and stripped.endswith("*") and len(stripped) < 150):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(5)
            append_rich_text(p, stripped.replace(r"\*", "*"), base_size=8.6, base_color=SLATE)
            i += 1
            continue

        # Regular paragraph
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(5.5)
        p.paragraph_format.line_spacing = 1.15
        # Subtle left-bar styling on Abstract paragraph
        if i > 0 and any(raw_lines[k].strip() == "## Abstract" for k in range(max(0, i - 3), i)):
            p.paragraph_format.left_indent = Inches(0.18)
            p.paragraph_format.right_indent = Inches(0.18)
            add_box_borders_and_shading(p, fill_hex="F4F6F9", border_hex="1F3864", left_only=True)
            append_rich_text(p, stripped, base_size=9.4)
        else:
            append_rich_text(p, stripped, base_size=10.0)
        i += 1

    if in_algo:
        flush_algo()

    doc.save(OUT_DOCX)
    print(f"[DOCX] Built {OUT_DOCX} ({os.path.getsize(OUT_DOCX):,} bytes)")


if __name__ == "__main__":
    build_docx()
