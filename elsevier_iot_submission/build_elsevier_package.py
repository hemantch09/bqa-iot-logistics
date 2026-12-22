"""
Builds the complete Elsevier 'Internet of Things' submission package:
  1. BQA_IoT_Logistics_Elsevier_IoT.docx  (review-formatted with line numbers & 1.5 spacing)
  2. Highlights.docx                      (standalone Elsevier Highlights upload, <=85 chars/bullet)
  3. Cover_Letter_Elsevier_IoT.docx       (ready-to-submit Editor-in-Chief cover letter)
"""

from __future__ import annotations

import os
import re
import sys

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls
from docx.shared import Inches, Pt, RGBColor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUB_DIR = os.path.join(ROOT, "elsevier_iot_submission")
MS_DIR = os.path.join(ROOT, "manuscript")
MD_PATH = os.path.join(SUB_DIR, "MANUSCRIPT_ELSEVIER_IoT.md")

# Reuse battle-tested XML/table/equation/rich-text builders from build_docx.py
sys.path.insert(0, MS_DIR)
import build_docx as base  # noqa: E402

ELSEVIER_ORANGE = RGBColor(0xD9, 0x5B, 0x16)
NAVY = RGBColor(0x1F, 0x38, 0x64)
SLATE = RGBColor(0x33, 0x41, 0x55)
TEXT_DARK = RGBColor(0x11, 0x11, 0x11)

HIGHLIGHTS = [
    "Native FIPS 203/204 and hybrid X25519+ML-KEM-768 secure live TCP IoT streams.",
    "Hash-anchored smart contracts cut PQC registration gas by 85.27% to 94.07%.",
    "Anti-leakage ToN_IoT evaluation spans network, GPS tracker, and fridge data.",
    "Dual-stage AI catches a held-out MITM flow missed by gradient boosting alone.",
    "Autonomous PyEVM policy escalates profiles and revokes repeat attackers.",
]


def enable_line_numbers(section, count_by: int = 1) -> None:
    sectPr = section._sectPr
    lnNum = parse_xml(
        f'<w:lnNumType {nsdecls("w")} w:countBy="{count_by}" w:start="1" w:distance="360" w:restart="continuous"/>'
    )
    sectPr.append(lnNum)


def build_highlights_docx() -> str:
    doc = Document()
    sec = doc.sections[0]
    sec.top_margin = Inches(1.0)
    sec.bottom_margin = Inches(1.0)
    sec.left_margin = Inches(1.0)
    sec.right_margin = Inches(1.0)

    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(10)
    r = p.add_run("Highlights")
    r.font.name = "Times New Roman"
    r.font.size = Pt(14)
    r.font.bold = True
    r.font.color.rgb = NAVY
    base.add_bottom_border(p, "D95B16", "8")

    pt = doc.add_paragraph()
    pt.paragraph_format.space_after = Pt(10)
    rt = pt.add_run(
        "Manuscript: Hash-Anchored Post-Quantum Transport and Dual-Stage Intrusion Response "
        "for Transportation and Logistics IoT Networks"
    )
    rt.font.name = "Times New Roman"
    rt.font.size = Pt(10)
    rt.font.italic = True
    rt.font.color.rgb = SLATE

    for bullet in HIGHLIGHTS:
        assert len(bullet) <= 85, f"Highlight exceeds 85 chars ({len(bullet)}): {bullet}"
        bp = doc.add_paragraph()
        bp.paragraph_format.left_indent = Inches(0.30)
        bp.paragraph_format.first_line_indent = Inches(-0.15)
        bp.paragraph_format.space_after = Pt(6)
        bp.paragraph_format.line_spacing = 1.25
        rb = bp.add_run("•  ")
        rb.font.name = "Times New Roman"
        rb.font.size = Pt(11)
        rb.font.bold = True
        rb.font.color.rgb = ELSEVIER_ORANGE
        rtxt = bp.add_run(bullet)
        rtxt.font.name = "Times New Roman"
        rtxt.font.size = Pt(11)
        rtxt.font.color.rgb = TEXT_DARK

    out = os.path.join(SUB_DIR, "Highlights.docx")
    doc.save(out)
    return out


def build_cover_letter_docx() -> str:
    doc = Document()
    sec = doc.sections[0]
    sec.top_margin = Inches(0.95)
    sec.bottom_margin = Inches(0.95)
    sec.left_margin = Inches(1.0)
    sec.right_margin = Inches(1.0)

    def para(text: str, space_after: float = 8.0, bold: bool = False, size: float = 10.5, align=WD_ALIGN_PARAGRAPH.JUSTIFY, color=TEXT_DARK):
        p = doc.add_paragraph()
        p.alignment = align
        p.paragraph_format.space_after = Pt(space_after)
        p.paragraph_format.line_spacing = 1.18
        if bold:
            r = p.add_run(text)
            r.font.name = "Times New Roman"
            r.font.size = Pt(size)
            r.font.bold = True
            r.font.color.rgb = color
        else:
            base.append_rich_text(p, text, base_size=size, base_color=color)
        return p

    para("Hemant Narottam Chaudhari", space_after=1, bold=True, size=12, align=WD_ALIGN_PARAGRAPH.LEFT, color=NAVY)
    para("Department of Computer Science and Engineering - AIML", space_after=1, size=9.8, align=WD_ALIGN_PARAGRAPH.LEFT, color=SLATE)
    para("G H Raisoni College of Engineering and Management, Pune, Maharashtra, India", space_after=1, size=9.8, align=WD_ALIGN_PARAGRAPH.LEFT, color=SLATE)
    p_meta = para("E-mail: [hemantch09@gmail.com](mailto:hemantch09@gmail.com) | ORCID: [https://orcid.org/0009-0007-2176-5503](https://orcid.org/0009-0007-2176-5503)", space_after=12, size=9.5, align=WD_ALIGN_PARAGRAPH.LEFT, color=SLATE)
    base.add_bottom_border(p_meta, "1F3864", "6")

    para("Date: December 22, 2026", space_after=10, size=10.5, align=WD_ALIGN_PARAGRAPH.LEFT)
    para("To,\nThe Editor-in-Chief,\n*Internet of Things* (Elsevier)", space_after=12, size=10.5, align=WD_ALIGN_PARAGRAPH.LEFT)
    para("**Subject:** Submission of Original Research Article", space_after=10, size=10.5, align=WD_ALIGN_PARAGRAPH.LEFT)
    para("Dear Editor-in-Chief,", space_after=8, size=10.5, align=WD_ALIGN_PARAGRAPH.LEFT)

    para(
        "I am pleased to submit the original research article titled "
        "**\"Hash-Anchored Post-Quantum Transport and Dual-Stage Intrusion Response for Transportation and Logistics IoT Networks\"** "
        "for consideration for publication in *Internet of Things*."
    )
    para(
        "Long-lived freight trackers, refrigerated cargo units, and warehouse gateways face two intersecting security challenges: "
        "harvest-now-decrypt-later quantum interception against legacy asymmetric protocols and centralized certificate-authority fragility. "
        "While NIST finalized FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) in August 2024, placing raw multi-kilobyte lattice public keys on-chain "
        "drives severe EVM gas costs, and few prototype architectures couple post-quantum authentication with real-data intrusion response."
    )
    para(
        "This manuscript presents a reproducible three-layer crypto-agile framework evaluated entirely through executable code on an "
        "OpenSSL/Rust-backed cryptography backend, an in-process Ethereum Virtual Machine (PyEVM, Solidity 0.8.20), loopback TCP sockets, "
        "and three public ToN_IoT datasets totaling 329,947 records. Key findings include an 844x key-generation speedup for ML-KEM-768 over "
        "RSA-3072, an 85.27% to 94.07% reduction in registration gas via `bytes32` SHA-256 key anchoring, 0.9985 weighted F1 with 97.76% MITM "
        "recall for histogram gradient boosting on held-out network flows stripped of identifiers, and live detection of a held-out MITM flow "
        "by the unsupervised Isolation Forest stage that triggers autonomous escalation from Category 3 to hybrid protection and strike-based revocation. "
        "Because the study integrates post-quantum transport, smart-contract identity management, and real-world IoT telemetry security, it aligns "
        "directly with the journal's scope on secure IoT architectures and industrial applications."
    )
    para(
        "I confirm that this manuscript is original, has not been published previously, and is not under consideration by any other journal or "
        "conference. I have no competing financial interests or personal relationships to disclose. All source code, smart contracts, "
        "checksum-verified dataset scripts, and benchmark results are publicly available at "
        "[https://github.com/hemantch09/bqa-iot-logistics](https://github.com/hemantch09/bqa-iot-logistics). "
        "All required declarations (Highlights, CRediT authorship contribution statement, Competing Interest, Funding, "
        "Generative AI disclosure, and Data Availability) are included with this submission."
    )
    para("Thank you for your time and consideration.", space_after=14, align=WD_ALIGN_PARAGRAPH.LEFT)
    para("Sincerely,", space_after=18, align=WD_ALIGN_PARAGRAPH.LEFT)
    para("**Hemant Narottam Chaudhari**\nCorresponding Author\nG H Raisoni College of Engineering and Management, Pune, India", space_after=2, size=10.5, align=WD_ALIGN_PARAGRAPH.LEFT)

    out = os.path.join(SUB_DIR, "Cover_Letter_Elsevier_IoT.docx")
    doc.save(out)
    return out


def build_elsevier_manuscript_docx(filename: str = "BQA_IoT_Logistics_Elsevier_IoT.docx") -> str:
    with open(MD_PATH, "r", encoding="utf-8") as f:
        raw_lines = f.read().splitlines()

    doc = Document()
    sec = doc.sections[0]
    sec.page_width = Inches(8.5)
    sec.page_height = Inches(11.0)
    sec.top_margin = Inches(0.85)
    sec.bottom_margin = Inches(0.85)
    sec.left_margin = Inches(0.95)  # extra left space for Elsevier line numbers
    sec.right_margin = Inches(0.80)
    sec.different_first_page_header_footer = True
    enable_line_numbers(sec, count_by=1)

    hdr = sec.header.paragraphs[0]
    hdr.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    rh = hdr.add_run("Internet of Things (Elsevier)  |  Preprint Submitted for Review")
    rh.font.name = "Times New Roman"
    rh.font.size = Pt(8.5)
    rh.font.italic = True
    rh.font.color.rgb = SLATE

    ftr = sec.footer.paragraphs[0]
    ftr.alignment = WD_ALIGN_PARAGRAPH.CENTER
    base.add_page_number_field(ftr)
    fp_ftr = sec.first_page_footer.paragraphs[0]
    fp_ftr.alignment = WD_ALIGN_PARAGRAPH.CENTER
    base.add_page_number_field(fp_ftr)

    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(10.5)
    normal.font.color.rgb = TEXT_DARK

    i = 0
    n = len(raw_lines)
    eq_counter = 0
    in_refs = False
    in_highlights = False
    in_algo = False
    algo_lines = []

    def flush_algo():
        nonlocal algo_lines, in_algo
        if not algo_lines:
            in_algo = False
            return
        tbl = doc.add_table(rows=1, cols=1)
        tbl.alignment = base.WD_TABLE_ALIGNMENT.CENTER
        tbl._tbl.tblPr.append(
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
        base.prevent_row_split(tbl.rows[0])
        base.set_cell_shading(cell, "F8FAFC")
        base.set_cell_margins(cell, top=80, bottom=80, left=130, right=120)
        for idx, al in enumerate(algo_lines):
            p = cell.paragraphs[0] if idx == 0 else cell.add_paragraph()
            p.paragraph_format.space_before = Pt(1.5 if idx > 0 else 0)
            p.paragraph_format.space_after = Pt(1.5)
            p.paragraph_format.line_spacing = 1.15
            base.append_rich_text(p, al, base_size=9.2)
        sp = doc.add_paragraph()
        sp.paragraph_format.space_after = Pt(6)
        algo_lines = []
        in_algo = False

    while i < n:
        stripped = raw_lines[i].strip()

        if stripped == "---":
            if in_algo:
                flush_algo()
            in_highlights = False
            i += 1
            continue
        if not stripped:
            if in_algo:
                flush_algo()
            i += 1
            continue

        if stripped.startswith("**Algorithm 1:"):
            in_algo = True
            algo_lines.append(stripped)
            i += 1
            continue
        if in_algo:
            algo_lines.append(stripped)
            i += 1
            continue

        # Title
        if stripped.startswith("# "):
            # Subtle journal banner
            pb = doc.add_paragraph()
            pb.alignment = WD_ALIGN_PARAGRAPH.LEFT
            pb.paragraph_format.space_after = Pt(8)
            rb = pb.add_run("MANUSCRIPT SUBMITTED TO INTERNET OF THINGS (ELSEVIER)")
            rb.font.name = "Times New Roman"
            rb.font.size = Pt(8.5)
            rb.font.bold = True
            rb.font.color.rgb = ELSEVIER_ORANGE
            base.add_bottom_border(pb, "D95B16", "10")

            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(10)
            p.paragraph_format.line_spacing = 1.15
            r = p.add_run(stripped[2:].strip())
            r.font.name = "Times New Roman"
            r.font.size = Pt(17.0)
            r.font.bold = True
            r.font.color.rgb = NAVY
            i += 1
            continue

        # Author line
        if stripped.startswith("**Hemant Narottam Chaudhari**"):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_after = Pt(3)
            r = p.add_run("Hemant Narottam Chaudhari")
            r.font.name = "Times New Roman"
            r.font.size = Pt(12.0)
            r.font.bold = True
            r.font.color.rgb = TEXT_DARK
            rs = p.add_run("*")
            rs.font.name = "Times New Roman"
            rs.font.size = Pt(11.0)
            rs.font.superscript = True
            rs.font.color.rgb = ELSEVIER_ORANGE
            i += 1
            continue

        # Affiliation / Email / ORCID lines
        if stripped.startswith("Department of Computer Science") or stripped.startswith(r"\*Corresponding author."):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_after = Pt(3 if "Department" in stripped else 10)
            p.paragraph_format.line_spacing = 1.15
            clean_txt = stripped.replace(r"\*", "*")
            base.append_rich_text(p, clean_txt, base_size=9.5, base_color=SLATE, base_italic=("Department" in stripped))
            i += 1
            continue

        # Section heading
        if stripped.startswith("## "):
            heading_txt = stripped[3:].strip()
            in_refs = heading_txt.lower() == "references"
            in_highlights = heading_txt.lower() == "highlights"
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
                base.add_bottom_border(p, "CBD5E1", "4")
            i += 1
            continue

        # Subsection heading
        if stripped.startswith("### "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(9)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(stripped[4:].strip())
            r.font.name = "Times New Roman"
            r.font.size = Pt(10.8)
            r.font.bold = True
            r.font.italic = True
            r.font.color.rgb = SLATE
            i += 1
            continue

        # Equation
        if stripped.startswith("$$") and stripped.endswith("$$"):
            eq_counter += 1
            base.add_equation(doc, stripped[2:-2].strip(), eq_counter)
            i += 1
            continue

        # Image
        img_m = re.match(r"!\[([^\]]*)\]\(([^)]+)\)", stripped)
        if img_m:
            caption = img_m.group(1).strip()
            rel_path = img_m.group(2).strip()
            abs_img = os.path.normpath(os.path.join(SUB_DIR, rel_path))
            if os.path.exists(abs_img):
                p_img = doc.add_paragraph()
                p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p_img.paragraph_format.space_before = Pt(8)
                p_img.paragraph_format.space_after = Pt(3)
                p_img.paragraph_format.keep_with_next = True
                w_in = 6.40 if ("fig0_" in abs_img or "fig3_" in abs_img) else 5.75
                p_img.add_run().add_picture(abs_img, width=Inches(w_in))

                p_cap = doc.add_paragraph()
                p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p_cap.paragraph_format.space_after = Pt(9)
                r_cap = p_cap.add_run(caption)
                r_cap.font.name = "Times New Roman"
                r_cap.font.size = Pt(9.0)
                r_cap.font.italic = True
                r_cap.font.color.rgb = SLATE
            i += 1
            continue

        # Table caption
        if stripped.startswith("**Table "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(9)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.keep_with_next = True
            base.append_rich_text(p, stripped, base_size=9.5, base_color=NAVY)
            i += 1
            continue

        # Markdown table
        if stripped.startswith("|"):
            t_rows = []
            while i < n and raw_lines[i].strip().startswith("|"):
                rline = raw_lines[i].strip()
                cells = [c.strip() for c in rline.strip("|").split("|")]
                if not all(re.match(r"^:?-+:?$", c.replace(" ", "")) for c in cells):
                    t_rows.append(cells)
                i += 1
            base.add_styled_table(doc, t_rows)
            continue

        # Bullet list (special styling inside Highlights)
        if stripped.startswith("- "):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT if in_highlights else WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Inches(0.28)
            p.paragraph_format.first_line_indent = Inches(-0.14)
            p.paragraph_format.space_after = Pt(3.0)
            p.paragraph_format.line_spacing = 1.25 if in_highlights else 1.35
            rb = p.add_run("•  ")
            rb.font.name = "Times New Roman"
            rb.font.size = Pt(10.0)
            rb.font.bold = True
            rb.font.color.rgb = ELSEVIER_ORANGE if in_highlights else NAVY
            base.append_rich_text(p, stripped[2:].strip(), base_size=10.0)
            i += 1
            continue

        # Numbered list
        nm = re.match(r"^(\d+)\.\s+(.*)$", stripped)
        if nm:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Inches(0.30)
            p.paragraph_format.first_line_indent = Inches(-0.18)
            p.paragraph_format.space_after = Pt(3.5)
            p.paragraph_format.line_spacing = 1.35
            rn = p.add_run(f"{nm.group(1)}. ")
            rn.font.name = "Times New Roman"
            rn.font.size = Pt(10.0)
            rn.font.bold = True
            base.append_rich_text(p, nm.group(2).strip(), base_size=10.0)
            i += 1
            continue

        # Reference entries
        if in_refs and re.match(r"^\[\d+\]\s+", stripped):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Inches(0.32)
            p.paragraph_format.first_line_indent = Inches(-0.32)
            p.paragraph_format.space_after = Pt(3.5)
            p.paragraph_format.line_spacing = 1.15
            base.append_rich_text(p, stripped, base_size=8.9)
            i += 1
            continue

        # Keywords
        if stripped.startswith("**Keywords:**"):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.left_indent = Inches(0.16)
            p.paragraph_format.space_before = Pt(3)
            p.paragraph_format.space_after = Pt(8)
            p.paragraph_format.line_spacing = 1.2
            base.append_rich_text(p, stripped, base_size=9.5, base_color=SLATE)
            i += 1
            continue

        # Footnote
        if stripped.startswith("*\\*"):
            p = doc.add_paragraph()
            p.paragraph_format.space_after = Pt(5)
            base.append_rich_text(p, stripped.replace(r"\*", "*"), base_size=8.6, base_color=SLATE)
            i += 1
            continue

        # Regular paragraph (1.40 line spacing for Elsevier peer review readability)
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.space_after = Pt(6.0)
        if i > 0 and any(raw_lines[k].strip() == "## Abstract" for k in range(max(0, i - 3), i)):
            p.paragraph_format.left_indent = Inches(0.16)
            p.paragraph_format.right_indent = Inches(0.16)
            p.paragraph_format.line_spacing = 1.28
            base.add_box_borders_and_shading(p, fill_hex="F4F6F9", border_hex="D95B16", left_only=True)
            base.append_rich_text(p, stripped, base_size=9.8)
        else:
            p.paragraph_format.line_spacing = 1.40
            base.append_rich_text(p, stripped, base_size=10.3)
        i += 1

    if in_algo:
        flush_algo()

    out = os.path.join(SUB_DIR, filename)
    doc.save(out)
    return out


if __name__ == "__main__":
    p_hl = build_highlights_docx()
    p_cl = build_cover_letter_docx()
    try:
        p_ms = build_elsevier_manuscript_docx()
    except PermissionError:
        p_ms = build_elsevier_manuscript_docx("BQA_IoT_Logistics_Elsevier_IoT_v2.docx")
    for p in (p_ms, p_hl, p_cl):
        print(f"[BUILT] {p} ({os.path.getsize(p):,} bytes)")
