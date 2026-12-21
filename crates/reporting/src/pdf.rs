//! A4 landscape PDF tables with the standard Helvetica fonts.

use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str, TextStr};

use crate::Report;

const PAGE_W: f32 = 842.0;
const PAGE_H: f32 = 595.0;
const MARGIN: f32 = 32.0;
const TABLE_FONT: f32 = 7.5;
const ROW_H: f32 = 11.5;
const CELL_PAD: f32 = 3.0;

const REGULAR: Name<'static> = Name(b"F1");
const BOLD: Name<'static> = Name(b"F2");

/// Helvetica advance widths (1/1000 em) for ASCII 32..=126.
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278,
    278, // ' '..'/'
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, // 0-9
    278, 278, 584, 584, 584, 556, 1015, // ':'..'@'
    667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667,
    611, 722, 667, 944, 667, 667, 611, // A-Z
    278, 278, 278, 469, 556, 333, // '['..'`'
    556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
    278, 556, 500, 722, 500, 500, 500, // a-z
    334, 260, 334, 584, // '{'..'~'
];

/// Printable ASCII only: common typographic characters are mapped, others
/// become `?`. Control characters become spaces.
fn ascii(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            ' '..='~' => c,
            '\u{2013}' | '\u{2014}' | '\u{2212}' => '-',
            '\u{2018}' | '\u{2019}' => '\'',
            '\u{201c}' | '\u{201d}' => '"',
            '\u{2026}' => '.',
            '\u{a0}' | '\t' | '\n' | '\r' => ' ',
            c if c.is_control() => ' ',
            _ => '?',
        })
        .collect()
}

fn width(s: &str, size: f32, bold: bool) -> f32 {
    let units: u32 = s
        .bytes()
        .map(|b| {
            HELVETICA
                .get(usize::from(b.wrapping_sub(32)))
                .copied()
                .unwrap_or(556) as u32
        })
        .sum();
    // Bold glyphs are up to ~8% wider; measure conservatively.
    let factor = if bold { 1.08 } else { 1.0 };
    units as f32 * size / 1000.0 * factor
}

/// Cut `s` to fit `max` points, ending with "..." when shortened.
fn fit(s: &str, max: f32, size: f32, bold: bool) -> (String, bool) {
    let s = ascii(s);
    if width(&s, size, bold) <= max {
        return (s, false);
    }
    let ell = width("...", size, bold);
    let mut out = String::new();
    for c in s.chars() {
        let mut next = out.clone();
        next.push(c);
        if width(&next, size, bold) + ell > max {
            break;
        }
        out = next;
    }
    out.push_str("...");
    (out, true)
}

struct PageText {
    content: Content,
}

impl PageText {
    fn new() -> Self {
        Self {
            content: Content::new(),
        }
    }

    fn text(&mut self, x: f32, y: f32, s: &str, size: f32, bold: bool, grey: f32) {
        let c = &mut self.content;
        c.set_fill_rgb(grey, grey, grey);
        c.begin_text();
        c.set_font(if bold { BOLD } else { REGULAR }, size);
        c.next_line(x, y);
        c.show(Str(ascii(s).as_bytes()));
        c.end_text();
    }

    fn fill(&mut self, x: f32, y: f32, w: f32, h: f32, grey: f32) {
        let c = &mut self.content;
        c.set_fill_rgb(grey, grey, grey);
        c.rect(x, y, w, h);
        c.fill_nonzero();
    }

    fn line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, grey: f32) {
        let c = &mut self.content;
        c.set_stroke_rgb(grey, grey, grey);
        c.set_line_width(0.5);
        c.move_to(x1, y1);
        c.line_to(x2, y2);
        c.stroke();
    }
}

/// Render the report. `generated` is shown in the footer of every page.
pub fn to_pdf(report: &Report, generated: &str) -> Vec<u8> {
    let usable = PAGE_W - 2.0 * MARGIN;
    let total_weight: f32 = report.columns.iter().map(|c| c.weight.max(0.1)).sum();
    let widths: Vec<f32> = report
        .columns
        .iter()
        .map(|c| usable * c.weight.max(0.1) / total_weight.max(0.1))
        .collect();
    let mut truncated = false;
    let mut pages: Vec<PageText> = vec![];

    let header_row = |p: &mut PageText, y: f32| {
        p.fill(MARGIN, y - 3.5, usable, ROW_H, 0.86);
        let mut x = MARGIN;
        for (col, w) in report.columns.iter().zip(&widths) {
            let (t, _) = fit(&col.name, w - 2.0 * CELL_PAD, TABLE_FONT, true);
            p.text(x + CELL_PAD, y, &t, TABLE_FONT, true, 0.1);
            x += w;
        }
    };

    // First page: title, context and summary.
    let mut page = PageText::new();
    let mut y = PAGE_H - MARGIN - 12.0;
    page.text(MARGIN, y, &report.title, 16.0, true, 0.05);
    y -= 16.0;
    for line in &report.context {
        let (t, _) = fit(line, usable, 8.5, false);
        page.text(MARGIN, y, &t, 8.5, false, 0.35);
        y -= 11.0;
    }
    if !report.summary.is_empty() {
        y -= 6.0;
        let per_row = 4;
        let cell_w = usable / per_row as f32;
        for chunk in report.summary.chunks(per_row) {
            for (i, (label, value)) in chunk.iter().enumerate() {
                let x = MARGIN + i as f32 * cell_w;
                let (v, _) = fit(value, cell_w - 8.0, 13.0, true);
                page.text(x, y, &v, 13.0, true, 0.05);
                let (l, _) = fit(label, cell_w - 8.0, 7.5, false);
                page.text(x, y - 10.0, &l, 7.5, false, 0.4);
            }
            y -= 30.0;
        }
    }
    y -= 8.0;

    let bottom = MARGIN + 18.0;
    if report.columns.is_empty() {
        pages.push(page);
    } else {
        header_row(&mut page, y);
        y -= ROW_H;
        if report.rows.is_empty() {
            page.text(
                MARGIN + CELL_PAD,
                y,
                "No rows match the filters.",
                TABLE_FONT,
                false,
                0.4,
            );
        }
        for (i, row) in report.rows.iter().enumerate() {
            if y < bottom {
                pages.push(std::mem::replace(&mut page, PageText::new()));
                y = PAGE_H - MARGIN - 8.0;
                header_row(&mut page, y);
                y -= ROW_H;
            }
            if i % 2 == 1 {
                page.fill(MARGIN, y - 3.5, usable, ROW_H, 0.96);
            }
            let mut x = MARGIN;
            for (cell, w) in row.iter().zip(&widths) {
                let (t, cut) = fit(cell, w - 2.0 * CELL_PAD, TABLE_FONT, false);
                truncated |= cut;
                page.text(x + CELL_PAD, y, &t, TABLE_FONT, false, 0.1);
                x += w;
            }
            y -= ROW_H;
        }
        if report.omitted_rows > 0 {
            if y < bottom {
                pages.push(std::mem::replace(&mut page, PageText::new()));
                y = PAGE_H - MARGIN - 8.0;
            }
            page.text(
                MARGIN,
                y - 4.0,
                &format!(
                    "{} more rows matched but are not shown. Narrow the filters or export CSV.",
                    report.omitted_rows
                ),
                8.0,
                true,
                0.5,
            );
        }
        pages.push(page);
    }

    // Footer with page numbers on every page.
    let count = pages.len();
    for (i, p) in pages.iter_mut().enumerate() {
        p.line(MARGIN, MARGIN + 10.0, PAGE_W - MARGIN, MARGIN + 10.0, 0.75);
        let mut left = format!("Invoker Patch - generated {generated}");
        if truncated {
            left.push_str(" - long values are shortened; the CSV export has them in full");
        }
        let (l, _) = fit(&left, usable - 80.0, 7.0, false);
        p.text(MARGIN, MARGIN, &l, 7.0, false, 0.45);
        let right = format!("Page {} of {count}", i + 1);
        p.text(
            PAGE_W - MARGIN - width(&right, 7.0, false),
            MARGIN,
            &right,
            7.0,
            false,
            0.45,
        );
    }

    // Object ids: 1 catalog, 2 page tree, 3/4 fonts, 5 info, then two per
    // page (page, content).
    let catalog = Ref::new(1);
    let tree = Ref::new(2);
    let font_regular = Ref::new(3);
    let font_bold = Ref::new(4);
    let info = Ref::new(5);
    let page_ref = |i: usize| Ref::new(6 + 2 * i as i32);
    let content_ref = |i: usize| Ref::new(7 + 2 * i as i32);

    let mut pdf = Pdf::new();
    pdf.catalog(catalog).pages(tree);
    pdf.pages(tree)
        .kids((0..count).map(page_ref))
        .count(count as i32);
    for (i, p) in pages.into_iter().enumerate() {
        let mut page = pdf.page(page_ref(i));
        page.media_box(Rect::new(0.0, 0.0, PAGE_W, PAGE_H));
        page.parent(tree);
        page.contents(content_ref(i));
        let mut res = page.resources();
        res.fonts()
            .pair(REGULAR, font_regular)
            .pair(BOLD, font_bold);
        res.finish();
        page.finish();
        pdf.stream(content_ref(i), &p.content.finish());
    }
    for (id, name) in [
        (font_regular, &b"Helvetica"[..]),
        (font_bold, &b"Helvetica-Bold"[..]),
    ] {
        pdf.type1_font(id)
            .base_font(Name(name))
            .encoding_predefined(Name(b"WinAnsiEncoding"));
    }
    pdf.document_info(info)
        .title(TextStr(&ascii(&report.title)))
        .producer(TextStr("Invoker Patch"));
    pdf.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Column, Report};

    fn report(rows: usize) -> Report {
        Report {
            title: "Vulnerability report".into(),
            context: vec![
                "Generated 2026-12-21 12:00 UTC".into(),
                "Filters: none".into(),
            ],
            summary: vec![("Open findings".into(), "42".into())],
            columns: vec![
                Column::new("Host", 2.0),
                Column::new("CVE", 1.5),
                Column::new("Package", 2.0),
            ],
            rows: (0..rows)
                .map(|i| {
                    vec![
                        format!("web-{i:03}"),
                        "CVE-2024-3094".into(),
                        "a-very-long-package-name-that-will-not-fit-in-its-column-at-all".repeat(3),
                    ]
                })
                .collect(),
            omitted_rows: 0,
        }
    }

    #[test]
    fn renders_a_valid_multi_page_pdf() {
        let bytes = to_pdf(&report(120), "2026-12-21 12:00 UTC");
        assert!(bytes.starts_with(b"%PDF-"));
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("/Count 3"), "expected 3 pages");
        assert!(text.contains("Page 3 of 3"));
        assert!(text.contains("shortened"));
        assert!(text.trim_end().ends_with("%%EOF"));
    }

    #[test]
    fn empty_report_still_renders() {
        let bytes = to_pdf(&report(0), "now");
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("No rows match"));
        assert!(text.contains("/Count 1"));
    }

    #[test]
    fn untrusted_text_is_plain_ascii() {
        assert_eq!(ascii("caf\u{e9} \u{2014} x\n(y)"), "caf? - x (y)");
        // Parentheses and backslashes are escaped by the string writer.
        let mut r = report(1);
        r.rows[0][0] = ") Tj /F1 99 Tf (\\".into();
        let bytes = to_pdf(&r, "now");
        assert!(bytes.starts_with(b"%PDF-"));
    }

    #[test]
    fn fitting_shortens_with_ellipsis() {
        let (t, cut) = fit("abcdefghijklmnopqrstuvwxyz", 30.0, 7.5, false);
        assert!(cut);
        assert!(t.ends_with("..."));
        assert!(width(&t, 7.5, false) <= 30.0);
        assert_eq!(fit("ok", 30.0, 7.5, false), ("ok".into(), false));
    }
}
