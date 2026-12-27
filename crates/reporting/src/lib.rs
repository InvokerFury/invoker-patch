//! Report rendering. A [`Report`] (title, context lines, summary figures
//! and one table) is rendered either as CSV, with every cell guarded
//! against spreadsheet formula injection, or as a paginated A4 landscape
//! PDF using the standard Helvetica fonts (no font embedding).
//!
//! Report content comes from agents and external feeds, so it is treated
//! as untrusted text: in CSV it can never start a formula, and in PDF it is
//! written as escaped string data only (non-ASCII characters are replaced).

pub mod build;
pub mod logo;
mod pdf;

pub use pdf::to_pdf;

/// The organization's own name and logo in a PDF report.
#[derive(Debug, Clone, Default)]
pub struct Brand {
    pub organization: Option<String>,
    pub logo: Option<logo::Logo>,
}

impl From<invoker_database::repo::branding::Branding> for Brand {
    fn from(b: invoker_database::repo::branding::Branding) -> Self {
        Self {
            organization: b.organization,
            // Written by the server, so it can be read; a report without
            // its logo is better than no report.
            logo: b.logo_png.and_then(|p| logo::Logo::decode(&p).ok()),
        }
    }
}

/// One column of the report table.
#[derive(Debug, Clone)]
pub struct Column {
    pub name: String,
    /// Relative width in the PDF (ignored in CSV).
    pub weight: f32,
}

impl Column {
    pub fn new(name: impl Into<String>, weight: f32) -> Self {
        Self {
            name: name.into(),
            weight,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub title: String,
    /// Shown under the title: generation time, filters, data freshness.
    pub context: Vec<String>,
    /// Headline figures, shown before the table.
    pub summary: Vec<(String, String)>,
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<String>>,
    /// Rows that matched but were left out because of the size limit.
    pub omitted_rows: u64,
}

/// Quote a CSV cell and neutralise spreadsheet formulas (`=`, `+`, `-`,
/// `@`, tab, line end at the start are prefixed with `'`).
pub fn csv_cell(raw: &str) -> String {
    let guarded = if raw.starts_with(['=', '+', '-', '@', '\t', '\r', '\n']) {
        format!("'{raw}")
    } else {
        raw.to_owned()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

/// Append one CSV line (CRLF, as RFC 4180).
pub fn push_csv_row<S: AsRef<str>>(out: &mut String, cells: impl IntoIterator<Item = S>) {
    let line: Vec<String> = cells.into_iter().map(|c| csv_cell(c.as_ref())).collect();
    out.push_str(&line.join(","));
    out.push_str("\r\n");
}

/// The table as CSV with a header row. Context and summary are not
/// included, so the file loads straight into a spreadsheet or script.
pub fn to_csv(report: &Report) -> String {
    let mut out = String::new();
    push_csv_row(&mut out, report.columns.iter().map(|c| c.name.as_str()));
    for row in &report.rows {
        push_csv_row(&mut out, row);
    }
    out
}

/// A file name made of letters, digits, `.`, `-` and `_` only.
pub fn safe_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_cells_are_quoted_and_formula_guarded() {
        assert_eq!(csv_cell("openssl"), "openssl");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("=HYPERLINK(1)"), "'=HYPERLINK(1)");
        assert_eq!(csv_cell("-1+2"), "'-1+2");
        assert_eq!(csv_cell("@x,y"), "\"'@x,y\"");
        assert_eq!(csv_cell("\n=1+2"), "\"'\n=1+2\"");
        assert_eq!(csv_cell("line\nbreak"), "\"line\nbreak\"");
    }

    #[test]
    fn csv_has_header_and_rows() {
        let r = Report {
            columns: vec![Column::new("Host", 1.0), Column::new("CVE", 1.0)],
            rows: vec![vec!["web-01".into(), "CVE-2024-1".into()]],
            ..Report::default()
        };
        assert_eq!(to_csv(&r), "Host,CVE\r\nweb-01,CVE-2024-1\r\n");
    }

    #[test]
    fn filenames_are_safe() {
        assert_eq!(safe_filename("web-01.example/../x"), "web-01.example_.._x");
    }
}
