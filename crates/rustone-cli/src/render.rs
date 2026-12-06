use serde_json::Value;

/// A command's result: the same facts as text and as JSON.
#[derive(Debug)]
pub struct Out {
    pub text: String,
    pub json: Value,
    /// Process exit status (0 = success; 2 = a verification failed).
    pub status: u8,
}

impl Out {
    pub fn new(text: String, json: Value) -> Self {
        Out {
            text,
            json,
            status: 0,
        }
    }
    pub fn with_status(mut self, s: u8) -> Self {
        self.status = s;
        self
    }
}

pub fn hex(a: u64) -> String {
    format!("{a:#x}")
}

/// Fixed-width text table. Columns are as wide as their widest cell.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut w: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let line = |cells: &[String]| {
        cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<width$}", width = w[i]))
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    let mut s = line(&headers.iter().map(|h| (*h).to_string()).collect::<Vec<_>>());
    s.push('\n');
    s.push_str(
        &w.iter()
            .map(|n| "-".repeat(*n))
            .collect::<Vec<_>>()
            .join("  "),
    );
    for r in rows {
        s.push('\n');
        s.push_str(&line(r));
    }
    s
}

/// `shown of total` footer when a listing was cut.
pub fn truncated(shown: usize, total: usize) -> String {
    if shown < total {
        format!("\n… {shown} of {total} shown (use --limit 0 for all)")
    } else {
        String::new()
    }
}

pub fn limit_slice<T>(v: &[T], limit: usize) -> &[T] {
    if limit == 0 || v.len() <= limit {
        v
    } else {
        &v[..limit]
    }
}

pub fn human_bytes(n: u64) -> String {
    const U: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}
