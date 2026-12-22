//! Clickjacking HTML PoC generator (from `clickjack.ClickjackPoc`).

/// Configuration options for generating a clickjacking frame test page.
#[derive(Debug, Clone, PartialEq)]
pub struct ClickjackOptions {
    pub target_url: String,
    pub opacity: f64,
    pub width_px: u32,
    pub height_px: u32,
    pub offset_x_px: i32,
    pub offset_y_px: i32,
    pub decoy_label: String,
    pub sandbox_top_nav: bool,
}

impl Default for ClickjackOptions {
    fn default() -> Self {
        Self {
            target_url: String::new(),
            opacity: 0.5,
            width_px: 800,
            height_px: 600,
            offset_x_px: 0,
            offset_y_px: 0,
            decoy_label: "Click here".to_string(),
            sandbox_top_nav: false,
        }
    }
}

/// Builds a standalone HTML document framing `target_url` under an interactive decoy button.
pub fn generate(options: &ClickjackOptions) -> String {
    let url = escape_attr(&options.target_url);
    let label = escape_html(&options.decoy_label);
    let opacity = options.opacity.clamp(0.0, 1.0);
    let sandbox = if options.sandbox_top_nav {
        " sandbox=\"allow-forms allow-scripts\""
    } else {
        ""
    };

    format!(
        "<!doctype html>\n\
         <html>\n\
         <head>\n\
         <meta charset=\"utf-8\">\n\
         <title>Clickjacking PoC</title>\n\
         <style>\n\
         body {{ font-family: sans-serif; margin: 24px; }}\n\
         .stage {{ position: relative; width: {w}px; height: {h}px; overflow: hidden; border: 1px solid #ccc; }}\n\
         .decoy {{ position: absolute; left: {x}px; top: {y}px; z-index: 1; padding: 10px 18px; }}\n\
         iframe {{ position: absolute; left: 0; top: 0; width: {w}px; height: {h}px; opacity: {op:.2}; z-index: 2; border: 0; }}\n\
         </style>\n\
         </head>\n\
         <body>\n\
         <div class=\"stage\">\n\
           <button class=\"decoy\" type=\"button\">{label}</button>\n\
           <iframe src=\"{url}\"{sandbox}></iframe>\n\
         </div>\n\
         </body>\n\
         </html>\n",
        w = options.width_px,
        h = options.height_px,
        x = options.offset_x_px,
        y = options.offset_y_px,
        op = opacity,
        label = label,
        url = url,
        sandbox = sandbox,
    )
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_attr(input: &str) -> String {
    escape_html(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clickjack_escapes_html_and_attributes() {
        let html = generate(&ClickjackOptions {
            target_url: "https://example.com/?a=1&b=\"2\"".into(),
            decoy_label: "<Click>".into(),
            ..Default::default()
        });
        assert!(html.contains("&amp;b=&quot;2&quot;"));
        assert!(html.contains("&lt;Click&gt;"));
    }
}
