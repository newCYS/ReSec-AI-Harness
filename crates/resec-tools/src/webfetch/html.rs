//! Streaming HTML tokenization, entity decoding, plain-text extraction, and
//! HTML-to-Markdown conversion for [`super::WebFetchTool`].

use std::collections::HashMap;

/// Maximum byte length of converted Markdown output (`5 MiB`).
pub const MAX_MARKDOWN_BYTES: usize = 5 * 1024 * 1024;
/// Soft content budget leaving room for closing delimiters and truncation notice.
pub const CONTENT_BYTES: usize = MAX_MARKDOWN_BYTES - 64 * 1024;
/// Maximum HTML element nesting depth before deep descendants stop pushing frames.
pub const MAX_DOM_DEPTH: usize = 10_000;

const OMITTED_TAGS: &[&str] = &[
    "script", "style", "noscript", "iframe", "object", "embed", "meta", "link", "template", "head",
];
const TEXT_STRIP_TAGS: &[&str] = &["script", "style", "noscript", "iframe", "object", "embed"];
const VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];
const RAWTEXT_TAGS: &[&str] = &["script", "style", "textarea", "title"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token<'a> {
    StartTag {
        name: String,
        attrs: HashMap<String, String>,
        self_closing: bool,
    },
    EndTag {
        name: String,
    },
    Text(&'a str),
}

struct Tokenizer<'a> {
    src: &'a str,
    pos: usize,
    raw_end_tag: Option<String>,
}

impl<'a> Tokenizer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            raw_end_tag: None,
        }
    }

    fn set_rawtext(&mut self, tag: &str) {
        self.raw_end_tag = Some(tag.to_ascii_lowercase());
    }

    fn next_token(&mut self) -> Option<Token<'a>> {
        if self.pos >= self.src.len() {
            return None;
        }

        if let Some(raw_tag) = self.raw_end_tag.clone() {
            return Some(self.read_rawtext(&raw_tag));
        }

        let rest = &self.src[self.pos..];
        if !rest.starts_with('<') {
            if let Some(lt) = rest.find('<') {
                let text = &rest[..lt];
                self.pos += lt;
                return Some(Token::Text(text));
            }
            self.pos = self.src.len();
            return Some(Token::Text(rest));
        }

        if let Some(after) = rest.strip_prefix("<!--") {
            if let Some(end) = after.find("-->") {
                self.pos += 4 + end + 3;
            } else {
                self.pos = self.src.len();
            }
            return self.next_token();
        }

        if rest.starts_with("<!") || rest.starts_with("<?") {
            if let Some(gt) = rest.find('>') {
                self.pos += gt + 1;
            } else {
                self.pos = self.src.len();
            }
            return self.next_token();
        }

        if rest.starts_with("</") {
            return self.read_end_tag();
        }

        Some(self.read_start_tag())
    }

    fn read_rawtext(&mut self, raw_tag: &str) -> Token<'a> {
        let rest = &self.src[self.pos..];
        let lower = rest.to_ascii_lowercase();
        let needle = format!("</{raw_tag}");
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(&needle) {
            let candidate = search_from + rel;
            let after_idx = candidate + needle.len();
            let after = rest.as_bytes().get(after_idx).copied();
            if matches!(
                after,
                Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n') | None
            ) {
                let text = &rest[..candidate];
                self.pos += candidate;
                self.raw_end_tag = None;
                return Token::Text(text);
            }
            search_from = candidate + 2;
        }
        self.pos = self.src.len();
        self.raw_end_tag = None;
        Token::Text(rest)
    }

    fn read_end_tag(&mut self) -> Option<Token<'a>> {
        let start = self.pos;
        let rest = &self.src[start + 2..];
        if let Some(gt) = rest.find('>') {
            let name = rest[..gt]
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            self.pos = start + 2 + gt + 1;
            if name.is_empty() {
                return self.next_token();
            }
            Some(Token::EndTag { name })
        } else {
            self.pos = self.src.len();
            Some(Token::Text(&self.src[start..]))
        }
    }

    fn read_start_tag(&mut self) -> Token<'a> {
        let start = self.pos;
        let bytes = self.src.as_bytes();
        let mut i = start + 1;

        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b'>' | b'/')
        {
            i += 1;
        }
        let name = self.src[start + 1..i].to_ascii_lowercase();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b':')
        {
            self.pos = start + 1;
            return Token::Text("<");
        }

        let (gt_pos, slash_before_gt) = scan_start_tag_end(bytes, i);
        let Some(gt) = gt_pos else {
            self.pos = self.src.len();
            return Token::Text(&self.src[start..]);
        };

        let self_closing = slash_before_gt || VOID_TAGS.contains(&name.as_str());
        let attr_end = if slash_before_gt { gt - 1 } else { gt };
        let attrs = parse_attributes(self.src[i..attr_end].trim());
        self.pos = gt + 1;

        Token::StartTag {
            name,
            attrs,
            self_closing,
        }
    }
}

fn scan_start_tag_end(bytes: &[u8], mut scan: usize) -> (Option<usize>, bool) {
    let start = scan;
    let mut quote: Option<u8> = None;
    let mut expecting_val = false;
    let mut in_unquoted = false;

    while scan < bytes.len() {
        let b = bytes[scan];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if expecting_val {
            if b == b'"' || b == b'\'' {
                quote = Some(b);
                expecting_val = false;
            } else if b == b'>' {
                return (Some(scan), false);
            } else if !b.is_ascii_whitespace() {
                in_unquoted = true;
                expecting_val = false;
            }
        } else if in_unquoted {
            if b == b'>' {
                return (Some(scan), false);
            }
            if b.is_ascii_whitespace() {
                in_unquoted = false;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'=' => expecting_val = true,
                b'>' => {
                    let slash = scan > start && bytes[scan - 1] == b'/';
                    return (Some(scan), slash);
                }
                _ => {}
            }
        }
        scan += 1;
    }

    (None, false)
}

fn parse_attributes(input: &str) -> HashMap<String, String> {
    let mut attrs = HashMap::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let key = input[key_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let raw = &input[v_start..i];
                if i < bytes.len() {
                    i += 1;
                }
                decode_entities(raw)
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                decode_entities(&input[v_start..i])
            }
        } else {
            String::new()
        };
        if !key.is_empty() {
            attrs.insert(key, val);
        }
    }

    attrs
}

/// Decode standard named and numeric (`&#...;`, `&#x...;`) HTML entities.
#[must_use]
pub fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let search_limit = floor_char_boundary(after, 12);
        if let Some(semi) = after[..search_limit].find(';') {
            let entity = &after[..semi];
            if let Some(ch) = resolve_entity(entity) {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn resolve_entity(entity: &str) -> Option<char> {
    if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        let code = u32::from_str_radix(hex, 16).ok()?;
        return char::from_u32(code).filter(|&c| c != '\0');
    }
    if let Some(dec) = entity.strip_prefix('#') {
        let code = dec.parse::<u32>().ok()?;
        return char::from_u32(code).filter(|&c| c != '\0');
    }
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        "ndash" => Some('\u{2013}'),
        "mdash" => Some('\u{2014}'),
        "hellip" => Some('\u{2026}'),
        "lsquo" => Some('\u{2018}'),
        "rsquo" => Some('\u{2019}'),
        "ldquo" => Some('\u{201C}'),
        "rdquo" => Some('\u{201D}'),
        "bull" => Some('\u{2022}'),
        "copy" => Some('\u{00A9}'),
        "reg" => Some('\u{00AE}'),
        "trade" => Some('\u{2122}'),
        "laquo" => Some('\u{00AB}'),
        "raquo" => Some('\u{00BB}'),
        _ => None,
    }
}

/// Extract visible text from an HTML fragment, omitting `script`, `style`,
/// `noscript`, `iframe`, `object`, and `embed` element contents.
#[must_use]
pub fn extract_text_from_html(html: &str) -> String {
    let mut tokenizer = Tokenizer::new(html);
    let mut skip_stack: Vec<String> = Vec::new();
    let mut out = String::new();

    while let Some(token) = tokenizer.next_token() {
        match token {
            Token::StartTag {
                name, self_closing, ..
            } => {
                if TEXT_STRIP_TAGS.contains(&name.as_str()) && !self_closing {
                    if matches!(name.as_str(), "script" | "style") {
                        tokenizer.set_rawtext(&name);
                    }
                    skip_stack.push(name);
                }
            }
            Token::EndTag { name } => {
                if let Some(pos) = skip_stack.iter().rposition(|t| t == &name) {
                    skip_stack.truncate(pos);
                }
            }
            Token::Text(text) => {
                if skip_stack.is_empty() {
                    out.push_str(&decode_entities(text));
                }
            }
        }
    }

    out.trim().to_string()
}

/// Convert an HTML document or fragment into normalized, size-bounded Markdown.
#[must_use]
pub fn convert_html_to_markdown(html: &str) -> String {
    let mut conv = MarkdownConverter::new();
    conv.process(html);
    conv.finish()
}

#[derive(Debug, Clone)]
struct SpanFrame {
    tag: String,
    kind: SpanKind,
    buf: String,
    container_mark: usize,
}

#[derive(Debug, Clone)]
struct ContainerFrame {
    tag: String,
    kind: ContainerKind,
    span_mark: usize,
}

#[derive(Debug, Clone)]
enum SpanKind {
    Passthrough,
    Heading(u8),
    Paragraph,
    Strong,
    Emphasis,
    Strike,
    InlineCode,
    Pre {
        lang: Option<String>,
    },
    Link {
        href: Option<String>,
        title: Option<String>,
    },
    ListItem {
        marker: String,
        base_indent: usize,
    },
    Term,
    Definition,
    Summary,
    TableCell,
}

#[derive(Debug, Clone)]
enum ContainerKind {
    Blockquote,
    List { ordered: bool, next_index: usize },
    Details { open: bool },
}

#[derive(Debug, Clone)]
struct TableState {
    caption: Option<String>,
    rows: Vec<TableRow>,
}

#[derive(Debug, Clone)]
struct TableRow {
    is_header: bool,
    cells: Vec<String>,
}

struct MarkdownConverter {
    blocks: Vec<String>,
    approx_bytes: usize,
    truncated: bool,
    skip_stack: Vec<String>,
    containers: Vec<ContainerFrame>,
    spans: Vec<SpanFrame>,
    table: Option<TableState>,
    in_pre_depth: usize,
}

impl MarkdownConverter {
    fn new() -> Self {
        Self {
            blocks: Vec::new(),
            approx_bytes: 0,
            truncated: false,
            skip_stack: Vec::new(),
            containers: Vec::new(),
            spans: vec![SpanFrame {
                tag: String::from("_root"),
                kind: SpanKind::Passthrough,
                buf: String::new(),
                container_mark: 0,
            }],
            table: None,
            in_pre_depth: 0,
        }
    }

    fn current_depth(&self) -> usize {
        self.spans.len().saturating_sub(1) + self.containers.len()
    }

    fn process(&mut self, html: &str) {
        let mut tokenizer = Tokenizer::new(html);
        while let Some(token) = tokenizer.next_token() {
            if self.approx_bytes >= CONTENT_BYTES {
                self.truncated = true;
                break;
            }
            match token {
                Token::StartTag {
                    name,
                    attrs,
                    self_closing,
                } => {
                    if !self_closing && RAWTEXT_TAGS.contains(&name.as_str()) {
                        tokenizer.set_rawtext(&name);
                    }
                    self.handle_start_tag(&name, &attrs, self_closing);
                }
                Token::EndTag { name } => self.handle_end_tag(&name),
                Token::Text(raw) => self.handle_text(raw),
            }
        }
    }

    fn is_skipping(&self) -> bool {
        if !self.skip_stack.is_empty() {
            return true;
        }
        // Closed <details> hides children except when inside its <summary>.
        let in_closed_details = self
            .containers
            .iter()
            .any(|c| matches!(c.kind, ContainerKind::Details { open: false }));
        if in_closed_details {
            let in_summary = self
                .spans
                .iter()
                .any(|s| matches!(s.kind, SpanKind::Summary));
            return !in_summary;
        }
        false
    }

    fn handle_start_tag(
        &mut self,
        name: &str,
        attrs: &HashMap<String, String>,
        self_closing: bool,
    ) {
        if self.current_depth() >= MAX_DOM_DEPTH {
            if !self_closing {
                self.skip_stack.push(name.to_string());
            }
            return;
        }

        let is_hidden = attrs.contains_key("hidden")
            || attrs
                .get("aria-hidden")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));

        if !self.skip_stack.is_empty() {
            if !self_closing {
                self.skip_stack.push(name.to_string());
            }
            return;
        }

        if OMITTED_TAGS.contains(&name) || is_hidden {
            if !self_closing {
                self.skip_stack.push(name.to_string());
            }
            return;
        }

        if !self.dispatch_inline_or_void_start(name, attrs) {
            self.dispatch_block_or_container_start(name, attrs, self_closing);
        }

        if self_closing
            && !VOID_TAGS.contains(&name)
            && self.spans.last().is_some_and(|s| s.tag == name)
        {
            self.handle_end_tag(name);
        }
    }

    fn dispatch_inline_or_void_start(
        &mut self,
        name: &str,
        attrs: &HashMap<String, String>,
    ) -> bool {
        match name {
            "br" => self.push_br(),
            "hr" => self.emit_block("---"),
            "img" => self.push_image(attrs),
            "strong" | "b" => self.push_span(name, SpanKind::Strong),
            "em" | "i" => self.push_span(name, SpanKind::Emphasis),
            "s" | "strike" | "del" => self.push_span(name, SpanKind::Strike),
            "code" if self.in_pre_depth > 0 => {
                if let Some(pre) = self
                    .spans
                    .iter_mut()
                    .rev()
                    .find(|s| matches!(s.kind, SpanKind::Pre { .. }))
                {
                    if let SpanKind::Pre { lang } = &mut pre.kind {
                        if lang.is_none() {
                            *lang = extract_code_lang(attrs);
                        }
                    }
                }
                self.push_span(name, SpanKind::Passthrough);
            }
            "code" => self.push_span(name, SpanKind::InlineCode),
            "a" => self.handle_link_start(name, attrs),
            "summary" => self.push_span(name, SpanKind::Summary),
            "th" | "td" => {
                if name == "th" {
                    if let Some(table) = &mut self.table {
                        if let Some(row) = table.rows.last_mut() {
                            row.is_header = true;
                        }
                    }
                }
                self.push_span(name, SpanKind::TableCell);
            }
            "caption" if self.table.is_some() => self.push_span(name, SpanKind::Summary),
            _ => return false,
        }
        true
    }

    fn push_container(&mut self, name: &str, kind: ContainerKind, self_closing: bool) {
        self.on_block_enter();
        if !self_closing {
            self.containers.push(ContainerFrame {
                tag: name.to_string(),
                kind,
                span_mark: self.spans.len(),
            });
        }
    }

    fn dispatch_block_or_container_start(
        &mut self,
        name: &str,
        attrs: &HashMap<String, String>,
        self_closing: bool,
    ) {
        match name {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.on_block_enter();
                let level = name.as_bytes()[1] - b'0';
                self.push_span(name, SpanKind::Heading(level));
            }
            "p" | "div" | "section" | "article" | "header" | "footer" | "main" | "nav"
            | "aside" | "figure" | "figcaption" => {
                self.on_block_enter();
                if matches!(name, "p" | "figcaption") || self.table.is_none() {
                    self.push_span(name, SpanKind::Paragraph);
                } else {
                    self.push_span(name, SpanKind::Passthrough);
                }
            }
            "pre" => {
                self.on_block_enter();
                self.in_pre_depth += 1;
                self.push_span(
                    name,
                    SpanKind::Pre {
                        lang: extract_code_lang(attrs),
                    },
                );
            }
            "blockquote" => self.push_container(name, ContainerKind::Blockquote, self_closing),
            "ul" => self.push_container(
                name,
                ContainerKind::List {
                    ordered: false,
                    next_index: 1,
                },
                self_closing,
            ),
            "ol" => {
                let start = attrs
                    .get("start")
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .filter(|&n| n >= 1)
                    .unwrap_or(1);
                self.push_container(
                    name,
                    ContainerKind::List {
                        ordered: true,
                        next_index: start,
                    },
                    self_closing,
                );
            }
            "li" => self.handle_li_start(name, attrs),
            "details" => self.push_container(
                name,
                ContainerKind::Details {
                    open: attrs.contains_key("open"),
                },
                self_closing,
            ),
            "dt" => {
                self.on_block_enter();
                self.push_span(name, SpanKind::Term);
            }
            "dd" => {
                self.on_block_enter();
                self.push_span(name, SpanKind::Definition);
            }
            "table" => {
                self.on_block_enter();
                if self.table.is_none() {
                    self.table = Some(TableState {
                        caption: None,
                        rows: Vec::new(),
                    });
                }
            }
            "tr" => {
                if let Some(table) = &mut self.table {
                    table.rows.push(TableRow {
                        is_header: false,
                        cells: Vec::new(),
                    });
                }
            }
            _ => {
                if !self_closing {
                    self.push_span(name, SpanKind::Passthrough);
                }
            }
        }
    }

    fn handle_link_start(&mut self, name: &str, attrs: &HashMap<String, String>) {
        // Avoid nested <a> tags inside an already-open <a>.
        let already_in_link = self
            .spans
            .iter()
            .any(|s| matches!(s.kind, SpanKind::Link { .. }));
        if already_in_link {
            self.push_span(name, SpanKind::Passthrough);
            return;
        }
        let href = attrs
            .get("href")
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty() && !is_dangerous_scheme(h));
        let title = attrs
            .get("title")
            .map(|t| collapse_whitespace(t).trim().to_string())
            .filter(|t| !t.is_empty());
        self.push_span(name, SpanKind::Link { href, title });
    }

    fn handle_li_start(&mut self, name: &str, attrs: &HashMap<String, String>) {
        self.flush_root_inline_if_needed();
        let list_depth = self
            .containers
            .iter()
            .filter(|c| matches!(c.kind, ContainerKind::List { .. }))
            .count();
        let indent = list_depth.saturating_sub(1).saturating_mul(2).min(24);
        let override_val = attrs
            .get("value")
            .and_then(|v| v.trim().parse::<usize>().ok());

        let marker = if let Some(ContainerFrame {
            kind:
                ContainerKind::List {
                    ordered,
                    next_index,
                },
            ..
        }) = self
            .containers
            .iter_mut()
            .rev()
            .find(|c| matches!(c.kind, ContainerKind::List { .. }))
        {
            if *ordered {
                let idx = override_val.unwrap_or(*next_index);
                *next_index = idx.saturating_add(1);
                format!("{idx}. ")
            } else {
                String::from("- ")
            }
        } else {
            String::from("- ")
        };

        self.push_span(
            name,
            SpanKind::ListItem {
                marker,
                base_indent: indent,
            },
        );
    }

    fn handle_end_tag(&mut self, name: &str) {
        if let Some(pos) = self.skip_stack.iter().rposition(|t| t == name) {
            self.skip_stack.truncate(pos);
            return;
        }

        if let Some(pos) = self
            .spans
            .iter()
            .rposition(|s| s.tag == name && s.tag != "_root")
        {
            while self.spans.len() > pos {
                if let Some(frame) = self.spans.pop() {
                    let target_containers = frame.container_mark;
                    self.close_span(frame);
                    while self.containers.len() > target_containers {
                        self.containers.pop();
                    }
                }
            }
            return;
        }

        if let Some(pos) = self.containers.iter().rposition(|c| c.tag == name) {
            let span_mark = self.containers[pos].span_mark;
            while self.spans.len() > span_mark {
                if let Some(frame) = self.spans.pop() {
                    self.close_span(frame);
                }
            }
            self.flush_root_inline_if_needed();
            self.containers.truncate(pos);
            return;
        }

        if name == "table" {
            self.flush_table();
        }
    }

    fn handle_text(&mut self, raw: &str) {
        if self.is_skipping() || self.truncated {
            return;
        }
        let decoded = decode_entities(raw);
        let text = if self.in_pre_depth > 0 {
            decoded
        } else {
            collapse_whitespace(&decoded)
        };
        if text.is_empty() {
            return;
        }
        if let Some(top) = self.spans.last_mut() {
            let remaining = MAX_MARKDOWN_BYTES.saturating_sub(self.approx_bytes);
            if remaining == 0 {
                self.truncated = true;
                return;
            }
            if text.len() > remaining {
                let cut = floor_char_boundary(&text, remaining);
                top.buf.push_str(&text[..cut]);
                self.approx_bytes += cut;
                self.truncated = true;
            } else {
                self.approx_bytes += text.len();
                top.buf.push_str(&text);
            }
        }
    }

    fn push_span(&mut self, tag: &str, kind: SpanKind) {
        self.spans.push(SpanFrame {
            tag: tag.to_string(),
            kind,
            buf: String::new(),
            container_mark: self.containers.len(),
        });
    }

    fn push_br(&mut self) {
        if self.is_skipping() {
            return;
        }
        if let Some(top) = self.spans.last_mut() {
            if self.in_pre_depth > 0 {
                top.buf.push('\n');
            } else {
                top.buf.push_str("  \n");
            }
        }
    }

    fn push_image(&mut self, attrs: &HashMap<String, String>) {
        if self.is_skipping() {
            return;
        }
        let Some(src) = attrs.get("src").map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            return;
        };
        if is_dangerous_scheme(src) {
            return;
        }
        let alt = attrs
            .get("alt")
            .map(|a| collapse_whitespace(a).trim().replace(['[', ']'], ""))
            .unwrap_or_default();
        let dest = escape_link_destination(src);
        let title_part = attrs
            .get("title")
            .map(|t| collapse_whitespace(t).trim().replace('"', "\\\""))
            .filter(|t| !t.is_empty())
            .map(|t| format!(" \"{t}\""))
            .unwrap_or_default();
        let md = format!("![{alt}]({dest}{title_part})");
        self.append_to_current(&md);
    }

    fn on_block_enter(&mut self) {
        self.flush_suspended_links();
        self.flush_root_inline_if_needed();
    }

    /// Close/flush any open `<a>` link buffer before entering a block element so links
    /// do not span across separate Markdown blocks.
    fn flush_suspended_links(&mut self) {
        for i in 1..self.spans.len() {
            let link_info = match &self.spans[i].kind {
                SpanKind::Link {
                    href: Some(href),
                    title,
                } => Some((href.clone(), title.clone())),
                _ => None,
            };
            if let Some((href, title)) = link_info {
                let inner = std::mem::take(&mut self.spans[i].buf);
                let trimmed = inner.trim();
                let mut prefix = String::new();
                for span in &mut self.spans[..i] {
                    if !span.buf.is_empty() {
                        prefix.push_str(&std::mem::take(&mut span.buf));
                    }
                }
                if !trimmed.is_empty() {
                    prefix.push_str(&format_link(trimmed, &href, title.as_deref()));
                }
                let combined = prefix.trim();
                if !combined.is_empty() {
                    self.emit_block(combined);
                }
            }
        }
    }

    fn active_link(&self) -> Option<(String, Option<String>)> {
        self.spans.iter().rev().find_map(|s| match &s.kind {
            SpanKind::Link {
                href: Some(href),
                title,
            } => Some((href.clone(), title.clone())),
            _ => None,
        })
    }

    fn flush_root_inline_if_needed(&mut self) {
        if self.spans.len() == 1 {
            let buf = std::mem::take(&mut self.spans[0].buf);
            let trimmed = buf.trim();
            if !trimmed.is_empty() {
                self.emit_block(trimmed);
            }
        }
    }

    fn close_span(&mut self, frame: SpanFrame) {
        match frame.kind {
            SpanKind::Passthrough => {
                if !frame.buf.is_empty() {
                    self.append_to_current(&frame.buf);
                }
            }
            SpanKind::Strong => self.append_to_current(&wrap_inline_delimiter(&frame.buf, "**")),
            SpanKind::Emphasis => self.append_to_current(&wrap_inline_delimiter(&frame.buf, "*")),
            SpanKind::Strike => self.append_to_current(&wrap_inline_delimiter(&frame.buf, "~~")),
            SpanKind::InlineCode => self.append_to_current(&format_inline_code(&frame.buf)),
            SpanKind::Link { href, title } => {
                let trimmed = frame.buf.trim();
                if trimmed.is_empty() {
                    return;
                }
                if let Some(url) = href {
                    self.append_to_current(&format_link(trimmed, &url, title.as_deref()));
                } else {
                    self.append_to_current(&frame.buf);
                }
            }
            SpanKind::Heading(level) => {
                let clean = collapse_whitespace(&frame.buf).trim().to_string();
                if !clean.is_empty() {
                    let text = match self.active_link() {
                        Some((url, title)) => format_link(&clean, &url, title.as_deref()),
                        None => clean,
                    };
                    let hashes = "#".repeat(usize::from(level));
                    self.emit_block(&format!("{hashes} {text}"));
                }
            }
            SpanKind::Paragraph => {
                let clean = frame.buf.trim();
                if !clean.is_empty() {
                    let block = match self.active_link() {
                        Some((url, title)) => format_link(clean, &url, title.as_deref()),
                        None => clean.to_string(),
                    };
                    self.emit_block(&block);
                }
            }
            other => self.close_block_or_table_span(&frame.tag, &frame.buf, other),
        }
    }

    fn close_block_or_table_span(&mut self, tag: &str, buf: &str, kind: SpanKind) {
        match kind {
            SpanKind::Pre { lang } => {
                self.in_pre_depth = self.in_pre_depth.saturating_sub(1);
                let body = buf.trim_matches('\n');
                let fence_len = max_consecutive_char(body, '`').max(2) + 1;
                let fence = "`".repeat(fence_len);
                let lang_suffix = lang.unwrap_or_default();
                self.emit_block(&format!("{fence}{lang_suffix}\n{body}\n{fence}"));
            }
            SpanKind::ListItem {
                marker,
                base_indent,
            } => {
                let clean = buf.trim();
                if !clean.is_empty() {
                    let pad = " ".repeat(base_indent);
                    let cont = " ".repeat(base_indent + marker.len());
                    let mut lines = clean.lines();
                    if let Some(first) = lines.next() {
                        let mut item = format!("{pad}{marker}{first}");
                        for line in lines {
                            item.push('\n');
                            if !line.is_empty() {
                                item.push_str(&cont);
                                item.push_str(line);
                            }
                        }
                        self.emit_block(&item);
                    }
                }
            }
            SpanKind::Term => {
                let clean = buf.trim();
                if !clean.is_empty() {
                    self.emit_block(&format!("**{clean}**"));
                }
            }
            SpanKind::Definition => {
                let clean = buf.trim();
                if !clean.is_empty() {
                    self.emit_block(&format!(": {clean}"));
                }
            }
            SpanKind::Summary => {
                let clean = collapse_whitespace(buf).trim().to_string();
                if !clean.is_empty() {
                    if tag == "caption" {
                        if let Some(table) = &mut self.table {
                            table.caption = Some(clean);
                            return;
                        }
                    }
                    self.emit_block(&format!("**{clean}**"));
                }
            }
            SpanKind::TableCell => {
                let clean = collapse_whitespace(buf).trim().replace('|', "\\|");
                if let Some(table) = &mut self.table {
                    if let Some(row) = table.rows.last_mut() {
                        row.cells.push(clean);
                    }
                }
            }
            _ => {}
        }
    }

    fn append_to_current(&mut self, s: &str) {
        if let Some(top) = self.spans.last_mut() {
            top.buf.push_str(s);
        }
    }

    fn emit_block(&mut self, block: &str) {
        if block.is_empty() {
            return;
        }
        let quote_depth = self
            .containers
            .iter()
            .filter(|c| matches!(c.kind, ContainerKind::Blockquote))
            .count()
            .min(8);

        let rendered = if quote_depth == 0 {
            block.to_string()
        } else {
            let prefix = "> ".repeat(quote_depth);
            block
                .lines()
                .map(|line| {
                    if line.is_empty() {
                        prefix.trim_end().to_string()
                    } else {
                        format!("{prefix}{line}")
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        self.approx_bytes += rendered.len() + 2;
        self.blocks.push(rendered);
    }

    fn flush_table(&mut self) {
        let Some(table) = self.table.take() else {
            return;
        };
        if let Some(cap) = &table.caption {
            self.emit_block(&format!("*{cap}*"));
        }
        let rows: Vec<TableRow> = table
            .rows
            .into_iter()
            .filter(|r| !r.cells.is_empty())
            .collect();
        if rows.is_empty() {
            return;
        }
        let col_count = rows.iter().map(|r| r.cells.len()).max().unwrap_or(0);
        if col_count == 0 {
            return;
        }
        let uniform_single_line = rows
            .iter()
            .all(|r| r.cells.len() <= col_count && r.cells.iter().all(|c| !c.contains('\n')));
        if !uniform_single_line {
            let fallback = rows
                .iter()
                .map(|r| r.cells.join(" | "))
                .collect::<Vec<_>>()
                .join("\n");
            self.emit_block(&fallback);
            return;
        }

        let mut lines = Vec::with_capacity(rows.len() + 1);
        let pad_row = |cells: &[String]| -> String {
            let mut padded = cells.to_vec();
            padded.resize(col_count, String::new());
            format!("| {} |", padded.join(" | "))
        };
        lines.push(pad_row(&rows[0].cells));
        lines.push(format!("| {} |", vec!["---"; col_count].join(" | ")));
        for row in rows.iter().skip(1) {
            lines.push(pad_row(&row.cells));
        }
        self.emit_block(&lines.join("\n"));
    }

    fn finish(mut self) -> String {
        while self.spans.len() > 1 {
            if let Some(frame) = self.spans.pop() {
                self.close_span(frame);
            }
        }
        self.flush_root_inline_if_needed();
        if self.table.is_some() {
            self.flush_table();
        }

        let mut result = self.blocks.join("\n\n");
        if result.len() > CONTENT_BYTES || self.truncated {
            let notice = "\n\n... (content truncated at size limit)";
            let budget = MAX_MARKDOWN_BYTES
                .saturating_sub(notice.len())
                .min(CONTENT_BYTES);
            let cut = floor_char_boundary(&result, budget);
            result.truncate(cut);
            result.push_str(notice);
        }
        result.trim().to_string()
    }
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_space = false;
    for ch in s.chars() {
        if matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0C') {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out
}

fn wrap_inline_delimiter(inner: &str, delim: &str) -> String {
    if inner.is_empty() {
        return String::new();
    }
    if inner.trim().is_empty() {
        return String::from(" ");
    }
    let leading_ws = inner.starts_with(char::is_whitespace);
    let trailing_ws = inner.ends_with(char::is_whitespace);
    let core = inner.trim();
    let mut out = String::new();
    if leading_ws {
        out.push(' ');
    }
    out.push_str(delim);
    out.push_str(core);
    out.push_str(delim);
    if trailing_ws {
        out.push(' ');
    }
    out
}

fn format_inline_code(inner: &str) -> String {
    let clean = inner.replace(['\r', '\n'], " ");
    let max_run = max_consecutive_char(&clean, '`');
    let fence = "`".repeat(max_run + 1);
    let all_spaces = !clean.is_empty() && clean.chars().all(|c| c == ' ');
    let needs_pad = !all_spaces
        && (clean.starts_with('`')
            || clean.ends_with('`')
            || (clean.starts_with(' ') && clean.ends_with(' ')));
    if needs_pad {
        format!("{fence} {clean} {fence}")
    } else {
        format!("{fence}{clean}{fence}")
    }
}

fn max_consecutive_char(s: &str, target: char) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for ch in s.chars() {
        if ch == target {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

fn format_link(text: &str, href: &str, title: Option<&str>) -> String {
    let dest = escape_link_destination(href);
    let title_part = title
        .map(|t| format!(" \"{}\"", t.replace('"', "\\\"")))
        .unwrap_or_default();
    format!("[{text}]({dest}{title_part})")
}

fn escape_link_destination(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        match ch {
            ' ' => out.push_str("%20"),
            '\\' | '(' | ')' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

fn is_dangerous_scheme(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("javascript:") || lower.starts_with("vbscript:")
}

fn extract_code_lang(attrs: &HashMap<String, String>) -> Option<String> {
    let class = attrs.get("class")?;
    for token in class.split_whitespace() {
        if let Some(lang) = token
            .strip_prefix("language-")
            .or_else(|| token.strip_prefix("lang-"))
        {
            if !lang.is_empty() {
                return Some(lang.to_string());
            }
        }
    }
    None
}

fn floor_char_boundary(s: &str, max_len: usize) -> usize {
    if max_len >= s.len() {
        return s.len();
    }
    let mut idx = max_len;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_text_stripping_scripts_and_styles() {
        let html = "<html><head><style>body{color:red}</style></head><body><h1>Hi &amp; Bye</h1><script>alert('x')</script><p>Content &lt;here&gt;</p></body></html>";
        let txt = extract_text_from_html(html);
        assert_eq!(txt, "Hi & ByeContent <here>");
    }

    #[test]
    fn converts_headings_paragraphs_lists_and_links() {
        let html = r#"
            <h1>Title</h1>
            <p>Visit <a href="https://example.com/a (b)" title="Example
Site">our site</a> &amp; <strong>enjoy  </strong><em>now</em>.</p>
            <ol start="3">
                <li>Third</li>
                <li value="7">Seventh</li>
            </ol>
            <ul><li>Bullet<ul><li>Nested</li></ul></li></ul>
        "#;
        let md = convert_html_to_markdown(html);
        assert!(md.contains("# Title"));
        assert!(md.contains(
            "[our site](https://example.com/a%20\\(b\\) \"Example Site\") & **enjoy** *now*."
        ));
        assert!(md.contains("3. Third"));
        assert!(md.contains("7. Seventh"));
        assert!(md.contains("- Bullet"));
        assert!(md.contains("  - Nested"));
    }

    #[test]
    fn converts_inline_code_and_fenced_code_blocks() {
        let html = r#"
            <p>Use <code>`tick`</code> and <code>`</code> inside prose.</p>
            <pre><code class="language-rust">fn main() {
    println!("```");
}</code></pre>
        "#;
        let md = convert_html_to_markdown(html);
        assert!(md.contains("`` `tick` ``"));
        assert!(md.contains("`` ` ``"));
        assert!(md.contains("````rust\nfn main() {\n    println!(\"```\");\n}\n````"));
    }

    #[test]
    fn handles_hidden_elements_details_tables_and_blockquotes() {
        let html = r#"
            <div hidden>Secret</div>
            <span aria-hidden="true">Hidden</span>
            <details><summary>Toggle</summary><p>Collapsed body</p></details>
            <blockquote><p>Quoted line</p></blockquote>
            <table>
                <tr><th>Name</th><th>Role</th></tr>
                <tr><td>Alice</td><td>Admin</td></tr>
            </table>
        "#;
        let md = convert_html_to_markdown(html);
        assert!(!md.contains("Secret"));
        assert!(!md.contains("Hidden"));
        assert!(!md.contains("Collapsed body"));
        assert!(md.contains("**Toggle**"));
        assert!(md.contains("> Quoted line"));
        assert!(md.contains("| Name | Role |\n| --- | --- |\n| Alice | Admin |"));
    }

    #[test]
    fn suspends_links_across_blocks_and_caps_deep_dom() {
        let html = r#"<a href="https://example.com">First<p>Second</p></a>"#;
        let md = convert_html_to_markdown(html);
        assert_eq!(
            md,
            "[First](https://example.com)\n\n[Second](https://example.com)"
        );

        let deep = format!("{}Leaf{}", "<div>".repeat(10_500), "</div>".repeat(10_500));
        let deep_md = convert_html_to_markdown(&deep);
        assert!(!deep_md.contains("Leaf"));
    }

    #[test]
    fn regression_utf8_entities_overflow_li_self_closing_rawtext_unquoted_slash_and_containers() {
        // Multi-byte UTF-8 straddling byte 12 after '&' must not panic on char boundary.
        assert_eq!(
            decode_entities("&aaaaaaaaaaa\u{1F600};"),
            "&aaaaaaaaaaa\u{1F600};"
        );
        assert_eq!(
            decode_entities("Q&A \u{65E5}\u{672C}\u{8A9E}\u{30C6}\u{30B9}\u{30C8}"),
            "Q&A \u{65E5}\u{672C}\u{8A9E}\u{30C6}\u{30B9}\u{30C8}"
        );

        // `usize::MAX` in <li value> must saturate rather than overflow panic.
        let max_val = usize::MAX.to_string();
        let ol = format!("<ol><li value=\"{max_val}\">Max</li><li>Next</li></ol>");
        let ol_md = convert_html_to_markdown(&ol);
        assert!(ol_md.contains(&format!("{max_val}. Max\n\n{max_val}. Next")));

        // Self-closing rawtext tags must not swallow subsequent document nodes.
        let self_close = r#"<script src="app.js" /><textarea /><p>After</p>"#;
        assert_eq!(extract_text_from_html(self_close), "After");
        assert_eq!(convert_html_to_markdown(self_close), "After");

        // Unquoted attribute ending in `/` stays part of `href` and does not self-close `<a>`.
        let unquoted = "<a href=https://example.com/>Unquoted slash</a>";
        assert_eq!(
            convert_html_to_markdown(unquoted),
            "[Unquoted slash](https://example.com/)"
        );

        // Closing an enclosing span truncates inner leaked containers so later blocks are clean.
        let mismatched = "<div><blockquote><p>Quoted</p></div><p>Clean</p>";
        assert_eq!(convert_html_to_markdown(mismatched), "> Quoted\n\nClean");
    }

    #[test]
    fn truncates_large_multibyte_output_on_utf8_boundary() {
        let chunk = "\u{1F600}".repeat(1024);
        let big = format!("<p>{}</p>", chunk.repeat(1400));
        let md = convert_html_to_markdown(&big);
        assert!(md.len() <= MAX_MARKDOWN_BYTES);
        assert!(md.contains("content truncated"));
    }
}
