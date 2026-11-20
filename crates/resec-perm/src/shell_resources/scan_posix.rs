//! POSIX, Bash, and Zsh shell scanner for [`super`].

use super::{OpaqueReason, RawCommand, RawToken, ShellDialect, MAX_NESTING_DEPTH};
const DECLARATIONS: &[&str] = &[
    "declare", "typeset", "export", "readonly", "local", "unset", "unsetenv",
];
const REDIRECT_OPS: &[&str] = &[
    "&>>", "&>", "<<<", "<<-", "<<", "<>", "<&", ">&", ">|", ">>", ">", "<",
];
const KEYWORDS_STOP_ALL: &[&str] = &["then", "elif", "else", "fi", "do", "done", "esac"];

#[derive(Debug, Clone)]
struct PendingHeredoc {
    delimiter: String,
    strip_tabs: bool,
    expand_body: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopAt {
    Eof,
    Paren,
    Brace,
    Keyword(&'static [&'static str]),
    CaseBody,
}

pub fn scan_posix(input: &str, dialect: ShellDialect) -> Result<Vec<RawCommand>, OpaqueReason> {
    let mut p = Parser {
        src: input,
        b: input.as_bytes(),
        pos: 0,
        dialect,
        commands: Vec::new(),
        heredocs: Vec::new(),
        heredoc_owner: None,
    };
    p.parse_list(StopAt::Eof, 0)?;
    if !p.heredocs.is_empty() {
        return Err(OpaqueReason::Heredoc);
    }
    Ok(p.commands)
}

struct Parser<'a> {
    src: &'a str,
    b: &'a [u8],
    pos: usize,
    dialect: ShellDialect,
    commands: Vec<RawCommand>,
    heredocs: Vec<PendingHeredoc>,
    heredoc_owner: Option<usize>,
}

impl<'a> Parser<'a> {
    fn at_eof(&self) -> bool {
        self.pos >= self.b.len()
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn rem(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_hws_and_continuations(&mut self) {
        while !self.at_eof() {
            if matches!(self.peek(), Some(b' ' | b'\t')) {
                self.pos += 1;
            } else if self.rem().starts_with("\\\n") {
                self.pos += 2;
            } else if self.rem().starts_with("\\\r\n") {
                self.pos += 3;
            } else {
                break;
            }
        }
    }

    fn skip_trivia(&mut self) -> Result<(), OpaqueReason> {
        loop {
            self.skip_hws_and_continuations();
            if self.peek() == Some(b'#') {
                while let Some(ch) = self.peek() {
                    if ch == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
                continue;
            }
            if self.peek() == Some(b'\n') || self.rem().starts_with("\r\n") {
                let nl_len = if self.peek() == Some(b'\n') { 1 } else { 2 };
                self.pos += nl_len;
                if !self.heredocs.is_empty() {
                    self.consume_heredocs(0)?;
                }
                self.heredoc_owner = None;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn consume_heredocs(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        let pending = std::mem::take(&mut self.heredocs);
        let owner = self.heredoc_owner.take();
        for hd in pending {
            let body_start = self.pos;
            let mut found = false;
            while self.pos < self.b.len() {
                let line_start = self.pos;
                while self.pos < self.b.len() && self.b[self.pos] != b'\n' {
                    self.pos += 1;
                }
                let line_raw = &self.src[line_start..self.pos];
                let line_no_cr = line_raw.strip_suffix('\r').unwrap_or(line_raw);
                let cmp_line = if hd.strip_tabs {
                    line_no_cr.trim_start_matches('\t')
                } else {
                    line_no_cr
                };
                if self.pos < self.b.len() && self.b[self.pos] == b'\n' {
                    self.pos += 1;
                }
                if cmp_line == hd.delimiter {
                    found = true;
                    let body = &self.src[body_start..line_start];
                    if hd.expand_body {
                        self.scan_expandable_slice(body, depth + 1)?;
                    }
                    break;
                }
            }
            if !found {
                return Err(OpaqueReason::Heredoc);
            }
        }
        if let Some(idx) = owner {
            let end = self.pos;
            if let Some(cmd) = self.commands.get_mut(idx) {
                if self.src.is_char_boundary(end) {
                    cmd.end_byte = end;
                    cmd.resource = self.src[cmd.start_byte..end].to_string();
                }
            }
        }
        Ok(())
    }

    fn scan_expandable_slice(&mut self, slice: &str, depth: usize) -> Result<(), OpaqueReason> {
        if depth > MAX_NESTING_DEPTH {
            return Err(OpaqueReason::CommandSubstitution);
        }
        let bytes = slice.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'$' {
                if let Some(inner) = slice.get(i + 1..) {
                    if inner.starts_with("((") {
                        let consumed = self.scan_balanced_arith(slice, i + 1, depth)?;
                        i += consumed;
                        continue;
                    }
                    if inner.starts_with('(') {
                        let (sub, consumed) = balanced_parens(inner)?;
                        let sub_cmds = scan_posix_nested(sub, self.dialect, depth + 1)?;
                        self.commands.extend(sub_cmds);
                        i += 1 + consumed;
                        continue;
                    }
                    if inner.starts_with('{') {
                        let consumed = self.scan_param_expansion(inner, depth)?;
                        i += 1 + consumed;
                        continue;
                    }
                }
            } else if bytes[i] == b'`' {
                let (sub, consumed) = read_backtick(slice, i, false)?;
                let sub_cmds = scan_posix_nested(&sub, self.dialect, depth + 1)?;
                self.commands.extend(sub_cmds);
                i += consumed;
                continue;
            }
            i += 1;
        }
        Ok(())
    }

    fn scan_balanced_arith(
        &mut self,
        slice: &str,
        from_parens: usize,
        depth: usize,
    ) -> Result<usize, OpaqueReason> {
        let bytes = slice.as_bytes();
        let mut i = from_parens + 2;
        let mut paren = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => paren += 1,
                b')' if paren == 0 && bytes.get(i + 1) == Some(&b')') => {
                    let inner = &slice[from_parens + 2..i];
                    self.scan_expandable_slice(inner, depth + 1)?;
                    return Ok(i + 2 - from_parens);
                }
                b')' => paren = paren.saturating_sub(1),
                b'\'' => {
                    let next = slice[i + 1..]
                        .find('\'')
                        .ok_or(OpaqueReason::UnterminatedQuote)?;
                    i += 1 + next;
                }
                b'"' => {
                    i = skip_double_quote(slice, i)? - 1;
                }
                _ => {}
            }
            i += 1;
        }
        Err(OpaqueReason::InvalidStructure)
    }

    fn scan_param_expansion(
        &mut self,
        from_brace: &str,
        depth: usize,
    ) -> Result<usize, OpaqueReason> {
        let bytes = from_brace.as_bytes();
        let mut i = 1usize;
        let mut brace_depth = 1usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if i + 1 < bytes.len() => i += 2,
                b'\'' => {
                    let next = from_brace[i + 1..]
                        .find('\'')
                        .ok_or(OpaqueReason::UnterminatedQuote)?;
                    i += 2 + next;
                }
                b'"' => {
                    let end = skip_double_quote(from_brace, i)?;
                    self.scan_expandable_slice(&from_brace[i + 1..end - 1], depth + 1)?;
                    i = end;
                }
                b'$' if bytes.get(i + 1) == Some(&b'(') => {
                    let (sub, consumed) = balanced_parens(&from_brace[i + 1..])?;
                    if sub.starts_with('(') {
                        self.scan_expandable_slice(sub, depth + 1)?;
                    } else {
                        let sub_cmds = scan_posix_nested(sub, self.dialect, depth + 1)?;
                        self.commands.extend(sub_cmds);
                    }
                    i += 1 + consumed;
                }
                b'`' => {
                    let (sub, consumed) = read_backtick(from_brace, i, false)?;
                    let sub_cmds = scan_posix_nested(&sub, self.dialect, depth + 1)?;
                    self.commands.extend(sub_cmds);
                    i += consumed;
                }
                b'{' => {
                    brace_depth += 1;
                    i += 1;
                }
                b'}' => {
                    brace_depth -= 1;
                    i += 1;
                    if brace_depth == 0 {
                        return Ok(i);
                    }
                }
                _ => i += 1,
            }
        }
        Err(OpaqueReason::InvalidStructure)
    }

    fn peek_keyword(&self) -> Option<&'a str> {
        let rem = self.rem();
        let len = rem
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if len == 0 {
            return None;
        }
        let after = rem.as_bytes().get(len).copied();
        let bounded = after.is_none_or(|b| {
            matches!(
                b,
                b' ' | b'\t'
                    | b'\n'
                    | b'\r'
                    | b';'
                    | b'&'
                    | b'|'
                    | b')'
                    | b'}'
                    | b'('
                    | b'<'
                    | b'>'
            )
        });
        bounded.then(|| &rem[..len])
    }

    fn at_stop(&self, stop: StopAt) -> bool {
        if self.at_eof() {
            return matches!(stop, StopAt::Eof);
        }
        match stop {
            StopAt::Eof => false,
            StopAt::Paren => self.peek() == Some(b')'),
            StopAt::Brace => self.peek() == Some(b'}'),
            StopAt::Keyword(kws) => self.peek_keyword().is_some_and(|w| kws.contains(&w)),
            StopAt::CaseBody => {
                self.rem().starts_with(";;")
                    || self.rem().starts_with(";&")
                    || self.rem().starts_with(";|")
                    || self.peek_keyword() == Some("esac")
            }
        }
    }

    fn parse_list(&mut self, stop: StopAt, depth: usize) -> Result<(), OpaqueReason> {
        if depth > MAX_NESTING_DEPTH {
            return Err(OpaqueReason::CommandSubstitution);
        }
        loop {
            self.skip_trivia()?;
            if self.at_stop(stop) {
                return Ok(());
            }
            if self.at_eof() {
                return Err(OpaqueReason::InvalidStructure);
            }
            if matches!(self.peek(), Some(b';' | b'|' | b'&' | b')' | b'}')) {
                return Err(OpaqueReason::InvalidStructure);
            }

            self.parse_statement(depth)?;
            self.skip_hws_and_continuations();
            if self.peek() == Some(b'#') {
                while let Some(c) = self.peek() {
                    if c == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
            }

            let Some(sep) = self.take_list_separator() else {
                self.skip_trivia()?;
                if self.at_stop(stop) {
                    return Ok(());
                }
                return Err(OpaqueReason::InvalidStructure);
            };

            if sep.requires_rhs {
                self.heredoc_owner = None;
                self.skip_trivia()?;
                if self.at_eof() || self.at_stop(stop) {
                    return Err(OpaqueReason::InvalidStructure);
                }
            } else {
                if sep.is_newline && !self.heredocs.is_empty() {
                    self.consume_heredocs(depth)?;
                }
                self.heredoc_owner = None;
            }
        }
    }

    fn take_list_separator(&mut self) -> Option<Separator> {
        let rem = self.rem();
        if matches!(
            self.peek_keyword(),
            Some("then" | "elif" | "else" | "fi" | "do" | "done" | "esac")
        ) {
            return Some(Separator::soft());
        }
        if rem.starts_with(";;&")
            || rem.starts_with(";;")
            || rem.starts_with(";&")
            || rem.starts_with(";|")
        {
            return Some(Separator::soft());
        }
        if rem.starts_with("&&") || rem.starts_with("||") || rem.starts_with("|&") {
            self.pos += 2;
            return Some(Separator::connector());
        }
        if self.dialect == ShellDialect::Zsh && (rem.starts_with("&!") || rem.starts_with("&|")) {
            self.pos += 2;
            return Some(Separator::soft());
        }
        match self.peek() {
            Some(b'|') => {
                self.pos += 1;
                Some(Separator::connector())
            }
            Some(b';' | b'&') => {
                self.pos += 1;
                Some(Separator::soft())
            }
            Some(b'\n') => {
                self.pos += 1;
                Some(Separator::newline())
            }
            Some(b'\r') if rem.starts_with("\r\n") => {
                self.pos += 2;
                Some(Separator::newline())
            }
            Some(b')' | b'}') | None => Some(Separator::soft()),
            _ => None,
        }
    }

    fn parse_statement(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        if depth > MAX_NESTING_DEPTH {
            return Err(OpaqueReason::CommandSubstitution);
        }
        self.skip_hws_and_continuations();
        while self.peek() == Some(b'!')
            && self
                .b
                .get(self.pos + 1)
                .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'(' | b'{'))
        {
            self.pos += 1;
            self.skip_hws_and_continuations();
        }

        if self.rem().starts_with("((") {
            return self.parse_arith_command(depth);
        }
        if self.peek() == Some(b'(') {
            self.pos += 1;
            self.parse_list(StopAt::Paren, depth + 1)?;
            if self.peek() != Some(b')') {
                return Err(OpaqueReason::InvalidStructure);
            }
            self.pos += 1;
            return self.consume_trailing_redirects(depth);
        }
        if self.peek() == Some(b'{')
            && self
                .b
                .get(self.pos + 1)
                .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b';'))
        {
            self.pos += 1;
            self.parse_list(StopAt::Brace, depth + 1)?;
            if self.peek() != Some(b'}') {
                return Err(OpaqueReason::InvalidStructure);
            }
            self.pos += 1;
            return self.consume_trailing_redirects(depth);
        }
        if self.rem().starts_with("[[")
            && self
                .b
                .get(self.pos + 2)
                .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n'))
        {
            return self.parse_conditional_command(depth);
        }

        if let Some(kw) = self.peek_keyword() {
            match kw {
                "if" => return self.parse_if(depth),
                "while" | "until" => return self.parse_while_until(kw.len(), depth),
                "for" | "select" => return self.parse_for_select(kw.len(), depth),
                "case" => return self.parse_case(depth),
                "function" => return self.parse_function_keyword(depth),
                _ if KEYWORDS_STOP_ALL.contains(&kw) => return Err(OpaqueReason::InvalidStructure),
                _ => {}
            }
        }

        if let Some(fn_head_len) = self.detect_posix_fn_head() {
            self.pos += fn_head_len;
            self.skip_trivia()?;
            return self.parse_statement(depth + 1);
        }

        self.parse_simple_command(depth)
    }

    fn parse_arith_command(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        let start = self.pos;
        let len = self.scan_balanced_arith(self.src, start, depth)?;
        self.pos = start + len;
        let text = self.src[start..self.pos].to_string();
        let tok = RawToken {
            raw: text.clone(),
            text: text.clone(),
            start_in_res: 0,
            end_in_res: text.len(),
            unquoted_tilde: false,
            quoted: false,
            static_bash: false,
        };
        self.commands.push(RawCommand {
            resource: text,
            tokens: vec![tok],
            declaration: false,
            has_prefix_or_redirect: false,
            has_env_prefix: false,
            command_start_in_res: None,
            redirect_prefix_end: None,
            redirect_word_count: None,
            start_byte: start,
            end_byte: self.pos,
        });
        self.consume_trailing_redirects(depth)
    }

    fn parse_conditional_command(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        self.pos += 2;
        while self.pos < self.b.len() {
            self.skip_hws_and_continuations();
            if self.peek() == Some(b'\n') {
                self.pos += 1;
                continue;
            }
            if self.rem().starts_with("]]")
                && self.b.get(self.pos + 2).is_none_or(|b| {
                    matches!(
                        b,
                        b' ' | b'\t'
                            | b'\n'
                            | b'\r'
                            | b';'
                            | b'&'
                            | b'|'
                            | b')'
                            | b'}'
                            | b'<'
                            | b'>'
                    )
                })
            {
                self.pos += 2;
                return self.consume_trailing_redirects(depth);
            }
            if self.peek() == Some(b';') {
                return Err(OpaqueReason::InvalidStructure);
            }
            if self.rem().starts_with("<(") || self.rem().starts_with(">(") {
                let (sub, consumed) = balanced_parens(&self.src[self.pos + 1..])?;
                let sub_cmds = scan_posix_nested(sub, self.dialect, depth + 1)?;
                self.commands.extend(sub_cmds);
                self.pos += 1 + consumed;
                continue;
            }
            if matches!(self.peek(), Some(b'(' | b')')) {
                self.pos += 1;
                continue;
            }
            let _ = self.read_word(depth)?;
        }
        Err(OpaqueReason::InvalidStructure)
    }

    fn parse_if(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        self.pos += 2; // "if"
        self.parse_list(StopAt::Keyword(&["then"]), depth + 1)?;
        self.expect_keyword("then")?;
        self.parse_list(StopAt::Keyword(&["elif", "else", "fi"]), depth + 1)?;
        while self.peek_keyword() == Some("elif") {
            self.pos += 4;
            self.parse_list(StopAt::Keyword(&["then"]), depth + 1)?;
            self.expect_keyword("then")?;
            self.parse_list(StopAt::Keyword(&["elif", "else", "fi"]), depth + 1)?;
        }
        if self.peek_keyword() == Some("else") {
            self.pos += 4;
            self.parse_list(StopAt::Keyword(&["fi"]), depth + 1)?;
        }
        self.expect_keyword("fi")?;
        self.consume_trailing_redirects(depth)
    }

    fn parse_while_until(&mut self, kw_len: usize, depth: usize) -> Result<(), OpaqueReason> {
        self.pos += kw_len;
        self.parse_list(StopAt::Keyword(&["do"]), depth + 1)?;
        self.expect_keyword("do")?;
        self.parse_list(StopAt::Keyword(&["done"]), depth + 1)?;
        self.expect_keyword("done")?;
        self.consume_trailing_redirects(depth)
    }

    fn parse_for_select(&mut self, kw_len: usize, depth: usize) -> Result<(), OpaqueReason> {
        self.pos += kw_len;
        self.skip_trivia()?;
        if self.rem().starts_with("((") {
            let consumed = self.scan_balanced_arith(self.src, self.pos, depth)?;
            self.pos += consumed;
            self.skip_hws_and_continuations();
            if matches!(self.peek(), Some(b';' | b'\n')) {
                self.pos += 1;
            }
            self.skip_trivia()?;
            self.expect_keyword("do")?;
            self.parse_list(StopAt::Keyword(&["done"]), depth + 1)?;
            self.expect_keyword("done")?;
            return self.consume_trailing_redirects(depth);
        }

        // Variable name
        let _var = self.read_word(depth)?;
        self.skip_hws_and_continuations();
        // Zsh short `for v (a b) body`
        if self.dialect == ShellDialect::Zsh && self.peek() == Some(b'(') {
            let (inner, consumed) = balanced_parens(&self.src[self.pos..])?;
            self.scan_expandable_slice(inner, depth + 1)?;
            self.pos += consumed;
            self.skip_trivia()?;
            if self.peek_keyword() == Some("do") {
                self.pos += 2;
                self.parse_list(StopAt::Keyword(&["done"]), depth + 1)?;
                self.expect_keyword("done")?;
                return self.consume_trailing_redirects(depth);
            }
            return self.parse_statement(depth + 1);
        }

        if self.peek_keyword() == Some("in") {
            self.pos += 2;
            loop {
                self.skip_hws_and_continuations();
                if self.at_eof() {
                    return Err(OpaqueReason::InvalidStructure);
                }
                if matches!(self.peek(), Some(b';' | b'\n')) {
                    self.pos += 1;
                    break;
                }
                if self.peek_keyword() == Some("do") {
                    break;
                }
                let _ = self.read_word(depth)?;
            }
        } else {
            self.skip_hws_and_continuations();
            if matches!(self.peek(), Some(b';' | b'\n')) {
                self.pos += 1;
            }
        }
        self.skip_trivia()?;
        self.expect_keyword("do")?;
        self.parse_list(StopAt::Keyword(&["done"]), depth + 1)?;
        self.expect_keyword("done")?;
        self.consume_trailing_redirects(depth)
    }

    fn parse_case(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        self.pos += 4; // "case"
        self.skip_trivia()?;
        let _target = self.read_word(depth)?;
        self.skip_trivia()?;
        self.expect_keyword("in")?;
        loop {
            self.skip_trivia()?;
            if self.peek_keyword() == Some("esac") {
                self.pos += 4;
                return self.consume_trailing_redirects(depth);
            }
            if self.at_eof() {
                return Err(OpaqueReason::InvalidStructure);
            }
            if self.peek() == Some(b'(') {
                self.pos += 1;
            }
            // Consume pattern words until `)`
            loop {
                self.skip_hws_and_continuations();
                if self.peek() == Some(b')') {
                    self.pos += 1;
                    break;
                }
                if self.at_eof() {
                    return Err(OpaqueReason::InvalidStructure);
                }
                if self.peek() == Some(b'|') {
                    self.pos += 1;
                    continue;
                }
                let _ = self.read_word(depth)?;
            }
            self.parse_list(StopAt::CaseBody, depth + 1)?;
            self.skip_trivia()?;
            if self.rem().starts_with(";;&") {
                self.pos += 3;
            } else if self.rem().starts_with(";;")
                || self.rem().starts_with(";&")
                || self.rem().starts_with(";|")
            {
                self.pos += 2;
            } else if self.peek_keyword() == Some("esac") {
                self.pos += 4;
                return self.consume_trailing_redirects(depth);
            } else {
                return Err(OpaqueReason::InvalidStructure);
            }
        }
    }

    fn parse_function_keyword(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        self.pos += 8; // "function"
        self.skip_trivia()?;
        let _name = self.read_word(depth)?;
        self.skip_hws_and_continuations();
        if self.rem().starts_with("()") {
            self.pos += 2;
        }
        self.skip_trivia()?;
        self.parse_statement(depth + 1)
    }

    fn detect_posix_fn_head(&self) -> Option<usize> {
        let rem = self.rem();
        let name_len = rem
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if name_len == 0 || rem.as_bytes()[0].is_ascii_digit() {
            return None;
        }
        let after = &rem[name_len..];
        let ws = after
            .bytes()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        if after[ws..].starts_with("()") {
            Some(name_len + ws + 2)
        } else {
            None
        }
    }

    fn expect_keyword(&mut self, kw: &str) -> Result<(), OpaqueReason> {
        self.skip_trivia()?;
        if self.peek_keyword() == Some(kw) {
            self.pos += kw.len();
            Ok(())
        } else {
            Err(OpaqueReason::InvalidStructure)
        }
    }

    fn consume_trailing_redirects(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        loop {
            self.skip_hws_and_continuations();
            if let Some((op, fd_len)) = self.peek_redirect_op() {
                self.pos += fd_len + op.len();
                self.read_redirect_target(op, depth)?;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn peek_redirect_op(&self) -> Option<(&'static str, usize)> {
        let rem = self.rem();
        let fd_len = rem.bytes().take_while(u8::is_ascii_digit).count();
        let after_fd = &rem[fd_len..];
        if fd_len > 0 && after_fd.chars().next().is_none_or(|c| c != '<' && c != '>') {
            return None;
        }
        // Don't confuse `<(` / `>(` process substitution with a redirect!
        if after_fd.starts_with("<(") || after_fd.starts_with(">(") {
            return None;
        }
        for &op in REDIRECT_OPS {
            if after_fd.starts_with(op) {
                return Some((op, fd_len));
            }
        }
        None
    }

    fn read_redirect_target(&mut self, op: &str, depth: usize) -> Result<(), OpaqueReason> {
        self.skip_hws_and_continuations();
        if op == "<<" || op == "<<-" {
            let (delim, expand) = self.read_heredoc_delimiter()?;
            self.heredocs.push(PendingHeredoc {
                delimiter: delim,
                strip_tabs: op == "<<-",
                expand_body: expand,
            });
            return Ok(());
        }
        if self.at_simple_cmd_end() {
            return Err(OpaqueReason::InvalidRedirect);
        }
        let _ = self.read_word(depth)?;
        Ok(())
    }

    fn read_heredoc_delimiter(&mut self) -> Result<(String, bool), OpaqueReason> {
        if self.at_simple_cmd_end() {
            return Err(OpaqueReason::InvalidRedirect);
        }
        let mut delim = String::new();
        let mut expand = true;
        let mut started = false;
        while !self.at_simple_cmd_end() && !matches!(self.peek(), Some(b' ' | b'\t')) {
            started = true;
            match self.peek() {
                Some(b'\'') => {
                    expand = false;
                    self.pos += 1;
                    while let Some(ch) = self.rem().chars().next() {
                        self.pos += ch.len_utf8();
                        if ch == '\'' {
                            break;
                        }
                        delim.push(ch);
                    }
                }
                Some(b'"') => {
                    expand = false;
                    self.pos += 1;
                    while let Some(ch) = self.rem().chars().next() {
                        self.pos += ch.len_utf8();
                        if ch == '"' {
                            break;
                        }
                        if ch == '\\' {
                            if let Some(next_ch) = self.rem().chars().next() {
                                delim.push(next_ch);
                                self.pos += next_ch.len_utf8();
                            }
                            continue;
                        }
                        delim.push(ch);
                    }
                }
                Some(b'\\') => {
                    expand = false;
                    self.pos += 1;
                    if let Some(ch) = self.rem().chars().next() {
                        delim.push(ch);
                        self.pos += ch.len_utf8();
                    }
                }
                Some(_) => {
                    let ch = self.rem().chars().next().unwrap_or('\0');
                    delim.push(ch);
                    self.pos += ch.len_utf8();
                }
                None => break,
            }
        }
        if !started || delim.is_empty() {
            return Err(OpaqueReason::InvalidRedirect);
        }
        Ok((delim, expand))
    }

    fn at_simple_cmd_end(&self) -> bool {
        if self.at_eof() {
            return true;
        }
        matches!(
            self.peek(),
            Some(b';' | b'&' | b'|' | b'\n' | b'\r' | b')' | b'}' | b'#')
        )
    }

    #[allow(clippy::too_many_lines)]
    fn parse_simple_command(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        let cmd_start = self.pos;
        let mut cmd_end = cmd_start;
        let insert_idx = self.commands.len();
        let heredocs_before = self.heredocs.len();
        let mut tokens: Vec<RawToken> = Vec::new();
        let mut has_env_prefix = false;
        let mut has_redirect = false;
        let mut first_redirect_op_end: Option<usize> = None;
        let mut redirect_word_count: Option<usize> = None;
        let mut time_precommand = false;

        loop {
            self.skip_hws_and_continuations();
            if self.at_simple_cmd_end() {
                break;
            }
            if self.peek_redirect_op().is_some() {
                let op_start = self.pos;
                if let Some((op, fd_len)) = self.peek_redirect_op() {
                    has_redirect = true;
                    if tokens.is_empty() && first_redirect_op_end.is_none() {
                        first_redirect_op_end = Some((op_start - cmd_start) + fd_len + op.len());
                    } else if !tokens.is_empty() && redirect_word_count.is_none() {
                        redirect_word_count = Some(tokens.len());
                    }
                    self.pos += fd_len + op.len();
                    self.read_redirect_target(op, depth)?;
                    cmd_end = self.pos;
                    continue;
                }
            }
            if self.rem().starts_with("<(") || self.rem().starts_with(">(") {
                let w_start = self.pos;
                let (sub, consumed) = balanced_parens(&self.src[self.pos + 1..])?;
                let sub_cmds = scan_posix_nested(sub, self.dialect, depth + 1)?;
                self.commands.extend(sub_cmds);
                self.pos += 1 + consumed;
                let raw = self.src[w_start..self.pos].to_string();
                tokens.push(RawToken {
                    raw: raw.clone(),
                    text: raw,
                    start_in_res: w_start - cmd_start,
                    end_in_res: self.pos - cmd_start,
                    unquoted_tilde: false,
                    quoted: false,
                    static_bash: false,
                });
                cmd_end = self.pos;
                continue;
            }

            let mut tok = self.read_word(depth)?;
            tok.start_in_res = tok.start_in_res.saturating_sub(cmd_start);
            tok.end_in_res = tok.end_in_res.saturating_sub(cmd_start);
            cmd_end = self.pos;

            if tokens.is_empty() && is_assignment_word(&tok.raw) {
                has_env_prefix = true;
                continue;
            }

            // `time [-p]` / `coproc` may wrap compound commands (`time { ...; }`).
            if tokens.is_empty() && !tok.quoted && matches!(tok.text.as_str(), "time" | "coproc") {
                time_precommand = true;
            }
            if time_precommand
                && tokens.len() <= 2
                && tok.text != "-p"
                && matches!(self.peek(), Some(b' ' | b'\t'))
            {
                let save_pos = self.pos;
                self.skip_hws_and_continuations();
                if matches!(self.peek(), Some(b'{' | b'('))
                    || self
                        .peek_keyword()
                        .is_some_and(|w| matches!(w, "if" | "while" | "until" | "for" | "case"))
                {
                    return self.parse_statement(depth);
                }
                self.pos = save_pos;
            }

            tokens.push(tok);
        }

        while cmd_end > cmd_start && matches!(self.b.get(cmd_end - 1), Some(b' ' | b'\t' | b'\r')) {
            cmd_end -= 1;
        }
        if tokens.is_empty() && !has_redirect {
            return Ok(());
        }

        if let Some(first) = tokens.first() {
            if !first.static_bash
                && !first.raw.starts_with("((")
                && (first.text.contains('$') || first.text.contains('`'))
            {
                return Err(OpaqueReason::DynamicCommandName);
            }
        }

        let resource = self.src[cmd_start..cmd_end].to_string();
        let redirect_only_op_end = tokens.is_empty().then_some(first_redirect_op_end).flatten();
        let command_start_in_res = if has_env_prefix {
            tokens.first().map(|t| t.start_in_res)
        } else {
            None
        };
        let is_decl = tokens.first().is_some_and(|first| {
            !first.quoted
                && !has_env_prefix
                && !has_redirect
                && DECLARATIONS.contains(&first.text.as_str())
        });

        let opened_heredoc = self.heredocs.len() > heredocs_before;
        self.commands.insert(
            insert_idx,
            RawCommand {
                resource,
                tokens,
                declaration: is_decl,
                has_prefix_or_redirect: has_env_prefix || has_redirect,
                has_env_prefix,
                command_start_in_res,
                redirect_prefix_end: redirect_only_op_end,
                redirect_word_count,
                start_byte: cmd_start,
                end_byte: cmd_end,
            },
        );
        self.heredoc_owner = opened_heredoc.then_some(insert_idx);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn read_word(&mut self, depth: usize) -> Result<RawToken, OpaqueReason> {
        let start = self.pos;
        let mut text = String::new();
        let mut quoted = false;
        let mut static_bash = true;
        let unquoted_tilde = self.peek() == Some(b'~');

        while !self.at_simple_cmd_end()
            && !matches!(self.peek(), Some(b' ' | b'\t' | b'<' | b'>' | b'('))
        {
            match self.peek() {
                Some(b'\\') => {
                    self.pos += 1;
                    let Some(next) = self.peek() else {
                        return Err(OpaqueReason::UnterminatedEscape);
                    };
                    if next == b'\n' {
                        self.pos += 1;
                        continue;
                    }
                    if next == b'\r' && self.b.get(self.pos + 1) == Some(&b'\n') {
                        self.pos += 2;
                        continue;
                    }
                    quoted = true;
                    let ch = self.rem().chars().next().unwrap_or('\0');
                    text.push(if ch == '$' { '\0' } else { ch });
                    self.pos += ch.len_utf8();
                }
                Some(b'\'') => {
                    quoted = true;
                    self.pos += 1;
                    let close = self.src[self.pos..]
                        .find('\'')
                        .ok_or(OpaqueReason::UnterminatedQuote)?;
                    let lit = &self.src[self.pos..self.pos + close];
                    if lit.contains('$') {
                        text.push_str(&lit.replace('$', "\0"));
                    } else {
                        text.push_str(lit);
                    }
                    self.pos += close + 1;
                }
                Some(b'"') => {
                    quoted = true;
                    self.read_double_quoted_into(&mut text, &mut static_bash, depth)?;
                }
                Some(b'$') if self.b.get(self.pos + 1) == Some(&b'\'') => {
                    quoted = true;
                    let end = self.read_ansi_c_quote(&mut text)?;
                    self.pos = end;
                }
                Some(b'$') if self.b.get(self.pos + 1) == Some(&b'"') => {
                    quoted = true;
                    self.pos += 1;
                    self.read_double_quoted_into(&mut text, &mut static_bash, depth)?;
                }
                Some(b'$') => {
                    let exp_start = self.pos;
                    if let Some(after) = self.src.get(self.pos + 1..) {
                        if after.starts_with("((") {
                            static_bash = false;
                            let consumed =
                                self.scan_balanced_arith(self.src, self.pos + 1, depth)?;
                            self.pos += 1 + consumed;
                            text.push_str(&self.src[exp_start..self.pos]);
                            continue;
                        }
                        if after.starts_with('(') {
                            static_bash = false;
                            let (sub, consumed) = balanced_parens(after)?;
                            let sub_cmds = scan_posix_nested(sub, self.dialect, depth + 1)?;
                            self.commands.extend(sub_cmds);
                            self.pos += 1 + consumed;
                            text.push_str(&self.src[exp_start..self.pos]);
                            continue;
                        }
                        if after.starts_with('{') {
                            static_bash = false;
                            let consumed = self.scan_param_expansion(after, depth)?;
                            self.pos += 1 + consumed;
                            text.push_str(&self.src[exp_start..self.pos]);
                            continue;
                        }
                        if after.starts_with('[') {
                            static_bash = false;
                            let consumed = scan_balanced_brackets(after)?;
                            self.pos += 1 + consumed;
                            text.push_str(&self.src[exp_start..self.pos]);
                            continue;
                        }
                        if after.starts_with(|c: char| {
                            c.is_ascii_alphanumeric()
                                || matches!(c, '_' | '@' | '*' | '#' | '?' | '$' | '!' | '-')
                        }) {
                            static_bash = false;
                        }
                    }
                    text.push('$');
                    self.pos += 1;
                }
                Some(b'`') => {
                    static_bash = false;
                    let (sub, consumed) = read_backtick(self.src, self.pos, false)?;
                    let sub_cmds = scan_posix_nested(&sub, self.dialect, depth + 1)?;
                    self.commands.extend(sub_cmds);
                    text.push_str(&self.src[self.pos..self.pos + consumed]);
                    self.pos += consumed;
                }
                Some(c) => {
                    if matches!(c, b'*' | b'?' | b'[' | b'{') {
                        static_bash = false;
                    }
                    let ch = self.rem().chars().next().unwrap_or('\0');
                    text.push(ch);
                    self.pos += ch.len_utf8();
                }
                None => break,
            }
        }

        let raw = self.src[start..self.pos].to_string();
        if text.is_empty() && !raw.is_empty() {
            text.clone_from(&raw);
        }
        Ok(RawToken {
            raw,
            text,
            start_in_res: start,
            end_in_res: self.pos,
            unquoted_tilde,
            quoted,
            static_bash,
        })
    }

    fn read_double_quoted_into(
        &mut self,
        out: &mut String,
        static_bash: &mut bool,
        depth: usize,
    ) -> Result<(), OpaqueReason> {
        self.pos += 1; // opening '"'
        while !self.at_eof() {
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let Some(next) = self.peek() else {
                        return Err(OpaqueReason::UnterminatedQuote);
                    };
                    if next == b'\n' {
                        self.pos += 1;
                        continue;
                    }
                    if matches!(next, b'$' | b'`' | b'"' | b'\\') {
                        out.push(if next == b'$' { '\0' } else { next as char });
                        self.pos += 1;
                    } else {
                        out.push('\\');
                        let ch = self.rem().chars().next().unwrap_or('\0');
                        out.push(ch);
                        self.pos += ch.len_utf8();
                    }
                }
                Some(b'$') => {
                    let exp_start = self.pos;
                    if let Some(after) = self.src.get(self.pos + 1..) {
                        if after.starts_with("((") {
                            *static_bash = false;
                            let consumed =
                                self.scan_balanced_arith(self.src, self.pos + 1, depth)?;
                            self.pos += 1 + consumed;
                            out.push_str(&self.src[exp_start..self.pos]);
                            continue;
                        }
                        if after.starts_with('(') {
                            *static_bash = false;
                            let (sub, consumed) = balanced_parens(after)?;
                            let sub_cmds = scan_posix_nested(sub, self.dialect, depth + 1)?;
                            self.commands.extend(sub_cmds);
                            self.pos += 1 + consumed;
                            out.push_str(&self.src[exp_start..self.pos]);
                            continue;
                        }
                        if after.starts_with('{') {
                            *static_bash = false;
                            let consumed = self.scan_param_expansion(after, depth)?;
                            self.pos += 1 + consumed;
                            out.push_str(&self.src[exp_start..self.pos]);
                            continue;
                        }
                        if after.starts_with(|c: char| {
                            c.is_ascii_alphanumeric()
                                || matches!(c, '_' | '@' | '*' | '#' | '?' | '$' | '!' | '-')
                        }) {
                            *static_bash = false;
                        }
                    }
                    out.push('$');
                    self.pos += 1;
                }
                Some(b'`') => {
                    *static_bash = false;
                    let (sub, consumed) = read_backtick(self.src, self.pos, true)?;
                    let sub_cmds = scan_posix_nested(&sub, self.dialect, depth + 1)?;
                    self.commands.extend(sub_cmds);
                    out.push_str(&self.src[self.pos..self.pos + consumed]);
                    self.pos += consumed;
                }
                Some(_) => {
                    let ch = self.rem().chars().next().unwrap_or('\0');
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
                None => break,
            }
        }
        Err(OpaqueReason::UnterminatedQuote)
    }

    fn read_ansi_c_quote(&self, out: &mut String) -> Result<usize, OpaqueReason> {
        let mut i = self.pos + 2;
        while i < self.b.len() {
            if self.b[i] == b'\'' {
                return Ok(i + 1);
            }
            if self.b[i] == b'\\' {
                i += 1;
                if i >= self.b.len() {
                    return Err(OpaqueReason::UnterminatedQuote);
                }
                let ch = self.src[i..].chars().next().unwrap_or('\0');
                match ch {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    _ => out.push(ch),
                }
                i += ch.len_utf8();
                continue;
            }
            let ch = self.src[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        Err(OpaqueReason::UnterminatedQuote)
    }
}

struct Separator {
    requires_rhs: bool,
    is_newline: bool,
}

impl Separator {
    const fn soft() -> Self {
        Self {
            requires_rhs: false,
            is_newline: false,
        }
    }

    const fn newline() -> Self {
        Self {
            requires_rhs: false,
            is_newline: true,
        }
    }

    const fn connector() -> Self {
        Self {
            requires_rhs: true,
            is_newline: false,
        }
    }
}

fn scan_posix_nested(
    input: &str,
    dialect: ShellDialect,
    depth: usize,
) -> Result<Vec<RawCommand>, OpaqueReason> {
    let mut p = Parser {
        src: input,
        b: input.as_bytes(),
        pos: 0,
        dialect,
        commands: Vec::new(),
        heredocs: Vec::new(),
        heredoc_owner: None,
    };
    p.parse_list(StopAt::Eof, depth)?;
    if !p.heredocs.is_empty() {
        return Err(OpaqueReason::Heredoc);
    }
    Ok(p.commands)
}

fn is_assignment_word(raw: &str) -> bool {
    let Some((lhs, _)) = raw.split_once('=') else {
        return false;
    };
    let name = lhs.strip_suffix('+').unwrap_or(lhs);
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn skip_double_quote(slice: &str, open_idx: usize) -> Result<usize, OpaqueReason> {
    let bytes = slice.as_bytes();
    let mut i = open_idx + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return Err(OpaqueReason::UnterminatedQuote);
            }
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Ok(i + 1);
        }
        i += 1;
    }
    Err(OpaqueReason::UnterminatedQuote)
}

/// Parse `(...)` starting at index 0 of `slice`; returns `(inner, total_consumed)`.
fn balanced_parens(slice: &str) -> Result<(&str, usize), OpaqueReason> {
    let bytes = slice.as_bytes();
    let mut i = 1usize;
    let mut depth = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if i + 1 >= bytes.len() {
                    return Err(OpaqueReason::UnterminatedEscape);
                }
                i += 2;
            }
            b'\'' => {
                let close = slice[i + 1..]
                    .find('\'')
                    .ok_or(OpaqueReason::UnterminatedQuote)?;
                i += 2 + close;
            }
            b'"' => {
                i = skip_double_quote(slice, i)?;
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((&slice[1..i], i + 1));
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    Err(OpaqueReason::CommandSubstitution)
}

fn scan_balanced_brackets(slice: &str) -> Result<usize, OpaqueReason> {
    let bytes = slice.as_bytes();
    let mut i = 1usize;
    let mut depth = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => i += 2,
            b'\'' => {
                let close = slice[i + 1..]
                    .find('\'')
                    .ok_or(OpaqueReason::UnterminatedQuote)?;
                i += 2 + close;
            }
            b'"' => i = skip_double_quote(slice, i)?,
            b'[' => {
                depth += 1;
                i += 1;
            }
            b']' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => i += 1,
        }
    }
    Err(OpaqueReason::InvalidStructure)
}

fn read_backtick(
    slice: &str,
    open_idx: usize,
    in_double_quotes: bool,
) -> Result<(String, usize), OpaqueReason> {
    let bytes = slice.as_bytes();
    let mut i = open_idx + 1;
    let mut inner = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return Err(OpaqueReason::UnterminatedQuote);
            }
            let ch = slice[i + 1..].chars().next().unwrap_or('\0');
            if matches!(ch, '$' | '`' | '\\') || (in_double_quotes && ch == '"') {
                inner.push(ch);
            } else {
                inner.push('\\');
                inner.push(ch);
            }
            i += 1 + ch.len_utf8();
            continue;
        }
        if bytes[i] == b'`' {
            return Ok((inner, (i + 1) - open_idx));
        }
        let ch = slice[i..].chars().next().unwrap_or('\0');
        inner.push(ch);
        i += ch.len_utf8();
    }
    Err(OpaqueReason::UnterminatedQuote)
}
