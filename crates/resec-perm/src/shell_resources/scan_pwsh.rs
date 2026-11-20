//! PowerShell command scanner for [`super`].

use super::{OpaqueReason, RawCommand, RawToken, MAX_NESTING_DEPTH};
pub fn scan_pwsh(input: &str) -> Result<Vec<RawCommand>, OpaqueReason> {
    scan_pwsh_inner(input, 0)
}

fn scan_pwsh_inner(input: &str, depth: usize) -> Result<Vec<RawCommand>, OpaqueReason> {
    if depth > MAX_NESTING_DEPTH {
        return Err(OpaqueReason::CommandSubstitution);
    }
    let mut p = PwshParser {
        src: input,
        b: input.as_bytes(),
        pos: 0,
        commands: Vec::new(),
    };
    p.parse_statements(None, depth)?;
    Ok(p.commands)
}

struct PwshParser<'a> {
    src: &'a str,
    b: &'a [u8],
    pos: usize,
    commands: Vec<RawCommand>,
}

impl<'a> PwshParser<'a> {
    fn at_eof(&self) -> bool {
        self.pos >= self.b.len()
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn rem(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_trivia(&mut self, keep_newline: bool) -> Result<(), OpaqueReason> {
        loop {
            while let Some(c) = self.peek() {
                if matches!(c, b' ' | b'\t') || (!keep_newline && matches!(c, b'\n' | b'\r')) {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.rem().starts_with("`\r\n") {
                self.pos += 3;
                continue;
            }
            if self.rem().starts_with("`\n") {
                self.pos += 2;
                continue;
            }
            if self.rem().starts_with("<#") {
                let close = self
                    .rem()
                    .find("#>")
                    .ok_or(OpaqueReason::InvalidStructure)?;
                self.pos += close + 2;
                continue;
            }
            if self.peek() == Some(b'#') {
                while let Some(c) = self.peek() {
                    if c == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_statements(
        &mut self,
        stop_brace: Option<u8>,
        depth: usize,
    ) -> Result<(), OpaqueReason> {
        if depth > MAX_NESTING_DEPTH {
            return Err(OpaqueReason::CommandSubstitution);
        }
        loop {
            self.skip_trivia(false)?;
            while self.peek() == Some(b';') {
                self.pos += 1;
                self.skip_trivia(false)?;
            }
            if self.at_eof() || stop_brace.is_some_and(|s| self.peek() == Some(s)) {
                return Ok(());
            }
            if matches!(self.peek(), Some(b'|' | b'}' | b')')) {
                return Err(OpaqueReason::InvalidStructure);
            }

            self.parse_one_command(depth)?;
            self.skip_trivia(true)?;

            let rem = self.rem();
            if rem.starts_with("&&") || rem.starts_with("||") {
                self.pos += 2;
                self.skip_trivia(false)?;
                if self.at_eof() || stop_brace.is_some_and(|s| self.peek() == Some(s)) {
                    return Err(OpaqueReason::InvalidStructure);
                }
            } else if self.peek() == Some(b'|') {
                self.pos += 1;
                self.skip_trivia(false)?;
                if self.at_eof() || stop_brace.is_some_and(|s| self.peek() == Some(s)) {
                    return Err(OpaqueReason::InvalidStructure);
                }
            } else if matches!(self.peek(), Some(b';' | b'\n' | b'\r')) {
                self.pos += 1;
            } else if stop_brace.is_some_and(|s| self.peek() == Some(s)) || self.at_eof() {
                return Ok(());
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn parse_one_command(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        self.skip_trivia(true)?;
        let start = self.pos;

        // Control keywords & function definitions
        if let Some(kw) = self.peek_ident_lower() {
            if matches!(kw.as_str(), "if" | "elseif" | "else") {
                return self.parse_pwsh_if(depth);
            }
            if matches!(kw.as_str(), "foreach" | "while" | "for" | "switch") {
                return self.parse_pwsh_loop_or_switch(kw.len(), depth);
            }
            if matches!(kw.as_str(), "function" | "filter") {
                return self.parse_pwsh_function(kw.len(), depth);
            }
        }

        if self.peek() == Some(b'{') {
            return self.parse_scriptblock(depth);
        }

        let insert_idx = self.commands.len();
        let mut tokens: Vec<RawToken> = Vec::new();
        let mut end = start;
        let mut is_assignment = false;

        loop {
            self.skip_trivia(true)?;
            if self.at_eof()
                || matches!(self.peek(), Some(b';' | b'\n' | b'\r' | b'|' | b'}' | b')'))
                || self.rem().starts_with("&&")
                || self.rem().starts_with("||")
            {
                break;
            }
            if self.peek() == Some(b'{') {
                // Command takes a scriptblock (e.g. `ForEach-Object { ... }`): scan inside
                // AND preserve it as a token on the outer command.
                let b_start = self.pos;
                self.parse_scriptblock(depth)?;
                let raw = self.src[b_start..self.pos].to_string();
                tokens.push(RawToken {
                    raw: raw.clone(),
                    text: raw,
                    start_in_res: b_start - start,
                    end_in_res: self.pos - start,
                    unquoted_tilde: false,
                    quoted: false,
                    static_bash: false,
                });
                end = self.pos;
                continue;
            }
            // Redirect operators in PowerShell
            if self.rem().starts_with(">>") || matches!(self.peek(), Some(b'>' | b'<')) {
                self.pos += if self.rem().starts_with(">>") { 2 } else { 1 };
                if self.peek() == Some(b'&')
                    && self.b.get(self.pos + 1).is_some_and(u8::is_ascii_digit)
                {
                    self.pos += 2;
                    end = self.pos;
                    continue;
                }
                self.skip_trivia(true)?;
                if self.at_eof()
                    || matches!(self.peek(), Some(b';' | b'\n' | b'\r' | b'|' | b'}' | b')'))
                    || self.rem().starts_with("&&")
                    || self.rem().starts_with("||")
                {
                    return Err(OpaqueReason::InvalidRedirect);
                }
                let _ = self.read_pwsh_token(start, depth)?;
                end = self.pos;
                continue;
            }

            // Method/static call `[Type]::Method(args)` or `$obj.Method(args)`
            if tokens.is_empty() {
                if let Some(call_tok) = self.try_read_method_call(start, depth)? {
                    end = self.pos;
                    tokens.push(call_tok);
                    continue;
                }
            }

            let tok = self.read_pwsh_token(start, depth)?;
            end = self.pos;
            if tokens.len() == 1 && tokens[0].raw.starts_with('$') && tok.raw == "=" {
                is_assignment = true;
            }
            tokens.push(tok);
        }

        let min_end = tokens.last().map_or(start, |t| start + t.end_in_res);
        while end > min_end && matches!(self.b.get(end - 1), Some(b' ' | b'\t' | b'\r')) {
            end -= 1;
        }
        if tokens.is_empty() || is_assignment {
            return Ok(());
        }

        let resource = self.src[start..end].to_string();
        self.commands.insert(
            insert_idx,
            RawCommand {
                resource,
                tokens,
                declaration: false,
                has_prefix_or_redirect: false,
                has_env_prefix: false,
                command_start_in_res: None,
                redirect_prefix_end: None,
                redirect_word_count: None,
                start_byte: start,
                end_byte: end,
            },
        );
        Ok(())
    }

    fn peek_ident_lower(&self) -> Option<String> {
        let rem = self.rem();
        let len = rem
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
            .count();
        if len == 0 {
            return None;
        }
        let after = rem.as_bytes().get(len).copied();
        after
            .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'(' | b'{'))
            .then(|| rem[..len].to_ascii_lowercase())
    }

    fn parse_pwsh_if(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        while let Some(kw) = self.peek_ident_lower() {
            if kw == "if" || kw == "elseif" {
                self.pos += kw.len();
                self.skip_trivia(false)?;
                if self.peek() == Some(b'(') {
                    self.scan_pwsh_parens(depth)?;
                }
                self.skip_trivia(false)?;
                if self.peek() == Some(b'{') {
                    self.parse_scriptblock(depth)?;
                }
                self.skip_trivia(false)?;
            } else if kw == "else" {
                self.pos += 4;
                self.skip_trivia(false)?;
                if self.peek() == Some(b'{') {
                    self.parse_scriptblock(depth)?;
                }
                break;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_pwsh_loop_or_switch(
        &mut self,
        kw_len: usize,
        depth: usize,
    ) -> Result<(), OpaqueReason> {
        self.pos += kw_len;
        self.skip_trivia(false)?;
        if self.peek() == Some(b'(') {
            self.scan_pwsh_parens(depth)?;
        }
        self.skip_trivia(false)?;
        if self.peek() == Some(b'{') {
            self.parse_scriptblock(depth)?;
        }
        Ok(())
    }

    fn parse_pwsh_function(&mut self, kw_len: usize, depth: usize) -> Result<(), OpaqueReason> {
        self.pos += kw_len;
        self.skip_trivia(false)?;
        while !self.at_eof()
            && !matches!(
                self.peek(),
                Some(b'{' | b'(' | b' ' | b'\t' | b'\n' | b'\r')
            )
        {
            self.pos += 1;
        }
        self.skip_trivia(false)?;
        if self.peek() == Some(b'(') {
            self.scan_pwsh_parens(depth)?;
            self.skip_trivia(false)?;
        }
        if self.peek() == Some(b'{') {
            self.parse_scriptblock(depth)?;
        }
        Ok(())
    }

    fn parse_scriptblock(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        self.pos += 1; // '{'
        self.parse_statements(Some(b'}'), depth + 1)?;
        if self.peek() != Some(b'}') {
            return Err(OpaqueReason::InvalidStructure);
        }
        self.pos += 1;
        Ok(())
    }

    fn scan_pwsh_parens(&mut self, depth: usize) -> Result<(), OpaqueReason> {
        if depth > MAX_NESTING_DEPTH {
            return Err(OpaqueReason::CommandSubstitution);
        }
        self.pos += 1; // '('
        let mut paren = 1usize;
        while !self.at_eof() {
            match self.peek() {
                Some(b'`') => {
                    self.pos += 1;
                    if let Some(ch) = self.rem().chars().next() {
                        self.pos += ch.len_utf8();
                    }
                }
                Some(b'\'') => {
                    let mut dummy = String::new();
                    self.read_single_quote(&mut dummy)?;
                }
                Some(b'"') => {
                    let mut dummy = String::new();
                    self.read_double_quote(&mut dummy, depth)?;
                }
                Some(b'$') if self.rem().starts_with("$(") => {
                    self.pos += 2;
                    self.parse_statements(Some(b')'), depth + 1)?;
                    if self.peek() != Some(b')') {
                        return Err(OpaqueReason::InvalidStructure);
                    }
                    self.pos += 1;
                }
                Some(b'(') => {
                    paren += 1;
                    self.pos += 1;
                }
                Some(b')') => {
                    paren -= 1;
                    self.pos += 1;
                    if paren == 0 {
                        return Ok(());
                    }
                }
                Some(_) => self.pos += 1,
                None => break,
            }
        }
        Err(OpaqueReason::InvalidStructure)
    }

    fn try_read_method_call(
        &mut self,
        cmd_start: usize,
        depth: usize,
    ) -> Result<Option<RawToken>, OpaqueReason> {
        let save = self.pos;
        // Scan up to '(' on non-whitespace method target `[Type]::Method(` or `$obj.Method(`
        while !self.at_eof()
            && !matches!(
                self.peek(),
                Some(b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'(' | b')' | b'}')
            )
        {
            self.pos += 1;
        }
        let head_end = self.pos;
        let raw_head = &self.src[save..head_end];
        if self.peek() == Some(b'(') && (raw_head.contains("::") || raw_head.contains('.')) {
            self.scan_pwsh_parens(depth)?;
            return Ok(Some(RawToken {
                raw: raw_head.to_string(),
                text: raw_head.to_string(),
                start_in_res: save - cmd_start,
                end_in_res: head_end - cmd_start,
                unquoted_tilde: false,
                quoted: false,
                static_bash: false,
            }));
        }
        self.pos = save;
        Ok(None)
    }

    fn read_pwsh_token(
        &mut self,
        cmd_start: usize,
        depth: usize,
    ) -> Result<RawToken, OpaqueReason> {
        let start = self.pos;
        let mut text = String::new();
        let mut quoted = false;

        // Here-string @'...\n'@ or @"...\n"@
        if self.rem().starts_with("@'\n") || self.rem().starts_with("@'\r\n") {
            return self.read_herestring(start, cmd_start, false, depth);
        }
        if self.rem().starts_with("@\"\n") || self.rem().starts_with("@\"\r\n") {
            return self.read_herestring(start, cmd_start, true, depth);
        }

        while !self.at_eof()
            && !matches!(
                self.peek(),
                Some(b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'{' | b'}' | b')' | b'>' | b'<')
            )
        {
            if self.rem().starts_with("&&") {
                break;
            }
            match self.peek() {
                Some(b'`') => {
                    self.pos += 1;
                    let Some(next) = self.peek() else {
                        return Err(OpaqueReason::UnterminatedEscape);
                    };
                    if next == b'\n' || (next == b'\r' && self.b.get(self.pos + 1) == Some(&b'\n'))
                    {
                        break;
                    }
                    let ch = self.rem().chars().next().unwrap_or('\0');
                    if ch == '$' {
                        text.push('\0');
                    } else {
                        text.push(ch);
                    }
                    self.pos += ch.len_utf8();
                }
                Some(b'\'') => {
                    quoted = true;
                    self.read_single_quote(&mut text)?;
                }
                Some(b'"') => {
                    quoted = true;
                    self.read_double_quote(&mut text, depth)?;
                }
                Some(b'$' | b'@') if self.b.get(self.pos + 1) == Some(&b'(') => {
                    let sub_start = self.pos;
                    self.pos += 2;
                    self.parse_statements(Some(b')'), depth + 1)?;
                    if self.peek() != Some(b')') {
                        return Err(OpaqueReason::InvalidStructure);
                    }
                    self.pos += 1;
                    text.push_str(&self.src[sub_start..self.pos]);
                }
                Some(b'(') => {
                    let p_start = self.pos;
                    self.scan_pwsh_parens(depth)?;
                    text.push_str(&self.src[p_start..self.pos]);
                }
                Some(_) => {
                    let ch = self.rem().chars().next().unwrap_or('\0');
                    text.push(ch);
                    self.pos += ch.len_utf8();
                }
                None => break,
            }
        }

        let raw = self.src[start..self.pos].to_string();
        Ok(RawToken {
            raw,
            text,
            start_in_res: start - cmd_start,
            end_in_res: self.pos - cmd_start,
            unquoted_tilde: false,
            quoted,
            static_bash: false,
        })
    }

    fn read_herestring(
        &mut self,
        start: usize,
        cmd_start: usize,
        double: bool,
        depth: usize,
    ) -> Result<RawToken, OpaqueReason> {
        self.pos += 2; // @' or @"
        let body_start = self.pos;
        let term = if double { "\"@" } else { "'@" };
        while self.pos < self.b.len() {
            if let Some(nl) = self.src[self.pos..].find('\n') {
                let next_line = self.pos + nl + 1;
                if self.src[next_line..].starts_with(term) {
                    let body = &self.src[body_start..next_line];
                    if double && body.contains("$(") {
                        let sub = scan_pwsh_inner_exprs(body, depth + 1)?;
                        self.commands.extend(sub);
                    }
                    self.pos = next_line + 2;
                    let raw = self.src[start..self.pos].to_string();
                    return Ok(RawToken {
                        raw,
                        text: body.to_string(),
                        start_in_res: start - cmd_start,
                        end_in_res: self.pos - cmd_start,
                        unquoted_tilde: false,
                        quoted: true,
                        static_bash: false,
                    });
                }
                self.pos = next_line;
            } else {
                break;
            }
        }
        Err(OpaqueReason::UnterminatedQuote)
    }

    fn read_single_quote(&mut self, out: &mut String) -> Result<(), OpaqueReason> {
        self.pos += 1;
        while !self.at_eof() {
            if self.peek() == Some(b'\'') {
                self.pos += 1;
                if self.peek() == Some(b'\'') {
                    out.push('\'');
                    self.pos += 1;
                    continue;
                }
                return Ok(());
            }
            let ch = self.rem().chars().next().unwrap_or('\0');
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(OpaqueReason::UnterminatedQuote)
    }

    fn read_double_quote(&mut self, out: &mut String, depth: usize) -> Result<(), OpaqueReason> {
        self.pos += 1;
        while !self.at_eof() {
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    if self.peek() == Some(b'"') {
                        out.push('"');
                        self.pos += 1;
                        continue;
                    }
                    return Ok(());
                }
                Some(b'`') => {
                    self.pos += 1;
                    let Some(next) = self.peek() else {
                        return Err(OpaqueReason::UnterminatedQuote);
                    };
                    let ch = self.rem().chars().next().unwrap_or('\0');
                    if ch == '$' {
                        out.push('\0');
                    } else {
                        out.push(ch);
                    }
                    let _ = next;
                    self.pos += ch.len_utf8();
                }
                Some(b'$') if self.rem().starts_with("$(") => {
                    let sub_start = self.pos;
                    self.pos += 2;
                    self.parse_statements(Some(b')'), depth + 1)?;
                    if self.peek() != Some(b')') {
                        return Err(OpaqueReason::InvalidStructure);
                    }
                    self.pos += 1;
                    out.push_str(&self.src[sub_start..self.pos]);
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
}

fn scan_pwsh_inner_exprs(body: &str, depth: usize) -> Result<Vec<RawCommand>, OpaqueReason> {
    if depth > MAX_NESTING_DEPTH {
        return Err(OpaqueReason::CommandSubstitution);
    }
    let mut out = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'$' && bytes[i + 1] == b'(' {
            let mut p = PwshParser {
                src: body,
                b: bytes,
                pos: i + 2,
                commands: Vec::new(),
            };
            p.parse_statements(Some(b')'), depth)?;
            if p.peek() != Some(b')') {
                return Err(OpaqueReason::InvalidStructure);
            }
            out.extend(p.commands);
            i = p.pos + 1;
            continue;
        }
        i += 1;
    }
    Ok(out)
}
