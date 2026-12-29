pub fn decode_double(inner: &str) -> String {
    let mut decoded = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\\' => match chars.next() {
                Some('n') => decoded.push('\n'),
                Some('t') | Some('\t') => decoded.push('\t'),
                Some('r') => decoded.push('\r'),
                Some('0') => decoded.push('\0'),
                Some('a') => decoded.push('\u{7}'),
                Some('b') => decoded.push('\u{8}'),
                Some('e') => decoded.push('\u{1b}'),
                Some('f') => decoded.push('\u{c}'),
                Some('v') => decoded.push('\u{b}'),
                Some('N') => decoded.push('\u{85}'),
                Some('_') => decoded.push('\u{a0}'),
                Some('L') => decoded.push('\u{2028}'),
                Some('P') => decoded.push('\u{2029}'),
                Some('x') => decoded.extend(hex_char(&mut chars, 2)),
                Some('u') => decoded.extend(hex_char(&mut chars, 4)),
                Some('U') => decoded.extend(hex_char(&mut chars, 8)),
                Some('\r') | Some('\n') => {
                    while chars.peek().is_some_and(|next| matches!(next, '\n' | ' ' | '\t')) {
                        chars.next();
                    }
                }
                Some(other) => decoded.push(other),
                None => decoded.push('\\'),
            },
            '\r' | '\n' => {
                while decoded.ends_with([' ', '\t']) {
                    decoded.pop();
                }
                let mut breaks = 0;
                loop {
                    while chars.peek().is_some_and(|next| matches!(next, ' ' | '\t' | '\r')) {
                        chars.next();
                    }
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                        breaks += 1;
                    } else {
                        break;
                    }
                }
                if breaks == 0 {
                    decoded.push(' ');
                } else {
                    decoded.push_str(&"\n".repeat(breaks));
                }
            }
            other => decoded.push(other),
        }
    }
    decoded
}

fn hex_char(chars: &mut std::iter::Peekable<std::str::Chars>, digits: usize) -> Option<char> {
    let code: String = (0..digits).filter_map(|_| chars.next()).collect();
    u32::from_str_radix(&code, 16).ok().and_then(char::from_u32)
}

pub fn decode_single(inner: &str) -> String {
    fold(inner).replace("''", "'")
}

pub fn fold(raw: &str) -> String {
    if !raw.contains('\n') {
        return raw.to_string();
    }
    let lines: Vec<&str> = raw.split('\n').map(|line| line.trim_end_matches('\r')).collect();
    let mut folded = String::new();
    let mut breaks = 0;
    for (index, line) in lines.iter().enumerate() {
        let piece = match index {
            0 => line.trim_end(),
            _ if index + 1 == lines.len() => line.trim_start(),
            _ => line.trim(),
        };
        if index > 0 {
            if piece.is_empty() && index + 1 != lines.len() {
                breaks += 1;
                continue;
            }
            if breaks > 0 {
                folded.push_str(&"\n".repeat(breaks));
                breaks = 0;
            } else {
                folded.push(' ');
            }
        }
        folded.push_str(piece);
    }
    folded
}

pub fn fold_block(lines: &[&str]) -> String {
    let mut folded = String::new();
    let mut breaks = 0;
    let mut started = false;
    for line in lines {
        if line.is_empty() {
            breaks += 1;
            continue;
        }
        if started {
            if breaks > 0 {
                folded.push_str(&"\n".repeat(breaks));
            } else {
                folded.push(' ');
            }
        }
        folded.push_str(line);
        breaks = 0;
        started = true;
    }
    folded
}
