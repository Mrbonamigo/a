use std::io::{self, BufRead, Write};

fn main() {
    let locale = std::env::var("AIPC_LOCALE").unwrap_or_else(|_| "en-US".into());
    let mut session = aipl_lsp::LspSession::new(&locale);
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    while let Some(message) = read_message(&mut reader) {
        for response in session.handle_json(&message) {
            write!(
                writer,
                "Content-Length: {}\r\n\r\n{}",
                response.len(),
                response
            )
            .unwrap();
            writer.flush().unwrap();
        }
    }
}

fn read_message(reader: &mut impl BufRead) -> Option<String> {
    let mut content_length = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length:") {
            content_length = value.trim().parse::<usize>().ok();
        }
    }
    let length = content_length?;
    let mut buffer = vec![0; length];
    reader.read_exact(&mut buffer).ok()?;
    String::from_utf8(buffer).ok()
}
