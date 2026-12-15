//! Utilidades: saneamento de strings vindas de firmware/disco (dados não confiáveis).

/// Remove caracteres de controle (evita injeção de sequências de escape no terminal
/// ou na interface), corta espaços e limita o tamanho.
pub fn sanitize_display(s: &str, max_chars: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max_chars).collect::<String>().trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_escape_sequences() {
        assert_eq!(sanitize_display("  Disco\x1b[31m X\u{7}\n ", 64), "Disco[31m X");
        assert_eq!(sanitize_display("abcdef", 3), "abc");
    }
}
