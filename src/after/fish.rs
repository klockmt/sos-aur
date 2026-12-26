//! `fish_variables` is rewritten whenever a prompt stores something, so only
//! what can run code is compared.

/// Variables fish runs code from, besides the exported ones.
const ACTING: [&str; 4] = [
    "fish_user_paths",
    "fish_function_path",
    "fish_complete_path",
    "fish_key_bindings",
];

/// Every line but the plain variables that only hold data. A line not
/// understood stays.
pub fn acting(text: &[u8]) -> Vec<u8> {
    let lines = text.split_inclusive(|byte| *byte == b'\n');
    lines
        .filter(|line| !only_holds_data(line))
        .flatten()
        .copied()
        .collect()
}

fn only_holds_data(line: &[u8]) -> bool {
    let Some(rest) = line.strip_prefix(b"SETUVAR ") else {
        return false;
    };
    let words: Vec<&[u8]> = rest.split(|byte| *byte == b' ').collect();
    let exported = words.iter().any(|word| *word == b"--export");
    let name = words.iter().find(|word| !word.starts_with(b"--"));
    let name = name.and_then(|word| word.split(|byte| *byte == b':').next());
    !exported && name.is_some_and(|name| !ACTING.iter().any(|acting| acting.as_bytes() == name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_what_can_run_code_and_what_it_does_not_know() {
        let kept = "# This file contains fish universal variable definitions.\n\
            SETUVAR fish_user_paths:/x\n\
            SETUVAR --export LD_PRELOAD:/x\n\
            SETUVAR --export --path A:/x\n\
            SETUVAR --path fish_function_path:/x\n\
            something new\n";
        let data = "SETUVAR _tide_prompt_42:abc\nSETUVAR --path dirs:/x\n";
        let both = format!("{data}{kept}{data}");
        assert_eq!(acting(both.as_bytes()), kept.as_bytes());
    }
}
