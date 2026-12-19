/// Case-insensitive wildcard match supporting `*` (any run of characters) and `?` (one character).
pub fn wildcard_match(input: &str, pattern: &str) -> bool {
    let input: Vec<char> = input.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    let (mut star_i, mut star_j): (isize, isize) = (-1, -1);

    while i < input.len() {
        if j < pattern.len()
            && (pattern[j].to_lowercase().eq(input[i].to_lowercase()) || pattern[j] == '?')
        {
            i += 1;
            j += 1;
        } else if j < pattern.len() && pattern[j] == '*' {
            star_i = i as isize;
            star_j = j as isize;
            j += 1;
        } else if star_j >= 0 {
            star_i += 1;
            i = star_i as usize;
            j = (star_j + 1) as usize;
        } else {
            return false;
        }
    }

    while j < pattern.len() && pattern[j] == '*' {
        j += 1;
    }
    j == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_wildcards() {
        assert!(wildcard_match(r"C:\Program Files\Steam\steam.exe", r"C:\Program Files\*\steam.exe"));
        assert!(wildcard_match("Steam.exe", "steam.???"));
        assert!(!wildcard_match("steam.exe", "zoom*"));
        assert!(wildcard_match("anything", "*"));
        assert!(wildcard_match("abc", "a**c"));
    }
}
