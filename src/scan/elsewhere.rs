//! What is known of a package the AUR does not have: no more than pacman's
//! database says.

use super::foreign::Installed;

const DAY: u64 = 86_400;

pub fn describe(package: &Installed) -> String {
    let from = match package.signed {
        true => "installed from a signed repository",
        false => "no signature: built here or installed from a file",
    };
    let built = package
        .built
        .map_or_else(String::new, |at| format!(", built {}", day(at)));
    let url = package.url.as_deref().unwrap_or("none");
    format!(
        "{} ({from}; packager {:?}{built}; url {url})",
        package.name, package.packager
    )
}

/// `YYYY-MM-DD` in UTC, by Howard Hinnant's days-from-civil, run backwards.
fn day(seconds: u64) -> String {
    let days = seconds / DAY + 719_468;
    let era = days / 146_097;
    let of_era = days - era * 146_097;
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_days() {
        assert_eq!(day(0), "1970-01-01");
        assert_eq!(day(1_780_963_200), "2026-06-09");
        assert_eq!(day(1_709_164_800), "2024-02-29");
    }

    #[test]
    fn says_how_it_came_to_be_installed() {
        let mut package = Installed {
            name: "x".into(),
            packager: "Unknown Packager".into(),
            built: Some(0),
            ..Installed::default()
        };
        let text = describe(&package);
        assert!(
            text.contains("no signature") && text.contains("1970-01-01"),
            "{text}"
        );
        package.signed = true;
        assert!(describe(&package).contains("signed repository"));
    }
}
