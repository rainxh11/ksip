//! Compact ASCII rendition sampled from `assets/logo.png`.
use std::io::IsTerminal;

// Each cell is a sampled pixel, reduced to the artwork's main colors. Keeping
// the cells in the binary avoids an image decoder or an external runtime file.
const PIXELS: &[&str] = &[
    "       DDDDDDDDDD",
    "        DDDDTTTTTTTTTTT",
    "    DDDDTTTTTDDDDDDDDDDTTT",
    "  DDDDTDDDDDDOOOOOOBBGWBBBBDGGG",
    "D   DDDDDDOOOOOOOOOOOBBOOOBBBBBBBBBBBBBBBBBBBBD",
    "  DDDDDDDDDWWWWWWWWWWWWO",
    "  DD DDDWWWWWWWWDOOOO          TTTTTTTTTTTTTTTD",
    "    DDTWWWWDDDDGOOO          TTTTTTTTTTTTDDDD",
    "    DWWTDDDDDTOOOO        TTTTTTTTTTDDDDDDD",
    "    DDDDDDDTTOOOOO      TTTTTTDDDDDDDDDDD",
    "    DDDDTTTTTOOOOO    TTTTTTTTTTTTTTTDD",
    "    DDDTTTTTOOOOOO  TTTTTTTTTTTDDDDDD",
    "    DDTTTTTOOOOOOOTTTTTDDDDDDDDDDDD",
    "    DTTTTDOOOOOOTTTTTTTTTTTTTTDDD",
    "    DTTTDDOOOOTTTTTTTDDDDDDDDDD",
    "    TTDDDOOOOTTDDDDDDDDDDDDDD",
    "    TDDDOOOOOOOO OOOOOOOOOOOOO",
    "    DDDOOOOOOOOO  OOOOOOOOOOOOOO",
    "    DDOOOOOOOOOO    OOOOOOOOOOOOOO",
    "    DOOOOOOOOOOO      OOOOOOOOOOOOOO",
    "    DOOOOOOOOOOO       OOOOOOOOOOOOOOO",
    "    OOOOOOOOOOOO         OOOOOOOOOOOOOOO",
    "    OOOOOOOOOOOO          OOOOOOOOOOOOOOOO",
    "    OOOOOOOOOOOO            OOOOOOOOOOOOOOOOO",
];

fn render(ansi: bool) -> String {
    let mut output = String::new();
    for row in PIXELS {
        let mut previous = ' ';
        for cell in row.chars() {
            if ansi && cell != previous {
                output.push_str(match cell {
                    'D' => "\x1b[38;2;0;86;86m",
                    'T' => "\x1b[38;2;0;190;185m",
                    'O' => "\x1b[38;2;255;125;0m",
                    'W' => "\x1b[38;2;250;240;220m",
                    'G' => "\x1b[38;2;135;135;135m",
                    'B' => "\x1b[38;2;95;95;95m",
                    _ => "\x1b[0m",
                });
            }
            output.push(match cell {
                'D' => ':',
                'T' => '#',
                'O' => '@',
                'W' => '*',
                'G' => '=',
                'B' => '.',
                _ => ' ',
            });
            previous = cell;
        }
        if ansi && previous != ' ' {
            output.push_str("\x1b[0m");
        }
        output.push('\n');
    }
    output.push_str("    KSIP\n");
    output
}

pub(crate) fn print() {
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
    let ansi = !no_color
        && match std::env::var("KSIP_LOG_COLOR").as_deref() {
            Ok("always") => true,
            Ok("never") => false,
            _ => std::io::stderr().is_terminal(),
        };
    eprint!("{}", render(ansi));
}

#[cfg(test)]
mod tests {
    use super::render;

    #[test]
    fn logo_has_bounded_plain_and_colored_renderings() {
        let plain = render(false);
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains("KSIP"));
        assert_eq!(plain.lines().count(), 25);
        assert!(plain.lines().all(|line| line.len() <= 48));
        let colored = render(true);
        assert!(colored.contains("\x1b[38;2;0;190;185m"));
        assert!(colored.contains("\x1b[38;2;255;125;0m"));
    }
}
