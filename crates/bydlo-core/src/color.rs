//! Accent colours: any `#RRGGBB` seed, adjusted until text drawn in it meets
//! WCAG AA contrast (4.5:1) on every light and dark surface of the app.
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    /// `#RRGGBB`, `#RGB`, with or without `#`, any case.
    pub fn parse(text: &str) -> Option<Self> {
        let hex = text.trim();
        let hex = hex.strip_prefix('#').unwrap_or(hex);
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let digit = |i: usize| u8::from_str_radix(&hex[i..=i], 16).ok();
        let pair = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).ok();
        match hex.len() {
            3 => Some(Self(digit(0)? * 17, digit(1)? * 17, digit(2)? * 17)),
            6 => Some(Self(pair(0)?, pair(2)?, pair(4)?)),
            _ => None,
        }
    }

    /// WCAG relative luminance.
    pub fn luminance(self) -> f64 {
        let channel = |c: u8| {
            let c = f64::from(c) / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(self.0) + 0.7152 * channel(self.1) + 0.0722 * channel(self.2)
    }

    /// Straight mix in sRGB: `t = 0` keeps `self`, `t = 1` gives `other`.
    fn mix(self, other: Self, t: f64) -> Self {
        let m = |a: u8, b: u8| (f64::from(a) + (f64::from(b) - f64::from(a)) * t).round() as u8;
        Self(m(self.0, other.0), m(self.1, other.1), m(self.2, other.2))
    }
}

impl fmt::Display for Rgb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{:02x}{:02x}{:02x}", self.0, self.1, self.2)
    }
}

/// WCAG contrast ratio, 1 to 21.
pub fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (a, b) = (a.luminance(), b.luminance());
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// AA for normal text.
pub const AA: f64 = 4.5;

/// Window surfaces of the app: plain and tinted, light and dark
/// (`canvas` in `apps/bydlo/desktop.slint`).
pub const LIGHT_SURFACES: [Rgb; 2] = [Rgb(0xfa, 0xfa, 0xfa), Rgb(0xed, 0xf2, 0xfa)];
pub const DARK_SURFACES: [Rgb; 2] = [Rgb(0x10, 0x10, 0x13), Rgb(0x10, 0x14, 0x1d)];

/// The accent as drawn in each theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccentPalette {
    /// Text and controls on light surfaces; also the track behind a white
    /// switch knob in both themes.
    pub light: Rgb,
    /// Text and highlights on dark surfaces.
    pub dark: Rgb,
}

/// Built-in choices. The first three are the original accents with their
/// hand-tuned dark variants.
pub const PRESETS: [(Rgb, Rgb); 6] = [
    (Rgb(0x6d, 0x50, 0xcf), Rgb(0xb2, 0x9b, 0xff)),
    (Rgb(0x08, 0x72, 0x5f), Rgb(0x71, 0xcf, 0xb7)),
    (Rgb(0x95, 0x45, 0x23), Rgb(0xea, 0xb2, 0x93)),
    (Rgb(0x1d, 0x64, 0xd8), Rgb(0x8f, 0xb8, 0xff)),
    (Rgb(0xb8, 0x2b, 0x66), Rgb(0xff, 0x9c, 0xc4)),
    (Rgb(0x4b, 0x55, 0x63), Rgb(0xb6, 0xbf, 0xcc)),
];

fn readable(color: Rgb, surfaces: &[Rgb]) -> bool {
    surfaces.iter().all(|&s| contrast(color, s) >= AA)
}

/// The closest colour to `seed` towards `target` that is readable on every surface.
fn adjust(seed: Rgb, target: Rgb, surfaces: &[Rgb]) -> Rgb {
    (0..=100)
        .map(|step| seed.mix(target, f64::from(step) / 100.0))
        .find(|&c| readable(c, surfaces))
        .unwrap_or(target)
}

/// Keeps the hue of any seed and only moves its lightness as far as needed.
pub fn palette(seed: Rgb) -> AccentPalette {
    if let Some(&(_, dark)) = PRESETS.iter().find(|(s, _)| *s == seed) {
        return AccentPalette { light: seed, dark };
    }
    AccentPalette {
        light: adjust(seed, Rgb(0, 0, 0), &LIGHT_SURFACES),
        dark: adjust(seed, Rgb(255, 255, 255), &DARK_SURFACES),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_forms_are_accepted_and_others_refused() {
        assert_eq!(Rgb::parse("#1B6EF3"), Some(Rgb(0x1b, 0x6e, 0xf3)));
        assert_eq!(Rgb::parse(" 1b6ef3 "), Some(Rgb(0x1b, 0x6e, 0xf3)));
        assert_eq!(Rgb::parse("#abc"), Some(Rgb(0xaa, 0xbb, 0xcc)));
        for bad in [
            "", "#", "#12", "#1234", "#12345g", "#1234567", "red", "+1b6ef3", "#ббб",
        ] {
            assert_eq!(Rgb::parse(bad), None, "{bad}");
        }
        assert_eq!(Rgb(0x1b, 0x6e, 0xf3).to_string(), "#1b6ef3");
        assert_eq!(Rgb::parse(&Rgb(1, 2, 3).to_string()), Some(Rgb(1, 2, 3)));
    }

    #[test]
    fn contrast_matches_wcag_reference_values() {
        let white = Rgb(255, 255, 255);
        assert!((contrast(Rgb(0, 0, 0), white) - 21.0).abs() < 1e-9);
        assert!((contrast(white, white) - 1.0).abs() < 1e-9);
        // #767676 on white is the classic 4.54:1 grey.
        assert!((contrast(Rgb(0x76, 0x76, 0x76), white) - 4.54).abs() < 0.01);
    }

    #[test]
    fn every_seed_becomes_readable_in_both_themes() {
        let mut seeds: Vec<Rgb> = PRESETS.iter().map(|p| p.0).collect();
        seeds.extend([
            Rgb(0, 0, 0),
            Rgb(255, 255, 255),
            Rgb(255, 255, 0),
            Rgb(0, 255, 255),
            Rgb(255, 0, 0),
            Rgb(0, 0, 255),
            Rgb(0x80, 0x80, 0x80),
        ]);
        for r in (0..=255).step_by(51) {
            for g in (0..=255).step_by(51) {
                for b in (0..=255).step_by(51) {
                    seeds.push(Rgb(r, g, b));
                }
            }
        }
        for seed in seeds {
            let p = palette(seed);
            assert!(
                readable(p.light, &LIGHT_SURFACES),
                "{seed} light {}",
                p.light
            );
            assert!(readable(p.dark, &DARK_SURFACES), "{seed} dark {}", p.dark);
            // A white switch knob stays visible on the track (WCAG 1.4.11).
            assert!(contrast(p.light, Rgb(255, 255, 255)) >= 3.0, "{seed}");
        }
    }

    #[test]
    fn readable_seeds_and_presets_are_kept() {
        for (seed, dark) in PRESETS {
            assert_eq!(palette(seed), AccentPalette { light: seed, dark });
        }
        let blue = Rgb(0x1b, 0x4e, 0xb3);
        assert_eq!(palette(blue).light, blue);
        // A pale seed is darkened for light themes but keeps its hue family.
        let yellow = palette(Rgb(255, 255, 0)).light;
        assert!(yellow.0 == yellow.1 && yellow.2 == 0, "{yellow}");
    }
}
