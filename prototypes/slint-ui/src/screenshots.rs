//! Headless screenshots with Slint's software renderer: no window, no GPU, deterministic.
//! Also shows that the UI can be rendered and checked in CI without a display.

use std::path::Path;
use std::rc::Rc;

use slint::Rgb8Pixel;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::{ComponentHandle, PhysicalSize, PlatformError};

use crate::{AppWindow, ConnState, Mock, Theme, ThemeMode};

struct Headless {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.window.clone())
    }
}

fn snapshot(
    window: &MinimalSoftwareWindow,
    size: PhysicalSize,
    path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    window.set_size(size);
    let (w, h) = (size.width as usize, size.height as usize);
    let mut buffer = vec![Rgb8Pixel::default(); w * h];
    // Let state animations (250 ms) finish so the picture shows the settled state.
    std::thread::sleep(std::time::Duration::from_millis(400));
    slint::platform::update_timers_and_animations();
    // Render twice: the first pass lays out after the resize, the second draws the final state.
    for _ in 0..2 {
        window.request_redraw();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut buffer, w);
        });
    }
    let file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut encoder = png::Encoder::new(file, size.width, size.height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header()?;
    let bytes: Vec<u8> = buffer.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
    writer.write_image_data(&bytes)?;
    Ok(())
}

pub fn render_all(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Headless {
        window: window.clone(),
    }))?;

    let app = AppWindow::new()?;
    crate::mock::install(&app, "ru");
    app.show()?;

    let wide = PhysicalSize::new(1100, 720);
    let narrow = PhysicalSize::new(390, 780);
    let shots: [(&str, ThemeMode, i32, bool, PhysicalSize); 8] = [
        ("vpn-dark-wide", ThemeMode::Dark, 0, true, wide),
        ("vpn-light-wide", ThemeMode::Light, 0, false, wide),
        ("vpn-dark-narrow", ThemeMode::Dark, 0, false, narrow),
        ("vpn-light-narrow", ThemeMode::Light, 0, true, narrow),
        ("tools-dark-wide", ThemeMode::Dark, 1, false, wide),
        ("tools-light-narrow", ThemeMode::Light, 1, false, narrow),
        ("settings-dark-wide", ThemeMode::Dark, 2, false, wide),
        ("settings-light-narrow", ThemeMode::Light, 2, false, narrow),
    ];
    for (name, mode, page, connected, size) in shots {
        app.global::<Theme>().set_mode(mode);
        app.set_page(page);
        let mock = app.global::<Mock>();
        mock.set_state(if connected {
            ConnState::Connected
        } else {
            ConnState::Disconnected
        });
        mock.set_elapsed(if connected { "00:42:17" } else { "00:00:00" }.into());
        mock.set_down(if connected { "3.4 MB/s" } else { "0 KB/s" }.into());
        mock.set_up(if connected { "212 KB/s" } else { "0 KB/s" }.into());
        let path = dir.join(format!("{name}.png"));
        snapshot(&window, size, &path)?;
        println!("{}", path.display());
    }
    Ok(())
}
