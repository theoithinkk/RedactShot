//! RGB and greyscale images with just the operations RedactShot needs.
//!
//! Resizing follows Pillow's fixed-point algorithm exactly. The OCR passes were tuned on images scaled
//! that way, and the engine reacts to small differences in the pixels.
use crate::PxBox;

#[derive(Clone, Debug, PartialEq)]
pub struct Image {
    pub w: i32,
    pub h: i32,
    /// RGB, 3 bytes per pixel, top row first, no padding.
    pub data: Vec<u8>,
}

impl Image {
    pub fn new(w: i32, h: i32, color: [u8; 3]) -> Self {
        Self { w, h, data: color.repeat(w as usize * h as usize) }
    }

    pub fn size(&self) -> (i32, i32) {
        (self.w, self.h)
    }

    pub fn pixel(&self, x: i32, y: i32) -> [u8; 3] {
        let at = (y as usize * self.w as usize + x as usize) * 3;
        [self.data[at], self.data[at + 1], self.data[at + 2]]
    }

    /// Fill a rectangle, x1 and y1 included, clipped to the image.
    pub fn fill(&mut self, (x0, y0, x1, y1): PxBox, color: [u8; 3]) {
        let (x0, x1) = (x0.max(0) as usize, (x1 + 1).clamp(0, self.w) as usize);
        if x0 >= x1 {
            return;
        }
        for y in y0.max(0)..(y1 + 1).min(self.h) {
            let row = y as usize * self.w as usize;
            for pixel in self.data[(row + x0) * 3..(row + x1) * 3].chunks_exact_mut(3) {
                pixel.copy_from_slice(&color);
            }
        }
    }

    /// The part inside a box, x1 and y1 excluded. Pixels outside the image are black.
    pub fn crop(&self, rect: PxBox) -> Self {
        let (w, h, data) = crop(&self.data, 3, self.size(), rect);
        Self { w, h, data }
    }

    /// Copy another image into this one at a position, clipped to this image.
    pub fn paste(&mut self, other: &Image, x: i32, y: i32) {
        let (x0, x1) = (x.max(0), (x + other.w).min(self.w));
        if x0 >= x1 {
            return;
        }
        let bytes = (x1 - x0) as usize * 3;
        for row in y.max(0)..(y + other.h).min(self.h) {
            let from = ((row - y) as usize * other.w as usize + (x0 - x) as usize) * 3;
            let to = (row as usize * self.w as usize + x0 as usize) * 3;
            self.data[to..to + bytes].copy_from_slice(&other.data[from..from + bytes]);
        }
    }

    pub fn resize(&self, w: i32, h: i32, filter: Filter) -> Self {
        Self { w, h, data: resize::<3>(&self.data, self.size(), (w, h), filter) }
    }

    pub fn grey(&self) -> Grey {
        let luma = |p: &[u8]| {
            ((p[0] as u32 * 19595 + p[1] as u32 * 38470 + p[2] as u32 * 7471 + 0x8000) >> 16) as u8
        };
        Grey { w: self.w, h: self.h, data: self.data.chunks_exact(3).map(luma).collect() }
    }

    /// The colour most pixels have. Of equally common ones, the brightest red, then green, then blue.
    pub fn most_common_color(&self) -> [u8; 3] {
        let mut pixels: Vec<[u8; 3]> = self.data.chunks_exact(3).map(|p| [p[0], p[1], p[2]]).collect();
        pixels.sort_unstable();
        pixels.chunk_by(|a, b| a == b).map(|run| (run.len(), run[0])).max().map_or([0; 3], |(_, color)| color)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Grey {
    pub w: i32,
    pub h: i32,
    pub data: Vec<u8>,
}

impl Grey {
    /// The part inside a box, x1 and y1 excluded. Pixels outside the image are black.
    pub fn crop(&self, rect: PxBox) -> Self {
        let (w, h, data) = crop(&self.data, 1, (self.w, self.h), rect);
        Self { w, h, data }
    }

    /// Darkest and lightest value.
    pub fn extrema(&self) -> (u8, u8) {
        self.data.iter().fold((255, 0), |(low, high), &v| (low.min(v), high.max(v)))
    }

    pub fn resize(&self, w: i32, h: i32, filter: Filter) -> Self {
        Self { w, h, data: resize::<1>(&self.data, (self.w, self.h), (w, h), filter) }
    }

    /// Contrast in one pixel column between two rows, the second excluded: 0 for a blank column.
    pub fn column_contrast(&self, x: i32, y0: i32, y1: i32) -> i32 {
        let (mut low, mut high) = (255, 0);
        for y in y0..y1 {
            let v = self.data[y as usize * self.w as usize + x as usize] as i32;
            (low, high) = (low.min(v), high.max(v));
        }
        (high - low).max(0)
    }

    /// Fill a rectangle, x1 and y1 included, clipped to the image.
    pub fn fill(&mut self, (x0, y0, x1, y1): PxBox, value: u8) {
        let (x0, x1) = (x0.max(0) as usize, (x1 + 1).clamp(0, self.w) as usize);
        if x0 >= x1 {
            return;
        }
        for y in y0.max(0)..(y1 + 1).min(self.h) {
            let row = y as usize * self.w as usize;
            self.data[row + x0..row + x1].fill(value);
        }
    }
}

fn crop(data: &[u8], channels: usize, (w, h): (i32, i32), (x0, y0, x1, y1): PxBox) -> (i32, i32, Vec<u8>) {
    let (out_w, out_h) = ((x1 - x0).max(0), (y1 - y0).max(0));
    let mut out = vec![0; out_w as usize * out_h as usize * channels];
    let (left, right) = (x0.max(0), x1.min(w));
    if left < right {
        let bytes = (right - left) as usize * channels;
        for y in y0.max(0)..y1.min(h) {
            let from = (y as usize * w as usize + left as usize) * channels;
            let to = ((y - y0) as usize * out_w as usize + (left - x0) as usize) * channels;
            out[to..to + bytes].copy_from_slice(&data[from..from + bytes]);
        }
    }
    (out_w, out_h, out)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Filter {
    Box,
    Bilinear,
    Lanczos,
}

impl Filter {
    fn support(self) -> f64 {
        match self {
            Filter::Box => 0.5,
            Filter::Bilinear => 1.0,
            Filter::Lanczos => 3.0,
        }
    }

    fn weight(self, x: f64) -> f64 {
        fn sinc(x: f64) -> f64 {
            if x == 0.0 { 1.0 } else { (x * std::f64::consts::PI).sin() / (x * std::f64::consts::PI) }
        }
        match self {
            Filter::Box => f64::from(x > -0.5 && x <= 0.5),
            Filter::Bilinear => (1.0 - x.abs()).max(0.0),
            Filter::Lanczos if (-3.0..3.0).contains(&x) => sinc(x) * sinc(x / 3.0),
            Filter::Lanczos => 0.0,
        }
    }
}

const PRECISION: u32 = 32 - 8 - 2;

/// For every output position: the first input position it reads, and the fixed-point weights from there on.
fn weights(input: i32, output: i32, filter: Filter) -> Vec<(usize, Vec<i32>)> {
    let scale = input as f64 / output as f64;
    let filter_scale = scale.max(1.0);
    let (support, step) = (filter.support() * filter_scale, 1.0 / filter_scale);
    (0..output)
        .map(|i| {
            let center = (i as f64 + 0.5) * scale;
            let first = ((center - support + 0.5) as i32).max(0);
            let last = ((center + support + 0.5) as i32).min(input);
            let raw: Vec<f64> =
                (first..last).map(|j| filter.weight((j as f64 - center + 0.5) * step)).collect();
            let total: f64 = raw.iter().sum();
            let fixed = raw.iter().map(|&k| {
                let k = if total != 0.0 { k / total } else { k };
                (k * f64::from(1 << PRECISION) + if k < 0.0 { -0.5 } else { 0.5 }) as i32
            });
            (first as usize, fixed.collect())
        })
        .collect()
}

fn to_byte(sum: i32) -> u8 {
    (sum >> PRECISION).clamp(0, 255) as u8
}

const HALF: i32 = 1 << (PRECISION - 1);

fn resize_width<const C: usize>(data: &[u8], w: i32, new_w: i32, filter: Filter) -> Vec<u8> {
    let weights = weights(w, new_w, filter);
    let rows = data.chunks_exact(w as usize * C);
    let mut out = Vec::with_capacity(rows.len() * new_w as usize * C);
    for row in rows {
        for (first, weights) in &weights {
            let mut sums = [HALF; C];
            for (pixel, &k) in row[first * C..].chunks_exact(C).zip(weights) {
                for c in 0..C {
                    sums[c] += pixel[c] as i32 * k;
                }
            }
            out.extend(sums.map(to_byte));
        }
    }
    out
}

fn resize_height(data: &[u8], stride: usize, h: i32, new_h: i32, filter: Filter) -> Vec<u8> {
    let mut out = Vec::with_capacity(stride * new_h as usize);
    let mut sums = vec![0; stride];
    for (first, weights) in weights(h, new_h, filter) {
        sums.fill(HALF);
        for (row, k) in data[first * stride..].chunks_exact(stride).zip(weights) {
            for (sum, &v) in sums.iter_mut().zip(row) {
                *sum += v as i32 * k;
            }
        }
        out.extend(sums.iter().map(|&sum| to_byte(sum)));
    }
    out
}

fn resize<const C: usize>(data: &[u8], (w, h): (i32, i32), (new_w, new_h): (i32, i32), filter: Filter) -> Vec<u8> {
    // Pillow's order, which shows in the rounding: height first if it shrinks far more than the width.
    let height_first = h > new_h && h - new_h > (w - new_w) * 2;
    let mut out = data.to_vec();
    if new_h != h && height_first {
        out = resize_height(&out, w as usize * C, h, new_h, filter);
    }
    if new_w != w {
        out = resize_width::<C>(&out, w, new_w, filter);
    }
    if new_h != h && !height_first {
        out = resize_height(&out, new_w as usize * C, h, new_h, filter);
    }
    out
}
