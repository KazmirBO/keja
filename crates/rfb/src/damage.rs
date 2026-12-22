//! The parts of the desktop changed since they were last handed to the view.
//!
//! ZRLE decodes to tiles of 64x64, so one update of a 1920x1080 desktop is 510 rectangles; sent one
//! by one, each costs the view a separate message. The changes are marked on a grid instead and
//! handed over as a few larger rectangles cut from the framebuffer.

/// Side of a grid cell (the tile of ZRLE).
const CELL: u16 = 64;
/// More rectangles than this are replaced by one strip per row of cells.
const MAX_RECTS: usize = 16;

pub(crate) struct Damage {
    width: u16,
    height: u16,
    columns: usize,
    /// Row by row, whether the cell has changed.
    cells: Vec<bool>,
    any: bool,
}

/// A run of changed cells: the columns `from..to` of the rows `top..bottom`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Block {
    from: usize,
    to: usize,
    top: usize,
    bottom: usize,
}

impl Damage {
    pub(crate) fn new(width: u16, height: u16) -> Self {
        let columns = usize::from(width.div_ceil(CELL));
        Self {
            width,
            height,
            columns,
            cells: vec![false; columns * usize::from(height.div_ceil(CELL))],
            any: false,
        }
    }

    /// Marks a rectangle that lies inside the desktop and is not empty.
    pub(crate) fn add(&mut self, r: &vnc::Rect) {
        let cells =
            |at: u16, len: u16| usize::from(at / CELL)..usize::from((at + (len - 1)) / CELL) + 1;
        for row in cells(r.y, r.height) {
            let start = row * self.columns;
            let across = cells(r.x, r.width);
            self.cells[start + across.start..start + across.end].fill(true);
        }
        self.any = true;
    }

    pub(crate) fn is_empty(&self) -> bool {
        !self.any
    }

    /// The changed parts as rectangles without overlaps; the grid is clean afterwards.
    pub(crate) fn take(&mut self) -> Vec<vnc::Rect> {
        if !self.any {
            return Vec::new();
        }
        let mut blocks = self.blocks(false);
        if blocks.len() > MAX_RECTS {
            blocks = self.blocks(true);
        }
        self.cells.fill(false);
        self.any = false;
        blocks.into_iter().map(|b| self.rect(b)).collect()
    }

    /// Runs of changed cells, equal runs in neighboring rows joined. With `whole_rows` one run per
    /// row, from its first to its last changed cell.
    fn blocks(&self, whole_rows: bool) -> Vec<Block> {
        let mut done: Vec<Block> = Vec::new();
        // The blocks that reach the previous row and may go on in this one.
        let mut open: Vec<Block> = Vec::new();
        for (row, cells) in self.cells.chunks_exact(self.columns).enumerate() {
            let mut runs = Vec::new();
            if whole_rows {
                if let Some(from) = cells.iter().position(|c| *c) {
                    let to = cells.iter().rposition(|c| *c).unwrap_or(from) + 1;
                    runs.push((from, to));
                }
            } else {
                let mut at = 0;
                while let Some(skip) = cells[at..].iter().position(|c| *c) {
                    let from = at + skip;
                    let len = cells[from..].iter().take_while(|c| **c).count();
                    at = from + len;
                    runs.push((from, at));
                }
            }
            let mut next = Vec::with_capacity(runs.len());
            for (from, to) in runs {
                let joined = open.iter().position(|b| (b.from, b.to) == (from, to));
                let top = joined.map_or(row, |i| open.swap_remove(i).top);
                next.push(Block {
                    from,
                    to,
                    top,
                    bottom: row + 1,
                });
            }
            done.append(&mut open);
            open = next;
        }
        done.append(&mut open);
        done
    }

    /// The block in pixels, cut to the desktop.
    fn rect(&self, b: Block) -> vnc::Rect {
        let edge = |cell: usize, end: u16| {
            u16::try_from(cell * usize::from(CELL)).map_or(end, |at| at.min(end))
        };
        let (x, y) = (edge(b.from, self.width), edge(b.top, self.height));
        vnc::Rect {
            x,
            y,
            width: edge(b.to, self.width) - x,
            height: edge(b.bottom, self.height) - y,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(x: u16, y: u16, width: u16, height: u16) -> vnc::Rect {
        vnc::Rect {
            x,
            y,
            width,
            height,
        }
    }

    fn sides(rects: &[vnc::Rect]) -> Vec<(u16, u16, u16, u16)> {
        let mut all: Vec<_> = rects
            .iter()
            .map(|r| (r.x, r.y, r.width, r.height))
            .collect();
        all.sort_unstable();
        all
    }

    #[test]
    fn a_whole_screen_of_tiles_is_one_rectangle() {
        let mut d = Damage::new(1920, 1080);
        for y in (0..1080).step_by(64) {
            for x in (0..1920).step_by(64) {
                d.add(&rect(x, y, 64, 64.min(1080 - y)));
            }
        }
        assert_eq!(sides(&d.take()), [(0, 0, 1920, 1080)]);
        assert!(d.is_empty());
        assert!(d.take().is_empty());
    }

    #[test]
    fn distant_changes_stay_apart() {
        let mut d = Damage::new(1000, 700);
        d.add(&rect(3, 3, 2, 2));
        d.add(&rect(999, 699, 1, 1));
        // Crosses the border of two cells.
        d.add(&rect(60, 300, 10, 1));
        assert_eq!(
            sides(&d.take()),
            [(0, 0, 64, 64), (0, 256, 128, 64), (960, 640, 40, 60)]
        );
    }

    #[test]
    fn many_scattered_changes_become_strips_that_cover_them() {
        let mut d = Damage::new(1920, 1080);
        let mut points = Vec::new();
        for y in (0..1080).step_by(64) {
            // Every second cell, shifted in every other row.
            for x in (((y / 64) % 2) * 64..1920).step_by(128) {
                d.add(&rect(x, y, 1, 1));
                points.push((x, y));
            }
        }
        let got = d.take();
        assert!(got.len() <= 17, "{}", got.len());
        for (x, y) in points {
            assert!(
                got.iter()
                    .any(|r| { x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height })
            );
        }
    }

    #[test]
    fn the_largest_desktop_fits_the_coordinates() {
        let mut d = Damage::new(u16::MAX, 2);
        d.add(&rect(u16::MAX - 1, 1, 1, 1));
        assert_eq!(sides(&d.take()), [(65472, 0, 63, 2)]);
    }
}
