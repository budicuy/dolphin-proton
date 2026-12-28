use crate::protocol::{Rectangle, STATUS_INVALID_PARAMETER};

const RECT_BYTES: usize = 16;

#[inline]
const fn is_rect_empty(r: &Rectangle) -> bool {
    r.left >= r.right || r.top >= r.bottom
}

#[inline]
const fn extents_overlap(r1: &Rectangle, r2: &Rectangle) -> bool {
    r1.right > r2.left && r1.left < r2.right && r1.bottom > r2.top && r1.top < r2.bottom
}

#[inline]
fn offset_rect(r: &mut Rectangle, dx: i32, dy: i32) {
    r.left = r.left.wrapping_add(dx);
    r.top = r.top.wrapping_add(dy);
    r.right = r.right.wrapping_add(dx);
    r.bottom = r.bottom.wrapping_add(dy);
}

#[inline]
fn mirror_rect(client_rect: &Rectangle, r: &mut Rectangle) {
    let width = client_rect.right.wrapping_sub(client_rect.left);
    let old_left = r.left;
    r.left = width.wrapping_sub(r.right);
    r.right = width.wrapping_sub(old_left);
}

#[inline]
fn get_dpi_num_den(dpi: u32) -> (u32, u32) {
    let den = match dpi >> 16 {
        0 => 1,
        d => d,
    };
    (dpi & 0xFFFF, den)
}

#[inline]
fn scale_dpi(val: i32, dpi_from: u32, dpi_to: u32) -> i32 {
    let (from_num, from_den) = get_dpi_num_den(dpi_from);
    let (to_num, to_den) = get_dpi_num_den(dpi_to);
    let num = (to_num as i64) * (from_den as i64);
    let den = (from_num as i64) * (to_den as i64);
    if den == 0 {
        return val;
    }
    if val >= 0 {
        (((val as i64) * num + (den / 2)) / den) as i32
    } else {
        (((val as i64) * num - (den / 2)) / den) as i32
    }
}

#[inline]
fn scale_dpi_rect(r: &mut Rectangle, dpi_from: u32, dpi_to: u32) {
    r.left = scale_dpi(r.left, dpi_from, dpi_to);
    r.top = scale_dpi(r.top, dpi_from, dpi_to);
    r.right = scale_dpi(r.right, dpi_from, dpi_to);
    r.bottom = scale_dpi(r.bottom, dpi_from, dpi_to);
}

fn validate_rectangles(rects: &[Rectangle]) -> bool {
    for (i, r) in rects.iter().enumerate() {
        if is_rect_empty(r) {
            return false;
        }
        if let Some(next) = rects.get(i + 1) {
            if r.top == next.top {
                if r.bottom != next.bottom || r.right >= next.left {
                    return false;
                }
            } else if r.bottom > next.top {
                return false;
            }
        }
    }
    true
}

fn compute_extents(rects: &[Rectangle]) -> Rectangle {
    let Some(first) = rects.first() else {
        return Rectangle::default();
    };
    let last = rects.last().unwrap();
    let mut left = first.left;
    let mut right = last.right;
    for r in rects {
        if r.left < left {
            left = r.left;
        }
        if r.right > right {
            right = r.right;
        }
    }
    Rectangle {
        left,
        top: first.top,
        right,
        bottom: last.bottom,
    }
}

fn band_end(rects: &[Rectangle], start: usize) -> usize {
    let top = rects[start].top;
    let mut end = start;
    while end < rects.len() && rects[end].top == top {
        end += 1;
    }
    end
}

fn coalesce_region(rects: &mut Vec<Rectangle>, prev_start: usize, cur_start: usize) -> usize {
    let prev_num = cur_start - prev_start;
    let band_top = rects[cur_start].top;
    let mut cur_num = 0usize;
    while cur_start + cur_num < rects.len() && rects[cur_start + cur_num].top == band_top {
        cur_num += 1;
    }

    let mut ret_start = cur_start;
    if cur_start + cur_num < rects.len() {
        let last_top = rects[rects.len() - 1].top;
        let mut last_start = rects.len() - 1;
        while last_start > 0 && rects[last_start - 1].top == last_top {
            last_start -= 1;
        }
        ret_start = last_start;
    }

    if cur_num == prev_num && cur_num != 0 && rects[prev_start].bottom == rects[cur_start].top {
        let mut match_all = true;
        for i in 0..cur_num {
            if rects[prev_start + i].left != rects[cur_start + i].left
                || rects[prev_start + i].right != rects[cur_start + i].right
            {
                match_all = false;
                break;
            }
        }
        if match_all {
            let new_bottom = rects[cur_start].bottom;
            for i in 0..cur_num {
                rects[prev_start + i].bottom = new_bottom;
            }
            let tail_start = cur_start + cur_num;
            if tail_start == rects.len() {
                rects.truncate(cur_start);
                return prev_start;
            }
            rects.drain(cur_start..tail_start);
            return ret_start - cur_num;
        }
    }
    ret_start
}

type OverlapFn = fn(&mut Vec<Rectangle>, &[Rectangle], &[Rectangle], i32, i32);
type NonOverlapFn = fn(&mut Vec<Rectangle>, &[Rectangle], i32, i32);

fn region_op(
    reg1: &[Rectangle],
    ext1: &Rectangle,
    reg2: &[Rectangle],
    ext2: &Rectangle,
    overlap_fn: OverlapFn,
    non_overlap1_fn: Option<NonOverlapFn>,
    non_overlap2_fn: Option<NonOverlapFn>,
) -> Vec<Rectangle> {
    let mut out = Vec::with_capacity(reg1.len().max(reg2.len()) * 2);
    let mut ybot = ext1.top.min(ext2.top);
    let mut prev_band = 0usize;
    let mut r1_idx = 0usize;
    let mut r2_idx = 0usize;

    while r1_idx < reg1.len() && r2_idx < reg2.len() {
        let mut cur_band = out.len();
        let r1_end = band_end(reg1, r1_idx);
        let r2_end = band_end(reg2, r2_idx);
        let r1_band = &reg1[r1_idx..r1_end];
        let r2_band = &reg2[r2_idx..r2_end];

        let ytop = if r1_band[0].top < r2_band[0].top {
            let top = r1_band[0].top.max(ybot);
            let bot = r1_band[0].bottom.min(r2_band[0].top);
            if top != bot
                && let Some(f) = non_overlap1_fn
            {
                f(&mut out, r1_band, top, bot);
            }
            r2_band[0].top
        } else if r2_band[0].top < r1_band[0].top {
            let top = r2_band[0].top.max(ybot);
            let bot = r2_band[0].bottom.min(r1_band[0].top);
            if top != bot
                && let Some(f) = non_overlap2_fn
            {
                f(&mut out, r2_band, top, bot);
            }
            r1_band[0].top
        } else {
            r1_band[0].top
        };

        if out.len() != cur_band {
            prev_band = coalesce_region(&mut out, prev_band, cur_band);
        }

        ybot = r1_band[0].bottom.min(r2_band[0].bottom);
        cur_band = out.len();
        if ybot > ytop {
            overlap_fn(&mut out, r1_band, r2_band, ytop, ybot);
        }

        if out.len() != cur_band {
            prev_band = coalesce_region(&mut out, prev_band, cur_band);
        }

        if r1_band[0].bottom == ybot {
            r1_idx = r1_end;
        }
        if r2_band[0].bottom == ybot {
            r2_idx = r2_end;
        }
    }

    let cur_band = out.len();
    if r1_idx < reg1.len() {
        if let Some(f) = non_overlap1_fn {
            while r1_idx < reg1.len() {
                let r1_end = band_end(reg1, r1_idx);
                f(
                    &mut out,
                    &reg1[r1_idx..r1_end],
                    reg1[r1_idx].top.max(ybot),
                    reg1[r1_idx].bottom,
                );
                r1_idx = r1_end;
            }
        }
    } else if r2_idx < reg2.len()
        && let Some(f) = non_overlap2_fn
    {
        while r2_idx < reg2.len() {
            let r2_end = band_end(reg2, r2_idx);
            f(
                &mut out,
                &reg2[r2_idx..r2_end],
                reg2[r2_idx].top.max(ybot),
                reg2[r2_idx].bottom,
            );
            r2_idx = r2_end;
        }
    }

    if out.len() != cur_band {
        let _ = coalesce_region(&mut out, prev_band, cur_band);
    }

    out
}

fn push_non_overlapping(out: &mut Vec<Rectangle>, band: &[Rectangle], top: i32, bottom: i32) {
    for r in band {
        out.push(Rectangle {
            left: r.left,
            top,
            right: r.right,
            bottom,
        });
    }
}

fn intersect_overlapping(
    out: &mut Vec<Rectangle>,
    r1_band: &[Rectangle],
    r2_band: &[Rectangle],
    top: i32,
    bottom: i32,
) {
    let mut i = 0usize;
    let mut j = 0usize;
    while i < r1_band.len() && j < r2_band.len() {
        let left = r1_band[i].left.max(r2_band[j].left);
        let right = r1_band[i].right.min(r2_band[j].right);
        if left < right {
            out.push(Rectangle {
                left,
                top,
                right,
                bottom,
            });
        }
        if r1_band[i].right < r2_band[j].right {
            i += 1;
        } else if r2_band[j].right < r1_band[i].right {
            j += 1;
        } else {
            i += 1;
            j += 1;
        }
    }
}

fn subtract_overlapping(
    out: &mut Vec<Rectangle>,
    r1_band: &[Rectangle],
    r2_band: &[Rectangle],
    top: i32,
    bottom: i32,
) {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut left = r1_band[0].left;

    while i < r1_band.len() && j < r2_band.len() {
        let r1 = &r1_band[i];
        let r2 = &r2_band[j];
        if r2.right <= left {
            j += 1;
        } else if r2.left <= left {
            left = r2.right;
            if left >= r1.right {
                i += 1;
                if i < r1_band.len() {
                    left = r1_band[i].left;
                }
            } else {
                j += 1;
            }
        } else if r2.left < r1.right {
            out.push(Rectangle {
                left,
                top,
                right: r2.left,
                bottom,
            });
            left = r2.right;
            if left >= r1.right {
                i += 1;
                if i < r1_band.len() {
                    left = r1_band[i].left;
                }
            } else {
                j += 1;
            }
        } else {
            if r1.right > left {
                out.push(Rectangle {
                    left,
                    top,
                    right: r1.right,
                    bottom,
                });
            }
            i += 1;
            if i < r1_band.len() {
                left = r1_band[i].left;
            }
        }
    }

    while i < r1_band.len() {
        out.push(Rectangle {
            left,
            top,
            right: r1_band[i].right,
            bottom,
        });
        i += 1;
        if i < r1_band.len() {
            left = r1_band[i].left;
        }
    }
}

#[inline]
fn merge_rect(out: &mut Vec<Rectangle>, r: &Rectangle, top: i32, bottom: i32) {
    if let Some(last) = out.last_mut()
        && last.top == top
        && last.bottom == bottom
        && last.right >= r.left
    {
        if last.right < r.right {
            last.right = r.right;
        }
        return;
    }
    out.push(Rectangle {
        left: r.left,
        top,
        right: r.right,
        bottom,
    });
}

fn union_overlapping(
    out: &mut Vec<Rectangle>,
    r1_band: &[Rectangle],
    r2_band: &[Rectangle],
    top: i32,
    bottom: i32,
) {
    let mut i = 0usize;
    let mut j = 0usize;
    while i < r1_band.len() && j < r2_band.len() {
        if r1_band[i].left < r2_band[j].left {
            merge_rect(out, &r1_band[i], top, bottom);
            i += 1;
        } else {
            merge_rect(out, &r2_band[j], top, bottom);
            j += 1;
        }
    }
    while i < r1_band.len() {
        merge_rect(out, &r1_band[i], top, bottom);
        i += 1;
    }
    while j < r2_band.len() {
        merge_rect(out, &r2_band[j], top, bottom);
        j += 1;
    }
}

/// Pure-Rust Y-X banded 2D region mirroring Wine `server/region.c`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    rects: Vec<Rectangle>,
    extents: Rectangle,
}

impl Default for Region {
    fn default() -> Self {
        Self::empty()
    }
}

impl Region {
    pub fn empty() -> Self {
        Self {
            rects: Vec::new(),
            extents: Rectangle::default(),
        }
    }

    pub fn from_rect(rect: Rectangle) -> Self {
        if is_rect_empty(&rect) {
            Self::empty()
        } else {
            Self {
                rects: vec![rect],
                extents: rect,
            }
        }
    }

    pub fn from_req_data(data: &[u8]) -> Result<Self, u32> {
        if !data.len().is_multiple_of(RECT_BYTES) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut rects = Vec::with_capacity(data.len() / RECT_BYTES);
        for chunk in data.as_chunks::<RECT_BYTES>().0 {
            let left = i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let top = i32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            let right = i32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
            let bottom = i32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
            rects.push(Rectangle {
                left,
                top,
                right,
                bottom,
            });
        }

        // Special case: empty region can be encoded as a single all-zero rectangle (`server/region.c:559`).
        if rects.len() == 1 && rects[0] == Rectangle::default() {
            return Ok(Self::empty());
        }

        if !validate_rectangles(&rects) {
            return Err(STATUS_INVALID_PARAMETER);
        }

        let extents = compute_extents(&rects);
        Ok(Self { rects, extents })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let single_empty = [Rectangle::default()];
        let src: &[Rectangle] = if self.rects.is_empty() {
            &single_empty
        } else {
            &self.rects
        };
        let mut out = Vec::with_capacity(src.len() * RECT_BYTES);
        for r in src {
            out.extend_from_slice(&r.left.to_le_bytes());
            out.extend_from_slice(&r.top.to_le_bytes());
            out.extend_from_slice(&r.right.to_le_bytes());
            out.extend_from_slice(&r.bottom.to_le_bytes());
        }
        out
    }

    pub fn rects(&self) -> &[Rectangle] {
        &self.rects
    }

    pub fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    pub fn is_equal(&self, other: &Self) -> bool {
        self.rects.len() == other.rects.len()
            && (self.rects.is_empty()
                || (self.extents == other.extents && self.rects == other.rects))
    }

    pub fn extents(&self) -> Rectangle {
        self.extents
    }

    pub fn offset(&mut self, dx: i32, dy: i32) {
        if self.rects.is_empty() {
            return;
        }
        for r in &mut self.rects {
            offset_rect(r, dx, dy);
        }
        offset_rect(&mut self.extents, dx, dy);
    }

    pub fn mirror(&mut self, client_rect: Rectangle) {
        let mut start = 0usize;
        while start < self.rects.len() {
            let end = band_end(&self.rects, start);
            self.rects[start..end].reverse();
            for r in &mut self.rects[start..end] {
                mirror_rect(&client_rect, r);
            }
            start = end;
        }
        mirror_rect(&client_rect, &mut self.extents);
    }

    pub fn scale(&mut self, dpi_from: u32, dpi_to: u32) {
        if self.rects.is_empty() || dpi_from == dpi_to {
            return;
        }
        for r in &mut self.rects {
            scale_dpi_rect(r, dpi_from, dpi_to);
        }
        scale_dpi_rect(&mut self.extents, dpi_from, dpi_to);
    }

    pub fn point_in_region(&self, x: i32, y: i32) -> bool {
        for r in &self.rects {
            if r.top > y {
                return false;
            }
            if r.bottom <= y {
                continue;
            }
            if r.left > x {
                return false;
            }
            if r.right <= x {
                continue;
            }
            return true;
        }
        false
    }

    pub fn rect_in_region(&self, rect: Rectangle) -> bool {
        for r in &self.rects {
            if r.top >= rect.bottom {
                return false;
            }
            if r.bottom <= rect.top || r.left >= rect.right || r.right <= rect.left {
                continue;
            }
            return true;
        }
        false
    }

    pub fn union(&self, other: &Self) -> Self {
        if self.rects.is_empty() {
            return other.clone();
        }
        if other.rects.is_empty() {
            return self.clone();
        }
        if self.rects.len() == 1
            && self.extents.left <= other.extents.left
            && self.extents.top <= other.extents.top
            && self.extents.right >= other.extents.right
            && self.extents.bottom >= other.extents.bottom
        {
            return self.clone();
        }
        if other.rects.len() == 1
            && other.extents.left <= self.extents.left
            && other.extents.top <= self.extents.top
            && other.extents.right >= self.extents.right
            && other.extents.bottom >= self.extents.bottom
        {
            return other.clone();
        }

        let rects = region_op(
            &self.rects,
            &self.extents,
            &other.rects,
            &other.extents,
            union_overlapping,
            Some(push_non_overlapping),
            Some(push_non_overlapping),
        );
        let extents = Rectangle {
            left: self.extents.left.min(other.extents.left),
            top: self.extents.top.min(other.extents.top),
            right: self.extents.right.max(other.extents.right),
            bottom: self.extents.bottom.max(other.extents.bottom),
        };
        Self { rects, extents }
    }

    pub fn intersect(&self, other: &Self) -> Self {
        if self.rects.is_empty()
            || other.rects.is_empty()
            || !extents_overlap(&self.extents, &other.extents)
        {
            return Self::empty();
        }
        let rects = region_op(
            &self.rects,
            &self.extents,
            &other.rects,
            &other.extents,
            intersect_overlapping,
            None,
            None,
        );
        let extents = compute_extents(&rects);
        Self { rects, extents }
    }

    pub fn subtract(&self, other: &Self) -> Self {
        if self.rects.is_empty()
            || other.rects.is_empty()
            || !extents_overlap(&self.extents, &other.extents)
        {
            return self.clone();
        }
        let rects = region_op(
            &self.rects,
            &self.extents,
            &other.rects,
            &other.extents,
            subtract_overlapping,
            Some(push_non_overlapping),
            None,
        );
        let extents = compute_extents(&rects);
        Self { rects, extents }
    }

    pub fn xor(&self, other: &Self) -> Self {
        let a = self.subtract(other);
        let b = other.subtract(self);
        a.union(&b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(left: i32, top: i32, right: i32, bottom: i32) -> Rectangle {
        Rectangle {
            left,
            top,
            right,
            bottom,
        }
    }

    fn encode_rects(rects: &[Rectangle]) -> Vec<u8> {
        let mut out = Vec::with_capacity(rects.len() * 16);
        for r in rects {
            out.extend_from_slice(&r.left.to_le_bytes());
            out.extend_from_slice(&r.top.to_le_bytes());
            out.extend_from_slice(&r.right.to_le_bytes());
            out.extend_from_slice(&r.bottom.to_le_bytes());
        }
        out
    }

    #[test]
    fn region_union_intersect_subtract_xor_l_shape_and_coalesce() {
        // L-shape union: vertical bar [0,0,10,30] | horizontal bar [0,20,30,30].
        let v = Region::from_rect(rect(0, 0, 10, 30));
        let h = Region::from_rect(rect(0, 20, 30, 30));
        let l_shape = v.union(&h);
        assert_eq!(l_shape.rects(), &[rect(0, 0, 10, 20), rect(0, 20, 30, 30)]);
        assert_eq!(l_shape.extents(), rect(0, 0, 30, 30));

        // Band coalescing when adjacent scanlines have identical X-spans.
        let top = Region::from_rect(rect(5, 10, 25, 20));
        let bot = Region::from_rect(rect(5, 20, 25, 35));
        let coalesced = top.union(&bot);
        assert_eq!(coalesced.rects(), &[rect(5, 10, 25, 35)]);

        // Intersect.
        let inter = v.intersect(&h);
        assert_eq!(inter.rects(), &[rect(0, 20, 10, 30)]);
        assert_eq!(inter.extents(), rect(0, 20, 10, 30));

        // Hole subtraction: frame around inner rect produces 4 non-overlapping banded rects.
        let outer = Region::from_rect(rect(0, 0, 100, 100));
        let hole = Region::from_rect(rect(20, 30, 80, 70));
        let frame = outer.subtract(&hole);
        assert_eq!(
            frame.rects(),
            &[
                rect(0, 0, 100, 30),
                rect(0, 30, 20, 70),
                rect(80, 30, 100, 70),
                rect(0, 70, 100, 100),
            ]
        );
        assert_eq!(frame.extents(), rect(0, 0, 100, 100));

        // XOR: outer ^ hole == frame, and l_shape ^ h == top stem of L.
        assert!(outer.xor(&hole).is_equal(&frame));
        assert!(
            l_shape
                .xor(&h)
                .is_equal(&Region::from_rect(rect(0, 0, 10, 20)))
        );
        assert!(outer.xor(&outer).is_empty());

        // point_in_region boundary semantics: left <= x < right, top <= y < bottom.
        assert!(frame.point_in_region(0, 0));
        assert!(!frame.point_in_region(100, 0));
        assert!(!frame.point_in_region(0, 100));
        assert!(frame.point_in_region(19, 50));
        assert!(!frame.point_in_region(20, 30));
        assert!(frame.point_in_region(80, 69));
        assert!(!frame.point_in_region(79, 69));

        // rect_in_region.
        assert!(!frame.rect_in_region(rect(20, 30, 80, 70)));
        assert!(frame.rect_in_region(rect(19, 30, 80, 70)));
        assert!(frame.rect_in_region(rect(50, 50, 81, 60)));

        // offset.
        let mut moved = l_shape.clone();
        moved.offset(5, -3);
        assert_eq!(moved.rects(), &[rect(5, -3, 15, 17), rect(5, 17, 35, 27)]);
        assert_eq!(moved.extents(), rect(5, -3, 35, 27));

        // mirror relative to client rect [0, 0, 100, 100] (reverses each band too).
        let mut mirrored = Region::from_req_data(&encode_rects(&[
            rect(10, 0, 25, 10),
            rect(60, 0, 90, 10),
        ]))
        .expect("valid banded rects");
        mirrored.mirror(rect(0, 0, 100, 100));
        assert_eq!(
            mirrored.rects(),
            &[rect(10, 0, 40, 10), rect(75, 0, 90, 10)]
        );
        assert_eq!(mirrored.extents(), rect(10, 0, 90, 10));

        // scale 96 -> 192 DPI (2x).
        let mut scaled = l_shape.clone();
        scaled.scale(96, 192);
        assert_eq!(scaled.rects(), &[rect(0, 0, 20, 40), rect(0, 40, 60, 60)]);
        assert_eq!(scaled.extents(), rect(0, 0, 60, 60));

        // Round-trip serialization.
        let bytes = frame.to_bytes();
        let parsed = Region::from_req_data(&bytes).expect("round-trip from_req_data");
        assert!(parsed.is_equal(&frame));

        // Empty region serializes as a single zero rect and round-trips to empty.
        let empty_bytes = Region::empty().to_bytes();
        assert_eq!(empty_bytes.len(), 16);
        assert!(empty_bytes.iter().all(|&b| b == 0));
        assert!(
            Region::from_req_data(&empty_bytes)
                .expect("empty rect")
                .is_empty()
        );

        // Reject misaligned, inverted, empty, and improperly banded rectangles.
        assert_eq!(
            Region::from_req_data(&[1u8, 2, 3]).unwrap_err(),
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(
            Region::from_req_data(&encode_rects(&[rect(10, 0, 5, 10)])).unwrap_err(),
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(
            Region::from_req_data(&encode_rects(&[rect(0, 10, 10, 10)])).unwrap_err(),
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(
            Region::from_req_data(&encode_rects(&[rect(20, 0, 30, 10), rect(0, 0, 10, 10)]))
                .unwrap_err(),
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(
            Region::from_req_data(&encode_rects(&[rect(0, 0, 10, 15), rect(0, 10, 10, 20)]))
                .unwrap_err(),
            STATUS_INVALID_PARAMETER
        );
    }

    #[test]
    fn coalesce_merges_first_of_multiple_trailing_bands() {
        let r1 = Region::from_req_data(&encode_rects(&[
            rect(0, 0, 10, 10),
            rect(0, 10, 5, 15),
            rect(0, 15, 10, 20),
            rect(20, 20, 30, 30),
        ]))
        .expect("valid r1");
        let r2 = Region::from_rect(rect(5, 10, 10, 15));
        let expected =
            Region::from_req_data(&encode_rects(&[rect(0, 0, 10, 20), rect(20, 20, 30, 30)]))
                .expect("valid expected");

        let merged = r1.union(&r2);
        assert!(
            merged.is_equal(&expected),
            "expected {:?}, got {:?}",
            expected.rects(),
            merged.rects()
        );

        // Multi-rect band variant (prev_num == cur_num == 2) with a trailing band after it.
        let r1_multi = Region::from_req_data(&encode_rects(&[
            rect(0, 0, 10, 10),
            rect(20, 0, 30, 10),
            rect(0, 10, 5, 15),
            rect(20, 10, 30, 15),
            rect(0, 15, 10, 20),
            rect(20, 15, 30, 20),
            rect(40, 20, 50, 30),
        ]))
        .expect("valid r1_multi");
        let expected_multi = Region::from_req_data(&encode_rects(&[
            rect(0, 0, 10, 20),
            rect(20, 0, 30, 20),
            rect(40, 20, 50, 30),
        ]))
        .expect("valid expected_multi");
        let merged_multi = r1_multi.union(&r2);
        assert!(
            merged_multi.is_equal(&expected_multi),
            "expected {:?}, got {:?}",
            expected_multi.rects(),
            merged_multi.rects()
        );
    }
}
