//! `#![no_std]` Wine-builtin `d2d1.dll` for Dolphin Proton.
//!
//! Pure `#![no_std]` matrix/trig/color-space helpers matching Win64 MSVC ABI,
//! zero `libm`/`ucrtbase` imports, and `E_NOTIMPL` for Direct2D factory/device creation.

#![no_std]
#![cfg_attr(not(test), no_main)]

use core::ffi::c_void;
use core::ptr;

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;

const D2D1_COLOR_SPACE_CUSTOM: u32 = 0;
const D2D1_COLOR_SPACE_SRGB: u32 = 1;
const D2D1_COLOR_SPACE_SCRGB: u32 = 2;

const PI: f64 = core::f64::consts::PI;
const FRAC_2_PI: f64 = core::f64::consts::FRAC_2_PI;
// High/low split of pi/2 for accurate Cody-Waite range reduction.
const PI_2_HI: f64 = 1.57079632673412561417e+00;
const PI_2_LO: f64 = 6.07710050650619224932e-11;
const LN_2: f64 = core::f64::consts::LN_2;
const SQRT_2: f64 = core::f64::consts::SQRT_2;
const FRAC_1_SQRT_2: f64 = core::f64::consts::FRAC_1_SQRT_2;

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct D2D1Point2F {
    pub x: f32,
    pub y: f32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct D2D1Matrix3x2F {
    pub m11: f32,
    pub m12: f32,
    pub m21: f32,
    pub m22: f32,
    pub m31: f32,
    pub m32: f32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct D2D1ColorF {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn d2d1_stub_enotimpl() -> i32 {
    E_NOTIMPL
}

#[inline]
fn round_to_i64(x: f64) -> i64 {
    if x >= 0.0 {
        (x + 0.5) as i64
    } else {
        (x - 0.5) as i64
    }
}

/// Pure IEEE-754 `sqrt(x)` without `libm`.
fn sqrt_f64(mut x: f64) -> f64 {
    if x < 0.0 || x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 || x.is_infinite() {
        return x;
    }
    // Scale subnormals into normal range before bit-level exponent halving.
    let mut scale = 1.0f64;
    if x < 2.2250738585072014e-308 {
        x *= 4503599627370496.0; // 2^52
        scale = 1.4901161193847656e-8; // 2^-26
    }
    let bits = x.to_bits();
    let exp = ((bits >> 52) as i64) - 1023;
    let half_exp = exp.div_euclid(2) + 1023;
    let mant = (bits & 0x000F_FFFF_FFFF_FFFF) | (1023u64 << 52);
    let mut y = f64::from_bits(((half_exp as u64) << 52) | (mant & 0x000F_FFFF_FFFF_FFFF));
    if (exp & 1) != 0 {
        y *= SQRT_2;
    }
    for _ in 0..6 {
        y = 0.5 * (y + x / y);
    }
    y * scale
}

/// Pure `sin(x), cos(x)` for `|x| <= pi/4` via Taylor series in `f64`.
fn sin_cos_reduced(r: f64) -> (f64, f64) {
    let r2 = r * r;
    let sin_r = r
        * (1.0
            + r2 * (-1.0 / 6.0
                + r2 * (1.0 / 120.0
                    + r2 * (-1.0 / 5040.0
                        + r2 * (1.0 / 362880.0
                            + r2 * (-1.0 / 39916800.0
                                + r2 * (1.0 / 6227020800.0)))))));
    let cos_r = 1.0
        + r2 * (-0.5
            + r2 * (1.0 / 24.0
                + r2 * (-1.0 / 720.0
                    + r2 * (1.0 / 40320.0
                        + r2 * (-1.0 / 3628800.0
                            + r2 * (1.0 / 479001600.0))))));
    (sin_r, cos_r)
}

/// Pure `(sin(x), cos(x))` without `libm`.
fn sin_cos_f64(x: f64) -> (f64, f64) {
    if !x.is_finite() {
        return (f64::NAN, f64::NAN);
    }
    let q_est = x * FRAC_2_PI;
    let (q, r) = if q_est > -9.0e15 && q_est < 9.0e15 {
        let q = round_to_i64(q_est);
        let qf = q as f64;
        let r = (x - qf * PI_2_HI) - qf * PI_2_LO;
        (q, r)
    } else {
        // Fallback for extreme magnitudes: reduce modulo 2*pi via scaling.
        let two_pi = 2.0 * PI;
        let wrapped = x - ((x / two_pi) as i64) as f64 * two_pi;
        let q = round_to_i64(wrapped * FRAC_2_PI);
        let qf = q as f64;
        (q, (wrapped - qf * PI_2_HI) - qf * PI_2_LO)
    };
    let (sr, cr) = sin_cos_reduced(r);
    match q & 3 {
        0 => (sr, cr),
        1 => (cr, -sr),
        2 => (-sr, -cr),
        _ => (-cr, sr),
    }
}

/// Pure `ln(x)` for positive finite `x` without `libm`.
fn ln_f64(x: f64) -> f64 {
    if x <= 0.0 || !x.is_finite() {
        return f64::NAN;
    }
    let bits = x.to_bits();
    let mut e = ((bits >> 52) as i64) - 1023;
    let mut m = f64::from_bits((bits & 0x000F_FFFF_FFFF_FFFF) | (1023u64 << 52));
    if m > SQRT_2 {
        m *= 0.5;
        e += 1;
    } else if m < FRAC_1_SQRT_2 {
        m *= 2.0;
        e -= 1;
    }
    let t = (m - 1.0) / (m + 1.0);
    let t2 = t * t;
    let series = 2.0
        * t
        * (1.0
            + t2 * (1.0 / 3.0
                + t2 * (1.0 / 5.0
                    + t2 * (1.0 / 7.0
                        + t2 * (1.0 / 9.0
                            + t2 * (1.0 / 11.0
                                + t2 * (1.0 / 13.0 + t2 * (1.0 / 15.0))))))));
    series + (e as f64) * LN_2
}

/// Pure `exp(x)` without `libm`.
fn exp_f64(x: f64) -> f64 {
    if x < -745.0 {
        return 0.0;
    }
    if x > 709.0 {
        return f64::INFINITY;
    }
    let k = round_to_i64(x / LN_2);
    let r = x - (k as f64) * LN_2;
    let poly = 1.0
        + r * (1.0
            + r * (0.5
                + r * (1.0 / 6.0
                    + r * (1.0 / 24.0
                        + r * (1.0 / 120.0
                            + r * (1.0 / 720.0
                                + r * (1.0 / 5040.0
                                    + r * (1.0 / 40320.0 + r * (1.0 / 362880.0)))))))));
    let exp_bits = ((k + 1023) as u64) << 52;
    poly * f64::from_bits(exp_bits)
}

#[inline]
fn pow_f32(base: f32, exp: f32) -> f32 {
    if base <= 0.0 {
        return 0.0;
    }
    exp_f64((exp as f64) * ln_f64(base as f64)) as f32
}

fn srgb_transfer_function(x: f32) -> f32 {
    if x <= 0.0 {
        0.0
    } else if x >= 1.0 {
        1.0
    } else if x <= 0.003_130_8 {
        12.92 * x
    } else {
        1.055 * pow_f32(x, 1.0 / 2.4) - 0.055
    }
}

fn srgb_inverse_transfer_function(x: f32) -> f32 {
    if x <= 0.0 {
        0.0
    } else if x >= 1.0 {
        1.0
    } else if x <= 0.040_45 {
        x / 12.92
    } else {
        pow_f32((x + 0.055) / 1.055, 2.4)
    }
}

/// # Safety
/// `matrix`, if non-null, must be valid for writing a `D2D1Matrix3x2F`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn D2D1MakeRotateMatrix(
    angle: f32,
    center: D2D1Point2F,
    matrix: *mut D2D1Matrix3x2F,
) {
    if matrix.is_null() {
        return;
    }
    let theta = (angle as f64) * (PI / 180.0);
    let (s64, c64) = sin_cos_f64(theta);
    let sin_theta = s64 as f32;
    let cos_theta = c64 as f32;
    unsafe {
        ptr::write(
            matrix,
            D2D1Matrix3x2F {
                m11: cos_theta,
                m12: sin_theta,
                m21: -sin_theta,
                m22: cos_theta,
                m31: center.x - center.x * cos_theta + center.y * sin_theta,
                m32: center.y - center.x * sin_theta - center.y * cos_theta,
            },
        );
    }
}

/// # Safety
/// `matrix`, if non-null, must be valid for writing a `D2D1Matrix3x2F`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn D2D1MakeSkewMatrix(
    angle_x: f32,
    angle_y: f32,
    center: D2D1Point2F,
    matrix: *mut D2D1Matrix3x2F,
) {
    if matrix.is_null() {
        return;
    }
    let (sx, cx) = sin_cos_f64((angle_x as f64) * (PI / 180.0));
    let (sy, cy) = sin_cos_f64((angle_y as f64) * (PI / 180.0));
    let tan_x = (sx / cx) as f32;
    let tan_y = (sy / cy) as f32;
    unsafe {
        ptr::write(
            matrix,
            D2D1Matrix3x2F {
                m11: 1.0,
                m12: tan_y,
                m21: tan_x,
                m22: 1.0,
                m31: -tan_x * center.y,
                m32: -tan_y * center.x,
            },
        );
    }
}

/// # Safety
/// `matrix`, if non-null, must be valid for reading a `D2D1Matrix3x2F`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn D2D1IsMatrixInvertible(matrix: *const D2D1Matrix3x2F) -> i32 {
    if matrix.is_null() {
        return 0;
    }
    let m = unsafe { ptr::read(matrix) };
    i32::from((m.m11 * m.m22 - m.m21 * m.m12) != 0.0)
}

/// # Safety
/// `matrix`, if non-null, must be valid for reading and writing a `D2D1Matrix3x2F`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn D2D1InvertMatrix(matrix: *mut D2D1Matrix3x2F) -> i32 {
    if matrix.is_null() {
        return 0;
    }
    let m = unsafe { ptr::read(matrix) };
    let det = m.m11 * m.m22 - m.m21 * m.m12;
    if det == 0.0 {
        return 0;
    }
    unsafe {
        ptr::write(
            matrix,
            D2D1Matrix3x2F {
                m11: m.m22 / det,
                m12: -m.m12 / det,
                m21: -m.m21 / det,
                m22: m.m11 / det,
                m31: (m.m21 * m.m32 - m.m31 * m.m22) / det,
                m32: -(m.m11 * m.m32 - m.m31 * m.m12) / det,
            },
        );
    }
    1
}

/// # Safety
/// `s` and `c` must be valid for writing `f32` when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn D2D1SinCos(angle: f32, s: *mut f32, c: *mut f32) {
    let (sv, cv) = sin_cos_f64(angle as f64);
    unsafe {
        if !s.is_null() {
            ptr::write(s, sv as f32);
        }
        if !c.is_null() {
            ptr::write(c, cv as f32);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn D2D1Tan(angle: f32) -> f32 {
    let (s, c) = sin_cos_f64(angle as f64);
    (s / c) as f32
}

#[unsafe(no_mangle)]
pub extern "system" fn D2D1Vec3Length(x: f32, y: f32, z: f32) -> f32 {
    let xx = x as f64;
    let yy = y as f64;
    let zz = z as f64;
    sqrt_f64(xx * xx + yy * yy + zz * zz) as f32
}

/// # Safety
/// `matrix`, if non-null, must be valid for reading a `D2D1Matrix3x2F`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn D2D1ComputeMaximumScaleFactor(
    matrix: *const D2D1Matrix3x2F,
) -> f32 {
    if matrix.is_null() {
        return 0.0;
    }
    let m = unsafe { ptr::read(matrix) };
    let a1 = (m.m11 as f64) * (m.m11 as f64) + (m.m21 as f64) * (m.m21 as f64);
    let a2 = (m.m12 as f64) * (m.m12 as f64) + (m.m22 as f64) * (m.m22 as f64);
    let c = (m.m11 as f64) * (m.m12 as f64) + (m.m21 as f64) * (m.m22 as f64);
    let disc = (a1 - a2) * (a1 - a2) + 4.0 * c * c;
    sqrt_f64(0.5 * (a1 + a2 + sqrt_f64(disc))) as f32
}

/// # Safety
/// `color`, if non-null, must be valid for reading a `D2D1ColorF`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn D2D1ConvertColorSpace(
    src_color_space: u32,
    dst_color_space: u32,
    color: *const D2D1ColorF,
) -> D2D1ColorF {
    let zero = D2D1ColorF {
        r: 0.0,
        g: 0.0,
        b: 0.0,
        a: 0.0,
    };
    if color.is_null()
        || src_color_space == D2D1_COLOR_SPACE_CUSTOM
        || dst_color_space == D2D1_COLOR_SPACE_CUSTOM
    {
        return zero;
    }
    let c = unsafe { ptr::read(color) };
    if src_color_space == dst_color_space {
        return c;
    }
    if src_color_space == D2D1_COLOR_SPACE_SRGB && dst_color_space == D2D1_COLOR_SPACE_SCRGB {
        return D2D1ColorF {
            r: srgb_inverse_transfer_function(c.r),
            g: srgb_inverse_transfer_function(c.g),
            b: srgb_inverse_transfer_function(c.b),
            a: c.a,
        };
    }
    if src_color_space == D2D1_COLOR_SPACE_SCRGB && dst_color_space == D2D1_COLOR_SPACE_SRGB {
        return D2D1ColorF {
            r: srgb_transfer_function(c.r),
            g: srgb_transfer_function(c.g),
            b: srgb_transfer_function(c.b),
            a: c.a,
        };
    }
    zero
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f32, b: f32, eps: f32) -> bool {
        (a - b).abs() <= eps
    }

    #[test]
    fn rotate_90_degrees() {
        let mut m = D2D1Matrix3x2F {
            m11: 0.0,
            m12: 0.0,
            m21: 0.0,
            m22: 0.0,
            m31: 0.0,
            m32: 0.0,
        };
        unsafe { D2D1MakeRotateMatrix(90.0, D2D1Point2F { x: 0.0, y: 0.0 }, &mut m) };
        assert!(approx(m.m11, 0.0, 1e-6));
        assert!(approx(m.m12, 1.0, 1e-6));
        assert!(approx(m.m21, -1.0, 1e-6));
        assert!(approx(m.m22, 0.0, 1e-6));
        assert!(approx(m.m31, 0.0, 1e-6));
        assert!(approx(m.m32, 0.0, 1e-6));

        unsafe { D2D1MakeRotateMatrix(90.0, D2D1Point2F { x: 1.0, y: 2.0 }, &mut m) };
        assert!(approx(m.m31, 3.0, 1e-5));
        assert!(approx(m.m32, 1.0, 1e-5));
    }

    #[test]
    fn singular_and_invertible_matrix() {
        let mut singular = D2D1Matrix3x2F {
            m11: 2.0,
            m12: 4.0,
            m21: 1.0,
            m22: 2.0,
            m31: 3.0,
            m32: 5.0,
        };
        assert_eq!(unsafe { D2D1IsMatrixInvertible(&singular) }, 0);
        assert_eq!(unsafe { D2D1InvertMatrix(&mut singular) }, 0);

        let orig = D2D1Matrix3x2F {
            m11: 2.0,
            m12: 1.0,
            m21: 0.5,
            m22: 3.0,
            m31: 4.0,
            m32: -2.0,
        };
        let mut inv = orig;
        assert_eq!(unsafe { D2D1IsMatrixInvertible(&orig) }, 1);
        assert_eq!(unsafe { D2D1InvertMatrix(&mut inv) }, 1);
        assert!(approx(orig.m11 * inv.m11 + orig.m12 * inv.m21, 1.0, 1e-6));
        assert!(approx(orig.m11 * inv.m12 + orig.m12 * inv.m22, 0.0, 1e-6));
        assert!(approx(orig.m21 * inv.m11 + orig.m22 * inv.m21, 0.0, 1e-6));
        assert!(approx(orig.m21 * inv.m12 + orig.m22 * inv.m22, 1.0, 1e-6));
        assert!(approx(
            orig.m31 * inv.m11 + orig.m32 * inv.m21 + inv.m31,
            0.0,
            1e-5
        ));
        assert!(approx(
            orig.m31 * inv.m12 + orig.m32 * inv.m22 + inv.m32,
            0.0,
            1e-5
        ));
    }

    #[test]
    fn trig_and_vec3_length() {
        for &angle in &[0.0f32, 0.5, 1.23, -2.7, 10.0, 100.0] {
            let mut s = 0.0f32;
            let mut c = 0.0f32;
            unsafe { D2D1SinCos(angle, &mut s, &mut c) };
            assert!(approx(s * s + c * c, 1.0, 1e-6), "angle={angle}: s={s}, c={c}");
            let t = D2D1Tan(angle);
            assert!(approx(t, s / c, 1e-5));
        }
        assert_eq!(D2D1Vec3Length(3.0, 4.0, 0.0), 5.0);
        let scale = D2D1Matrix3x2F {
            m11: 3.0,
            m12: 0.0,
            m21: 0.0,
            m22: -5.0,
            m31: 10.0,
            m32: 20.0,
        };
        assert!(approx(unsafe { D2D1ComputeMaximumScaleFactor(&scale) }, 5.0, 1e-6));
    }

    #[test]
    fn convert_color_space_roundtrip() {
        let srgb = D2D1ColorF {
            r: 0.5,
            g: 0.02,
            b: 1.0,
            a: 0.75,
        };
        let scrgb =
            unsafe { D2D1ConvertColorSpace(D2D1_COLOR_SPACE_SRGB, D2D1_COLOR_SPACE_SCRGB, &srgb) };
        let back =
            unsafe { D2D1ConvertColorSpace(D2D1_COLOR_SPACE_SCRGB, D2D1_COLOR_SPACE_SRGB, &scrgb) };
        assert!(approx(back.r, srgb.r, 1e-5));
        assert!(approx(back.g, srgb.g, 1e-5));
        assert!(approx(back.b, srgb.b, 1e-5));
        assert_eq!(back.a, srgb.a);
    }
}
