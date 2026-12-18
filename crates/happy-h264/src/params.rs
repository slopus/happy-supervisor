//! Parameter sets and slice headers (7.3.2.1, 7.3.2.2, 7.3.3) and the level choice (Annex A).

use crate::bits::BitWriter;

/// `log2_max_frame_num_minus4`: frame_num counts modulo 16.
pub const LOG2_MAX_FRAME_NUM: u32 = 4;

/// A level's limits (Table A-1): `level_idc`, MaxMBPS, MaxFS, MaxBR (kbit/s, Baseline).
const LEVELS: [(u8, u64, u64, u64); 16] = [
    (10, 1485, 99, 64),
    (11, 3000, 396, 192),
    (12, 6000, 396, 384),
    (13, 11880, 396, 768),
    (20, 11880, 396, 2000),
    (21, 19800, 792, 4000),
    (22, 20250, 1620, 4000),
    (30, 40500, 1620, 10000),
    (31, 108000, 3600, 14000),
    (32, 216000, 5120, 20000),
    (40, 245760, 8192, 20000),
    (41, 245760, 8192, 50000),
    (42, 522240, 8704, 50000),
    (50, 589824, 22080, 135000),
    (51, 983040, 36864, 240000),
    (52, 2073600, 36864, 240000),
];

/// The lowest level that holds this picture size, macroblock rate and bitrate. Sizes beyond
/// level 5.2 get 5.2: decoders take the level as a hint for buffers, which one reference frame
/// keeps small.
pub fn level_for(mb_w: usize, mb_h: usize, fps: f64, bitrate: u64) -> u8 {
    let fs = (mb_w * mb_h) as u64;
    let mbps = (fs as f64 * fps).ceil() as u64;
    for &(idc, max_mbps, max_fs, max_br) in &LEVELS {
        // A side may not exceed sqrt(8 * MaxFS) macroblocks (A.3.1 h, i).
        let max_side = ((8 * max_fs) as f64).sqrt() as u64;
        if fs <= max_fs
            && mbps <= max_mbps
            && bitrate <= max_br * 1000
            && (mb_w as u64) <= max_side
            && (mb_h as u64) <= max_side
        {
            return idc;
        }
    }
    52
}

/// The largest vertical motion vector component in quarter samples for `level` (Table A-1).
pub fn max_mv_y(level: u8) -> i32 {
    match level {
        10 => 255,
        11..=20 => 511,
        21..=30 => 1023,
        _ => 2047,
    }
}

/// Colour description written in the VUI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Color {
    pub full_range: bool,
    /// `colour_primaries`, `transfer_characteristics` and `matrix_coefficients` (Table E-3 to
    /// E-5); 1 is BT.709.
    pub primaries: u8,
    pub transfer: u8,
    pub matrix: u8,
}

impl Default for Color {
    fn default() -> Self {
        Self {
            full_range: false,
            primaries: 1,
            transfer: 1,
            matrix: 1,
        }
    }
}

pub struct Sps {
    pub level: u8,
    pub mb_w: usize,
    pub mb_h: usize,
    pub width: usize,
    pub height: usize,
    pub fps: f64,
    pub color: Color,
}

impl Sps {
    /// `seq_parameter_set_rbsp()` for Constrained Baseline: POC type 2, one reference frame,
    /// cropping to the visible size, and a VUI that says frames come out in decode order at once.
    pub fn rbsp(&self) -> Vec<u8> {
        let mut w = BitWriter::new();
        w.put(8, 66); // profile_idc: Baseline
        // constraint_set0 and constraint_set1: Constrained Baseline, which Main also decodes.
        w.put(8, 0b1100_0000);
        w.put(8, u32::from(self.level));
        w.ue(0); // seq_parameter_set_id
        w.ue(LOG2_MAX_FRAME_NUM - 4);
        w.ue(2); // pic_order_cnt_type
        w.ue(1); // max_num_ref_frames
        w.flag(false); // gaps_in_frame_num_value_allowed_flag
        w.ue(self.mb_w as u32 - 1);
        w.ue(self.mb_h as u32 - 1);
        w.flag(true); // frame_mbs_only_flag
        w.flag(true); // direct_8x8_inference_flag
        let crop_right = (self.mb_w * 16 - self.width) / 2;
        let crop_bottom = (self.mb_h * 16 - self.height) / 2;
        let crop = crop_right > 0 || crop_bottom > 0;
        w.flag(crop);
        if crop {
            w.ue(0);
            w.ue(crop_right as u32);
            w.ue(0);
            w.ue(crop_bottom as u32);
        }
        w.flag(true); // vui_parameters_present_flag
        self.vui(&mut w);
        w.trailing();
        w.finish()
    }

    fn vui(&self, w: &mut BitWriter) {
        w.flag(false); // aspect_ratio_info_present_flag
        w.flag(false); // overscan_info_present_flag
        w.flag(true); // video_signal_type_present_flag
        w.put(3, 5); // video_format: unspecified
        w.flag(self.color.full_range);
        w.flag(true); // colour_description_present_flag
        w.put(8, u32::from(self.color.primaries));
        w.put(8, u32::from(self.color.transfer));
        w.put(8, u32::from(self.color.matrix));
        w.flag(false); // chroma_loc_info_present_flag
        // Timing: a tick is half a frame, as frame rates count fields.
        let (units, scale) = timing(self.fps);
        w.flag(true); // timing_info_present_flag
        w.put(32, units);
        w.put(32, scale);
        w.flag(false); // fixed_frame_rate_flag
        w.flag(false); // nal_hrd_parameters_present_flag
        w.flag(false); // vcl_hrd_parameters_present_flag
        w.flag(false); // pic_struct_present_flag
        w.flag(true); // bitstream_restriction_flag
        w.flag(true); // motion_vectors_over_pic_boundaries_flag
        w.ue(0); // max_bytes_per_pic_denom
        w.ue(0); // max_bits_per_mb_denom
        w.ue(15); // log2_max_mv_length_horizontal
        w.ue(15); // log2_max_mv_length_vertical
        w.ue(0); // max_num_reorder_frames
        w.ue(1); // max_dec_frame_buffering
    }
}

/// `num_units_in_tick` and `time_scale` for `fps`.
fn timing(fps: f64) -> (u32, u32) {
    let rounded = fps.round();
    if (fps - rounded).abs() < 1e-6 && rounded >= 1.0 {
        (1, (2.0 * rounded) as u32)
    } else {
        (1001, (2.0 * fps * 1001.0).round().max(1.0) as u32)
    }
}

/// `pic_parameter_set_rbsp()`: CAVLC, one slice group, one active reference, QP 26, and the
/// deblocking control in each slice header.
pub fn pps_rbsp() -> Vec<u8> {
    let mut w = BitWriter::new();
    w.ue(0); // pic_parameter_set_id
    w.ue(0); // seq_parameter_set_id
    w.flag(false); // entropy_coding_mode_flag
    w.flag(false); // bottom_field_pic_order_in_frame_present_flag
    w.ue(0); // num_slice_groups_minus1
    w.ue(0); // num_ref_idx_l0_default_active_minus1
    w.ue(0); // num_ref_idx_l1_default_active_minus1
    w.flag(false); // weighted_pred_flag
    w.put(2, 0); // weighted_bipred_idc
    w.se(0); // pic_init_qp_minus26
    w.se(0); // pic_init_qs_minus26
    w.se(0); // chroma_qp_index_offset
    w.flag(true); // deblocking_filter_control_present_flag
    w.flag(false); // constrained_intra_pred_flag
    w.flag(false); // redundant_pic_cnt_present_flag
    w.trailing();
    w.finish()
}

pub const PPS_QP: i32 = 26;

/// What a slice header says.
#[derive(Clone, Copy, Debug)]
pub struct SliceHeader {
    pub first_mb: u32,
    pub idr: bool,
    pub frame_num: u32,
    pub idr_pic_id: u32,
    pub qp: u8,
    /// `disable_deblocking_filter_idc`: 0 filters every edge, 1 none, 2 all but slice edges.
    pub deblock: u8,
}

impl SliceHeader {
    /// `slice_header()` of an I (IDR) or P slice.
    pub fn write(&self, w: &mut BitWriter) {
        w.ue(self.first_mb);
        w.ue(if self.idr { 2 } else { 0 }); // slice_type: I or P
        w.ue(0); // pic_parameter_set_id
        w.put(LOG2_MAX_FRAME_NUM, self.frame_num);
        if self.idr {
            w.ue(self.idr_pic_id);
        } else {
            w.flag(false); // num_ref_idx_active_override_flag
            w.flag(false); // ref_pic_list_modification_flag_l0
        }
        // dec_ref_pic_marking(): every picture is a reference.
        if self.idr {
            w.flag(false); // no_output_of_prior_pics_flag
            w.flag(false); // long_term_reference_flag
        } else {
            w.flag(false); // adaptive_ref_pic_marking_mode_flag
        }
        w.se(i32::from(self.qp) - PPS_QP);
        w.ue(u32::from(self.deblock));
        if self.deblock != 1 {
            w.se(0); // slice_alpha_c0_offset_div2
            w.se(0); // slice_beta_offset_div2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_follow_size_and_rate() {
        // 1280x720 at 60 fps is 216000 macroblocks a second: level 3.2.
        assert_eq!(level_for(80, 45, 60.0, 6_000_000), 32);
        // 1920x1080 (1088 coded) at 60 fps: 489600 a second, level 4.2.
        assert_eq!(level_for(120, 68, 60.0, 20_000_000), 42);
        // 2560x1440 at 60 fps: level 5.1.
        assert_eq!(level_for(160, 90, 60.0, 20_000_000), 51);
        // 854x480 (864 x 480 coded) at 30 fps: 48600 a second, level 3.1.
        assert_eq!(level_for(54, 30, 30.0, 1_500_000), 31);
        assert_eq!(level_for(54, 30, 24.0, 1_500_000), 30);
        assert_eq!(level_for(160, 90, 60.0, 300_000_000), 52);
        assert_eq!(timing(60.0), (1, 120));
        assert_eq!(timing(59.94), (1001, 120_000));
    }
}
