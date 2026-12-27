#![no_std]
// Illustrative no_std API. Compiles in a Rust crate with a suitable target toolchain.
// pack/unpack: SHDCCP-EINSTEIN-2, Form ID at bits 60-63. pack_v1/unpack_v1: SHDCCP-EINSTEIN-1
// (Form ID at bits 40-43), the carrier kind EINSTEIN1_TILES.
// Every 32-bit target still serializes the canonical eight big-endian octets.
#[derive(Copy,Clone,Debug,PartialEq,Eq)]
pub struct Fields {
    pub core:u32, pub scale:u8, pub stream_slot:u8, pub form_id:u8,
    pub step_index:u8, pub gate:u8, pub structure:u8, pub wheel_unit:u8, pub cycle_step:u8
}
pub fn pack(f:Fields)->Result<[u8;8], &'static str> {
    if f.scale>15 || f.stream_slot>15 || f.form_id>15 ||
       f.step_index>15 || f.structure>3 || f.wheel_unit>7 || f.cycle_step>7 {
        return Err("range");
    }
    let word = (f.core as u64) | ((f.scale as u64)<<32) |
        ((f.stream_slot as u64)<<36) | ((f.form_id as u64)<<60) |
        ((f.step_index as u64)<<40) | ((f.gate as u64)<<44) |
        ((f.structure as u64)<<52) | ((f.wheel_unit as u64)<<54) |
        ((f.cycle_step as u64)<<57);
    Ok(word.to_be_bytes())
}
pub fn unpack(bytes:[u8;8])->Fields {
    let w=u64::from_be_bytes(bytes);
    Fields {core:w as u32, scale:((w>>32)&15)as u8,
        stream_slot:((w>>36)&15)as u8, form_id:((w>>60)&15)as u8,
        step_index:((w>>40)&15)as u8, gate:((w>>44)&255)as u8,
        structure:((w>>52)&3)as u8, wheel_unit:((w>>54)&7)as u8,
        cycle_step:((w>>57)&7)as u8}
}
pub fn pack_v1(f:Fields)->Result<[u8;8], &'static str> {
    if f.scale>15 || f.stream_slot>15 || f.form_id>15 ||
       f.step_index>15 || f.structure>3 || f.wheel_unit>7 || f.cycle_step>7 {
        return Err("range");
    }
    let word = (f.core as u64) | ((f.scale as u64)<<32) |
        ((f.stream_slot as u64)<<36) | ((f.form_id as u64)<<40) |
        ((f.step_index as u64)<<44) | ((f.gate as u64)<<48) |
        ((f.structure as u64)<<56) | ((f.wheel_unit as u64)<<58) |
        ((f.cycle_step as u64)<<61);
    Ok(word.to_be_bytes())
}
pub fn unpack_v1(bytes:[u8;8])->Fields {
    let w=u64::from_be_bytes(bytes);
    Fields {core:w as u32, scale:((w>>32)&15)as u8,
        stream_slot:((w>>36)&15)as u8, form_id:((w>>40)&15)as u8,
        step_index:((w>>44)&15)as u8, gate:((w>>48)&255)as u8,
        structure:((w>>56)&3)as u8, wheel_unit:((w>>58)&7)as u8,
        cycle_step:((w>>61)&7)as u8}
}
/// SHDCCP-EINSTEIN-1 bytes to SHDCCP-EINSTEIN-2 bytes. Lossless.
pub fn upgrade(bytes:[u8;8])->[u8;8] {
    let w=u64::from_be_bytes(bytes);
    (((w>>40)&15)<<60 | (w>>44)<<40 | (w&0xff_ffff_ffff)).to_be_bytes()
}
/// SHDCCP-EINSTEIN-2 bytes back to SHDCCP-EINSTEIN-1 bytes. Lossless.
pub fn downgrade(bytes:[u8;8])->[u8;8] {
    let w=u64::from_be_bytes(bytes);
    (((w>>40)&0xf_ffff)<<44 | (w>>60)<<40 | (w&0xff_ffff_ffff)).to_be_bytes()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn golden_and_conversions() {
        let f=Fields{core:0x04112233,scale:3,stream_slot:2,form_id:1,step_index:4,gate:0xa5,structure:1,wheel_unit:2,cycle_step:3};
        assert_eq!(pack(f),Ok(0x169a_5423_0411_2233u64.to_be_bytes()));
        assert_eq!(pack_v1(f),Ok(0x69a5_4123_0411_2233u64.to_be_bytes()));
        assert_eq!(unpack(pack(f).unwrap()),f);
        assert_eq!(unpack_v1(pack_v1(f).unwrap()),f);
        for bit in 0..64 {
            let old=(1u64<<bit).to_be_bytes();
            assert_eq!(upgrade(old),pack(unpack_v1(old)).unwrap());
            assert_eq!(downgrade(upgrade(old)),old);
        }
    }
}
