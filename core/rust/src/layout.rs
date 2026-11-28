use crate::schema::NERVE_SCHEMA;

pub const CACHE_LINE_BYTES: usize = if cfg!(target_arch = "aarch64") {
    128
} else {
    64
};

pub fn expected_cache_line_bytes() -> usize {
    CACHE_LINE_BYTES
}

pub fn expected_header_bytes() -> usize {
    64
}

pub fn expected_payload_alignment() -> usize {
    NERVE_SCHEMA.alignment
}

pub fn is_valid_cache_line_alignment(alignment: usize) -> bool {
    matches!(alignment, 64 | 128) && alignment.is_power_of_two()
}

pub fn is_expected_alignment(alignment: usize) -> bool {
    is_valid_cache_line_alignment(alignment)
}

pub fn is_expected_header_size(header_size: usize) -> bool {
    matches!(header_size, 64 | 128)
}

pub fn expected_message_metadata_size() -> usize {
    expected_header_bytes()
}

pub fn validate_layout(header_size: usize, alignment: usize) -> bool {
    is_expected_header_size(header_size) && is_expected_alignment(alignment)
}

pub fn validate_message_shape(header_size: usize, alignment: usize, payload_len: usize) -> bool {
    validate_layout(header_size, alignment) && payload_len > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_accepts_64_and_128_byte_cache_lines_only() {
        assert_eq!(expected_header_bytes(), 64);
        assert_eq!(expected_payload_alignment(), 64);
        assert!(expected_cache_line_bytes() == 64 || expected_cache_line_bytes() == 128);
        assert!(is_expected_alignment(64));
        assert!(is_expected_alignment(128));
        assert!(!is_expected_alignment(32));
        assert!(!is_expected_alignment(256));
        assert!(is_expected_header_size(64));
        assert!(is_expected_header_size(128));
        assert!(!is_expected_header_size(96));
        assert!(validate_layout(64, 64));
        assert!(validate_layout(128, 128));
        assert!(!validate_layout(32, 64));
    }
}
