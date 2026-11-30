#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinarySchemaId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldDescriptor {
    pub name: &'static str,
    pub offset: usize,
    pub size: usize,
}

#[derive(Debug, Clone)]
pub struct SchemaRegistry {
    pub schema_id: BinarySchemaId,
    pub version: u32,
    pub alignment: usize,
    pub fields: &'static [FieldDescriptor],
}

impl SchemaRegistry {
    pub fn validate(
        &self,
        received_schema_id: BinarySchemaId,
        received_version: u32,
    ) -> Result<(), &'static str> {
        if self.schema_id != received_schema_id {
            return Err("schema id mismatch");
        }
        if self.version != received_version {
            return Err("schema version mismatch");
        }
        if !self.has_required_alignment() {
            return Err("schema alignment mismatch");
        }
        Ok(())
    }

    pub fn has_required_alignment(&self) -> bool {
        matches!(self.alignment, 64 | 128) && self.alignment.is_power_of_two()
    }

    pub fn fields_are_monotonic(&self) -> bool {
        self.fields
            .windows(2)
            .all(|pair| pair[0].offset + pair[0].size <= pair[1].offset)
    }

    pub fn is_valid(&self) -> bool {
        self.has_required_alignment() && self.fields_are_monotonic()
    }
}

pub const NERVE_FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "message_id",
        offset: 0,
        size: 16,
    },
    FieldDescriptor {
        name: "session_id",
        offset: 16,
        size: 16,
    },
    FieldDescriptor {
        name: "sender",
        offset: 32,
        size: 16,
    },
    FieldDescriptor {
        name: "kind",
        offset: 48,
        size: 4,
    },
    FieldDescriptor {
        name: "timestamp",
        offset: 56,
        size: 8,
    },
];

pub const NERVE_SCHEMA: SchemaRegistry = SchemaRegistry {
    schema_id: BinarySchemaId(0xAE1515),
    version: 1,
    alignment: 64,
    fields: NERVE_FIELDS,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_accepts_64_and_128_alignment_and_rejects_other_alignments() {
        assert!(NERVE_SCHEMA.has_required_alignment());
        let reg_128 = SchemaRegistry {
            alignment: 128,
            ..NERVE_SCHEMA.clone()
        };
        assert!(reg_128.has_required_alignment());
        assert!(reg_128.is_valid());
        assert!(reg_128.validate(NERVE_SCHEMA.schema_id, 1).is_ok());

        for bad in [0usize, 32, 96, 256] {
            let reg_bad = SchemaRegistry {
                alignment: bad,
                ..NERVE_SCHEMA.clone()
            };
            assert!(!reg_bad.has_required_alignment());
            assert!(reg_bad.validate(NERVE_SCHEMA.schema_id, 1).is_err());
        }
    }
}
