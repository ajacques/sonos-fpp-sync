std = "luajit"
globals = {
	base = {
		fields = {
			BIN = {},
			DEC = {},
			HEX = {},
			NONE = {},
			OCT = {},
			RANGE_STRING = {},
		},
	},
	frametype = {
		fields = {
			ACK = {},
			RESPONSE = {},
			REQUEST = {},
			NONE = {},
		},
	},
	Dissector = {
		fields = {
			get = {},
		},
	},
	DissectorTable = {
		fields = {
			get = {},
		},
	},
	Proto = {},
    ProtoExpert = {
        fields = {
            new = {},
        },
    },
    expert = {
        fields = {
            group = {
                fields = {
                    MALFORMED = {},
                },
            },
            severity = {
                fields = {
                    ERROR = {},
                }
            }
        },
    },
	ProtoField = {
		fields = {
            bool = {},
            float = {},
			framenum = {},
            int8 = {},
            int16 = {},
            int32 = {},
            int64 = {},
            ipv4 = {},
            string = {},
            stringz = {},
			uint8 = {},
			uint16 = {},
			uint24 = {},
			uint32 = {},
			uint64 = {},
		},
	},
}