//===----------------------------------------------------------------------===//
// acl_value_check.hpp — whether bytes a client sent are a value of the type it named (spec 266)
//
// duckdb reads the inside of these types without looking whether it holds together: its own writers made them. A door
// asks here before duckdb sees them.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/types/datetime.hpp"
#include "duckdb/common/types/interval.hpp"
#include "utf8proc_wrapper.hpp"

// the TDS door's build brings simdutf for its own transcoding
#ifdef ACL_TSQL_ENABLED
#include <simdutf.h>
#endif

namespace duckdb {
namespace acl {

inline bool AsciiBytes(const_data_ptr_t bytes, idx_t count) {
	uint8_t high = 0;
	for (idx_t i = 0; i < count; i++) {
		high |= bytes[i];
	}
	return (high & 0x80) == 0;
}

//! Whether the bytes are UTF-8. Asked of a column's text at once, not of each string (spec 266): the strings then only
//! have to begin and end between characters, see `WholeCharacters`
inline bool ValidText(const_data_ptr_t bytes, idx_t count) {
#ifdef ACL_TSQL_ENABLED
	return simdutf::validate_utf8(const_char_ptr_cast(bytes), count);
#else
	return Utf8Proc::IsValid(const_char_ptr_cast(bytes), count);
#endif
}

//! A piece of valid UTF-8 that cuts no character at either end
inline bool WholeCharacters(const_data_ptr_t bytes, idx_t count) {
	return count == 0 || ((bytes[0] & 0xC0) != 0x80 && bytes[count - 1] < 0xC0 &&
	                      (count < 2 || bytes[count - 2] < 0xE0) && (count < 3 || bytes[count - 3] < 0xF0));
}

//! BIT: a byte saying how many bits of the next one are padding, then the bits
inline bool ValidBitValue(const_data_ptr_t bytes, idx_t size) {
	return size > 0 && bytes[0] < 8 && (size > 1 || bytes[0] == 0);
}

//! BIGNUM: three bytes of sign and length, then that many bytes
inline bool ValidBignumValue(const_data_ptr_t bytes, idx_t size) {
	if (size < 4) {
		return false;
	}
	uint32_t header = uint32_t(bytes[0]) << 16 | uint32_t(bytes[1]) << 8 | uint32_t(bytes[2]);
	if ((bytes[0] & 0x80) == 0) {
		header = ~header; // a negative number is written inverted
	}
	return (header & 0x7FFFFF) == size - 3;
}

//! TIME: from midnight to midnight
inline bool ValidTimeMicros(int64_t micros) {
	return micros >= 0 && micros <= Interval::MICROS_PER_DAY;
}

//! TIME WITH TIME ZONE: a time, and an offset within the range duckdb prints
inline bool ValidTimeTZValue(dtime_tz_t value) {
	return (value.bits & dtime_tz_t::OFFSET_MASK) <= uint64_t(2 * dtime_tz_t::MAX_OFFSET) &&
	       ValidTimeMicros(value.time().value);
}

} // namespace acl
} // namespace duckdb
