//===----------------------------------------------------------------------===//
// acl_quack_wire.hpp — a client's encoded rows, read within what it sent (spec 266)
//
// duckdb's BinaryDeserializer reads bytes duckdb wrote: a size it reads is allocated before it is checked, and nesting
// is counted, never limited. This one reads the same encoding from a client. Every read ends at the last byte received,
// a size is held against the bytes left before anybody allocates for it, and nesting is limited. The decoding of
// vectors and types stays duckdb's own (Vector::Deserialize, LogicalType::Deserialize).
//
// It reads out of the buffer directly, where BinaryDeserializer takes each byte of a number through a virtual call: the
// checks cost less than what they replace.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_value_check.hpp"
#include "duckdb/common/serializer/deserializer.hpp"
#include "duckdb/common/types.hpp"

#include <array>
#include <cstring>

namespace duckdb {
namespace acl {

class AclQuackWireReader : public Deserializer {
public:
	//! `row_limit`: the most rows a list may announce beyond the bytes that are left (a constant child has one value
	//! for any number of rows) - the memory the session may use, at a byte a row
	AclQuackWireReader(const_data_ptr_t data_p, idx_t size_p, idx_t row_limit_p)
	    : data(data_p), size(size_p), row_limit(row_limit_p) {
		deserialize_enum_from_string = false;
	}

	//! Objects within objects: a level of a nested type takes up to three
	static constexpr idx_t MAX_DEPTH = 256;

	void Begin() {
		OnObjectBegin();
	}
	void End() {
		OnObjectEnd();
	}
	idx_t Position() const {
		return position;
	}
	idx_t Left() const {
		return size - position;
	}
	//! The bytes at `from`, for a comparison with bytes read before
	const_data_ptr_t At(idx_t from) const {
		return data + from;
	}
	//! `bytes` were compared and are not read
	void Skip(idx_t bytes) {
		Need(bytes);
		position += bytes;
	}

	//! What is known of the strings' bytes read since WatchText, each vector's looked at as one run
	enum class Text : uint8_t {
		ASCII, //! nothing is left to ask of a string
		UTF8,  //! ... only whether it cuts a character
		OTHER  //! each string is asked: a BLOB is among them, or it is no text
	};
	void WatchText(bool watch) {
		watch_text = watch;
		text = Text::ASCII;
	}
	Text TextRead() const {
		return text;
	}

	bool CanDeserializeProperty(const field_id_t field_id, const char *) override {
		return PeekField() == field_id;
	}

protected:
	//! What is known of an object being read
	struct Level {
		bool encoded = false;  //! its vector named its encoding
		uint8_t type_id = 0;   //! it is a type of this id ...
		uint8_t type_info = 0; //! ... whose parameters are of this kind
	};

	[[noreturn]] static void Broken(const char *what) {
		throw SerializationException("acl: the client's data %s", what);
	}
	void Need(idx_t bytes) const {
		if (bytes > size - position) {
			Broken("ends before what it announces");
		}
	}

	field_id_t PeekField() {
		if (!has_field) {
			field = ReadFixed<field_id_t>();
			has_field = true;
		}
		return field;
	}
	void OnPropertyBegin(const field_id_t field_id, const char *tag) override {
		if (PeekField() != field_id) {
			throw SerializationException("acl: the client's data has field %d where field %d is expected", field,
			                             field_id);
		}
		TakeField(tag);
	}
	void OnPropertyEnd() override {
	}
	bool OnOptionalPropertyBegin(const field_id_t field_id, const char *tag) override {
		if (PeekField() != field_id) {
			return false;
		}
		TakeField(tag);
		return true;
	}
	void OnOptionalPropertyEnd(bool) override {
	}
	void TakeField(const char *tag_p) {
		has_field = false;
		tag = tag_p;
		if (field == VECTOR_TYPE) {
			// duckdb's reader takes an encoding within an encoding, one stack frame each; its writer never nests them
			auto &level = levels[depth];
			if (level.encoded) {
				Broken("encodes a vector twice");
			}
			level.encoded = true;
		}
	}

	void OnObjectBegin() override {
		if (++depth >= MAX_DEPTH) {
			Broken("is nested too deep");
		}
		levels[depth] = Level();
	}
	void OnObjectEnd() override {
		if (PeekField() != MESSAGE_TERMINATOR_FIELD_ID) {
			throw SerializationException("acl: the client's data has field %d where an object ends", field);
		}
		has_field = false;
		auto &level = levels[depth];
		if (level.type_info <= static_cast<uint8_t>(LogicalTypeInfoType::GENERIC_TYPE_INFO) &&
		    NeedsParameters(static_cast<LogicalTypeId>(level.type_id))) {
			// duckdb casts to the parameters such a type must have
			Broken("has a nested type without its parameters");
		}
		depth--;
	}
	static bool NeedsParameters(LogicalTypeId id) {
		switch (id) {
		case LogicalTypeId::DECIMAL:
		case LogicalTypeId::ENUM:
		case LogicalTypeId::STRUCT:
		case LogicalTypeId::TUPLE:
		case LogicalTypeId::UNION:
		case LogicalTypeId::VARIANT:
		case LogicalTypeId::LIST:
		case LogicalTypeId::MAP:
		case LogicalTypeId::ARRAY:
			return true;
		default:
			return false;
		}
	}

	idx_t OnListBegin() override {
		auto count = Unsigned<uint64_t>();
		Need(count); // an element is a byte at least
		return count;
	}
	void OnListEnd() override {
	}
	bool OnNullableBegin() override {
		return ReadBool();
	}
	void OnNullableEnd() override {
	}

	bool ReadBool() override {
		return ReadFixed<uint8_t>() != 0;
	}
	char ReadChar() override {
		return ReadFixed<char>();
	}
	int8_t ReadSignedInt8() override {
		return Signed<int8_t>();
	}
	uint8_t ReadUnsignedInt8() override {
		auto value = Unsigned<uint8_t>();
		// the two bytes that say what a type is: its id, and - an object further in - the kind of its parameters
		if (field == TYPE_FIELD && tag) {
			if (strcmp(tag, "id") == 0) {
				levels[depth].type_id = value;
			} else if (depth > 0 && strcmp(tag, "type") == 0) {
				levels[depth - 1].type_info = value;
			}
		}
		return value;
	}
	int16_t ReadSignedInt16() override {
		return Signed<int16_t>();
	}
	uint16_t ReadUnsignedInt16() override {
		return Unsigned<uint16_t>();
	}
	int32_t ReadSignedInt32() override {
		return Signed<int32_t>();
	}
	uint32_t ReadUnsignedInt32() override {
		return Unsigned<uint32_t>();
	}
	int64_t ReadSignedInt64() override {
		return Signed<int64_t>();
	}
	uint64_t ReadUnsignedInt64() override {
		auto value = Unsigned<uint64_t>();
		// the sizes duckdb allocates for before it reads what they count
		switch (field) {
		case DICT_COUNT:
			if (value > selected) {
				Broken("has a dictionary larger than the vector that uses it");
			}
			break;
		case LIST_SIZE:
			if (value > Left() && value > row_limit) {
				Broken("has a list of more rows than the session's memory holds");
			}
			break;
		case BYTE_LENGTH:
		case ENUM_VALUES:
			Need(value);
			break;
		default:
			break;
		}
		return value;
	}
	float ReadFloat() override {
		return ReadFixed<float>();
	}
	double ReadDouble() override {
		return ReadFixed<double>();
	}
	string ReadString() override {
		auto length = Unsigned<uint32_t>();
		Need(length);
		if (watch_text) {
			LookAtText(data + position, length);
		}
		string result(const_char_ptr_cast(data + position), length);
		position += length;
		return result;
	}
	hugeint_t ReadHugeInt() override {
		auto upper = Signed<int64_t>();
		auto lower = Unsigned<uint64_t>();
		return hugeint_t(upper, lower);
	}
	uhugeint_t ReadUhugeInt() override {
		auto upper = Unsigned<uint64_t>();
		auto lower = Unsigned<uint64_t>();
		return uhugeint_t(upper, lower);
	}
	void ReadDataPtr(data_ptr_t &ptr, idx_t count) override {
		if (Unsigned<uint64_t>() != count) {
			Broken("has a column of another length than its rows");
		}
		Need(count);
		auto source = data + position;
		if (count > 0) {
			memcpy(ptr, source, count);
		}
		if (field == SELECTION) {
			selected = count / sizeof(sel_t);
		} else if (field == BYTE_DATA && watch_text) {
			LookAtText(source, count);
		}
		position += count;
	}

private:
	//! Fields of duckdb's Vector and type serialization (vector.cpp, dictionary_vector.cpp, logical_type_info.cpp) that
	//! are looked at on the way
	static constexpr field_id_t VECTOR_TYPE = 90;
	static constexpr field_id_t SELECTION = 91;
	static constexpr field_id_t DICT_COUNT = 92;
	static constexpr field_id_t TYPE_FIELD = 100;
	static constexpr field_id_t LIST_SIZE = 104;
	static constexpr field_id_t BYTE_LENGTH = 107;
	static constexpr field_id_t BYTE_DATA = 109;
	static constexpr field_id_t ENUM_VALUES = 200;

	void LookAtText(const_data_ptr_t bytes, idx_t count) {
		if (text != Text::OTHER && !AsciiBytes(bytes, count)) {
			text = ValidText(bytes, count) ? Text::UTF8 : Text::OTHER;
		}
	}

	template <class T>
	T ReadFixed() {
		Need(sizeof(T));
		T value;
		memcpy(&value, data + position, sizeof(T));
		position += sizeof(T);
		return value;
	}
	//! A LEB128 number, refused where its bits do not fit T
	template <class T>
	T Unsigned() {
		uint64_t value = 0;
		for (idx_t shift = 0; shift < 64; shift += 7) {
			Need(1);
			uint8_t byte = data[position++];
			auto bits = uint64_t(byte & 0x7F);
			if (shift == 63 && bits > 1) {
				break;
			}
			value |= bits << shift;
			if (!(byte & 0x80)) {
				if (value > uint64_t(NumericLimits<T>::Maximum())) {
					break;
				}
				return static_cast<T>(value);
			}
		}
		Broken("has a number out of range");
	}
	template <class T>
	T Signed() {
		uint64_t value = 0;
		for (idx_t shift = 0; shift < 64; shift += 7) {
			Need(1);
			uint8_t byte = data[position++];
			value |= uint64_t(byte & 0x7F) << shift;
			if (!(byte & 0x80)) {
				if (shift + 7 < 64 && (byte & 0x40)) {
					value |= ~uint64_t(0) << (shift + 7);
				}
				auto number = static_cast<int64_t>(value);
				if (number < int64_t(NumericLimits<T>::Minimum()) || number > int64_t(NumericLimits<T>::Maximum())) {
					break;
				}
				return static_cast<T>(number);
			}
		}
		Broken("has a number out of range");
	}

	const_data_ptr_t data;
	idx_t size;
	idx_t row_limit;
	idx_t position = 0;
	//! The field read last, or - `has_field` - the one looked at ahead
	field_id_t field = 0;
	bool has_field = false;
	const char *tag = nullptr;
	//! The rows of the last selection read: a dictionary's size follows it
	idx_t selected = 0;
	bool watch_text = false;
	Text text = Text::ASCII;
	idx_t depth = 0;
	std::array<Level, MAX_DEPTH> levels;
};

} // namespace acl
} // namespace duckdb
