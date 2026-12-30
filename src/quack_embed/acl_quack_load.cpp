//===----------------------------------------------------------------------===//
// acl_quack_load.cpp — the memory of a quack client's bulk load (spec 245)
//===----------------------------------------------------------------------===//

#include "acl_quack_load.hpp"

#include "acl_quack_wire.hpp"
#include "acl_value_check.hpp"
#include "duckdb/common/serializer/binary_deserializer.hpp"
#include "duckdb/common/type_visitor.hpp"
#include "duckdb/common/types/cast_helpers.hpp"
#include "duckdb/common/types/decimal.hpp"
#include "duckdb/common/types/geometry.hpp"
#include "duckdb/common/types/hugeint.hpp"
#include "duckdb/common/types/variant.hpp"
#include "duckdb/common/vector/array_vector.hpp"
#include "duckdb/common/vector/dictionary_vector.hpp"
#include "duckdb/common/vector/flat_vector.hpp"
#include "duckdb/common/vector/list_vector.hpp"
#include "duckdb/common/vector/sequence_vector.hpp"
#include "duckdb/common/vector/shredded_vector.hpp"
#include "duckdb/common/vector/string_vector.hpp"
#include "duckdb/common/vector/struct_vector.hpp"
#include "duckdb/common/vector/union_vector.hpp"
#include "duckdb/common/vector/variant_vector.hpp"
#include "duckdb/storage/buffer_manager.hpp"

namespace duckdb {
namespace acl {

namespace {

struct AclQuackBodyHolder : public AuxiliaryDataHolder {
	explicit AclQuackBodyHolder(shared_ptr<AclQuackBody> body_p) : body(std::move(body_p)) {
	}
	shared_ptr<AclQuackBody> body;
};

[[noreturn]] void NotAValue(const LogicalType &type) {
	throw InvalidInputException("acl: a batch of the load holds what is not a value of type %s", type.ToString());
}

//! The client's type is the statement's, but for names. The statement's own type says how the vectors are read, so a
//! difference that matters would only read the client's bytes as other values: it is refused to say so
bool SameType(const LogicalType &sent, const LogicalType &type) {
	auto same_id = sent.id() == type.id() || (sent.IsJSONType() && type.id() == LogicalTypeId::VARCHAR) ||
	               (sent.InternalType() == PhysicalType::STRUCT && type.InternalType() == PhysicalType::STRUCT &&
	                sent.id() != LogicalTypeId::VARIANT && type.id() != LogicalTypeId::VARIANT &&
	                sent.id() != LogicalTypeId::UNION && type.id() != LogicalTypeId::UNION);
	if (!same_id || sent.InternalType() != type.InternalType()) {
		return false;
	}
	switch (type.id()) {
	case LogicalTypeId::DECIMAL:
		return DecimalType::GetWidth(sent) == DecimalType::GetWidth(type) &&
		       DecimalType::GetScale(sent) == DecimalType::GetScale(type);
	case LogicalTypeId::ENUM:
		return EnumType::GetSize(sent) == EnumType::GetSize(type);
	default:
		break;
	}
	switch (type.InternalType()) {
	case PhysicalType::STRUCT: {
		auto &sent_children = StructType::GetChildTypes(sent);
		auto &children = StructType::GetChildTypes(type);
		if (sent_children.size() != children.size()) {
			return false;
		}
		for (idx_t i = 0; i < children.size(); i++) {
			if (!SameType(sent_children[i].second, children[i].second)) {
				return false;
			}
		}
		return true;
	}
	case PhysicalType::LIST:
		return SameType(ListType::GetChildType(sent), ListType::GetChildType(type));
	case PhysicalType::ARRAY:
		return ArrayType::GetSize(sent) == ArrayType::GetSize(type) &&
		       SameType(ArrayType::GetChildType(sent), ArrayType::GetChildType(type));
	default:
		return true;
	}
}

//! Whether every valid value of a flat or constant vector passes `valid`; a vector without NULLs is one plain loop
template <class T, class FUNC>
bool AllValid(const Vector &vector, idx_t count, FUNC valid) {
	auto values = FlatVector::GetDataUnsafe<T>(vector);
	auto &validity = vector.Buffer().GetValidityMask();
	bool all = true;
	if (validity.CannotHaveNull()) {
		for (idx_t i = 0; i < count; i++) {
			all = valid(values[i]) && all;
		}
		return all;
	}
	for (idx_t i = 0; i < count; i++) {
		all = all && (!validity.RowIsValid(i) || valid(values[i]));
	}
	return all;
}

bool ValidGeometry(const string_t &wkb) {
	StringHeap heap;
	string_t read;
	// a value that is read into other bytes is not in the form duckdb keeps
	return Geometry::FromBinary(wkb, read, heap, false) && read == wkb;
}

//! A LEB128 number within the blob
bool BlobNumber(const_data_ptr_t blob, idx_t size, idx_t &at, uint32_t &result) {
	uint64_t value = 0;
	for (idx_t shift = 0; shift < 35; shift += 7) {
		if (at >= size) {
			return false;
		}
		uint8_t byte = blob[at++];
		value |= uint64_t(byte & 0x7F) << shift;
		if (!(byte & 0x80)) {
			result = static_cast<uint32_t>(value);
			return value <= NumericLimits<uint32_t>::Maximum();
		}
	}
	return false;
}

//! What a VARIANT value of the given type holds in the blob, from `at` on
bool ValidVariantScalar(VariantLogicalType type, const_data_ptr_t blob, idx_t size, idx_t at) {
	idx_t bytes = 0;
	switch (type) {
	case VariantLogicalType::VARIANT_NULL:
	case VariantLogicalType::BOOL_TRUE:
	case VariantLogicalType::BOOL_FALSE:
		return true;
	case VariantLogicalType::INT8:
	case VariantLogicalType::UINT8:
		bytes = 1;
		break;
	case VariantLogicalType::INT16:
	case VariantLogicalType::UINT16:
		bytes = 2;
		break;
	case VariantLogicalType::INT32:
	case VariantLogicalType::UINT32:
	case VariantLogicalType::FLOAT:
	case VariantLogicalType::DATE:
		bytes = 4;
		break;
	case VariantLogicalType::INT64:
	case VariantLogicalType::UINT64:
	case VariantLogicalType::DOUBLE:
	case VariantLogicalType::TIME_MICROS:
	case VariantLogicalType::TIME_NANOS:
	case VariantLogicalType::TIME_MICROS_TZ:
	case VariantLogicalType::TIMESTAMP_SEC:
	case VariantLogicalType::TIMESTAMP_MILIS:
	case VariantLogicalType::TIMESTAMP_MICROS:
	case VariantLogicalType::TIMESTAMP_NANOS:
	case VariantLogicalType::TIMESTAMP_MICROS_TZ:
	case VariantLogicalType::TIMESTAMP_NANOS_TZ:
		bytes = 8;
		break;
	case VariantLogicalType::INT128:
	case VariantLogicalType::UINT128:
	case VariantLogicalType::UUID:
	case VariantLogicalType::INTERVAL:
		bytes = 16;
		break;
	case VariantLogicalType::DECIMAL: {
		uint32_t width, scale;
		if (!BlobNumber(blob, size, at, width) || !BlobNumber(blob, size, at, scale) ||
		    width > Decimal::MAX_WIDTH_DECIMAL || !Decimal::IsValidWidthScale(static_cast<uint8_t>(width), 0) ||
		    scale > width) {
			return false;
		}
		bytes = GetTypeIdSize(VariantDecimalData(width, scale, nullptr).GetPhysicalType());
		break;
	}
	case VariantLogicalType::VARCHAR:
	case VariantLogicalType::BLOB:
	case VariantLogicalType::BIGNUM:
	case VariantLogicalType::BITSTRING:
	case VariantLogicalType::GEOMETRY: {
		uint32_t length;
		if (!BlobNumber(blob, size, at, length) || length > size - at) {
			return false;
		}
		auto value = blob + at;
		switch (type) {
		case VariantLogicalType::VARCHAR:
			return ValidText(const_data_ptr_cast(value), length);
		case VariantLogicalType::BIGNUM:
			return ValidBignumValue(value, length);
		case VariantLogicalType::BITSTRING:
			return ValidBitValue(value, length);
		case VariantLogicalType::GEOMETRY:
			return ValidGeometry(string_t(const_char_ptr_cast(value), length));
		default:
			return true;
		}
	}
	default:
		return false;
	}
	if (at > size || bytes > size - at) {
		return false;
	}
	int64_t number = 0;
	switch (type) {
	case VariantLogicalType::TIME_MICROS:
		memcpy(&number, blob + at, sizeof(number));
		return ValidTimeMicros(number);
	case VariantLogicalType::TIME_NANOS:
		memcpy(&number, blob + at, sizeof(number));
		return number >= 0 && number <= Interval::NANOS_PER_DAY;
	case VariantLogicalType::TIME_MICROS_TZ:
		memcpy(&number, blob + at, sizeof(number));
		return ValidTimeTZValue(dtime_tz_t(static_cast<uint64_t>(number)));
	default:
		return true;
	}
}

//! The canonical (unshredded) layout of a VARIANT: four lists whose entries name each other by number. duckdb follows
//! the numbers without looking, down to the leaves
class VariantRows {
public:
	VariantRows(const Vector &vector, idx_t count) : format(Unify(vector)), data(format) {
		for (idx_t row = 0; ok && row < count; row++) {
			ok = !data.RowIsValid(row) || ValidRow(row);
		}
	}
	bool Ok() const {
		return ok;
	}
	//! How many values a row has, and the type of one
	idx_t Values(idx_t row) const {
		return data.RowIsValid(row) ? data.GetValuesListEntry(row).length : 0;
	}
	bool IsObject(idx_t row, idx_t value) const {
		return data.GetTypeId(row, value) == VariantLogicalType::OBJECT;
	}

private:
	//! As deep as duckdb reads JSON: the readers of a VARIANT call themselves per level
	static constexpr idx_t MAX_LEVELS = 1000;

	RecursiveUnifiedVectorFormat Unify(const Vector &vector) {
		RecursiveUnifiedVectorFormat result;
		Vector::RecursiveToUnifiedFormat(vector, result);
		return result;
	}
	static bool Valid(const UnifiedVectorFormat &column, idx_t row) {
		return column.validity.RowIsValid(column.sel->get_index(row));
	}

	bool ValidRow(idx_t row) {
		auto &keys = UnifiedVariantVector::GetKeys(format);
		if (!Valid(keys, row) || !Valid(UnifiedVariantVector::GetChildren(format), row) ||
		    !Valid(UnifiedVariantVector::GetValues(format), row) ||
		    !Valid(UnifiedVariantVector::GetData(format), row)) {
			return false;
		}
		auto values = data.GetValuesListEntry(row);
		auto children = data.GetChildrenListEntry(row);
		auto key_count = data.GetKeysCount(row);
		auto key_offset = keys.GetData<list_entry_t>()[keys.sel->get_index(row)].offset;
		auto &blob_value = data.GetData(row);
		auto blob = const_data_ptr_cast(blob_value.GetData());
		auto size = blob_value.GetSize();
		if (values.length == 0) {
			return false; // the root is value 0
		}
		parents.assign(values.length, 0);
		for (idx_t value = 0; value < values.length; value++) {
			if (!Valid(UnifiedVariantVector::GetValuesTypeId(format), values.offset + value) ||
			    !Valid(UnifiedVariantVector::GetValuesByteOffset(format), values.offset + value)) {
				return false;
			}
			auto type = data.GetTypeId(row, value);
			idx_t at = data.GetByteOffset(row, value);
			if (type != VariantLogicalType::OBJECT && type != VariantLogicalType::ARRAY) {
				if (!ValidVariantScalar(type, blob, size, at)) {
					return false;
				}
				continue;
			}
			uint32_t count, first;
			if (!BlobNumber(blob, size, at, count)) {
				return false;
			}
			if (count == 0) {
				continue;
			}
			if (!BlobNumber(blob, size, at, first) || first > children.length || count > children.length - first) {
				return false;
			}
			for (idx_t i = first; i < idx_t(first) + count; i++) {
				if (!Valid(UnifiedVariantVector::GetChildrenValuesIndex(format), children.offset + i)) {
					return false;
				}
				auto child = data.GetValuesIndex(row, i);
				// a value has one parent: shared, a small blob would unfold without end
				if (child >= values.length || parents[child] != 0) {
					return false;
				}
				parents[child] = value + 1;
				if (type == VariantLogicalType::OBJECT) {
					if (!data.KeysIndexIsValid(row, i)) {
						return false;
					}
					auto key = data.GetKeysIndex(row, i);
					if (key >= key_count || !Valid(UnifiedVariantVector::GetKeysEntry(format), key_offset + key)) {
						return false;
					}
				}
			}
		}
		return Levels(values.length);
	}

	//! With one parent each, the values are trees unless they close a ring: every walk up ends, and soon
	bool Levels(idx_t count) {
		levels.assign(count, 0);
		for (idx_t value = 0; value < count; value++) {
			idx_t above = 0;
			auto at = value;
			while (parents[at] != 0 && levels[at] == 0) {
				at = parents[at] - 1;
				if (++above > MAX_LEVELS) {
					return false;
				}
			}
			auto level = levels[at] + above;
			if (level > MAX_LEVELS) {
				return false;
			}
			for (at = value; parents[at] != 0 && levels[at] == 0; at = parents[at] - 1) {
				levels[at] = level--;
			}
		}
		return true;
	}

	RecursiveUnifiedVectorFormat format;
	UnifiedVariantVectorData data;
	vector<idx_t> parents;
	vector<idx_t> levels;
	bool ok = true;
};

//! One layer of a shredded VARIANT: STRUCT(typed_value, untyped_value_index), or a plain value. `rows` names the row of
//! the canonical part each entry belongs to (INVALID_INDEX: nobody reads the entry)
bool ValidShredded(const Vector &layer, const vector<idx_t> &rows, const VariantRows &canonical) {
	if (layer.GetType().id() != LogicalTypeId::STRUCT) {
		return !layer.GetType().IsNested();
	}
	auto &entries = StructVector::GetEntries(layer);
	if (entries.empty() || entries.size() > 2) {
		return false;
	}
	UnifiedVectorFormat outer, typed;
	layer.ToUnifiedFormat(outer);
	entries[0].ToUnifiedFormat(typed);
	auto &type = entries[0].GetType();
	if (entries.size() == 2) {
		if (entries[1].GetType().id() != LogicalTypeId::UINTEGER) {
			return false;
		}
		UnifiedVectorFormat untyped;
		entries[1].ToUnifiedFormat(untyped);
		auto numbers = untyped.GetData<uint32_t>();
		for (idx_t i = 0; i < rows.size(); i++) {
			auto at = untyped.sel->get_index(i);
			if (rows[i] == DConstants::INVALID_INDEX || !untyped.validity.RowIsValid(at) || numbers[at] == 0) {
				continue;
			}
			// numbered from 1; beside a typed object it is the object's other fields
			if (numbers[at] > canonical.Values(rows[i])) {
				return false;
			}
			if (type.id() == LogicalTypeId::STRUCT && typed.validity.RowIsValid(typed.sel->get_index(i)) &&
			    !canonical.IsObject(rows[i], numbers[at] - 1)) {
				return false;
			}
		}
	}
	switch (type.id()) {
	case LogicalTypeId::STRUCT:
		for (auto &field : StructVector::GetEntries(entries[0])) {
			if (!ValidShredded(field, rows, canonical)) {
				return false;
			}
		}
		return true;
	case LogicalTypeId::LIST: {
		auto lists = typed.GetData<list_entry_t>();
		vector<idx_t> child_rows(ListVector::GetListSize(entries[0]), DConstants::INVALID_INDEX);
		for (idx_t i = 0; i < rows.size(); i++) {
			auto at = typed.sel->get_index(i);
			if (rows[i] == DConstants::INVALID_INDEX || !typed.validity.RowIsValid(at)) {
				continue;
			}
			for (idx_t k = lists[at].offset; k < lists[at].offset + lists[at].length; k++) {
				if (child_rows[k] != DConstants::INVALID_INDEX && child_rows[k] != rows[i]) {
					return false; // an element of two rows has numbers of one of them
				}
				child_rows[k] = rows[i];
			}
		}
		return ValidShredded(ListVector::GetChild(entries[0]), child_rows, canonical);
	}
	default:
		return !type.IsNested();
	}
}

bool ValidVariant(const Vector &vector, idx_t count) {
	if (vector.GetVectorType() != VectorType::SHREDDED_VECTOR) {
		return VariantRows(vector, count).Ok();
	}
	VariantRows canonical(ShreddedVector::GetUnshreddedVector(vector), count);
	if (!canonical.Ok()) {
		return false;
	}
	duckdb::vector<idx_t> rows(count);
	for (idx_t i = 0; i < count; i++) {
		rows[i] = i;
	}
	return ValidShredded(ShreddedVector::GetShreddedVector(vector), rows, canonical);
}

//! duckdb reads a vector it is handed as its writers left it. This one a client wrote: every encoding in it is one its
//! type can have, and every value one of its type. `text`: what is known of its strings already
void CheckVector(const Vector &vector, idx_t count, AclQuackWireReader::Text text) {
	auto &type = vector.GetType();
	switch (vector.GetVectorType()) {
	case VectorType::CONSTANT_VECTOR:
		count = MinValue<idx_t>(count, 1);
		break;
	case VectorType::FLAT_VECTOR:
		break;
	case VectorType::DICTIONARY_VECTOR: {
		// all of it: a consumer may copy the dictionary whole
		auto &child = DictionaryVector::Child(vector);
		CheckVector(child, child.size(), text);
		return;
	}
	case VectorType::SEQUENCE_VECTOR: {
		// what duckdb can write out: a signed number, start and step within its type
		int64_t start, increment;
		SequenceVector::GetSequence(vector, start, increment);
		auto physical = type.InternalType();
		auto number = physical == PhysicalType::INT8 || physical == PhysicalType::INT16 ||
		              physical == PhysicalType::INT32 || physical == PhysicalType::INT64;
		if (!type.IsNumeric() || !number) {
			NotAValue(type);
		}
		auto end = int64_t(NumericLimits<int64_t>::Maximum() >> (64 - 8 * GetTypeIdSize(physical)));
		if (start > end || start < -end - 1 || increment > end || increment < -end - 1) {
			NotAValue(type);
		}
		if (type.id() == LogicalTypeId::DECIMAL) {
			Vector written(Vector::Ref(vector));
			written.Flatten();
			CheckVector(written, count, text);
		}
		return;
	}
	case VectorType::SHREDDED_VECTOR:
		CheckVector(ShreddedVector::GetUnshreddedVector(vector), count, text);
		CheckVector(ShreddedVector::GetShreddedVector(vector), count, text);
		if (!ValidVariant(vector, count)) {
			NotAValue(type);
		}
		return;
	default:
		NotAValue(type);
	}

	bool valid = true;
	switch (type.id()) {
	case LogicalTypeId::BOOLEAN:
		valid = AllValid<uint8_t>(vector, count, [](uint8_t value) { return value < 2; });
		break;
	case LogicalTypeId::ENUM: {
		auto size = EnumType::GetSize(type);
		switch (type.InternalType()) {
		case PhysicalType::UINT8:
			valid = AllValid<uint8_t>(vector, count, [size](uint8_t value) { return value < size; });
			break;
		case PhysicalType::UINT16:
			valid = AllValid<uint16_t>(vector, count, [size](uint16_t value) { return value < size; });
			break;
		default:
			valid = AllValid<uint32_t>(vector, count, [size](uint32_t value) { return value < size; });
			break;
		}
		break;
	}
	case LogicalTypeId::DECIMAL: {
		auto width = DecimalType::GetWidth(type);
		switch (type.InternalType()) {
		case PhysicalType::INT16: {
			auto end = static_cast<int32_t>(NumericHelper::POWERS_OF_TEN[width]);
			valid = AllValid<int16_t>(vector, count, [end](int16_t value) { return value > -end && value < end; });
			break;
		}
		case PhysicalType::INT32: {
			auto end = NumericHelper::POWERS_OF_TEN[width];
			valid = AllValid<int32_t>(vector, count, [end](int32_t value) { return value > -end && value < end; });
			break;
		}
		case PhysicalType::INT64: {
			auto end = NumericHelper::POWERS_OF_TEN[width];
			valid = AllValid<int64_t>(vector, count, [end](int64_t value) { return value > -end && value < end; });
			break;
		}
		default: {
			auto end = Hugeint::POWERS_OF_TEN[width];
			valid = AllValid<hugeint_t>(vector, count, [end](hugeint_t value) { return value > -end && value < end; });
			break;
		}
		}
		break;
	}
	case LogicalTypeId::TIME:
		valid = AllValid<int64_t>(vector, count, [](int64_t value) { return ValidTimeMicros(value); });
		break;
	case LogicalTypeId::TIME_NS:
		valid = AllValid<int64_t>(vector, count,
		                          [](int64_t value) { return value >= 0 && value <= Interval::NANOS_PER_DAY; });
		break;
	case LogicalTypeId::TIME_TZ:
		valid = AllValid<dtime_tz_t>(vector, count, [](dtime_tz_t value) { return ValidTimeTZValue(value); });
		break;
	case LogicalTypeId::CHAR:
	case LogicalTypeId::VARCHAR:
		valid =
		    text == AclQuackWireReader::Text::ASCII || AllValid<string_t>(vector, count, [&](const string_t &value) {
			    auto bytes = const_data_ptr_cast(value.GetData());
			    return text == AclQuackWireReader::Text::UTF8 ? WholeCharacters(bytes, value.GetSize())
			                                                  : ValidText(bytes, value.GetSize());
		    });
		break;
	case LogicalTypeId::BIT:
		valid = AllValid<string_t>(vector, count, [](const string_t &value) {
			return ValidBitValue(const_data_ptr_cast(value.GetData()), value.GetSize());
		});
		break;
	case LogicalTypeId::BIGNUM:
		valid = AllValid<string_t>(vector, count, [](const string_t &value) {
			return ValidBignumValue(const_data_ptr_cast(value.GetData()), value.GetSize());
		});
		break;
	case LogicalTypeId::GEOMETRY:
		valid = AllValid<string_t>(vector, count, [](const string_t &value) { return ValidGeometry(value); });
		break;
	default:
		break;
	}
	if (!valid) {
		NotAValue(type);
	}

	switch (type.InternalType()) {
	case PhysicalType::STRUCT:
		for (auto &entry : StructVector::GetEntries(vector)) {
			CheckVector(entry, count, text);
		}
		break;
	case PhysicalType::LIST:
		CheckVector(ListVector::GetChild(vector), ListVector::GetListSize(vector), text);
		break;
	case PhysicalType::ARRAY:
		CheckVector(ArrayVector::GetChild(vector), ArrayType::GetSize(type) * count, text);
		break;
	default:
		break;
	}
	if (type.id() == LogicalTypeId::VARIANT && !ValidVariant(vector, count)) {
		NotAValue(type);
	}
	if (type.id() == LogicalTypeId::UNION) {
		auto &tags = StructVector::GetEntries(vector)[0];
		auto members = UnionType::GetMemberCount(type);
		UnifiedVectorFormat format;
		tags.ToUnifiedFormat(format);
		auto values = format.GetData<union_tag_t>();
		auto &validity = vector.Buffer().GetValidityMask();
		for (idx_t i = 0; i < count; i++) {
			auto at = format.sel->get_index(i);
			if (validity.RowIsValid(i) && (!format.validity.RowIsValid(at) || values[at] >= members)) {
				NotAValue(type);
			}
		}
	}
}

bool HasText(const LogicalType &type) {
	return TypeVisitor::Contains(type, [](const LogicalType &part) {
		return part.id() == LogicalTypeId::VARCHAR || part.id() == LogicalTypeId::CHAR ||
		       part.id() == LogicalTypeId::VARIANT;
	});
}

} // namespace

AclQuackBody::AclQuackBody(shared_ptr<DatabaseInstance> db, idx_t announced)
    : AclQuackBatchStream(std::move(db),
                          MaxValue<idx_t>(DEFAULT_INITIAL_CAPACITY, MinValue<idx_t>(announced, INITIAL_MAX))) {
}

void AclQuackBody::ReadData(data_ptr_t buffer, idx_t read_size) {
	ReadData(QueryContext(), buffer, read_size);
}

void AclQuackBody::ReadData(QueryContext context, data_ptr_t buffer, idx_t read_size) {
	auto position = GetPosition();
	if (position > size || read_size > size - position) {
		throw SerializationException("acl: the request ends before what it announces");
	}
	MemoryStream::ReadData(context, buffer, read_size);
}

void AclQuackBody::CountArrived(DatabaseInstance &db, bool ask) {
	auto capacity = GetCapacity();
	auto counted = NumericCast<idx_t>(arrived.Held());
	if (capacity > counted) {
		arrived.Attach(db);
		// it is here: the pool makes room if it can, and counts it if not
		if (!ask || !arrived.Reserve(db, capacity - counted)) {
			arrived.Add(capacity - counted);
		}
	}
}

void AclQuackBody::ForgetArrived() {
	arrived.Release(NumericCast<idx_t>(arrived.Held()));
}

AclQuackReceiver::AclQuackReceiver(const weak_ptr<DatabaseInstance> &db_p, idx_t announced_p,
                                   std::function<bool(const string &)> known_p)
    : db(db_p.lock()), announced(announced_p), known(std::move(known_p)) {
}

bool AclQuackReceiver::Refuse(const string &why) {
	refusal = why;
	body.reset();
	return false;
}

bool AclQuackReceiver::ReadHeader(bool whole) {
	auto bytes = const_data_ptr_cast(head.data());
	MessageHeader header(MessageType::INVALID, string());
	try {
		AclQuackWireReader reader(bytes, head.size(), 0);
		reader.Begin();
		header = MessageHeader::Deserialize(reader);
		reader.End();
	} catch (std::exception &) {
		// cut short, or no header: more of it may tell
		return whole || head.size() >= HEADER_MAX ? Refuse(refusal) : true;
	}
	decided = true;
	if (header.type != MessageType::CONNECTION_REQUEST) {
		if (!known(header.connection_id)) {
			return Refuse("acl: this connection is not known on this node - connect again");
		}
		most = NumericLimits<idx_t>::Maximum(); // the listener's own bound on a request
	} else if (announced > most) {
		return Refuse("acl: the request is too large for a client that has not connected");
	}
	body = make_shared_ptr<AclQuackBody>(db, announced);
	body->WriteData(const_cast<data_ptr_t>(bytes), head.size()); // NOLINT: WriteData reads it
	head = string();
	return true;
}

bool AclQuackReceiver::Write(const char *data, idx_t size) {
	if (!db) {
		return true;
	}
	received += size;
	if (!decided) {
		head.append(data, size);
		if (!ReadHeader(false)) {
			return false;
		}
	} else {
		body->WriteData(reinterpret_cast<data_ptr_t>(const_cast<char *>(data)), size); // NOLINT: as above
	}
	if (received > most) {
		return Refuse("acl: the request is too large for a client that has not connected");
	}
	if (body) {
		body->CountArrived(*db);
	}
	return true;
}

bool AclQuackReceiver::Seal() {
	if (!db) {
		return true;
	}
	if (!decided && !ReadHeader(true)) {
		return false;
	}
	body->Sealed();
	try {
		// quack's reader takes a string's length for granted and allocates it: the message is read once by one that
		// does not. A load's rows are read so as they are inserted
		AclQuackWireReader reader(body->GetData(), body->Size(), 0);
		reader.Begin();
		auto type = MessageHeader::Deserialize(reader).type;
		reader.End();
		switch (type) {
		case MessageType::SEND_DATA_REQUEST:
			reader.Begin();
			reader.ReadPropertyWithDefault<string>(1, "stream_id");
			break;
		case MessageType::CONNECTION_REQUEST:
		case MessageType::PREPARE_REQUEST:
		case MessageType::FETCH_REQUEST:
		case MessageType::DISCONNECT_MESSAGE:
		case MessageType::CANCEL_REQUEST:
		case MessageType::ACKNOWLEDGEMENT:
		case MessageType::HEARTBEAT_REQUEST:
			reader.Begin();
			QuackMessage::Deserialize(reader, type);
			reader.End();
			break;
		default:
			break; // the server refuses it by its type
		}
	} catch (std::exception &) {
		return Refuse("acl: the request is no quack message");
	}
	return true;
}

unique_ptr<QuackMessage> AclQuackReadSendData(MemoryStream &stream, BinaryDeserializer &deserializer,
                                              MessageHeader header) {
	auto &body = dynamic_cast<AclQuackBody &>(stream);
	// the fields of SendDataRequestMessage::Deserialize; its chunk count has no reader
	string stream_id;
	idx_t chunk_count;
	optional_idx total_batches;
	optional_idx batch_index;
	deserializer.Begin();
	deserializer.ReadPropertyWithDefault<string>(1, "stream_id", stream_id);
	deserializer.ReadPropertyWithExplicitDefault<idx_t>(2, "chunk_count", chunk_count, 0);
	deserializer.ReadPropertyWithExplicitDefault<optional_idx>(3, "total_batches", total_batches, optional_idx());
	deserializer.ReadPropertyWithExplicitDefault<optional_idx>(4, "batch_index", batch_index, optional_idx());
	deserializer.End();

	auto message = make_uniq<AclQuackSendData>(header.connection_id, std::move(stream_id), body);
	message->SetHeader(std::move(header));
	message->SetTotalBatches(total_batches);
	message->SetBatchIndex(batch_index);
	if (chunk_count == 0) {
		return std::move(message);
	}
	auto start = body.GetPosition();
	if (start >= body.Size()) {
		throw SerializationException("send_data_request announces %llu chunks and carries none", chunk_count);
	}
	auto encoded = body.Size() - start;
	if (encoded > NumericLimits<uint32_t>::Maximum()) {
		throw InvalidInputException("acl: a batch of a bulk load is larger than 4 GiB");
	}

	auto batch = make_uniq<DataChunk>();
	batch->Initialize(Allocator::DefaultAllocator(), {LogicalType::BLOB, LogicalType::UBIGINT}, 1);
	FlatVector::GetDataMutable<string_t>(batch->data[0])[0] =
	    string_t(const_char_ptr_cast(body.GetData() + start), NumericCast<uint32_t>(encoded));
	StringVector::AddAuxiliaryData(batch->data[0], make_uniq<AclQuackBodyHolder>(body.shared_from_this()));
	FlatVector::GetDataMutable<uint64_t>(batch->data[1])[0] = chunk_count;
	batch->SetChildCardinality(1);
	message->Chunks().push_back(std::move(batch));
	return std::move(message);
}

idx_t AclQuackLoadBytes(DataChunk &batch) {
	return FlatVector::GetData<string_t>(batch.data[0])[0].GetSize();
}

void AclQuackLoadReader::Open(vector<unique_ptr<DataChunk>> batch) {
	Close();
	held = std::move(batch);
	if (held.empty()) {
		return;
	}
	auto &row = *held[0];
	auto &encoded = FlatVector::GetData<string_t>(row.data[0])[0];
	bytes = const_data_ptr_cast(encoded.GetData());
	size = encoded.GetSize();
	left = FlatVector::GetData<uint64_t>(row.data[1])[0];
}

void AclQuackLoadReader::Close() {
	bytes = nullptr;
	size = 0;
	held.clear();
	left = 0;
}

optional_ptr<DataChunk> AclQuackLoadReader::Next(ClientContext &context, const vector<LogicalType> &types) {
	while (left > 0) {
		idx_t rows;
		try {
			rows = Read(context, types);
		} catch (OutOfMemoryException &) {
			throw; // the session's own limit, or the node's
		} catch (std::exception &ex) {
			// whatever duckdb's reader calls it - an INTERNAL error too - it is the client's data
			throw InvalidInputException(ErrorData(ex).RawMessage());
		}
		left--;
		if (rows > 0) { // a chunk of no rows is the end of the scan to duckdb
			return *chunk;
		}
	}
	Close();
	return nullptr;
}

//! DataChunk::Deserialize, for a chunk a client wrote: its fields, held against the statement's types
idx_t AclQuackLoadReader::Read(ClientContext &context, const vector<LogicalType> &types) {
	AclQuackWireReader reader(bytes, size, BufferManager::GetBufferManager(context).GetOperatorMemoryLimit());
	reader.Begin();
	idx_t rows = reader.ReadProperty<sel_t>(100, "rows");
	if (rows > STANDARD_VECTOR_SIZE) {
		throw InvalidInputException("acl: a chunk of the load has %llu rows, more than %llu", rows,
		                            idx_t(STANDARD_VECTOR_SIZE));
	}
	auto start = reader.Position();
	if (!known_types.empty() && known_types.size() <= reader.Left() &&
	    memcmp(reader.At(start), known_types.data(), known_types.size()) == 0) {
		reader.Skip(known_types.size());
	} else {
		bool same = true;
		idx_t sent = 0;
		reader.ReadList(101, "types", [&](Deserializer::List &list, idx_t i) {
			auto type = list.ReadElement<LogicalType>();
			sent++;
			same = same && i < types.size() && SameType(type, types[i]);
		});
		if (!same || sent != types.size()) {
			throw InvalidInputException("acl: a batch of the load is not of the types the statement was prepared with");
		}
		known_types.assign(const_char_ptr_cast(reader.At(start)), reader.Position() - start);
	}
	if (!chunk) {
		chunk = make_uniq<DataChunk>();
		// the pool's memory: a list as long as a client says is allocated within the session's limit
		chunk->Initialize(BufferAllocator::Get(context), types);
		for (auto &type : types) {
			has_text.push_back(HasText(type));
		}
	} else {
		chunk->Reset();
	}
	idx_t columns = 0;
	reader.ReadList(102, "columns", [&](Deserializer::List &list, idx_t i) {
		if (i >= types.size()) {
			throw InvalidInputException("acl: a chunk of the load has more columns than types");
		}
		auto &column = chunk->data[i];
		reader.WatchText(has_text[i]);
		list.ReadObject([&](Deserializer &object) { column.Deserialize(object, rows); });
		if (rows > 0) {
			CheckVector(column, rows, reader.TextRead());
		}
		columns++;
	});
	if (columns != types.size()) {
		throw InvalidInputException("acl: a chunk of the load has %llu columns of %llu", columns, types.size());
	}
	reader.End();
	chunk->SetChildCardinality(rows);
	bytes += reader.Position();
	size -= reader.Position();
	return rows;
}

} // namespace acl
} // namespace duckdb
