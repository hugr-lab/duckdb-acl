//===----------------------------------------------------------------------===//
// acl_quack_load.cpp — the memory of a quack client's bulk load (spec 245)
//===----------------------------------------------------------------------===//

#include "acl_quack_load.hpp"

#include "duckdb/common/serializer/binary_deserializer.hpp"
#include "duckdb/common/vector/flat_vector.hpp"
#include "duckdb/common/vector/string_vector.hpp"

namespace duckdb {
namespace acl {

namespace {

struct AclQuackBodyHolder : public AuxiliaryDataHolder {
	explicit AclQuackBodyHolder(shared_ptr<AclQuackBody> body_p) : body(std::move(body_p)) {
	}
	shared_ptr<AclQuackBody> body;
};

//! The same layout in memory, nested types included: names and aliases do not matter to a reader of the vectors
bool SameLayout(const LogicalType &left, const LogicalType &right) {
	if (left.InternalType() != right.InternalType()) {
		return false;
	}
	switch (left.InternalType()) {
	case PhysicalType::STRUCT: {
		auto &left_children = StructType::GetChildTypes(left);
		auto &right_children = StructType::GetChildTypes(right);
		if (left_children.size() != right_children.size()) {
			return false;
		}
		for (idx_t i = 0; i < left_children.size(); i++) {
			if (!SameLayout(left_children[i].second, right_children[i].second)) {
				return false;
			}
		}
		return true;
	}
	case PhysicalType::LIST:
		return SameLayout(ListType::GetChildType(left), ListType::GetChildType(right));
	case PhysicalType::ARRAY:
		return ArrayType::GetSize(left) == ArrayType::GetSize(right) &&
		       SameLayout(ArrayType::GetChildType(left), ArrayType::GetChildType(right));
	default:
		return true;
	}
}

} // namespace

AclQuackBody::AclQuackBody(shared_ptr<DatabaseInstance> db, idx_t announced)
    : AclQuackBatchStream(std::move(db),
                          MaxValue<idx_t>(DEFAULT_INITIAL_CAPACITY, MinValue<idx_t>(announced, INITIAL_MAX))) {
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
	bytes = make_uniq<MemoryStream>(data_ptr_cast(encoded.GetDataWriteable()), encoded.GetSize());
	left = FlatVector::GetData<uint64_t>(row.data[1])[0];
}

void AclQuackLoadReader::Close() {
	bytes.reset();
	held.clear();
	left = 0;
}

unique_ptr<DataChunk> AclQuackLoadReader::Next(const vector<LogicalType> &types) {
	if (left == 0) {
		Close();
		return nullptr;
	}
	auto chunk = make_uniq<DataChunk>();
	BinaryDeserializer deserializer(*bytes);
	deserializer.Begin();
	chunk->Deserialize(deserializer);
	deserializer.End();
	left--;
	bool same = chunk->ColumnCount() == types.size();
	for (idx_t i = 0; same && i < types.size(); i++) {
		same = SameLayout(chunk->data[i].GetType(), types[i]);
	}
	if (!same) {
		throw InvalidInputException("acl: a batch of the load is not of the types the statement was prepared with");
	}
	return chunk;
}

} // namespace acl
} // namespace duckdb
