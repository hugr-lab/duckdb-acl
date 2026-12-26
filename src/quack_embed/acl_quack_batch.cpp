//===----------------------------------------------------------------------===//
// acl_quack_batch.cpp — the memory of a quack stream's batch (spec 244; acl_quack_batch.hpp says why)
//===----------------------------------------------------------------------===//

#include "acl_quack_batch.hpp"

#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/block_allocator.hpp"

namespace duckdb {
namespace acl {

namespace {

//! Not owning: AclQuackBatchAllocator holds the instance and outlives its Allocator
struct BatchAllocatorData : public PrivateAllocatorData {
	explicit BatchAllocatorData(BlockAllocator &blocks_p) : blocks(blocks_p) {
	}
	BlockAllocator &blocks;
};

BlockAllocator &Blocks(PrivateAllocatorData *data) {
	return data->Cast<BatchAllocatorData>().blocks;
}

data_ptr_t BatchAllocate(PrivateAllocatorData *data, idx_t size) {
	return Blocks(data).AllocateData(size);
}

void BatchFree(PrivateAllocatorData *data, data_ptr_t pointer, idx_t size) {
	Blocks(data).FreeData(pointer, size);
}

data_ptr_t BatchReallocate(PrivateAllocatorData *data, data_ptr_t pointer, idx_t old_size, idx_t size) {
	return Blocks(data).ReallocateData(pointer, old_size, size);
}

//! What the rebalancer cuts at: the session's setting (a resource group's limit is written into it)
idx_t TargetBatchBytes(ClientContext &context) {
	Value value;
	if (!context.TryGetCurrentSetting("acl_quack_target_batch_bytes", value) || value.IsNull()) {
		return 0;
	}
	return value.GetValue<uint64_t>();
}

} // namespace

SerializationOptions AclQuackWireOptions() {
	SerializationOptions options;
	options.storage_compatibility = StorageCompatibility::FromIndex(StorageVersion::V2_0_0);
	return options;
}

AclQuackBatchAllocator::AclQuackBatchAllocator(shared_ptr<DatabaseInstance> db_p)
    : db(std::move(db_p)),
      allocator(BatchAllocate, BatchFree, BatchReallocate, make_uniq<BatchAllocatorData>(BlockAllocator::Get(*db))) {
}

idx_t AclQuackBatchCapacity(idx_t target, idx_t previous) {
	constexpr idx_t LEAST = 65536;
	if (previous > LEAST) {
		return previous + previous / 8;
	}
	auto capacity = target + target / 8;
	while (capacity / 2 >= LEAST) {
		capacity = (capacity + 1) / 2;
	}
	return MaxValue(capacity, LEAST);
}

AclQuackPayloadWriter::AclQuackPayloadWriter(ClientContext &context, idx_t capacity_hint) {
	stream =
	    make_uniq<AclQuackBatchStream>(context.db, AclQuackBatchCapacity(TargetBatchBytes(context), capacity_hint));
	// the blob starts after the header space; the header itself is written at emit time
	stream->SetPosition(QUACK_PAYLOAD_HEADER_BYTES);
	serializer = make_uniq<BinarySerializer>(*stream, AclQuackWireOptions());
}

void AclQuackPayloadWriter::AppendChunk(DataChunk &chunk) {
	D_ASSERT(chunk.size() > 0);
	serializer->Begin();
	chunk.Serialize(*serializer);
	serializer->End();
	chunk_count++;
}

idx_t AclQuackPayloadWriter::SizeBytes() const {
	return (stream ? stream->GetPosition() : sealed_size) - QUACK_PAYLOAD_HEADER_BYTES;
}

idx_t AclQuackPayloadWriter::AllocatedBytes() const {
	return stream ? stream->GetCapacity() : sealed_size;
}

QuackChunkPayloadWriter::SealedPayload AclQuackPayloadWriter::Seal() {
	D_ASSERT(stream && chunk_count > 0);
	QuackChunkPayloadWriter::SealedPayload result;
	result.payload_size = stream->GetPosition();
	result.chunk_count = chunk_count;
	sealed_size = result.payload_size;
	result.payload = std::move(stream);
	return result;
}

} // namespace acl
} // namespace duckdb
