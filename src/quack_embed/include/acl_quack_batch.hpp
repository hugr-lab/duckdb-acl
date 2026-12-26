//===----------------------------------------------------------------------===//
// acl_quack_batch.hpp — the memory of a quack stream's batch (spec 244)
//
// A batch is written into memory of the DATABASE's allocator, through its BlockAllocator. quack's own writer takes
// Allocator::DefaultAllocator(): in a loadable extension that is the extension's copy of it - on Linux a second
// jemalloc, whose freed pages nobody returns to the system, while the pool's count (spec 187) already says they are
// free. The BlockAllocator counts what is freed through it, and duckdb returns the freed pages before they and the
// pool's memory together pass `memory_limit`.
//
// It allocates and never asks: whether a batch fits, and who waits, stays spec 187's.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/allocator.hpp"
#include "duckdb/common/serializer/binary_serializer.hpp"
#include "duckdb/common/serializer/memory_stream.hpp"
#include "quack_message.hpp"

namespace duckdb {
namespace acl {

//! quack's wire options (QuackWireSerializationOptions in quack_message.cpp, file-static there). sync.py fails if
//! quack's definition changes.
SerializationOptions AclQuackWireOptions();

//! An allocator over the instance's BlockAllocator. It holds the instance: the memory is given back through it.
class AclQuackBatchAllocator {
public:
	explicit AclQuackBatchAllocator(shared_ptr<DatabaseInstance> db);

	Allocator &Get() {
		return allocator;
	}

private:
	shared_ptr<DatabaseInstance> db;
	Allocator allocator;
};

//! What a batch gives back once its memory is freed: its bytes in the pool (spec 187)
class AclQuackBatchAccount {
public:
	virtual ~AclQuackBatchAccount() = default;
};

//! What outlives a batch's memory: a base class before MemoryStream, so it goes after MemoryStream freed the buffer
struct AclQuackBatchKeeper {
	explicit AclQuackBatchKeeper(shared_ptr<DatabaseInstance> db) : memory(std::move(db)) {
	}
	AclQuackBatchAllocator memory;
	unique_ptr<AclQuackBatchAccount> account;
};

//! A batch's bytes, from the writer to the last response that carries them
class AclQuackBatchStream : private AclQuackBatchKeeper, public MemoryStream {
public:
	AclQuackBatchStream(shared_ptr<DatabaseInstance> db, idx_t capacity)
	    : AclQuackBatchKeeper(std::move(db)), MemoryStream(memory.Get(), capacity) {
	}
	void SetAccount(unique_ptr<AclQuackBatchAccount> account_p) {
		account = std::move(account_p);
	}
};

//! The buffer a batch starts with. A batch is cut once it is past `target`, and the buffer doubles when it is full:
//! from a power of two, as quack starts, the last chunk of every batch doubles it for nothing. So it starts where
//! doubling ends an eighth above the target; `previous`, the size of the batch before (0 = none), is taken with an
//! eighth more
idx_t AclQuackBatchCapacity(idx_t target, idx_t previous);

//! QuackServerStreamBufferBytes - the door's setting, at most a quarter of the node's memory limit - and at most a
//! quarter of the session's `operator_memory_limit` (spec 246); 0 = no limit
idx_t AclQuackStreamBufferBytes(ClientContext &context);

//! quack's QuackChunkPayloadWriter, writing into an AclQuackBatchStream. sync.py fails if quack's changes.
class AclQuackPayloadWriter {
public:
	AclQuackPayloadWriter(ClientContext &context, idx_t capacity_hint);

	void AppendChunk(DataChunk &chunk);
	idx_t SizeBytes() const;
	idx_t AllocatedBytes() const;
	QuackChunkPayloadWriter::SealedPayload Seal();

private:
	unique_ptr<MemoryStream> stream;
	unique_ptr<BinarySerializer> serializer;
	idx_t chunk_count = 0;
	idx_t sealed_size = 0;
};

} // namespace acl
} // namespace duckdb
