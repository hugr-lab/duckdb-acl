//===----------------------------------------------------------------------===//
// acl_quack_load.hpp — the memory of a quack client's bulk load (spec 245)
//
// quack decodes a SEND_DATA batch as it arrives: the rows wait for the INSERT as vectors, in memory the pool does not
// see. Here a batch waits as it came - the request's body, in memory of the database's allocator and counted in the
// pool - and the scan decodes one chunk of it at a time. Loads share the streams' budget with the reads (spec 187):
// a batch without room keeps its request waiting, and the client with it.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_quack_batch.hpp"

#include "duckdb/common/shared_ptr.hpp"
#include "quack_insert_stream.hpp"

namespace duckdb {
namespace acl {

//! The body of one request, written by the HTTP layer
class AclQuackBody : public AclQuackBatchStream, public enable_shared_from_this<AclQuackBody> {
public:
	//! `announced` is the request's Content-Length: a hint, never trusted for more than INITIAL_MAX
	AclQuackBody(shared_ptr<DatabaseInstance> db, idx_t announced);

	//! What the client sent ends here: the buffer behind it is larger
	void Sealed() {
		size = GetPosition();
	}
	idx_t Size() const {
		return size;
	}

	static constexpr idx_t INITIAL_MAX = 16ULL * 1024 * 1024;

private:
	idx_t size = 0;
};

//! quack's message, with the body its rows are still in
class AclQuackSendData : public SendDataRequestMessage {
public:
	AclQuackSendData(string connection_id, string stream_id, AclQuackBody &body)
	    : SendDataRequestMessage(std::move(connection_id), std::move(stream_id)), body(body.shared_from_this()) {
	}
	shared_ptr<AclQuackBody> body;
};

//! QuackMessage::DeserializeMessage for SEND_DATA: the rows stay in the body. The message's one chunk is a row of
//! (the encoded chunks, how many) and holds the body; quack's stream buffer carries it as any other
unique_ptr<QuackMessage> AclQuackReadSendData(MemoryStream &body, BinaryDeserializer &deserializer,
                                              MessageHeader header);
//! Before a batch goes into the stream's buffer: it takes its bytes from the pool, and waits here until they fit.
//! The batch the INSERT reads next always gets in, so a load cannot stop itself; a failed load waits for nothing
void AclQuackLoadAdmit(ClientContext &context, const shared_ptr<QuackInsertStream> &stream, AclQuackSendData &message);
//! The scan took the batch: it blocks no later one now
void AclQuackLoadPopped(ClientContext &context, const shared_ptr<QuackInsertStream> &stream, idx_t batch_index);
//! What such a chunk holds of the stream buffer
idx_t AclQuackLoadBytes(DataChunk &batch);

//! The scan's side: the chunks of a batch, decoded one at a time
class AclQuackLoadReader {
public:
	void Open(vector<unique_ptr<DataChunk>> batch);
	//! The batch's next chunk, or null at its end - its memory is given back then. A chunk that is not of the
	//! stream's types is an error: the scan hands it on by reference
	unique_ptr<DataChunk> Next(const vector<LogicalType> &types);

private:
	void Close();

	vector<unique_ptr<DataChunk>> held;
	unique_ptr<MemoryStream> bytes;
	idx_t left = 0;
};

} // namespace acl
} // namespace duckdb
