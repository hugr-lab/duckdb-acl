//===----------------------------------------------------------------------===//
// acl_quack_load.hpp — the memory of a quack client's bulk load (spec 245)
//
// quack decodes a SEND_DATA batch as it arrives: the rows wait for the INSERT as vectors, in memory the pool does not
// see. Here a batch waits as it came - the request's body, in memory of the database's allocator and counted in the
// pool - and the scan decodes one chunk of it at a time. Loads share the streams' budget with the reads (spec 187):
// a batch without room keeps its request waiting, and the client with it.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_pool_bytes.hpp"
#include "acl_quack_batch.hpp"

#include "duckdb/common/shared_ptr.hpp"
#include "quack_insert_stream.hpp"

#include <functional>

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

	//! A sealed body is read up to what the client sent, never into the rest of the buffer (spec 266)
	void ReadData(data_ptr_t buffer, idx_t read_size) override;
	void ReadData(QueryContext context, data_ptr_t buffer, idx_t read_size) override;

	static constexpr idx_t INITIAL_MAX = 16ULL * 1024 * 1024;

	//! spec 269: what the buffer takes is counted in the pool while the request is read and handled. `ask`: the pool
	//! makes room for it if it can
	void CountArrived(DatabaseInstance &db, bool ask = true);
	//! ... and no more: its batch is judged by its bytes now (AclQuackLoadAdmit)
	void ForgetArrived();

private:
	idx_t size = 0;
	PoolHeld arrived {MemoryTag::EXTENSION};
};

//! A request's body as it comes (spec 269). Its first bytes are its header: whose message it is decides how much more
//! is read. Until then it is held in HEADER_MAX bytes at most
class AclQuackReceiver {
public:
	static constexpr idx_t HEADER_MAX = 4096;
	//! A CONNECT: a token, and what the client says of itself
	static constexpr idx_t STRANGER_MAX = 64ULL * 1024;

	//! `known`: whether the door seated a connection of this id
	AclQuackReceiver(const weak_ptr<DatabaseInstance> &db, idx_t announced, std::function<bool(const string &)> known);

	//! False: the request is refused, and nothing more of it is to be read
	bool Write(const char *data, idx_t size);
	//! The request is whole. False: it is refused - it is no message
	bool Seal();
	MemoryStream &Stream() {
		return body ? *body : nothing;
	}
	const string &Refusal() const {
		return refusal;
	}

private:
	bool Refuse(const string &why);
	//! Reads the header once it is here. False: refused
	bool ReadHeader(bool whole);

	shared_ptr<DatabaseInstance> db;
	idx_t announced;
	std::function<bool(const string &)> known;
	string head;
	bool decided = false;
	idx_t most = STRANGER_MAX;
	idx_t received = 0;
	shared_ptr<AclQuackBody> body;
	MemoryStream nothing; // the instance is gone: HandleMessage answers that without reading
	string refusal = "acl: the request is no quack message";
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
	//! The batch's next chunk with rows, or null at its end - its memory is given back then. The scan hands the chunk
	//! on by reference, so it holds what duckdb may read as values of `types`, or it is an error (spec 266). It is
	//! this reader's, and the next call writes over it
	optional_ptr<DataChunk> Next(ClientContext &context, const vector<LogicalType> &types);

private:
	void Close();
	//! One encoded chunk into `chunk`: its rows
	idx_t Read(ClientContext &context, const vector<LogicalType> &types);

	vector<unique_ptr<DataChunk>> held;
	const_data_ptr_t bytes = nullptr;
	idx_t size = 0;
	idx_t left = 0;
	//! Decoded into for every chunk, in the pool's memory
	unique_ptr<DataChunk> chunk;
	//! The types as the client wrote them in the chunk before: the same bytes again need no decoding
	string known_types;
	//! Per column: its values hold text somewhere (the check looks at every byte then)
	vector<bool> has_text;
};

} // namespace acl
} // namespace duckdb
