// A batch of a quack client's bulk load as the scan reads it (spec 245): one chunk at a time out of the request's body.
// The scan hands a chunk on by reference, so what the client sent must be what the statement was prepared with.

#include "acl_test_util.hpp"

#include "acl_quack_load.hpp"
#include "duckdb/common/serializer/binary_deserializer.hpp"

using namespace duckdb;
using namespace duckdb::acl;
using namespace acl_test;

int main() {
	return RunMain("a quack load's batch", [&] {
		DuckDB db(nullptr);
		Scenario("a batch of other types than the statement's is refused (spec 245)", [&] {
			// the scan hands a chunk on by reference: the client's types are its own word
			auto sent = [&](const LogicalType &type, idx_t announced) {
				DataChunk rows;
				rows.Initialize(Allocator::DefaultAllocator(), {type});
				rows.data[0].Reference(Value(type), count_t(3));
				rows.SetChildCardinality(3);
				auto body = make_shared_ptr<AclQuackBody>(db.instance, 0);
				SendDataRequestMessage message("connection", "stream");
				message.SetChunkCount(announced);
				message.SetBatchIndex(1);
				message.ToMemoryStream(*body);
				BinarySerializer serializer(*body, AclQuackWireOptions());
				serializer.Begin();
				rows.Serialize(serializer);
				serializer.End();
				body->Sealed();
				body->Rewind();
				BinaryDeserializer deserializer(*body);
				auto header = QuackMessage::DeserializeHeader(deserializer);
				return AclQuackReadSendData(*body, deserializer, header);
			};
			auto read = [&](const LogicalType &type, const LogicalType &prepared, idx_t announced) -> std::string {
				auto message = sent(type, announced);
				AclQuackLoadReader reader;
				reader.Open(std::move(message->Cast<SendDataRequestMessage>().Chunks()));
				message.reset(); // the batch holds the body itself
				try {
					idx_t rows = 0;
					while (auto chunk = reader.Next({prepared})) {
						rows += chunk->size();
					}
					return std::to_string(rows);
				} catch (std::exception &ex) {
					return ErrorData(ex).RawMessage();
				}
			};
			auto pair = LogicalType::STRUCT({{"a", LogicalType::BIGINT}, {"b", LogicalType::VARCHAR}});
			auto other = LogicalType::STRUCT({{"a", LogicalType::BIGINT}, {"b", LogicalType::BIGINT}});
			Check(read(LogicalType::BIGINT, LogicalType::BIGINT, 1) == "3", "a batch of the statement's types is read");
			Check(read(pair, pair, 1) == "3", "...a nested one too");
			for (auto &refused : {read(LogicalType::BIGINT, LogicalType::VARCHAR, 1), read(other, pair, 1)}) {
				Check(refused.find("not of the types") != std::string::npos, "another type is refused: " + refused);
			}
			auto cut = read(LogicalType::BIGINT, LogicalType::BIGINT, 2);
			Check(cut != "3", "a batch with fewer chunks than it announces is an error: " + cut);
		});
		Scenario("a batch's buffer is not doubled for its last chunk (spec 246)", [&] {
			// cut once past the target, by a chunk at most: what doubling ends at is an eighth above, not twice
			for (idx_t target : {idx_t(1) << 20, idx_t(8) << 20, idx_t(32) << 20}) {
				auto capacity = AclQuackBatchCapacity(target, 0);
				Check(capacity >= 65536 && capacity < 2 * 65536 + 1, "it starts small: " + std::to_string(capacity));
				while (capacity < target + target / 16) {
					capacity *= 2;
				}
				Check(capacity <= target + target / 8 + 256, "and ends near the target: " + std::to_string(capacity));
			}
			Check(AclQuackBatchCapacity(0, 0) == 65536, "no target: quack's own start");
			Check(AclQuackBatchCapacity(8 << 20, 8000000) == 9000000, "the batch before says the size, and an eighth");
		});
	});
}
