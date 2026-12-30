// A batch of a quack client's bulk load as the scan reads it (spec 245): one chunk at a time out of the request's body.
// The scan hands a chunk on by reference, so what the client sent must be what the statement was prepared with, and
// every value one of its type (spec 266): duckdb reads the inside of a vector as its own writers left it.

#include "acl_test_util.hpp"

#include "acl_quack_load.hpp"
#include "duckdb/common/serializer/binary_deserializer.hpp"
#include "duckdb/common/types/column/column_data_collection.hpp"
#include "duckdb/common/vector_operations/vector_operations.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <chrono>
#include <random>

using namespace duckdb;
using namespace duckdb::acl;
using namespace acl_test;

namespace {

using Write = std::function<void(Serializer &)>;

//! A load's body of the chunks `write` puts into it
struct ClientLoad {
	ClientLoad(DuckDB &db, Connection &con_p) : instance(db.instance), con(con_p) {
	}

	AclQuackLoadReader Open(const std::vector<Write> &chunks) {
		return Raw(Bytes(chunks));
	}
	AclQuackLoadReader Read(AclQuackBody &body) {
		body.Sealed();
		body.Rewind();
		BinaryDeserializer deserializer(body);
		auto header = QuackMessage::DeserializeHeader(deserializer);
		auto message = AclQuackReadSendData(body, deserializer, header);
		AclQuackLoadReader reader;
		reader.Open(std::move(message->Cast<SendDataRequestMessage>().Chunks()));
		return reader;
	}
	AclQuackLoadReader Raw(const std::string &bytes) {
		auto body = make_shared_ptr<AclQuackBody>(instance, 0);
		body->WriteData(const_data_ptr_cast(bytes.data()), bytes.size());
		return Read(*body);
	}
	std::string Bytes(const std::vector<Write> &chunks) {
		auto body = make_shared_ptr<AclQuackBody>(instance, 0);
		SendDataRequestMessage message("connection", "stream");
		message.SetChunkCount(chunks.size());
		message.SetBatchIndex(1);
		message.ToMemoryStream(*body);
		start = body->GetPosition();
		for (auto &chunk : chunks) {
			BinarySerializer serializer(*body, AclQuackWireOptions());
			serializer.Begin();
			chunk(serializer);
			serializer.End();
		}
		return std::string(const_char_ptr_cast(body->GetData()), body->GetPosition());
	}

	//! What reading the chunks answers: the rows, or the error
	std::string Answer(const vector<LogicalType> &types, const std::vector<Write> &chunks) {
		try {
			auto reader = Open(chunks);
			idx_t rows = 0;
			while (auto chunk = reader.Next(*con.context, types)) {
				rows += chunk->size();
			}
			return std::to_string(rows);
		} catch (std::exception &ex) {
			ErrorData error(ex);
			return (error.Type() == ExceptionType::INTERNAL ? "INTERNAL " : "") + error.RawMessage();
		}
	}

	shared_ptr<DatabaseInstance> instance;
	Connection &con;
	idx_t start = 0;
};

//! A chunk of `rows` rows of one column whose vector `column` writes
Write OneColumn(const LogicalType &type, idx_t rows, const Write &column) {
	return [=](Serializer &out) {
		out.WriteProperty<sel_t>(100, "rows", static_cast<sel_t>(rows));
		out.WriteList(101, "types", 1, [&](Serializer::List &list, idx_t) { list.WriteElement(type); });
		out.WriteList(102, "columns", 1, [&](Serializer::List &list, idx_t) { list.WriteObject(column); });
	};
}

template <class T>
void Flat(Serializer &out, const std::vector<T> &values) {
	out.WriteProperty(100, "has_validity_mask", false);
	out.WriteProperty(102, "data", const_data_ptr_cast(values.data()), values.size() * sizeof(T));
}

void Strings(Serializer &out, const std::vector<std::string> &values, idx_t announced = DConstants::INVALID_INDEX) {
	std::vector<uint32_t> lengths;
	std::string bytes;
	for (auto &value : values) {
		lengths.push_back(static_cast<uint32_t>(value.size()));
		bytes += value;
	}
	out.WriteProperty(100, "has_validity_mask", false);
	out.WriteProperty(107, "byte_data_length",
	                  optional_idx(announced == DConstants::INVALID_INDEX ? bytes.size() : announced));
	out.WriteProperty(108, "length_data", const_data_ptr_cast(lengths.data()), lengths.size() * sizeof(uint32_t));
	out.WriteProperty(109, "byte_data", const_data_ptr_cast(bytes.data()), bytes.size());
}

void Lists(Serializer &out, idx_t size, const std::vector<list_entry_t> &entries, const Write &child) {
	out.WriteProperty(100, "has_validity_mask", false);
	out.WriteProperty<uint64_t>(104, "list_size", size);
	out.WriteList(105, "entries", entries.size(), [&](Serializer::List &list, idx_t i) {
		list.WriteObject([&](Serializer &entry) {
			entry.WriteProperty<uint64_t>(100, "offset", entries[i].offset);
			entry.WriteProperty<uint64_t>(101, "length", entries[i].length);
		});
	});
	out.WriteObject(106, "child", child);
}

void Fields(Serializer &out, const std::vector<Write> &fields) {
	out.WriteProperty(100, "has_validity_mask", false);
	out.WriteList(103, "children", fields.size(),
	              [&](Serializer::List &list, idx_t i) { list.WriteObject(fields[i]); });
}

//! A VARIANT of one row in its canonical layout: keys, children (key, value), values (type, byte), blob
void Canonical(Serializer &out, const std::vector<std::string> &keys, const std::vector<uint32_t> &child_keys,
               const std::vector<uint32_t> &child_values, const std::vector<uint8_t> &types,
               const std::vector<uint32_t> &bytes, const std::string &blob) {
	Fields(out, {[&](Serializer &o) {
		             Lists(o, keys.size(), {{0, keys.size()}}, [&](Serializer &c) { Strings(c, keys); });
	             },
	             [&](Serializer &o) {
		             Lists(o, child_values.size(), {{0, child_values.size()}}, [&](Serializer &c) {
			             Fields(c, {[&](Serializer &f) { Flat(f, child_keys); },
			                        [&](Serializer &f) {
				                        Flat(f, child_values);
			                        }});
		             });
	             },
	             [&](Serializer &o) {
		             Lists(o, types.size(), {{0, types.size()}}, [&](Serializer &c) {
			             Fields(c, {[&](Serializer &f) { Flat(f, types); },
			                        [&](Serializer &f) {
				                        Flat(f, bytes);
			                        }});
		             });
	             },
	             [&](Serializer &o) {
		             Strings(o, {blob});
	             }});
}

//! What a consumer does with a chunk: prints it, copies it whole, and casts it
idx_t Consume(ClientContext &context, DataChunk &chunk) {
	idx_t size = 0;
	ColumnDataCollection rows(Allocator::DefaultAllocator(), chunk.GetTypes());
	rows.Append(chunk);
	for (idx_t column = 0; column < chunk.ColumnCount(); column++) {
		for (idx_t row = 0; row < chunk.size(); row++) {
			size += chunk.GetValue(column, row).ToString().size();
		}
		Vector text(LogicalType::VARCHAR, MaxValue<idx_t>(chunk.size(), STANDARD_VECTOR_SIZE));
		VectorOperations::Cast(context, chunk.data[column], text, chunk.size());
	}
	return size;
}

} // namespace

int main() {
	return RunMain("a quack load's batch", [&] {
		DuckDB db(nullptr);
		Connection con(db);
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
					while (auto chunk = reader.Next(*con.context, {prepared})) {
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
		ClientLoad load(db, con);
		//! What `sql` gives, as a client's chunks: its types, its values, and the rows read back
		struct Sent {
			vector<LogicalType> types;
			std::vector<Write> chunks;
			std::vector<std::string> values;
			std::vector<shared_ptr<DataChunk>> held;
		};
		auto sent_by = [&](const std::string &sql) {
			Sent sent;
			auto result = con.Query(sql);
			if (result->HasError()) {
				throw std::runtime_error(sql + ": " + result->GetError());
			}
			for (auto &type : result->GetTypes()) {
				sent.types.push_back(type);
			}
			while (auto chunk = result->Fetch()) {
				if (chunk->size() == 0) {
					break;
				}
				shared_ptr<DataChunk> held(std::move(chunk));
				for (idx_t row = 0; row < held->size(); row++) {
					for (idx_t column = 0; column < held->ColumnCount(); column++) {
						sent.values.push_back(held->GetValue(column, row).ToString());
					}
				}
				sent.held.push_back(held);
				sent.chunks.push_back([held](Serializer &out) { held->Serialize(out); });
			}
			return sent;
		};
		auto one_type = "SELECT * EXCLUDE (small_enum, medium_enum, large_enum) FROM test_all_types()";
		Exec(con, "CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy')");
		Exec(con, "CREATE TABLE variants AS SELECT {'a': i, 'b': 'text ' || i, 'c': [i, i + 1]}::VARIANT AS v "
		          "FROM range(5000) t(i)");
		std::vector<std::string> queries = {
		    one_type,
		    "SELECT small_enum, medium_enum FROM test_all_types()",
		    "SELECT i, i::DECIMAL(4, 0), i::DECIMAL(38, 5), 'row ' || i AS t, i % 3 = 0 AS b FROM range(5000) t(i)",
		    "SELECT 42 AS c, 'constant' AS t, NULL::VARCHAR AS n, [1, 2, 3] AS l, {'a': 1, 'b': 'x'} AS s "
		    "FROM range(3000)",
		    "SELECT ['sad', 'ok', 'happy'][i % 3 + 1]::mood AS m, "
		    "['привет', 'x'][i % 2 + 1] AS t FROM range(5000) t(i)",
		    "SELECT map {i: 'v' || i, i + 1: NULL} AS m, [i, i + 1]::INTEGER[2] AS a, "
		    "union_value(num := i) AS u, CASE WHEN i % 2 = 0 THEN range(i % 7) END AS l FROM range(5000) t(i)",
		    "SELECT v FROM variants",
		    "SELECT CASE WHEN i % 3 = 0 THEN i::VARIANT WHEN i % 3 = 1 THEN [i, i + 7]::VARIANT "
		    "ELSE {'k': i, 'n': {'z': i::VARCHAR}}::VARIANT END AS v FROM range(3000) t(i)",
		    "SELECT '101'::BIT || (i % 2)::VARCHAR::BIT AS b, i::BIGNUM * 1000000007 - 5 AS n, "
		    "'12:00:00+05'::TIMETZ AS z FROM range(3000) t(i)",
		};
		Scenario("what a client sends is read as it was sent, whatever its types (spec 266)", [&] {
			for (auto &sql : queries) {
				auto sent = sent_by(sql);
				auto reader = load.Open(sent.chunks);
				std::vector<std::string> values;
				while (auto chunk = reader.Next(*con.context, sent.types)) {
					for (idx_t row = 0; row < chunk->size(); row++) {
						for (idx_t column = 0; column < chunk->ColumnCount(); column++) {
							values.push_back(chunk->GetValue(column, row).ToString());
						}
					}
				}
				Check(!values.empty() && values == sent.values, std::to_string(values.size()) + " values: " + sql);
			}
		});
		std::vector<std::pair<LogicalType, std::string>> encoded; // a batch of each, for the changes below
		Scenario("the vectors a table's storage gives are read too: dictionaries, shredded VARIANTs (spec 266)", [&] {
			auto path = std::string("build/test/quack_load_266.db");
			std::remove(path.c_str());
			Exec(con, "ATTACH '" + path + "' AS disk (STORAGE_VERSION 'latest')");
			Exec(con, "CREATE TABLE disk.t AS SELECT (i % 5)::VARCHAR || ' of the few' AS d, "
			          "{'a': i, 'b': 'text ' || i, 'c': [i, i + 1]}::VARIANT AS v, i AS i FROM range(130000) t(i)");
			Exec(con, "CHECKPOINT disk");
			// a function sees the vectors as the scan made them, which is how a client's sink writes them
			std::map<std::string, idx_t> encodings;
			std::vector<shared_ptr<DataChunk>> held;
			std::vector<std::string> bytes, values;
			ScalarFunction keep("keep_as_it_is", {LogicalType::ANY}, LogicalType::BOOLEAN,
			                    [&](DataChunk &args, ExpressionState &, Vector &result) {
				                    encodings[EnumUtil::ToString(args.data[0].GetVectorType())]++;
				                    bytes.push_back(load.Bytes({[&](Serializer &out) {
					                    args.Serialize(out);
				                    }}));
				                    for (idx_t row = 0; row < args.size(); row++) {
					                    values.push_back(args.GetValue(0, row).ToString());
				                    }
				                    result.Reference(Value::BOOLEAN(true), count_t(args.size()));
			                    });
			keep.SetStability(FunctionStability::VOLATILE); // else a dictionary is handed over flat, once
			ExtensionLoader loader(*db.instance, "test");
			loader.RegisterFunction(std::move(keep));
			Exec(con, "SET threads = 1");
			for (auto &column : {"d", "v", "i"}) {
				bytes.clear();
				values.clear();
				auto type = sent_by(std::string("SELECT ") + column + " FROM disk.t LIMIT 1").types[0];
				Exec(con, std::string("SELECT count(*) FROM disk.t WHERE keep_as_it_is(") + column + ")");
				std::vector<std::string> read;
				for (auto &body : bytes) {
					auto reader = load.Raw(body);
					while (auto chunk = reader.Next(*con.context, {type})) {
						for (idx_t row = 0; row < chunk->size(); row++) {
							read.push_back(chunk->GetValue(0, row).ToString());
						}
					}
				}
				Check(read.size() == 130000 && read == values, std::string("column ") + column);
				encoded.push_back({type, bytes.back()});
			}
			for (auto &encoding : encodings) {
				std::cout << "        " << encoding.first << ": " << encoding.second << std::endl;
			}
			Check(encodings.count("DICTIONARY_VECTOR") > 0 && encodings.count("SHREDDED_VECTOR") > 0,
			      "the encodings were met");
			Exec(con, "DETACH disk");
			std::remove(path.c_str());
		});
		Scenario("a chunk that is not what it says is refused (spec 266)", [&] {
			auto refused = [&](const LogicalType &type, idx_t rows, const Write &column, const std::string &what,
			                   const std::string &expected = "acl:") {
				auto answer = load.Answer({type}, {OneColumn(type, rows, column)});
				Check(answer.find(expected) != std::string::npos && answer.find("INTERNAL") == std::string::npos,
				      what + ": " + answer);
			};
			LogicalType big = LogicalType::BIGINT;
			Exec(con, "SET memory_limit = '1GB'");
			auto longs = [](idx_t n) {
				return [n](Serializer &out) {
					Flat(out, std::vector<int64_t>(n, 7));
				};
			};
			Check(load.Answer({big}, {OneColumn(big, 3, longs(3))}) == "3", "the helper's own chunk is read");
			refused(big, 3000, longs(3000), "more rows than a vector has");
			refused(big, 3, longs(2), "fewer values than rows");
			Check(load.Answer({big}, {OneColumn(big, 0, longs(0)), OneColumn(big, 3, longs(3))}) == "3",
			      "a chunk of no rows does not end the load");

			auto columns = [&](idx_t count) {
				return Write([=](Serializer &out) {
					out.WriteProperty<sel_t>(100, "rows", 2);
					out.WriteList(101, "types", 2, [&](Serializer::List &list, idx_t) { list.WriteElement(big); });
					out.WriteList(102, "columns", count,
					              [&](Serializer::List &list, idx_t) { list.WriteObject(longs(2)); });
				});
			};
			Check(load.Answer({big, big}, {columns(2)}) == "2", "two columns of two types are read");
			for (idx_t count : {0, 1, 3}) {
				auto answer = load.Answer({big, big}, {columns(count)});
				Check(answer.find("acl:") == 0, std::to_string(count) + " columns of two types: " + answer);
			}
			Check(load.Answer({big}, {columns(2)}).find("not of the types") != std::string::npos,
			      "more columns than the statement has");
			Check(load.Answer({LogicalType::TIMESTAMP}, {OneColumn(big, 2, longs(2))}).find("not of the types") !=
			          std::string::npos,
			      "a type of the same width is not the type");

			auto mood = sent_by("SELECT 'ok'::mood").types[0];
			Check(load.Answer({mood}, {OneColumn(mood, 2,
			                                     [](Serializer &o) {
				                                     Flat<uint8_t>(o, {0, 2});
			                                     })}) == "2",
			      "ENUM values are read");
			refused(
			    mood, 2,
			    [](Serializer &o) {
				    Flat<uint8_t>(o, {0, 3});
			    },
			    "an ENUM index past its values");
			refused(
			    LogicalType::LIST(mood), 1,
			    [](Serializer &o) {
				    Lists(o, 2, {{0, 1}}, [](Serializer &c) { Flat<uint8_t>(c, {0, 200}); });
			    },
			    "...within a list, in an element nobody names");
			refused(
			    LogicalType::BOOLEAN, 2,
			    [](Serializer &o) {
				    Flat<uint8_t>(o, {1, 2});
			    },
			    "a BOOLEAN of 2");
			refused(
			    LogicalType::DECIMAL(4, 1), 1, [](Serializer &o) { Flat<int16_t>(o, {10000}); },
			    "a DECIMAL wider than its type");
			refused(
			    LogicalType::TIME, 1, [](Serializer &o) { Flat<int64_t>(o, {-1}); }, "a TIME before midnight");
			refused(
			    LogicalType::TIME_TZ, 1, [](Serializer &o) { Flat<uint64_t>(o, {0xFFFFFF}); },
			    "a TIMETZ with an offset out of range");
			refused(
			    LogicalType::VARCHAR, 1, [](Serializer &o) { Strings(o, {"\xC3("}); }, "text that is not UTF-8");
			refused(
			    LogicalType::VARCHAR, 2,
			    [](Serializer &o) {
				    Strings(o, {"\xD0", "\x9F"});
			    },
			    "a character cut between two strings");
			Check(load.Answer({LogicalType::VARCHAR},
			                  {OneColumn(LogicalType::VARCHAR, 3,
			                             [](Serializer &o) {
				                             Strings(o, {"\xD0\x9F", "", "\xF0\x9D\x84\x9E\xE2\x84\x96"});
			                             })}) == "3",
			      "text of two, three and four bytes is read");
			Check(load.Answer({LogicalType::BLOB},
			                  {OneColumn(LogicalType::BLOB, 1, [](Serializer &o) { Strings(o, {"\xC3("}); })}) == "1",
			      "...and is a BLOB");
			for (auto &bits : {std::string("\x09\xFF", 2), std::string("\x03", 1), std::string()}) {
				refused(
				    LogicalType::BIT, 1, [&](Serializer &o) { Strings(o, {bits}); }, "BIT padding past its bits");
			}
			for (auto &number : {std::string("\x80"), std::string("\x80\x00\xFF\x01", 4)}) {
				refused(
				    LogicalType::BIGNUM, 1, [&](Serializer &o) { Strings(o, {number}); },
				    "a BIGNUM of another length than it says");
			}
			refused(
			    LogicalType::GEOMETRY(), 1,
			    [](Serializer &o) {
				    o.WriteProperty<GeometryStorageType>(99, "geometry_format", GeometryStorageType::WKB);
				    o.WriteProperty(100, "has_validity_mask", false);
				    o.WriteList(102, "data", 1, [](Serializer::List &list, idx_t) {
					    list.WriteElement(std::string("\x01\x02\x00\x00\x00\xFF\xFF\xFF\x0F", 9));
				    });
			    },
			    "a GEOMETRY of more points than it holds");
			Check(load.Answer({LogicalType::LIST(big)}, {OneColumn(LogicalType::LIST(big), 1,
			                                                       [&](Serializer &o) {
				                                                       Lists(o, 2, {{0, 2}}, longs(2));
			                                                       })}) == "1",
			      "a list is read");
			for (auto entry : {list_entry_t(1, 2), list_entry_t(0, idx_t(1) << 40),
			                   list_entry_t(NumericLimits<idx_t>::Maximum(), 2)}) {
				refused(
				    LogicalType::LIST(big), 1, [&](Serializer &o) { Lists(o, 2, {entry}, longs(2)); },
				    "a list entry past the elements (duckdb looks)", "out of range");
			}
			child_list_t<LogicalType> members {{"a", big}, {"b", LogicalType::VARCHAR}};
			refused(
			    LogicalType::UNION(members), 1,
			    [&](Serializer &o) {
				    Fields(o, {[](Serializer &f) { Flat<uint8_t>(f, {2}); }, longs(1),
				               [](Serializer &f) {
					               Strings(f, {"x"});
				               }});
			    },
			    "a UNION tag of no member");
			refused(
			    LogicalType::VARCHAR, 1, [](Serializer &o) { Strings(o, {"x"}, idx_t(1) << 40); },
			    "more string bytes than were sent");
			refused(
			    LogicalType::LIST(big), 1,
			    [&](Serializer &o) {
				    Lists(o, idx_t(1) << 31, {{0, 1}}, [&](Serializer &c) {
					    c.WriteProperty(90, "vector_type", VectorType::CONSTANT_VECTOR);
					    Flat<int64_t>(c, {1});
				    });
			    },
			    "a list longer than the session's memory");
			refused(
			    LogicalType::LIST(big), 1,
			    [&](Serializer &o) {
				    Lists(o, idx_t(1) << 28, {{0, 1}}, [&](Serializer &c) {
					    c.WriteProperty(90, "vector_type", VectorType::CONSTANT_VECTOR);
					    Flat<int64_t>(c, {1});
				    });
			    },
			    "a list whose rows do not fit it", "memory");
			refused(
			    big, 1,
			    [](Serializer &o) {
				    for (idx_t i = 0; i < 100000; i++) {
					    o.WriteProperty(90, "vector_type", VectorType::CONSTANT_VECTOR);
				    }
				    Flat<int64_t>(o, {1});
			    },
			    "an encoding within an encoding");
			for (const LogicalType &type : {LogicalType(LogicalType::VARCHAR), LogicalType(LogicalType::UBIGINT)}) {
				refused(
				    type, 2,
				    [](Serializer &o) {
					    o.WriteProperty(90, "vector_type", VectorType::SEQUENCE_VECTOR);
					    o.WriteProperty<int64_t>(91, "seq_start", 1);
					    o.WriteProperty<int64_t>(92, "seq_increment", 1);
				    },
				    "a sequence of " + type.ToString(), "not a value of type");
			}
			refused(
			    big, 2,
			    [](Serializer &o) {
				    sel_t selection[] = {0, 1};
				    o.WriteProperty(90, "vector_type", VectorType::DICTIONARY_VECTOR);
				    o.WriteProperty(91, "sel_vector", const_data_ptr_cast(selection), sizeof(selection));
				    o.WriteProperty<idx_t>(92, "dict_count", idx_t(1) << 36);
				    Flat<int64_t>(o, {1, 2});
			    },
			    "a dictionary larger than its vector");

			auto deep = big;
			for (idx_t i = 0; i < 5000; i++) {
				deep = LogicalType::LIST(deep);
			}
			auto nested = load.Answer({big}, {OneColumn(deep, 1, longs(1))});
			Check(nested.find("nested too deep") != std::string::npos, "a type of 5000 levels: " + nested);
			// a LIST with nothing said of its child: duckdb would read parameters that are not there
			auto bare = load.Answer({big}, {OneColumn(LogicalType(LogicalTypeId::LIST), 1, longs(1))});
			Check(bare.find("without its parameters") != std::string::npos, "a LIST of no type: " + bare);
		});
		Scenario("a VARIANT whose parts do not hold together is refused (spec 266)", [&] {
			auto type = LogicalType::VARIANT();
			auto answer = [&](const Write &column) {
				return load.Answer({type}, {OneColumn(type, 1, column)});
			};
			auto id = [](VariantLogicalType t) {
				return static_cast<uint8_t>(t);
			};
			auto object = id(VariantLogicalType::OBJECT), array = id(VariantLogicalType::ARRAY);
			auto tiny = id(VariantLogicalType::INT8), text = id(VariantLogicalType::VARCHAR);
			Check(answer([&](Serializer &o) {
				      Canonical(o, {"k"}, {0}, {1}, {object, tiny}, {0, 2}, std::string("\x01\x00\x05", 3));
			      }) == "1",
			      "an object of one field is read");
			struct Case {
				std::string what;
				Write column;
			};
			std::vector<Case> cases = {
			    {"a key past the keys",
			     [&](Serializer &o) {
				     Canonical(o, {"k"}, {1}, {1}, {object, tiny}, {0, 2}, std::string("\x01\x00\x05", 3));
			     }},
			    {"a child past the values",
			     [&](Serializer &o) {
				     Canonical(o, {"k"}, {0}, {2}, {object, tiny}, {0, 2}, std::string("\x01\x00\x05", 3));
			     }},
			    {"an object that is its own child",
			     [&](Serializer &o) {
				     Canonical(o, {"k"}, {0}, {0}, {object}, {0}, std::string("\x01\x00", 2));
			     }},
			    {"two objects within each other",
			     [&](Serializer &o) {
				     Canonical(o, {"k"}, {0, 0}, {2, 1}, {tiny, object, object}, {0, 1, 3},
				               std::string("\x05\x01\x00\x01\x01", 5));
			     }},
			    {"a value with two parents",
			     [&](Serializer &o) {
				     Canonical(o, {"k"}, {0, 0}, {1, 1}, {object, tiny}, {0, 2}, std::string("\x02\x00\x05", 3));
			     }},
			    {"more children than there are",
			     [&](Serializer &o) {
				     Canonical(o, {"k"}, {0}, {1}, {object, tiny}, {0, 2}, std::string("\x7F\x00\x05", 3));
			     }},
			    {"a value past the blob",
			     [&](Serializer &o) {
				     Canonical(o, {}, {}, {}, {tiny}, {9}, "x");
			     }},
			    {"a string longer than the blob",
			     [&](Serializer &o) {
				     Canonical(o, {}, {}, {}, {text}, {0}, "\x7Fx");
			     }},
			    {"a number with no end",
			     [&](Serializer &o) {
				     Canonical(o, {}, {}, {}, {array}, {0}, "\xFF\xFF");
			     }},
			    {"a type there is none of",
			     [&](Serializer &o) {
				     Canonical(o, {}, {}, {}, {200}, {0}, "x");
			     }},
			    {"no root",
			     [&](Serializer &o) {
				     Canonical(o, {}, {}, {}, {}, {}, "x");
			     }},
			};
			for (auto &one : cases) {
				auto got = answer(one.column);
				Check(got.find("is not a value of type VARIANT") != std::string::npos, one.what + ": " + got);
			}
		});
		Scenario("changed bytes are read as other values or refused, never past them (spec 266)", [&] {
			std::mt19937 random(266);
			idx_t rounds = std::getenv("ACL_FUZZ_ROUNDS") ? std::stoul(std::getenv("ACL_FUZZ_ROUNDS")) : 300;
			std::vector<std::pair<vector<LogicalType>, std::string>> batches;
			for (auto &sql : queries) {
				auto small = sent_by("SELECT * FROM (" + sql + ") LIMIT 20");
				batches.push_back({small.types, load.Bytes(small.chunks)});
			}
			for (auto &one : encoded) {
				batches.push_back({{one.first}, one.second});
			}
			for (auto &batch : batches) {
				auto &bytes = batch.second;
				idx_t read = 0, refused = 0, internal = 0, printed = 0;
				for (idx_t round = 0; round < rounds; round++) {
					auto changed = bytes;
					for (idx_t change = 0; change < 1 + random() % 3; change++) {
						changed[load.start + random() % (changed.size() - load.start)] =
						    static_cast<char>(random() % 3 == 0 ? 0xFF : random() % 256);
					}
					if (random() % 10 == 0) {
						changed.resize(load.start + 1 + random() % (changed.size() - load.start));
					}
					try {
						auto reader = load.Raw(changed);
						while (auto chunk = reader.Next(*con.context, batch.first)) {
							try {
								printed += Consume(*con.context, *chunk);
							} catch (std::exception &ex) {
								// a value duckdb reads and does not print is its own - but for its internal errors
								if (ErrorData(ex).Type() == ExceptionType::INTERNAL) {
									internal++;
									std::cout << "        " << ex.what() << std::endl;
								}
							}
						}
						read++;
					} catch (std::exception &ex) {
						refused++;
						internal += ErrorData(ex).Type() == ExceptionType::INTERNAL;
					}
				}
				Check(internal == 0 && refused > 0, std::to_string(read) + " read, " + std::to_string(refused) +
				                                        " refused, " + std::to_string(internal) +
				                                        " internal errors, first column " + batch.first[0].ToString());
			}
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
		Scenario("a request is read as far as its header allows (spec 269)", [&] {
			auto bytes = [](QuackMessage &message) {
				MemoryStream out;
				message.ToMemoryStream(out);
				return std::string(const_char_ptr_cast(out.GetData()), out.GetPosition());
			};
			struct Received {
				std::string said;
				idx_t read = 0, asked = 0;
			};
			auto in_pool = [&] {
				return BufferManager::GetBufferManager(*db.instance).GetUsedMemory();
			};
			//! `request` in pieces of `piece` bytes, `announced` in its Content-Length
			auto receive = [&](const std::string &request, idx_t piece, idx_t announced) {
				Received received;
				AclQuackReceiver receiver(db.instance, announced, [&](const std::string &id) {
					received.asked++;
					return id == "known";
				});
				for (idx_t at = 0; at < request.size(); at += piece) {
					auto size = MinValue(piece, request.size() - at);
					received.read += size;
					if (!receiver.Write(request.data() + at, size)) {
						received.said = receiver.Refusal();
						return received;
					}
				}
				received.said = receiver.Seal() ? "read" : receiver.Refusal();
				if (received.said == "read") {
					Check(receiver.Stream().GetPosition() == request.size() &&
					          memcmp(receiver.Stream().GetData(), request.data(), request.size()) == 0,
					      "the message is the request's bytes");
				}
				return received;
			};
			HeartbeatRequestMessage known_message("known"), unknown_message("unknown");
			auto heartbeat = bytes(known_message);
			for (idx_t piece : {idx_t(1), idx_t(7), idx_t(4096)}) {
				Check(receive(heartbeat, piece, heartbeat.size()).said == "read", "a known connection's message");
			}
			auto load = heartbeat + std::string(1 << 20, 'x');
			auto stranger = bytes(unknown_message) + std::string(1 << 20, 'x');
			auto answer = receive(stranger, 1024, stranger.size());
			Check(answer.said.find("not known on this node") != std::string::npos && answer.read <= 1024,
			      "a stranger's is refused by its header, " + std::to_string(answer.read) +
			          " bytes in: " + answer.said);
			auto before = in_pool();
			answer = receive(std::string(1 << 20, char(0xff)), 512, 1 << 20);
			Check(answer.said != "read" && answer.read <= AclQuackReceiver::HEADER_MAX && answer.asked == 0,
			      "what is no header is read for " + std::to_string(answer.read) + " bytes");

			ConnectionRequestMessage connect("token", "client", 60);
			auto small = bytes(connect);
			Check(receive(small, 16, small.size()).said == "read", "a CONNECT");
			ConnectionRequestMessage long_token(std::string(1 << 20, 't'), "client", 60);
			auto large = bytes(long_token);
			answer = receive(large, 1024, large.size());
			Check(answer.said != "read" && answer.read <= 4096, "a large one is refused by what it announces");
			answer = receive(large, 1024, 0);
			Check(answer.said != "read" && answer.read <= AclQuackReceiver::STRANGER_MAX + 1024,
			      "or, announcing nothing, at the bound: " + std::to_string(answer.read));
			Check(in_pool() == before, "a refused request holds nothing");

			SendDataRequestMessage send("known", "stream");
			send.SetChunkCount(1);
			send.SetBatchIndex(1);
			load = bytes(send) + std::string(8 << 20, 'x');
			AclQuackReceiver receiver(db.instance, load.size(), [](const std::string &) { return true; });
			for (idx_t at = 0; at < load.size(); at += 16384) {
				receiver.Write(load.data() + at, MinValue<idx_t>(16384, load.size() - at));
			}
			Check(receiver.Seal() && in_pool() - before >= load.size(),
			      "a load's bytes are the pool's while they are here: " + std::to_string(in_pool() - before));
		});
	});
}
