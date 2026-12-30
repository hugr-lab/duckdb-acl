//===----------------------------------------------------------------------===//
// The Flight SQL catalog RPCs (spec 046) - the Arrow half.
//
// The statements live in `src/acl_catalog_rpc.cpp`, which links no Arrow and is compiled into every
// build. What is here is the glue: run one of those statements under the caller's session, and turn
// the rows into the *protocol's* schema.
//
// The batches are built with Arrow's own builders rather than by importing duckdb's Arrow export and
// declaring the protocol's schema over it. Importing would be less code and would quietly depend on
// two instance settings - `arrow_large_buffer_size` turns `utf8` into `large_utf8`, and
// `produce_arrow_string_view` turns it into `string_view` - so a client's catalog tree would depend on
// how the server was configured for something else entirely. Building explicitly costs a row loop over
// a listing of tens of rows and removes the question.
//===----------------------------------------------------------------------===//

#include "acl_result_rows.hpp"
#include "acl_flight_catalog.hpp"

#include "acl_catalog_rpc.hpp"
#include "acl_value_check.hpp"
#include "duckdb/common/arrow/arrow_converter.hpp"
#include "duckdb/common/types.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/common/arrow/arrow_wrapper.hpp"
#include "duckdb/common/arrow/schema_metadata.hpp"
#include "duckdb/function/table/arrow.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/parallel/task_executor.hpp"

#include <arrow/array/array_binary.h>
#include <arrow/array/array_dict.h>
#include <arrow/array/array_nested.h>
#include <arrow/array/array_primitive.h>
#include <arrow/array/array_run_end.h>
#include <arrow/array/builder_binary.h>
#include <arrow/array/util.h>
#include <arrow/array/builder_nested.h>
#include <arrow/array/builder_primitive.h>
#include <arrow/c/bridge.h>
#include <arrow/extension_type.h>
#include <arrow/flight/sql/column_metadata.h>
#include <arrow/ipc/writer.h>
#include <arrow/record_batch.h>
#include <arrow/table.h>
#include <arrow/util/byte_size.h>
#include <arrow/util/key_value_metadata.h>

namespace duckdb {
namespace acl {

namespace flight = arrow::flight;
namespace flightsql = arrow::flight::sql;

namespace {

//! Every column a catalog answer can carry, appended one row at a time. The protocol's schemas use
//! four types between them; anything else is a mistake worth failing on rather than guessing at.
struct ColumnBuilder {
	explicit ColumnBuilder(const std::shared_ptr<arrow::DataType> &type) : id(type->id()) {
		switch (id) {
		case arrow::Type::STRING:
			strings = std::make_unique<arrow::StringBuilder>();
			break;
		case arrow::Type::BINARY:
			binaries = std::make_unique<arrow::BinaryBuilder>();
			break;
		case arrow::Type::INT32:
			int32s = std::make_unique<arrow::Int32Builder>();
			break;
		case arrow::Type::UINT8:
			uint8s = std::make_unique<arrow::UInt8Builder>();
			break;
		default:
			throw InternalException("acl: a catalog answer cannot carry %s", type->ToString());
		}
	}

	arrow::Status Append(const Value &value) {
		if (value.IsNull()) {
			return AppendNull();
		}
		switch (id) {
		case arrow::Type::STRING:
			return strings->Append(value.ToString());
		case arrow::Type::BINARY:
			return binaries->Append(value.ToString());
		case arrow::Type::INT32:
			return int32s->Append(value.GetValue<int32_t>());
		case arrow::Type::UINT8:
			return uint8s->Append(value.GetValue<uint8_t>());
		default:
			return arrow::Status::Invalid("acl: unreachable column type");
		}
	}

	arrow::Status AppendBinary(const string &bytes) {
		return binaries->Append(bytes);
	}

	arrow::Status AppendNull() {
		switch (id) {
		case arrow::Type::STRING:
			return strings->AppendNull();
		case arrow::Type::BINARY:
			return binaries->AppendNull();
		case arrow::Type::INT32:
			return int32s->AppendNull();
		default:
			return uint8s->AppendNull();
		}
	}

	arrow::Result<std::shared_ptr<arrow::Array>> Finish() {
		std::shared_ptr<arrow::Array> array;
		switch (id) {
		case arrow::Type::STRING:
			ARROW_RETURN_NOT_OK(strings->Finish(&array));
			break;
		case arrow::Type::BINARY:
			ARROW_RETURN_NOT_OK(binaries->Finish(&array));
			break;
		case arrow::Type::INT32:
			ARROW_RETURN_NOT_OK(int32s->Finish(&array));
			break;
		default:
			ARROW_RETURN_NOT_OK(uint8s->Finish(&array));
			break;
		}
		return array;
	}

	arrow::Type::type id;
	std::unique_ptr<arrow::StringBuilder> strings;
	std::unique_ptr<arrow::BinaryBuilder> binaries;
	std::unique_ptr<arrow::Int32Builder> int32s;
	std::unique_ptr<arrow::UInt8Builder> uint8s;
};

} // namespace

//! One statement run under the caller's session - on its connection, bound to it (spec 200). The session is judged
//! on every use (spec 040), so an expired one refuses here rather than returning a stale answer.
arrow::Result<unique_ptr<QueryResult>> RunCatalogQuery(PolicyStore &store, Connection &con, const string &handle,
                                                       const CatalogQuery &query) {
	if (!store.SessionUse(handle)) {
		return arrow::Status::Invalid("acl: this session is no longer usable - reconnect");
	}
	auto prepared = con.Prepare(query.sql);
	if (prepared->HasError()) {
		return arrow::Status::Invalid("acl: " + prepared->GetError());
	}
	vector<Value> parameters = query.parameters;
	// Execute runs the statement to completion and retains its rows: a catalog answer is small and is
	// read twice on the include_schema path (the rows, then the per-table schemas)
	auto result = prepared->Execute(parameters);
	if (result->HasError()) {
		return arrow::Status::Invalid("acl: " + result->GetError());
	}
	return result;
}

//! Rows into the protocol's shape, by position: the composed statement produces the schema's columns
//! in the schema's order, and `extra` - the serialized per-table schema of `include_schema` - is
//! appended after them when the shape has one. `trailing` columns after the protocol's are the caller's
//! (spec 143: include_schema's object comment) and are not sent.
arrow::Result<std::shared_ptr<arrow::RecordBatch>> BatchFrom(const std::shared_ptr<arrow::Schema> &schema,
                                                             QueryResult &result, const vector<string> *extra,
                                                             idx_t trailing) {
	auto sql_columns = static_cast<idx_t>(schema->num_fields()) - (extra ? 1 : 0);
	if (result.ColumnCount() != sql_columns + trailing) {
		return arrow::Status::Invalid("acl: catalog statement produced " + std::to_string(result.ColumnCount()) +
		                              " columns, the protocol wants " + std::to_string(sql_columns + trailing));
	}
	ResultRows result_rows(result);
	vector<unique_ptr<ColumnBuilder>> builders;
	for (int field = 0; field < schema->num_fields(); field++) {
		builders.push_back(make_uniq<ColumnBuilder>(schema->field(field)->type()));
	}
	idx_t rows = 0;
	for (idx_t row = 0; row < result.RowCount(); row++) {
		for (idx_t column = 0; column < sql_columns; column++) {
			ARROW_RETURN_NOT_OK(builders[column]->Append(result_rows.GetValue(column, row)));
		}
		if (extra) {
			ARROW_RETURN_NOT_OK(builders[sql_columns]->AppendBinary((*extra)[row]));
		}
		rows++;
	}
	std::vector<std::shared_ptr<arrow::Array>> arrays;
	for (auto &builder : builders) {
		ARROW_ASSIGN_OR_RAISE(auto array, builder->Finish());
		arrays.push_back(std::move(array));
	}
	return arrow::RecordBatch::Make(schema, static_cast<int64_t>(rows), std::move(arrays));
}

//! A shape with no rows in it - what `GetPrimaryKeys` answers with, and what any listing degrades to.
arrow::Result<std::shared_ptr<arrow::RecordBatch>> EmptyBatch(const std::shared_ptr<arrow::Schema> &schema) {
	std::vector<std::shared_ptr<arrow::Array>> arrays;
	for (int field = 0; field < schema->num_fields(); field++) {
		ColumnBuilder builder(schema->field(field)->type());
		ARROW_ASSIGN_OR_RAISE(auto array, builder.Finish());
		arrays.push_back(std::move(array));
	}
	return arrow::RecordBatch::Make(schema, 0, std::move(arrays));
}

//! The serialized Arrow schema of each table in `tables`, in its order.
//!
//! Built from the columns listing rather than by preparing `SELECT * FROM <name> LIMIT 0` per table:
//! that would be N+1, it would bind each view's SQL against its physical sources at the moment a
//! client opens its sidebar, and it could never describe a table function at all. The `data_type`
//! strings are parsed by duckdb's own `TransformStringToLogicalType` - the inverse of the
//! `ToString()` that produced them - so no type mapping is re-implemented here.
arrow::Result<std::shared_ptr<arrow::RecordBatch>> XdbcTypeInfoBatch(std::optional<int> data_type) {
	// xdbc codes are JDBC's java.sql.Types (Flight SQL's XdbcDataType)
	struct TypeRow {
		const char *name;
		int32_t code;
		int32_t size; // max characters / precision; 0 = none
		const char *prefix;
		const char *suffix;
		const char *params; // create params, comma-separated; "" = none
		bool case_sensitive;
		int32_t searchable; // 0 none, 1 char (LIKE only), 2 basic, 3 full
		bool is_unsigned;
		int32_t radix;
	};
	static const TypeRow ROWS[] = {
	    {"BOOLEAN", -7, 1, nullptr, nullptr, "", false, 2, false, 0},
	    {"TINYINT", -6, 3, nullptr, nullptr, "", false, 2, false, 10},
	    {"SMALLINT", 5, 5, nullptr, nullptr, "", false, 2, false, 10},
	    {"INTEGER", 4, 10, nullptr, nullptr, "", false, 2, false, 10},
	    {"BIGINT", -5, 19, nullptr, nullptr, "", false, 2, false, 10},
	    {"HUGEINT", 2, 39, nullptr, nullptr, "", false, 2, false, 10},
	    {"UTINYINT", -6, 3, nullptr, nullptr, "", false, 2, true, 10},
	    {"USMALLINT", 5, 5, nullptr, nullptr, "", false, 2, true, 10},
	    {"UINTEGER", 4, 10, nullptr, nullptr, "", false, 2, true, 10},
	    {"UBIGINT", -5, 20, nullptr, nullptr, "", false, 2, true, 10},
	    {"UHUGEINT", 2, 39, nullptr, nullptr, "", false, 2, true, 10},
	    {"FLOAT", 7, 24, nullptr, nullptr, "", false, 2, false, 2},
	    {"DOUBLE", 8, 53, nullptr, nullptr, "", false, 2, false, 2},
	    {"DECIMAL", 3, 38, nullptr, nullptr, "precision,scale", false, 2, false, 10},
	    {"VARCHAR", 12, 0, "'", "'", "", true, 3, false, 0},
	    {"BLOB", -3, 0, "'", "'::BLOB", "", false, 2, false, 0},
	    {"DATE", 91, 10, "DATE '", "'", "", false, 2, false, 0},
	    {"TIME", 92, 15, "TIME '", "'", "", false, 2, false, 0},
	    {"TIMESTAMP", 93, 26, "TIMESTAMP '", "'", "", false, 2, false, 0},
	    {"TIMESTAMP WITH TIME ZONE", 2014, 32, "TIMESTAMPTZ '", "'", "", false, 2, false, 0},
	    {"INTERVAL", 1111, 0, "INTERVAL '", "'", "", false, 2, false, 0},
	    {"UUID", 1, 36, "'", "'::UUID", "", false, 2, false, 0},
	    {"JSON", 12, 0, "'", "'::JSON", "", true, 3, false, 0},
	    {"BIT", -7, 0, "'", "'::BIT", "", false, 2, false, 0},
	    {"LIST", 2003, 0, nullptr, nullptr, "element type", false, 0, false, 0},
	    {"ARRAY", 2003, 0, nullptr, nullptr, "element type,size", false, 0, false, 0},
	    {"STRUCT", 2002, 0, nullptr, nullptr, "fields", false, 0, false, 0},
	    {"MAP", 1111, 0, nullptr, nullptr, "key type,value type", false, 0, false, 0},
	    {"UNION", 1111, 0, nullptr, nullptr, "members", false, 0, false, 0},
	};
	auto &schema = arrow::flight::sql::SqlSchema::GetXdbcTypeInfoSchema();
	arrow::StringBuilder type_name, prefix, suffix, local_name;
	arrow::Int32Builder code, size, nullable, searchable, min_scale, max_scale, sql_code, subcode, radix, interval;
	arrow::BooleanBuilder case_sensitive, is_unsigned, fixed, auto_increment;
	auto params_values = std::make_shared<arrow::StringBuilder>();
	arrow::ListBuilder params(arrow::default_memory_pool(), params_values,
	                          arrow::list(arrow::field("item", arrow::utf8(), false)));
	for (auto &row : ROWS) {
		if (data_type && *data_type != row.code) {
			continue;
		}
		ARROW_RETURN_NOT_OK(type_name.Append(row.name));
		ARROW_RETURN_NOT_OK(code.Append(row.code));
		ARROW_RETURN_NOT_OK(row.size ? size.Append(row.size) : size.AppendNull());
		ARROW_RETURN_NOT_OK(row.prefix ? prefix.Append(row.prefix) : prefix.AppendNull());
		ARROW_RETURN_NOT_OK(row.suffix ? suffix.Append(row.suffix) : suffix.AppendNull());
		ARROW_RETURN_NOT_OK(params.Append());
		if (*row.params) { // duckdb's Split("") is {""}: a type with no params has an empty list
			for (auto &param : StringUtil::Split(row.params, ",")) {
				ARROW_RETURN_NOT_OK(params_values->Append(param));
			}
		}
		ARROW_RETURN_NOT_OK(nullable.Append(1)); // columnNullable
		ARROW_RETURN_NOT_OK(case_sensitive.Append(row.case_sensitive));
		ARROW_RETURN_NOT_OK(searchable.Append(row.searchable));
		ARROW_RETURN_NOT_OK(row.radix ? is_unsigned.Append(row.is_unsigned) : is_unsigned.AppendNull());
		ARROW_RETURN_NOT_OK(fixed.Append(string(row.name) == "DECIMAL"));
		ARROW_RETURN_NOT_OK(auto_increment.Append(false));
		ARROW_RETURN_NOT_OK(local_name.Append(row.name));
		ARROW_RETURN_NOT_OK(string(row.name) == "DECIMAL" ? min_scale.Append(0) : min_scale.AppendNull());
		ARROW_RETURN_NOT_OK(string(row.name) == "DECIMAL" ? max_scale.Append(38) : max_scale.AppendNull());
		ARROW_RETURN_NOT_OK(sql_code.Append(row.code));
		ARROW_RETURN_NOT_OK(subcode.AppendNull());
		ARROW_RETURN_NOT_OK(row.radix ? radix.Append(row.radix) : radix.AppendNull());
		ARROW_RETURN_NOT_OK(interval.AppendNull());
	}
	std::vector<std::shared_ptr<arrow::Array>> columns(19);
	ARROW_RETURN_NOT_OK(type_name.Finish(&columns[0]));
	ARROW_RETURN_NOT_OK(code.Finish(&columns[1]));
	ARROW_RETURN_NOT_OK(size.Finish(&columns[2]));
	ARROW_RETURN_NOT_OK(prefix.Finish(&columns[3]));
	ARROW_RETURN_NOT_OK(suffix.Finish(&columns[4]));
	ARROW_RETURN_NOT_OK(params.Finish(&columns[5]));
	ARROW_RETURN_NOT_OK(nullable.Finish(&columns[6]));
	ARROW_RETURN_NOT_OK(case_sensitive.Finish(&columns[7]));
	ARROW_RETURN_NOT_OK(searchable.Finish(&columns[8]));
	ARROW_RETURN_NOT_OK(is_unsigned.Finish(&columns[9]));
	ARROW_RETURN_NOT_OK(fixed.Finish(&columns[10]));
	ARROW_RETURN_NOT_OK(auto_increment.Finish(&columns[11]));
	ARROW_RETURN_NOT_OK(local_name.Finish(&columns[12]));
	ARROW_RETURN_NOT_OK(min_scale.Finish(&columns[13]));
	ARROW_RETURN_NOT_OK(max_scale.Finish(&columns[14]));
	ARROW_RETURN_NOT_OK(sql_code.Finish(&columns[15]));
	ARROW_RETURN_NOT_OK(subcode.Finish(&columns[16]));
	ARROW_RETURN_NOT_OK(radix.Finish(&columns[17]));
	ARROW_RETURN_NOT_OK(interval.Finish(&columns[18]));
	auto rows = columns[0]->length();
	return arrow::RecordBatch::Make(schema, rows, std::move(columns));
}

arrow::Result<std::shared_ptr<arrow::Schema>> WithTypeNames(const std::shared_ptr<arrow::Schema> &schema,
                                                            const vector<LogicalType> &types,
                                                            const vector<string> &type_texts) {
	auto out = schema;
	for (idx_t i = 0; i < types.size() && i < idx_t(out->num_fields()); i++) {
		auto text = i < type_texts.size() && !type_texts[i].empty() ? type_texts[i] : types[i].ToString();
		auto builder = arrow::flight::sql::ColumnMetadata::Builder();
		builder.TypeName(text);
		if (types[i].id() == LogicalTypeId::DECIMAL) {
			builder.Precision(int32_t(DecimalType::GetWidth(types[i])));
			builder.Scale(int32_t(DecimalType::GetScale(types[i])));
		}
		auto field = out->field(NumericCast<int>(i));
		// merged, never replaced: duckdb's converter may already carry an extension type's metadata
		ARROW_ASSIGN_OR_RAISE(
		    out, out->SetField(NumericCast<int>(i), field->WithMergedMetadata(builder.Build().metadata_map())));
	}
	return out;
}

std::shared_ptr<const arrow::KeyValueMetadata> DescribedMetadata(const string &comment_key, const Value &comment,
                                                                 const Value &tags) {
	auto metadata = std::make_shared<arrow::KeyValueMetadata>();
	if (!comment.IsNull() && !comment.ToString().empty()) {
		metadata->Append(comment_key, comment.ToString());
	}
	if (!tags.IsNull() && tags.type().id() == LogicalTypeId::MAP) {
		for (auto &entry : MapValue::GetChildren(tags)) {
			auto &pair = StructValue::GetChildren(entry);
			if (pair.size() == 2 && !pair[0].IsNull() && !pair[1].IsNull()) {
				metadata->Append("duckdb:tag:" + pair[0].ToString(), pair[1].ToString());
			}
		}
	}
	return metadata;
}

arrow::Result<std::shared_ptr<arrow::Schema>>
WithOrigins(const std::shared_ptr<arrow::Schema> &schema, const vector<ResultOrigin> &origins,
            const std::function<shared_ptr<const PolicyStore::ObjectDescription>(const ResultOrigin &)> &describe) {
	auto fields = static_cast<idx_t>(schema->num_fields());
	idx_t stars = 0;
	for (auto &origin : origins) {
		stars += origin.kind == ResultOrigin::Kind::STAR ? 1 : 0;
	}
	// a star is at least one column (duckdb refuses an empty one): a span of none is a placeholder schema
	if (origins.empty() || stars > 1 || (stars == 0 && origins.size() != fields) ||
	    (stars == 1 && origins.size() > fields)) {
		return schema; // the list does not describe these columns
	}
	// one origin per field: a star's span takes the columns the others leave, each named as the result names it
	auto span = fields - (origins.size() - 1);
	vector<std::pair<const ResultOrigin *, string>> per_field;
	for (auto &origin : origins) {
		auto at = per_field.size();
		if (origin.kind != ResultOrigin::Kind::STAR) {
			// an item whose name the text gives lands on a field of that name, or the list is off (an item that
			// made several columns shifted it) - then nothing is said rather than the wrong thing
			if (!origin.name.empty() &&
			    !StringUtil::CIEquals(origin.name, schema->field(NumericCast<int>(at))->name())) {
				return schema;
			}
			per_field.emplace_back(&origin, origin.column);
			continue;
		}
		for (idx_t i = 0; i < span; i++) {
			per_field.emplace_back(&origin, schema->field(NumericCast<int>(at + i))->name());
		}
	}
	// what each field is said to be: the object's column as the principal's listing describes it - a column the
	// description does not list is no column of that object (a struct field, a lateral alias, a value keyword)
	vector<shared_ptr<const PolicyStore::ObjectDescription>> described(fields);
	vector<const PolicyStore::ColumnDescription *> column_of(fields, nullptr);
	for (idx_t i = 0; i < fields; i++) {
		auto &origin = *per_field[i].first;
		if (origin.table.empty()) {
			continue;
		}
		described[i] = describe(origin);
		if (described[i]) {
			auto found = described[i]->columns.find(per_field[i].second);
			if (found != described[i]->columns.end()) {
				column_of[i] = &found->second;
			}
		}
		if (!column_of[i] && origin.kind == ResultOrigin::Kind::STAR) {
			return schema; // a star's span is the object's columns, or the list is off
		}
	}
	for (auto &origin : origins) {
		if (origin.kind == ResultOrigin::Kind::STAR && !origin.table.empty()) {
			auto object = describe(origin);
			if (!object || object->columns.size() != span) {
				return schema;
			}
		}
	}
	auto out = schema;
	bool one_object = fields > 0;
	for (idx_t i = 0; i < fields; i++) {
		auto &origin = *per_field[i].first;
		auto &first = *per_field[0].first;
		one_object = one_object && column_of[i] && StringUtil::CIEquals(origin.catalog, first.catalog) &&
		             StringUtil::CIEquals(origin.schema, first.schema) &&
		             StringUtil::CIEquals(origin.table, first.table);
		if (!column_of[i]) {
			continue;
		}
		// named as the listing names the object, whatever case the statement wrote it in
		auto builder = flight::sql::ColumnMetadata::Builder();
		builder.CatalogName(described[i]->catalog).SchemaName(described[i]->schema).TableName(described[i]->table);
		auto metadata = builder.Build().metadata_map()->Merge(
		    *DescribedMetadata("duckdb:comment", column_of[i]->comment, column_of[i]->tags));
		auto field = NumericCast<int>(i);
		ARROW_ASSIGN_OR_RAISE(out, out->SetField(field, out->field(field)->WithMergedMetadata(metadata)));
	}
	if (one_object) {
		auto object = DescribedMetadata("duckdb:comment", described[0]->comment, described[0]->tags);
		if (object->size() > 0) {
			out = out->WithMetadata(out->metadata() ? out->metadata()->Merge(*object) : object);
		}
	}
	return out;
}

namespace {

//! Rows of the listings' leading (catalog, schema, name) as one key: no name holds a zero byte
string ObjectKeyOf(const string &catalog, const string &schema, const string &name) {
	string key;
	key.reserve(catalog.size() + schema.size() + name.size() + 2);
	key.append(catalog).append(1, '\0').append(schema).append(1, '\0').append(name);
	return key;
}

//! A field of `type`, its metadata naming the type as the listing writes it (WithTypeNames' rule)
std::shared_ptr<arrow::Field> WithTypeName(const std::shared_ptr<arrow::Field> &field, const LogicalType &type,
                                           const string &text) {
	auto builder = arrow::flight::sql::ColumnMetadata::Builder();
	builder.TypeName(text);
	if (type.id() == LogicalTypeId::DECIMAL) {
		builder.Precision(int32_t(DecimalType::GetWidth(type)));
		builder.Scale(int32_t(DecimalType::GetScale(type)));
	}
	// merged, never replaced: duckdb's converter may already carry an extension type's metadata
	return field->WithMergedMetadata(builder.Build().metadata_map());
}

//! A name or a type of the columns listing (flat); a NULL as its text was read before
string_t TextAt(const Vector &column, idx_t row) {
	return FlatVector::Validity(column).RowIsValid(row) ? FlatVector::GetData<string_t>(column)[row] : string_t("NULL");
}

//! The columns listing's row (flat) as a field: `of_type` - its type's, shared - under its name
std::shared_ptr<arrow::Field> FieldAt(const DataChunk &chunk, idx_t row, const arrow::Field &of_type) {
	auto field = of_type.WithName(TextAt(chunk.data[3], row).GetString());
	// duckdb_columns' is_nullable: a boolean, true where nothing is declared; duckdb's converter marks every
	// field nullable, a declared NOT NULL is the door's to carry into the promise (spec 048)
	auto &nullable = chunk.data[5];
	if (FlatVector::Validity(nullable).RowIsValid(row) && !FlatVector::GetData<bool>(nullable)[row]) {
		field = field->WithNullable(false);
	}
	// spec 143: a column's comment as Flight SQL's REMARKS (JDBC getColumns reads it), its tags
	auto has_comment = FlatVector::Validity(chunk.data[6]).RowIsValid(row);
	auto has_tags = FlatVector::Validity(chunk.data[7]).RowIsValid(row) &&
	                FlatVector::GetData<list_entry_t>(chunk.data[7])[row].length > 0;
	if (has_comment || has_tags) {
		auto metadata = DescribedMetadata(flight::sql::ColumnMetadata::kRemarks,
		                                  has_comment ? chunk.data[6].GetValue(row) : Value(),
		                                  has_tags ? chunk.data[7].GetValue(row) : Value());
		if (metadata->size() > 0) {
			field = field->WithMergedMetadata(metadata);
		}
	}
	return field;
}

class DescribeTask : public BaseExecutorTask {
public:
	DescribeTask(TaskExecutor &executor, std::function<void()> run_p)
	    : BaseExecutorTask(executor), run(std::move(run_p)) {
	}
	void ExecuteTask() override {
		run();
	}
	string TaskType() const override {
		return "AclDescribeTask";
	}

private:
	std::function<void()> run;
};

} // namespace

arrow::Result<vector<string>> SchemasFor(ClientContext &context, QueryResult &tables, QueryResult &columns,
                                         const std::map<std::tuple<string, string, string>, Value> &tags_of) {
	// spec 260: a catalog of 350,000 columns has a few dozen types, so what costs - reading a type's text and duckdb's
	// own Arrow form of it - is done once a type; a column is then that field under its name
	std::unordered_map<string, std::shared_ptr<arrow::Field>> fields;
	for (auto &chunk : columns.Collection().Chunks({4})) {
		UnifiedVectorFormat texts;
		chunk.data[0].ToUnifiedFormat(texts);
		auto data = UnifiedVectorFormat::GetData<string_t>(texts);
		for (idx_t row = 0; row < chunk.size(); row++) {
			auto at = texts.sel->get_index(row);
			fields.emplace(texts.validity.RowIsValid(at) ? data[at].GetString() : "NULL", nullptr);
		}
	}
	struct Exported {
		string text;
		LogicalType type;
		unique_ptr<ArrowSchemaWrapper> schema;
	};
	vector<Exported> exported;
	auto properties = context.GetClientProperties();
	// Two passes, and the split is deliberate. Parsing a type name resolves it against the catalog -
	// a user-defined type is a catalog entry - so it needs a transaction, and one transaction covers
	// every type: the schemas a client is handed then describe one consistent view; duckdb's own Arrow
	// schema is made there too (a GEOMETRY's coordinate system is looked up in the catalog). The Arrow half
	// runs *outside* it, where a failure can be returned as a Status.
	// An earlier cut did both inside and reached for ValueOrDie(), which on failure aborts the whole
	// process - one client's sidebar taking the instance down. Nothing here is worth that.
	context.RunFunctionInTransaction([&]() {
		for (auto &field : fields) {
			Exported entry;
			entry.text = field.first;
			entry.type = TransformStringToLogicalType(entry.text, context);
			entry.schema = make_uniq<ArrowSchemaWrapper>();
			ArrowConverter::ToArrowSchema(&entry.schema->arrow_schema, {entry.type}, {"column"}, properties);
			exported.push_back(std::move(entry));
		}
	});
	for (auto &entry : exported) {
		ARROW_ASSIGN_OR_RAISE(auto imported, arrow::ImportSchema(&entry.schema->arrow_schema));
		fields[entry.text] = WithTypeName(imported->field(0), entry.type, entry.text);
	}

	ResultRows table_rows(tables);
	std::unordered_map<string, idx_t> row_of;
	for (idx_t row = 0; row < table_rows.Count(); row++) {
		row_of.emplace(ObjectKeyOf(table_rows.GetValue(0, row).ToString(), table_rows.GetValue(1, row).ToString(),
		                           table_rows.GetValue(2, row).ToString()),
		               row);
	}
	// the statement answers an object's columns one after the other, in their order: where each object's begin
	struct Described {
		idx_t row; // the object's, in the tables listing
		idx_t chunk;
		idx_t at;
		idx_t count;
	};
	vector<Described> objects;
	vector<bool> described(table_rows.Count(), false);
	{
		string catalog, schema_name, name;
		bool any = false, wanted = false;
		idx_t chunk_at = 0;
		for (auto &chunk : columns.Collection().Chunks({0, 1, 2})) {
			chunk.Flatten();
			for (idx_t row = 0; row < chunk.size(); row++) {
				if (!any || TextAt(chunk.data[2], row) != string_t(name) ||
				    TextAt(chunk.data[1], row) != string_t(schema_name) ||
				    TextAt(chunk.data[0], row) != string_t(catalog)) {
					any = true;
					catalog = TextAt(chunk.data[0], row).GetString();
					schema_name = TextAt(chunk.data[1], row).GetString();
					name = TextAt(chunk.data[2], row).GetString();
					// an object the tables listing does not have (the table_types filter): nobody asked for it
					auto found = row_of.find(ObjectKeyOf(catalog, schema_name, name));
					wanted = found != row_of.end();
					if (wanted) {
						described[found->second] = true;
						objects.push_back({found->second, chunk_at, row, 0});
					}
				}
				if (wanted) {
					objects.back().count++;
				}
			}
			chunk_at++;
		}
	}
	// An object with no rows in the columns listing gets an empty schema, and that is the honest answer rather than a
	// gap to paper over: it is what information_schema.columns says about it, so the Flight answers agree with SQL
	for (idx_t row = 0; row < described.size(); row++) {
		if (!described[row]) {
			objects.push_back({row, 0, 0, 0});
		}
	}

	// each object's schema is written apart from the others': by the node's threads, a batch of them at a time
	vector<string> serialized(table_rows.Count());
	auto describe = [&](idx_t from, idx_t until) -> arrow::Status {
		DataChunk chunk;
		optional_idx fetched;
		for (idx_t i = from; i < until; i++) {
			auto &object = objects[i];
			arrow::FieldVector of;
			of.reserve(object.count);
			auto chunk_at = object.chunk;
			auto row = object.at;
			for (idx_t column = 0; column < object.count; column++, row++) {
				if (fetched.IsValid() && fetched.GetIndex() == chunk_at && row >= chunk.size()) {
					chunk_at++;
					row = 0;
				}
				if (!fetched.IsValid() || fetched.GetIndex() != chunk_at) {
					if (chunk.ColumnCount() == 0) {
						columns.Collection().InitializeScanChunk(chunk);
					}
					chunk.Reset();
					columns.Collection().FetchChunk(chunk_at, chunk);
					chunk.Flatten();
					fetched = chunk_at;
				}
				of.push_back(FieldAt(chunk, row, *fields.at(TextAt(chunk.data[4], row).GetString())));
			}
			// spec 143: the object's comment (the described tables listing: after the protocol's four columns) and tags
			// on the schema - Flight SQL has no key of its own for a table's
			auto tags = tags_of.find(std::make_tuple(table_rows.GetValue(0, object.row).ToString(),
			                                         table_rows.GetValue(1, object.row).ToString(),
			                                         table_rows.GetValue(2, object.row).ToString()));
			auto described_by = DescribedMetadata("duckdb:comment", table_rows.GetValue(4, object.row),
			                                      tags == tags_of.end() ? Value() : tags->second);
			arrow::Schema schema(std::move(of), described_by->size() > 0 ? described_by : nullptr);
			ARROW_ASSIGN_OR_RAISE(auto buffer, arrow::ipc::SerializeSchema(schema));
			serialized[object.row] = buffer->ToString();
		}
		return arrow::Status::OK();
	};
	static constexpr idx_t COLUMNS_A_TASK = 16384;
	vector<std::pair<idx_t, idx_t>> batches;
	idx_t held = 0;
	for (idx_t i = 0; i < objects.size(); i++) {
		if (batches.empty() || held >= COLUMNS_A_TASK) {
			batches.emplace_back(i, i);
			held = 0;
		}
		batches.back().second = i + 1;
		held += objects[i].count + 1;
	}
	if (batches.size() < 2) {
		ARROW_RETURN_NOT_OK(describe(0, objects.size()));
		return serialized;
	}
	vector<arrow::Status> answers(batches.size());
	TaskExecutor executor(context);
	for (idx_t i = 0; i < batches.size(); i++) {
		executor.ScheduleTask(make_uniq<DescribeTask>(
		    executor, [&, i]() { answers[i] = describe(batches[i].first, batches[i].second); }));
	}
	executor.WorkOnTasks();
	for (auto &answer : answers) {
		ARROW_RETURN_NOT_OK(answer);
	}
	return serialized;
}

namespace {

//! What `arrow_scan` wants around a C stream (duckdb #25726: process-local bind input on the ref).
//! Produce moves the stream into duckdb's wrapper - called once per scan, and the source is spent
//! after it; GetSchema hands out the fresh copy the C ABI contract already makes ours to own.
struct ParamScanFactory : public ArrowScanFactory {
	explicit ParamScanFactory(ArrowArrayStream &stream_p) : stream(stream_p) {
	}
	void GetSchema(ArrowSchema &schema) override {
		stream.get_schema(&stream, &schema);
	}
	unique_ptr<ArrowArrayStreamWrapper> ProduceStream(ArrowStreamParameters &) override {
		auto wrapper = make_uniq<ArrowArrayStreamWrapper>();
		wrapper->arrow_array_stream = stream;
		stream.release = nullptr;
		return wrapper;
	}
	ArrowArrayStream &stream;
};

} // namespace

namespace {

//! What Arrow's own validation is not asked: the bytes duckdb takes for values of its own (arrow.opaque of the vendor
//! DuckDB), the times and dates it holds to Arrow's narrower ranges - TIME '24:00:00' is a value of duckdb's - and the
//! text, which it reads string by string, several times slower than a column's bytes are read at once
enum class ClientBytes : uint8_t { PLAIN, BIT, BIGNUM, TIME_TZ };

bool ReadHere(const arrow::DataType &type) {
	switch (type.id()) {
	case arrow::Type::TIME32:
	case arrow::Type::TIME64:
	case arrow::Type::DATE64:
	case arrow::Type::STRING:
	case arrow::Type::LARGE_STRING:
	case arrow::Type::STRING_VIEW:
		return true;
	case arrow::Type::EXTENSION:
		return ReadHere(*static_cast<const arrow::ExtensionType &>(type).storage_type());
	case arrow::Type::DICTIONARY:
		return ReadHere(*static_cast<const arrow::DictionaryType &>(type).value_type());
	default:
		return std::any_of(type.fields().begin(), type.fields().end(),
		                   [](const std::shared_ptr<arrow::Field> &field) { return ReadHere(*field->type()); });
	}
}

//! The same type with integers for its times and dates and bytes for its text; null where a type is one duckdb does not
//! read either
std::shared_ptr<arrow::DataType> Plain(const std::shared_ptr<arrow::DataType> &type) {
	arrow::FieldVector fields;
	for (auto &field : type->fields()) {
		auto plain = Plain(field->type());
		if (!plain) {
			return nullptr;
		}
		fields.push_back(field->WithType(plain));
	}
	switch (type->id()) {
	case arrow::Type::TIME32:
		return arrow::int32();
	case arrow::Type::TIME64:
	case arrow::Type::DATE64:
		return arrow::int64();
	case arrow::Type::STRING:
		return arrow::binary();
	case arrow::Type::LARGE_STRING:
		return arrow::large_binary();
	case arrow::Type::STRING_VIEW:
		return arrow::binary_view();
	case arrow::Type::EXTENSION:
		return Plain(static_cast<const arrow::ExtensionType &>(*type).storage_type());
	case arrow::Type::DICTIONARY: {
		auto &dictionary = static_cast<const arrow::DictionaryType &>(*type);
		auto values = Plain(dictionary.value_type());
		return values ? arrow::dictionary(dictionary.index_type(), values, dictionary.ordered()) : nullptr;
	}
	case arrow::Type::LIST:
		return arrow::list(fields[0]);
	case arrow::Type::LARGE_LIST:
		return arrow::large_list(fields[0]);
	case arrow::Type::LIST_VIEW:
		return arrow::list_view(fields[0]);
	case arrow::Type::LARGE_LIST_VIEW:
		return arrow::large_list_view(fields[0]);
	case arrow::Type::FIXED_SIZE_LIST:
		return arrow::fixed_size_list(fields[0], static_cast<const arrow::FixedSizeListType &>(*type).list_size());
	case arrow::Type::STRUCT:
		return arrow::struct_(fields);
	case arrow::Type::MAP:
		return std::make_shared<arrow::MapType>(fields[0]);
	case arrow::Type::RUN_END_ENCODED:
		return arrow::run_end_encoded(fields[0]->type(), fields[1]->type());
	case arrow::Type::SPARSE_UNION:
		return arrow::sparse_union(fields, static_cast<const arrow::UnionType &>(*type).type_codes());
	case arrow::Type::DENSE_UNION:
		return arrow::dense_union(fields, static_cast<const arrow::UnionType &>(*type).type_codes());
	default:
		return fields.empty() ? type : nullptr;
	}
}

std::shared_ptr<arrow::ArrayData> WithType(const arrow::ArrayData &data, const std::shared_ptr<arrow::DataType> &type) {
	auto copy = data.Copy();
	copy->type = type;
	for (idx_t i = 0; i < copy->child_data.size(); i++) {
		copy->child_data[i] = WithType(*copy->child_data[i], type->field(NumericCast<int>(i))->type());
	}
	if (copy->dictionary) {
		copy->dictionary = WithType(*copy->dictionary, static_cast<const arrow::DictionaryType &>(*type).value_type());
	}
	return copy;
}

//! Whether the element is one duckdb reads: not NULL, nor within a NULL struct or array
using ElementRead = std::function<bool(int64_t)>;

template <class ARRAY, class CHECK>
bool AllValues(const arrow::Array &array, const ElementRead &read, CHECK check) {
	auto &values = static_cast<const ARRAY &>(array);
	for (int64_t i = 0; i < values.length(); i++) {
		if (values.IsValid(i) && !check(values, i) && read(i)) {
			return false;
		}
	}
	return true;
}

template <class ARRAY>
bool AllBytes(const arrow::Array &array, ClientBytes bytes, const ElementRead &read) {
	return AllValues<ARRAY>(array, read, [&](const ARRAY &values, int64_t i) {
		auto value = values.GetView(i);
		auto data = const_data_ptr_cast(value.data());
		switch (bytes) {
		case ClientBytes::BIT:
			return ValidBitValue(data, value.size());
		case ClientBytes::BIGNUM:
			return ValidBignumValue(data, value.size());
		default:
			return value.size() == sizeof(uint64_t) && ValidTimeTZValue(dtime_tz_t(duckdb::Load<uint64_t>(data)));
		}
	});
}

//! The column's text as one run: its offsets only grow, its bytes are UTF-8, and no string begins within a character.
//! False: not known by this alone - what a NULL covers may be anything. The ends of the offsets are within the bytes
template <class ARRAY>
bool TextRun(const ARRAY &text) {
	if (text.length() == 0 || !text.value_data()) {
		return false;
	}
	auto offsets = text.raw_value_offsets();
	auto count = text.length();
	bool back = false;
	for (int64_t i = 0; i < count; i++) {
		back |= offsets[i + 1] < offsets[i];
	}
	if (back) {
		return false;
	}
	auto bytes = text.value_data()->data();
	auto first = bytes + offsets[0];
	auto size = NumericCast<idx_t>(offsets[count] - offsets[0]);
	if (AsciiBytes(first, size)) {
		return true;
	}
	if (!ValidText(first, size)) {
		return false;
	}
	bool cut = false;
	for (int64_t i = 0; i < count; i++) {
		cut |= offsets[i] < offsets[count] && (bytes[offsets[i]] & 0xC0) == 0x80;
	}
	return !cut;
}

template <class ARRAY>
bool AllText(const arrow::Array &array, const ElementRead &read) {
	return AllValues<ARRAY>(array, read, [](const ARRAY &values, int64_t i) {
		auto value = values.GetView(i);
		return ValidText(const_data_ptr_cast(value.data()), value.size());
	});
}

template <class ARRAY>
bool AllTimes(const arrow::Array &array, int64_t day, const ElementRead &read) {
	return AllValues<ARRAY>(
	    array, read, [&](const ARRAY &values, int64_t i) { return values.Value(i) >= 0 && values.Value(i) <= day; });
}

//! What duckdb makes of the field's type, by the same metadata. An Arrow that knows arrow.opaque has it as the type,
//! one built without it leaves it on the field
ClientBytes ClientBytesOf(const arrow::Field &field) {
	ArrowSchemaMetadata said;
	std::string name;
	std::string serialized;
	if (field.type()->id() == arrow::Type::EXTENSION) {
		auto &extension = static_cast<const arrow::ExtensionType &>(*field.type());
		name = extension.extension_name();
		serialized = extension.Serialize();
	} else if (auto metadata = field.metadata()) {
		for (int64_t i = 0; i < metadata->size(); i++) { // the last one of a key, as duckdb reads them
			if (metadata->key(i) == ArrowSchemaMetadata::ARROW_EXTENSION_NAME) {
				name = metadata->value(i);
			} else if (metadata->key(i) == ArrowSchemaMetadata::ARROW_METADATA_KEY) {
				serialized = metadata->value(i);
			}
		}
	}
	if (name != ArrowExtensionMetadata::ARROW_EXTENSION_NON_CANONICAL) {
		return ClientBytes::PLAIN;
	}
	auto parts = StringUtil::ParseJSONMap(serialized);
	auto type = parts["type_name"];
	return parts["vendor_name"] != "DuckDB" ? ClientBytes::PLAIN
	       : type == "bit"                  ? ClientBytes::BIT
	       : type == "bignum"               ? ClientBytes::BIGNUM
	       : type == "time_tz"              ? ClientBytes::TIME_TZ
	                                        : ClientBytes::PLAIN;
}

bool ClientValues(const arrow::Array &array, const ElementRead &read, ClientBytes bytes);

//! ... of a column or of what a column is made of: `field` is its own
bool ClientFieldValues(const arrow::Array &array, const arrow::Field &field, const ElementRead &read) {
	return ClientValues(array, read, ClientBytesOf(field));
}

//! ... of an array ValidateFull found whole: its offsets and indices are followed here
bool ClientValues(const arrow::Array &array, const ElementRead &read, ClientBytes bytes) {
	static const ElementRead EVERY = [](int64_t) {
		return true;
	};
	auto unit = [&]() {
		return static_cast<const arrow::TimeType &>(*array.type()).unit();
	};
	switch (array.type_id()) {
	case arrow::Type::EXTENSION:
		return ClientValues(*static_cast<const arrow::ExtensionArray &>(array).storage(), read, bytes);
	case arrow::Type::DICTIONARY:
		return ClientValues(*static_cast<const arrow::DictionaryArray &>(array).dictionary(), EVERY, bytes);
	case arrow::Type::RUN_END_ENCODED:
		return ClientValues(*static_cast<const arrow::RunEndEncodedArray &>(array).values(), EVERY, bytes);
	case arrow::Type::STRUCT: {
		auto &parent = static_cast<const arrow::StructArray &>(array);
		ElementRead within = [&](int64_t i) {
			return parent.IsValid(i) && read(i);
		};
		for (int i = 0; i < parent.num_fields(); i++) {
			if (!ClientFieldValues(*parent.field(i), *array.type()->field(i), within)) {
				return false;
			}
		}
		return true;
	}
	case arrow::Type::SPARSE_UNION:
	case arrow::Type::DENSE_UNION: {
		auto &parent = static_cast<const arrow::UnionArray &>(array);
		for (int i = 0; i < parent.num_fields(); i++) {
			if (!ClientFieldValues(*parent.field(i), *array.type()->field(i), EVERY)) {
				return false;
			}
		}
		return true;
	}
	case arrow::Type::LIST:
	case arrow::Type::MAP:
		return ClientFieldValues(*static_cast<const arrow::ListArray &>(array).values(), *array.type()->field(0),
		                         EVERY);
	case arrow::Type::LARGE_LIST:
		return ClientFieldValues(*static_cast<const arrow::LargeListArray &>(array).values(), *array.type()->field(0),
		                         EVERY);
	case arrow::Type::LIST_VIEW:
		return ClientFieldValues(*static_cast<const arrow::ListViewArray &>(array).values(), *array.type()->field(0),
		                         EVERY);
	case arrow::Type::LARGE_LIST_VIEW:
		return ClientFieldValues(*static_cast<const arrow::LargeListViewArray &>(array).values(),
		                         *array.type()->field(0), EVERY);
	case arrow::Type::FIXED_SIZE_LIST: {
		auto &parent = static_cast<const arrow::FixedSizeListArray &>(array);
		auto size = parent.value_length();
		return ClientFieldValues(*parent.values(), *array.type()->field(0), [&](int64_t i) {
			auto row = i / size - parent.offset(); // asked of an element only, so there are some
			return row < 0 || row >= parent.length() || (parent.IsValid(row) && read(row));
		});
	}
	case arrow::Type::TIME32:
		return AllTimes<arrow::Time32Array>(
		    array, unit() == arrow::TimeUnit::SECOND ? Interval::SECS_PER_DAY : Interval::SECS_PER_DAY * 1000, read);
	case arrow::Type::TIME64:
		return AllTimes<arrow::Time64Array>(
		    array, unit() == arrow::TimeUnit::MICRO ? Interval::MICROS_PER_DAY : Interval::NANOS_PER_DAY, read);
	case arrow::Type::STRING:
		if (bytes == ClientBytes::PLAIN) {
			return TextRun(static_cast<const arrow::StringArray &>(array)) || AllText<arrow::StringArray>(array, read);
		}
		return AllBytes<arrow::BinaryArray>(array, bytes, read);
	case arrow::Type::LARGE_STRING:
		if (bytes == ClientBytes::PLAIN) {
			return TextRun(static_cast<const arrow::LargeStringArray &>(array)) ||
			       AllText<arrow::LargeStringArray>(array, read);
		}
		return AllBytes<arrow::LargeBinaryArray>(array, bytes, read);
	case arrow::Type::STRING_VIEW:
		return bytes == ClientBytes::PLAIN ? AllText<arrow::StringViewArray>(array, read)
		                                   : AllBytes<arrow::BinaryViewArray>(array, bytes, read);
	case arrow::Type::BINARY:
		return bytes == ClientBytes::PLAIN || AllBytes<arrow::BinaryArray>(array, bytes, read);
	case arrow::Type::LARGE_BINARY:
		return bytes == ClientBytes::PLAIN || AllBytes<arrow::LargeBinaryArray>(array, bytes, read);
	case arrow::Type::BINARY_VIEW:
		return bytes == ClientBytes::PLAIN || AllBytes<arrow::BinaryViewArray>(array, bytes, read);
	case arrow::Type::FIXED_SIZE_BINARY:
		return bytes == ClientBytes::PLAIN || AllBytes<arrow::FixedSizeBinaryArray>(array, bytes, read);
	default:
		return true;
	}
}

bool ClientColumn(const std::shared_ptr<arrow::Array> &column, const arrow::Field &field) {
	// a column of text is one look at its offsets and one at its bytes
	auto text = [&]() {
		switch (column->type_id()) {
		case arrow::Type::STRING:
			return column->Validate().ok() && TextRun(static_cast<const arrow::StringArray &>(*column));
		case arrow::Type::LARGE_STRING:
			return column->Validate().ok() && TextRun(static_cast<const arrow::LargeStringArray &>(*column));
		default:
			return false;
		}
	};
	if (text() && ClientBytesOf(field) == ClientBytes::PLAIN) {
		return true;
	}
	if (!ReadHere(*column->type())) {
		if (!column->ValidateFull().ok()) {
			return false;
		}
	} else {
		auto type = Plain(column->type());
		if (!type || !column->Validate().ok() ||
		    !arrow::MakeArray(WithType(*column->data(), type))->ValidateFull().ok()) {
			return false;
		}
	}
	return ClientFieldValues(*column, field, [](int64_t) { return true; });
}

} // namespace

arrow::Status CheckClientBatch(const arrow::RecordBatch &batch) {
	auto refused = [&](int column) {
		// Arrow's own words may quote a value: they would reach the audit with ours
		return arrow::Status::Invalid("acl: the client's data does not hold together: column \"" +
		                              batch.schema()->field(column)->name() + "\" is not of its type");
	};
	for (int i = 0; i < batch.num_columns(); i++) {
		try {
			if (batch.column(i)->length() == batch.num_rows() &&
			    ClientColumn(batch.column(i), *batch.schema()->field(i))) {
				continue;
			}
		} catch (std::exception &) {
			// a type's metadata duckdb does not read either
		}
		return refused(i);
	}
	return arrow::Status::OK();
}

namespace {

//! What a bound value takes once it is a Value, counted before it is made: a dictionary's megabyte is one on the wire
//! and one per row here. Stops at `most`
idx_t BoundBytes(const RecursiveUnifiedVectorFormat &format, idx_t row, idx_t most) {
	auto index = format.unified.sel->get_index(row);
	idx_t bytes = sizeof(Value);
	if (!format.unified.validity.RowIsValid(index)) {
		return bytes;
	}
	auto elements = [&](idx_t from, idx_t count) {
		for (idx_t i = 0; i < count && bytes <= most; i++) {
			bytes += BoundBytes(format.children[0], from + i, most - bytes);
		}
	};
	switch (format.logical_type.InternalType()) {
	case PhysicalType::VARCHAR:
		bytes += UnifiedVectorFormat::GetData<string_t>(format.unified)[index].GetSize();
		break;
	case PhysicalType::STRUCT:
		for (auto &child : format.children) {
			if (bytes > most) {
				break;
			}
			bytes += BoundBytes(child, index, most - bytes);
		}
		break;
	case PhysicalType::ARRAY: {
		auto size = ArrayType::GetSize(format.logical_type);
		elements(index * size, size);
		break;
	}
	case PhysicalType::LIST: {
		auto entry = UnifiedVectorFormat::GetData<list_entry_t>(format.unified)[index];
		elements(entry.offset, entry.length);
		break;
	}
	default:
		break;
	}
	return bytes;
}

arrow::Status BoundTooLarge(idx_t limit) {
	return arrow::Status::OutOfMemory(
	    "acl: the bound parameters take more than the session's operator_memory_limit, or "
	    "than the node has left (",
	    StringUtil::BytesToHumanReadableString(limit), ") - batch data belongs to ingest");
}

} // namespace

arrow::Result<shared_ptr<BoundRows>> ParamRowsFrom(ClientContext &context, flight::FlightMessageReader &reader,
                                                   idx_t max_rows) {
	auto &db = *context.db;
	auto limit = BufferManager::GetBufferManager(context).GetOperatorMemoryLimit();
	auto bound = make_shared_ptr<BoundRows>();
	bound->held.Attach(db);
	// Collect the client's batches - refusing *while reading*, not after they sit in RAM: a bound
	// enforced post-materialization is no bound at all against a multi-gigabyte "parameter" stream.
	std::vector<std::shared_ptr<arrow::RecordBatch>> batches;
	PoolHeld received;
	received.Attach(db);
	idx_t total_rows = 0;
	while (true) {
		ARROW_ASSIGN_OR_RAISE(auto chunk, reader.Next());
		if (!chunk.data) {
			break;
		}
		auto rows = NumericCast<idx_t>(chunk.data->num_rows());
		if (rows == 0) {
			continue; // nothing is bound by it, and nothing is kept
		}
		if (rows > max_rows - total_rows) {
			return arrow::Status::Invalid("acl: too many parameter rows bound - batch data belongs to ingest");
		}
		total_rows += rows;
		auto bytes = NumericCast<idx_t>(MaxValue<int64_t>(arrow::util::TotalBufferSize(*chunk.data), 0));
		if (bytes + NumericCast<idx_t>(received.Held()) > limit || !received.Reserve(db, bytes)) {
			return BoundTooLarge(limit);
		}
		ARROW_RETURN_NOT_OK(CheckClientBatch(*chunk.data));
		batches.push_back(std::move(chunk.data));
	}
	ARROW_ASSIGN_OR_RAISE(auto schema, reader.GetSchema());
	if (schema->num_fields() == 0) {
		// a statement without parameters, executed through DoPut: Arrow's JDBC sends a batch with no
		// columns (spec 111 announces a prepared DML as an update, so every parameterless one comes
		// this way) - no parameters, and the statement runs once
		return bound;
	}
	ARROW_ASSIGN_OR_RAISE(auto table, arrow::Table::FromRecordBatches(schema, batches));
	auto batch_reader = std::make_shared<arrow::TableBatchReader>(*table);
	ArrowArrayStream stream;
	ARROW_RETURN_NOT_OK(arrow::ExportRecordBatchReader(batch_reader, &stream));

	auto read = [&]() -> arrow::Status {
		Connection con(db);
		// a stream: what a dictionary repeats would be written out for a result kept whole
		QueryResultStream<> result(
		    con.context->Submit(con.TableFunction("arrow_scan", vector<Value>(), named_parameter_map_t(),
		                                          make_shared_ptr<ParamScanFactory>(stream)),
		                        QueryParameters()));
		idx_t kept = 0;
		while (!result.HasError()) {
			auto chunk = result.Fetch();
			if (!chunk || chunk->size() == 0) {
				break;
			}
			vector<RecursiveUnifiedVectorFormat> columns(chunk->ColumnCount());
			for (idx_t col = 0; col < columns.size(); col++) {
				Vector::RecursiveToUnifiedFormat(chunk->data[col], columns[col]);
			}
			for (idx_t row = 0; row < chunk->size(); row++) {
				idx_t bytes = sizeof(vector<Value>);
				for (idx_t col = 0; col < columns.size() && bytes <= limit - kept; col++) {
					bytes += BoundBytes(columns[col], row, limit - kept);
				}
				if (bytes > limit - kept || !bound->held.Reserve(db, bytes)) {
					return BoundTooLarge(limit);
				}
				kept += bytes;
				vector<Value> values;
				values.reserve(columns.size());
				for (idx_t col = 0; col < columns.size(); col++) {
					values.push_back(chunk->GetValue(col, row));
				}
				bound->rows.push_back(std::move(values));
			}
		}
		if (result.HasError()) {
			return arrow::Status::Invalid("acl: reading bound parameters: " + result.GetError());
		}
		return arrow::Status::OK();
	};
	arrow::Status status;
	try {
		status = read();
	} catch (std::exception &ex) {
		status = arrow::Status::Invalid("acl: reading bound parameters: " + ErrorData(ex).Message());
	}
	if (stream.release) {
		stream.release(&stream);
	}
	ARROW_RETURN_NOT_OK(status);
	return bound;
}

CatalogFilter FilterFrom(const flightsql::GetTables &command) {
	CatalogFilter filter;
	if (command.catalog.has_value()) {
		filter.has_catalog = true;
		filter.catalog = *command.catalog;
	}
	if (command.db_schema_filter_pattern.has_value()) {
		filter.has_db_schema_pattern = true;
		filter.db_schema_pattern = *command.db_schema_filter_pattern;
	}
	if (command.table_name_filter_pattern.has_value()) {
		filter.has_table_pattern = true;
		filter.table_pattern = *command.table_name_filter_pattern;
	}
	for (auto &type : command.table_types) {
		filter.table_types.push_back(type);
	}
	return filter;
}

CatalogFilter FilterFrom(const flightsql::GetDbSchemas &command) {
	CatalogFilter filter;
	if (command.catalog.has_value()) {
		filter.has_catalog = true;
		filter.catalog = *command.catalog;
	}
	if (command.db_schema_filter_pattern.has_value()) {
		filter.has_db_schema_pattern = true;
		filter.db_schema_pattern = *command.db_schema_filter_pattern;
	}
	return filter;
}

CatalogTableRef TableRefFrom(const flightsql::TableRef &table) {
	CatalogTableRef ref;
	if (table.catalog.has_value()) {
		ref.has_catalog = true;
		ref.catalog = *table.catalog;
	}
	if (table.db_schema.has_value()) {
		ref.schema = *table.db_schema;
	}
	ref.table = table.table;
	return ref;
}

} // namespace acl
} // namespace duckdb
