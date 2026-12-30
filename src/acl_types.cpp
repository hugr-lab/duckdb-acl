// spec 099: the type a column is exposed as - the rule (ExposedType), the node's settings, and the
// listings' spelling of it (acl_exposed_type).

#include "acl_types.hpp"
#include "duckdb/parser/expression/cast_expression.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/parser.hpp"

#include "acl_policy_catalog.hpp"

#include "acl_result_rows.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/string_map_set.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/common/vector_operations/unary_executor.hpp"

namespace duckdb {
namespace acl {

namespace {

//! The base type of a leaf that carries an alias: its id, with the parameters the id needs
LogicalType BaseOf(const LogicalType &type) {
	switch (type.id()) {
	case LogicalTypeId::DECIMAL:
		return LogicalType::DECIMAL(DecimalType::GetWidth(type), DecimalType::GetScale(type));
	case LogicalTypeId::ENUM:
		return type.WithAlias(string());
	default:
		return LogicalType(type.id());
	}
}

bool SettingIs(DatabaseInstance &db, const char *name, const char *value) {
	Value current;
	if (!db.TryGetCurrentSetting(name, current) || current.IsNull()) {
		return false;
	}
	return StringUtil::CIEquals(current.ToString(), value);
}

//! acl_key_fold(text): a name folded for comparison - the ASCII letters A-Z to a-z, every other byte as it is (spec
//! 116's one fold: `KeyFoldSql`). Byte-wise is the same fold as by code point: a multi-byte UTF-8 sequence holds no
//! byte in A-Z. It replaces `translate(x, 'A…Z', 'a…z')`, which builds its character map again for every row - the most
//! of a policy write's time over a big catalog and of a first resolution's (spec 147).
void KeyFoldFunc(DataChunk &args, ExpressionState &, Vector &result) {
	UnaryExecutor::Execute<string_t, string_t>(args.data[0], result, args.size(), [&](string_t input) {
		auto data = input.GetData();
		auto size = input.GetSize();
		auto folded = StringVector::EmptyString(result, size);
		auto out = folded.GetDataWriteable();
		for (idx_t i = 0; i < size; i++) {
			auto c = data[i];
			out[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
		}
		folded.Finalize();
		return folded;
	});
}

string ExposedTypeText(ClientContext &context, const string &spelled, bool strip_alias, bool enums_to_varchar) {
	try {
		auto type = TransformStringToLogicalType(spelled, context);
		auto exposed = ExposedType(type, strip_alias, enums_to_varchar).ToString();
		return exposed != type.ToString() ? exposed : spelled;
	} catch (std::exception &ex) {
		// a spelling that does not bind is answered as it is; an interrupt is not swallowed
		ErrorData error(ex);
		if (error.Type() == ExceptionType::INTERRUPT || error.Type() == ExceptionType::FATAL ||
		    error.Type() == ExceptionType::INTERNAL) {
			throw;
		}
		return spelled;
	}
}

//! acl_exposed_type(type_text, strip_alias, enums_to_varchar): the text a listing shows. A text that
//! does not bind (an extension unloaded since) is answered as it is - the read was cast from the facts
//! written with the object, never from this.
void ExposedTypeFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto count = args.size();
	UnifiedVectorFormat texts, strips, enums;
	args.data[0].ToUnifiedFormat(texts);
	args.data[1].ToUnifiedFormat(strips);
	args.data[2].ToUnifiedFormat(enums);
	auto flag = [](const UnifiedVectorFormat &format, idx_t row) {
		auto at = format.sel->get_index(row);
		return format.validity.RowIsValid(at) && UnifiedVectorFormat::GetData<bool>(format)[at];
	};
	result.SetVectorType(VectorType::FLAT_VECTOR);
	auto answers = FlatVector::GetDataMutable<string_t>(result);
	// a listing repeats few types over many rows: each spelling is bound - and written - once per chunk (spec 260)
	string_map_t<string_t> answered[4];
	for (idx_t row = 0; row < count; row++) {
		auto at = texts.sel->get_index(row);
		if (!texts.validity.RowIsValid(at)) {
			FlatVector::SetNull(result, row, true);
			continue;
		}
		auto text = UnifiedVectorFormat::GetData<string_t>(texts)[at];
		bool strip_alias = flag(strips, row);
		bool enums_to_varchar = flag(enums, row);
		auto &known = answered[(strip_alias ? 1 : 0) + (enums_to_varchar ? 2 : 0)];
		auto found = known.find(text);
		if (found == known.end()) {
			auto answer = strip_alias || enums_to_varchar
			                  ? ExposedTypeText(context, text.GetString(), strip_alias, enums_to_varchar)
			                  : text.GetString();
			found = known.emplace(text, StringVector::AddString(result, answer)).first;
		}
		answers[row] = found->second;
	}
	if (args.AllConstant()) {
		result.SetVectorType(VectorType::CONSTANT_VECTOR);
	}
}

} // namespace

LogicalType ExposedType(const LogicalType &type, bool strip_alias, bool enums_to_varchar) {
	switch (type.id()) {
	case LogicalTypeId::ENUM:
		if (enums_to_varchar) {
			return LogicalType::VARCHAR;
		}
		break;
	case LogicalTypeId::STRUCT: {
		child_list_t<LogicalType> children;
		bool changed = false;
		for (auto &child : StructType::GetChildTypes(type)) {
			auto exposed = ExposedType(child.second, strip_alias, enums_to_varchar);
			changed = changed || exposed.ToString() != child.second.ToString();
			children.emplace_back(child.first, std::move(exposed));
		}
		if (changed) {
			return LogicalType::STRUCT(std::move(children));
		}
		break;
	}
	case LogicalTypeId::UNION: {
		child_list_t<LogicalType> members;
		bool changed = false;
		for (auto &member : UnionType::CopyMemberTypes(type)) {
			auto exposed = ExposedType(member.second, strip_alias, enums_to_varchar);
			changed = changed || exposed.ToString() != member.second.ToString();
			members.emplace_back(member.first, std::move(exposed));
		}
		if (changed) {
			return LogicalType::UNION(std::move(members));
		}
		break;
	}
	case LogicalTypeId::MAP: {
		auto &key = MapType::KeyType(type);
		auto &value = MapType::ValueType(type);
		auto exposed_key = ExposedType(key, strip_alias, enums_to_varchar);
		auto exposed_value = ExposedType(value, strip_alias, enums_to_varchar);
		if (exposed_key.ToString() != key.ToString() || exposed_value.ToString() != value.ToString()) {
			return LogicalType::MAP(std::move(exposed_key), std::move(exposed_value));
		}
		break;
	}
	case LogicalTypeId::LIST: {
		auto &child = ListType::GetChildType(type);
		auto exposed = ExposedType(child, strip_alias, enums_to_varchar);
		if (exposed.ToString() != child.ToString()) {
			return LogicalType::LIST(exposed);
		}
		break;
	}
	case LogicalTypeId::ARRAY: {
		auto &child = ArrayType::GetChildType(type);
		auto exposed = ExposedType(child, strip_alias, enums_to_varchar);
		if (exposed.ToString() != child.ToString()) {
			return LogicalType::ARRAY(exposed, ArrayType::GetSize(type));
		}
		break;
	}
	default:
		break;
	}
	// a nested type rebuilt above lost its own alias with it - right, since the name no longer describes
	// it; one left alone keeps it unless the alias is what is being stripped
	if (strip_alias && type.HasAlias() && !type.IsJSONType()) {
		switch (type.id()) {
		case LogicalTypeId::STRUCT:
		case LogicalTypeId::UNION:
		case LogicalTypeId::MAP:
		case LogicalTypeId::LIST:
		case LogicalTypeId::ARRAY:
			return type.WithAlias(string());
		default:
			return BaseOf(type);
		}
	}
	return type;
}

bool PolicyStore::SystemTypeExists(const string &name) {
	{
		lock_guard<mutex> guard(system_types_lock);
		if (system_types.count(name)) {
			return true;
		}
	}
	auto db = instance.lock();
	if (!db) {
		return false;
	}
	Connection con(*db);
	auto result = con.Query("SELECT DISTINCT type_name FROM system.main.duckdb_types() WHERE database_name = 'system'");
	if (result->HasError()) {
		return false;
	}
	ResultRows rows(*result);
	lock_guard<mutex> guard(system_types_lock);
	for (idx_t row = 0; row < rows.Count(); row++) {
		system_types.insert(rows.GetValue(0, row).ToString());
	}
	return system_types.count(name) > 0;
}

void PolicyStore::LoadSystemFunctions() {
	{
		lock_guard<mutex> guard(system_functions_lock);
		if (system_functions_loaded) {
			return;
		}
	}
	auto db = instance.lock();
	if (!db) {
		return;
	}
	Connection con(*db);
	auto result =
	    con.Query("SELECT DISTINCT function_name, function_type, stability FROM system.main.duckdb_functions() WHERE "
	              "database_name = 'system'");
	if (result->HasError()) {
		return;
	}
	ResultRows rows(*result);
	lock_guard<mutex> guard(system_functions_lock);
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto name = rows.GetValue(0, row).ToString();
		auto type = rows.GetValue(1, row).ToString();
		system_functions.insert(name);
		if (type == "aggregate" || type == "window") {
			system_aggregates.insert(name);
		}
		if (type == "macro" || type == "table_macro") {
			system_macros.insert(name);
		}
		if (rows.GetValue(2, row).ToString() == "VOLATILE") {
			system_volatile.insert(name);
		}
	}
	system_functions_loaded = true;
}

bool PolicyStore::SystemFunctionExists(const string &name) {
	LoadSystemFunctions();
	lock_guard<mutex> guard(system_functions_lock);
	return system_functions.count(name) > 0;
}

bool PolicyStore::SystemFunctionStable(const string &name) {
	LoadSystemFunctions();
	lock_guard<mutex> guard(system_functions_lock);
	return system_functions.count(name) > 0 && !system_volatile.count(name) && !system_macros.count(name);
}

bool PolicyStore::SystemScalarFunction(const string &name) {
	LoadSystemFunctions();
	lock_guard<mutex> guard(system_functions_lock);
	return system_functions.count(name) > 0 && !system_aggregates.count(name) && !system_macros.count(name);
}

bool PolicyStore::SystemMacroFunction(const string &name) {
	LoadSystemFunctions();
	lock_guard<mutex> guard(system_functions_lock);
	return system_macros.count(name) > 0;
}

bool NodeStripsAliases(DatabaseInstance &db) {
	return !SettingIs(db, "acl_alias_types", "keep");
}

bool NodeEnumsToVarchar(DatabaseInstance &db) {
	return SettingIs(db, "acl_enum_types", "varchar");
}

void RegisterAclTypes(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	ScalarFunction function(Identifier("acl_exposed_type"),
	                        {LogicalType::VARCHAR, LogicalType::BOOLEAN, LogicalType::BOOLEAN}, LogicalType::VARCHAR,
	                        ExposedTypeFunc);
	MarkAclScalar(function, store);
	function.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	loader.RegisterFunction(function);
	// spec 147: the fold every stored name is compared by (KeyFoldSql). Pure - no state, no side effect - so it stays
	// CONSISTENT, as acl_guard does: a grant's COLUMNS lambda calls it and duckdb folds that lambda at bind
	// (acl_scalar_stability.test lists the two)
	ScalarFunction fold(Identifier("acl_key_fold"), {LogicalType::VARCHAR}, LogicalType::VARCHAR, KeyFoldFunc);
	loader.RegisterFunction(fold);
}

} // namespace acl
} // namespace duckdb
