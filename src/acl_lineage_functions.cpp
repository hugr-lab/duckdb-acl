//===----------------------------------------------------------------------===//
//                         duckdb-acl
//
// acl_lineage_functions.cpp - spec 261: the node's functions, for the scratch database lineage is bound in
//===----------------------------------------------------------------------===//

#include "acl_lineage_functions.hpp"
#include "acl_function_categories.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/aggregate_function_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/collate_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/duck_schema_entry.hpp"
#include "duckdb/catalog/catalog_entry/macro_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/scalar_function_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/type_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/window_function_catalog_entry.hpp"
#include "duckdb/catalog/duck_catalog.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension_callback_manager.hpp"
#include "duckdb/parser/parsed_data/create_aggregate_function_info.hpp"
#include "duckdb/parser/parsed_data/create_collation_info.hpp"
#include "duckdb/parser/parsed_data/create_macro_info.hpp"
#include "duckdb/parser/parsed_data/create_scalar_function_info.hpp"
#include "duckdb/parser/parsed_data/create_schema_info.hpp"
#include "duckdb/parser/parsed_data/create_type_info.hpp"
#include "duckdb/parser/parsed_data/create_window_function_info.hpp"

namespace duckdb {
namespace acl {

namespace {

//! duckdb's own: their binds know what a call returns (the sum of a DECIMAL, a struct's fields) and touch nothing but
//! their arguments and settings
bool InTree(const Identifier &extension) {
	for (auto name : {"", "core_functions", "json", "icu"}) {
		if (extension == name) {
			return true;
		}
	}
	return false;
}

//! What a stand-in returns: its declared type, or VARCHAR where only its bind could tell
LogicalType StandInType(const LogicalType &declared) {
	return declared.IsTemplated() || declared.IsComplete() ? declared : LogicalType(LogicalType::VARCHAR);
}

void NeverRuns(DataChunk &, ExpressionState &, Vector &) {
	throw InvalidInputException("a function bound for its lineage is never executed");
}

void NeverUpdates(Vector[], AggregateInputData &, idx_t, Vector &, idx_t) {
	throw InvalidInputException("a function bound for its lineage is never executed");
}

void StandIn(ScalarFunction &function) {
	function.SetCallbacks(ScalarFunctionCallbacks());
	function.SetFunctionCallback(NeverRuns);
	function.SetExtraFunctionInfo(shared_ptr<ScalarFunctionInfo>());
	// not folded over constant arguments, and allowed to throw
	function.SetVolatile();
	function.SetFallible();
	function.SetReturnType(StandInType(function.GetReturnType()));
}

void StandIn(AggregateFunction &function) {
	function.SetCallbacks(AggregateFunctionCallbacks());
	function.SetStateUpdateCallback(NeverUpdates); // an aggregate to the binder, not a window function
	function.SetExtraFunctionInfo(shared_ptr<AggregateFunctionInfo>());
	function.SetReturnType(StandInType(function.GetReturnType()));
}

void StandIn(WindowFunction &function) {
	function.SetCallbacks(WindowFunctionCallbacks());
	function.SetExtraFunctionInfo(shared_ptr<WindowFunctionInfo>());
	function.SetReturnType(StandInType(function.GetReturnType()));
}

//! One schema of the node's system catalog into the same schema of the scratch's
class SchemaCopy {
public:
	SchemaCopy(SchemaCatalogEntry &from_p, SchemaCatalogEntry &to_p, CatalogTransaction transaction_p)
	    : from(from_p), to(to_p), transaction(transaction_p) {
	}

	void Run() {
		Functions<ScalarFunctionCatalogEntry, CreateScalarFunctionInfo>();
		Functions<AggregateFunctionCatalogEntry, CreateAggregateFunctionInfo>();
		Functions<WindowFunctionCatalogEntry, CreateWindowFunctionInfo>();
		for (auto type : {CatalogType::MACRO_ENTRY, CatalogType::TABLE_MACRO_ENTRY}) {
			Each<MacroCatalogEntry>(type, [](MacroCatalogEntry &entry, optional_ptr<CatalogEntry> own) {
				return own || NeverCalled(entry) ? nullptr : entry.GetInfo();
			});
		}
		Each<TypeCatalogEntry>(CatalogType::TYPE_ENTRY, [](TypeCatalogEntry &entry, optional_ptr<CatalogEntry> own) {
			return own ? nullptr
			           : make_uniq_base<CreateInfo, CreateTypeInfo>(entry.name.GetIdentifierName(), entry.user_type);
		});
		Each<CollateCatalogEntry>(
		    CatalogType::COLLATION_ENTRY,
		    [](CollateCatalogEntry &entry, optional_ptr<CatalogEntry> own) -> unique_ptr<CreateInfo> {
			    if (own) {
				    return nullptr;
			    }
			    auto function = entry.function;
			    StandIn(function);
			    return make_uniq<CreateCollationInfo>(entry.name, std::move(function), entry.combinable,
			                                          entry.not_required_for_equality);
		    });
	}

private:
	static bool NeverCalled(CatalogEntry &entry) {
		return FunctionNeverCallable(StringUtil::Lower(entry.name.GetIdentifierName()), string(),
		                             entry.type == CatalogType::TABLE_MACRO_ENTRY ? FunctionKind::TABLE
		                                                                          : FunctionKind::SCALAR);
	}

	//! duckdb registers what an extension of its own would add to a function (icu's timezone) as an overload that loads
	//! the extension when it is bound: the node, where it is loaded, has the real one
	static bool HasPlaceholder(CatalogEntry &entry) {
		if (entry.type != CatalogType::SCALAR_FUNCTION_ENTRY) {
			return false;
		}
		for (auto &function : entry.Cast<ScalarFunctionCatalogEntry>().functions.functions) {
			if (!function->HasFunctionCallback() && function->HasBindExpressionCallback()) {
				return true;
			}
		}
		return false;
	}

	//! Every entry of a kind, beside the scratch's own under the same name: what `copy` answers is created there
	template <class ENTRY, class COPY>
	void Each(CatalogType type, COPY copy) {
		// copied under the lock of the node's catalog (an entry may be replaced), created after it
		vector<unique_ptr<CreateInfo>> infos;
		from.Scan(type, [&](CatalogEntry &entry) {
			if (entry.type != type) {
				return; // macros share the functions' set
			}
			auto info = copy(entry.Cast<ENTRY>(), to.GetEntry(transaction, type, entry.name));
			if (info) {
				info->extension_name = entry.extension_name;
				infos.push_back(std::move(info));
			}
		});
		for (auto &info : infos) {
			info->internal = true;
			info->temporary = true;
			info->on_conflict = OnCreateConflict::REPLACE_ON_CONFLICT;
			try {
				Create(*info);
			} catch (std::exception &) {
				// without this one: a statement that calls it says approximate
			}
		}
	}

	template <class ENTRY, class INFO>
	void Functions() {
		Each<ENTRY>(ENTRY::Type, [](ENTRY &entry, optional_ptr<CatalogEntry> own) -> unique_ptr<CreateInfo> {
			if (NeverCalled(entry)) {
				return nullptr;
			}
			auto set = entry.functions;
			if (own && own->type == ENTRY::Type && own->Cast<ENTRY>().functions.Size() >= set.Size() &&
			    !HasPlaceholder(*own)) {
				return nullptr; // duckdb's own, and nobody added an overload to it
			}
			if (!InTree(entry.extension_name)) {
				set.ApplyToFunctions([](auto &function) { StandIn(function); });
			}
			return make_uniq<INFO>(std::move(set));
		});
	}

	void Create(CreateInfo &info) {
		switch (info.type) {
		case CatalogType::TYPE_ENTRY:
			to.CreateType(transaction, info.Cast<CreateTypeInfo>());
			break;
		case CatalogType::COLLATION_ENTRY:
			to.CreateCollation(transaction, info.Cast<CreateCollationInfo>());
			break;
		default:
			to.CreateFunction(transaction, info.Cast<CreateFunctionInfo>());
		}
	}

	SchemaCatalogEntry &from;
	SchemaCatalogEntry &to;
	CatalogTransaction transaction;
};

} // namespace

void CopyFunctionsForLineage(DatabaseInstance &node, DatabaseInstance &scratch) {
	// the settings the binds read, at their defaults: no value set on the node goes along
	auto &config = DBConfig::GetConfig(scratch);
	for (auto &setting : DBConfig::GetConfig(node).GetExtensionSettings()) {
		if (!config.HasExtensionOption(setting.first)) {
			auto &option = setting.second;
			config.AddExtensionOption(setting.first, option.description, option.type, option.default_value);
		}
	}
	auto &target = Catalog::GetSystemCatalog(scratch);
	auto transaction = CatalogTransaction::GetSystemTransaction(scratch);
	vector<reference<SchemaCatalogEntry>> schemas;
	Catalog::GetSystemCatalog(node).Cast<DuckCatalog>().ScanSchemas(
	    [&](SchemaCatalogEntry &schema) { schemas.push_back(schema); });
	for (auto &schema : schemas) {
		auto &name = schema.get().name;
		auto own = target.GetSchema(transaction, name, OnEntryNotFound::RETURN_NULL);
		if (!own) {
			CreateSchemaInfo info;
			info.SetQualifiedName(QualifiedName(Identifier(), name, Identifier()));
			info.internal = true;
			target.CreateSchema(transaction, info);
			own = target.GetSchema(transaction, name, OnEntryNotFound::RETURN_NULL);
		}
		if (own) {
			SchemaCopy(schema.get(), *own, transaction).Run();
		}
	}
	for (auto &schema : ExtensionCallbackManager::Get(node).GetExtensionSchemas()) {
		ExtensionCallbackManager::Get(scratch).AddExtensionSchema(Identifier(schema));
	}
}

} // namespace acl
} // namespace duckdb
