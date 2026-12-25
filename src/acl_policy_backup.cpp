// spec 239 stage 3: a backup's lines, written and read.

#include "acl_policy_backup.hpp"

#include "acl_door_common.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"

#include "yyjson.hpp"

namespace duckdb {
namespace acl {

using namespace duckdb_yyjson; // NOLINT

string BackupHead(const string &schema_version, idx_t rows) {
	return "{\"policy_backup\": {\"schema_version\": " + JsonQuote(schema_version) +
	       ", \"rows\": " + std::to_string(rows) + "}}";
}

string BackupLine(const string &table, const BackupRow &row) {
	vector<string> cells;
	for (auto &cell : row) {
		cells.push_back(JsonQuote(cell.first) + ": " + JsonQuote(cell.second));
	}
	return "{\"table\": " + JsonQuote(table) + ", \"row\": {" + StringUtil::Join(cells, ", ") + "}}";
}

namespace {

string TextOf(yyjson_val *value) {
	return string(yyjson_get_str(value), yyjson_get_len(value));
}

} // namespace

void PolicyBackup::Read(const string &text) {
	// a line is a document: JSON has no line break of its own inside one
	for (auto &line : StringUtil::Split(text, '\n')) {
		StringUtil::Trim(line);
		if (line.empty()) {
			continue;
		}
		yyjson_read_err error;
		std::unique_ptr<yyjson_doc, void (*)(yyjson_doc *)> doc(
		    yyjson_read_opts(&line[0], line.size(), 0, nullptr, &error), yyjson_doc_free);
		if (!doc) {
			throw InvalidInputException("acl admin: a line of the backup is no JSON: %s", error.msg);
		}
		auto root = yyjson_doc_get_root(doc.get());
		auto head = yyjson_obj_get(root, "policy_backup");
		if (head) {
			auto version = yyjson_obj_get(head, "schema_version");
			auto count = yyjson_obj_get(head, "rows");
			if (headed || !yyjson_is_str(version) || !yyjson_is_uint(count)) {
				throw InvalidInputException("acl admin: %s", headed ? "these are the lines of several backups"
				                                                    : "the backup's first line is not readable");
			}
			headed = true;
			schema_version = TextOf(version);
			said = yyjson_get_uint(count);
			continue;
		}
		auto table = yyjson_obj_get(root, "table");
		auto cells = yyjson_obj_get(root, "row");
		if (!yyjson_is_str(table) || !yyjson_is_obj(cells)) {
			throw InvalidInputException("acl admin: this is no line of a policy's backup - BACKUP POLICY writes them");
		}
		BackupRow row;
		yyjson_obj_iter iter;
		yyjson_obj_iter_init(cells, &iter);
		while (auto key = yyjson_obj_iter_next(&iter)) {
			auto cell = yyjson_obj_iter_get_val(key);
			if (!yyjson_is_str(cell)) {
				throw InvalidInputException("acl admin: a cell of the backup's \"%s\" is no text", TextOf(table));
			}
			row[TextOf(key)] = TextOf(cell);
		}
		tables[TextOf(table)].push_back(std::move(row));
		rows++;
	}
}

void PolicyBackup::Finish() const {
	if (!headed) {
		throw InvalidInputException("acl admin: the backup's first line is not here - it says how many rows there are");
	}
	if (rows != said) {
		throw InvalidInputException("acl admin: the backup is not whole: %s rows of %s - nothing is restored",
		                            std::to_string(rows), std::to_string(said));
	}
}

} // namespace acl
} // namespace duckdb
