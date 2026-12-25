//===----------------------------------------------------------------------===//
// acl_policy_backup.hpp — the policy's tables as lines of JSON (spec 239 stage 3)
//
// `BACKUP POLICY` answers the rows of the policy as they lie, one JSON object a line, after a line that says the
// schema's version and how many rows follow. No kind of its own per thing: a table or a column the schema gains is in
// the backup with no code. `RESTORE POLICY` reads them (acl_policy_load.cpp writes them, as one version).
//===----------------------------------------------------------------------===//
#pragma once

#include "duckdb/common/common.hpp"
#include "duckdb/common/map.hpp"
#include "duckdb/common/vector.hpp"

namespace duckdb {
namespace acl {

//! A row's cells as text; a NULL is not there
using BackupRow = map<string, string>;

//! The first line of a backup, and a row's
string BackupHead(const string &schema_version, idx_t rows);
string BackupLine(const string &table, const BackupRow &row);

class PolicyBackup {
public:
	//! A line, or many: a row of the query, or the whole file
	void Read(const string &text);
	//! All of it was read: one head, and as many rows as it says
	void Finish() const;

	string schema_version;
	map<string, vector<BackupRow>> tables;

private:
	bool headed = false;
	idx_t said = 0;
	idx_t rows = 0;
};

} // namespace acl
} // namespace duckdb
