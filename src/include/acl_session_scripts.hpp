//===----------------------------------------------------------------------===//
// acl_session_scripts.hpp - spec 181: a session's scripts, run as the node when it opens
//
// The policy keeps SQL at three levels - a resource group's, a role's, a role's grant of a group - and a session runs
// every one that applies, layered from the general to the specific, on its own connection before its first statement.
// The scripts are the administrator's: run unprefixed, as written, with the node's rights; nothing reads them first.
// The doors call this module, one place for both: Flight when it opens a session (spec 050's connection), quack when
// its CONNECT made the client's connection (a sync.py patch).
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_policy.hpp"

namespace duckdb {
class ClientContext;
class Connection;
class ExtensionLoader;

namespace acl {

//! The scripts the session `handle` runs, in their order (resolved once per role set and group, cached per policy
//! version). False when they could not be read: the session is refused - the audit has the event, the door says only
//! that the session could not be prepared. An unknown session runs nothing (true, none).
bool SessionScriptsOf(PolicyStore &store, const string &handle, const string &door, vector<SessionScript> &scripts);

//! Run `scripts` on `context`, the session's own connection, outside any statement of it - first the variables
//! acl_session_roles / acl_session_groups / acl_session_group / acl_session_subject, then each script as the node.
//! False = refused: a script ON ERROR FAIL SESSION failed (the caller ends the session); a CONTINUE one that failed is
//! recorded and the rest run. Never throws.
bool RunSessionScripts(PolicyStore &store, ClientContext &context, const string &handle,
                       const vector<SessionScript> &scripts, const string &door);

//! Both, for a door that already holds the connection: false = refuse the session
bool PrepareSession(PolicyStore &store, ClientContext &context, const string &handle, const string &door);

//! spec 212: the user context scripts the session `handle`'s calls run, in their order (resolved as its session scripts
//! are, cached per policy version). False = the call fails: the session ended, or the scripts could not be read
//! (`error_class` says which - the audit has the event). Never throws.
bool CallScriptsOf(PolicyStore &store, const string &handle, const string &door, vector<SessionScript> &scripts,
                   string &error_class);

//! spec 212: run `scripts` on `con`, a call's connection bound to the session `handle` - the variables first, then
//! each script as the node, its statements seeing the session as the user's (and stopping when the session ended
//! under them). False = the call fails: a script ON ERROR FAIL CALL failed (`error_class` its class). A CONTINUE one
//! that failed is recorded and the rest run. Never throws.
bool RunCallScripts(PolicyStore &store, Connection &con, const string &handle, const string &door,
                    const vector<SessionScript> &scripts, string &error_class);

//! acl_session_scripts(role[, group]) - the listing platform.session_scripts answers; and spec 183's
//! acl_try_session_script(group, role, sql[, on_error[, session_role[, session_group]]]) - platform.try_session_script:
//! what such a session would run with the edited script in its place, run as the node on a connection made for the
//! trial and dropped after (nothing stored, no session opened)
void RegisterAclSessionScripts(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);

} // namespace acl
} // namespace duckdb
