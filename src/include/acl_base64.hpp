//===----------------------------------------------------------------------===//
// acl_base64.hpp — base64 without padding, strict both ways
//
// The url alphabet (`-_`, RFC 4648 §5) for what travels in a header or a cookie (spec 135's state cookie, spec 192's
// ticket); the standard one (`+/`) for a PHC string's salt and hash (spec 192's verifier). Decoding is strict: the
// alphabet only, no padding, no length base64 cannot end on, the unused bits zero - one value, one spelling.
//===----------------------------------------------------------------------===//

#pragma once

#include <string>

namespace duckdb {
namespace acl {

inline const char *Base64Alphabet(bool url) {
	return url ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	           : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
}

inline std::string Base64Encode(const std::string &in, bool url) {
	auto alphabet = Base64Alphabet(url);
	std::string out;
	out.reserve((in.size() + 2) / 3 * 4);
	std::size_t i = 0;
	for (; i + 2 < in.size(); i += 3) {
		unsigned n = (unsigned char)in[i] << 16 | (unsigned char)in[i + 1] << 8 | (unsigned char)in[i + 2];
		out += alphabet[n >> 18 & 63];
		out += alphabet[n >> 12 & 63];
		out += alphabet[n >> 6 & 63];
		out += alphabet[n & 63];
	}
	if (i + 1 == in.size()) {
		unsigned n = (unsigned char)in[i] << 16;
		out += alphabet[n >> 18 & 63];
		out += alphabet[n >> 12 & 63];
	} else if (i + 2 == in.size()) {
		unsigned n = (unsigned char)in[i] << 16 | (unsigned char)in[i + 1] << 8;
		out += alphabet[n >> 18 & 63];
		out += alphabet[n >> 12 & 63];
		out += alphabet[n >> 6 & 63];
	}
	return out;
}

inline int Base64Value(char c, bool url) {
	if (c >= 'A' && c <= 'Z') {
		return c - 'A';
	}
	if (c >= 'a' && c <= 'z') {
		return c - 'a' + 26;
	}
	if (c >= '0' && c <= '9') {
		return c - '0' + 52;
	}
	if (c == (url ? '-' : '+')) {
		return 62;
	}
	if (c == (url ? '_' : '/')) {
		return 63;
	}
	return -1;
}

inline bool Base64Decode(const std::string &in, std::string &out, bool url) {
	if (in.size() % 4 == 1) {
		return false;
	}
	out.clear();
	unsigned buffer = 0;
	int bits = 0;
	for (char c : in) {
		int v = Base64Value(c, url);
		if (v < 0) {
			return false;
		}
		buffer = buffer << 6 | (unsigned)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out += (char)(buffer >> bits & 0xFF);
		}
	}
	return (buffer & ((1u << bits) - 1)) == 0;
}

inline std::string Base64UrlEncode(const std::string &in) {
	return Base64Encode(in, true);
}

inline bool Base64UrlDecode(const std::string &in, std::string &out) {
	return Base64Decode(in, out, true);
}

} // namespace acl
} // namespace duckdb
