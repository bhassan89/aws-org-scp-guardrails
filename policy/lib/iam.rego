# Helpers for IAM policy documents.
package lib.iam

import rego.v1

# Statement may be a single object or a list.
statements(doc) := doc.Statement if is_array(doc.Statement)

statements(doc) := [doc.Statement] if is_object(doc.Statement)

as_array(x) := x if is_array(x)

as_array(x) := [x] if is_string(x)

sid(s, _) := s.Sid

sid(s, i) := sprintf("#%d", [i]) if not s.Sid

# Does any action pattern in the statement cover action a? IAM actions are case-insensitive.
covers(stmt, a) if {
	some p in as_array(stmt.Action)
	glob.match(lower(p), [], lower(a))
}

# Condition keys are case-insensitive too.
condition_values(stmt, op, key) := vals if {
	some k, v in stmt.Condition[op]
	lower(k) == lower(key)
	vals := as_array(v)
}
