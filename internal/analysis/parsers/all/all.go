// Package all lists every protocol parser. Parsers are registered explicitly
// here (no init() side effects) so the set is visible in one place.
package all

import "erspan-generator/internal/analysis"

// Parsers returns a fresh instance of every parser.
func Parsers() []analysis.Parser {
	return []analysis.Parser{}
}
