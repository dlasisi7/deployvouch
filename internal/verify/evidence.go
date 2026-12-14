package verify

import "github.com/dlasisi7/deployvouch/internal/jsondoc"

func uniqueKeys(raw []byte, fold bool) error {
	return jsondoc.UniqueKeys(raw, fold)
}
