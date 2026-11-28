package controller

import (
	"crypto/sha256"
	"encoding/hex"

	"k8s.io/apimachinery/pkg/util/validation"
)

// nameHashLen is the length of the hash that keeps a shortened name unique.
const nameHashLen = 5

// labelName is instance+suffix if that is a DNS label, as a Service name
// must be. A longer name keeps as much of instance as fits, then a hash of
// the whole instance name, then suffix, so it stays unique and the same on
// every reconcile.
func labelName(instance, suffix string) string {
	if len(instance)+len(suffix) <= validation.DNS1123LabelMaxLength {
		return instance + suffix
	}
	sum := sha256.Sum256([]byte(instance))
	keep := validation.DNS1123LabelMaxLength - len(suffix) - nameHashLen - 1
	return instance[:keep] + "-" + hex.EncodeToString(sum[:])[:nameHashLen] + suffix
}
