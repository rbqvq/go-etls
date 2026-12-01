// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"slices"

	"gitlab.com/go-extension/tls/extensions"
)

type (
	ExtensionState = extensions.State
	Extension      = extensions.Extension
)

func isExtension[T Extension](extension Extension) bool {
	_, ok := extension.(T)
	return ok
}

func hasExtension[T Extension](extensions []Extension) bool {
	return slices.ContainsFunc(extensions, isExtension[T])
}

func cloneExtensions(exts []Extension) []Extension {
	exts = slices.Clone(exts)
	j := 0
	for i := range exts {
		if exts[i] == nil {
			continue
		}

		exts[j] = exts[i].Clone()
		j++
	}
	return exts[:j]
}
