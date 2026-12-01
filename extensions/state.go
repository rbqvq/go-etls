// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package extensions

import "sync"

type State struct {
	mutex   sync.RWMutex
	storage map[any]any
}

func (es *State) Get(key any) (value any, ok bool) {
	es.mutex.RLock()
	defer es.mutex.RUnlock()

	value, ok = es.storage[key]
	return
}

func (es *State) Set(key, value any) {
	es.mutex.Lock()
	defer es.mutex.Unlock()

	if es.storage == nil {
		es.storage = make(map[any]any)
	}

	es.storage[key] = value
}
