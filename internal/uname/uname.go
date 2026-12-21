// SPDX-FileCopyrightText: 2014 Benedikt Lang
// SPDX-FileCopyrightText: 2024 Coia Prant
// SPDX-License-Identifier: MIT

package uname

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	_ "unsafe"

	"github.com/blang/semver/v4"
)

const numbers string = "0123456789"

// ParseRelease parses the release string returned by uname(2).
//
// Unlike semantic versions, uname releases are expected to be in the form
// "<major>.<minor>[-suffix][+build]", where any suffix (such as "-RELEASE"
// or "-CURRENT") and build metadata are ignored. The returned Version
// contains only the major and minor components.
func ParseRelease(s string) (semver.Version, error) {
	if len(s) == 0 {
		return semver.Version{}, errors.New("Version string empty")
	}

	parts := strings.SplitN(s, ".", 2)
	if len(parts) != 2 {
		return semver.Version{}, errors.New("No Major.Minor elements found")
	}

	// Major
	if !containsOnly(parts[0], numbers) {
		return semver.Version{}, fmt.Errorf("Invalid character(s) found in major number %q", parts[0])
	}
	if hasLeadingZeroes(parts[0]) {
		return semver.Version{}, fmt.Errorf("Major number must not contain leading zeroes %q", parts[0])
	}
	major, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return semver.Version{}, err
	}

	// Minor
	if patchIndex := strings.IndexRune(parts[1], '.'); patchIndex != -1 {
		parts[1] = parts[1][:patchIndex]
	}
	if buildIndex := strings.IndexRune(parts[1], '+'); buildIndex != -1 {
		parts[1] = parts[1][:buildIndex]
	}
	if preIndex := strings.IndexRune(parts[1], '-'); preIndex != -1 {
		parts[1] = parts[1][:preIndex]
	}
	if !containsOnly(parts[1], numbers) {
		return semver.Version{}, fmt.Errorf("Invalid character(s) found in minor number %q", parts[1])
	}
	if hasLeadingZeroes(parts[1]) {
		return semver.Version{}, fmt.Errorf("Minor number must not contain leading zeroes %q", parts[1])
	}
	minor, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return semver.Version{}, err
	}

	return semver.Version{Major: major, Minor: minor}, nil
}

//go:linkname containsOnly github.com/blang/semver/v4.containsOnly
func containsOnly(s string, set string) bool

//go:linkname hasLeadingZeroes github.com/blang/semver/v4.hasLeadingZeroes
func hasLeadingZeroes(s string) bool
